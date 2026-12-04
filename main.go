// Package main starts the SSH honeypot.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/auth"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/llm"
	"github.com/tstromberg/confuSSHion/pkg/mount"
	"github.com/tstromberg/confuSSHion/pkg/personality"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/ui"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
	"k8s.io/klog/v2"
)

var (
	portFlag   = flag.Int("port", 2222, "Port to listen on for SSH connections")
	promptFlag = flag.String(
		"prompt",
		"this machine acts as a firewall and proxy protecting very sensitive data",
		"Extra role description for the persona",
	)
	hostnameFlag = flag.String("hostname", "", "Custom hostname to use")
	distroFlag   = flag.String("dist", "solaris11", "Target distribution (aix, beos, fedora, freebsd, gentoo, hpux, hurd, irix, "+
		"nextstep, netbsd, openbsd, openvms, rhel, solaris, solaris11, ubuntu, ultrix, unicos, windows, wolfi)")
	archFlag            = flag.String("arch", "", "Target architecture (sparc64, amd64, arm64, etc)")
	githubOrgFlag       = flag.String("github-org", "", "GitHub organization to require users to be part of")
	refreshIntervalFlag = flag.Duration("github-refresh-interval", 12*time.Hour, "Interval to refresh GitHub SSH keys")
	publicKeyAuthFlag   = flag.Bool("public-key-auth", false, "Require valid public key auth")
	dbPathFlag          = flag.String("db", "", "Path to SQLite database (empty runs in memory)")
	baseMountsFlag      = flag.String("base", "", "Path to mount table for base filesystem (e.g. base/base.mounts)")
	llmURLFlag          = flag.String("llm-url", "", "Base URL of an OpenAI-compatible API (/chat/completions is appended)")
	llmModelFlag        = flag.String("llm-model", "gemini-2.0-flash", "LLM model name")
	llmKeyFileFlag      = flag.String("llm-key-file", "", "File holding the LLM bearer token (falls back to GEMINI_API_KEY)")
	atomdriftURLFlag    = flag.String("atomdrift-url", atomdrift.DefaultURL, "Atomdrift Beamline API base URL (empty disables uploads)")
	atomdriftTokenFlag  = flag.String("atomdrift-token-file", "", "File holding the Atomdrift Beamline bearer token")
	httpHostFlag        = flag.String("http-host", "127.0.0.1", "Host address for the web UI")
	httpPortFlag        = flag.Int("http-port", 8080, "Port for the web UI (0 to disable)")
)

func main() {
	flag.Parse()
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx := context.Background()
	llmClient, err := buildLLMClient()
	if err != nil {
		return err
	}

	st, err := store.Open(ctx, *dbPathFlag)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			log.Printf("close store: %v", err)
		}
	}()
	if expired, err := st.ExpireOverlays(ctx, time.Now().UTC().Add(-store.DefaultOverlayTTL)); err != nil {
		log.Printf("expire overlays: %v", err)
	} else if expired > 0 {
		log.Printf("Expired %d idle overlays", expired)
	}

	var solEnv *solaris11.Env
	if *baseMountsFlag != "" {
		tree, err := mount.Load(*baseMountsFlag)
		if err != nil {
			return fmt.Errorf("load base mounts %q: %w", *baseMountsFlag, err)
		}
		defer func() {
			if err := tree.Close(); err != nil {
				log.Printf("close base images: %v", err)
			}
		}()
		solEnv, err = solaris11.New(tree.Nodes, solaris11.Config{
			Hostname:        *hostnameFlag,
			RoleDescription: *promptFlag,
		})
		if err != nil {
			return fmt.Errorf("init solaris11 persona: %w", err)
		}
		solEnv.Fetcher = fetch.New(vfs.MaxBytes, 30*time.Second)
		solEnv.SCP = xfer.NewClient(vfs.MaxBytes, 30*time.Second)
		solEnv.OnOutbound = func(tool string, args []string) {
			klog.Infof("blocked outbound %s %q", tool, args)
		}
		log.Printf("Loaded Solaris 11.2 base tree from %s (%d base entries)", *baseMountsFlag, len(tree.Nodes))
	} else if *distroFlag == "solaris11" {
		return errors.New("--dist=solaris11 requires --base pointing to a base.mounts file")
	}

	var authenticator auth.Authenticator
	if *githubOrgFlag != "" {
		authenticator = auth.NewGitHubAuthenticator(*githubOrgFlag, *refreshIntervalFlag)
		authenticator.UpdateLoop()
	} else {
		authenticator = auth.NewPermissiveAuthenticator()
	}
	defer authenticator.Close()

	if *httpPortFlag > 0 {
		uiServer, err := ui.NewServer(st, *httpHostFlag, *httpPortFlag)
		if err != nil {
			return fmt.Errorf("create UI server: %w", err)
		}
		go func() {
			if err := uiServer.Start(); err != nil {
				log.Printf("Web UI error: %v", err)
			}
		}()
	}

	var uploader *atomdrift.Uploader
	if *atomdriftURLFlag != "" {
		token, err := readToken(*atomdriftTokenFlag, "ATOMDRIFT_TOKEN")
		if err != nil {
			return err
		}
		client := atomdrift.NewClient(*atomdriftURLFlag, token)
		uploader = atomdrift.NewUploader(client, 256, 2, func(digest []byte, verdict *atomdrift.Verdict) {
			if err := st.SetBlobVerdict(ctx, digest, verdict.RawJSON); err != nil {
				klog.Errorf("save atomdrift verdict: %v", err)
			}
		})
		uploader.Start(ctx)
		defer uploader.Close()
		log.Printf("Atomdrift uploads enabled -> %s", *atomdriftURLFlag)
	}

	h := holodeck.New(holodeck.Config{
		LLM:           llmClient,
		Store:         st,
		Solaris:       solEnv,
		Auth:          authenticator,
		RequirePubKey: *publicKeyAuthFlag,
		OnSample: func(_ string, digest []byte, data []byte) {
			if uploader != nil {
				uploader.Enqueue(digest, data)
			}
		},
		NodeConfig: personality.NodeConfig{
			OS:              *distroFlag,
			Hostname:        *hostnameFlag,
			Arch:            *archFlag,
			RoleDescription: *promptFlag,
		},
	})

	srv := &ssh.Server{
		Addr: fmt.Sprintf(":%d", *portFlag),
		Handler: func(s ssh.Session) {
			if err := h.Handler(s); err != nil {
				klog.Errorf("handler error: %v", err)
			}
		},
		PublicKeyHandler: h.PublicKeyHandler,
		SubsystemHandlers: map[string]ssh.SubsystemHandler{
			"sftp": h.SFTPHandler,
		},
		LocalPortForwardingCallback: func(ctx ssh.Context, dstHost string, dstPort uint32) bool {
			klog.Infof("Refused local port forward [%s] from %s to %s:%d", ctx.SessionID(), ctx.RemoteAddr(), dstHost, dstPort)
			return false
		},
		ReversePortForwardingCallback: func(ctx ssh.Context, bindHost string, bindPort uint32) bool {
			klog.Infof("Refused reverse port forward [%s] from %s on %s:%d", ctx.SessionID(), ctx.RemoteAddr(), bindHost, bindPort)
			return false
		},
	}
	if solEnv != nil {
		// gliderlabs/ssh prepends "SSH-2.0-" automatically.
		srv.Version = strings.TrimPrefix(solEnv.SSHBanner, "SSH-2.0-")
	}
	if !*publicKeyAuthFlag {
		srv.PasswordHandler = h.PasswordHandler
		srv.KeyboardInteractiveHandler = h.KeyboardInteractiveHandler
	}

	log.Printf("Listening on %s as %s honeypot...", srv.Addr, *distroFlag)
	return srv.ListenAndServe()
}

func buildLLMClient() (*llm.Client, error) {
	key, err := readToken(*llmKeyFileFlag, "GEMINI_API_KEY")
	if err != nil {
		return nil, err
	}
	baseURL := *llmURLFlag
	if baseURL == "" && key != "" {
		baseURL = llm.GeminiURL
	}
	if baseURL == "" {
		log.Print("LLM fallback disabled (no --llm-url or GEMINI_API_KEY configured)")
		return nil, nil //nolint:nilnil // nil client intentionally disables LLM fallback
	}
	return &llm.Client{
		HTTP:  &http.Client{Timeout: 15 * time.Second},
		URL:   baseURL,
		Model: *llmModelFlag,
		Key:   key,
	}, nil
}

// readToken reads a secret from filePath (if non-empty) or falls back to
// envVar. Secret contents are never logged.
func readToken(filePath, envVar string) (string, error) {
	if filePath != "" {
		cleaned := filepath.Clean(filePath)
		raw, err := os.ReadFile(cleaned)
		if err != nil {
			return "", fmt.Errorf("read token file %q: %w", cleaned, err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return strings.TrimSpace(os.Getenv(envVar)), nil
}
