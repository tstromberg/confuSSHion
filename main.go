// Package main starts the SSH honeypot.
package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/auth"
	"github.com/tstromberg/confuSSHion/pkg/baseimage"
	"github.com/tstromberg/confuSSHion/pkg/canary"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/aix73"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/haiku"
	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
	"github.com/tstromberg/confuSSHion/pkg/env/netlinkgpon"
	"github.com/tstromberg/confuSSHion/pkg/env/openbsdarm64"
	"github.com/tstromberg/confuSSHion/pkg/env/openeuler"
	"github.com/tstromberg/confuSSHion/pkg/env/openvms"
	"github.com/tstromberg/confuSSHion/pkg/env/openwrt"
	"github.com/tstromberg/confuSSHion/pkg/env/plan9"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/ultrix"
	"github.com/tstromberg/confuSSHion/pkg/env/windows11"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/llm"
	"github.com/tstromberg/confuSSHion/pkg/mount"
	"github.com/tstromberg/confuSSHion/pkg/notify"
	"github.com/tstromberg/confuSSHion/pkg/personality"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/ui"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
	gossh "golang.org/x/crypto/ssh"
	"k8s.io/klog/v2"
)

var (
	listenFlag     = flag.String("listen", "", "Address to bind for SSH/Telnet connections (empty binds all interfaces)")
	portFlag       = flag.Int("port", 2222, "Port to listen on for SSH connections")
	telnetPortFlag = flag.Int("telnet-port", 0, "Port to listen on for incoming Telnet connections on supported OS personas (0 disables)")
	hostKeyFlag    = flag.String("host-key", "", "Path to persistent SSH host key PEM (defaults to <cache-dir>/ssh_host_rsa_key)")
	promptFlag     = flag.String(
		"prompt",
		"this machine acts as a firewall and proxy protecting very sensitive data",
		"Extra role description for the persona",
	)
	hostnameFlag = flag.String("hostname", "", "Custom hostname to use")
	distroFlag   = flag.String(
		"dist",
		"solaris11",
		"Target distribution (solaris11, debian-riscv, ubuntu-amd64, fedora, openeuler-loongarch, openwrt, windows11, "+
			"freebsd-amd64, openbsd-arm64, netbsd-vax, haiku, aix, plan9, openvms, ultrix, netlink-gpon, or random)",
	)
	rotateFlag = flag.Duration(
		"rotate",
		0,
		"Automatically rotate to a random OS personality on this interval, e.g. 80h (persisted across reboots; 0 disables)",
	)
	archFlag            = flag.String("arch", "", "Target architecture (sparc64, amd64, arm64, etc)")
	githubOrgFlag       = flag.String("github-org", "", "GitHub organization to require users to be part of")
	refreshIntervalFlag = flag.Duration("github-refresh-interval", 12*time.Hour, "Interval to refresh GitHub SSH keys")
	publicKeyAuthFlag   = flag.Bool("public-key-auth", false, "Require valid public key auth")
	authFlag            = flag.String("auth", "auto", "SSH auth behavior (auto, first, second, third, canary, pubkey)")
	authRejectFirstFlag = flag.Int("auth-reject-first", 0, "Override initial password/keyboard-interactive attempts to reject per IP (0 uses --auth)")
	dbPathFlag          = flag.String("db", "", "Path to SQLite database (empty runs in memory)")
	baseMountsFlag      = flag.String("base", "", "Path to mount table for base filesystem (auto-fetched/converted if absent)")
	cacheDirFlag        = flag.String("cache-dir", "", "Directory to cache downloaded OS ISOs and converted base images")
	isoPathFlag         = flag.String("iso", "", "Path to a pre-downloaded base OS ISO (skips downloading)")
	isoURLFlag          = flag.String("iso-url", "", "Override URL for downloading the base OS ISO")
	prepareOnlyFlag     = flag.Bool("prepare-only", false, "Fetch, cache, and convert the base OS ISO, then exit")
	llmURLFlag          = flag.String("llm-url", llm.DefaultURL, "OpenAI-compatible LLM base URL (/chat/completions appended; empty disables)")
	llmModelFlag        = flag.String("llm-model", llm.DefaultModel, "LLM model name")
	llmKeyFileFlag      = flag.String("llm-key-file", "", "LLM bearer token file (defaults to ~/.tok/llm, LLM_API_KEY, GEMINI_API_KEY)")
	atomdriftURLFlag    = flag.String("atomdrift-url", atomdrift.DefaultURL, "Atomdrift Beamline API base URL (empty disables uploads)")
	atomdriftTokenFlag  = flag.String("atomdrift-token-file", "", "File holding the Atomdrift Beamline bearer token")
	ntfyTopicFlag       = flag.String("ntfy-topic", "", "ntfy.sh topic or URL for new Atomdrift payload alerts (empty disables)")
	ntfyTokenFlag       = flag.String("ntfy-token-file", "", "File holding optional ntfy bearer token (falls back to NTFY_TOKEN)")
	masterURLFlag       = flag.String("master-url", ingest.DefaultURL, "Master showcase server base URL (empty disables)")
	masterTokenFlag     = flag.String("master-token-file", "", "Master ingest bearer token file (defaults to ~/.tok/bots or MASTER_TOKEN)")
	sensorNameFlag      = flag.String("sensor-name", "", "Host identifier reported to master (defaults to SHA-256 hash of local hostname)")
	httpHostFlag        = flag.String("http-host", "127.0.0.1", "Host address for the web UI")
	httpPortFlag        = flag.Int("http-port", 18080, "Port for the web UI (0 to disable)")
	webListenFlag       = flag.String("web-listen", "", "Address to bind for the HTTP decoy honeypot (empty binds all interfaces)")
	webPortFlag         = flag.Int("web-port", 0, "Port serving the persona's port 80 web decoy, e.g. 80 or 8081 (0 to disable)")
	pgPortFlag          = flag.Int("pg-port", 0, "Port serving the persona's PostgreSQL decoy (its port 5432), e.g. 5432 (0 disables)")
	webTLSPortFlag      = flag.Int("web-tls-port", 0, "Port serving the persona's port 443 web decoy, e.g. 443 (0 to disable)")
	webPortsFlag        = flag.String("web-ports", "", "More web decoy ports, comma-separated, each PORT or LISTEN:PERSONA, e.g. 3000,8000,8080")
	canaryDirFlag       = flag.String("canary-dir", "", "Directory with canary token files (defaults to CONFUSSHION_CANARY_DIR or ~/.canaries)")
)

func main() {
	flag.Parse()
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if *rotateFlag < 0 {
		return fmt.Errorf("--rotate must be >= 0 (got %s)", *rotateFlag)
	}
	if *canaryDirFlag != "" {
		canary.SetAssetDir(*canaryDirFlag)
	}

	if *prepareOnlyFlag {
		return prepareBaseImages(ctx)
	}

	llmClient, err := buildLLMClient()
	if err != nil {
		return err
	}

	st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if err := st.Close(); err != nil {
			log.Printf("close store: %v", err)
		}
	}()

	sp, err := initStartupPersona(ctx, st)
	if err != nil {
		return err
	}
	persona, activePersona, rotatedAt, closeBase := sp.persona, sp.name, sp.rotatedAt, sp.closeBase

	authenticator := buildAuthenticator()
	if authenticator != nil {
		defer authenticator.Close()
	}

	if err := startUI(st); err != nil {
		return err
	}

	notifier, err := buildNotifier(ctx)
	if err != nil {
		return err
	}
	if notifier != nil {
		defer notifier.Close()
	}

	sysHost := systemHostname()
	sshState := newSSHPersonaState(persona)
	displayHost := currentDisplayHost(sshState)
	notifyHostFn := func() string {
		return formatNotifyHost(sysHost, currentDisplayHost(sshState))
	}

	shipper, err := buildShipper(ctx, st, persona, hashHostID(sysHost), displayHost)
	if err != nil {
		return err
	}
	if shipper != nil {
		defer shipper.Close()
	}

	uploader, err := buildUploader(ctx, st, notifier, shipper, notifyHostFn)
	if err != nil {
		return err
	}
	if uploader != nil {
		defer uploader.Close()
	}

	resolvedAuth, err := resolveAuthFlag()
	if err != nil {
		return err
	}
	log.Printf("SSH auth behavior: %s (configured: %s)", resolvedAuth, *authFlag)

	h := holodeck.New(holodeck.Config{
		LLM:             llmClient,
		Store:           st,
		Env:             persona,
		Auth:            authenticator,
		AuthBehavior:    resolvedAuth,
		RequirePubKey:   *publicKeyAuthFlag,
		AuthRejectFirst: *authRejectFirstFlag,
		AuthDelay:       true,
		OnSample:        sampleHook(uploader),
		OnSessionEnd:    sessionEndHook(shipper),
		NodeConfig: personality.NodeConfig{
			OS:              activePersona,
			Hostname:        *hostnameFlag,
			Arch:            *archFlag,
			RoleDescription: *promptFlag,
		},
	})

	baseKeyPath, err := resolveHostKeyPath(*hostKeyFlag, *cacheDirFlag, *dbPathFlag)
	if err != nil {
		return fmt.Errorf("resolve host key path: %w", err)
	}
	srv, err := buildSSHServerWithState(h, sshState, personaHostKeyPath(baseKeyPath, activePersona, *rotateFlag > 0))
	if err != nil {
		return err
	}

	webPorts, err := parseWebPorts(*webPortFlag, *webTLSPortFlag, *webPortsFlag)
	if err != nil {
		return err
	}
	sockets, err := systemdListeners(*portFlag, *telnetPortFlag, *pgPortFlag, slices.Collect(maps.Keys(webPorts)))
	if err != nil {
		return fmt.Errorf("systemd socket activation: %w", err)
	}
	sshLn := sockets.ssh

	telnetSrv, err := startTelnetServer(ctx, h, sshState, persona, sockets.telnet)
	if err != nil {
		return err
	}
	if telnetSrv != nil {
		defer telnetSrv.close()
	}

	rotator := &personaRotator{
		st:          st,
		deck:        h,
		srv:         srv,
		sshState:    sshState,
		telnetSrv:   telnetSrv,
		shipper:     shipper,
		baseKeyPath: baseKeyPath,
		current:     activePersona,
		rotatedAt:   rotatedAt,
		interval:    *rotateFlag,
		loader:      loadRotationPersona,
	}
	rotator.swapCloser(closeBase)
	defer rotator.closeAll()

	// Atomdrift fetches public artifacts, such as pulled images, itself.
	onPackage := func(purl string) { uploader.EnqueuePURL(purl) }
	startWebDecoy(ctx, h, onPackage, *webListenFlag, webPorts, sockets.web, filepath.Dir(baseKeyPath))
	startPGDecoy(ctx, h, *webListenFlag, *pgPortFlag, sockets.pg)

	if *rotateFlag > 0 {
		go rotator.run(ctx)
	}

	if sshLn != nil {
		log.Printf("Listening on %s (systemd socket activation) as %s honeypot...", sshLn.Addr(), activePersona)
		return srv.Serve(sshLn)
	}

	log.Printf("Listening on %s as %s honeypot...", srv.Addr, activePersona)
	return srv.ListenAndServe()
}

// prepareBaseImages downloads and unpacks the selected persona's base images
// for --prepare-only.
func prepareBaseImages(ctx context.Context) error {
	baseMountsPath, err := resolveBaseMountsForDist(ctx, canonicalPersona(*distroFlag), *baseMountsFlag, true)
	if err != nil {
		return err
	}
	log.Printf("Base images ready at %s", baseMountsPath)
	return nil
}

// openStore opens the session database and drops overlays idle past their
// TTL. The caller closes the store.
func openStore(ctx context.Context) (*store.Store, error) {
	st, err := store.Open(ctx, *dbPathFlag)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	if expired, err := st.ExpireOverlays(ctx, time.Now().UTC().Add(-store.DefaultOverlayTTL)); err != nil {
		log.Printf("expire overlays: %v", err)
	} else if expired > 0 {
		log.Printf("Expired %d idle overlays", expired)
	}
	return st, nil
}

// buildAuthenticator returns the public-key authenticator the flags select,
// or nil for none. The caller closes it.
func buildAuthenticator() auth.Authenticator {
	switch {
	case *githubOrgFlag != "":
		a := auth.NewGitHubAuthenticator(*githubOrgFlag, *refreshIntervalFlag)
		a.UpdateLoop()
		return a
	case *publicKeyAuthFlag:
		return auth.NewPermissiveAuthenticator()
	default:
		return nil
	}
}

// startUI serves the session-browsing web UI unless --http-port is 0.
func startUI(st *store.Store) error {
	if *httpPortFlag <= 0 {
		return nil
	}
	uiServer, err := ui.NewServer(st, *httpHostFlag, *httpPortFlag)
	if err != nil {
		return fmt.Errorf("create UI server: %w", err)
	}
	go func() {
		if err := uiServer.Start(); err != nil {
			log.Printf("Web UI error: %v", err)
		}
	}()
	return nil
}

// sampleHook queues captured samples for upload, if uploads are enabled.
func sampleHook(uploader *atomdrift.Uploader) func(samplePath, sourceURL string, digest, data []byte) {
	return func(samplePath, sourceURL string, digest, data []byte) {
		if uploader != nil {
			uploader.EnqueueSample(samplePath, sourceURL, digest, data)
		}
	}
}

// sessionEndHook ships finished sessions to the master, if shipping is
// enabled.
func sessionEndHook(shipper *ingest.Shipper) func(*store.Session) {
	return func(*store.Session) {
		if shipper != nil {
			shipper.Trigger()
		}
	}
}

// loadRotationPersona loads the next persona for rotation from its default
// base images.
func loadRotationPersona(ctx context.Context, dist string) (env.Persona, func() error, error) {
	mounts, err := resolveBaseMountsForDist(ctx, dist, "", false)
	if err != nil {
		return nil, nil, err
	}
	return loadPersona(dist, mounts)
}

type startupPersona struct {
	rotatedAt time.Time
	persona   env.Persona
	closeBase func() error
	name      string
}

func initStartupPersona(ctx context.Context, st *store.Store) (startupPersona, error) {
	now := time.Now().UTC()
	activeDist, rotatedAt, err := resolveStartupPersona(ctx, st, *distroFlag, *rotateFlag, now)
	if err != nil {
		return startupPersona{}, err
	}

	initialExplicitBase := ""
	if *baseMountsFlag != "" && (*rotateFlag == 0 || canonicalPersona(*distroFlag) == activeDist) {
		initialExplicitBase = *baseMountsFlag
	}
	baseMountsPath, err := resolveBaseMountsForDist(ctx, activeDist, initialExplicitBase, false)
	if err != nil {
		return startupPersona{}, err
	}

	persona, closeBase, err := loadPersona(activeDist, baseMountsPath)
	if err != nil {
		return startupPersona{}, err
	}

	activePersona := activeDist
	if persona != nil && persona.Info().Name != "" {
		activePersona = persona.Info().Name
	}
	changed, cleared, syncErr := st.SyncPersonaState(ctx, activePersona)
	if syncErr != nil {
		log.Printf("sync persona state: %v", syncErr)
	} else if changed {
		log.Printf("Persona rotated to %s; cleared %d persisted filesystem overlays and reset auth locks", activePersona, cleared)
	}
	if changed || rotatedAt.IsZero() {
		rotatedAt = now
		writeRotatedAt(ctx, st, rotatedAt)
	}
	configuredDist := "random"
	if *distroFlag != "" && *distroFlag != "random" {
		configuredDist = canonicalPersona(*distroFlag)
	}
	writeConfiguredDist(ctx, st, configuredDist)
	return startupPersona{
		persona:   persona,
		name:      activePersona,
		rotatedAt: rotatedAt,
		closeBase: closeBase,
	}, nil
}

func currentDisplayHost(sshState *sshPersonaState) string {
	if cur := sshState.current(); cur != nil && cur.Info().Hostname != "" {
		return cur.Info().Hostname
	}
	if *hostnameFlag != "" {
		return *hostnameFlag
	}
	return *distroFlag
}

func resolveAuthFlag() (holodeck.AuthBehavior, error) {
	authSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "auth" {
			authSet = true
		}
	})
	if !authSet && *authRejectFirstFlag > 0 {
		if *authRejectFirstFlag >= 2 {
			return holodeck.AuthThird, nil
		}
		return holodeck.AuthSecond, nil
	}
	return holodeck.ResolveAuthBehavior(*authFlag)
}

func buildShipper(ctx context.Context, st *store.Store, persona env.Persona, defaultSensor, displayHost string) (*ingest.Shipper, error) {
	baseURL := strings.TrimSpace(*masterURLFlag)
	if baseURL == "" {
		return nil, nil //nolint:nilnil // empty --master-url disables master syncing
	}
	token, err := readToken(*masterTokenFlag, "MASTER_TOKEN")
	if err != nil {
		return nil, err
	}
	if token == "" && *masterTokenFlag == "" {
		token = readOptionalTokenFile("~/.tok/bots")
	}
	if token == "" && baseURL == ingest.DefaultURL {
		log.Print("Master uploads disabled (no token found in ~/.tok/bots or MASTER_TOKEN)")
		return nil, nil //nolint:nilnil // no token disables default master uploads cleanly
	}
	sensor := strings.TrimSpace(*sensorNameFlag)
	if sensor == "" {
		sensor = defaultSensor
	}
	osName := *distroFlag
	arch := *archFlag
	if persona != nil {
		osName = persona.Info().OSDisplayName
		arch = persona.Info().Arch
	}
	client := ingest.NewClient(baseURL, token)
	shipper := ingest.NewShipper(st, client, sensor, displayHost, osName, arch)
	shipper.Start(ctx)
	log.Printf("Master uploads enabled -> %s (sensor=%s)", baseURL, sensor)
	return shipper, nil
}

func buildUploader(
	ctx context.Context,
	st *store.Store,
	notifier *notify.Notifier,
	shipper *ingest.Shipper,
	notifyHost func() string,
) (*atomdrift.Uploader, error) {
	if *atomdriftURLFlag == "" {
		return nil, nil //nolint:nilnil // empty --atomdrift-url disables uploads
	}
	token, err := readToken(*atomdriftTokenFlag, "ATOMDRIFT_TOKEN")
	if err != nil {
		return nil, err
	}
	client := atomdrift.NewClient(*atomdriftURLFlag, token)
	uploader := atomdrift.NewUploader(client, 256, 2, func(digest []byte, verdict *atomdrift.Verdict) {
		if err := st.SetBlobVerdict(ctx, digest, verdict.RawJSON); err != nil {
			klog.Errorf("save atomdrift verdict: %v", err)
		}
		if shipper != nil {
			shipper.SendVerdictAsync(digest, verdict.RawJSON)
		}
		notifyVerdict(notifier, notifyHost(), digest, verdict)
	})
	uploader.Start(ctx)
	log.Printf("Atomdrift uploads enabled -> %s", *atomdriftURLFlag)
	return uploader, nil
}

func loadSyntheticPersona(dist string, onOutbound func(string, []string)) (env.Persona, error) {
	fetcher := fetch.New(vfs.MaxBytes, 30*time.Second)
	scpClient := xfer.NewClient(vfs.MaxBytes, 30*time.Second)
	switch dist {
	case "windows11", "windows", "win11":
		e, err := windows11.New(nil, windows11.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init windows11 persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "aix", "aix73":
		e, err := aix73.New(nil, aix73.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init aix persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "openvms", "vms":
		e, err := openvms.New(nil, openvms.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init openvms persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "ultrix", "ultrix45", "ultrix-mips":
		e, err := ultrix.New(nil, ultrix.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init ultrix persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "netlink-gpon", "netlink", "gpon":
		e, err := netlinkgpon.New(nil, netlinkgpon.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init netlink-gpon persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	default:
		return nil, nil //nolint:nilnil // non-synthetic personas load from base mounts
	}
}

func loadPersona(dist, baseMountsPath string) (env.Persona, func() error, error) {
	onOutbound := func(tool string, args []string) {
		klog.Infof("blocked outbound %s %q", tool, args)
	}
	if p, err := loadSyntheticPersona(dist, onOutbound); p != nil || err != nil {
		return p, nil, err
	}
	if baseMountsPath == "" {
		return nil, nil, nil
	}
	tree, err := mount.Load(baseMountsPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load base mounts %q: %w", baseMountsPath, err)
	}
	switch dist {
	case "ubuntu-amd64", "ubuntu-gpu", "ubuntu":
		ubEnv, initErr := ubuntuamd64.New(tree.Nodes, ubuntuamd64.Config{
			Hostname:        *hostnameFlag,
			RoleDescription: *promptFlag,
		})
		if initErr != nil {
			return nil, nil, errors.Join(fmt.Errorf("init ubuntu-amd64 persona: %w", initErr), tree.Close())
		}
		ubEnv.Fetcher = fetch.New(vfs.MaxBytes, 30*time.Second)
		ubEnv.SCP = xfer.NewClient(vfs.MaxBytes, 30*time.Second)
		ubEnv.OnOutbound = onOutbound
		log.Printf("Loaded %s base tree from %s (%d base entries)", ubEnv.Info().OSDisplayName, baseMountsPath, len(tree.Nodes))
		return ubEnv, tree.Close, nil
	case "openwrt", "openwrt-mipsel", "openwrt-mips":
		owEnv, initErr := openwrt.New(tree.Nodes, openwrt.Config{
			Hostname:        *hostnameFlag,
			RoleDescription: *promptFlag,
		})
		if initErr != nil {
			return nil, nil, errors.Join(fmt.Errorf("init openwrt persona: %w", initErr), tree.Close())
		}
		owEnv.Fetcher = fetch.New(vfs.MaxBytes, 30*time.Second)
		owEnv.SCP = xfer.NewClient(vfs.MaxBytes, 30*time.Second)
		owEnv.OnOutbound = onOutbound
		log.Printf("Loaded %s base tree from %s (%d base entries)", owEnv.Info().OSDisplayName, baseMountsPath, len(tree.Nodes))
		return owEnv, tree.Close, nil
	case "debian-riscv", "debian-riscv64", "debianriscv":
		debEnv, initErr := debianriscv.New(tree.Nodes, debianriscv.Config{
			Hostname:        *hostnameFlag,
			RoleDescription: *promptFlag,
		})
		if initErr != nil {
			return nil, nil, errors.Join(fmt.Errorf("init debian-riscv persona: %w", initErr), tree.Close())
		}
		debEnv.Fetcher = fetch.New(vfs.MaxBytes, 30*time.Second)
		debEnv.SCP = xfer.NewClient(vfs.MaxBytes, 30*time.Second)
		debEnv.OnOutbound = onOutbound
		log.Printf("Loaded %s base tree from %s (%d base entries)", debEnv.Info().OSDisplayName, baseMountsPath, len(tree.Nodes))
		return debEnv, tree.Close, nil
	case "haiku", "haiku-x86_64", "haikuos":
		haikuEnv, initErr := haiku.New(tree.Nodes, haiku.Config{
			Hostname:        *hostnameFlag,
			RoleDescription: *promptFlag,
		})
		if initErr != nil {
			return nil, nil, errors.Join(fmt.Errorf("init haiku persona: %w", initErr), tree.Close())
		}
		haikuEnv.Fetcher = fetch.New(vfs.MaxBytes, 30*time.Second)
		haikuEnv.SCP = xfer.NewClient(vfs.MaxBytes, 30*time.Second)
		haikuEnv.OnOutbound = onOutbound
		log.Printf("Loaded %s base tree from %s (%d base entries)", haikuEnv.Info().OSDisplayName, baseMountsPath, len(tree.Nodes))
		return haikuEnv, tree.Close, nil
	case "freebsd-amd64", "freebsd-x86_64", "freebsd":
		fbsdEnv, initErr := freebsdamd64.New(tree.Nodes, freebsdamd64.Config{
			Hostname:        *hostnameFlag,
			RoleDescription: *promptFlag,
		})
		if initErr != nil {
			return nil, nil, errors.Join(fmt.Errorf("init freebsd-amd64 persona: %w", initErr), tree.Close())
		}
		fbsdEnv.Fetcher = fetch.New(vfs.MaxBytes, 30*time.Second)
		fbsdEnv.SCP = xfer.NewClient(vfs.MaxBytes, 30*time.Second)
		fbsdEnv.OnOutbound = onOutbound
		log.Printf("Loaded %s base tree from %s (%d base entries)", fbsdEnv.Info().OSDisplayName, baseMountsPath, len(tree.Nodes))
		return fbsdEnv, tree.Close, nil
	case "openbsd-arm64", "openbsd":
		obsdEnv, initErr := openbsdarm64.New(tree.Nodes, openbsdarm64.Config{
			Hostname:        *hostnameFlag,
			RoleDescription: *promptFlag,
		})
		if initErr != nil {
			return nil, nil, errors.Join(fmt.Errorf("init openbsd-arm64 persona: %w", initErr), tree.Close())
		}
		obsdEnv.Fetcher = fetch.New(vfs.MaxBytes, 30*time.Second)
		obsdEnv.SCP = xfer.NewClient(vfs.MaxBytes, 30*time.Second)
		obsdEnv.OnOutbound = onOutbound
		log.Printf("Loaded %s base tree from %s (%d base entries)", obsdEnv.Info().OSDisplayName, baseMountsPath, len(tree.Nodes))
		return obsdEnv, tree.Close, nil
	case "fedora", "fedora-amd64", "fedora42":
		fedEnv, initErr := fedora.New(tree.Nodes, fedora.Config{
			Hostname:        *hostnameFlag,
			RoleDescription: *promptFlag,
		})
		if initErr != nil {
			return nil, nil, errors.Join(fmt.Errorf("init fedora persona: %w", initErr), tree.Close())
		}
		fedEnv.Fetcher = fetch.New(vfs.MaxBytes, 30*time.Second)
		fedEnv.SCP = xfer.NewClient(vfs.MaxBytes, 30*time.Second)
		fedEnv.OnOutbound = onOutbound
		log.Printf("Loaded %s base tree from %s (%d base entries)", fedEnv.Info().OSDisplayName, baseMountsPath, len(tree.Nodes))
		return fedEnv, tree.Close, nil
	case "openeuler-loongarch", "openeuler", "openeuler-loongarch64", "openeuler-loong64", "loongson", "loongarch", "loongarch64", "euler":
		oeEnv, initErr := openeuler.New(tree.Nodes, openeuler.Config{
			Hostname:        *hostnameFlag,
			RoleDescription: *promptFlag,
		})
		if initErr != nil {
			return nil, nil, errors.Join(fmt.Errorf("init openeuler-loongarch persona: %w", initErr), tree.Close())
		}
		oeEnv.Fetcher = fetch.New(vfs.MaxBytes, 30*time.Second)
		oeEnv.SCP = xfer.NewClient(vfs.MaxBytes, 30*time.Second)
		oeEnv.OnOutbound = onOutbound
		log.Printf("Loaded %s base tree from %s (%d base entries)", oeEnv.Info().OSDisplayName, baseMountsPath, len(tree.Nodes))
		return oeEnv, tree.Close, nil
	case "netbsd-vax", "netbsd", "vax":
		vaxEnv, initErr := netbsdvax.New(tree.Nodes, netbsdvax.Config{
			Hostname:        *hostnameFlag,
			RoleDescription: *promptFlag,
		})
		if initErr != nil {
			return nil, nil, errors.Join(fmt.Errorf("init netbsd-vax persona: %w", initErr), tree.Close())
		}
		vaxEnv.Fetcher = fetch.New(vfs.MaxBytes, 30*time.Second)
		vaxEnv.SCP = xfer.NewClient(vfs.MaxBytes, 30*time.Second)
		vaxEnv.OnOutbound = onOutbound
		log.Printf("Loaded %s base tree from %s (%d base entries)", vaxEnv.Info().OSDisplayName, baseMountsPath, len(tree.Nodes))
		return vaxEnv, tree.Close, nil
	case "plan9", "9front":
		p9Env, initErr := plan9.New(tree.Nodes, plan9.Config{
			Hostname:        *hostnameFlag,
			RoleDescription: *promptFlag,
		})
		if initErr != nil {
			return nil, nil, errors.Join(fmt.Errorf("init plan9 persona: %w", initErr), tree.Close())
		}
		p9Env.Fetcher = fetch.New(vfs.MaxBytes, 30*time.Second)
		p9Env.SCP = xfer.NewClient(vfs.MaxBytes, 30*time.Second)
		p9Env.OnOutbound = onOutbound
		log.Printf("Loaded %s base tree from %s (%d base entries)", p9Env.Info().OSDisplayName, baseMountsPath, len(tree.Nodes))
		return p9Env, tree.Close, nil
	default:
		solEnv, initErr := solaris11.New(tree.Nodes, solaris11.Config{
			Hostname:        *hostnameFlag,
			RoleDescription: *promptFlag,
		})
		if initErr != nil {
			return nil, nil, errors.Join(fmt.Errorf("init solaris11 persona: %w", initErr), tree.Close())
		}
		solEnv.Fetcher = fetch.New(vfs.MaxBytes, 30*time.Second)
		solEnv.SCP = xfer.NewClient(vfs.MaxBytes, 30*time.Second)
		solEnv.OnOutbound = onOutbound
		log.Printf("Loaded %s base tree from %s (%d base entries)", solEnv.Info().OSDisplayName, baseMountsPath, len(tree.Nodes))
		return solEnv, tree.Close, nil
	}
}

func buildSSHServer(deck *holodeck.Holodeck, persona env.Persona) (*ssh.Server, error) {
	hostKeyPath, err := resolveHostKeyPath(*hostKeyFlag, *cacheDirFlag, *dbPathFlag)
	if err != nil {
		return nil, fmt.Errorf("resolve host key path: %w", err)
	}
	return buildSSHServerWithState(deck, newSSHPersonaState(persona), hostKeyPath)
}

func buildSSHServerWithState(deck *holodeck.Holodeck, sshState *sshPersonaState, hostKeyPath string) (*ssh.Server, error) {
	srv := &ssh.Server{
		Addr:        net.JoinHostPort(*listenFlag, strconv.Itoa(*portFlag)),
		IdleTimeout: 10 * time.Minute,
		MaxTimeout:  2 * time.Hour,
		Handler: func(s ssh.Session) {
			defer func() {
				if r := recover(); r != nil {
					klog.Errorf("panic recovered in SSH session handler [%s] from %s: %v",
						s.Context().SessionID(), s.RemoteAddr(), r)
				}
			}()
			if err := deck.Handler(s); err != nil {
				klog.Errorf("handler error: %v", err)
			}
		},
		PublicKeyHandler: deck.PublicKeyHandler,
		ConnCallback: func(ctx ssh.Context, conn net.Conn) net.Conn {
			_ = conn.SetDeadline(time.Now().Add(loginGraceTime)) //nolint:errcheck // enforce pre-auth LoginGraceTime
			stats := &connStats{startedAt: time.Now(), conn: conn}
			klog.Infof("conn accepted from=%q local=%q", conn.RemoteAddr(), conn.LocalAddr())
			ctx.SetValue(connStatsKey, stats)
			ctx.SetValue(requestRecorderKey{}, deck.RecordSSHRequest)
			return &loggingConn{Conn: conn, ctx: ctx, stats: stats, onClose: sshState.trackConn(conn)}
		},
		ConnectionFailedCallback: func(conn net.Conn, err error) {
			klog.V(1).Infof("conn failed from=%q local=%q err=%q", conn.RemoteAddr(), conn.LocalAddr(), err)
		},
		ServerConfigCallback: func(ctx ssh.Context) *gossh.ServerConfig {
			cur, signers := sshState.snapshot()
			cfg := solarisSSHConfig(ctx, cur != nil && cur.Info().UseLegacySunSSH)
			if cur != nil && cur.Info().SSHBanner != "" {
				cfg.ServerVersion = cur.Info().SSHBanner
			}
			for _, s := range signers {
				cfg.AddHostKey(s)
			}
			return cfg
		},
		ChannelHandlers: map[string]ssh.ChannelHandler{
			"session":      observingSessionChannelHandler,
			"direct-tcpip": directTCPIPChannelHandler,
			"default":      rejectUnknownChannelHandler,
		},
		RequestHandlers: map[string]ssh.RequestHandler{
			"tcpip-forward":        refuseTCPIPForwardHandler,
			"cancel-tcpip-forward": refuseTCPIPForwardHandler,
			"default":              logUnknownGlobalRequestHandler,
		},
		SubsystemHandlers: map[string]ssh.SubsystemHandler{
			"sftp": func(s ssh.Session) {
				defer func() {
					if r := recover(); r != nil {
						klog.Errorf("panic recovered in SFTP handler [%s] from %s: %v",
							s.Context().SessionID(), s.RemoteAddr(), r)
					}
				}()
				deck.SFTPHandler(s)
			},
		},
		LocalPortForwardingCallback: func(ctx ssh.Context, dstHost string, dstPort uint32) bool {
			klog.Infof("Refused local port forward [%s] user=%q from=%s to=%s:%d",
				shortSID(ctxString(ctx, ssh.ContextKeySessionID)), ctxString(ctx, ssh.ContextKeyUser),
				ctx.RemoteAddr(), dstHost, dstPort)
			return false
		},
		ReversePortForwardingCallback: func(ctx ssh.Context, bindHost string, bindPort uint32) bool {
			klog.Infof("Refused reverse port forward [%s] user=%q from=%s on %s:%d",
				shortSID(ctxString(ctx, ssh.ContextKeySessionID)), ctxString(ctx, ssh.ContextKeyUser),
				ctx.RemoteAddr(), bindHost, bindPort)
			return false
		},
	}
	persona := sshState.current()
	legacySunSSH := persona != nil && persona.Info().UseLegacySunSSH
	hostKeys, err := loadOrCreateHostKeys(hostKeyPath, legacySunSSH)
	if err != nil {
		return nil, err
	}
	signers := make([]gossh.Signer, 0, len(hostKeys))
	for _, hk := range hostKeys {
		signers = append(signers, hk.Signer)
		log.Printf("Using SSH host key %s (%s %s)", hk.Path, hk.Signer.PublicKey().Type(), gossh.FingerprintSHA256(hk.Signer.PublicKey()))
	}
	sshState.setSigners(signers)
	// Keep only the active RSA key in srv.HostSigners (so gliderlabs/ssh does
	// not generate a random fallback key, while ServerConfigCallback supplies
	// the exact per-persona key set without leaking stale Ed25519/ECDSA keys
	// when rotating to Solaris 11).
	if rsaSigner := rsaSignerFrom(signers); rsaSigner != nil {
		srv.HostSigners = []ssh.Signer{rsaSigner}
	}
	if !*publicKeyAuthFlag {
		srv.PasswordHandler = deck.PasswordHandler
		srv.KeyboardInteractiveHandler = deck.KeyboardInteractiveHandler
	}
	return srv, nil
}

// socketListeners holds the pre-bound sockets systemd passed, by role. Any
// may be nil; web holds the decoy web sockets by port.
type socketListeners struct {
	ssh, telnet, pg net.Listener
	web             map[int]net.Listener
}

// systemdListeners returns pre-bound TCP listeners passed by systemd socket
// activation (LISTEN_PID + LISTEN_FDS, starting at fd 3) so the process can
// serve privileged ports (22, and optionally 23, 80, and 443) with zero Linux
// capabilities. Web sockets are matched to webPorts by port number.
func systemdListeners(sshPort, telnetPort, pgPort int, webPorts []int) (sl socketListeners, err error) {
	pidStr := os.Getenv("LISTEN_PID")
	fdsStr := os.Getenv("LISTEN_FDS")
	fdNamesStr := os.Getenv("LISTEN_FDNAMES")
	if pidStr == "" || fdsStr == "" {
		return sl, nil
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid != os.Getpid() {
		return sl, nil //nolint:nilerr // invalid LISTEN_PID disables socket activation
	}
	nfds, err := strconv.Atoi(fdsStr)
	if err != nil || nfds < 1 {
		return sl, nil //nolint:nilerr // invalid LISTEN_FDS disables socket activation
	}
	_ = os.Unsetenv("LISTEN_PID")     //nolint:errcheck // best-effort cleanup
	_ = os.Unsetenv("LISTEN_FDS")     //nolint:errcheck // best-effort cleanup
	_ = os.Unsetenv("LISTEN_FDNAMES") //nolint:errcheck // best-effort cleanup

	var fdNames []string
	if fdNamesStr != "" {
		fdNames = strings.Split(fdNamesStr, ":")
	}

	type namedLn struct {
		ln   net.Listener
		name string
		port int
	}
	lns := make([]namedLn, 0, nfds)
	for i := range nfds {
		name := ""
		if i < len(fdNames) {
			name = strings.ToLower(strings.TrimSpace(fdNames[i]))
		}
		f := os.NewFile(uintptr(3+i), fmt.Sprintf("systemd-fd-%d", 3+i))
		if f == nil {
			for _, item := range lns {
				_ = item.ln.Close() //nolint:errcheck // cleanup on error
			}
			return sl, fmt.Errorf("systemd socket fd %d unavailable", 3+i)
		}
		ln, lnErr := net.FileListener(f)
		_ = f.Close() //nolint:errcheck // FileListener dups the underlying fd
		if lnErr != nil {
			for _, item := range lns {
				_ = item.ln.Close() //nolint:errcheck // cleanup on error
			}
			return sl, fmt.Errorf("systemd socket fd %d: %w", 3+i, lnErr)
		}
		port := 0
		if ta, ok := ln.Addr().(*net.TCPAddr); ok {
			port = ta.Port
		}
		lns = append(lns, namedLn{ln: ln, name: name, port: port})
	}

	// Prefer explicit LISTEN_FDNAMES, then port match, then declaration order;
	// only ssh and telnet take a socket by order alone. PostgreSQL goes by name
	// (pgsql) or port, web sockets by port.
	type role struct {
		ln   *net.Listener
		name string
		port int
	}
	roles := []role{
		{&sl.ssh, "ssh", sshPort},
		{&sl.telnet, "telnet", telnetPort},
		{&sl.pg, "pgsql", pgPort},
	}
	used := make([]bool, len(lns))
	claim := func(rs []role, match func(namedLn, role) bool) {
		for _, r := range rs {
			for i, item := range lns {
				if *r.ln == nil && !used[i] && match(item, r) {
					*r.ln, used[i] = item.ln, true
				}
			}
		}
	}
	claim(roles, func(item namedLn, r role) bool { return item.name == r.name })
	claim(roles, func(item namedLn, r role) bool { return r.port > 0 && item.port == r.port })
	for i, item := range lns {
		if !used[i] && item.port > 0 && slices.Contains(webPorts, item.port) && sl.web[item.port] == nil {
			if sl.web == nil {
				sl.web = map[int]net.Listener{}
			}
			sl.web[item.port], used[i] = item.ln, true
		}
	}
	claim(roles[:2], func(namedLn, role) bool { return true })
	for i, item := range lns {
		if !used[i] {
			_ = item.ln.Close() //nolint:errcheck // close unused extra socket
		}
	}
	return sl, nil
}

// resolveHostKeyPath picks the persistent SSH host key path so server restarts
// never trigger "REMOTE HOST IDENTIFICATION HAS CHANGED" warnings.
func resolveHostKeyPath(explicit, cacheDir, dbPath string) (string, error) {
	if explicit != "" {
		return expandHome(explicit), nil
	}
	if cacheDir != "" {
		return filepath.Join(expandHome(cacheDir), "ssh_host_rsa_key"), nil
	}
	if dir, err := baseimage.DefaultCacheDir(); err == nil {
		return filepath.Join(dir, "ssh_host_rsa_key"), nil
	}
	if dbPath != "" {
		return filepath.Join(filepath.Dir(dbPath), "ssh_host_rsa_key"), nil
	}
	return "", errors.New("cannot determine default SSH host key path; pass --host-key")
}

func resolveBaseMountsForDist(ctx context.Context, dist, explicitBase string, prepareOnly bool) (string, error) {
	spec := baseimage.ForDist(dist)
	if spec == nil {
		if prepareOnly {
			return "", fmt.Errorf("--prepare-only is not supported for --dist=%q (no base ISO configured)", dist)
		}
		return explicitBase, nil
	}
	// Fast path: explicit existing base.mounts when not explicitly preparing.
	if explicitBase != "" && !prepareOnly {
		if info, err := os.Stat(explicitBase); err == nil && !info.IsDir() {
			return explicitBase, nil
		}
	}
	var outDir string
	if explicitBase != "" {
		outDir = filepath.Dir(explicitBase)
	}
	var isoPath, isoURL string
	if canonicalPersona(*distroFlag) == dist {
		isoPath = *isoPathFlag
		isoURL = *isoURLFlag
	}
	return baseimage.Ensure(ctx, spec, baseimage.Options{
		CacheDir: *cacheDirFlag,
		OutDir:   outDir,
		ISOPath:  isoPath,
		ISOURL:   isoURL,
	})
}

func buildLLMClient() (*llm.Client, error) {
	baseURL := strings.TrimSpace(*llmURLFlag)
	if baseURL == "" {
		log.Print("LLM fallback disabled (--llm-url is empty)")
		return nil, nil //nolint:nilnil // nil client intentionally disables LLM fallback
	}

	var key string
	var err error
	if *llmKeyFileFlag != "" {
		key, err = readToken(expandHome(*llmKeyFileFlag), "")
		if err != nil {
			return nil, err
		}
	} else {
		key = readOptionalLLMKey()
	}

	if key == "" && baseURL == llm.DefaultURL {
		log.Print("LLM fallback disabled (no key found in ~/.tok/llm, LLM_API_KEY, or GEMINI_API_KEY)")
		return nil, nil //nolint:nilnil // nil client intentionally disables LLM fallback
	}
	fallbackURL := ""
	if baseURL == llm.DefaultURL {
		fallbackURL = llm.DefaultFallbackURL
	} else if primary, secondary, ok := strings.Cut(baseURL, ","); ok {
		baseURL = strings.TrimSpace(primary)
		fallbackURL = strings.TrimSpace(secondary)
	}
	if fallbackURL != "" {
		log.Printf("LLM fallback enabled -> %s (hedge after %s -> %s, model=%s)", baseURL, llm.DefaultHedgeAfter, fallbackURL, *llmModelFlag)
	} else {
		log.Printf("LLM fallback enabled -> %s (model=%s)", baseURL, *llmModelFlag)
	}
	return &llm.Client{
		HTTP:        &http.Client{Timeout: 130 * time.Second},
		URL:         baseURL,
		FallbackURL: fallbackURL,
		HedgeAfter:  llm.DefaultHedgeAfter,
		Model:       *llmModelFlag,
		Key:         key,
	}, nil
}

func readOptionalLLMKey() string {
	for _, envName := range []string{"LLM_API_KEY", "GEMINI_API_KEY"} {
		if val := strings.TrimSpace(os.Getenv(envName)); val != "" {
			return val
		}
	}
	return readOptionalTokenFile("~/.tok/llm")
}

func readOptionalTokenFile(rawPath string) string {
	p := expandHome(rawPath)
	if p == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, tok, ok := strings.Cut(line, "="); ok {
			return strings.TrimSpace(tok)
		}
		return line
	}
	return ""
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return p
		}
		if p == "~" {
			return home
		}
		return filepath.Join(home, p[2:])
	}
	return p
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

func buildNotifier(ctx context.Context) (*notify.Notifier, error) {
	topic := strings.TrimSpace(*ntfyTopicFlag)
	if topic == "" {
		return nil, nil //nolint:nilnil // empty --ntfy-topic disables notifications
	}
	token, err := readToken(*ntfyTokenFlag, "NTFY_TOKEN")
	if err != nil {
		return nil, err
	}
	n, err := notify.New(topic, token, 256)
	if err != nil {
		return nil, fmt.Errorf("configure ntfy: %w", err)
	}
	n.Start(ctx)
	log.Printf("ntfy notifications enabled -> %s", n.URL())
	return n, nil
}

func systemHostname() string {
	host, err := os.Hostname()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(host)
}

func hashHostID(sysHost string) string {
	host := strings.TrimSpace(sysHost)
	if host == "" {
		return "unknown"
	}
	sum := sha256.Sum256([]byte("confusshion-host:" + host))
	return hex.EncodeToString(sum[:])[:12]
}

func formatNotifyHost(sysHost, innerHost string) string {
	sysHost = strings.TrimSpace(sysHost)
	innerHost = strings.TrimSpace(innerHost)
	switch {
	case sysHost != "" && innerHost != "" && sysHost != innerHost:
		return sysHost + "/" + innerHost
	case innerHost != "":
		return innerHost
	default:
		return sysHost
	}
}

func notifyVerdict(n *notify.Notifier, host string, digest []byte, verdict *atomdrift.Verdict) {
	if n == nil || verdict == nil || !verdict.NewToAtomdrift {
		return
	}
	hexHash := hex.EncodeToString(digest)
	shaURL := "https://sha256.is/" + hexHash
	name := cmp.Or(verdict.Filename, verdict.PURL)
	if name == "" && verdict.Path != "" {
		name = path.Base(verdict.Path)
	}
	if name == "" || name == "." || name == "/" {
		name = hexHash[:min(12, len(hexHash))]
	}
	outcome := verdict.Outcome()
	prio := "low"
	tags := "package"
	switch {
	case verdict.Severity == "hostile" || verdict.Label == "bad":
		prio = "high"
		tags = "rotating_light"
	case verdict.IsNotable():
		prio = "default"
		tags = "rotating_light"
	case verdict.Status == "unavailable":
		prio = "default"
	default:
	}

	var body strings.Builder
	if verdict.Path != "" {
		fmt.Fprintf(&body, "%s (%d B)\n", verdict.Path, verdict.Size)
	}
	if verdict.URL != "" {
		fmt.Fprintf(&body, "from: %s\n", verdict.URL)
	}
	reason := verdict.ReasonText()
	if reason != "" {
		fmt.Fprintf(&body, "%s: %s", outcome, reason)
	} else {
		body.WriteString(outcome)
	}
	if findings := verdict.FormatFindings(); findings != "" && findings != reason {
		fmt.Fprintf(&body, "\n%s", findings)
	}
	fmt.Fprintf(&body, "\n%s", shaURL)
	n.Send(notify.Message{
		Title:    fmt.Sprintf("[%s] %s: %s", host, outcome, name),
		Body:     body.String(),
		Click:    shaURL,
		Priority: prio,
		Tags:     tags,
	})
}
