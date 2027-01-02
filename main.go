// Package main starts the SSH honeypot.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/auth"
	"github.com/tstromberg/confuSSHion/pkg/baseimage"
	"github.com/tstromberg/confuSSHion/pkg/canary"
	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/aix73"
	"github.com/tstromberg/confuSSHion/pkg/env/almalinux"
	"github.com/tstromberg/confuSSHion/pkg/env/arcaos"
	"github.com/tstromberg/confuSSHion/pkg/env/astralinux"
	"github.com/tstromberg/confuSSHion/pkg/env/debianamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/dragonflybsd"
	"github.com/tstromberg/confuSSHion/pkg/env/endeavouros"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/haiku"
	"github.com/tstromberg/confuSSHion/pkg/env/hisilicon"
	"github.com/tstromberg/confuSSHion/pkg/env/hurd"
	"github.com/tstromberg/confuSSHion/pkg/env/inferno"
	"github.com/tstromberg/confuSSHion/pkg/env/irix"
	"github.com/tstromberg/confuSSHion/pkg/env/macos"
	"github.com/tstromberg/confuSSHion/pkg/env/multics"
	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
	"github.com/tstromberg/confuSSHion/pkg/env/netlinkgpon"
	"github.com/tstromberg/confuSSHion/pkg/env/nextstep"
	"github.com/tstromberg/confuSSHion/pkg/env/nixos"
	"github.com/tstromberg/confuSSHion/pkg/env/openbsdarm64"
	"github.com/tstromberg/confuSSHion/pkg/env/openeuler"
	"github.com/tstromberg/confuSSHion/pkg/env/opensuse"
	"github.com/tstromberg/confuSSHion/pkg/env/openvms"
	"github.com/tstromberg/confuSSHion/pkg/env/openwrt"
	"github.com/tstromberg/confuSSHion/pkg/env/os400"
	"github.com/tstromberg/confuSSHion/pkg/env/plan9"
	"github.com/tstromberg/confuSSHion/pkg/env/raspios"
	"github.com/tstromberg/confuSSHion/pkg/env/redstar"
	"github.com/tstromberg/confuSSHion/pkg/env/rhapsody"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/ultrix"
	"github.com/tstromberg/confuSSHion/pkg/env/unicos"
	"github.com/tstromberg/confuSSHion/pkg/env/unixware"
	"github.com/tstromberg/confuSSHion/pkg/env/windows11"
	"github.com/tstromberg/confuSSHion/pkg/env/wolfi"
	"github.com/tstromberg/confuSSHion/pkg/env/zos"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/kubeapi"
	"github.com/tstromberg/confuSSHion/pkg/llm"
	"github.com/tstromberg/confuSSHion/pkg/mount"
	"github.com/tstromberg/confuSSHion/pkg/personality"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/ui"
	"github.com/tstromberg/confuSSHion/pkg/urlhaus"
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
		"Target distribution ("+strings.Join(allPersonas, ", ")+", or random)",
	)
	rotateFlag = flag.Duration(
		"rotate",
		0,
		"Automatically rotate to a random OS personality on this interval, e.g. 80h (persisted across reboots; 0 disables)",
	)
	personaPoolFlag = flag.String(
		"persona-pool",
		"",
		"Limit automatic rotation to a persona subset (all, linux, or windows; empty is all)",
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
	atomdriftTokenFlag  = flag.String(
		"atomdrift-token-file",
		"",
		"Atomdrift Beamline bearer token file (defaults to ~/.tok/beamline-con or ATOMDRIFT_TOKEN)",
	)
	_               = flag.String("ntfy-topic", "", "Deprecated: scanned-file ntfy.sh alerts are disabled (accepted for compatibility)")
	_               = flag.String("ntfy-token-file", "", "Deprecated: scanned-file ntfy.sh alerts are disabled (accepted for compatibility)")
	masterURLFlag   = flag.String("master-url", ingest.DefaultURL, "Master showcase server base URL (empty disables)")
	masterTokenFlag = flag.String("master-token-file", "", "Master ingest bearer token file (defaults to ~/.tok/bots or MASTER_TOKEN)")
	sensorNameFlag  = flag.String("sensor-name", "", "Host identifier reported to master (defaults to SHA-256 hash of local hostname)")
	publicHostFlag  = flag.String(
		"public-host",
		"",
		"Public hostname or IP reported in master checkins (empty lets master infer from request IP)",
	)
	httpHostFlag          = flag.String("http-host", "127.0.0.1", "Host address for the web UI")
	httpPortFlag          = flag.Int("http-port", 18080, "Port for the web UI (0 to disable)")
	webListenFlag         = flag.String("web-listen", "", "Address to bind for the HTTP decoy honeypot (empty binds all interfaces)")
	webPortFlag           = flag.Int("web-port", 0, "Port serving the persona's port 80 web decoy, e.g. 80 or 8081 (0 to disable)")
	pgPortFlag            = flag.Int("pg-port", 0, "Port serving the persona's PostgreSQL decoy (its port 5432), e.g. 5432 (0 disables)")
	redisPortFlag         = flag.Int("redis-port", 0, "Port serving the persona's Redis decoy (its port 6379), e.g. 6379 (0 disables)")
	styxPortFlag          = flag.Int("styx-port", 0, "Port serving the persona's Styx (9P2000) export (its port 6666), e.g. 6666 (0 disables)")
	webTLSPortFlag        = flag.Int("web-tls-port", 0, "Port serving the persona's port 443 web decoy, e.g. 443 (0 to disable)")
	webPortsFlag          = flag.String("web-ports", "", "More web decoy ports, comma-separated, each PORT or LISTEN:PERSONA, e.g. 3000,8000,8080")
	webDeviceFixturesFlag = flag.Bool("web-device-fixtures", false, "Expose captive GPON and PTZ fixtures on shared web decoy listeners")
	canaryDirFlag         = flag.String("canary-dir", "", "Directory with canary token files (defaults to CONFUSSHION_CANARY_DIR or ~/.canaries)")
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

	sysHost := systemHostname()
	sshState := newSSHPersonaState(persona)
	displayHost := currentDisplayHost(sshState)

	shipper, err := buildShipper(st, persona, activePersona, hashHostID(sysHost), displayHost)
	if err != nil {
		return err
	}
	if shipper != nil {
		defer shipper.Close()
	}

	uploader, err := buildUploader(ctx, st, shipper)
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

	// outbound makes the connections intruders' programs and Redis
	// replication ask for, to public addresses only.
	outbound := fetch.New(vfs.MaxBytes, time.Minute)
	// Atomdrift fetches public artifacts, such as pulled images, itself.
	onPackage := func(purl string) { uploader.EnqueuePURL(purl) }
	deck := holodeck.New(holodeck.Config{
		LLM:             llmClient,
		Store:           st,
		Env:             persona,
		Auth:            authenticator,
		AuthBehavior:    resolvedAuth,
		RequirePubKey:   *publicKeyAuthFlag,
		AuthRejectFirst: *authRejectFirstFlag,
		AuthDelay:       true,
		OnSample:        sampleHook(uploader),
		OnPackage:       onPackage,
		Net:             outbound,
		OnSessionEnd:    sessionEndHook(shipper),
		OnRequest:       requestHook(shipper),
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
	certDir := filepath.Dir(baseKeyPath)
	keyCluster(persona, certDir)
	srv, err := buildSSHServerWithState(deck, sshState, personaHostKeyPath(baseKeyPath, activePersona, *rotateFlag > 0))
	if err != nil {
		return err
	}

	webPorts, err := parseWebPorts(*webPortFlag, *webTLSPortFlag, *webPortsFlag)
	if err != nil {
		return err
	}
	sockets, err := systemdListeners(*portFlag, *telnetPortFlag, *pgPortFlag, *redisPortFlag, *styxPortFlag, slices.Collect(maps.Keys(webPorts)))
	if err != nil {
		return fmt.Errorf("systemd socket activation: %w", err)
	}
	sshLn := sockets.ssh

	telnetSrv, err := startTelnetServer(ctx, deck, sshState, persona, sockets.telnet)
	if err != nil {
		return err
	}
	if telnetSrv != nil {
		defer telnetSrv.close()
	}

	if shipper != nil {
		sshPort := *portFlag
		if sshLn != nil {
			if ta, ok := sshLn.Addr().(*net.TCPAddr); ok && ta.Port > 0 {
				sshPort = ta.Port
			}
		}
		shipper.SetEndpoints(strings.TrimSpace(*publicHostFlag), sshPort, telnetSrv.activePort(persona))
		// The shipper outlives ctx so that its Close can upload the sessions
		// shutdown ends after canceling ctx.
		shipper.Start(context.WithoutCancel(ctx))
	}

	rotator := &personaRotator{
		st:          st,
		deck:        deck,
		srv:         srv,
		sshState:    sshState,
		telnetSrv:   telnetSrv,
		shipper:     shipper,
		baseKeyPath: baseKeyPath,
		current:     activePersona,
		pool:        *personaPoolFlag,
		rotatedAt:   rotatedAt,
		interval:    *rotateFlag,
		loader: func(ctx context.Context, dist string) (env.Persona, func() error, error) {
			p, closeBase, err := loadRotationPersona(ctx, dist)
			if err == nil {
				keyCluster(p, certDir)
			}
			return p, closeBase, err
		},
	}
	rotator.swapCloser(closeBase)
	defer rotator.closeAll()

	webDecoy := startWebDecoy(ctx, deck, onPackage, *webListenFlag, webPorts, sockets.web, certDir, *webDeviceFixturesFlag)
	defer webDecoy.close()
	rotator.webDecoy = webDecoy
	startPGDecoy(ctx, deck, *webListenFlag, *pgPortFlag, sockets.pg, personaTLSConfig(deck, certDir))
	startRedisDecoy(ctx, deck, outbound, *webListenFlag, *redisPortFlag, sockets.redis)
	startStyxDecoy(ctx, deck, *webListenFlag, *styxPortFlag, sockets.styx)

	if *rotateFlag > 0 {
		go rotator.run(ctx)
	}

	stopping, stopSignals := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stopSignals()
	select {
	case err := <-serveSSH(srv, sshLn, activePersona):
		return err
	case <-stopping.Done():
	}
	stopSignals() // a second signal stops the process at once
	shutdown(cancel, srv, telnetSrv, sshState, deck, drainTimeout)
	return nil
}

// serveSSH serves SSH in the background, on the systemd socket ln if there
// is one, and reports the error that ends serving.
func serveSSH(srv *ssh.Server, ln net.Listener, persona string) <-chan error {
	served := make(chan error, 1)
	go func() {
		if ln != nil {
			log.Printf("Listening on %s (systemd socket activation) as %s honeypot...", ln.Addr(), persona)
			served <- srv.Serve(ln)
			return
		}
		log.Printf("Listening on %s as %s honeypot...", srv.Addr, persona)
		served <- srv.ListenAndServe()
	}()
	return served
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
	// A crash or kill leaves sessions open, and open sessions never upload.
	if ended, err := st.EndOpenSessions(ctx); err != nil {
		log.Printf("end sessions left open: %v", err)
	} else if ended > 0 {
		log.Printf("Ended %d sessions left open by an unclean exit", ended)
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

func requestHook(shipper *ingest.Shipper) func() {
	return func() {
		if shipper != nil {
			shipper.Trigger()
		}
	}
}

func netAddrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

// clusterRenewal is how long a cluster keeps its keys. Certificates last a
// year, and k3s renews them before that.
const clusterRenewal = 250 * 24 * time.Hour

// keyCluster gives the Kubernetes cluster that p runs, if it does, the age
// and keys it had before. They follow from a secret and the time k3s was
// installed, kept in dir for each host. It is for before p is served.
func keyCluster(p env.Persona, dir string) {
	host, ok := p.(interface{ Kubernetes() *kubeapi.App })
	if !ok {
		return
	}
	cluster := host.Kubernetes()
	file := filepath.Join(dir, "k3s_"+filepath.Base(cluster.Hostname))
	var installed time.Time
	saved, err := os.ReadFile(file)
	if err == nil && len(saved) == kubeapi.SecretSize+8 {
		installed = time.Unix(int64(binary.BigEndian.Uint64(saved[kubeapi.SecretSize:])), 0).UTC() //nolint:gosec // written below
	}
	if age := time.Since(installed); age < 0 || age > clusterRenewal {
		installed = cluster.Installed
		saved = make([]byte, kubeapi.SecretSize, kubeapi.SecretSize+8)
		rand.Read(saved) //nolint:errcheck // never fails: it crashes the program instead
		saved = binary.BigEndian.AppendUint64(saved, uint64(installed.Unix()))
		if err := writeHostKeyFile(file, saved); err != nil {
			klog.Warningf("cluster keys will not outlive this process: %v", err)
		}
	}
	if err := cluster.Rekey(saved[:kubeapi.SecretSize], installed); err != nil {
		klog.Errorf("cluster keys: %v", err)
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
	activeDist, rotatedAt, err := resolveStartupPersona(ctx, st, *distroFlag, *personaPoolFlag, *rotateFlag, now)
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

func buildShipper(st *store.Store, persona env.Persona, activePersona, defaultSensor, displayHost string) (*ingest.Shipper, error) {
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
	shipper.SetPersona(activePersona, displayHost, osName, arch, 0)
	log.Printf("Master uploads enabled -> %s (sensor=%s)", baseURL, sensor)
	return shipper, nil
}

func buildUploader(
	ctx context.Context,
	st *store.Store,
	shipper *ingest.Shipper,
) (*atomdrift.Uploader, error) {
	if *atomdriftURLFlag == "" {
		return nil, nil //nolint:nilnil // empty --atomdrift-url disables uploads
	}
	token, err := resolveAtomdriftToken(*atomdriftTokenFlag)
	if err != nil {
		return nil, err
	}
	// Logs the URLs that qualify for URLhaus; it submits nothing.
	reporter := urlhaus.NewReporter(fetch.New(vfs.MaxBytes, 30*time.Second))
	reporter.Start(ctx)
	client := atomdrift.NewClient(*atomdriftURLFlag, token)
	uploader := atomdrift.NewUploader(client, 256, 2, func(digest []byte, verdict *atomdrift.Verdict) {
		if err := st.SetBlobVerdict(ctx, digest, verdict.RawJSON); err != nil {
			klog.Errorf("save atomdrift verdict: %v", err)
		}
		if shipper != nil {
			shipper.SendVerdictAsync(digest, verdict.RawJSON)
		}
		reporter.Enqueue(verdict.URL, digest, verdict.Severity)
	})
	uploader.Start(ctx)
	go backfillPendingBlobs(ctx, st, uploader)
	log.Printf("Atomdrift uploads enabled -> %s", *atomdriftURLFlag)
	return uploader, nil
}

// backfillPendingBlobs re-queues dropped blobs in the local store that never
// received a final Atomdrift verdict (for example after an earlier transient
// failure or restart).
func backfillPendingBlobs(ctx context.Context, st *store.Store, uploader *atomdrift.Uploader) {
	if st == nil || uploader == nil {
		return
	}
	pending, err := st.ListPendingVerdictBlobs(ctx, 16, 128)
	if err != nil {
		klog.Warningf("atomdrift pending backfill list: %v", err)
		return
	}
	queued := 0
	for _, item := range pending {
		if ctx.Err() != nil {
			return
		}
		blob, err := st.GetBlob(ctx, item.SHA256)
		if err != nil || len(blob.Data) == 0 {
			continue
		}
		if uploader.EnqueueSample(item.Path, "", blob.SHA256, blob.Data) {
			queued++
		}
	}
	if queued > 0 {
		log.Printf("Queued %d pending local samples for Atomdrift analysis", queued)
	}
}

func loadSyntheticPersona(dist string, onOutbound func(string, []string)) (env.Persona, error) {
	fetcher := fetch.New(vfs.MaxBytes, time.Minute)
	scpClient := xfer.NewClient(vfs.MaxBytes, 30*time.Second)
	switch dist {
	case "macos", "mac", "osx", "darwin":
		e, err := macos.New(nil, macos.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init macos persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "rhapsody", "rhapsodyos", "rhapsody-dr2":
		e, err := rhapsody.New(nil, rhapsody.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init rhapsody persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "nextstep", "next", "nextstep33":
		e, err := nextstep.New(nil, nextstep.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init nextstep persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "irix", "irix65", "sgi":
		e, err := irix.New(nil, irix.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init irix persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "windows11", "windows", "win11":
		e, err := windows11.New(nil, windows11.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init windows11 persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "windows-xp", "winxp", "xp", "windowsxp", "windows-xp-apache":
		e, err := windows11.NewXP(nil, windows11.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init windows-xp persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "windows-server-2022", "win2022", "winserver2022", "ws2022", "server2022":
		e, err := windows11.NewServer2022(nil, windows11.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init windows-server-2022 persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "windows-server-2025", "win2025", "winserver2025", "ws2025", "server2025":
		e, err := windows11.NewServer2025(nil, windows11.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init windows-server-2025 persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "windows-311", "win311", "wfw311", "wfw", "win31", "windows-3.11", "windows311":
		e, err := windows11.NewWin311(nil, windows11.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init windows-311 persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "windows-95", "win95", "win95osr2", "windows95", "windows-95-osr2":
		e, err := windows11.NewWin95(nil, windows11.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init windows-95 persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "windows-nt-351", "nt351", "winnt351", "windows-nt351", "nt-351":
		e, err := windows11.NewNT351(nil, windows11.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init windows-nt-351 persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "windows-nt-40", "nt4", "nt40", "winnt4", "winnt40", "windows-nt4", "windows-nt", "windows-nt-4.0":
		e, err := windows11.NewNT40(nil, windows11.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init windows-nt-40 persona: %w", err)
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
	case "arcaos", "os2", "os/2", "warp", "arcaos5":
		e, err := arcaos.New(nil, arcaos.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init arcaos persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "unicos", "cray", "j90", "crayj90":
		e, err := unicos.New(nil, unicos.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init unicos persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "zos", "z/os", "mvs", "os390", "mainframe", "uss":
		e, err := zos.New(nil, zos.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init zos persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "os400", "ibmi", "as400", "iseries":
		e, err := os400.New(nil, os400.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init os400 persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "multics", "mr12", "dps8m":
		e, err := multics.New(nil, multics.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init multics persona: %w", err)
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
	case "wolfi", "wolfi-base", "chainguard", "netlink-gpon", "netlink", "gpon", "hisilicon-dvr", "hisilicon", "hilinux", "hi3520d", "dvr":
		p, err := buildTreePersona(canonicalPersona(dist), nil, onOutbound)
		if err != nil {
			return nil, fmt.Errorf("init %s persona: %w", dist, err)
		}
		log.Printf("Loaded %s synthetic persona", p.Info().OSDisplayName)
		return p, nil
	case "astra-linux", "astra", "astralinux", "smolensk", "russia", "ru":
		e, err := astralinux.New(nil, astralinux.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init astra-linux persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "unixware", "unixware7", "uw7", "uw714", "sco", "sco-unixware":
		e, err := unixware.New(nil, unixware.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init unixware persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "dragonflybsd", "dragonfly", "dfly", "dflybsd", "dragonfly-bsd":
		e, err := dragonflybsd.New(nil, dragonflybsd.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init dragonflybsd persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "hurd", "hurdos", "gnu-hurd", "gnu":
		e, err := hurd.New(nil, hurd.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init hurd persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "endeavouros", "endeavour", "eos", "galadriel", "arch", "archlinux":
		e, err := endeavouros.New(nil, endeavouros.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init endeavouros persona: %w", err)
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		log.Printf("Loaded %s synthetic persona", e.Info().OSDisplayName)
		return e, nil
	case "nixos", "nix", "minas-tirith", "minastirith":
		e, err := nixos.New(nil, nixos.Config{Hostname: *hostnameFlag, RoleDescription: *promptFlag})
		if err != nil {
			return nil, fmt.Errorf("init nixos persona: %w", err)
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
	// These personas also accept an operator-supplied image.
	useImage := baseMountsPath != "" && (dist == "netlink-gpon" || dist == "hisilicon-dvr" || dist == "wolfi")
	if !useImage {
		if p, err := loadSyntheticPersona(dist, onOutbound); p != nil || err != nil {
			return p, nil, err
		}
	}
	if baseMountsPath == "" {
		return nil, nil, nil
	}
	tree, err := mount.Load(baseMountsPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load base mounts %q: %w", baseMountsPath, err)
	}
	p, initErr := buildTreePersona(dist, tree.Nodes, onOutbound)
	if initErr != nil {
		return nil, nil, errors.Join(fmt.Errorf("init %s persona: %w", dist, initErr), tree.Close())
	}
	log.Printf("Loaded %s base tree from %s (%d base entries)", p.Info().OSDisplayName, baseMountsPath, len(tree.Nodes))
	return p, tree.Close, nil
}

func buildTreePersona(dist string, nodes map[string]*vfs.Node, onOutbound func(string, []string)) (env.Persona, error) {
	fetcher := fetch.New(vfs.MaxBytes, time.Minute)
	scpClient := xfer.NewClient(vfs.MaxBytes, 30*time.Second)
	host, role := *hostnameFlag, *promptFlag
	switch dist {
	case "netlink-gpon":
		e, err := netlinkgpon.New(nodes, netlinkgpon.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "hisilicon-dvr":
		e, err := hisilicon.New(nodes, hisilicon.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "wolfi":
		e, err := wolfi.New(nodes, wolfi.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "ubuntu-amd64", "ubuntu-gpu", "ubuntu":
		e, err := ubuntuamd64.New(nodes, ubuntuamd64.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "openwrt", "openwrt-mipsel", "openwrt-mips":
		e, err := openwrt.New(nodes, openwrt.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "debian-amd64", "debian", "debian14", "debian-forky", "debian-x86_64", "gandalf":
		e, err := debianamd64.New(nodes, debianamd64.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "debian-riscv", "debian-riscv64", "debianriscv":
		e, err := debianriscv.New(nodes, debianriscv.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "haiku", "haiku-x86_64", "haikuos":
		e, err := haiku.New(nodes, haiku.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "freebsd-amd64", "freebsd-x86_64", "freebsd", "freebsd-bilbo", "freebsd-arm64", "freebsd-smaug":
		reference := "bilbo"
		if dist == "freebsd-arm64" || dist == "freebsd-smaug" {
			reference = "smaug"
		}
		e, err := freebsdamd64.New(nodes, freebsdamd64.Config{Hostname: host, RoleDescription: role, ReferenceHost: reference})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "openbsd-arm64", "openbsd":
		e, err := openbsdarm64.New(nodes, openbsdarm64.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "fedora", "fedora-amd64", "fedora42":
		e, err := fedora.New(nodes, fedora.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "openeuler-loongarch", "openeuler", "openeuler-loongarch64", "openeuler-loong64", "loongson", "loongarch", "loongarch64", "euler":
		e, err := openeuler.New(nodes, openeuler.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "opensuse-leap", "opensuse", "suse", "sles", "leap", "leap15":
		e, err := opensuse.New(nodes, opensuse.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "almalinux-ua", "almalinux", "alma", "alma9", "ukraine", "ua":
		e, err := almalinux.New(nodes, almalinux.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "netbsd-vax", "netbsd", "vax":
		e, err := netbsdvax.New(nodes, netbsdvax.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "plan9", "9front":
		e, err := plan9.New(nodes, plan9.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "inferno", "inferno-os", "lucent", "styx":
		e, err := inferno.New(nodes, inferno.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "redstar", "redstar3", "redstar-os", "dprk", "nk", "kaesong", "pyongyang":
		e, err := redstar.New(nodes, redstar.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	case "raspios", "raspbian", "raspberry-pi-os", "raspberrypi", "rpi", "rpi-os", "raspberry":
		e, err := raspios.New(nodes, raspios.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
	default:
		e, err := solaris11.New(nodes, solaris11.Config{Hostname: host, RoleDescription: role})
		if err != nil {
			return nil, err
		}
		e.Fetcher, e.SCP, e.OnOutbound = fetcher, scpClient, onOutbound
		return e, nil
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
		IdleTimeout: sshIdleTimeout,
		MaxTimeout:  clock.MaxSession,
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
			c := &loggingConn{Conn: conn, ctx: ctx, stats: stats, onClose: sshState.trackConn(conn)}
			ctx.SetValue(clock.HoldKey{}, c.hold)
			return c
		},
		ConnectionFailedCallback: func(conn net.Conn, err error) {
			klog.V(1).Infof("conn failed from=%q local=%q err=%q", conn.RemoteAddr(), conn.LocalAddr(), err)
		},
		ServerConfigCallback: func(ctx ssh.Context) *gossh.ServerConfig {
			cur, signers := sshState.snapshot()
			var info env.Info
			if cur != nil {
				info = cur.Info()
			}
			cfg := personaSSHConfig(ctx, info)
			banner := info.SSHBanner
			if banner != "" {
				cfg.ServerVersion = banner
			} else {
				banner = "SSH-2.0-Go"
			}
			var remoteAddr, localAddr string
			if stats := connStatsFromCtx(ctx); stats != nil && stats.conn != nil {
				remoteAddr = netAddrString(stats.conn.RemoteAddr())
				localAddr = netAddrString(stats.conn.LocalAddr())
			}
			deck.RecordSSHBanner(ctx, remoteAddr, localAddr, banner)
			for _, s := range filterHostKeysForProfile(signers, sshProfileFor(info)) {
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
	legacyKeys := persona != nil && useLegacyHostKeys(persona.Info())
	hostKeys, err := loadOrCreateHostKeys(hostKeyPath, legacyKeys)
	if err != nil {
		return nil, err
	}
	signers := make([]gossh.Signer, 0, len(hostKeys))
	for _, hk := range hostKeys {
		signers = append(signers, hk.Signer)
		log.Printf("Using SSH host key %s (%s %s)", hk.Path, hk.Signer.PublicKey().Type(), gossh.FingerprintSHA256(hk.Signer.PublicKey()))
	}
	sshState.setSigners(signers)
	// Keep a dynamic RSA MultiAlgorithmSigner in srv.HostSigners (so gliderlabs/ssh
	// does not generate a random fallback key, while respecting per-persona RSA
	// algorithm restrictions such as Dropbear 2015.67's ssh-rsa-only policy and
	// tracking persona rotations without leaking stale keys).
	if rsaSigner := rsaSignerFrom(signers); rsaSigner != nil {
		srv.HostSigners = []ssh.Signer{&dynamicRSASigner{state: sshState}}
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
	ssh, telnet, pg, redis, styx net.Listener
	web                          map[int]net.Listener
}

// systemdListeners returns pre-bound TCP listeners passed by systemd socket
// activation (LISTEN_PID + LISTEN_FDS, starting at fd 3) so the process can
// serve privileged ports (22, and optionally 23, 80, and 443) with zero Linux
// capabilities. Web sockets are matched to webPorts by port number.
func systemdListeners(sshPort, telnetPort, pgPort, redisPort, styxPort int, webPorts []int) (sl socketListeners, err error) {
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
	// only ssh and telnet take a socket by order alone. PostgreSQL, Redis, and
	// Styx go by name (pgsql, redis, styx) or port, web sockets by port.
	type role struct {
		ln   *net.Listener
		name string
		port int
	}
	roles := []role{
		{&sl.ssh, "ssh", sshPort},
		{&sl.telnet, "telnet", telnetPort},
		{&sl.pg, "pgsql", pgPort},
		{&sl.redis, "redis", redisPort},
		{&sl.styx, "styx", styxPort},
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

func resolveAtomdriftToken(filePath string) (string, error) {
	token, err := readToken(filePath, "ATOMDRIFT_TOKEN")
	if err != nil {
		return "", err
	}
	if token == "" && filePath == "" {
		token = readOptionalTokenFile("~/.tok/beamline-con")
	}
	return token, nil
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
		if key, tok, ok := strings.Cut(line, "="); ok {
			if tok = strings.TrimSpace(tok); tok != "" && strings.Trim(tok, "=") != "" && strings.TrimSpace(key) != "" {
				return tok
			}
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
		cleaned := filepath.Clean(expandHome(filePath))
		raw, err := os.ReadFile(cleaned)
		if err != nil {
			return "", fmt.Errorf("read token file %q: %w", cleaned, err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return strings.TrimSpace(os.Getenv(envVar)), nil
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
