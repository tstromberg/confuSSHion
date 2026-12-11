package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"math/big"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/store"
	gossh "golang.org/x/crypto/ssh"
)

const (
	rotatedAtSyncKey      = "rotated_at"
	configuredDistSyncKey = "configured_dist"
)

// allPersonas lists every supported OS personality eligible for random selection
// and automatic rotation.
var allPersonas = []string{
	"macos", "rhapsody", "nextstep", "irix",
	"solaris11",
	"debian-amd64",
	"debian-riscv",
	"ubuntu-amd64",
	"endeavouros",
	"nixos",
	"fedora",
	"openeuler-loongarch",
	"opensuse-leap",
	"almalinux-ua",
	"astra-linux",
	"redstar",
	"openwrt",
	"windows11",
	"windows-xp",
	"windows-server-2022",
	"windows-server-2025",
	"windows-311",
	"windows-95",
	"windows-nt-351",
	"windows-nt-40",
	"freebsd-amd64",
	"freebsd-arm64",
	"openbsd-arm64",
	"netbsd-vax",
	"haiku",
	"aix",
	"plan9",
	"inferno",
	"openvms",
	"ultrix",
	"unicos",
	"zos",
	"os400",
	"multics",
	"unixware",
	"raspios",
	"dragonflybsd",
	"hurd",
	"netlink-gpon",
	"hisilicon-dvr",
	"arcaos",
	"wolfi",
}

// linuxPersonas is the Linux subset of allPersonas. GNU Hurd is omitted.
// make rollout-linux deploys one of the distros that have a deploy target, then
// --persona-pool=linux keeps later rotation inside this list.
var linuxPersonas = []string{
	"debian-amd64",
	"debian-riscv",
	"ubuntu-amd64",
	"endeavouros",
	"nixos",
	"raspios",
	"fedora",
	"openeuler-loongarch",
	"opensuse-leap",
	"almalinux-ua",
	"astra-linux",
	"redstar",
	"openwrt",
	"netlink-gpon",
	"hisilicon-dvr",
	"wolfi",
}

// windowsPersonas is the Windows subset of allPersonas.
// make rollout-windows deploys one of these flavors, then --persona-pool=windows
// keeps later rotation inside this list.
var windowsPersonas = []string{
	"windows11",
	"windows-xp",
	"windows-server-2022",
	"windows-server-2025",
	"windows-311",
	"windows-95",
	"windows-nt-351",
	"windows-nt-40",
}

func personasInPool(pool string) ([]string, error) {
	switch pool {
	case "", "all":
		return allPersonas, nil
	case "linux":
		return linuxPersonas, nil
	case "windows":
		return windowsPersonas, nil
	default:
		return nil, fmt.Errorf("unknown persona pool %q (want all, linux, or windows)", pool)
	}
}

func isLinuxPersona(name string) bool {
	return slices.Contains(linuxPersonas, name)
}

// sshPersonaState holds the active OS persona and host keys for atomic
// per-connection SSH banner, KEX/cipher, and host-key selection in
// ServerConfigCallback, and tracks active client connections so personality
// rotation can disconnect them cleanly.
type sshPersonaState struct {
	conns   map[net.Conn]struct{}
	persona env.Persona
	signers []gossh.Signer
	mu      sync.RWMutex
	connWg  sync.WaitGroup
}

func newSSHPersonaState(initial env.Persona) *sshPersonaState {
	return &sshPersonaState{
		persona: initial,
		conns:   make(map[net.Conn]struct{}),
	}
}

func (s *sshPersonaState) trackConn(conn net.Conn) func() {
	if s == nil || conn == nil {
		return nil
	}
	s.mu.Lock()
	s.conns[conn] = struct{}{}
	s.connWg.Add(1)
	s.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.conns, conn)
			s.mu.Unlock()
			s.connWg.Done()
		})
	}
}

// openConns reports how many SSH and telnet client connections are open.
func (s *sshPersonaState) openConns() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.conns)
}

func (s *sshPersonaState) disconnectAll() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.mu.Unlock()
	for _, c := range active {
		_ = c.Close() //nolint:errcheck // best-effort client disconnect on persona swap
	}
	if len(active) > 0 {
		done := make(chan struct{})
		go func() {
			s.connWg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	return len(active)
}

func (s *sshPersonaState) current() env.Persona {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	p := s.persona
	s.mu.RUnlock()
	return p
}

func (s *sshPersonaState) snapshot() (env.Persona, []gossh.Signer) {
	if s == nil {
		return nil, nil
	}
	s.mu.RLock()
	p := s.persona
	signers := s.signers
	s.mu.RUnlock()
	return p, signers
}

func (s *sshPersonaState) set(p env.Persona, signers []gossh.Signer) {
	if s == nil {
		return
	}
	cp := make([]gossh.Signer, len(signers))
	copy(cp, signers)
	s.mu.Lock()
	s.persona = p
	if len(cp) > 0 {
		s.signers = cp
	}
	s.mu.Unlock()
}

func (s *sshPersonaState) setSigners(signers []gossh.Signer) {
	if s == nil {
		return
	}
	cp := make([]gossh.Signer, len(signers))
	copy(cp, signers)
	s.mu.Lock()
	s.signers = cp
	s.mu.Unlock()
}

func rsaSignerFrom(signers []gossh.Signer) gossh.Signer {
	for _, s := range signers {
		if s.PublicKey().Type() == gossh.KeyAlgoRSA {
			return s
		}
	}
	if len(signers) > 0 {
		return signers[0]
	}
	return nil
}

// canonicalPersona maps CLI aliases to their canonical persona name.
func canonicalPersona(dist string) string {
	switch dist {
	case "macos", "mac", "osx", "darwin":
		return "macos"
	case "rhapsody", "rhapsodyos", "rhapsody-dr2":
		return "rhapsody"
	case "nextstep", "next", "nextstep33":
		return "nextstep"
	case "irix", "irix65", "sgi":
		return "irix"

	case "solaris11", "solaris":
		return "solaris11"
	case "debian-amd64", "debian", "debian14", "debian-forky", "debian-x86_64", "gandalf":
		return "debian-amd64"
	case "debian-riscv", "debian-riscv64", "debianriscv":
		return "debian-riscv"
	case "ubuntu-amd64", "ubuntu-gpu", "ubuntu":
		return "ubuntu-amd64"
	case "endeavouros", "endeavour", "eos", "galadriel", "arch", "archlinux":
		return "endeavouros"
	case "nixos", "nix", "minas-tirith", "minastirith":
		return "nixos"
	case "fedora", "fedora-amd64", "fedora42":
		return "fedora"
	case "openeuler-loongarch", "openeuler", "openeuler-loongarch64", "openeuler-loong64", "loongson", "loongarch", "loongarch64", "euler":
		return "openeuler-loongarch"
	case "opensuse-leap", "opensuse", "suse", "sles", "leap", "leap15":
		return "opensuse-leap"
	case "almalinux-ua", "almalinux", "alma", "alma9", "ukraine", "ua":
		return "almalinux-ua"
	case "astra-linux", "astra", "astralinux", "smolensk", "russia", "ru":
		return "astra-linux"
	case "redstar", "redstar3", "redstar-os", "dprk", "nk", "kaesong", "pyongyang":
		return "redstar"
	case "openwrt", "openwrt-mipsel", "openwrt-mips":
		return "openwrt"
	case "windows11", "windows", "win11":
		return "windows11"
	case "windows-xp", "winxp", "xp", "windowsxp", "windows-xp-apache":
		return "windows-xp"
	case "windows-server-2022", "win2022", "winserver2022", "ws2022", "server2022":
		return "windows-server-2022"
	case "windows-server-2025", "win2025", "winserver2025", "ws2025", "server2025":
		return "windows-server-2025"
	case "windows-311", "win311", "wfw311", "wfw", "win31", "windows-3.11", "windows311":
		return "windows-311"
	case "windows-95", "win95", "win95osr2", "windows95", "windows-95-osr2":
		return "windows-95"
	case "windows-nt-351", "nt351", "winnt351", "windows-nt351", "nt-351":
		return "windows-nt-351"
	case "windows-nt-40", "nt4", "nt40", "winnt4", "winnt40", "windows-nt4", "windows-nt", "windows-nt-4.0":
		return "windows-nt-40"
	case "freebsd-amd64", "freebsd-x86_64", "freebsd", "freebsd-bilbo":
		return "freebsd-amd64"
	case "freebsd-arm64", "freebsd-smaug":
		return "freebsd-arm64"
	case "openbsd-arm64", "openbsd":
		return "openbsd-arm64"
	case "netbsd-vax", "netbsd", "vax":
		return "netbsd-vax"
	case "haiku", "haiku-x86_64", "haikuos":
		return "haiku"
	case "aix", "aix73":
		return "aix"
	case "plan9", "9front":
		return "plan9"
	case "inferno", "inferno-os", "lucent", "styx":
		return "inferno"
	case "openvms", "vms":
		return "openvms"
	case "ultrix", "ultrix45", "ultrix-mips":
		return "ultrix"
	case "unicos", "cray", "j90", "crayj90":
		return "unicos"
	case "zos", "z/os", "mvs", "os390", "mainframe", "uss":
		return "zos"
	case "os400", "ibmi", "as400", "iseries":
		return "os400"
	case "multics", "mr12", "dps8m":
		return "multics"
	case "unixware", "unixware7", "uw7", "uw714", "sco", "sco-unixware":
		return "unixware"
	case "raspios", "raspbian", "raspberry-pi-os", "raspberrypi", "rpi", "rpi-os", "raspberry":
		return "raspios"
	case "dragonflybsd", "dragonfly", "dfly", "dflybsd", "dragonfly-bsd":
		return "dragonflybsd"
	case "hurd", "hurdos", "gnu-hurd", "gnu":
		return "hurd"
	case "netlink-gpon", "netlink", "gpon":
		return "netlink-gpon"
	case "hisilicon-dvr", "hisilicon", "hilinux", "hi3520d", "dvr":
		return "hisilicon-dvr"
	case "arcaos", "os2", "os/2", "warp", "arcaos5":
		return "arcaos"
	case "wolfi", "wolfi-base", "chainguard":
		return "wolfi"
	default:
		return dist
	}
}

func isValidPersona(name string) bool {
	return slices.Contains(allPersonas, name)
}

func pickRandomPersona(exclude, pool string) (string, error) {
	source, err := personasInPool(pool)
	if err != nil {
		return "", err
	}
	candidates := make([]string, 0, len(source))
	for _, p := range source {
		if p != exclude {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("no personas available in pool %q", pool)
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(candidates))))
	if err != nil {
		return "", fmt.Errorf("select random persona: %w", err)
	}
	return candidates[n.Int64()], nil
}

func readRotatedAt(ctx context.Context, st *store.Store) time.Time {
	if st == nil {
		return time.Time{}
	}
	raw, err := st.GetSyncState(ctx, rotatedAtSyncKey)
	if err != nil || raw == "" {
		return time.Time{}
	}
	sec, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0).UTC()
}

func writeRotatedAt(ctx context.Context, st *store.Store, at time.Time) {
	if st == nil {
		return
	}
	if err := st.SetSyncState(ctx, rotatedAtSyncKey, strconv.FormatInt(at.UTC().Unix(), 10)); err != nil {
		log.Printf("persist rotated_at: %v", err)
	}
}

func writeConfiguredDist(ctx context.Context, st *store.Store, dist string) {
	if st == nil || dist == "" {
		return
	}
	if err := st.SetSyncState(ctx, configuredDistSyncKey, dist); err != nil {
		log.Printf("persist configured_dist: %v", err)
	}
}

// resolveStartupPersona chooses the persona to boot with, honoring persisted
// active_persona + rotated_at across reboots and triggering an immediate swap
// if rotateInterval elapsed while the host was stopped or if the operator
// explicitly deployed a different non-random --dist.
func resolveStartupPersona(
	ctx context.Context,
	st *store.Store,
	requestedDist string,
	pool string,
	rotateInterval time.Duration,
	now time.Time,
) (dist string, rotatedAt time.Time, err error) {
	if _, err = personasInPool(pool); err != nil {
		return "", time.Time{}, err
	}
	var prev, prevConfigured string
	if st != nil {
		prev, _ = st.GetSyncState(ctx, "active_persona") //nolint:errcheck // best-effort startup lookup
		prev = canonicalPersona(prev)
		prevConfigured, _ = st.GetSyncState(ctx, configuredDistSyncKey) //nolint:errcheck // best-effort startup lookup
		if prevConfigured != "" && prevConfigured != "random" {
			prevConfigured = canonicalPersona(prevConfigured)
		}
		rotatedAt = readRotatedAt(ctx, st)
	}

	req := requestedDist
	isRandom := req == "" || req == "random"
	if !isRandom {
		req = canonicalPersona(req)
	}

	// If the operator explicitly changed --dist to a different concrete persona
	// (e.g. `make deploy-plan9` or `make deploy-random`), honor it immediately
	// rather than staying pinned to the previously persisted persona.
	effectiveConfigured := prevConfigured
	if effectiveConfigured == "" {
		effectiveConfigured = prev
	}
	if !isRandom && effectiveConfigured != "" && effectiveConfigured != "random" && req != effectiveConfigured {
		log.Printf("Configured persona changed (%s -> %s); switching immediately", effectiveConfigured, req)
		return req, time.Time{}, nil
	}

	// If rotation is enabled (or --dist=random) and we have a previously
	// persisted persona, preserve it across reboots until rotateInterval elapses.
	if prev != "" && isValidPersona(prev) && (rotateInterval > 0 || isRandom) {
		if rotateInterval > 0 && !rotatedAt.IsZero() && now.Sub(rotatedAt) >= rotateInterval {
			next, pickErr := pickRandomPersona(prev, pool)
			if pickErr != nil {
				return "", time.Time{}, pickErr
			}
			log.Printf("Rotation interval (%s) elapsed while stopped; rotating %s -> %s", rotateInterval, prev, next)
			return next, time.Time{}, nil
		}
		if rotatedAt.IsZero() {
			rotatedAt = now
		}
		return prev, rotatedAt, nil
	}

	if isRandom {
		chosen, pickErr := pickRandomPersona("", pool)
		if pickErr != nil {
			return "", time.Time{}, pickErr
		}
		return chosen, time.Time{}, nil
	}
	return req, rotatedAt, nil
}

// personaHostKeyPath returns a per-persona host key directory path when
// rotation is active so each OS has its own distinct Ed25519/ECDSA/RSA/DSA
// SSH fingerprints while remaining stable across reboots for that same OS.
func personaHostKeyPath(basePath, personaName string, perPersona bool) string {
	if !perPersona || personaName == "" {
		return basePath
	}
	return filepath.Join(filepath.Dir(basePath), "keys", personaName, "ssh_host_rsa_key")
}

type personaLoaderFunc func(ctx context.Context, dist string) (env.Persona, func() error, error)

type personaRotator struct {
	rotatedAt    time.Time
	st           *store.Store
	deck         *holodeck.Holodeck
	srv          *ssh.Server
	sshState     *sshPersonaState
	telnetSrv    *telnetServer
	webDecoy     *webDecoy
	shipper      *ingest.Shipper
	loader       personaLoaderFunc
	now          func() time.Time
	closeCurrent func() error
	baseKeyPath  string
	current      string
	pool         string
	interval     time.Duration
	closersMu    sync.Mutex
}

func (r *personaRotator) swapCloser(next func() error) func() error {
	r.closersMu.Lock()
	prev := r.closeCurrent
	r.closeCurrent = next
	r.closersMu.Unlock()
	return prev
}

func (r *personaRotator) closeAll() {
	if prev := r.swapCloser(nil); prev != nil {
		if err := prev(); err != nil {
			log.Printf("close base images: %v", err)
		}
	}
}

func (r *personaRotator) run(ctx context.Context) {
	if r.interval <= 0 {
		return
	}
	if r.now == nil {
		r.now = func() time.Time { return time.Now().UTC() }
	}
	retryDelay := min(r.interval, 15*time.Minute)

	for {
		wait := time.Until(r.rotatedAt.Add(r.interval))
		if r.now != nil {
			wait = r.rotatedAt.Add(r.interval).Sub(r.now())
		}
		if wait < 0 {
			wait = 0
		}
		poolName := r.pool
		if poolName == "" {
			poolName = "all"
		}
		log.Printf("Native personality rotation active (current=%s, interval=%s, pool=%s, next in %s)",
			r.current, r.interval, poolName, wait.Round(time.Second))

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		if err := r.rotateOnce(ctx); err != nil {
			log.Printf("Personality rotation failed (keeping %s, retrying in %s): %v", r.current, retryDelay, err)
			retryTimer := time.NewTimer(retryDelay)
			select {
			case <-ctx.Done():
				retryTimer.Stop()
				return
			case <-retryTimer.C:
			}
		}
	}
}

func (r *personaRotator) rotateOnce(ctx context.Context) error {
	nextDist, err := pickRandomPersona(r.current, r.pool)
	if err != nil {
		return err
	}
	log.Printf("Preparing next OS personality for rotation: %s -> %s", r.current, nextDist)
	nextPersona, closeBase, err := r.loader(ctx, nextDist)
	if err != nil {
		return fmt.Errorf("load %s: %w", nextDist, err)
	}
	if nextPersona == nil {
		return fmt.Errorf("load %s returned nil persona", nextDist)
	}

	info := nextPersona.Info()
	var nextSigners []gossh.Signer
	if r.baseKeyPath != "" && r.srv != nil {
		hkPath := personaHostKeyPath(r.baseKeyPath, info.Name, true)
		hostKeys, keyErr := loadOrCreateHostKeys(hkPath, useLegacyHostKeys(info))
		if keyErr != nil {
			if closeBase != nil {
				_ = closeBase() //nolint:errcheck // best-effort cleanup on failed swap
			}
			return fmt.Errorf("load host keys for %s: %w", nextDist, keyErr)
		}
		nextSigners = make([]gossh.Signer, 0, len(hostKeys))
		for _, hk := range hostKeys {
			nextSigners = append(nextSigners, hk.Signer)
			log.Printf("Rotated SSH host key %s (%s %s)",
				hk.Path, hk.Signer.PublicKey().Type(), gossh.FingerprintSHA256(hk.Signer.PublicKey()))
		}
	}

	now := time.Now().UTC()
	if r.now != nil {
		now = r.now()
	}

	// Detach SQLite write callbacks from in-flight overlays BEFORE clearing
	// persisted overlays so a dying session cannot write old-OS files back.
	if r.deck != nil {
		r.deck.DetachOverlays()
	}

	var cleared int64
	if r.st != nil {
		_, cleared, err = r.st.SyncPersonaState(ctx, info.Name)
		if err != nil {
			log.Printf("sync persona state on rotation to %s: %v", info.Name, err)
		}
		writeRotatedAt(ctx, r.st, now)
	}

	r.sshState.set(nextPersona, nextSigners)
	if r.srv != nil {
		if rsaSigner := rsaSignerFrom(nextSigners); rsaSigner != nil {
			r.srv.AddHostKey(rsaSigner)
		}
	}
	if r.deck != nil {
		r.deck.SetEnv(nextPersona)
	}
	if r.telnetSrv != nil {
		if syncErr := r.telnetSrv.syncPersona(ctx, nextPersona); syncErr != nil {
			log.Printf("sync telnet listener on rotation to %s: %v", info.Name, syncErr)
		}
	}
	if r.webDecoy != nil {
		r.webDecoy.syncPersona(ctx, nextPersona)
	}
	if r.shipper != nil {
		r.shipper.SetPersona(info.Name, info.Hostname, info.OSDisplayName, info.Arch, r.telnetSrv.activePort(nextPersona))
	}
	disconnected := r.sshState.disconnectAll()
	if r.deck != nil {
		r.deck.WaitSessions(2 * time.Second)
	}
	if prevClose := r.swapCloser(closeBase); prevClose != nil {
		if closeErr := prevClose(); closeErr != nil {
			log.Printf("close previous base images: %v", closeErr)
		}
	}

	prev := r.current
	r.current = info.Name
	r.rotatedAt = now
	log.Printf("Rotated OS personality: %s -> %s (%s); disconnected %d clients; cleared %d persisted overlays; next rotation in %s",
		prev, info.Name, info.OSDisplayName, disconnected, cleared, r.interval)
	return nil
}
