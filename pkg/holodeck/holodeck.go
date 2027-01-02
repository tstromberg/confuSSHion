// Package holodeck orchestrates SSH honeypot sessions.
//
// When configured with a Solaris 11.2 environment (base filesystem + native
// shell + native commands), commands run deterministically against a per-IP
// persistent VFS overlay with the LLM as a guarded fallback. Other OS
// personalities continue on the LLM-only path.
package holodeck

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/auth"
	"github.com/tstromberg/confuSSHion/pkg/canary"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/livedin"
	"github.com/tstromberg/confuSSHion/pkg/llm"
	"github.com/tstromberg/confuSSHion/pkg/personality"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

const (
	// minSampleBytes is the threshold above which written files are captured as
	// samples (files <= 32 bytes are skipped per plan).
	minSampleBytes = 32

	// llmTimeout bounds each LLM fallback request.
	llmTimeout = 2 * time.Minute

	// llmReserve is the part of a command's deadline, such as an HTTP
	// command's, that an LLM fallback leaves for the rest of the command,
	// and minLLMBudget the least time worth asking the LLM for.
	llmReserve   = 5 * time.Second
	minLLMBudget = 3 * time.Second

	// maxSessionLLMCalls caps LLM fallback calls per session.
	maxSessionLLMCalls = 30

	// maxLLMOutputBytes caps output returned by an LLM fallback call.
	maxLLMOutputBytes = 16 << 10

	// Bounded in-memory map capacities to prevent unbounded RAM growth under
	// high-volume scanning.
	maxCachedOverlays = 1024
	maxAuthRecords    = 4096
	maxIPBudgets      = 4096
	authRecordTTL     = 5 * time.Minute
	ipAuthTTL         = 1 * time.Hour
	maxExecCapture    = 64 << 10
	maxLogPreview     = 160
	maxLogOutput      = 2048
)

var (
	shellPromptRe = regexp.MustCompile(`(\$|>|%|#) *$|.*@.*:.*~/`)
	templates     = template.Must(template.ParseFS(templateFS, "templates/*.tmpl"))

	// locallyCacheable defines commands whose output can be cached per session
	// on the legacy LLM-only path.
	locallyCacheable = map[string]bool{
		"awk": true, "cat": true, "clear": true, "cmp": true, "comm": true,
		"df": true, "diff": true, "du": true, "echo": true, "find": true,
		"grep": true, "head": true, "hostname": true, "htop": true, "id": true,
		"ip": true, "last": true, "less": true, "ls": true, "man": true,
		"netstat": true, "ps": true, "pwd": true, "sed": true, "sort": true,
		"ss": true, "tail": true, "top": true, "uniq": true, "uptime": true,
		"vmstat": true, "w": true, "wc": true, "whoami": true,
	}

	globallyCacheable = map[string]bool{
		"apropos": true, "df": true, "iostat": true, "dig": true, "dmesg": true,
		"traceroute": true, "domainname": true, "ifconfig": true, "ip": true,
		"lsblk": true, "lscpu": true, "lsmod": true, "lspci": true, "man": true,
		"nc": true, "nslookup": true, "route": true, "SHOW": true, "uname": true,
		"whatis": true, "whereis": true,
	}
)

// Response represents the result of a legacy LLM-only command simulation.
type Response struct {
	ShellPrompt string
	Output      []byte
	Logout      bool
}

// AuthBehavior controls how SSH authentication handles first-time remote IPs.
type AuthBehavior string

const (
	// AuthAuto picks one of the concrete auth behaviors at random at startup.
	AuthAuto AuthBehavior = "auto"
	// AuthFirst accepts the first non-empty password attempt per IP.
	AuthFirst AuthBehavior = "first"
	// AuthSecond rejects the first password attempt per IP and accepts on attempt #2.
	AuthSecond AuthBehavior = "second"
	// AuthThird rejects the first two password attempts per IP and accepts on attempt #3.
	AuthThird AuthBehavior = "third"
	// AuthCanary accepts attempt #1 for realistic usernames and rejects unknown
	// usernames on attempt #1 (accepting on retry).
	AuthCanary AuthBehavior = "canary"
	// AuthPubKey accepts the first offered SSH public key per IP (and falls back
	// to accepting the first non-empty password for password-only clients).
	AuthPubKey AuthBehavior = "pubkey"
)

// Config configures a Holodeck server.
type Config struct {
	LLM       *llm.Client
	Store     *store.Store
	Env       env.Persona
	Solaris   *solaris11.Env
	Auth      auth.Authenticator
	OnCommand func(sess *store.Session, cmd string)
	OnSample  func(path, sourceURL string, sha256, data []byte)
	// OnPackage, if set, receives the package URL of each artifact, such as
	// a container image, that a session's commands download.
	OnPackage func(purl string)
	// Net opens the outbound connections nc makes; nil keeps nc offline.
	Net             Dialer
	Fetcher         URLFetcher
	OnSessionEnd    func(sess *store.Session)
	OnRequest       func()
	NodeConfig      personality.NodeConfig
	AuthBehavior    AuthBehavior
	AuthRejectFirst int
	RequirePubKey   bool
	AcceptAnyPubKey bool
	AuthDelay       bool
}

type authRecord struct {
	recordedAt    time.Time
	authUser      string
	method        string
	password      string
	publicKey     string
	clientVersion string
}

type ipAuthState struct {
	lastSeen time.Time
	attempts int
}

type lockedCred struct {
	since  time.Time
	user   string
	kind   string // "password" or "publickey"
	secret string
}

type activeCmd struct {
	sid     string
	cmd     string
	partial bool // the connection was lost before the whole file arrived
}

// Holodeck manages SSH session interactions, per-IP VFS overlays, auth
// recording, and LLM fallback.
type Holodeck struct {
	p               personality.Personality
	auth            auth.Authenticator
	llm             *llm.Client
	store           *store.Store
	env             env.Persona
	base            *vfs.Base
	onCommand       func(sess *store.Session, cmd string)
	onSample        func(path, sourceURL string, sha256, data []byte)
	onPackage       func(purl string)
	net             Dialer
	fetcher         URLFetcher
	onSessionEnd    func(sess *store.Session)
	onRequest       func()
	authRecords     map[string]*authRecord
	sessionCounts   map[string]int
	ipAuthAttempts  map[string]*ipAuthState
	ipLockedCreds   map[string]lockedCred
	ipPasswords     map[string]map[string]string
	plantedKeys     map[string]plantedKeyEntry
	fetchedURLs     map[string]time.Time
	fetchedTCP      map[string]time.Time
	overlays        map[string]*vfs.Overlay
	activeCmds      map[string]activeCmd
	activeSessions  map[string]*store.Session
	appends         map[string]*pendingAppend
	ipBudgets       map[string]ipBudget
	globalCache     map[string]*Response
	jsGlobals       map[string]map[string]time.Time
	jsInflight      map[string]*jsInflightCall
	urlFetchSem     chan struct{}
	nc              personality.NodeConfig
	authBehavior    AuthBehavior
	appendMu        sync.Mutex
	mu              sync.Mutex
	sessionWg       sync.WaitGroup
	urlFetchWg      sync.WaitGroup
	authRejectFirst int
	requirePubKey   bool
	acceptAnyPubKey bool
	authDelay       bool
}

// New returns a new Holodeck instance.
func New(cfg Config) *Holodeck { //nolint:gocritic // value-typed Config preserves New(Config{...}) ergonomics
	persona := cfg.Env
	if persona == nil && cfg.Solaris != nil {
		persona = cfg.Solaris
	}
	var p personality.Personality
	var seededBase *vfs.Base
	if persona == nil {
		p = personality.New(cfg.NodeConfig)
	} else {
		seededBase = seedPersonaBase(persona.Info())
	}

	behavior := cfg.AuthBehavior
	switch behavior {
	case "":
		switch {
		case cfg.AuthRejectFirst >= 2:
			behavior = AuthThird
		case cfg.AuthRejectFirst == 1:
			behavior = AuthSecond
		case cfg.AcceptAnyPubKey:
			behavior = AuthPubKey
		default:
			behavior = AuthFirst
		}
	case AuthAuto:
		if resolved, err := ResolveAuthBehavior(string(AuthAuto)); err == nil {
			behavior = resolved
		} else {
			behavior = AuthFirst
		}
	default:
	}

	rejectFirst := cfg.AuthRejectFirst
	if behavior == AuthSecond && rejectFirst <= 0 {
		rejectFirst = 1
	} else if behavior == AuthThird && rejectFirst <= 0 {
		rejectFirst = 2
	}
	acceptPubKey := cfg.AcceptAnyPubKey || (behavior == AuthPubKey && cfg.Auth == nil)

	fetcher := cfg.Fetcher
	if fetcher == nil {
		if f, ok := cfg.Net.(URLFetcher); ok {
			fetcher = f
		}
	}

	return &Holodeck{
		nc:              cfg.NodeConfig,
		p:               p,
		auth:            cfg.Auth,
		llm:             cfg.LLM,
		store:           cfg.Store,
		env:             persona,
		base:            seededBase,
		onCommand:       cfg.OnCommand,
		onSample:        cfg.OnSample,
		onPackage:       cfg.OnPackage,
		net:             cfg.Net,
		fetcher:         fetcher,
		onSessionEnd:    cfg.OnSessionEnd,
		onRequest:       cfg.OnRequest,
		authBehavior:    behavior,
		authRejectFirst: rejectFirst,
		requirePubKey:   cfg.RequirePubKey,
		acceptAnyPubKey: acceptPubKey,
		authDelay:       cfg.AuthDelay,
		authRecords:     make(map[string]*authRecord),
		sessionCounts:   make(map[string]int),
		ipAuthAttempts:  make(map[string]*ipAuthState),
		ipLockedCreds:   make(map[string]lockedCred),
		ipPasswords:     make(map[string]map[string]string),
		plantedKeys:     make(map[string]plantedKeyEntry),
		fetchedURLs:     make(map[string]time.Time),
		fetchedTCP:      make(map[string]time.Time),
		overlays:        make(map[string]*vfs.Overlay),
		activeCmds:      make(map[string]activeCmd),
		activeSessions:  make(map[string]*store.Session),
		appends:         make(map[string]*pendingAppend),
		globalCache:     make(map[string]*Response),
		urlFetchSem:     make(chan struct{}, maxConcurrentURLFetches),
	}
}

// AuthBehavior returns the effective SSH auth behavior active on this Holodeck.
func (h *Holodeck) AuthBehavior() AuthBehavior {
	return h.authBehavior
}

// DetachOverlays disables SQLite persistence callbacks on all currently active
// in-memory overlays so in-flight sessions from a previous persona cannot write
// stale entries back to disk while rotation clears persisted overlays.
func (h *Holodeck) DetachOverlays() {
	h.mu.Lock()
	for _, ov := range h.overlays {
		ov.SetOnChange(nil)
		ov.SetOnPasswordChange(nil)
	}
	h.mu.Unlock()
}

// WaitSessions blocks until all currently active SSH/SFTP session handlers exit
// or timeout elapses, allowing safe base-image FD closure after disconnecting
// clients during a persona swap.
func (h *Holodeck) WaitSessions(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		h.sessionWg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// SetEnv atomically swaps the active OS persona and clears in-memory per-IP
// filesystem overlays, auth locks, and legacy command caches so subsequent
// connections immediately see the new OS and a clean filesystem state.
func (h *Holodeck) SetEnv(persona env.Persona) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, ov := range h.overlays {
		ov.SetOnChange(nil)
		ov.SetOnPasswordChange(nil)
	}
	h.env = persona
	if persona != nil {
		info := persona.Info()
		h.base = seedPersonaBase(info)
		if info.Name != "" {
			h.nc.OS = info.Name
		}
		if info.Hostname != "" {
			h.nc.Hostname = info.Hostname
		}
	} else {
		h.base = nil
	}
	clear(h.overlays)
	h.appendMu.Lock()
	clear(h.appends)
	h.appendMu.Unlock()
	clear(h.ipAuthAttempts)
	clear(h.ipLockedCreds)
	clear(h.ipPasswords)
	clear(h.plantedKeys)
	clear(h.globalCache)
}

func seedPersonaBase(info env.Info) *vfs.Base {
	if info.Base == nil {
		return nil
	}
	info.Base = livedin.SeedBase(info)
	return canary.SeedBase(info)
}

// Persona returns the active OS persona, so network decoys can present the
// services it runs.
func (h *Holodeck) Persona() env.Persona {
	return h.currentEnv()
}

func (h *Holodeck) currentEnv() env.Persona {
	h.mu.Lock()
	cur := h.env
	h.mu.Unlock()
	return cur
}

func (h *Holodeck) currentEnvAndBase() (env.Persona, *vfs.Base) {
	h.mu.Lock()
	cur := h.env
	base := h.base
	h.mu.Unlock()
	if base == nil && cur != nil {
		base = cur.Info().Base
	}
	return cur, base
}

func (h *Holodeck) currentOS() string {
	h.mu.Lock()
	osName := h.nc.OS
	cur := h.env
	h.mu.Unlock()
	if cur != nil && cur.Info().Name != "" {
		return cur.Info().Name
	}
	return osName
}

func (h *Holodeck) setActiveCmd(sid, cmd string) {
	h.mu.Lock()
	h.activeCmds[sid] = activeCmd{sid: sid, cmd: cmd}
	h.mu.Unlock()
}

func (h *Holodeck) getActiveCmd(sid string) activeCmd {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.activeCmds[sid]
}

func (h *Holodeck) clearActiveCmd(sid string) {
	h.mu.Lock()
	delete(h.activeCmds, sid)
	h.mu.Unlock()
}

// bindSessionSampleHooks attributes operations on a shared overlay to the
// session that owns the filesystem handle.
func (h *Holodeck) bindSessionSampleHooks(ctx context.Context, fsys *vfs.FS, sess *store.Session) {
	ctx = context.WithoutCancel(ctx)
	remoteIP, sid, overlay := sess.RemoteIP, sess.SID, fsys.Over
	fsys.OnPackage = h.onPackage
	fsys.OnSampleRead = func(p string, data []byte) {
		act := h.getActiveCmd(sid)
		act.sid = sid
		h.finishAppendRead(ctx, remoteIP, overlay, p, data, act)
	}
	fsys.OnSampleWrite = func(p string, data []byte, appended bool) {
		act := h.getActiveCmd(sid)
		act.sid = sid
		act.partial = fsys.Interrupted
		h.noteSampleWrite(ctx, remoteIP, overlay, p, data, act, appended)
	}
	fsys.OnPartialSample = func(p string, data []byte) {
		act := h.getActiveCmd(sid)
		act.sid, act.partial = sid, true
		h.noteSampleWrite(ctx, remoteIP, overlay, p, data, act, false)
	}
}

// hostIP extracts the IP address from a host:port string, handling both IPv4
// and IPv6 addresses cleanly.
func hostIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// overlayFor returns the per-IP VFS overlay for remoteIP, loading any
// previously persisted nodes from the SQLite store and wiring change
// persistence and sample capture hooks.
func (h *Holodeck) overlayFor(ctx context.Context, remoteIP string) *vfs.Overlay {
	return h.overlayForEnv(ctx, remoteIP, h.currentEnv())
}

func (h *Holodeck) overlayForEnv(ctx context.Context, remoteIP string, curEnv env.Persona) *vfs.Overlay {
	envName := ""
	if curEnv != nil {
		envName = curEnv.Info().Name
	}
	if envName == "" {
		envName = h.currentOS()
	}
	if envName == "" {
		envName = "solaris11"
	}
	key := envName + "|" + remoteIP
	h.mu.Lock()
	if ov := h.overlays[key]; ov != nil {
		h.mu.Unlock()
		return ov
	}
	h.mu.Unlock()

	bg := context.WithoutCancel(ctx)
	var ov *vfs.Overlay
	ov = vfs.NewOverlay(func(p string, data []byte, appended bool) {
		h.noteSampleWrite(bg, remoteIP, ov, p, data, activeCmd{}, appended)
	})
	ov.Workload = env.ResidentWorkload(envName, time.Now())
	ov.SetOnRead(func(p string, data []byte) {
		h.finishAppendRead(bg, remoteIP, ov, p, data, activeCmd{})
	})

	if h.store != nil {
		h.restoreOverlay(ctx, ov, envName, remoteIP)
	}
	ov.SetOnChange(func(p string, n *vfs.Node, removed bool) {
		h.handleNodeChange(bg, envName, remoteIP, p, n, removed)
	})
	ov.SetOnPasswordChange(func(user, password string) {
		h.updateUserPassword(bg, remoteIP, user, password)
	})
	if curEnv != nil { // a UID 0 account, such as QSECOFR, is a superuser
		ov.SetSuperuser(func(user string) bool {
			usr, _ := curEnv.LookupPersonaUser(user)
			return usr.UID == 0
		})
	}
	ov.SetPasswordCheck(func(user, password string) (match, known bool) {
		current := h.sessionPassword(remoteIP, user)
		return current != "" && current == password, current != ""
	})

	h.mu.Lock()
	defer h.mu.Unlock()
	if existing := h.overlays[key]; existing != nil {
		return existing
	}
	if len(h.overlays) >= maxCachedOverlays {
		// Evict one entry; SQLite persists all overlay mutations so eviction is lossless.
		for k := range h.overlays {
			delete(h.overlays, k)
			break
		}
	}
	h.overlays[key] = ov
	return ov
}

func (h *Holodeck) restoreOverlay(ctx context.Context, ov *vfs.Overlay, envName, remoteIP string) {
	nodes, err := h.store.LoadNodes(ctx, envName, remoteIP)
	if err != nil {
		klog.Errorf("load overlay (%s, %s): %v", envName, remoteIP, err)
		return
	}
	if len(nodes) == 0 {
		return
	}
	restored := make(map[string]*vfs.Node, len(nodes))
	for i := range nodes {
		restored[nodes[i].Path] = h.fromStoreNode(&nodes[i])
	}
	ov.Restore(restored)
}

func (h *Holodeck) recordSampleWrite(ctx context.Context, remoteIP string, ov *vfs.Overlay, p string, data []byte, act activeCmd) {
	if ov.IsStockExecutable(data) {
		return
	}
	sum := sha256.Sum256(data)
	digest := sum[:]
	hexHash := hex.EncodeToString(digest)
	sourceURL := ov.SourceURL(p)
	if sourceURL == "" {
		sourceURL = deriveSourceURL(act.cmd, remoteIP, p)
	}
	if !act.partial { // the whole of one may still be harvested
		h.markURLFetched(sourceURL)
	}
	op := "write"
	if act.partial {
		op = store.OpPartial
	}
	if h.store != nil {
		var err error
		digest, _, err = h.store.PutBlob(ctx, data, time.Now().UTC())
		if err != nil {
			klog.Errorf("store blob for %s: %v", p, err)
		} else {
			ref := &store.SampleRef{
				SHA256:  digest,
				SID:     act.sid,
				TS:      time.Now().UTC(),
				Op:      op,
				Path:    p,
				Command: act.cmd,
			}
			if refErr := h.store.RecordSampleRef(ctx, ref); refErr != nil {
				klog.Errorf("record write sample ref %s: %v", p, refErr)
			}
		}
	}
	urlPart := ""
	if sourceURL != "" {
		urlPart = fmt.Sprintf(" url=%q", sourceURL)
	}
	klog.Infof("session[%s] sample %s from=%s path=%q size=%d sha256=%s cmd=%q%s%s https://sha256.is/%s",
		act.sid, op, remoteIP, p, len(data), hexHash, act.cmd, urlPart, h.formatCachedVerdict(ctx, digest), hexHash)
	if h.onSample != nil {
		uploadPath, uploadDigest, uploadData := p, digest, data
		if decoded, ok := webapp.DecodeBase64Blob(p, data); ok {
			dsum := sha256.Sum256(decoded.Data)
			uploadPath, uploadDigest, uploadData = decoded.Name, dsum[:], decoded.Data
		}
		h.onSample(uploadPath, sourceURL, uploadDigest, uploadData)
	}
}

var cmdURLRe = regexp.MustCompile(`(?i)\b(?:https?|ftp|scp|sftp)://[^\s'"<>|;&)]+`)

// deriveSourceURL infers the observed provenance URL for a captured write when
// the transfer tool did not register one explicitly on the VFS overlay, as
// for inbound SCP and SFTP uploads. A file gets a URL from cmd only if it is
// named like it: others, such as one a downloaded script unpacks, are not
// what that URL serves.
func deriveSourceURL(cmd, remoteIP, vfsPath string) string {
	trimmed := strings.TrimSpace(cmd)
	switch {
	case trimmed == "sftp":
		return formatPeerURL("sftp", remoteIP, vfsPath)
	case strings.HasPrefix(trimmed, "scp "):
		return formatPeerURL("scp", remoteIP, vfsPath)
	default:
	}
	for _, raw := range cmdURLRe.FindAllString(trimmed, -1) {
		u, err := url.Parse(raw)
		if err == nil && u.Hostname() != "" && path.Base(u.Path) == path.Base(vfsPath) {
			u.User = nil
			return u.String()
		}
	}
	return ""
}

func formatPeerURL(scheme, remoteIP, vfsPath string) string {
	host := strings.TrimSpace(remoteIP)
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if !strings.HasPrefix(vfsPath, "/") {
		vfsPath = "/" + vfsPath
	}
	return scheme + "://" + host + vfsPath
}

func (h *Holodeck) recordSampleRead(ctx context.Context, remoteIP, p string, data []byte, act activeCmd) {
	if act.sid == "" {
		return
	}
	sum := sha256.Sum256(data)
	digest := sum[:]
	if h.store != nil {
		// Only record reads of previously captured files. Internal overlay
		// state such as provisioned account files is excluded.
		hasWrite, err := h.store.HasSampleWrite(ctx, digest)
		if err != nil || !hasWrite {
			return
		}
	}
	hexHash := hex.EncodeToString(digest)
	klog.Infof("session[%s] sample read from=%s path=%q size=%d sha256=%s cmd=%q%s https://sha256.is/%s",
		act.sid, remoteIP, p, len(data), hexHash, act.cmd, h.formatCachedVerdict(ctx, digest), hexHash)
	if h.store == nil {
		return
	}
	ref := &store.SampleRef{
		SHA256:  digest,
		SID:     act.sid,
		TS:      time.Now().UTC(),
		Op:      "read",
		Path:    p,
		Command: act.cmd,
	}
	if err := h.store.RecordSampleRef(ctx, ref); err != nil {
		klog.Errorf("record read sample ref %s: %v", p, err)
	}
}

func (h *Holodeck) formatCachedVerdict(ctx context.Context, digest []byte) string {
	if h.store == nil {
		return ""
	}
	blob, err := h.store.GetBlob(ctx, digest)
	if err != nil || blob == nil || blob.Verdict == "" {
		return ""
	}
	v := atomdrift.ParseVerdict(blob.Verdict)
	if v == nil {
		return ""
	}
	if reason := v.ReasonText(); reason != "" {
		return fmt.Sprintf(" outcome=%s reason=%q", v.Outcome(), reason)
	}
	return fmt.Sprintf(" outcome=%s", v.Outcome())
}

func (h *Holodeck) handleNodeChange(ctx context.Context, envName, remoteIP, p string, n *vfs.Node, removed bool) {
	if isAuthorizedKeysPath(p) {
		h.syncPlantedKeys(ctx, remoteIP, p, n, removed)
	}
	switch {
	case removed:
		klog.V(2).Infof("file remove from=%s path=%q", remoteIP, p)
		if h.store != nil {
			if err := h.store.DeleteNode(ctx, envName, remoteIP, p); err != nil {
				klog.Errorf("delete overlay node %s: %v", p, err)
			}
		}
		return
	case n == nil:
		klog.V(2).Infof("file whiteout from=%s path=%q", remoteIP, p)
	case n.Mode.IsDir():
		klog.V(2).Infof("dir modify from=%s path=%q mode=%o", remoteIP, p, n.Mode.Perm())
	case n.Mode&fs.ModeSymlink != 0:
		klog.V(2).Infof("symlink from=%s path=%q target=%q", remoteIP, p, n.Target)
	default:
		klog.V(2).Infof("file modify from=%s path=%q size=%d mode=%o", remoteIP, p, n.Size, n.Mode.Perm())
	}
	if h.store == nil {
		return
	}
	sn := h.toStoreNode(p, n)
	if err := h.store.SaveNode(ctx, envName, remoteIP, sn); err != nil {
		klog.Errorf("save overlay node %s: %v", p, err)
	}
}

func (h *Holodeck) toStoreNode(p string, n *vfs.Node) *store.Node {
	if n == nil {
		return &store.Node{Path: p, Kind: store.KindWhiteout, MTime: time.Now().UTC()}
	}
	kind := store.KindFile
	switch {
	case n.Mode.IsDir():
		kind = store.KindDir
	case n.Mode&fs.ModeSymlink != 0:
		kind = store.KindSymlink
	default:
	}
	uid, gid := 0, 0
	if curEnv := h.currentEnv(); curEnv != nil && n.Owner != "" {
		if usr, ok := curEnv.LookupPersonaUser(n.Owner); ok {
			uid, gid = usr.UID, usr.GID
		}
	}
	target := n.Target
	if kind == store.KindFile && n.Origin != "" {
		target = n.Origin
	}
	return &store.Node{
		Path:   p,
		Kind:   kind,
		Mode:   uint32(n.Mode.Perm() | (n.Mode & (fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky))),
		UID:    uid,
		GID:    gid,
		MTime:  n.MTime,
		Target: target,
		Data:   n.Data,
	}
}

func (h *Holodeck) fromStoreNode(sn *store.Node) *vfs.Node {
	if sn.Kind == store.KindWhiteout {
		return nil
	}
	mode := fs.FileMode(sn.Mode)
	switch sn.Kind {
	case store.KindDir:
		mode |= fs.ModeDir
	case store.KindSymlink:
		mode |= fs.ModeSymlink
	default:
	}
	owner, group := "root", "root"
	if curEnv := h.currentEnv(); curEnv != nil {
		if usr, ok := curEnv.LookupPersonaUID(sn.UID); ok {
			owner = usr.Name
			group = usr.Group
		}
	}
	size := int64(len(sn.Data))
	switch sn.Kind {
	case store.KindDir:
		size = 512
	case store.KindSymlink:
		size = int64(len(sn.Target))
	default:
	}
	target, origin := sn.Target, ""
	if sn.Kind == store.KindFile && sn.Target != "" {
		origin = sn.Target
		target = ""
	}
	return &vfs.Node{
		Mode:   mode,
		Owner:  owner,
		Group:  group,
		MTime:  sn.MTime,
		Target: target,
		Origin: origin,
		Data:   sn.Data,
		Size:   size,
	}
}

// WaitForCPU applies the active persona's scheduler delay to a service request.
func (h *Holodeck) WaitForCPU(ctx context.Context, remoteAddr string) {
	h.overlayFor(ctx, hostIP(remoteAddr)).Workload.WaitForCPU(ctx, 35*time.Millisecond)
}
