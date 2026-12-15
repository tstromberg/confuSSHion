// Package metabase simulates Metabase v0.58.23, including a fixture for
// CVE-2026-72898. No Metabase server, database, or JVM is launched.
package metabase

import (
	"crypto/sha256"
	"fmt"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Version is the emulated Metabase release.
const Version = "v0.58.23"

// Ports the JVM listens on: plain HTTP (MB_JETTY_PORT) and HTTPS
// (MB_JETTY_SSL_PORT).
const (
	HTTPPort  = 80
	HTTPSPort = 443
)

// Init names the service manager that starts Metabase on a persona.
type Init = webapp.Init

// Service managers.
const (
	Systemd        = webapp.Systemd
	FreeBSDRC      = webapp.FreeBSDRC
	OpenBSDRC      = webapp.OpenBSDRC
	SMF            = webapp.SMF
	AIXInittab     = webapp.AIXInittab
	HaikuLaunch    = webapp.HaikuLaunch
	WindowsService = webapp.WindowsService
	OpenVMSStartup = webapp.OpenVMSStartup
)

// Install describes how Metabase is deployed on one persona.
type Install struct {
	Started     time.Time // JVM start (UTC)
	Hostname    string
	User        string // account the JVM runs as; added to the user database unless it already exists
	Group       string
	GECOS       string
	Shell       string // login shell for a new account, e.g. /usr/sbin/nologin
	Dir         string // install directory holding metabase.jar; the account's home
	Java        string // java launcher, created if missing
	JavaLink    string // optional symlink to Java, such as /usr/bin/java, created if missing
	JavaVersion string // what `java -version` prints, without the trailing newline
	ConfigFile  string // environment file read by the service (MB_* settings)
	LogFile     string
	JavaMagic   []byte // optional virtual executable signature for native formats
	UID         int
	GID         int
	PID         int
	HTTPPort    int    // defaults to 80; custom HTTP-only ports serve unprivileged processes
	JettyHost   string // the address Jetty binds, 0.0.0.0 unless behind a proxy
	Init        Init
}

// App is one simulated Metabase instance.
type App struct { //nolint:govet // Install leads, as embedded fields should
	Install

	sessions map[string]struct{}
	own      func() *webapp.Files // what Seed installs, for an App no persona was seeded with
	mu       sync.RWMutex
	seeded   bool // Seed installed Metabase in a persona
}

// New returns the instance described by in.
func New(in *Install) *App {
	a := &App{Install: *in, sessions: make(map[string]struct{})}
	if a.Group == "" {
		a.Group = a.User
	}
	if a.HTTPPort == 0 {
		a.HTTPPort = HTTPPort
	}
	a.own = sync.OnceValue(func() *webapp.Files {
		return webapp.OwnTree(func(nodes map[string]*vfs.Node) { a.seed(nodes, a.Started.AddDate(0, 0, -30)) })
	})
	return a
}

// ownText reads p from what Seed installs (the install directory, its
// configuration and log, and /proc/PID) when no persona was seeded with
// them. inside is false when p, links followed, lies elsewhere; resolved is
// then the persona's path to read.
func (a *App) ownText(p string) (data, resolved string, inside bool) {
	roots := []string{a.Dir, a.ConfigFile, a.LogFile, "/proc/" + strconv.Itoa(a.PID)}
	if a.seeded || a.windows() || a.vms() || !webapp.Within(p, roots...) {
		return "", p, false
	}
	own := a.own()
	resolved = own.Resolve(p)
	if !webapp.Within(resolved, roots...) {
		return "", resolved, false
	}
	data, _ = own.Text(resolved)
	return data, resolved, true
}

func (a *App) siteUUID() string { return uuidFrom("site-uuid|" + a.Hostname) }

const (
	releaseBranch = "release-x.58.x"
	releaseHash   = "fd1edda"
	releaseDate   = "2026-08-04"
	releaseLabel  = Version + " (" + releaseHash + ")"
)

func (a *App) addSession(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sessions[id] = struct{}{}
}

func (a *App) hasSession(id string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	_, ok := a.sessions[id]
	return ok
}

func (a *App) servesHTTPS() bool { return a.HTTPPort == HTTPPort }

// Jar returns the path of metabase.jar.
func (a *App) Jar() string { return a.join("metabase.jar") }

// Cmdline returns the JVM command line shown by ps.
func (a *App) Cmdline() string {
	return a.Java + " -Xms512m -Xmx2g -Dfile.encoding=UTF-8 -Dlog4j2.formatMsgNoLookups=true -jar " + a.Jar()
}

// Uptime returns how long the JVM has been running at now.
func (a *App) Uptime(now time.Time) time.Duration {
	return max(now.Sub(a.Started), 0)
}

func (a *App) windows() bool { return a.Init == WindowsService }

func (a *App) vms() bool { return a.Init == OpenVMSStartup }

// join builds a path under the install directory in the persona's style:
// backslashes on Windows, upper case on OpenVMS.
func (a *App) join(elem ...string) string {
	switch {
	case a.windows():
		return strings.TrimRight(a.Dir, `\`) + `\` + strings.Join(elem, `\`)
	case a.vms():
		return strings.ToUpper(path.Join(append([]string{a.Dir}, elem...)...))
	}
	return path.Join(append([]string{a.Dir}, elem...)...)
}

// uuidFrom formats the SHA-256 of s as a version-4 style UUID.
func uuidFrom(s string) string {
	h := sha256.Sum256([]byte(s))
	h[6] = h[6]&0x0f | 0x40
	h[8] = h[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

// Daemon returns the JVM process and its configured listeners.
func (a *App) Daemon() webapp.Daemon {
	ports := []int{a.HTTPPort}
	if a.servesHTTPS() {
		ports = append(ports, HTTPSPort)
	}
	return webapp.Daemon{
		Started: a.Started,
		App:     "metabase",
		User:    a.User,
		Comm:    "java",
		Args:    a.Cmdline(),
		Ports:   ports,
		CPU:     a.Uptime(time.Now()) / 330,
		PID:     a.PID,
		PPID:    1,
		RSSKB:   1_284_512,
		VSZKB:   7_841_232,
	}
}

// Sites returns the configured Metabase listeners.
func (a *App) Sites() []webapp.Site {
	sites := []webapp.Site{{App: a, Port: a.HTTPPort}}
	if a.servesHTTPS() {
		sites = append(sites, webapp.Site{App: a, Port: HTTPSPort, TLS: true})
	}
	return sites
}
