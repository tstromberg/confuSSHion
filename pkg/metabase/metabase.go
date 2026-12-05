// Package metabase simulates a self-hosted Metabase v0.46.6 server, a release
// affected by CVE-2023-38646, so honeypot personas can show it running on
// ports 80 and 443 and record what visitors try against it.
//
// The package is shared by the real HTTP decoy listener and by the personas'
// own commands (ps, netstat, curl to localhost, java), so every view of the
// service agrees on its token, process, and files.
package metabase

import (
	"crypto/sha256"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Version is the emulated Metabase release.
const Version = "v0.46.6"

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
	UID         int
	GID         int
	PID         int
	Init        Init
}

// App is one simulated Metabase instance.
type App struct {
	Install
}

// New returns the instance described by in.
func New(in *Install) *App {
	a := &App{Install: *in}
	if a.Group == "" {
		a.Group = a.User
	}
	return a
}

// SetupToken returns the setup token that /api/session/properties leaks
// (CVE-2023-38646). Like the site UUID, it derives from the hostname, so it
// stays stable across restarts but differs between deployments.
func (a *App) SetupToken() string { return uuidFrom("setup-token|" + a.Hostname) }

func (a *App) siteUUID() string { return uuidFrom("site-uuid|" + a.Hostname) }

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

// Daemon returns the JVM process, listening on ports 80 and 443.
func (a *App) Daemon() webapp.Daemon {
	return webapp.Daemon{
		Started: a.Started,
		User:    a.User,
		Comm:    "java",
		Args:    a.Cmdline(),
		Ports:   []int{HTTPPort, HTTPSPort},
		CPU:     a.Uptime(time.Now()) / 330,
		PID:     a.PID,
		PPID:    1,
		RSSKB:   1_284_512,
		VSZKB:   7_841_232,
	}
}

// Sites returns Metabase's listeners: plain HTTP on 80 and HTTPS on 443.
func (a *App) Sites() []webapp.Site {
	return []webapp.Site{{App: a, Port: HTTPPort}, {App: a, Port: HTTPSPort, TLS: true}}
}
