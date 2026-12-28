// Package nextjs simulates a self-hosted legacy Next.js 15 App Router service
// for honeypot personas that can run Node.js. It does not install Next.js.
package nextjs

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// The 15.2.2 profile predates the middleware, Flight, and WebSocket fixes.
const (
	Version      = "15.2.2"
	ReactVersion = "19.0.0"
	Port         = 3000
)

// Install describes how the application is deployed on one persona.
type Install struct {
	Started       time.Time
	Hostname      string
	Title         string // the site's name, such as "Northwind Customer Portal"
	Name          string // package and service name, such as portal
	Dir           string // application root holding package.json and .next
	Node          string // node executable, created if missing
	NodeLink      string // optional symlink to Node, such as /usr/bin/node
	NodeVersion   string // such as v22.11.0
	NodeMagic     []byte // optional virtual executable signature for native formats
	Comm          string // process name: "next-server (v1" on Linux, which truncates the title; node elsewhere
	Args          string // command line ps shows; defaults to the title next start sets
	LogFile       string
	Account       webapp.Account // the account node runs as; Home is ignored
	PID           int
	Init          webapp.Init
	CloudMetadata bool // only cloud-hosted personas offer the synthetic metadata service
}

// App is one simulated Next.js application.
type App struct { //nolint:govet // Install leads, as embedded fields should
	Install

	grafts   []graft                   // backdoors payloads have installed
	sessions map[string]dokploySession // Better Auth sessions created via /api/auth/*
	own      func() *webapp.Files      // what Seed installs, for an App no persona was seeded with
	mu       sync.Mutex
	seeded   bool // Seed installed the application in a persona
}

// New returns the application described by in.
func New(in *Install) *App {
	a := &App{Install: *in}
	if a.Account.Group == "" {
		a.Account.Group = a.Account.Name
	}
	if a.Args == "" {
		a.Args = "next-server (v" + Version + ")"
	}
	a.own = sync.OnceValue(func() *webapp.Files {
		return webapp.OwnTree(func(nodes map[string]*vfs.Node) { a.seed(nodes, a.Started.AddDate(0, 0, -30)) })
	})
	return a
}

// ownText reads p from what Seed installs (the application, its log and
// /proc/PID) when no persona was seeded with them. inside is false when p,
// links followed, lies elsewhere; resolved is then the persona's path to read.
func (a *App) ownText(p string) (data, resolved string, inside bool) {
	roots := []string{a.Dir, a.LogFile, "/proc/" + strconv.Itoa(a.PID)}
	if a.seeded || a.windows() || !webapp.Within(p, roots...) {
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

// buildID is the .next/BUILD_ID of this deployment, stable per host.
func (a *App) buildID() string { return a.hash("build")[:21] }

// hash returns a hex digest unique to this deployment and label, used for
// chunk names and ETags.
func (a *App) hash(label string) string {
	h := sha256.Sum256([]byte(label + "|" + a.Hostname + "|" + a.Name))
	return hex.EncodeToString(h[:])
}

// chunk returns the hashed file name of a client chunk.
func (a *App) chunk(name string) string { return fmt.Sprintf("%s-%s.js", name, a.hash(name)[:16]) }

// Daemon returns the next-server process listening on Port.
func (a *App) Daemon() webapp.Daemon {
	return webapp.Daemon{
		Started: a.Started, App: "nextjs", User: a.Account.Name, Comm: a.Comm, Args: a.Args, Ports: []int{Port},
		CPU: max(time.Since(a.Started), 0) / 900, PID: a.PID, PPID: 1, RSSKB: 187_412, VSZKB: 22_874_316,
	}
}

// Sites returns the application's listener.
func (a *App) Sites() []webapp.Site { return []webapp.Site{{App: a, Port: Port}} }

// windows reports whether the persona is Windows.
func (a *App) windows() bool { return a.Init == webapp.WindowsService }

// join builds a path under the application root in the persona's style.
func (a *App) join(elem ...string) string {
	if a.windows() {
		return strings.TrimRight(a.Dir, `\`) + `\` + strings.Join(elem, `\`)
	}
	return strings.TrimRight(a.Dir, "/") + "/" + strings.Join(elem, "/")
}
