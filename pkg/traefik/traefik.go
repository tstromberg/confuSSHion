// Package traefik simulates a Traefik v3 reverse proxy holding ports 80 and
// 443 in front of a persona's web applications, routing each request by URL
// path. Its configuration on disk lists the same routes it applies.
package traefik

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Version is the Traefik release.
const Version = "3.2.1"

// Install describes the proxy on a persona.
type Install struct {
	Started time.Time
	User    string // the account it runs as
	Group   string
	PID     int
}

// App is one simulated Traefik instance.
type App struct {
	Install
}

// New returns the proxy described by in.
func New(in *Install) *App { return &App{Install: *in} }

// Backend is an application behind the proxy, reached on loopback at Port.
type Backend struct {
	App  webapp.App
	Name string // the router and service name in the dynamic configuration
	Port int
}

// Sites returns the persona's sites with the proxy on ports 80 and 443:
// requests whose path an application mounts go to it, the rest to fallback.
// Sites already on those ports are dropped; their applications must be
// listed in backends to stay reachable. A backend on a port no site uses
// gets a loopback site, reached only from inside the persona.
func (*App) Sites(sites []webapp.Site, fallback webapp.App, backends []Backend) []webapp.Site {
	apps := make([]webapp.App, 0, len(sites)+len(backends))
	out := make([]webapp.Site, 0, len(sites)+len(backends)+2)
	for _, s := range sites {
		apps = append(apps, s.App)
		if !slices.Contains(webapp.FrontPorts, s.Port) {
			out = append(out, s)
		}
	}
	for _, b := range backends {
		apps = append(apps, b.App)
		if !slices.ContainsFunc(out, func(s webapp.Site) bool { return s.Port == b.Port }) {
			out = append(out, webapp.Site{App: b.App, Addr: "127.0.0.1", Port: b.Port})
		}
	}
	rt := webapp.NewRouter(fallback, apps...)
	return append(out, webapp.Site{App: rt, Port: 80}, webapp.Site{App: rt, Port: 443, TLS: true})
}

// Daemon returns the traefik process.
func (a *App) Daemon() webapp.Daemon {
	return webapp.Daemon{
		PID: a.PID, PPID: 1, User: a.User, Comm: "traefik",
		Args:    "/usr/local/bin/traefik --configFile=/etc/traefik/traefik.yml",
		Started: a.Started, CPU: 47 * time.Second, RSSKB: 61_288, VSZKB: 1_288_412,
		Ports: webapp.FrontPorts,
	}
}

// Seed writes the binary, its configuration naming each backend's mounts,
// and its systemd unit into nodes.
func (a *App) Seed(nodes map[string]*vfs.Node, installed time.Time, fallback *Backend, backends []Backend) {
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: webapp.RootGroup(nodes), MTime: installed}
	f.Synthetic("/usr/local/bin/traefik", "root", f.Group, 0o755, []byte("\x7fELF\x02\x01\x01"), 196_812_952)
	f.Dir("/etc/traefik", "root", f.Group, 0o755)
	f.File("/etc/traefik/traefik.yml", "root", f.Group, 0o644, staticConfig)
	f.File("/etc/traefik/dynamic.yml", "root", f.Group, 0o644, dynamicConfig(fallback, backends))
	f.Dir("/etc/traefik/acme", "root", f.Group, 0o700)
	f.File("/etc/traefik/acme/acme.json", "root", f.Group, 0o600, "{}\n")
	f.File("/etc/systemd/system/traefik.service", "root", f.Group, 0o644, unit(a.User, a.Group))
	f.Link("/etc/systemd/system/multi-user.target.wants/traefik.service", "/etc/systemd/system/traefik.service")
}

const staticConfig = `entryPoints:
  web:
    address: ":80"
  websecure:
    address: ":443"
    http:
      tls: {}

providers:
  file:
    filename: /etc/traefik/dynamic.yml
    watch: true

api:
  dashboard: false

log:
  level: WARN

accessLog: {}
`

// dynamicConfig lists one router per backend, matching its mounts, and a
// catch-all router for fallback.
func dynamicConfig(fallback *Backend, backends []Backend) string {
	var b strings.Builder
	b.WriteString("http:\n  routers:\n")
	var middlewares []string
	for _, be := range backends {
		m, ok := be.App.(webapp.Mounter)
		if !ok {
			continue
		}
		var rules []string
		var strip []string
		for _, mt := range m.Mounts() {
			rules = append(rules, "PathPrefix(`"+strings.TrimSuffix(mt.Prefix, "/")+"`)")
			if mt.Strip {
				strip = append(strip, strings.TrimSuffix(mt.Prefix, "/"))
			}
		}
		if len(rules) == 0 {
			continue
		}
		fmt.Fprintf(&b, "    %s:\n      rule: %q\n      entryPoints: [web, websecure]\n      service: %s\n",
			be.Name, strings.Join(rules, " || "), be.Name)
		if len(strip) > 0 {
			fmt.Fprintf(&b, "      middlewares: [%s-strip]\n", be.Name)
			middlewares = append(middlewares, fmt.Sprintf("    %s-strip:\n      stripPrefix:\n        prefixes: [%s]\n",
				be.Name, strings.Join(quoteAll(strip), ", ")))
		}
	}
	if fallback != nil {
		fmt.Fprintf(&b, "    %s:\n      rule: \"PathPrefix(`/`)\"\n      priority: 1\n      entryPoints: [web, websecure]\n"+
			"      service: %s\n", fallback.Name, fallback.Name)
	}
	if len(middlewares) > 0 {
		b.WriteString("  middlewares:\n")
		for _, mw := range middlewares {
			b.WriteString(mw)
		}
	}
	b.WriteString("  services:\n")
	all := backends
	if fallback != nil {
		all = append(slices.Clone(backends), *fallback)
	}
	for _, be := range all {
		fmt.Fprintf(&b, "    %s:\n      loadBalancer:\n        servers:\n          - url: \"http://127.0.0.1:%s\"\n", be.Name, strconv.Itoa(be.Port))
	}
	return b.String()
}

func quoteAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strconv.Quote(s)
	}
	return out
}

func unit(user, group string) string {
	return `[Unit]
Description=Traefik
Documentation=https://doc.traefik.io/traefik/
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=` + user + `
Group=` + group + `
ExecStart=/usr/local/bin/traefik --configFile=/etc/traefik/traefik.yml
Restart=always
WatchdogSec=1s
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`
}
