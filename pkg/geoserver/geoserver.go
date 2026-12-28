// Package geoserver emulates GeoServer 2.25.1 and CVE-2024-36401.
// Java expressions are only parsed as data; commands go to the simulated shell.
package geoserver

import (
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Version is the vulnerable GeoServer release advertised by the decoy.
const Version = "2.25.1"

// Port is the default GeoServer HTTP port.
const Port = 8080

// Install reuses an installed JVM and service account on each platform.
type Install struct {
	Started                time.Time
	User, Group, Dir, Java string
	PID                    int
	Init                   webapp.Init
}

// App is one simulated GeoServer installation.
type App struct{ Install }

// New creates an instance backed by an installed JVM.
func New(in Install) *App { return &App{Install: in} }

func (a *App) join(p string) string {
	if a.Init == webapp.WindowsService {
		return strings.TrimRight(a.Dir, `\`) + `\` + strings.ReplaceAll(p, "/", `\`)
	}
	p = path.Join(a.Dir, p)
	if a.Init == webapp.OpenVMSStartup {
		p = strings.ToUpper(p)
	}
	return p
}

func (a *App) args() string {
	return fmt.Sprintf("-DGEOSERVER_DATA_DIR=%s -Djetty.http.port=%d -jar %s", a.join("data_dir"), Port, a.join("start.jar"))
}

// Sites returns the default HTTP listener.
func (a *App) Sites() []webapp.Site { return []webapp.Site{{App: a, Port: Port}} }

// Daemon describes the simulated JVM process.
func (a *App) Daemon() webapp.Daemon {
	return webapp.Daemon{
		Started: a.Started, App: "geoserver", User: a.User, Comm: "java", Args: a.Java + " " + a.args(),
		Ports: []int{Port}, CPU: max(time.Since(a.Started), 0) / 410, PID: a.PID, PPID: 1, RSSKB: 524288, VSZKB: 3145728,
	}
}

// Seed installs synthetic files and startup configuration.
func (a *App) Seed(nodes map[string]*vfs.Node, installed time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: webapp.RootGroup(nodes), MTime: installed}
	if a.Init == webapp.WindowsService {
		f.Owner, f.Group = "Administrator", "Administrators"
	}
	if a.Init == webapp.OpenVMSStartup {
		f.Owner, f.Group = "SYSTEM", "SYSTEM"
	}
	f.Dir(webapp.VFSPath(a.Dir), a.User, a.Group, 0o755)
	for _, p := range []string{
		"start.jar",
		"webapps/geoserver/WEB-INF/lib/gs-main-" + Version + ".jar",
		"webapps/geoserver/WEB-INF/lib/gt-complex-31.1.jar",
	} {
		f.Synthetic(webapp.VFSPath(a.join(p)), a.User, a.Group, 0o644, webapp.MagicJar, 1048576)
	}
	f.File(webapp.VFSPath(a.join("webapps/geoserver/WEB-INF/web.xml")), a.User, a.Group, 0o644,
		"<web-app><display-name>GeoServer</display-name></web-app>\n")
	f.File(webapp.VFSPath(a.join("start.ini")), a.User, a.Group, 0o644, "--module=http,webapp\njetty.http.port=8080\n")
	f.File(webapp.VFSPath(a.join("data_dir/global.xml")), a.User, a.Group, 0o644, "<global><settings><title>GeoServer</title></settings></global>\n")
	f.File(webapp.VFSPath(a.join("data_dir/logs/geoserver.log")), a.User, a.Group, 0o644,
		"INFO [org.geoserver] - GeoServer "+Version+" startup complete\n")
	webapp.Service{
		Name: "geoserver", Description: "GeoServer", User: a.User, Group: a.Group,
		Dir: a.Dir, Exec: a.Java, Args: a.args(), Match: "GEOSERVER_DATA_DIR", Init: a.Init,
	}.Write(&f)
	a.seedProc(&f)
}

func (a *App) seedProc(f *webapp.Files) {
	if a.Init == webapp.WindowsService || a.Init == webapp.OpenVMSStartup || a.PID <= 0 {
		return
	}
	if !f.Exists("/proc/self/environ") {
		return
	}
	dir := "/proc/" + strconv.Itoa(a.PID)
	vars := []string{
		"USER=" + a.User,
		"HOME=" + a.Dir,
		"PWD=" + a.Dir,
		"GEOSERVER_HOME=" + a.Dir,
		"GEOSERVER_DATA_DIR=" + a.join("data_dir"),
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	f.MTime = a.Started
	f.Dir(dir, a.User, a.Group, 0o555)
	f.ProcEnviron(dir, a.User, a.Group, vars)
	f.File(dir+"/cmdline", a.User, a.Group, 0o444, strings.Join(strings.Fields(a.Java+" "+a.args()), "\x00")+"\x00")
	f.File(dir+"/comm", a.User, a.Group, 0o444, "java\n")
	f.File(dir+"/status", a.User, a.Group, 0o444, fmt.Sprintf("Name:\tjava\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t%d\nNgid:\t0\n"+
		"Pid:\t%d\nPPid:\t1\nTracerPid:\t0\nThreads:\t36\n", a.PID, a.PID))
	f.Link(dir+"/cwd", a.Dir)
	f.Link(dir+"/exe", a.Java)
}

// WithSites shares the default listener with another application by context
// path. Both real decoy traffic and local curl use the same routing.
func (a *App) WithSites(sites []webapp.Site) []webapp.Site {
	out := append([]webapp.Site(nil), sites...)
	found := false
	for i := range out {
		// Common front-door ports expose the GeoServer context too, so HTTPS
		// scanners can reach it without replacing the root application.
		if out[i].Port == 80 || out[i].Port == 443 || out[i].Port == Port {
			out[i].App = contextApp{geo: a, other: out[i].App}
			found = found || out[i].Port == Port
		}
	}
	if !found {
		out = append(out, a.Sites()...)
	}
	return out
}

type contextApp struct {
	geo   *App
	other webapp.App
}

func (a contextApp) Daemons() []webapp.Daemon {
	return append([]webapp.Daemon{a.geo.Daemon()}, webapp.AppDaemons(a.other)...)
}

func (a contextApp) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if r.URL.Path == "/geoserver" || strings.HasPrefix(r.URL.Path, "/geoserver/") {
		return a.geo.Respond(r, body, run)
	}
	return a.other.Respond(r, body, run)
}

// Mounts implements webapp.Mounter.
func (*App) Mounts() []webapp.Mount { return []webapp.Mount{{Prefix: "/geoserver/"}} }
