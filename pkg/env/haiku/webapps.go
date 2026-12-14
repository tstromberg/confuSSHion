package haiku

import (
	"slices"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// addWebApps installs the persona's web applications, all from HaikuPorts
// and all running as "user", since Haiku is single-user:
//   - Metabase on openjdk17, ports 80 and 443
//   - a Next.js site on nodejs20, port 3000
//   - Apache serving an unfinished Movable Type, port 8000
//
// Each is started by a user launch job.
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(29 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "user",
		Group:    "root",
		Dir:      "/boot/home/metabase",
		Java:     "/boot/system/lib/openjdk17/bin/java",
		JavaLink: "/boot/system/bin/java",
		JavaVersion: "openjdk version \"17.0.12\" 2024-07-16\n" +
			"OpenJDK Runtime Environment (build 17.0.12+7-haiku)\n" +
			"OpenJDK 64-Bit Server VM (build 17.0.12+7-haiku, mixed mode)",
		ConfigFile: "/boot/home/config/settings/metabase.env",
		LogFile:    "/boot/home/metabase/metabase.log",
		PID:        347,
		Init:       metabase.HaikuLaunch,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -36))

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: "/boot/home/geoserver", Java: e.mb.Java, PID: e.mb.PID + 20000, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))

	const gallery = "/boot/home/gallery"
	e.next = nextjs.New(&nextjs.Install{
		Started:     e.BootTime.Add(31 * time.Second),
		Account:     webapp.Account{Name: "user", Group: "root"},
		Hostname:    e.Config.Hostname,
		Title:       "Shredder Photo Gallery",
		Name:        "gallery",
		Dir:         gallery,
		Node:        "/boot/system/bin/node",
		NodeVersion: "v20.18.3",
		Comm:        "node",
		// libuv cannot retitle processes on Haiku, so ps shows the real argv.
		Args:    "/boot/system/bin/node " + gallery + "/node_modules/next/dist/bin/next start -p 3000",
		LogFile: gallery + "/next.log",
		PID:     352,
		Init:    webapp.HaikuLaunch,
	})
	e.next.Seed(nodes, e.BootTime.AddDate(0, 0, -21))

	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(27 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: "Apache/2.4.62 (Unix)",
		HttpdBuilt:   "Aug 14 2024 10:12:51",
		Httpd:        "/boot/system/bin/httpd",
		Comm:         "httpd",
		HttpdArgs:    "-k start",
		User:         "user",
		Group:        "root",
		ConfFile:     "/boot/system/settings/apache/extra/movabletype.conf",
		CGIDir:       "/boot/home/www/cgi-bin/mt",
		StaticDir:    "/boot/home/www/htdocs/mt-static",
		DocRoot:      "/boot/home/www/htdocs",
		Perl:         "/boot/system/bin/perl",
		PIDs:         []int{338, 340, 341},
		Port:         8000,
		Init:         webapp.HaikuLaunch,
		Service:      "apache",
	})
	e.mt.Seed(nodes, e.BootTime.AddDate(0, 0, -9))
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// NextJS returns the Next.js application this persona runs on port 3000.
func (e *Env) NextJS() *nextjs.App { return e.next }

// MovableType returns the Movable Type installation this persona serves.
func (e *Env) MovableType() *movabletype.App { return e.mt }

// baseWebSites returns the other applications.
func (e *Env) baseWebSites() []webapp.Site {
	return append(append(e.mb.Sites(), e.next.Sites()...), e.mt.Sites()...)
}

// webDaemons returns the web applications' processes, and PostgreSQL's and
// Redis's, in PID order. Haiku has no separate root account, so every team
// shows as "user".
func (e *Env) baseWebDaemons() []webapp.Daemon {
	ds := slices.Concat([]webapp.Daemon{e.mb.Daemon(), e.next.Daemon()}, e.mt.Daemons(), e.pgDaemons(), e.redis.Daemons())
	for i := range ds {
		ds[i].User = "user"
	}
	slices.SortFunc(ds, func(a, b webapp.Daemon) int { return a.PID - b.PID })
	return ds
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site     { return e.geo.WithSites(e.baseWebSites()) }
func (e *Env) webDaemons() []webapp.Daemon { return append(e.baseWebDaemons(), e.geo.Daemon()) }
