package openbsdarm64

import (
	"fmt"
	"slices"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/kestra"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Installed packages the web applications run on.
const (
	apacheVersion = "2.4.65"
	nodeVersion   = "v22.19.0"
	jdk21Version  = "21.0.8"
)

// addWebApps installs the persona's web applications:
//   - Metabase on 80 and 443, under rc.d on the jdk-17 package. OpenBSD
//     reserves ports below 1024 for root, so the JVM runs as root.
//   - A Next.js portal on 3000, on the node package.
//   - Kestra on 8080 and 8081, on the jdk-21 package.
//   - The apache-httpd package serving Movable Type on 8000.
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(39 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "root",
		Group:    "wheel",
		Dir:      "/var/metabase",
		Java:     "/usr/local/jdk-17/bin/java",
		JavaVersion: "openjdk version \"17.0.13\" 2024-10-15\n" +
			"OpenJDK Runtime Environment (build 17.0.13+11-1)\n" +
			"OpenJDK 64-Bit Server VM (build 17.0.13+11-1, mixed mode)",
		ConfigFile: "/etc/metabase.env",
		LogFile:    "/var/log/metabase.log",
		PID:        437,
		Init:       metabase.OpenBSDRC,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -77))

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: "/var/geoserver", Java: e.mb.Java, PID: e.mb.PID + 20000, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))

	e.next = nextjs.New(&nextjs.Install{
		Started:     e.BootTime.Add(44 * time.Second),
		Account:     webapp.Account{Name: "portal", GECOS: "Edge Portal", Shell: "/sbin/nologin", UID: 1005, GID: 1005},
		Hostname:    e.Config.Hostname,
		Title:       "Edge Device Portal",
		Name:        "portal",
		Dir:         "/var/portal",
		Node:        "/usr/local/bin/node",
		NodeVersion: nodeVersion,
		Comm:        "node",
		Args:        "node: next-server (v" + nextjs.Version + ") (node)",
		LogFile:     "/var/log/portal.log",
		PID:         61204,
		Init:        webapp.OpenBSDRC,
	})
	e.next.Seed(nodes, e.BootTime.AddDate(0, 0, -41))

	e.kestra = kestra.New(&kestra.Install{
		Started:  e.BootTime.Add(47 * time.Second),
		Account:  webapp.Account{Name: "kestra", GECOS: "Kestra", Shell: "/sbin/nologin", UID: 1006, GID: 1006},
		Hostname: e.Config.Hostname,
		Dir:      "/usr/local/kestra",
		Java:     "/usr/local/jdk-21/bin/java",
		JavaVersion: "openjdk version \"" + jdk21Version + "\" 2025-07-15\n" +
			"OpenJDK Runtime Environment (build " + jdk21Version + "+9-1)\n" +
			"OpenJDK 64-Bit Server VM (build " + jdk21Version + "+9-1, mixed mode)",
		LogFile: "/var/log/kestra.log",
		PID:     30877,
		Init:    webapp.OpenBSDRC,
	})
	e.kestra.Seed(nodes, e.BootTime.AddDate(0, 0, -29))

	// The apache-httpd package installs as httpd2, beside base httpd(8), and
	// runs its children as www, which the base system already has.
	installed := e.BootTime.AddDate(0, 0, -63)
	webapp.AddAccount(nodes, webapp.Account{
		Name: "www", GECOS: "HTTP Server", Home: "/var/www", Shell: "/sbin/nologin", UID: 67, GID: 67,
	}, installed)
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(31 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: "Apache/" + apacheVersion + " (Unix)",
		HttpdBuilt:   "Sep 28 2026 09:41:17",
		Httpd:        "/usr/local/sbin/httpd2",
		Comm:         "httpd2",
		User:         "www",
		Group:        "www",
		RootGroup:    "wheel",
		ConfFile:     "/etc/apache2/extra/movabletype.conf",
		CGIDir:       "/var/www/cgi-bin/mt",
		StaticDir:    "/var/www/htdocs/mt-static",
		DocRoot:      "/var/www/htdocs",
		Perl:         "/usr/bin/perl",
		PIDs:         []int{71455, 4210, 88613, 15032},
		Port:         8000,
		Init:         webapp.OpenBSDRC,
		Service:      "apache2",
	})
	e.mt.Seed(nodes, installed)
	// Use the rc.d script the package ships rather than a generic one.
	webapp.Replace(nodes, "/etc/rc.d/apache2", "#!/bin/ksh\n\ndaemon=\"/usr/local/sbin/httpd2\"\n\n"+
		". /etc/rc.d/rc.subr\n\nrc_reload() {\n\t${daemon} -k graceful\n}\n\nrc_cmd $1\n", installed)
	// The stock configuration, with its Listen 80 commented out because
	// Metabase holds that port.
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "wheel", MTime: installed}
	f.File("/etc/apache2/httpd2.conf", "root", "wheel", 0o644, "ServerRoot \"/usr/local\"\n#Listen 80\n"+
		"LoadModule mpm_prefork_module lib/apache2/mod_mpm_prefork.so\nLoadModule cgi_module lib/apache2/mod_cgi.so\n"+
		"LoadModule alias_module lib/apache2/mod_alias.so\nLoadModule dir_module lib/apache2/mod_dir.so\n"+
		"LoadModule mime_module lib/apache2/mod_mime.so\nLoadModule authz_core_module lib/apache2/mod_authz_core.so\n\n"+
		"User www\nGroup www\nServerAdmin root@"+e.Config.Hostname+"\nDocumentRoot \"/var/www/htdocs\"\n"+
		"ErrorLog \"/var/www/logs/error_log\"\nLogLevel warn\nInclude /etc/apache2/extra/movabletype.conf\n")
	f.Dir("/var/www/logs", "root", "daemon", 0o755)
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// NextJS returns the Next.js application this persona runs on port 3000.
func (e *Env) NextJS() *nextjs.App { return e.next }

// MovableType returns the Movable Type installation this persona serves.
func (e *Env) MovableType() *movabletype.App { return e.mt }

// Kestra returns the Kestra server this persona runs.
func (e *Env) Kestra() *kestra.App { return e.kestra }

// baseWebSites returns the other applications.
func (e *Env) baseWebSites() []webapp.Site {
	return append(append(append(e.mb.Sites(), e.next.Sites()...), e.kestra.Sites()...), e.mt.Sites()...)
}

// webDaemons returns the web applications' processes, and PostgreSQL's and
// Redis's, in PID-table order. Redis retitles itself with setproctitle(3),
// which prefixes the program name, and ps shows the command name after it.
func (e *Env) baseWebDaemons() []webapp.Daemon {
	rd := e.redis.Daemons()
	rd[0].Args = "redis-server: " + rd[0].Args + " (redis-server)"
	return slices.Concat([]webapp.Daemon{e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon()}, e.mt.Daemons(), e.pgDaemons(), rd)
}

// topSize formats kilobytes as top(1) does.
func topSize(kb int) string {
	if kb >= 10*1024 {
		return fmt.Sprintf("%dM", kb/1024)
	}
	return fmt.Sprintf("%dK", kb)
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site     { return e.geo.WithSites(e.baseWebSites()) }
func (e *Env) webDaemons() []webapp.Daemon { return append(e.baseWebDaemons(), e.geo.Daemon()) }
