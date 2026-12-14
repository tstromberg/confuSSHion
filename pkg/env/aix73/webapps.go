package aix73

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

// Installed runtimes the web applications run on.
const (
	apacheVersion = "2.4.64"
	nodeVersion   = "v20.18.1"
	semeru21      = "21.0.8.0"
)

// addWebApps installs the persona's web applications, each started from
// /etc/inittab:
//   - Metabase on 80 and 443, on IBM Semeru Runtime 11. AIX reserves ports
//     below 1024 for root, so the JVM runs as root.
//   - A Next.js portal on 3000, on the AIX Toolbox Node.js 20.
//   - Kestra on 8080 and 8081, on IBM Semeru Runtime 21.
//   - The AIX Toolbox Apache serving Movable Type on 8000.
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(73 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "root",
		Group:    "system",
		Dir:      "/opt/metabase",
		Java:     "/usr/java11_64/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"11.0.24\" 2024-07-16\n" +
			"IBM Semeru Runtime Open Edition 11.0.24.0 (build 11.0.24+8)\n" +
			"Eclipse OpenJ9 VM 11.0.24.0 (build openj9-0.46.0, JRE 11 AIX ppc64-64-Bit Compressed References " +
			"20240716_1048 (JIT enabled, AOT enabled)\n" +
			"OpenJ9   - 1a6f6128a\nOMR      - 840a9adba\nJCL      - 0f0b2bd4c49 based on jdk-11.0.24+8)",
		ConfigFile: "/etc/metabase.env",
		LogFile:    "/var/adm/metabase.log",
		PID:        3866722,
		Init:       metabase.AIXInittab,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -140))

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: "/opt/geoserver", Java: e.mb.Java, PID: e.mb.PID + 20000, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))

	e.next = nextjs.New(&nextjs.Install{
		Started:     e.BootTime.Add(81 * time.Second),
		Account:     webapp.Account{Name: "portal", GECOS: "Claims Portal", Shell: "/usr/bin/false", UID: 210, GID: 210},
		Hostname:    e.Config.Hostname,
		Title:       "Claims Self-Service Portal",
		Name:        "portal",
		Dir:         "/opt/portal",
		Node:        "/opt/nodejs/bin/node",
		NodeLink:    "/usr/bin/node",
		NodeVersion: nodeVersion,
		Comm:        "node",
		LogFile:     "/var/adm/portal.log",
		PID:         4128974,
		Init:        webapp.AIXInittab,
	})
	e.next.Seed(nodes, e.BootTime.AddDate(0, 0, -55))

	e.kestra = kestra.New(&kestra.Install{
		Started:  e.BootTime.Add(88 * time.Second),
		Account:  webapp.Account{Name: "kestra", GECOS: "Kestra", Shell: "/usr/bin/false", UID: 211, GID: 211},
		Hostname: e.Config.Hostname,
		Dir:      "/opt/kestra",
		Java:     "/usr/java21_64/bin/java",
		JavaVersion: "openjdk version \"21.0.8\" 2025-07-15 LTS\n" +
			"IBM Semeru Runtime Open Edition " + semeru21 + " (build 21.0.8+9-LTS)\n" +
			"Eclipse OpenJ9 VM " + semeru21 + " (build openj9-0.53.0, JRE 21 AIX ppc64-64-Bit Compressed References " +
			"20250715_581 (JIT enabled, AOT enabled)\n" +
			"OpenJ9   - 017819f167\nOMR      - 266a8c6f5\nJCL      - 3c3fd2b8b2c based on jdk-21.0.8+9)",
		LogFile: "/var/adm/kestra.log",
		PID:     3539190,
		Init:    webapp.AIXInittab,
	})
	e.kestra.Seed(nodes, e.BootTime.AddDate(0, 0, -33))

	// The AIX Toolbox httpd runs its children as apache, which its package
	// creates.
	installed := e.BootTime.AddDate(0, 0, -97)
	webapp.AddAccount(nodes, webapp.Account{
		Name: "apache", GECOS: "Apache", Home: "/var/www", Shell: "/usr/bin/false", UID: 212, GID: 212,
	}, installed)
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(64 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: "Apache/" + apacheVersion + " (Unix)",
		HttpdBuilt:   "Jul 21 2025 08:14:52",
		Httpd:        "/opt/freeware/sbin/httpd",
		Comm:         "httpd",
		HttpdArgs:    "-k start",
		User:         "apache",
		Group:        "apache",
		RootGroup:    "system",
		ConfFile:     "/opt/freeware/etc/httpd/conf.d/movabletype.conf",
		CGIDir:       "/var/www/cgi-bin/mt",
		StaticDir:    "/var/www/html/mt-static",
		DocRoot:      "/var/www/html",
		Perl:         "/usr/bin/perl",
		PIDs:         []int{2949302, 5112054, 5243138, 5374214},
		Port:         8000,
		Init:         webapp.AIXInittab,
		Service:      "httpd",
	})
	e.mt.Seed(nodes, installed)
	// Use the init script the Toolbox package ships rather than a generic one.
	webapp.Replace(nodes, "/etc/rc.d/init.d/httpd", "#!/usr/bin/ksh\n#\n# Startup script for the Apache HTTP Server\n#\n"+
		"case \"$1\" in\nstart)\n\t/opt/freeware/sbin/apachectl -k start\n\t;;\nstop)\n\t/opt/freeware/sbin/apachectl -k stop\n\t;;\n"+
		"restart)\n\t/opt/freeware/sbin/apachectl -k restart\n\t;;\n*)\n\techo \"Usage: $0 {start|stop|restart}\"\n\texit 1\n\t;;\nesac\n", installed)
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
// Redis's.
func (e *Env) baseWebDaemons() []webapp.Daemon {
	return slices.Concat([]webapp.Daemon{e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon()}, e.mt.Daemons(), e.pgDaemons(), e.redis.Daemons())
}

// psTime formats CPU time as AIX ps(1) does, minutes:seconds.
func psTime(d time.Duration) string {
	return fmt.Sprintf("%d:%02d", int(d.Minutes()), int(d.Seconds())%60)
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site     { return e.geo.WithSites(e.baseWebSites()) }
func (e *Env) webDaemons() []webapp.Daemon { return append(e.baseWebDaemons(), e.geo.Daemon()) }
