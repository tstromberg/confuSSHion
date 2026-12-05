package ubuntuamd64

import (
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/kestra"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Web daemon process IDs, chosen around the persona's own.
const (
	apachePID = 1052
	nextPID   = 1071
	kestraPID = 1120
)

// addWebApps installs the persona's web applications as systemd services,
// each with its account, files, and unit:
//   - Metabase on the distribution's OpenJDK 11 (80/443)
//   - the model registry portal, a Next.js app on NodeSource's Node.js 22 (3000)
//   - Kestra on the distribution's OpenJDK 21 (8080/8081)
//   - Apache serving an unfinished Movable Type (8000), bound to the host
//     address because the inference worker's docker-proxy holds 127.0.0.1:8000
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(41 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      995,
		GID:      995,
		GECOS:    "Metabase BI",
		Shell:    "/usr/sbin/nologin",
		Dir:      "/opt/metabase",
		Java:     "/usr/lib/jvm/java-11-openjdk-amd64/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"11.0.25\" 2024-10-15\n" +
			"OpenJDK Runtime Environment (build 11.0.25+9-post-Ubuntu-1ubuntu124.04)\n" +
			"OpenJDK 64-Bit Server VM (build 11.0.25+9-post-Ubuntu-1ubuntu124.04, mixed mode, sharing)",
		ConfigFile: "/etc/default/metabase",
		LogFile:    "/var/log/metabase.log",
		PID:        1098,
		Init:       metabase.Systemd,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -96))

	e.next = nextjs.New(&nextjs.Install{
		Started:     e.BootTime.Add(44 * time.Second),
		Account:     webapp.Account{Name: "portal", UID: 994, GID: 994, GECOS: "Model Registry Portal", Shell: "/usr/sbin/nologin"},
		Hostname:    e.Config.Hostname,
		Title:       "Model Registry Portal",
		Name:        "portal",
		Dir:         "/srv/portal",
		Node:        "/usr/bin/node",
		NodeVersion: "v22.21.1",
		Comm:        "next-server (v1",
		LogFile:     "/var/log/portal/next.log",
		PID:         nextPID,
		Init:        webapp.Systemd,
	})
	e.next.Seed(nodes, e.BootTime.AddDate(0, 0, -61))

	e.kestra = kestra.New(&kestra.Install{
		Started:  e.BootTime.Add(49 * time.Second),
		Account:  webapp.Account{Name: "kestra", UID: 993, GID: 993, GECOS: "Kestra", Shell: "/usr/sbin/nologin"},
		Hostname: e.Config.Hostname,
		Dir:      "/opt/kestra",
		Java:     "/usr/lib/jvm/java-21-openjdk-amd64/bin/java",
		JavaVersion: "openjdk version \"21.0.8\" 2025-07-15\n" +
			"OpenJDK Runtime Environment (build 21.0.8+9-Ubuntu-0ubuntu124.04.1)\n" +
			"OpenJDK 64-Bit Server VM (build 21.0.8+9-Ubuntu-0ubuntu124.04.1, mixed mode, sharing)",
		LogFile: "/var/log/kestra/kestra.log",
		PID:     kestraPID,
		Init:    webapp.Systemd,
	})
	e.kestra.Seed(nodes, e.BootTime.AddDate(0, 0, -52))

	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(36 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: "Apache/2.4.58 (Ubuntu)",
		HttpdBuilt:   "2025-08-11T11:10:09",
		Httpd:        "/usr/sbin/apache2",
		Comm:         "apache2",
		HttpdArgs:    "-k start",
		User:         "www-data",
		Group:        "www-data",
		ConfFile:     "/etc/apache2/sites-available/movabletype.conf",
		CGIDir:       "/usr/lib/cgi-bin/mt",
		StaticDir:    "/var/www/html/mt-static",
		DocRoot:      "/var/www/html",
		Perl:         "/usr/bin/perl",
		IndexHTML:    debianriscv.DefaultApachePage("Ubuntu"),
		PIDs:         []int{apachePID, apachePID + 2, apachePID + 3},
		Port:         8000,
		Init:         webapp.Systemd,
		Service:      "apache2",
	})
	installed := e.BootTime.AddDate(0, 0, -19)
	e.mt.Seed(nodes, installed)
	const conf = "/etc/apache2/sites-available/movabletype.conf"
	if n, ok := nodes[conf]; ok {
		webapp.Replace(nodes, conf, strings.Replace(env.ReadNodeText(n), "\nListen 8000\n", "\nListen "+e.Config.IPv4+":8000\n", 1), installed)
	}
	debianriscv.EnableApacheSite(nodes, "movabletype", installed)

	e.Units = append(e.Units,
		debianriscv.Unit{
			Name: "apache2.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "The Apache HTTP Server", MainPID: apachePID, Since: e.mt.Started,
		},
		debianriscv.Unit{
			Name: "kestra.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Kestra workflow orchestrator", MainPID: kestraPID, Since: e.kestra.Started,
		},
		debianriscv.Unit{
			Name: "metabase.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Metabase server", MainPID: e.mb.PID, Since: e.mb.Started,
		},
		debianriscv.Unit{
			Name: "portal.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Model Registry Portal (Next.js)", MainPID: nextPID, Since: e.next.Started,
		},
	)
}

// webDaemons returns every web application's processes.
func (e *Env) webDaemons() []webapp.Daemon {
	return append([]webapp.Daemon{e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon()}, e.mt.Daemons()...)
}

// webSockets returns the web daemons' listening sockets as ss and netstat
// show them.
func (e *Env) webSockets() []debianriscv.WebSocket {
	listeners := webapp.Listeners(e.webDaemons())
	socks := make([]debianriscv.WebSocket, 0, len(listeners))
	for i := range listeners {
		l := listeners[i]
		s := debianriscv.WebSocket{Listener: l, Addr: "::", Backlog: 511, FD: 21 + i}
		switch l.Port {
		case metabase.HTTPPort, metabase.HTTPSPort:
			s.Addr, s.Backlog, s.FD = "0.0.0.0", 50, 41+i
		case kestra.Port, kestra.ManagementPort:
			s.Backlog = 4096
		case e.mt.Port:
			s.Addr, s.FD = e.Config.IPv4, 3
		default:
		}
		socks = append(socks, s)
	}
	return socks
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site {
	mt := e.mt.Sites()
	for i := range mt {
		mt[i].Addr = e.Config.IPv4 // docker-proxy holds 127.0.0.1:8000
	}
	return slices.Concat(e.mb.Sites(), e.next.Sites(), e.kestra.Sites(), mt)
}
