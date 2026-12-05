package debianriscv

import (
	"cmp"
	"slices"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/kestra"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Web daemon process IDs, chosen around the persona's own.
const (
	apachePID = 529
	nextPID   = 544
	kestraPID = 561
	wwwDataID = 33
)

// addWebApps installs the persona's web applications, each with its account,
// files, process, and systemd unit, and runs after the persona's processes
// and units are built:
//   - Metabase on Eclipse Temurin 17, which publishes riscv64 builds (80/443)
//   - the build dashboard, a Next.js app on Debian's nodejs 20 (3000)
//   - Kestra on Debian's OpenJDK 21, whose riscv64 port is a full HotSpot (8080/8081)
//   - Apache serving an unfinished Movable Type (8000)
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(47 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      111,
		GID:      116,
		GECOS:    "Metabase BI,,,",
		Shell:    "/usr/sbin/nologin",
		Dir:      "/opt/metabase",
		Java:     "/usr/lib/jvm/temurin-17-jdk-riscv64/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"17.0.13\" 2024-10-15\n" +
			"OpenJDK Runtime Environment Temurin-17.0.13+11 (build 17.0.13+11)\n" +
			"OpenJDK 64-Bit Server VM Temurin-17.0.13+11 (build 17.0.13+11, mixed mode, sharing)",
		ConfigFile: "/etc/default/metabase",
		LogFile:    "/var/log/metabase.log",
		PID:        497,
		Init:       metabase.Systemd,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -58))

	e.next = nextjs.New(&nextjs.Install{
		Started:     e.BootTime.Add(51 * time.Second),
		Account:     webapp.Account{Name: "dashboard", UID: 112, GID: 117, GECOS: "Build Dashboard,,,", Shell: "/usr/sbin/nologin"},
		Hostname:    e.Config.Hostname,
		Title:       "RISC-V Build Dashboard",
		Name:        "dashboard",
		Dir:         "/srv/dashboard",
		Node:        "/usr/bin/node",
		NodeLink:    "/usr/bin/nodejs",
		NodeVersion: "v20.19.2",
		Comm:        "next-server (v1",
		LogFile:     "/var/log/dashboard/next.log",
		PID:         nextPID,
		Init:        webapp.Systemd,
	})
	e.next.Seed(nodes, e.BootTime.AddDate(0, 0, -44))

	e.kestra = kestra.New(&kestra.Install{
		Started:  e.BootTime.Add(55 * time.Second),
		Account:  webapp.Account{Name: "kestra", UID: 113, GID: 118, GECOS: "Kestra,,,", Shell: "/usr/sbin/nologin"},
		Hostname: e.Config.Hostname,
		Dir:      "/opt/kestra",
		Java:     "/usr/lib/jvm/java-21-openjdk-riscv64/bin/java",
		JavaVersion: "openjdk version \"21.0.8\" 2025-07-15\n" +
			"OpenJDK Runtime Environment (build 21.0.8+9-Debian-1)\n" +
			"OpenJDK 64-Bit Server VM (build 21.0.8+9-Debian-1, mixed mode, sharing)",
		LogFile: "/var/log/kestra/kestra.log",
		PID:     kestraPID,
		Init:    webapp.Systemd,
	})
	e.kestra.Seed(nodes, e.BootTime.AddDate(0, 0, -37))

	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(39 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: "Apache/2.4.65 (Debian)",
		HttpdBuilt:   "2025-07-29T09:11:47",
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
		IndexHTML:    DefaultApachePage("Debian"),
		PIDs:         []int{apachePID, apachePID + 2, apachePID + 3},
		Port:         8000,
		Init:         webapp.Systemd,
		Service:      "apache2",
	})
	installed := e.BootTime.AddDate(0, 0, -23)
	e.mt.Seed(nodes, installed)
	EnableApacheSite(nodes, "movabletype", installed)

	daemons := e.webDaemons()
	for i := range daemons {
		d := &daemons[i]
		e.Processes = append(e.Processes, Process{
			PID: d.PID, PPID: d.PPID, UID: e.webUID(d.User), User: d.User, TTY: "?", Stat: DaemonStat(*d), Start: d.Started,
			VSZKB: d.VSZKB, RSSKB: d.RSSKB, CPUTime: d.CPU, Cmd: d.Comm, Args: d.Args,
		})
	}
	slices.SortStableFunc(e.Processes, func(a, b Process) int { return cmp.Compare(a.PID, b.PID) })
	e.Units = append(e.Units,
		Unit{
			Name: "apache2.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "The Apache HTTP Server", MainPID: apachePID, Since: e.mt.Started,
		},
		Unit{
			Name: "dashboard.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "RISC-V Build Dashboard (Next.js)", MainPID: nextPID, Since: e.next.Started,
		},
		Unit{
			Name: "kestra.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Kestra workflow orchestrator", MainPID: kestraPID, Since: e.kestra.Started,
		},
		Unit{
			Name: "metabase.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Metabase server", MainPID: e.mb.PID, Since: e.mb.Started,
		},
	)
}

// webUID returns the user ID a web daemon runs as.
func (e *Env) webUID(user string) int {
	switch user {
	case e.mb.User:
		return e.mb.UID
	case e.next.Account.Name:
		return e.next.Account.UID
	case e.kestra.Account.Name:
		return e.kestra.Account.UID
	case "www-data":
		return wwwDataID
	default:
		return 0
	}
}

// webDaemons returns every web application's processes.
func (e *Env) webDaemons() []webapp.Daemon {
	return append([]webapp.Daemon{e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon()}, e.mt.Daemons()...)
}

// webSockets returns the web daemons' listening sockets as ss and netstat
// show them: Jetty bound to IPv4 as Metabase's MB_JETTY_HOST sets it, the
// rest on the dual-stack wildcard.
func (e *Env) webSockets() []WebSocket {
	listeners := webapp.Listeners(e.webDaemons())
	socks := make([]WebSocket, 0, len(listeners))
	for i := range listeners {
		l := listeners[i]
		s := WebSocket{Listener: l, Addr: "::", Backlog: 511, FD: 21 + i}
		switch l.Port {
		case metabase.HTTPPort, metabase.HTTPSPort:
			s.Addr, s.Backlog, s.FD = "0.0.0.0", 50, 38+i
		case kestra.Port, kestra.ManagementPort:
			s.Backlog = 4096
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
	return slices.Concat(e.mb.Sites(), e.next.Sites(), e.kestra.Sites(), e.mt.Sites())
}
