package fedora

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/kestra"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Installed software versions.
const (
	httpdServer  = "Apache/2.4.63 (Fedora Linux)"
	httpdBuilt   = "Jul 24 2025 00:00:00"
	nodeVersion  = "v22.19.0"
	java21       = "/usr/lib/jvm/java-21-openjdk/bin/java"
	java21String = "openjdk version \"21.0.8\" 2025-07-15\n" +
		"OpenJDK Runtime Environment (Red_Hat-21.0.8.0.9-1) (build 21.0.8+9)\n" +
		"OpenJDK 64-Bit Server VM (Red_Hat-21.0.8.0.9-1) (build 21.0.8+9, mixed mode, sharing)"
)

// addWebApps installs the web applications this host runs:
//   - Metabase on Eclipse Temurin 17 from the Adoptium repository (80, 443)
//   - a Next.js portal on Fedora's nodejs22 (3000)
//   - Kestra on java-21-openjdk (8080, 8081)
//   - Apache httpd serving an unfinished Movable Type (8000)
//
// It adds their accounts, files, and systemd units.
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -64)
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(38 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      985,
		GID:      985,
		GECOS:    "Metabase BI",
		Shell:    "/sbin/nologin",
		Dir:      "/opt/metabase",
		Java:     "/usr/lib/jvm/temurin-17-jdk/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"17.0.13\" 2024-10-15\n" +
			"OpenJDK Runtime Environment Temurin-17.0.13+11 (build 17.0.13+11)\n" +
			"OpenJDK 64-Bit Server VM Temurin-17.0.13+11 (build 17.0.13+11, mixed mode, sharing)",
		ConfigFile: "/etc/sysconfig/metabase",
		LogFile:    "/var/log/metabase.log",
		PID:        1047,
		Init:       metabase.Systemd,
	})
	e.mb.Seed(nodes, installed)

	e.next = nextjs.New(&nextjs.Install{
		Started: e.BootTime.Add(41 * time.Second),
		Account: webapp.Account{
			Name: "opsportal", GECOS: "Operations portal (Next.js)", Shell: "/sbin/nologin", UID: 984, GID: 984,
		},
		Hostname:    e.Config.Hostname,
		Title:       "Operations Portal",
		Name:        "opsportal",
		Dir:         "/srv/opsportal",
		Node:        "/usr/bin/node-22",
		NodeLink:    "/usr/bin/node",
		NodeVersion: nodeVersion,
		Comm:        "next-server (v1",
		LogFile:     "/var/log/opsportal/next.log",
		PID:         1093,
		Init:        webapp.Systemd,
	})
	e.next.Seed(nodes, installed.AddDate(0, 0, 9))

	e.kestra = kestra.New(&kestra.Install{
		Started: e.BootTime.Add(44 * time.Second),
		Account: webapp.Account{
			Name: "kestra", GECOS: "Kestra orchestrator", Shell: "/sbin/nologin", UID: 983, GID: 983,
		},
		Hostname:    e.Config.Hostname,
		Dir:         "/opt/kestra",
		Java:        java21,
		JavaVersion: java21String,
		LogFile:     "/var/log/kestra/kestra.log",
		PID:         1121,
		Init:        webapp.Systemd,
	})
	e.kestra.Seed(nodes, installed.AddDate(0, 0, 23))

	mtInstalled := installed.AddDate(0, 0, 37)
	webapp.AddAccount(nodes, webapp.Account{
		Name: "apache", GECOS: "Apache", Home: "/usr/share/httpd", Shell: "/sbin/nologin", UID: 48, GID: 48,
	}, mtInstalled)
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(36 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: httpdServer,
		HttpdBuilt:   httpdBuilt,
		Httpd:        "/usr/bin/httpd", // Fedora 42 merged /usr/sbin into /usr/bin
		Comm:         "httpd",
		HttpdArgs:    "-DFOREGROUND",
		User:         "apache",
		Group:        "apache",
		ConfFile:     "/etc/httpd/conf.d/mt.conf",
		CGIDir:       "/var/www/cgi-bin/mt",
		StaticDir:    "/var/www/html/mt-static",
		DocRoot:      "/var/www/html",
		Perl:         "/usr/bin/perl",
		IndexHTML: "<!doctype html>\n<html>\n<head>\n<title>Test Page for the HTTP Server on Fedora</title>\n</head>\n" +
			"<body>\n<h1><strong>Fedora</strong> Test Page</h1>\n<p>This page is used to test the proper operation of " +
			"an HTTP server after it has been installed on a Fedora system.</p>\n</body>\n</html>\n",
		PIDs: []int{1031, 1052, 1053, 1054},
		Port: 8000,
		Init: webapp.Systemd,
	})
	e.mt.Seed(nodes, mtInstalled)
	seedHttpd(nodes, mtInstalled)

	e.Units = append(e.Units,
		debianriscv.Unit{
			Name: "metabase.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Metabase server", MainPID: e.mb.PID, Since: e.mb.Started,
		},
		debianriscv.Unit{
			Name: "opsportal.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Operations Portal (Next.js)", MainPID: e.next.PID, Since: e.next.Started,
		},
		debianriscv.Unit{
			Name: "kestra.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Kestra workflow orchestrator", MainPID: e.kestra.PID, Since: e.kestra.Started,
		},
		debianriscv.Unit{
			Name: "httpd.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "The Apache HTTP Server", MainPID: e.mt.PIDs[0], Since: e.mt.Started,
		},
	)
}

// seedHttpd writes the parts of Fedora's httpd package Apache needs: the
// main configuration, with Listen 80 given up to Metabase, and the
// distribution's unit.
func seedHttpd(nodes map[string]*vfs.Node, mtime time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: mtime}
	if !f.Exists("/etc/httpd/conf/httpd.conf") {
		f.File("/etc/httpd/conf/httpd.conf", "root", "root", 0o644, strings.Join([]string{
			"#",
			"# This is the main Apache HTTP server configuration file.",
			"#",
			`ServerRoot "/etc/httpd"`,
			"",
			"# Metabase holds :80 on this host; sites Listen on their own ports in conf.d.",
			"#Listen 80",
			"",
			"Include conf.modules.d/*.conf",
			"",
			"User apache",
			"Group apache",
			"",
			"ServerAdmin root@localhost",
			`DocumentRoot "/var/www/html"`,
			"",
			`ErrorLog "logs/error_log"`,
			"LogLevel warn",
			"",
			"AddDefaultCharset UTF-8",
			"EnableSendfile on",
			"",
			"IncludeOptional conf.d/*.conf",
			"",
		}, "\n"))
	}
	const unit = "/usr/lib/systemd/system/httpd.service"
	if !f.Exists(unit) {
		f.File(unit, "root", "root", 0o644, "[Unit]\nDescription=The Apache HTTP Server\nWants=httpd-init.service\n"+
			"After=network.target remote-fs.target nss-lookup.target httpd-init.service\nDocumentation=man:httpd.service(8)\n\n"+
			"[Service]\nType=notify\nEnvironment=LANG=C\n\nExecStart=/usr/sbin/httpd $OPTIONS -DFOREGROUND\n"+
			"ExecReload=/usr/sbin/httpd $OPTIONS -k graceful\n# Send SIGWINCH for graceful stop\nKillSignal=SIGWINCH\n"+
			"KillMode=mixed\nPrivateTmp=true\nOOMPolicy=continue\n\n[Install]\nWantedBy=multi-user.target\n")
	}
	f.Link("/etc/systemd/system/multi-user.target.wants/httpd.service", unit)
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site {
	sites := e.mb.Sites()
	sites = append(sites, e.next.Sites()...)
	sites = append(sites, e.kestra.Sites()...)
	return append(sites, e.mt.Sites()...)
}

// webDaemons returns the processes of every web application, in PID order.
func (e *Env) webDaemons() []webapp.Daemon {
	ds := e.mt.Daemons()
	ds[0].VSZKB = 20_380 // the event MPM's parent runs no worker threads
	for i := range ds {
		ds[i].Args = "/usr/sbin/httpd -DFOREGROUND" // as systemd starts it, through the /usr/sbin link
	}
	ds = append(ds, e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon())
	slices.SortFunc(ds, func(a, b webapp.Daemon) int { return a.PID - b.PID })
	return ds
}

// webListeners returns the web applications' listening sockets as lsof and
// fuser see them.
func (e *Env) webListeners() []solaris11.PortListener {
	var out []solaris11.PortListener
	ls := webapp.Listeners(e.webDaemons())
	for i := range ls {
		l := &ls[i]
		out = append(out, solaris11.PortListener{
			Command: l.Daemon.Comm, User: l.Daemon.User, Proto: "TCP",
			Addr: "*:" + strconv.Itoa(l.Port), Port: l.Port, PID: l.Daemon.PID,
		})
	}
	return out
}

// listenAddr returns how ss shows a daemon's listening address: Jetty binds
// 0.0.0.0, the others the IPv6 wildcard, which also takes IPv4.
func listenAddr(d *webapp.Daemon, port int) (ss, netstat, proto string) {
	if d.Comm == "java" && (port == metabase.HTTPPort || port == metabase.HTTPSPort) {
		return "0.0.0.0:" + strconv.Itoa(port), "0.0.0.0:" + strconv.Itoa(port), "tcp "
	}
	return "*:" + strconv.Itoa(port), ":::" + strconv.Itoa(port), "tcp6"
}

// backlog returns the listen backlog a daemon asks for on port: the JDK's
// default of 50 for Jetty, somaxconn for Netty, and 511 for Apache and Node.
func backlog(d *webapp.Daemon, port int) int {
	switch {
	case d.Comm == "java" && (port == kestra.Port || port == kestra.ManagementPort):
		return 4096
	case d.Comm == "java":
		return 50
	default:
		return 511
	}
}
