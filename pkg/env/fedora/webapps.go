package fedora

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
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
//   - Docker CE from Docker's repository beside the distribution's Podman, its
//     API opened on 2375 by a systemd drop-in for a CI runner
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

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: "/opt/geoserver", Java: e.mb.Java, PID: e.mb.PID + 83, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))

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

	const dockerd = "/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock"
	e.docker = dockerapi.New(&dockerapi.Install{
		Started: e.BootTime.Add(24 * time.Second),
		// Docker CE 28.3.3 and the components its packages ship. The commit
		// IDs, Go version, and build time are from memory and unverified.
		Engine: dockerapi.Engine{
			BuildTime: time.Date(2025, 7, 25, 11, 34, 9, 0, time.UTC),
			Platform:  "Docker Engine - Community", Version: "28.3.3", APIVersion: "1.51", MinAPIVersion: "1.24",
			GitCommit: "bea959c", ClientCommit: "980b856", GoVersion: "go1.24.5",
			Containerd: "1.7.27", ContainerdCommit: "05044ec0a9a75232cad458027ca83437aae3f4da",
			Runc: "1.2.5", RuncCommit: "v1.2.5-0-g59923ef", Init: "0.19.0", InitCommit: "de40ad0",
			Buildx: "v0.26.1", Compose: "v2.39.1",
		},
		Hostname: e.Config.Hostname, OS: "Fedora Linux 42 (Server Edition)", OSVersion: "42", Kernel: kernelRelease, Arch: "x86_64",
		Dockerd:   "/usr/bin/dockerd",
		Args:      dockerd,
		ExecStart: "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
		Files: map[string]string{
			"/etc/systemd/system/docker.service.d/override.conf": "# gitlab-runner on ci-02 drives builds here\n" +
				"[Service]\nExecStart=\nExecStart=" + dockerd + "\n",
		},
		Security: []string{"name=seccomp,profile=builtin", "name=cgroupns"},
		Images: []dockerapi.Image{
			{Ref: "redis:7.4.5-alpine", Cmd: []string{"redis-server"}, Size: 41_400_000, Created: e.BootTime.AddDate(0, -3, -4)},
			{Ref: "alpine:latest", Cmd: []string{"/bin/sh"}, Size: 8_310_000, Created: e.BootTime.AddDate(0, -1, -21)},
		},
		Containers: []dockerapi.Container{{
			Created: installed.AddDate(0, 0, 30), Started: e.BootTime.Add(41 * time.Second),
			Name: "ops-redis", Image: "redis:7.4.5-alpine", User: "999",
			Cmd: []string{"docker-entrypoint.sh", "redis-server", "--appendonly", "yes"}, Args: "redis-server *:6379",
			IP: "172.17.0.2", Comm: "redis-server", ShimPID: 1138, PID: 1159, RSSKB: 14_220, VSZKB: 61_304,
		}},
		MemTotal: memTotalKB * 1024, NCPU: cpuCores, GID: 974, PID: 905, ContainerdPID: 862,
	})
	e.docker.Seed(nodes, installed.AddDate(0, 0, 28))

	e.Units = append(e.Units,
		debianriscv.Unit{
			Name: "containerd.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "containerd container runtime", MainPID: e.docker.ContainerdPID, Since: e.docker.Started.Add(-time.Second),
		},
		debianriscv.Unit{
			Name: "docker.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Docker Application Container Engine", MainPID: e.docker.PID, Since: e.docker.Started,
		},
		debianriscv.Unit{
			Name: "metabase.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Metabase server", MainPID: e.mb.PID, Since: e.mb.Started,
		},
		debianriscv.Unit{
			Name: "geoserver.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "GeoServer", MainPID: e.geo.PID, Since: e.geo.Started,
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

// NextJS returns the Next.js application this persona runs on port 3000.
func (e *Env) NextJS() *nextjs.App { return e.next }

// MovableType returns the Movable Type installation this persona serves.
func (e *Env) MovableType() *movabletype.App { return e.mt }

// Kestra returns the Kestra server this persona runs.
func (e *Env) Kestra() *kestra.App { return e.kestra }

// Docker returns the Docker Engine API decoy this persona runs on port 2375.
func (e *Env) Docker() *dockerapi.App { return e.docker }

// baseWebSites returns the other applications.
func (e *Env) baseWebSites() []webapp.Site {
	sites := e.mb.Sites()
	sites = append(sites, e.next.Sites()...)
	sites = append(sites, e.kestra.Sites()...)
	sites = append(sites, e.mt.Sites()...)
	return append(sites, e.docker.Sites()...)
}

// webDaemons returns the processes of every web application, in PID order.
func (e *Env) baseWebDaemons() []webapp.Daemon {
	ds := e.mt.Daemons()
	ds[0].VSZKB = 20_380 // the event MPM's parent runs no worker threads
	for i := range ds {
		ds[i].Args = "/usr/sbin/httpd -DFOREGROUND" // as systemd starts it, through the /usr/sbin link
	}
	ds = append(ds, e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon())
	ds = append(ds, e.docker.Daemons()...)
	ds = append(ds, e.pg.RPMDaemons()...)
	ds = append(ds, e.redis.Daemons()...)
	slices.SortFunc(ds, func(a, b webapp.Daemon) int { return a.PID - b.PID })
	return ds
}

// webListeners returns the web applications' listening sockets as lsof and
// fuser see them.
func (e *Env) webListeners() []solaris11.PortListener {
	var out []solaris11.PortListener
	ls := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), nil))
	for i := range ls {
		l := &ls[i]
		out = append(out, solaris11.PortListener{
			Command: l.Daemon.Comm, User: l.Daemon.User, Proto: "TCP",
			Addr: "*:" + strconv.Itoa(l.Port), Port: l.Port, PID: l.Daemon.PID,
		})
	}
	return out
}

// listenAddr returns how ss shows a daemon's listening address: Jetty,
// dockerd, and PostgreSQL (which binds IPv6 separately) bind 0.0.0.0, the
// others the IPv6 wildcard, which also takes IPv4.
func listenAddr(d *webapp.Daemon, port int) (ss, netstat, proto string) {
	if d.Comm == "dockerd" || d.Comm == "postmaster" || d.Comm == "java" && (port == metabase.HTTPPort || port == metabase.HTTPSPort) {
		return "0.0.0.0:" + strconv.Itoa(port), "0.0.0.0:" + strconv.Itoa(port), "tcp "
	}
	return "*:" + strconv.Itoa(port), ":::" + strconv.Itoa(port), "tcp6"
}

// backlog returns the listen backlog a daemon asks for on port: the JDK's
// default of 50 for Jetty, somaxconn for Netty and Go, and 511 for Apache and
// Node.
func backlog(d *webapp.Daemon, port int) int {
	switch {
	case d.Comm == "dockerd", d.Comm == "java" && (port == kestra.Port || port == kestra.ManagementPort):
		return 4096
	case d.Comm == "postmaster": // twice its backends
		return 244
	case d.Comm == "java":
		return 50
	default:
		return 511
	}
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site     { return e.geo.WithSites(e.baseWebSites()) }
func (e *Env) webDaemons() []webapp.Daemon { return append(e.baseWebDaemons(), e.geo.Daemon()) }
