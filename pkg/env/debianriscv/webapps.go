package debianriscv

import (
	"cmp"
	"slices"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/kestra"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Web daemon process IDs, chosen around the persona's own.
const (
	containerdPID = 455
	dockerdPID    = 489
	apachePID     = 529
	nextPID       = 544
	kestraPID     = 561
	wwwDataID     = 33
)

// addWebApps installs the persona's web applications, each with its account,
// files, process, and systemd unit, and runs after the persona's processes
// and units are built:
//   - Metabase on Eclipse Temurin 17, which publishes riscv64 builds (80/443)
//   - the build dashboard, a Next.js app on Debian's nodejs 20 (3000)
//   - Kestra on Debian's OpenJDK 21, whose riscv64 port is a full HotSpot (8080/8081)
//   - Apache serving an unfinished Movable Type (8000)
//   - Debian's docker.io, its API opened on 2375 through DOCKER_OPTS so build
//     jobs on other workers can start containers here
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

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: "/opt/geoserver", Java: e.mb.Java, PID: e.mb.PID + 83, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))

	e.next = nextjs.New(&nextjs.Install{
		Started:       e.BootTime.Add(51 * time.Second),
		Account:       webapp.Account{Name: "dashboard", UID: 112, GID: 117, GECOS: "Build Dashboard,,,", Shell: "/usr/sbin/nologin"},
		Hostname:      e.Config.Hostname,
		Title:         "RISC-V Build Dashboard",
		Name:          "dashboard",
		Dir:           "/srv/dashboard",
		Node:          "/usr/bin/node",
		NodeLink:      "/usr/bin/nodejs",
		NodeVersion:   "v20.19.2",
		Comm:          "next-server (v1",
		LogFile:       "/var/log/dashboard/next.log",
		PID:           nextPID,
		Init:          webapp.Systemd,
		CloudMetadata: true,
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
		IndexHTML:    linuxcmd.DefaultApachePage("Debian"),
		PIDs:         []int{apachePID, apachePID + 2, apachePID + 3},
		Port:         8000,
		Init:         webapp.Systemd,
		Service:      "apache2",
	})
	installed := e.BootTime.AddDate(0, 0, -23)
	e.mt.Seed(nodes, installed)
	linuxcmd.EnableApacheSite(nodes, "movabletype", installed)

	e.docker = dockerapi.New(&dockerapi.Install{
		Started: e.BootTime.Add(21 * time.Second),
		// Debian's docker.io 26.1.5+dfsg1 and the trixie packages it depends
		// on. The commit IDs, Go version, and build time are unverified.
		Engine: dockerapi.Engine{
			BuildTime: time.Date(2025, 6, 7, 18, 12, 44, 0, time.UTC),
			Version:   "26.1.5+dfsg1", APIVersion: "1.45", MinAPIVersion: "1.24",
			GitCommit: "411e817", ClientCommit: "a72d7cd", GoVersion: "go1.24.4",
			Containerd: "1.7.24~ds1", ContainerdCommit: "1.7.24~ds1-6",
			Runc: "1.1.15+ds1", RuncCommit: "1.1.15+ds1-2", Init: "0.19.0",
		},
		Hostname: e.Config.Hostname, OS: "Debian GNU/Linux 13 (trixie)", OSVersion: "13", Kernel: kernelRelease, Arch: "riscv64",
		Dockerd:   "/usr/sbin/dockerd",
		Args:      "/usr/sbin/dockerd -H fd:// -H tcp://0.0.0.0:2375",
		ExecStart: "/usr/sbin/dockerd -H fd:// $DOCKER_OPTS",
		Files: map[string]string{
			"/etc/default/docker": "# Here in Debian, this file is sourced by:\n#   - /etc/init.d/docker (sysvinit)\n" +
				"#   - systemd's docker.service\n\n# Use of this file for configuring your Docker daemon is discouraged.\n\n" +
				"# Customize location of Docker binary (especially for development testing).\n#DOCKERD=\"/usr/local/bin/dockerd\"\n\n" +
				"# Use DOCKER_OPTS to modify the daemon startup options.\n#DOCKER_OPTS=\"--dns 8.8.8.8 --dns 8.8.4.4\"\n" +
				"# remote builds from rv-worker-02..04 (TODO: TLS)\nDOCKER_OPTS=\"-H tcp://0.0.0.0:2375\"\n",
		},
		Security: []string{"name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"},
		Images: []dockerapi.Image{
			{Ref: "rvbuild/apt-cacher-ng:3.7.4", Size: 96_400_000, Created: e.BootTime.AddDate(0, -1, -2)},
			{Ref: "debian:trixie-slim", Cmd: []string{"bash"}, Size: 79_800_000, Created: e.BootTime.AddDate(0, -1, -9)},
			{Ref: "alpine:latest", Cmd: []string{"/bin/sh"}, Size: 7_560_000, Created: e.BootTime.AddDate(0, -2, -3)},
		},
		Containers: []dockerapi.Container{{
			Created: e.BootTime.AddDate(0, -1, 0), Started: e.BootTime.Add(38 * time.Second),
			Name: "apt-cacher", Image: "rvbuild/apt-cacher-ng:3.7.4",
			Cmd: []string{"/usr/sbin/apt-cacher-ng", "-c", "/etc/apt-cacher-ng", "ForeGround=1"},
			IP:  "172.17.0.2", Comm: "apt-cacher-ng", ShimPID: 590, PID: 611, RSSKB: 21_408, VSZKB: 412_880,
		}},
		MemTotal: int64(e.Hardware.MemoryKB) * 1024, NCPU: e.Hardware.Cores, GID: 119, PID: dockerdPID, ContainerdPID: containerdPID,
	})
	e.docker.Seed(nodes, e.BootTime.AddDate(0, -1, -12))

	daemons := e.webDaemons()
	for i := range daemons {
		d := &daemons[i]
		e.Processes = append(e.Processes, Process{
			PID: d.PID, PPID: d.PPID, UID: e.webUID(d.User), User: d.User, TTY: "?", Stat: linuxcmd.DaemonStat(*d), Start: d.Started,
			VSZKB: d.VSZKB, RSSKB: d.RSSKB, CPUTime: d.CPU, Cmd: d.Comm, Args: d.Args,
		})
	}
	slices.SortStableFunc(e.Processes, func(a, b Process) int { return cmp.Compare(a.PID, b.PID) })
	e.Units = append(e.Units,
		linuxcmd.Unit{
			Name: "apache2.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "The Apache HTTP Server", MainPID: apachePID, Since: e.mt.Started,
		},
		linuxcmd.Unit{
			Name: "dashboard.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "RISC-V Build Dashboard (Next.js)", MainPID: nextPID, Since: e.next.Started,
		},
		linuxcmd.Unit{
			Name: "containerd.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "containerd container runtime", MainPID: containerdPID, Since: e.BootTime.Add(20 * time.Second),
		},
		linuxcmd.Unit{
			Name: "docker.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Docker Application Container Engine", MainPID: dockerdPID, Since: e.docker.Started,
		},
		linuxcmd.Unit{
			Name: "kestra.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Kestra workflow orchestrator", MainPID: kestraPID, Since: e.kestra.Started,
		},
		linuxcmd.Unit{
			Name: "metabase.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Metabase server", MainPID: e.mb.PID, Since: e.mb.Started,
		},
		linuxcmd.Unit{
			Name: "geoserver.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "GeoServer", MainPID: e.geo.PID, Since: e.geo.Started,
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
func (e *Env) baseWebDaemons() []webapp.Daemon {
	return slices.Concat([]webapp.Daemon{e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon()}, e.mt.Daemons(), e.docker.Daemons(), e.k3s.Daemons())
}

// webSockets returns the web daemons' listening sockets as ss and netstat
// show them: Jetty bound to IPv4 as Metabase's MB_JETTY_HOST sets it, the
// rest on the dual-stack wildcard.
func (e *Env) webSockets(fsys *vfs.FS) []linuxcmd.WebSocket {
	listeners := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), fsys))
	socks := make([]linuxcmd.WebSocket, 0, len(listeners))
	for i := range listeners {
		l := listeners[i]
		s := linuxcmd.WebSocket{Listener: l, Addr: "::", Backlog: 511, FD: 21 + i}
		switch l.Port {
		case metabase.HTTPPort, metabase.HTTPSPort:
			s.Addr, s.Backlog, s.FD = "0.0.0.0", 50, 38+i
		case kestra.Port, kestra.ManagementPort:
			s.Backlog = 4096
		case dockerapi.Port:
			s.Addr, s.Backlog = "0.0.0.0", 4096
		default:
		}
		socks = append(socks, s)
	}
	return slices.Concat(socks, e.pgSockets(), e.redisSockets())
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
	return slices.Concat(e.mb.Sites(), e.next.Sites(), e.kestra.Sites(), e.mt.Sites(), e.docker.Sites(), e.k3s.Sites())
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site     { return e.geo.WithSites(e.baseWebSites()) }
func (e *Env) webDaemons() []webapp.Daemon { return append(e.baseWebDaemons(), e.geo.Daemon()) }
