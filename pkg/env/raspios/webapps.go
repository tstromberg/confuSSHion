package raspios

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
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/vite"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	httpdServer  = "Apache/2.4.65 (Debian)"
	httpdBuilt   = "Oct 14 2026 00:00:00"
	nodeVersion  = "v22.20.0"
	java21       = "/usr/lib/jvm/java-21-openjdk-arm64/bin/java"
	java21String = "openjdk version \"21.0.9\" 2026-10-20\n" +
		"OpenJDK Runtime Environment (build 21.0.9+10-Debian-1deb13u1)\n" +
		"OpenJDK 64-Bit Server VM (build 21.0.9+10-Debian-1deb13u1, mixed mode, sharing)"
)

func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -45)
	e.addDockerAndPostgres(nodes, installed)

	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(34 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      985,
		GID:      985,
		GECOS:    "Metabase BI",
		Shell:    "/usr/sbin/nologin",
		Dir:      "/opt/metabase",
		Java:     "/usr/lib/jvm/java-17-openjdk-arm64/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"17.0.17\" 2026-10-20\n" +
			"OpenJDK Runtime Environment (build 17.0.17+10-Debian-1deb13u1)\n" +
			"OpenJDK 64-Bit Server VM (build 17.0.17+10-Debian-1deb13u1, mixed mode, sharing)",
		ConfigFile: "/etc/default/metabase",
		LogFile:    "/var/log/metabase.log",
		PID:        952,
		Init:       metabase.Systemd,
	})
	e.mb.Seed(nodes, installed)

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: "/opt/geoserver", Java: e.mb.Java, PID: e.mb.PID + 83, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -25))

	e.next = nextjs.New(&nextjs.Install{
		Started: e.BootTime.Add(38 * time.Second),
		Account: webapp.Account{
			Name: "homelab", GECOS: "Pi HomeLab Portal (Next.js)", Shell: "/usr/sbin/nologin", UID: 984, GID: 984,
		},
		Hostname:    e.Config.Hostname,
		Title:       "Pi HomeLab Dashboard",
		Name:        "homelab",
		Dir:         "/srv/homelab",
		Node:        "/usr/bin/node-20",
		NodeLink:    "/usr/bin/node",
		NodeVersion: nodeVersion,
		Comm:        "next-server (v1",
		LogFile:     "/var/log/homelab/next.log",
		PID:         994,
		Init:        webapp.Systemd,
	})
	e.next.Seed(nodes, installed.AddDate(0, 0, 6))

	// The pi user's sensor dashboard, still on the dev server it was
	// started with over SSH.
	e.vite = vite.New(&vite.Install{
		Started:  e.BootTime.Add(2*24*time.Hour + 19*time.Hour + 47*time.Minute),
		Hostname: e.Config.Hostname, Title: "Greenhouse Sensors", Name: "greenhouse",
		Dir: "/home/pi/greenhouse", Node: "/usr/bin/node-20",
		Account: webapp.Account{Name: "pi", UID: 1000, GID: 1000},
		PID:     21877, PPID: 1,
		NPMAgent: "npm/10.8.2 node/" + nodeVersion + " linux arm64 workspaces/false",
	})
	e.vite.Seed(nodes, installed.AddDate(0, 0, 40))

	e.kestra = kestra.New(&kestra.Install{
		Started: e.BootTime.Add(41 * time.Second),
		Account: webapp.Account{
			Name: "kestra", GECOS: "Kestra orchestrator", Shell: "/usr/sbin/nologin", UID: 983, GID: 983,
		},
		Hostname:    e.Config.Hostname,
		Dir:         "/opt/kestra",
		Java:        java21,
		JavaVersion: java21String,
		LogFile:     "/var/log/kestra/kestra.log",
		PID:         1028,
		Init:        webapp.Systemd,
	})
	e.kestra.Seed(nodes, installed.AddDate(0, 0, 14))

	mtInstalled := installed.AddDate(0, 0, 20)
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(32 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: httpdServer,
		HttpdBuilt:   httpdBuilt,
		Httpd:        "/usr/sbin/apache2",
		Comm:         "apache2",
		HttpdArgs:    "-k start",
		User:         "www-data",
		Group:        "www-data",
		ConfFile:     "/etc/apache2/sites-available/mt.conf",
		CGIDir:       "/usr/lib/cgi-bin/mt",
		StaticDir:    "/var/www/html/mt-static",
		DocRoot:      "/var/www/html",
		Perl:         "/usr/bin/perl",
		IndexHTML: "<!doctype html>\n<html>\n<head>\n<title>Apache2 Debian Default Page (Raspberry Pi)</title>\n</head>\n" +
			"<body>\n<h1>Raspberry Pi Apache2</h1>\n</body>\n</html>\n",
		PIDs: []int{932, 956, 957, 958},
		Port: 8000,
		Init: webapp.Systemd,
	})
	e.mt.Seed(nodes, mtInstalled)
	seedApache2(nodes, mtInstalled)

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
			Name: "postgresql.service", Load: "loaded", Active: "active", Sub: "exited",
			Description: "PostgreSQL RDBMS", Since: e.pg.Started,
		},
		debianriscv.Unit{
			Name: "postgresql@17-main.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "PostgreSQL Cluster 17-main", MainPID: e.pg.PID, Since: e.pg.Started,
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
			Name: "homelab.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Pi HomeLab Dashboard (Next.js)", MainPID: e.next.PID, Since: e.next.Started,
		},
		debianriscv.Unit{
			Name: "kestra.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Kestra workflow orchestrator", MainPID: e.kestra.PID, Since: e.kestra.Started,
		},
		debianriscv.Unit{
			Name: "apache2.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "The Apache HTTP Server", MainPID: e.mt.PIDs[0], Since: e.mt.Started,
		},
	)
}

func (e *Env) addDockerAndPostgres(nodes map[string]*vfs.Node, installed time.Time) {
	e.docker = dockerapi.New(&dockerapi.Install{
		Started: e.BootTime.Add(25 * time.Second),
		Engine: dockerapi.Engine{
			BuildTime:        time.Date(2026, 10, 18, 11, 14, 0, 0, time.UTC),
			Version:          "28.5.1",
			APIVersion:       "1.51",
			MinAPIVersion:    "1.24",
			GitCommit:        "e180ab8",
			ClientCommit:     "e180ab8",
			GoVersion:        "go1.24.8",
			Containerd:       "1.7.28",
			ContainerdCommit: "b98a3aace656320842a23f4a392a33f46af97866",
			Runc:             "1.3.2",
			RuncCommit:       "v1.3.2-0-g5d81e56",
			Init:             "0.19.0",
			InitCommit:       "de40ad0",
		},
		Hostname:      e.Config.Hostname,
		OS:            "Debian GNU/Linux 13 (trixie)",
		OSVersion:     "13",
		Kernel:        kernelRelease,
		Arch:          "aarch64",
		Dockerd:       "/usr/bin/dockerd",
		Args:          "/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock",
		ExecStart:     "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
		Security:      []string{"name=seccomp,profile=builtin", "name=cgroupns"},
		MemTotal:      int64(memTotalKB) * 1024,
		NCPU:          cpuCores,
		GID:           992,
		ContainerdPID: 874,
		PID:           892,
		Files: map[string]string{
			"/etc/docker/daemon.json": "{\n  \"log-driver\": \"json-file\",\n  \"log-opts\": {\n" +
				"    \"max-size\": \"20m\",\n    \"max-file\": \"3\"\n  }\n}\n",
			"/etc/systemd/system/docker.service.d/override.conf": "# Portainer agent / LAN remote docker -- pi\n" +
				"[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock\n",
		},
		Images: []dockerapi.Image{
			{
				Created: installed.AddDate(0, 0, -5),
				Ref:     "pihole/pihole:2024.07.0",
				Cmd:     []string{"/s6-init"},
				Size:    312_480_256,
			},
			{
				Created: installed.AddDate(0, 0, -10),
				Ref:     "eclipse-mosquitto:2.0",                                                   //nolint:misspell // Eclipse Mosquitto MQTT broker
				Cmd:     []string{"/usr/sbin/mosquitto", "-c", "/mosquitto/config/mosquitto.conf"}, //nolint:misspell // Eclipse Mosquitto MQTT broker
				Size:    12_940_288,
			},
		},
		Containers: []dockerapi.Container{
			{
				Created: installed.AddDate(0, 0, 2),
				Started: e.BootTime.Add(29 * time.Second),
				Name:    "pihole",
				Image:   "pihole/pihole:2024.07.0",
				User:    "999",
				Cmd:     []string{"/s6-init"},
				IP:      "172.17.0.2",
				Comm:    "pihole-FTL",
				ShimPID: 904,
				PID:     908,
				RSSKB:   42_120,
				VSZKB:   164_800,
			},
			{
				Created: installed.AddDate(0, 0, 4),
				Started: e.BootTime.Add(30 * time.Second),
				Name:    "mosquitto",                                                               //nolint:misspell // Eclipse Mosquitto MQTT broker
				Image:   "eclipse-mosquitto:2.0",                                                   //nolint:misspell // Eclipse Mosquitto MQTT broker
				User:    "1883",
				Cmd:     []string{"/usr/sbin/mosquitto", "-c", "/mosquitto/config/mosquitto.conf"}, //nolint:misspell // Eclipse Mosquitto MQTT broker
				IP:      "172.17.0.3",
				Comm:    "mosquitto", //nolint:misspell // Eclipse Mosquitto MQTT broker
				ShimPID: 912,
				PID:     916,
				RSSKB:   6_420,
				VSZKB:   24_180,
			},
		},
	})
	e.docker.Seed(nodes, installed.AddDate(0, 0, -10))

	pgStarted := e.BootTime.Add(28 * time.Second)
	e.pg = pgsql.New(&pgsql.Install{
		Started:  pgStarted,
		Hostname: e.Config.Hostname,
		Version: "PostgreSQL 17.7 (Debian 17.7-0+deb13u1) on aarch64-unknown-linux-gnu, " +
			"compiled by gcc (Debian 14.2.0-19) 14.2.0, 64-bit",
		ServerVersion: "17.7 (Debian 17.7-0+deb13u1)",
		Cluster:       "17/main",
		Major:         17,
		Bin:           "/usr/lib/postgresql/17/bin",
		DataDir:       "/var/lib/postgresql/17/main",
		ConfigDir:     "/etc/postgresql/17/main",
		SocketDir:     "/var/run/postgresql",
		LogFile:       "/var/log/postgresql/postgresql-17-main.log",
		TimeZone:      "UTC",
		Database:      "sensors",
		Password:      "postgres",
		PID:           920,
		Account: webapp.Account{
			Name: "postgres", GECOS: "PostgreSQL administrator,,,",
			Home: "/var/lib/postgresql", Shell: "/bin/bash", UID: 114, GID: 120,
		},
		Init: webapp.Systemd,
	})
	e.pg.Seed(nodes, installed.AddDate(0, 0, -8))
}

func seedApache2(nodes map[string]*vfs.Node, mtime time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: mtime}
	if !f.Exists("/etc/apache2/apache2.conf") {
		f.File("/etc/apache2/apache2.conf", "root", "root", 0o644, strings.Join([]string{
			"# Main Debian/Raspberry Pi OS Apache2 configuration",
			"User www-data",
			"Group www-data",
			"IncludeOptional sites-enabled/*.conf",
			"",
		}, "\n"))
	}
	f.Link("/etc/apache2/sites-enabled/mt.conf", "../sites-available/mt.conf")
	const unit = "/usr/lib/systemd/system/apache2.service"
	if !f.Exists(unit) {
		f.File(unit, "root", "root", 0o644, "[Unit]\nDescription=The Apache HTTP Server\nAfter=network.target\n\n"+
			"[Service]\nType=forking\nExecStart=/usr/sbin/apachectl start\n\n[Install]\nWantedBy=multi-user.target\n")
	}
	f.Link("/etc/systemd/system/multi-user.target.wants/apache2.service", unit)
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

// Vite returns the dev server pi left running on port 5173.
func (e *Env) Vite() *vite.App { return e.vite }

// PostgreSQL returns the PostgreSQL 17 server this persona runs on port 5432.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site {
	return e.geo.WithSites(slices.Concat(e.mb.Sites(), e.next.Sites(), e.kestra.Sites(), e.mt.Sites(), e.docker.Sites(), e.vite.Sites()))
}

func (e *Env) webDaemons() []webapp.Daemon {
	ds := e.mt.Daemons()
	ds[0].VSZKB = 19_840
	for i := range ds {
		ds[i].Args = "/usr/sbin/apache2 -k start"
	}
	ds = slices.Concat(ds, e.docker.Daemons(), e.pg.Daemons(), e.redis.Daemons(),
		[]webapp.Daemon{e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon(), e.geo.Daemon(), e.vite.Daemon()})
	slices.SortFunc(ds, func(a, b webapp.Daemon) int { return a.PID - b.PID })
	return ds
}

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

func listenAddr(d *webapp.Daemon, port int) (ss, netstat, proto string) {
	if (d.Comm == "java" && (port == metabase.HTTPPort || port == metabase.HTTPSPort)) ||
		d.Comm == "postgres" || d.Comm == "redis-server" {
		return "0.0.0.0:" + strconv.Itoa(port), "0.0.0.0:" + strconv.Itoa(port), "tcp "
	}
	return "*:" + strconv.Itoa(port), ":::" + strconv.Itoa(port), "tcp6"
}
