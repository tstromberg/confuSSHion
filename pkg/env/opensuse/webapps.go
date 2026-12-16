package opensuse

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
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	httpdServer  = "Apache/2.4.58 (Linux/SUSE)"
	httpdBuilt   = "Oct 04 2024 00:00:00"
	nodeVersion  = "v20.18.0"
	java21       = "/usr/lib64/jvm/java-21-openjdk/bin/java"
	java21String = "openjdk version \"21.0.5\" 2024-10-15\n" +
		"OpenJDK Runtime Environment (build 21.0.5+11-suse-150600.3.9.1-x8664)\n" +
		"OpenJDK 64-Bit Server VM (build 21.0.5+11-suse-150600.3.9.1-x8664, mixed mode, sharing)"
)

func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -64)
	e.addDockerAndPostgres(nodes, installed)

	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(39 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      485,
		GID:      485,
		GECOS:    "Metabase BI",
		Shell:    "/sbin/nologin",
		Dir:      "/opt/metabase",
		Java:     "/usr/lib64/jvm/java-17-openjdk/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"17.0.13\" 2024-10-15\n" +
			"OpenJDK Runtime Environment (build 17.0.13+11-suse-150600.3.12.1-x8664)\n" +
			"OpenJDK 64-Bit Server VM (build 17.0.13+11-suse-150600.3.12.1-x8664, mixed mode, sharing)",
		ConfigFile: "/etc/sysconfig/metabase",
		LogFile:    "/var/log/metabase.log",
		PID:        1051,
		Init:       metabase.Systemd,
	})
	e.mb.Seed(nodes, installed)

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: "/opt/geoserver", Java: e.mb.Java, PID: e.mb.PID + 83, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))

	e.next = nextjs.New(&nextjs.Install{
		Started: e.BootTime.Add(42 * time.Second),
		Account: webapp.Account{
			Name: "opsportal", GECOS: "Operations portal (Next.js)", Shell: "/sbin/nologin", UID: 484, GID: 484,
		},
		Hostname:    e.Config.Hostname,
		Title:       "Betriebsportal",
		Name:        "opsportal",
		Dir:         "/srv/opsportal",
		Node:        "/usr/bin/node-20",
		NodeLink:    "/usr/bin/node",
		NodeVersion: nodeVersion,
		Comm:        "next-server (v1",
		LogFile:     "/var/log/opsportal/next.log",
		PID:         1097,
		Init:        webapp.Systemd,
	})
	e.next.Seed(nodes, installed.AddDate(0, 0, 8))

	e.kestra = kestra.New(&kestra.Install{
		Started: e.BootTime.Add(45 * time.Second),
		Account: webapp.Account{
			Name: "kestra", GECOS: "Kestra orchestrator", Shell: "/sbin/nologin", UID: 483, GID: 483,
		},
		Hostname:    e.Config.Hostname,
		Dir:         "/opt/kestra",
		Java:        java21,
		JavaVersion: java21String,
		LogFile:     "/var/log/kestra/kestra.log",
		PID:         1125,
		Init:        webapp.Systemd,
	})
	e.kestra.Seed(nodes, installed.AddDate(0, 0, 21))

	mtInstalled := installed.AddDate(0, 0, 34)
	webapp.AddAccount(nodes, webapp.Account{
		Name: "wwwrun", Group: "www", GECOS: "WWW daemon apache", Home: "/var/lib/wwwrun", Shell: "/sbin/nologin", UID: 30, GID: 8,
	}, mtInstalled)
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(37 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: httpdServer,
		HttpdBuilt:   httpdBuilt,
		Httpd:        "/usr/sbin/httpd-prefork",
		Comm:         "httpd-prefork",
		HttpdArgs:    "-DSYSCONFIG -C 'PidFile /run/httpd.pid' -DFOREGROUND",
		User:         "wwwrun",
		Group:        "www",
		ConfFile:     "/etc/apache2/vhosts.d/mt.conf",
		CGIDir:       "/srv/www/cgi-bin/mt",
		StaticDir:    "/srv/www/htdocs/mt-static",
		DocRoot:      "/srv/www/htdocs",
		Perl:         "/usr/bin/perl",
		IndexHTML: "<!doctype html>\n<html>\n<head>\n<title>openSUSE Leap 15.6 Apache2</title>\n</head>\n" +
			"<body>\n<h1>It works!</h1>\n</body>\n</html>\n",
		PIDs: []int{1035, 1056, 1057, 1058},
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
			Name: "postgresql.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "PostgreSQL database server", MainPID: e.pg.PID, Since: e.pg.Started,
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
			Description: "Betriebsportal (Next.js)", MainPID: e.next.PID, Since: e.next.Started,
		},
		debianriscv.Unit{
			Name: "kestra.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "Kestra workflow orchestrator", MainPID: e.kestra.PID, Since: e.kestra.Started,
		},
		debianriscv.Unit{
			Name: "apache2.service", Load: "loaded", Active: "active", Sub: "running",
			Description: "The Apache Webserver", MainPID: e.mt.PIDs[0], Since: e.mt.Started,
		},
	)
}

func (e *Env) addDockerAndPostgres(nodes map[string]*vfs.Node, installed time.Time) {
	e.docker = dockerapi.New(&dockerapi.Install{
		Started: e.BootTime.Add(28 * time.Second),
		Engine: dockerapi.Engine{
			BuildTime:        time.Date(2024, 6, 18, 9, 12, 0, 0, time.UTC),
			Version:          "26.1.4-ce",
			APIVersion:       "1.45",
			MinAPIVersion:    "1.24",
			GitCommit:        "de5c9cf",
			ClientCommit:     "5650f9b",
			GoVersion:        "go1.21.11",
			Containerd:       "1.7.18",
			ContainerdCommit: "ae71819c4f5e67bb4d5ae76a6b735f29cc25774e",
			Runc:             "1.1.13",
			RuncCommit:       "v1.1.13-0-g58aa920",
			Init:             "0.19.0",
			InitCommit:       "de40ad0",
		},
		Hostname:      e.Config.Hostname,
		OS:            "openSUSE Leap 15.6",
		OSVersion:     "15.6",
		Kernel:        kernelRelease,
		Arch:          "x86_64",
		Dockerd:       "/usr/bin/dockerd",
		Args:          "/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock",
		ExecStart:     "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
		Security:      []string{"name=apparmor", "name=seccomp,profile=builtin", "name=cgroupns"},
		MemTotal:      int64(memTotalKB) * 1024,
		NCPU:          cpuCores,
		GID:           482,
		ContainerdPID: 978,
		PID:           992,
		Files: map[string]string{
			"/etc/docker/daemon.json": "{\n" +
				"  \"storage-driver\": \"btrfs\",\n" +
				"  \"log-driver\": \"json-file\",\n" +
				"  \"log-opts\": {\n" +
				"    \"max-size\": \"50m\",\n" +
				"    \"max-file\": \"3\"\n" +
				"  }\n" +
				"}\n",
			"/etc/systemd/system/docker.service.d/override.conf": "# Temporaer fuer internes RZ2-CI, TLS vor Produktivgang ergaenzen -- mweber\n" +
				"[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock\n",
		},
		Images: []dockerapi.Image{
			{
				Created: installed.AddDate(0, 0, -6),
				Ref:     "registry.opensuse.org/opensuse/leap:15.6",
				Cmd:     []string{"/bin/bash"},
				Size:    118_240_256,
			},
			{
				Created: installed.AddDate(0, 0, -14),
				Ref:     "memcached:1.6-alpine",
				Cmd:     []string{"memcached", "-m", "64"},
				Size:    14_920_160,
			},
		},
		Containers: []dockerapi.Container{
			{
				Created: installed.AddDate(0, 0, 2),
				Started: e.BootTime.Add(33 * time.Second),
				Name:    "nbg-cache",
				Image:   "memcached:1.6-alpine",
				User:    "11211",
				Cmd:     []string{"memcached", "-m", "64"},
				IP:      "172.17.0.2",
				Comm:    "memcached",
				ShimPID: 1004,
				PID:     1008,
				RSSKB:   14_820,
				VSZKB:   86_420,
			},
			{
				Created: installed.AddDate(0, 0, 5),
				Started: e.BootTime.Add(35 * time.Second),
				Name:    "leap-worker",
				Image:   "registry.opensuse.org/opensuse/leap:15.6",
				Cmd:     []string{"/bin/sleep", "infinity"},
				IP:      "172.17.0.3",
				Comm:    "sleep",
				ShimPID: 1014,
				PID:     1018,
				RSSKB:   2_140,
				VSZKB:   8_420,
			},
		},
	})
	e.docker.Seed(nodes, installed.AddDate(0, 0, -12))

	pgStarted := e.BootTime.Add(31 * time.Second)
	e.pg = pgsql.New(&pgsql.Install{
		Started:  pgStarted,
		Hostname: e.Config.Hostname,
		Version: "PostgreSQL 16.4 (SUSE Linux) on x86_64-suse-linux-gnu, " +
			"compiled by gcc (SUSE Linux) 7.5.0, 64-bit",
		ServerVersion: "16.4",
		Major:         16,
		Bin:           "/usr/lib/postgresql16/bin",
		DataDir:       "/var/lib/pgsql/data",
		SocketDir:     "/run/postgresql",
		LogFile:       "/var/lib/pgsql/data/log/postgresql-" + pgStarted.Format("Mon") + ".log",
		TimeZone:      "Europe/Berlin",
		Database:      "susedb",
		Password:      "postgres",
		PID:           1020,
		Account: webapp.Account{
			Name: "postgres", GECOS: "PostgreSQL Server",
			Home: "/var/lib/pgsql", Shell: "/bin/bash", UID: 26, GID: 26,
		},
		Init: webapp.Systemd,
	})
	e.pg.Seed(nodes, installed.AddDate(0, 0, -10))
}

func seedApache2(nodes map[string]*vfs.Node, mtime time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: mtime}
	if !f.Exists("/etc/apache2/httpd.conf") {
		f.File("/etc/apache2/httpd.conf", "root", "root", 0o644, strings.Join([]string{
			"# Main openSUSE Apache2 configuration",
			`ServerRoot "/srv/www"`,
			"Include /etc/apache2/uid.conf",
			"Include /etc/apache2/listen.conf",
			"IncludeOptional /etc/apache2/vhosts.d/*.conf",
			"",
		}, "\n"))
	}
	f.File("/etc/apache2/uid.conf", "root", "root", 0o644, "User wwwrun\nGroup www\n")
	f.File("/etc/apache2/listen.conf", "root", "root", 0o644, "# Metabase holds :80; vhosts Listen on their own ports.\n#Listen 80\n")
	const unit = "/usr/lib/systemd/system/apache2.service"
	if !f.Exists(unit) {
		f.File(unit, "root", "root", 0o644, "[Unit]\nDescription=The Apache Webserver\nAfter=network.target\n\n"+
			"[Service]\nType=notify\nExecStart=/usr/sbin/start_apache2 -DSYSTEMD -DFOREGROUND -k start\n\n"+
			"[Install]\nWantedBy=multi-user.target\n")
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

// PostgreSQL returns the PostgreSQL 16 server this persona runs on port 5432.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }

// baseWebSites returns the other applications.
func (e *Env) baseWebSites() []webapp.Site {
	return slices.Concat(e.mb.Sites(), e.next.Sites(), e.kestra.Sites(), e.mt.Sites(), e.docker.Sites())
}

func (e *Env) baseWebDaemons() []webapp.Daemon {
	ds := e.mt.Daemons()
	ds[0].VSZKB = 21_400
	for i := range ds {
		ds[i].Args = "/usr/sbin/httpd-prefork -DSYSCONFIG -C 'PidFile /run/httpd.pid' -DFOREGROUND"
	}
	ds = slices.Concat(ds, e.docker.Daemons(), e.pg.Daemons(), e.redis.Daemons(), []webapp.Daemon{e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon()})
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
		d.Comm == "postgres" {
		return "0.0.0.0:" + strconv.Itoa(port), "0.0.0.0:" + strconv.Itoa(port), "tcp "
	}
	return "*:" + strconv.Itoa(port), ":::" + strconv.Itoa(port), "tcp6"
}

func backlog(d *webapp.Daemon, port int) int {
	switch {
	case d.Comm == "java" && (port == kestra.Port || port == kestra.ManagementPort):
		return 4096
	case d.Comm == "java":
		return 50
	case d.Comm == "dockerd":
		return 4096
	case d.Comm == "postgres":
		return 244
	default:
		return 511
	}
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site     { return e.geo.WithSites(e.baseWebSites()) }
func (e *Env) webDaemons() []webapp.Daemon { return append(e.baseWebDaemons(), e.geo.Daemon()) }
