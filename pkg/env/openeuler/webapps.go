package openeuler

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

// Installed software versions on openEuler 24.03 LTS loongarch64.
const (
	httpdServer  = "Apache/2.4.58 (openEuler)"
	httpdBuilt   = "May 24 2024 00:00:00"
	nodeVersion  = "v20.18.0"
	java21       = "/usr/lib/jvm/java-21-openjdk/bin/java"
	java21String = "openjdk version \"21.0.3\" 2024-04-16\n" +
		"OpenJDK Runtime Environment (build 21.0.3+9-oe2403)\n" +
		"OpenJDK 64-Bit Server VM (build 21.0.3+9-oe2403, mixed mode, sharing)"
)

// addWebApps installs the applications and network decoys this host runs:
//   - Docker Engine with unencrypted TCP API (2375)
//   - PostgreSQL 15 database server (5432)
//   - Metabase on OpenJDK 17 (80, 443)
//   - a Next.js portal on openEuler's nodejs20 (3000)
//   - Kestra on java-21-openjdk (8080, 8081)
//   - Apache httpd serving an unfinished Movable Type (8000)
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -58)
	e.addDockerAndPostgres(nodes, installed)

	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(39 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      985,
		GID:      985,
		GECOS:    "Metabase BI",
		Shell:    "/sbin/nologin",
		Dir:      "/opt/metabase",
		Java:     "/usr/lib/jvm/java-17-openjdk/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"17.0.11\" 2024-04-16\n" +
			"OpenJDK Runtime Environment (build 17.0.11+9-oe2403)\n" +
			"OpenJDK 64-Bit Server VM (build 17.0.11+9-oe2403, mixed mode, sharing)",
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
			Name: "opsportal", GECOS: "Operations portal (Next.js)", Shell: "/sbin/nologin", UID: 984, GID: 984,
		},
		Hostname:    e.Config.Hostname,
		Title:       "Operations Portal",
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
			Name: "kestra", GECOS: "Kestra orchestrator", Shell: "/sbin/nologin", UID: 983, GID: 983,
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
		Name: "apache", GECOS: "Apache", Home: "/usr/share/httpd", Shell: "/sbin/nologin", UID: 48, GID: 48,
	}, mtInstalled)
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(37 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: httpdServer,
		HttpdBuilt:   httpdBuilt,
		Httpd:        "/usr/sbin/httpd",
		Comm:         "httpd",
		HttpdArgs:    "-DFOREGROUND",
		User:         "apache",
		Group:        "apache",
		ConfFile:     "/etc/httpd/conf.d/mt.conf",
		CGIDir:       "/var/www/cgi-bin/mt",
		StaticDir:    "/var/www/html/mt-static",
		DocRoot:      "/var/www/html",
		Perl:         "/usr/bin/perl",
		IndexHTML: "<!doctype html>\n<html>\n<head>\n<title>Test Page for the HTTP Server on openEuler</title>\n</head>\n" +
			"<body>\n<h1><strong>openEuler</strong> HTTP Server Test Page</h1>\n<p>This page is used to test the proper operation of " +
			"an HTTP server after it has been installed on an openEuler system.</p>\n</body>\n</html>\n",
		PIDs: []int{1035, 1056, 1057, 1058},
		Port: 8000,
		Init: webapp.Systemd,
	})
	e.mt.Seed(nodes, mtInstalled)
	seedHttpd(nodes, mtInstalled)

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

//nolint:gosmopolitan // authentic Simplified Chinese admin comment in docker override.conf
func (e *Env) addDockerAndPostgres(nodes map[string]*vfs.Node, installed time.Time) {
	e.docker = dockerapi.New(&dockerapi.Install{
		Started: e.BootTime.Add(28 * time.Second),
		Engine: dockerapi.Engine{
			BuildTime:        time.Date(2024, 5, 22, 10, 14, 0, 0, time.UTC),
			Platform:         "",
			Version:          "24.0.9",
			APIVersion:       "1.43",
			MinAPIVersion:    "1.12",
			GitCommit:        "fca702d",
			ClientCommit:     "2936816",
			GoVersion:        "go1.21.9",
			Containerd:       "1.6.28",
			ContainerdCommit: "ae07eda36dd25f8a1b98dfbf587313b99c0190bb",
			Runc:             "1.1.12",
			RuncCommit:       "51d5e94601ceffbbd35688cf3bb6110f79ed161c",
			Init:             "0.19.0",
			InitCommit:       "de40ad0",
		},
		Hostname:      e.Config.Hostname,
		OS:            "openEuler 24.03 (LTS)",
		OSVersion:     "24.03",
		Kernel:        kernelRelease,
		Arch:          "loongarch64",
		Dockerd:       "/usr/bin/dockerd",
		Args:          "/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock",
		ExecStart:     "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
		Security:      []string{"name=seccomp,profile=builtin", "name=selinux", "name=cgroupns"},
		MemTotal:      int64(memTotalKB) * 1024,
		NCPU:          cpuCores,
		GID:           982,
		ContainerdPID: 978,
		PID:           992,
		Files: map[string]string{
			"/etc/docker/daemon.json": "{\n" +
				"  \"registry-mirrors\": [\n" +
				"    \"https://hub.oepkgs.net\",\n" +
				"    \"https://docker.m.daocloud.io\"\n" +
				"  ],\n" +
				"  \"log-driver\": \"json-file\",\n" +
				"  \"log-opts\": {\n" +
				"    \"max-size\": \"50m\",\n" +
				"    \"max-file\": \"3\"\n" +
				"  }\n" +
				"}\n",
			"/etc/systemd/system/docker.service.d/override.conf": "# 临时开启 2375 给内部 CI 调度节点，上线前记得补 TLS -- lwang\n" +
				"[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock\n",
		},
		Images: []dockerapi.Image{
			{
				Created: installed.AddDate(0, 0, -6),
				Ref:     "hub.oepkgs.net/openeuler/openeuler:24.03-lts",
				Cmd:     []string{"/bin/bash"},
				Size:    192_410_624,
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
				Name:    "loong-cache",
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
				Name:    "euler-worker",
				Image:   "hub.oepkgs.net/openeuler/openeuler:24.03-lts",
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

	// 24.03 LTS ships PostgreSQL 15 (15.8-1.oe2403 per OESA-2024-2054),
	// packaged from Fedora's spec; the build string is unverified.
	pgStarted := e.BootTime.Add(31 * time.Second)
	e.pg = pgsql.New(&pgsql.Install{
		Started:  pgStarted,
		Hostname: e.Config.Hostname,
		Version: "PostgreSQL 15.8 on loongarch64-openEuler-linux-gnu, " +
			"compiled by gcc (GCC) 12.3.1 (openEuler 12.3.1-30.oe2403), 64-bit",
		ServerVersion: "15.8",
		Major:         15,
		Bin:           "/usr/bin",
		DataDir:       "/var/lib/pgsql/data",
		SocketDir:     "/var/run/postgresql",
		LogFile:       "/var/lib/pgsql/data/log/postgresql-" + pgStarted.Format("Mon") + ".log",
		TimeZone:      "Asia/Shanghai",
		Database:      "eulerdb",
		Password:      "postgres",
		PID:           1020,
		Account: webapp.Account{
			Name: "postgres", GECOS: "PostgreSQL Server",
			Home: "/var/lib/pgsql", Shell: "/bin/bash", UID: 26, GID: 26,
		},
		Init: webapp.Systemd,
	})
	e.pg.Seed(nodes, installed.AddDate(0, 0, -10))
	e.pg.SeedRPM(nodes, installed.AddDate(0, 0, -10))
}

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
			"ExecReload=/usr/sbin/httpd $OPTIONS -k graceful\nKillSignal=SIGWINCH\n"+
			"KillMode=mixed\nPrivateTmp=true\n\n[Install]\nWantedBy=multi-user.target\n")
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

// PostgreSQL returns the PostgreSQL 15 server this persona runs on port 5432.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }

// baseWebSites returns the other applications.
func (e *Env) baseWebSites() []webapp.Site {
	return slices.Concat(e.mb.Sites(), e.next.Sites(), e.kestra.Sites(), e.mt.Sites(), e.docker.Sites())
}

// webDaemons returns the processes of every application and decoy service, in PID order.
func (e *Env) baseWebDaemons() []webapp.Daemon {
	ds := e.mt.Daemons()
	ds[0].VSZKB = 20_380
	for i := range ds {
		ds[i].Args = "/usr/sbin/httpd -DFOREGROUND"
	}
	ds = slices.Concat(ds, e.docker.Daemons(), e.pg.RPMDaemons(), e.redis.Daemons(),
		[]webapp.Daemon{e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon()})
	slices.SortFunc(ds, func(a, b webapp.Daemon) int { return a.PID - b.PID })
	return ds
}

// webListeners returns the services' listening sockets as lsof and fuser see them.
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
		d.Comm == "postmaster" {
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
	case d.Comm == "postmaster": // twice max_connections plus its workers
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
