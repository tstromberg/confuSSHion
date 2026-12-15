package redstar

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	httpdServer = "Apache/2.2.15 (RedStar)"
	httpdBuilt  = "Aug 13 2013 00:00:00"
)

// addWebApps installs the historically authentic services for Red Star OS 3.0 Server:
//   - PostgreSQL 8.4 database server (5432)
//   - Apache 2.2 httpd serving an unfinished Movable Type (8000)
//   - Metabase on OpenJDK 11 (80, 443)
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -180)

	pgStarted := e.BootTime.Add(24 * time.Second)
	e.pg = pgsql.New(&pgsql.Install{
		Started:  pgStarted,
		Hostname: e.Config.Hostname,
		Version: "PostgreSQL 8.4.13 on i686-redstar-linux-gnu, " +
			"compiled by GCC gcc (GCC) 4.4.7 20120313 (Red Star 4.4.7-3), 32-bit",
		ServerVersion: "8.4.13",
		Major:         8,
		Bin:           "/usr/bin",
		DataDir:       "/var/lib/pgsql/data",
		SocketDir:     "/tmp",
		LogFile:       "/var/lib/pgsql/data/pg_log/postgresql-" + pgStarted.Format("Mon") + ".log",
		TimeZone:      "Asia/Pyongyang",
		Database:      "kccdb",
		Password:      "postgres",
		PID:           1060,
		Account: webapp.Account{
			Name: "postgres", GECOS: "PostgreSQL Server",
			Home: "/var/lib/pgsql", Shell: "/bin/bash", UID: 26, GID: 26,
		},
	})
	e.pg.Seed(nodes, installed.AddDate(0, 0, -20))

	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(34 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      495,
		GID:      495,
		GECOS:    "Metabase BI",
		Shell:    "/sbin/nologin",
		Dir:      "/opt/metabase",
		Java:     "/usr/lib/jvm/java-11-openjdk/bin/java",
		JavaLink: "/usr/bin/java",
		JavaVersion: "openjdk version \"11.0.21\" 2023-10-17\n" +
			"OpenJDK Runtime Environment (build 11.0.21+9)\n" +
			"OpenJDK Server VM (build 11.0.21+9, mixed mode, sharing)",
		ConfigFile: "/etc/sysconfig/metabase",
		LogFile:    "/var/log/metabase.log",
		PID:        1112,
	})
	e.mb.Seed(nodes, installed)

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: "/opt/geoserver", Java: e.mb.Java, PID: e.mb.PID + 83, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))
	// This distribution uses SysV rather than systemd.
	delete(nodes, "/etc/systemd/system/geoserver.service")
	delete(nodes, "/etc/systemd/system/multi-user.target.wants/geoserver.service")
	geoFiles := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: installed}
	geoFiles.File("/etc/rc.d/init.d/geoserver", "root", "root", 0o755,
		"#!/bin/sh\n# chkconfig: 2345 60 40\n# description: GeoServer\n"+
			"case \"$1\" in\nstart) su -s /bin/sh -c 'exec "+e.geo.Daemon().Args+"' "+e.geo.User+
			" >>/opt/geoserver/geoserver.log 2>&1 & echo $! >/var/run/geoserver.pid ;;\n"+
			"stop) kill $(cat /var/run/geoserver.pid) ;;\nesac\n")
	geoFiles.Link("/etc/rc.d/rc3.d/S60geoserver", "../init.d/geoserver")

	mtInstalled := installed.AddDate(0, 0, 12)
	webapp.AddAccount(nodes, webapp.Account{
		Name: "apache", GECOS: "Apache", Home: "/var/www", Shell: "/sbin/nologin", UID: 48, GID: 48,
	}, mtInstalled)
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(29 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: httpdServer,
		HttpdBuilt:   httpdBuilt,
		Httpd:        "/usr/sbin/httpd",
		Comm:         "httpd",
		HttpdArgs:    "",
		User:         "apache",
		Group:        "apache",
		ConfFile:     "/etc/httpd/conf.d/mt.conf",
		CGIDir:       "/var/www/cgi-bin/mt",
		StaticDir:    "/var/www/html/mt-static",
		DocRoot:      "/var/www/html",
		Perl:         "/usr/bin/perl",
		IndexHTML: "<!doctype html>\n<html>\n<head>\n<meta charset=\"utf-8\"><title>붉은별 웹봉사기 시험페지</title>\n</head>\n" +
			"<body>\n<h1>《붉은별》 Apache 2.2 시험페지</h1>\n</body>\n</html>\n",
		PIDs: []int{1088, 1094, 1095, 1096},
		Port: 8000,
	})
	e.mt.Seed(nodes, mtInstalled)
	seedSysVScripts(nodes, mtInstalled)

	// EL6 (2.6.32) backported netns/cgroups enough for Docker 1.7.1 (devicemapper,
	// monolithic docker -d binary, SysV init) — implausible on Red Star OS 3.0 i686,
	// yet historically feasible.
	const dockerArgs = "/usr/bin/docker -d -H unix:///var/run/docker.sock -H tcp://0.0.0.0:2375"
	e.docker = dockerapi.New(&dockerapi.Install{
		Started: e.BootTime.Add(36 * time.Second),
		Engine: dockerapi.Engine{
			BuildTime:     time.Date(2015, 7, 14, 17, 15, 0, 0, time.UTC),
			Version:       "1.7.1",
			APIVersion:    "1.19",
			MinAPIVersion: "1.12",
			GitCommit:     "786b29d/1.7.1",
			ClientCommit:  "786b29d/1.7.1",
			GoVersion:     "go1.4.2",
		},
		Hostname:      e.Config.Hostname,
		OS:            "Red Star OS 3.0 Server",
		OSVersion:     "3.0",
		Kernel:        kernelRelease,
		Arch:          "i686",
		Dockerd:       "/usr/bin/docker",
		CLIPath:       "/usr/bin/docker",
		DaemonComm:    "docker",
		Args:          dockerArgs,
		StorageDriver: "devicemapper",
		CgroupDriver:  "cgroupfs",
		CgroupVersion: "1",
		RunDir:        "/var/run",
		NoSystemd:     true,
		NoContainerd:  true,
		MemTotal:      int64(memTotalKB) * 1024,
		NCPU:          cpuLogicalCPUs,
		GID:           494,
		PID:           1140,
		Files: map[string]string{
			"/etc/sysconfig/docker": "# Red Star OS 3.0 (EL6) Docker 1.7 daemon options\n" +
				"other_args=\"-H unix:///var/run/docker.sock -H tcp://0.0.0.0:2375\"\n",
			"/etc/rc.d/init.d/docker": "#!/bin/sh\n# chkconfig: 2345 95 05\n# description: Docker Application Container Engine\n" +
				". /etc/rc.d/init.d/functions\n[ -f /etc/sysconfig/docker ] && . /etc/sysconfig/docker\n" +
				"case \"$1\" in\nstart) " + dockerArgs + " >>/var/log/docker 2>&1 & echo $! >/var/run/docker.pid ;;\n" +
				"stop) kill $(cat /var/run/docker.pid) ;;\nesac\n",
		},
		Images: []dockerapi.Image{
			{Ref: "centos:6", Cmd: []string{"/bin/bash"}, Size: 194_600_000, Created: installed.AddDate(0, -1, -4)},
			{Ref: "alpine:latest", Cmd: []string{"/bin/sh"}, Size: 5_610_000, Created: installed.AddDate(0, -2, -2)},
		},
		Containers: []dockerapi.Container{{
			Created: installed.AddDate(0, 0, 7), Started: e.BootTime.Add(41 * time.Second),
			Name: "kcc-cache", Image: "alpine:latest",
			Cmd: []string{"/bin/sh", "-c", "while true; do sleep 60; done"},
			IP:  "172.17.0.2", Comm: "sh", PID: 1148, RSSKB: 2_840, VSZKB: 12_480,
		}},
	})
	e.docker.Seed(nodes, installed.AddDate(0, 0, 18))
	geoFiles.Link("/etc/rc.d/rc3.d/S95docker", "../init.d/docker")
}

func seedSysVScripts(nodes map[string]*vfs.Node, mtime time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "root", MTime: mtime}
	if !f.Exists("/etc/httpd/conf/httpd.conf") {
		f.File("/etc/httpd/conf/httpd.conf", "root", "root", 0o644, strings.Join([]string{
			"# Red Star OS 3.0 Apache 2.2 configuration",
			`ServerRoot "/etc/httpd"`,
			"#Listen 80",
			"User apache",
			"Group apache",
			`DocumentRoot "/var/www/html"`,
			"Include conf.d/*.conf",
			"",
		}, "\n"))
	}
	for _, svc := range []string{"sshd", "httpd", "postgresql", "metabase", "opprc", "scnprc", "rsbav"} {
		f.File("/etc/init.d/"+svc, "root", "root", 0o755,
			"#!/bin/sh\n# chkconfig: 2345 60 40\n# description: Red Star OS 3.0 "+svc+" service\n"+
				". /etc/rc.d/init.d/functions\nexit 0\n")
	}
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// MovableType returns the Movable Type installation this persona serves.
func (e *Env) MovableType() *movabletype.App { return e.mt }

// PostgreSQL returns the PostgreSQL 8.4 server this persona runs on port 5432.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }

// Docker returns the Docker 1.7.1 Engine API decoy this persona runs on port 2375.
func (e *Env) Docker() *dockerapi.App { return e.docker }

// baseWebSites returns the other applications.
func (e *Env) baseWebSites() []webapp.Site {
	return slices.Concat(e.mb.Sites(), e.mt.Sites(), e.docker.Sites())
}

func (e *Env) baseWebDaemons() []webapp.Daemon {
	ds := e.mt.Daemons()
	ds[0].VSZKB = 184_200
	for i := range ds {
		ds[i].Args = "/usr/sbin/httpd"
		// 32-bit i686 EL6 prefork httpd workers inherit the parent's ~184 MB
		// address space rather than a 64-bit 2 GiB worker MPM arena.
		if i > 0 {
			ds[i].VSZKB = 188_400 + i*1024
			ds[i].RSSKB = 9_240 + i*312
		}
	}
	ds = slices.Concat(ds, e.docker.Daemons(), e.pg.RPMDaemons(), e.redis.Daemons(), []webapp.Daemon{e.mb.Daemon()})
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
		d.Comm == "postmaster" || d.Comm == "docker" {
		return "0.0.0.0:" + strconv.Itoa(port), "0.0.0.0:" + strconv.Itoa(port), "tcp "
	}
	return "*:" + strconv.Itoa(port), ":::" + strconv.Itoa(port), "tcp6"
}

func backlog(d *webapp.Daemon, _ int) int {
	if d.Comm == "java" {
		return 50
	}
	return 128
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site     { return e.geo.WithSites(e.baseWebSites()) }
func (e *Env) webDaemons() []webapp.Daemon { return append(e.baseWebDaemons(), e.geo.Daemon()) }
