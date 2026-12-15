package dragonflybsd

import (
	"slices"
	"strconv"
	"strings"
	"time"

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
	httpdServer  = "Apache/2.4.58 (DragonFly)"
	httpdBuilt   = "Oct 22 2023 00:00:00"
	nodeVersion  = "v20.11.1"
	java21       = "/usr/local/openjdk21/bin/java"
	java21String = "openjdk version \"21.0.2\" 2024-01-16\n" +
		"OpenJDK Runtime Environment (build 21.0.2+13-1)\n" +
		"OpenJDK 64-Bit Server VM (build 21.0.2+13-1, mixed mode, sharing)"
)

func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -40)

	e.pg = pgsql.New(&pgsql.Install{
		Started:  e.BootTime.Add(24 * time.Second),
		Hostname: e.Config.Hostname,
		Version: "PostgreSQL 15.6 on x86_64-portbld-dragonfly6.4, " +
			"compiled by cc (DragonFly) 8.3.0, 64-bit",
		ServerVersion: "15.6",
		Cluster:       "15/main",
		Major:         15,
		Bin:           "/usr/local/bin",
		DataDir:       "/var/db/postgres/data15",
		ConfigDir:     "/var/db/postgres/data15",
		SocketDir:     "/tmp",
		LogFile:       "/var/log/postgresql.log",
		TimeZone:      "UTC",
		Database:      "hammer_meta",
		Password:      "postgres",
		PID:           810,
		Account: webapp.Account{
			Name: "postgres", GECOS: "PostgreSQL Daemon",
			Home: "/var/db/postgres", Shell: "/bin/sh", UID: 770, GID: 770,
		},
		Init: webapp.FreeBSDRC,
	})
	e.pg.Seed(nodes, installed.AddDate(0, 0, -5))

	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(31 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      877,
		GID:      877,
		GECOS:    "Metabase BI",
		Shell:    "/sbin/nologin",
		Dir:      "/usr/local/metabase",
		Java:     "/usr/local/openjdk17/bin/java",
		JavaLink: "/usr/local/bin/java",
		JavaVersion: "openjdk version \"17.0.10\" 2024-01-16\n" +
			"OpenJDK Runtime Environment (build 17.0.10+7-1)\n" +
			"OpenJDK 64-Bit Server VM (build 17.0.10+7-1, mixed mode, sharing)",
		ConfigFile: "/usr/local/etc/metabase.env",
		LogFile:    "/var/log/metabase.log",
		PID:        845,
		Init:       metabase.FreeBSDRC,
	})
	e.mb.Seed(nodes, installed)

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: "/usr/local/geoserver", Java: e.mb.Java, PID: e.mb.PID + 83, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -20))

	e.next = nextjs.New(&nextjs.Install{
		Started: e.BootTime.Add(35 * time.Second),
		Account: webapp.Account{
			Name: "opsportal", GECOS: "Storage Portal (Next.js)", Shell: "/sbin/nologin", UID: 876, GID: 876,
		},
		Hostname:    e.Config.Hostname,
		Title:       "DragonFly Storage Portal",
		Name:        "opsportal",
		Dir:         "/usr/local/www/opsportal",
		Node:        "/usr/local/bin/node",
		NodeLink:    "/usr/local/bin/node",
		NodeVersion: nodeVersion,
		Comm:        "node",
		LogFile:     "/var/log/opsportal.log",
		PID:         882,
		Init:        webapp.FreeBSDRC,
	})
	e.next.Seed(nodes, installed.AddDate(0, 0, 4))

	e.kestra = kestra.New(&kestra.Install{
		Started: e.BootTime.Add(39 * time.Second),
		Account: webapp.Account{
			Name: "kestra", GECOS: "Kestra orchestrator", Shell: "/sbin/nologin", UID: 875, GID: 875,
		},
		Hostname:    e.Config.Hostname,
		Dir:         "/usr/local/kestra",
		Java:        java21,
		JavaVersion: java21String,
		LogFile:     "/var/log/kestra.log",
		PID:         914,
		Init:        webapp.FreeBSDRC,
	})
	e.kestra.Seed(nodes, installed.AddDate(0, 0, 10))

	mtInstalled := installed.AddDate(0, 0, 15)
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(29 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: httpdServer,
		HttpdBuilt:   httpdBuilt,
		Httpd:        "/usr/local/sbin/httpd",
		Comm:         "httpd",
		HttpdArgs:    "-DNOHTTPACCEPT",
		User:         "www",
		Group:        "www",
		ConfFile:     "/usr/local/etc/apache24/Includes/mt.conf",
		CGIDir:       "/usr/local/www/apache24/cgi-bin/mt",
		StaticDir:    "/usr/local/www/apache24/data/mt-static",
		DocRoot:      "/usr/local/www/apache24/data",
		Perl:         "/usr/local/bin/perl",
		IndexHTML:    "<html><body><h1>It works! (DragonFly BSD)</h1></body></html>\n",
		PIDs:         []int{830, 852, 853, 854},
		Port:         8000,
		Init:         webapp.FreeBSDRC,
	})
	e.mt.Seed(nodes, mtInstalled)
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "wheel", MTime: mtInstalled}
	if !f.Exists("/usr/local/etc/apache24/httpd.conf") {
		f.File("/usr/local/etc/apache24/httpd.conf", "root", "wheel", 0o644,
			strings.Join([]string{"# Apache 2.4 DragonFly BSD DPorts", "User www", "Group www", "Include etc/apache24/Includes/*.conf", ""}, "\n"))
	}
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// NextJS returns the Next.js application this persona runs on port 3000.
func (e *Env) NextJS() *nextjs.App { return e.next }

// MovableType returns the Movable Type installation this persona serves.
func (e *Env) MovableType() *movabletype.App { return e.mt }

// Kestra returns the Kestra server this persona runs.
func (e *Env) Kestra() *kestra.App { return e.kestra }

// PostgreSQL returns the PostgreSQL 15 server this persona runs on port 5432.
func (e *Env) PostgreSQL() *pgsql.Instance { return e.pg }

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site {
	return e.geo.WithSites(slices.Concat(e.mb.Sites(), e.next.Sites(), e.kestra.Sites(), e.mt.Sites()))
}

func (e *Env) webDaemons() []webapp.Daemon {
	rd := e.redis.Daemons()
	rd[0].Args = redisArgs // Redis has no setproctitle on DragonFly
	ds := slices.Concat(e.mt.Daemons(), e.pg.Daemons(), rd, []webapp.Daemon{e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon(), e.geo.Daemon()})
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
