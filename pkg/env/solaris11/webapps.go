package solaris11

import (
	"slices"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// addWebApps installs the persona's web applications and adds their
// accounts, processes, and SMF services:
//   - Metabase under SMF on Oracle JDK 11, the last Java release built for
//     SPARC, on ports 80 and 443
//   - the bundled Apache 2.4 (svc:/network/http:apache24), moved to port 8000,
//     serving an unfinished Movable Type on Perl 5.16
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(52 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      121,
		GID:      121,
		GECOS:    "Metabase BI",
		Shell:    "/usr/bin/false",
		Dir:      "/opt/metabase",
		Java:     "/usr/jdk/instances/jdk-11.0.20/bin/java",
		JavaVersion: "java version \"11.0.20\" 2023-07-18 LTS\n" +
			"Java(TM) SE Runtime Environment 18.9 (build 11.0.20+9-LTS-256)\n" +
			"Java HotSpot(TM) 64-Bit Server VM 18.9 (build 11.0.20+9-LTS-256, mixed mode)",
		ConfigFile: "/etc/opt/metabase/metabase.env",
		LogFile:    "/var/opt/metabase/metabase.log",
		PID:        817,
		Init:       metabase.SMF,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -71))

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: "/opt/geoserver", Java: e.mb.Java, PID: e.mb.PID + 83, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))

	// webservd is the reserved web server account every Solaris 11 has.
	webapp.AddAccount(nodes, webapp.Account{
		Name: "webservd", GECOS: "WebServer Reserved UID", Home: "/", Shell: "", UID: 80, GID: 80,
	}, e.BootTime.AddDate(-1, 0, 0))
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(46 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: "Apache/2.4.10 (Unix)",
		HttpdBuilt:   "Jul 22 2014 04:12:37",
		Httpd:        "/usr/apache2/2.4/bin/httpd",
		Comm:         "httpd",
		HttpdArgs:    "-k start",
		User:         "webservd",
		Group:        "webservd",
		ConfFile:     "/etc/apache2/2.4/conf.d/movabletype.conf",
		CGIDir:       "/var/apache2/2.4/cgi-bin/mt",
		StaticDir:    "/var/apache2/2.4/htdocs/mt-static",
		DocRoot:      "/var/apache2/2.4/htdocs",
		Perl:         "/usr/perl5/5.16/bin/perl",
		PIDs:         []int{802, 806, 807, 808},
		Port:         8000,
		Init:         webapp.SMF,
	})
	e.mt.Seed(nodes, e.BootTime.AddDate(0, 0, -15))

	e.addPostgres(nodes)
	e.addRedis(nodes)

	passwd, _ := readBaseNode(nodes, "/etc/passwd") //nolint:errcheck // Seed just wrote it
	group, _ := readBaseNode(nodes, "/etc/group")   //nolint:errcheck // Seed just wrote it
	e.Users = parsePasswd(filterColonLines(passwd), parseGroupNames(filterColonLines(group)))
	ds := e.webDaemons()
	for i := range ds {
		d := &ds[i]
		uid := 0
		if u, ok := e.LookupPersonaUser(d.User); ok {
			uid = u.UID
		}
		e.Processes = append(e.Processes, Process{
			PID: d.PID, PPID: d.PPID, UID: uid, User: d.User, TTY: "?", State: "S", Zone: "global",
			Start: d.Started, CPUTime: d.CPU, VSZKB: d.VSZKB, RSSKB: d.RSSKB, Cmd: d.Comm, Args: d.Args,
		})
	}
	slices.SortFunc(e.Processes, func(a, b Process) int { return a.PID - b.PID })
	e.Services = append(e.Services,
		Service{State: "online", Since: e.mt.Started, FMRI: "svc:/network/http:apache24"},
		Service{State: "online", Since: e.mb.Started, FMRI: "svc:/application/metabase:default"},
		Service{State: "online", Since: e.geo.Started, FMRI: "svc:/application/geoserver:default"},
	)
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// MovableType returns the Movable Type installation this persona serves.
func (e *Env) MovableType() *movabletype.App { return e.mt }

// baseWebSites returns the other applications.
func (e *Env) baseWebSites() []webapp.Site { return append(e.mb.Sites(), e.mt.Sites()...) }

// webDaemons returns the web applications' processes, and PostgreSQL's and
// Redis's.
func (e *Env) baseWebDaemons() []webapp.Daemon {
	return slices.Concat(e.mt.Daemons(), []webapp.Daemon{e.mb.Daemon()}, e.pgDaemons(), e.redis.Daemons())
}

// transferConfig configures wget and curl, which reach the web applications
// on this host.
func (e *Env) transferConfig() posixcmd.TransferConfig {
	return posixcmd.TransferConfig{
		Fetcher:    e.Fetcher,
		OnOutbound: e.OnOutbound,
		Sites:      e.WebSites(),
		LocalHosts: []string{e.Config.Hostname, e.FQDN(), e.Config.IPv4},
		WgetUA:     "Wget/1.15 (solaris2.11)",
		CurlUA:     "curl/7.36.0",
	}
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site     { return e.geo.WithSites(e.baseWebSites()) }
func (e *Env) webDaemons() []webapp.Daemon { return append(e.baseWebDaemons(), e.geo.Daemon()) }
