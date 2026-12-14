package freebsdamd64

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
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Installed package versions.
const (
	httpdServer  = "Apache/2.4.65 (FreeBSD)"
	httpdBuilt   = "Jul 26 2025 02:11:37"
	nodeVersion  = "v22.20.0"
	java21       = "/usr/local/openjdk21/bin/java"
	java21String = "openjdk version \"21.0.8\" 2025-07-15\n" +
		"OpenJDK Runtime Environment (build 21.0.8+9-1)\n" +
		"OpenJDK 64-Bit Server VM (build 21.0.8+9-1, mixed mode, sharing)"
)

// addWebApps installs the web applications this host runs:
//   - Metabase under rc.d on the openjdk17 package (80, 443); its account
//     binds them because sysctl.conf lowers net.inet.ip.portrange.reservedhigh
//   - a Next.js portal on the node22 package (3000)
//   - Kestra on the openjdk21 package (8080, 8081)
//   - the apache24 package serving an unfinished Movable Type (8000)
//
// It adds their accounts, files, and rc.d scripts.
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -83)
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(44 * time.Second),
		Hostname: e.Config.Hostname,
		User:     "metabase",
		UID:      877,
		GID:      877,
		GECOS:    "Metabase BI",
		Shell:    "/usr/sbin/nologin",
		Dir:      "/usr/local/metabase",
		Java:     "/usr/local/openjdk17/bin/java",
		JavaLink: "/usr/local/bin/java",
		JavaVersion: "openjdk version \"17.0.13\" 2024-10-15\n" +
			"OpenJDK Runtime Environment (build 17.0.13+11-1)\n" +
			"OpenJDK 64-Bit Server VM (build 17.0.13+11-1, mixed mode, sharing)",
		ConfigFile: "/usr/local/etc/metabase.conf",
		LogFile:    "/var/log/metabase.log",
		PID:        921,
		Init:       metabase.FreeBSDRC,
	})
	e.mb.Seed(nodes, installed)

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: "/usr/local/geoserver", Java: e.mb.Java, PID: e.mb.PID + 20000, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))

	e.next = nextjs.New(&nextjs.Install{
		Started: e.BootTime.Add(47 * time.Second),
		Account: webapp.Account{
			Name: "custportal", GECOS: "Customer portal (Next.js)", Shell: "/usr/sbin/nologin", UID: 878, GID: 878,
		},
		Hostname:    e.Config.Hostname,
		Title:       "Customer Portal",
		Name:        "custportal",
		Dir:         "/usr/local/www/custportal",
		Node:        "/usr/local/bin/node",
		NodeVersion: nodeVersion,
		Comm:        "node",
		Args:        "node: next-server (v" + nextjs.Version + ") (node)",
		LogFile:     "/var/log/custportal.log",
		PID:         934,
		Init:        webapp.FreeBSDRC,
	})
	e.next.Seed(nodes, installed.AddDate(0, 0, 12))

	e.kestra = kestra.New(&kestra.Install{
		Started: e.BootTime.Add(51 * time.Second),
		Account: webapp.Account{
			Name: "kestra", GECOS: "Kestra orchestrator", Shell: "/usr/sbin/nologin", UID: 879, GID: 879,
		},
		Hostname:    e.Config.Hostname,
		Dir:         "/usr/local/kestra",
		Java:        java21,
		JavaVersion: java21String,
		LogFile:     "/var/log/kestra.log",
		PID:         948,
		Init:        webapp.FreeBSDRC,
	})
	e.kestra.Seed(nodes, installed.AddDate(0, 0, 30))

	mtInstalled := installed.AddDate(0, 0, 41)
	// www ships in the base system's passwd; this only covers a bare tree.
	webapp.AddAccount(nodes, webapp.Account{
		Name: "www", GECOS: "World Wide Web Owner", Home: "/nonexistent", Shell: "/usr/sbin/nologin", UID: 80, GID: 80,
	}, mtInstalled)
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(39 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: httpdServer,
		HttpdBuilt:   httpdBuilt,
		Httpd:        "/usr/local/sbin/httpd",
		Comm:         "httpd",
		HttpdArgs:    "-DNOHTTPACCEPT",
		User:         "www",
		Group:        "www",
		RootGroup:    "wheel",
		ConfFile:     "/usr/local/etc/apache24/Includes/mt.conf",
		CGIDir:       "/usr/local/www/apache24/cgi-bin/mt",
		StaticDir:    "/usr/local/www/apache24/data/mt-static",
		DocRoot:      "/usr/local/www/apache24/data",
		Perl:         "/usr/local/bin/perl",
		PIDs:         []int{902, 905, 906, 907},
		Port:         8000,
		Init:         webapp.FreeBSDRC,
	})
	e.mt.Seed(nodes, mtInstalled)
	seedApache24(nodes, mtInstalled)
}

// seedApache24 writes the parts of the apache24 package Apache needs: the
// main configuration, with Listen 80 given up to Metabase, and the port's
// rc.d script, enabled in rc.conf.
func seedApache24(nodes map[string]*vfs.Node, mtime time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "wheel", MTime: mtime}
	if !f.Exists("/usr/local/etc/apache24/httpd.conf") {
		f.File("/usr/local/etc/apache24/httpd.conf", "root", "wheel", 0o644, strings.Join([]string{
			"#",
			"# This is the main Apache HTTP server configuration file.",
			"#",
			`ServerRoot "/usr/local"`,
			"",
			"# Metabase holds :80 on this host; sites Listen on their own ports in Includes.",
			"#Listen 80",
			"",
			"LoadModule mpm_prefork_module libexec/apache24/mod_mpm_prefork.so",
			"LoadModule authz_core_module libexec/apache24/mod_authz_core.so",
			"LoadModule mime_module libexec/apache24/mod_mime.so",
			"LoadModule dir_module libexec/apache24/mod_dir.so",
			"LoadModule alias_module libexec/apache24/mod_alias.so",
			"LoadModule cgi_module libexec/apache24/mod_cgi.so",
			"",
			"User www",
			"Group www",
			"",
			"ServerAdmin you@example.com",
			`DocumentRoot "/usr/local/www/apache24/data"`,
			"",
			`ErrorLog "/var/log/httpd-error.log"`,
			"LogLevel warn",
			"",
			"Include etc/apache24/Includes/*.conf",
			"",
		}, "\n"))
	}
	if !f.Exists("/usr/local/etc/rc.d/apache24") {
		f.File("/usr/local/etc/rc.d/apache24", "root", "wheel", 0o555, "#!/bin/sh\n\n# PROVIDE: apache24\n"+
			"# REQUIRE: LOGIN cleanvar sshd\n# KEYWORD: shutdown\n\n. /etc/rc.subr\n\nname=\"apache24\"\nrcvar=\"apache24_enable\"\n\n"+
			"start_precmd=\"apache24_prestart\"\nrestart_precmd=\"apache24_checkconfig\"\nreload_precmd=\"apache24_checkconfig\"\n\n"+
			"command=\"/usr/local/sbin/httpd\"\npidfile=\"/var/run/httpd.pid\"\n\nload_rc_config $name\n\n"+
			": ${apache24_enable=\"NO\"}\n: ${apache24_http_accept_enable=\"NO\"}\n\n"+
			"apache24_prestart() {\n\tif checkyesno apache24_http_accept_enable; then\n"+
			"\t\t/sbin/kldstat -q -m accf_http || /sbin/kldload accf_http\n"+
			"\telse\n\t\tapache24_flags=\"${apache24_flags} -DNOHTTPACCEPT\"\n\tfi\n}\n\nrun_rc_command \"$1\"\n")
	}
	f.Append("/etc/rc.conf", "apache24_enable=\"YES\"\n")
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// NextJS returns the Next.js application this persona runs on port 3000.
func (e *Env) NextJS() *nextjs.App { return e.next }

// MovableType returns the Movable Type installation this persona serves.
func (e *Env) MovableType() *movabletype.App { return e.mt }

// Kestra returns the Kestra server this persona runs.
func (e *Env) Kestra() *kestra.App { return e.kestra }

// baseWebSites returns the other applications.
func (e *Env) baseWebSites() []webapp.Site {
	sites := e.mb.Sites()
	sites = append(sites, e.next.Sites()...)
	sites = append(sites, e.kestra.Sites()...)
	return append(sites, e.mt.Sites()...)
}

// webDaemons returns the processes of every web application, and of
// PostgreSQL and Redis, in PID order.
// The apache24 package runs the prefork MPM, whose processes are all small.
// Redis retitles itself with FreeBSD's setproctitle(3), which prefixes the
// program name, and ps appends the command name to a title not ending in it.
func (e *Env) baseWebDaemons() []webapp.Daemon {
	ds := e.mt.Daemons()
	for i := range ds {
		ds[i].VSZKB = 31_244 + min(i, 1)*132
	}
	ds = append(ds, e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon())
	ds = append(ds, e.pgDaemons()...)
	rd := e.redis.Daemons()
	rd[0].Args = "redis-server: " + rd[0].Args + " (redis-server)"
	ds = append(ds, rd...)
	slices.SortFunc(ds, func(a, b webapp.Daemon) int { return a.PID - b.PID })
	return ds
}

// webServices maps each web application's rc.d name to its main PID.
func (e *Env) webServices() map[string]int {
	if e.mb == nil {
		return map[string]int{}
	}
	return map[string]int{
		"metabase": e.mb.PID, "geoserver": e.geo.PID, e.next.Name: e.next.PID,
		"kestra": e.kestra.PID, "apache24": e.mt.PIDs[0], "postgresql": e.pg.PID,
		"redis": e.redis.PID,
	}
}

// sockProto returns the socket family a daemon listens on port with: Jetty
// binds IPv4 only, PostgreSQL and Redis IPv4 and IPv6 sockets apart (this
// is the IPv4 one), and the others a dual-stack IPv6 socket.
func sockProto(d *webapp.Daemon, port int) string {
	if (d.Comm == "java" && (port == metabase.HTTPPort || port == metabase.HTTPSPort)) || d.Comm == "postgres" || d.Comm == "redis-server" {
		return "tcp4"
	}
	return "tcp46"
}

// transferConfig configures curl, wget, and fetch, which reach this host's
// own sites without the network.
func (e *Env) transferConfig() solaris11.TransferConfig {
	return solaris11.TransferConfig{
		Fetcher:    e.Fetcher,
		OnOutbound: e.OnOutbound,
		Sites:      e.WebSites(),
		LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
		WgetUA:     "Wget/1.25.0",
		CurlUA:     "curl/8.14.1",
	}
}

// truncate cuts s to n bytes, as sockstat and top cut names.
func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// memSize formats kilobytes as top does: K, then M above 99999K.
func memSize(kb int) string {
	if kb > 99999 {
		return strconv.Itoa(kb/1024) + "M"
	}
	return strconv.Itoa(kb) + "K"
}

// psState returns a daemon's ps(1) STAT: the JVMs idle in umtx waits, node
// sleeps in kqueue, and Apache's prefork children wait in accept.
func psState(d *webapp.Daemon) string {
	switch {
	case d.Comm == "httpd" && d.PPID == 1, d.Comm == "postgres", d.Comm == "redis-server":
		return "Ss"
	case d.Comm == "node":
		return "S"
	default:
		return "I"
	}
}

// topState returns the wait channel top(1) shows for a daemon.
func topState(d *webapp.Daemon) string {
	switch {
	case d.Comm == "java":
		return "uwait"
	case d.Comm == "node", d.Comm == "postgres", d.Comm == "redis-server":
		return "kqread"
	case d.PPID == 1:
		return "select"
	default:
		return "accept"
	}
}

// threads returns a daemon's thread count.
func threads(d *webapp.Daemon) int {
	switch {
	case d.Comm == "java" && strings.Contains(d.Args, "metabase.jar"):
		return 47
	case d.Comm == "java":
		return 89
	case d.Comm == "node":
		return 11
	default:
		return 1
	}
}

// topTime formats CPU time as top(1) does: minutes:seconds.
func topTime(d time.Duration) string {
	s := int(d / time.Second)
	return strconv.Itoa(s/60) + ":" + pad2(s%60)
}

func pad2(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site {
	if e.geo == nil {
		return nil
	}
	return e.geo.WithSites(e.baseWebSites())
}
func (e *Env) webDaemons() []webapp.Daemon {
	if e.geo == nil {
		return nil
	}
	return append(e.baseWebDaemons(), e.geo.Daemon())
}
