package netbsdvax

import (
	"time"

	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// apacheRC is pkgsrc's www/apache24 rc.d script, which admins copy from
// /usr/pkg/share/examples/rc.d into /etc/rc.d.
const apacheRC = `#!/bin/sh
#
# $NetBSD: apache.sh,v 1.13 2017/03/29 19:16:10 gdt Exp $
#
# PROVIDE: apache
# REQUIRE: DAEMON
# KEYWORD: shutdown

$_rc_subr_loaded . /etc/rc.subr

name="apache"
rcvar=$name
command="/usr/pkg/sbin/apachectl"
ctl_command="/usr/pkg/sbin/apachectl"
pidfile="/var/run/httpd.pid"
required_files="/usr/pkg/etc/httpd/httpd.conf"

start_cmd="apache_doit start"
stop_cmd="apache_doit stop"

apache_doit()
{
	${ctl_command} ${1}
}

load_rc_config $name
run_rc_command "$1"
`

// httpdConf is pkgsrc's httpd.conf, trimmed by the admin; its Listen moved
// to the Movable Type virtual host.
const httpdConf = `ServerRoot "/usr/pkg"
#Listen 80
LoadModule mpm_prefork_module lib/httpd/mod_mpm_prefork.so
LoadModule authz_core_module lib/httpd/mod_authz_core.so
LoadModule mime_module lib/httpd/mod_mime.so
LoadModule log_config_module lib/httpd/mod_log_config.so
LoadModule unixd_module lib/httpd/mod_unixd.so
LoadModule dir_module lib/httpd/mod_dir.so
LoadModule alias_module lib/httpd/mod_alias.so
LoadModule cgi_module lib/httpd/mod_cgi.so
User www
Group www
ServerAdmin root@localhost
DocumentRoot "/usr/pkg/share/httpd/htdocs"
<Directory />
    AllowOverride none
    Require all denied
</Directory>
DirectoryIndex index.html
ErrorLog "/var/log/httpd/error_log"
LogLevel warn
CustomLog "/var/log/httpd/access_log" common
TypesConfig etc/httpd/mime.types
StartServers 2
MaxRequestWorkers 8
Include etc/httpd/movabletype.conf
`

// addWebApps installs Apache 2.4 and Perl from pkgsrc with an unfinished
// Movable Type, served on port 80 by the www account the apache24 package
// created. A VAXstation is too small and too slow for the JVM and Node.js
// applications the larger personas run.
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -48)
	webapp.AddAccount(nodes, webapp.Account{
		Name: "www", GECOS: "Apache HTTP Server", Home: "/nonexistent", Shell: "/sbin/nologin", UID: 1004, GID: 1004,
	}, installed)
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(41 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: "Apache/2.4.62 (Unix)",
		HttpdBuilt:   "Oct  9 2024 06:41:18",
		Httpd:        "/usr/pkg/sbin/httpd",
		Comm:         "httpd",
		HttpdArgs:    "-k start",
		User:         "www",
		Group:        "www",
		RootGroup:    "wheel",
		ConfFile:     "/usr/pkg/etc/httpd/movabletype.conf",
		CGIDir:       "/usr/pkg/libexec/cgi-bin/mt",
		StaticDir:    "/usr/pkg/share/httpd/htdocs/mt-static",
		DocRoot:      "/usr/pkg/share/httpd/htdocs",
		Perl:         "/usr/pkg/bin/perl",
		PIDs:         []int{402, 405, 406, 407},
		Port:         80,
		Init:         webapp.NetBSDRC,
	})
	e.mt.Seed(nodes, installed)

	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "wheel", MTime: installed}
	f.File("/etc/rc.d/apache", "root", "wheel", 0o555, apacheRC)
	f.Append("/etc/rc.conf", "apache=YES\n")
	if !f.Exists("/usr/pkg/etc/httpd/httpd.conf") {
		f.File("/usr/pkg/etc/httpd/httpd.conf", "root", "wheel", 0o644, httpdConf)
	}
	f.Synthetic("/usr/pkg/bin/perl", "root", "wheel", 0o755, webapp.MagicELF, 11_772)
	f.Synthetic("/usr/pkg/sbin/apachectl", "root", "wheel", 0o755, []byte("#!/bin/sh\n"), 3_412)
}

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return e.mt.Sites() }

// MovableType returns the Movable Type installation this persona serves.
func (e *Env) MovableType() *movabletype.App { return e.mt }

// webDaemons returns Apache's processes, sized for a 64 MB VAXstation.
func (e *Env) webDaemons() []webapp.Daemon {
	ds := e.mt.Daemons()
	for i := range ds {
		ds[i].VSZKB, ds[i].RSSKB = 6912, 2860
		if i == 0 {
			ds[i].VSZKB, ds[i].RSSKB = 6840, 3120
		}
	}
	return ds
}
