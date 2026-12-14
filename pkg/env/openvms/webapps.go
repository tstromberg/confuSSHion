package openvms

import (
	"context"
	"io"
	"io/fs"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// javaSetup is the VSI OpenJDK 17 procedure that defines the java command.
const javaSetup = "/SYS$COMMON/OPENJDK$17/COM/OPENJDK$17_SETUP.COM"

// metabaseUser is the account the detached METABASE process runs under.
var metabaseUser = env.User{Name: "METABASE", Group: "METABASE", Home: "/DSA0/METABASE", Shell: "DCL", UID: 300, GID: 300}

// apacheUser is the account VSI's Apache web server runs as, and so the
// CGI scripts it starts.
var apacheUser = env.User{Name: "APACHE$WWW", Group: "APACHE$WWW", Home: "/SYS$COMMON/APACHE", Shell: "DCL", UID: 301, GID: 301}

// apacheStartup is VSI Apache's startup procedure, run from SYSTARTUP_VMS.COM.
const apacheStartup = "/SYS$SYSROOT/SYS$STARTUP/APACHE$STARTUP.COM"

// vmsProcess is a web application process as SHOW SYSTEM names it.
type vmsProcess struct {
	name string
	d    webapp.Daemon
}

// addWebApps installs the web applications this node serves: Metabase on
// VSI OpenJDK 17 (80, 443) and VSI's Apache port with an unfinished Movable
// Type on VSI Perl (8000), each as a detached process started at boot under
// its own UAF account.
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	e.addMetabase(nodes)
	e.addApache(nodes)
}

// addMetabase installs Metabase on VSI OpenJDK 17 as a detached process
// started at boot, with its own UAF account.
func (e *Env) addMetabase(nodes map[string]*vfs.Node) {
	e.Users = append(e.Users, metabaseUser)
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(2*time.Minute + 14*time.Second),
		Hostname: strings.ToLower(e.Config.Hostname),
		User:     metabaseUser.Name,
		Group:    metabaseUser.Group,
		UID:      metabaseUser.UID,
		GID:      metabaseUser.GID,
		Dir:      metabaseUser.Home,
		Java:     "/SYS$COMMON/OPENJDK$17/BIN/JAVA$JAVA.EXE",
		JavaVersion: "openjdk version \"17.0.17\" 2025-10-21\n" +
			"OpenJDK Runtime Environment (build 17.0.17+0-VSI)\n" +
			"OpenJDK 64-Bit Server VM (build 17.0.17+0-VSI, mixed mode)",
		ConfigFile: "/DSA0/METABASE/METABASE_ENV.COM",
		LogFile:    "/DSA0/METABASE/METABASE.LOG",
		PID:        0x2020012C,
		Init:       metabase.OpenVMSStartup,
	})
	installed := e.BootTime.AddDate(0, 0, -96)
	e.mb.Seed(nodes, installed)

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: e.mb.Dir + "/geoserver", Java: e.mb.Java, PID: e.mb.PID + 20000, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))

	setup := "$! VSI OpenJDK 17 for OpenVMS x86-64: define the java command\r\n" +
		"$ DEFINE/NOLOG JAVA$JAVA_HOME SYS$COMMON:[OPENJDK$17]\r\n" +
		"$ java :== $SYS$COMMON:[OPENJDK$17.BIN]JAVA$JAVA.EXE\r\n$ EXIT\r\n"
	nodes[path.Dir(javaSetup)] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "SYSTEM", Group: "SYSTEM", MTime: installed, Size: 512}
	nodes[javaSetup] = &vfs.Node{Mode: 0o644, Owner: "SYSTEM", Group: "SYSTEM", MTime: installed, Data: []byte(setup), Size: int64(len(setup))}
	if n, ok := nodes["/SYS$SYSROOT/SYSMGR/SYLOGIN.COM"]; ok {
		text := env.ReadNodeText(n)
		if i := strings.LastIndex(text, "$ EXIT"); i >= 0 {
			text = text[:i] + "$ @SYS$COMMON:[OPENJDK$17.COM]OPENJDK$17_SETUP.COM\r\n" + text[i:]
			c := *n
			c.Data, c.Size, c.Source = []byte(text), int64(len(text)), nil
			nodes["/SYS$SYSROOT/SYSMGR/SYLOGIN.COM"] = &c
		}
	}
}

// addApache installs VSI's Apache web server (CSWS) serving Movable Type's
// CGI scripts on port 8000.
func (e *Env) addApache(nodes map[string]*vfs.Node) {
	e.Users = append(e.Users, apacheUser)
	installed := e.BootTime.AddDate(0, 0, -64)
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(1*time.Minute + 38*time.Second),
		Hostname:     strings.ToLower(e.Config.Hostname),
		ServerHeader: "Apache/2.4.58 (OpenVMS)",
		HttpdBuilt:   "Feb 22 2024 10:31:05",
		Httpd:        "/SYS$COMMON/APACHE/APACHE$HTTPD_SHR.EXE",
		Comm:         apacheUser.Name,
		User:         apacheUser.Name,
		Group:        apacheUser.Group,
		RootGroup:    "SYSTEM",
		ConfFile:     "/SYS$COMMON/APACHE/CONF/MT.CONF",
		CGIDir:       "/SYS$COMMON/APACHE/CGI-BIN/MT",
		StaticDir:    "/SYS$COMMON/APACHE/HTDOCS/MT-STATIC",
		DocRoot:      "/SYS$COMMON/APACHE/HTDOCS",
		Perl:         "/perl_root/perl",
		PIDs:         []int{0x20200130, 0x20200131, 0x20200132},
		Port:         8000,
		Init:         webapp.OpenVMSStartup,
	})
	e.mt.Seed(nodes, installed)

	files := webapp.Files{Nodes: nodes, Owner: "SYSTEM", Group: "SYSTEM", MTime: installed}
	files.File("/SYS$COMMON/APACHE/CONF/HTTPD.CONF", "SYSTEM", "SYSTEM", 0o644,
		"ServerRoot \"/apache$root\"\nUser APACHE$WWW\nGroup APACHE$WWW\nServerName "+strings.ToLower(e.Config.Hostname)+"\n"+
			"DocumentRoot \"/apache$common/htdocs\"\nErrorLog logs/error_log\nLogLevel warn\nInclude /apache$common/conf/mt.conf\n")
	files.File(apacheStartup, "SYSTEM", "SYSTEM", 0o750, "$! VSI Apache Web Server startup\r\n"+
		"$ DEFINE/SYSTEM/EXECUTIVE APACHE$ROOT SYS$COMMON:[APACHE.]/TRANSLATION=CONCEALED\r\n"+
		"$ DEFINE/SYSTEM/EXECUTIVE APACHE$COMMON APACHE$ROOT:[000000]\r\n"+
		"$ RUN/DETACHED/PROCESS_NAME=\"APACHE$WWW\"/UIC=[APACHE$WWW]/PRIVILEGES=(NETMBX,TMPMBX) -\r\n"+
		"      /INPUT=NL:/OUTPUT=APACHE$COMMON:[LOGS]APACHE$SERVER.LOG APACHE$COMMON:[000000]APACHE$HTTPD_SHR.EXE\r\n$ EXIT\r\n")
	files.InsertBefore("/SYS$SYSROOT/SYSMGR/SYSTARTUP_VMS.COM", "$ EXIT", "$ @SYS$STARTUP:APACHE$STARTUP.COM\r\n")
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// MovableType returns the Movable Type installation this persona serves.
func (e *Env) MovableType() *movabletype.App { return e.mt }

// baseWebSites returns the other applications.
func (e *Env) baseWebSites() []webapp.Site { return append(e.mb.Sites(), e.mt.Sites()...) }

// webDaemons returns the web applications' processes.
func (e *Env) baseWebDaemons() []webapp.Daemon {
	return append([]webapp.Daemon{e.mb.Daemon()}, e.mt.Daemons()...)
}

// webProcesses names webDaemons as SHOW SYSTEM does: by process name, with
// Apache's worker processes numbered after the parent's.
func (e *Env) webProcesses() []vmsProcess {
	procs := []vmsProcess{{name: "METABASE", d: e.mb.Daemon()}, {name: "GEOSERVER", d: e.geo.Daemon()}}
	ds := e.mt.Daemons()
	for i := range ds {
		name := apacheUser.Name
		if i > 0 {
			name += strconv.Itoa(i)
		}
		procs = append(procs, vmsProcess{name: name, d: ds[i]})
	}
	return procs
}

func (e *Env) transfer() solaris11.TransferConfig {
	host := strings.ToLower(e.Config.Hostname)
	return solaris11.TransferConfig{
		Fetcher:    e.Fetcher,
		Sites:      e.WebSites(),
		LocalHosts: []string{host, host + "." + strings.ToLower(e.Config.Domain), e.Config.IPv4},
	}
}

// download fetches rawURL, answering requests for this node from its own web
// applications (against fsys) rather than the network.
func (e *Env) download(ctx context.Context, fsys *vfs.FS, rawURL, userAgent string) (*fetch.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	return e.transfer().GetWithFS(ctx, fsys, rawURL, u, userAgent)
}

// offline reports whether rawURL cannot be fetched: there is no network and
// it does not name this node.
func (e *Env) offline(rawURL string) bool {
	if e.Fetcher != nil {
		return false
	}
	u, err := url.Parse(rawURL)
	return err != nil || !e.transfer().IsLocal(u.Hostname())
}

// cmdHTTPD is the HTTPD foreign command VSI Apache's login procedure defines.
func (s *dclSession) cmdHTTPD(args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		switch strings.ToLower(a) {
		case "-v", "-V":
			wprintf(stdout, "Server version: %s\r\nServer built:   %s\r\n", s.env.mt.ServerHeader, s.env.mt.HttpdBuilt)
			return 0
		case "-t":
			wprint(stderr, "Syntax OK\r\n")
			return 0
		}
	}
	wprintf(stderr, "(SYSTEM-F-DUPLNAM)duplicate name: AH00072: make_sock: could not bind to address 0.0.0.0:%d\r\n"+
		"no listening sockets available, shutting down\r\nAH00015: Unable to open logs\r\n", s.env.mt.Port)
	return 1
}

// cmdJava is the java foreign command defined by the OpenJDK setup
// procedure that SYLOGIN.COM runs.
func (s *dclSession) cmdJava(args []string, stdout, stderr io.Writer) int {
	mb := s.env.mb
	for _, a := range args {
		switch strings.ToLower(a) {
		case "-version", "-showversion":
			wprint(stderr, strings.ReplaceAll(mb.JavaVersion, "\n", "\r\n")+"\r\n")
			return 0
		case "--version":
			wprint(stdout, strings.ReplaceAll(strings.Replace(mb.JavaVersion, ` version "`, " ", 1), "\n", "\r\n")+"\r\n")
			return 0
		case "-jar":
			wprintf(stderr, "ERROR metabase.server :: Failed to start embedded Jetty webserver\r\n"+
				"java.io.IOException: Failed to bind to 0.0.0.0/0.0.0.0:%d\r\n"+
				"Caused by: java.net.BindException: address already in use\r\n", metabase.HTTPPort)
			return 1
		}
	}
	wprint(stderr, "Usage: java [options] <mainclass> [args...]\r\n           (to execute a class)\r\n"+
		"   or  java [options] -jar <jarfile> [args...]\r\n           (to execute a jar file)\r\n")
	return 1
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site     { return e.geo.WithSites(e.baseWebSites()) }
func (e *Env) webDaemons() []webapp.Daemon { return append(e.baseWebDaemons(), e.geo.Daemon()) }
