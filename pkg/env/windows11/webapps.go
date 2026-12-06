package windows11

import (
	"context"
	"io"
	"io/fs"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/kestra"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Installed runtimes and servers.
const (
	nodeExe      = `C:\Program Files\nodejs\node.exe`
	nodeVersion  = "v22.20.0"
	kestraJava   = `C:\Program Files\Eclipse Adoptium\jdk-21.0.8.9-hotspot\bin\java.exe`
	httpdExe     = `C:\Apache24\bin\httpd.exe`
	httpdBuilt   = "Jul 23 2025 11:38:41"
	perlExe      = `C:\Strawberry\perl\bin\perl.exe`
	apacheServer = "Apache2.4"
)

// httpdConf is Apache Lounge's httpd.conf, trimmed of comments, with its
// default Listen 80 dropped for Metabase and Movable Type's site included.
const httpdConf = "Define SRVROOT \"C:/Apache24\"\r\nServerRoot \"${SRVROOT}\"\r\n" +
	"LoadModule actions_module modules/mod_actions.so\r\nLoadModule alias_module modules/mod_alias.so\r\n" +
	"LoadModule authz_core_module modules/mod_authz_core.so\r\nLoadModule cgi_module modules/mod_cgi.so\r\n" +
	"LoadModule dir_module modules/mod_dir.so\r\nLoadModule log_config_module modules/mod_log_config.so\r\n" +
	"LoadModule mime_module modules/mod_mime.so\r\nLoadModule rewrite_module modules/mod_rewrite.so\r\n" +
	"ServerAdmin admin@example.com\r\nServerName localhost:8000\r\nDocumentRoot \"${SRVROOT}/htdocs\"\r\n" +
	"<Directory \"${SRVROOT}/htdocs\">\r\n    Options Indexes FollowSymLinks\r\n    AllowOverride None\r\n" +
	"    Require all granted\r\n</Directory>\r\n" +
	"DirectoryIndex index.html\r\nErrorLog \"logs/error.log\"\r\nLogLevel warn\r\n" +
	"ScriptInterpreterSource Registry-Strict\r\nInclude conf/extra/httpd-mt.conf\r\n"

// systemUser is the LocalSystem account services run as. It is a built-in
// principal rather than a local account, so `net user` does not list it.
var systemUser = env.User{
	Name: "SYSTEM", Group: "Administrators", GECOS: "Local System",
	Home: "/C/Windows/System32/config/systemprofile", Shell: `C:\Windows\System32\cmd.exe`, UID: 18, GID: 544,
}

// winService is a Windows service running one of the web applications,
// with the WinSW wrapper process that hosts it, if any.
type winService struct {
	name, display string
	wrapper       string
	user          string // the service account, if not LocalSystem
	wrapperPID    int
}

// webServices lists the services behind webDaemons, PostgreSQL's included.
func (e *Env) webServices() []winService {
	return []winService{
		{name: apacheServer, display: apacheServer},
		{name: "kestra", display: "Kestra workflow orchestrator", wrapper: "kestra-service.exe", wrapperPID: 3688},
		{name: "geoserver", display: "GeoServer", wrapper: "geoserver-service.exe", wrapperPID: 23316},
		{name: "metabase", display: "Metabase", wrapper: "metabase-service.exe", wrapperPID: 3316},
		{name: e.next.Name, display: e.next.Title + " (Next.js)", wrapper: e.next.Name + "-service.exe", wrapperPID: 3584},
		{name: pgService, display: pgService + " - PostgreSQL Server 17", wrapper: "pg_ctl.exe", wrapperPID: pgCtlPID, user: pgAccount},
	}
}

// addWebApps installs the web applications this workstation serves, all as
// services running as LocalSystem: Metabase (WinSW, Temurin 17) on 80 and
// 443, a Next.js portal (WinSW, Node.js 22) on 3000, Kestra (WinSW, Temurin
// 21) on 8080, and Apache Lounge with an unfinished Movable Type on 8000.
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	sys := webapp.Account{Name: systemUser.Name, Group: systemUser.Group}
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(63 * time.Second),
		Hostname: e.Config.Hostname,
		User:     systemUser.Name,
		Group:    systemUser.Group,
		Dir:      `C:\metabase`,
		Java:     `C:\Program Files\Eclipse Adoptium\jdk-17.0.13.11-hotspot\bin\java.exe`,
		JavaVersion: "openjdk version \"17.0.13\" 2024-10-15\n" +
			"OpenJDK Runtime Environment Temurin-17.0.13+11 (build 17.0.13+11)\n" +
			"OpenJDK 64-Bit Server VM Temurin-17.0.13+11 (build 17.0.13+11, mixed mode, sharing)",
		ConfigFile: `C:\metabase\metabase.env`,
		LogFile:    `C:\metabase\logs\metabase.log`,
		PID:        3348,
		Init:       metabase.WindowsService,
	})
	e.mb.Seed(nodes, e.BootTime.AddDate(0, 0, -52))

	e.geo = geoserver.New(geoserver.Install{
		Started: e.mb.Started.Add(5 * time.Second), User: e.mb.User, Group: e.mb.Group,
		Dir: `C:\geoserver`, Java: e.mb.Java, PID: e.mb.PID + 20000, Init: e.mb.Init,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))

	e.next = nextjs.New(&nextjs.Install{
		Started:     e.BootTime.Add(71 * time.Second),
		Account:     sys,
		Hostname:    e.Config.Hostname,
		Title:       "Field Service Portal",
		Name:        "portal",
		Dir:         `C:\inetpub\portal`,
		Node:        nodeExe,
		NodeVersion: nodeVersion,
		Comm:        "node.exe",
		// next start sets the console title, which tasklist and wmic do not show.
		Args:    `"` + nodeExe + `" C:\inetpub\portal\node_modules\next\dist\bin\next start -p 3000`,
		LogFile: `C:\inetpub\portal\portal-service.out.log`,
		PID:     3620,
		Init:    webapp.WindowsService,
	})
	e.next.Seed(nodes, e.BootTime.AddDate(0, 0, -37))

	e.kestra = kestra.New(&kestra.Install{
		Started:  e.BootTime.Add(78 * time.Second),
		Account:  sys,
		Hostname: e.Config.Hostname,
		Dir:      `C:\kestra`,
		Java:     kestraJava,
		JavaVersion: "openjdk version \"21.0.8\" 2025-07-15 LTS\n" +
			"OpenJDK Runtime Environment Temurin-21.0.8+9 (build 21.0.8+9-LTS)\n" +
			"OpenJDK 64-Bit Server VM Temurin-21.0.8+9 (build 21.0.8+9-LTS, mixed mode, sharing)",
		LogFile: `C:\kestra\logs\kestra.log`,
		Comm:    "java.exe",
		PID:     3712,
		Init:    webapp.WindowsService,
	})
	e.kestra.Seed(nodes, e.BootTime.AddDate(0, 0, -23))

	files := webapp.Files{Nodes: nodes, Owner: "SYSTEM", Group: "Administrators", MTime: e.BootTime.AddDate(0, 0, -88)}
	files.Synthetic(webapp.VFSPath(perlExe), files.Owner, files.Group, 0o755, webapp.MagicPE, 41_472)
	e.mt = movabletype.New(&movabletype.Install{
		Started:      e.BootTime.Add(48 * time.Second),
		Hostname:     e.Config.Hostname,
		ServerHeader: "Apache/2.4.65 (Win64)",
		HttpdBuilt:   httpdBuilt,
		Httpd:        httpdExe,
		Comm:         "httpd.exe",
		HttpdArgs:    "-k runservice",
		User:         systemUser.Name,
		Group:        systemUser.Group,
		RootGroup:    systemUser.Group,
		ConfFile:     `C:\Apache24\conf\extra\httpd-mt.conf`,
		CGIDir:       `C:\Apache24\cgi-bin\mt`,
		StaticDir:    `C:\Apache24\htdocs\mt-static`,
		DocRoot:      `C:\Apache24\htdocs`,
		Perl:         "C:/Strawberry/perl/bin/perl.exe",
		PIDs:         []int{3460, 3492},
		Port:         8000,
		Init:         webapp.WindowsService,
	})
	e.mt.Seed(nodes, e.BootTime.AddDate(0, 0, -88))
	files.File(webapp.VFSPath(`C:\Apache24\conf\httpd.conf`), files.Owner, files.Group, 0o644, httpdConf)

	// The packages' seeders give files the Unix root's ownership; on Windows
	// the services' files belong to SYSTEM.
	for p, n := range nodes {
		if n.Owner == "root" || n.Group == "root" {
			c := *n
			c.Owner, c.Group = systemUser.Name, systemUser.Group
			nodes[p] = &c
		}
	}
	for _, d := range []string{"/C/Windows/System32/config", systemUser.Home} {
		if _, ok := nodes[d]; !ok {
			nodes[d] = &vfs.Node{Mode: fs.ModeDir | 0o700, Owner: "SYSTEM", Group: "Administrators", MTime: e.BootTime, Size: 0}
		}
	}
}

// Metabase returns the Metabase server this persona runs on ports 80 and 443.
func (e *Env) Metabase() *metabase.App { return e.mb }

// baseWebSites returns the other applications.
func (e *Env) baseWebSites() []webapp.Site {
	sites := e.mb.Sites()
	sites = append(sites, e.next.Sites()...)
	sites = append(sites, e.kestra.Sites()...)
	return append(sites, e.mt.Sites()...)
}

// webDaemons returns the web applications' processes, and PostgreSQL's.
func (e *Env) baseWebDaemons() []webapp.Daemon {
	ds := []webapp.Daemon{e.mb.Daemon(), e.next.Daemon(), e.kestra.Daemon()}
	return append(append(ds, e.mt.Daemons()...), e.pgDaemons()...)
}

// imageName returns a process name as tasklist shows it.
func imageName(comm string) string {
	if strings.HasSuffix(strings.ToLower(comm), ".exe") {
		return comm
	}
	return comm + ".exe"
}

// memK formats kilobytes as tasklist does, such as "1,284,512 K".
func memK(kb int) string {
	s := strconv.Itoa(kb)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s + " K"
}

func (e *Env) transfer() solaris11.TransferConfig {
	return solaris11.TransferConfig{
		Fetcher:    e.Fetcher,
		Sites:      e.WebSites(),
		LocalHosts: []string{strings.ToLower(e.Config.Hostname), strings.ToLower(e.Config.Hostname + "." + e.Config.Domain), e.Config.IPv4},
	}
}

// download fetches rawURL, answering requests for this machine from its
// own web applications rather than the network.
func (e *Env) download(ctx context.Context, rawURL, userAgent string) (*fetch.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	return e.transfer().Get(ctx, rawURL, u, userAgent)
}

// offline reports whether rawURL cannot be fetched: there is no network and
// it does not name this machine.
func (e *Env) offline(rawURL string) bool {
	if e.Fetcher != nil {
		return false
	}
	u, err := url.Parse(rawURL)
	return err != nil || !e.transfer().IsLocal(u.Hostname())
}

// cmdJava is java.exe: the Temurin 17 JDK on PATH, or Temurin 21 when
// Kestra's is run by its full path.
func (s *cmdSession) cmdJava(name string, args []string, stdout, stderr io.Writer) int {
	version, port := s.env.mb.JavaVersion, metabase.HTTPPort
	if strings.Contains(strings.ToLower(name), "jdk-21") {
		version, port = s.env.kestra.JavaVersion, kestra.Port
	}
	for i, a := range args {
		switch a {
		case "-version", "-showversion":
			wprint(stderr, strings.ReplaceAll(version, "\n", "\r\n")+"\r\n")
			return 0
		case "--version":
			wprint(stdout, strings.ReplaceAll(strings.Replace(version, ` version "`, " ", 1), "\n", "\r\n")+"\r\n")
			return 0
		case "-jar":
			if i+1 < len(args) && strings.HasSuffix(strings.ToLower(args[i+1]), "kestra") {
				port = kestra.Port
			}
			if port == metabase.HTTPPort {
				wprint(stderr, "ERROR metabase.server :: Failed to start embedded Jetty webserver\r\n")
			}
			wprintf(stderr, "java.io.IOException: Failed to bind to 0.0.0.0/0.0.0.0:%d\r\n"+
				"Caused by: java.net.BindException: Address already in use: bind\r\n", port)
			return 1
		}
	}
	wprint(stderr, "Usage: java [options] <mainclass> [args...]\r\n           (to execute a class)\r\n"+
		"   or  java [options] -jar <jarfile> [args...]\r\n           (to execute a jar file)\r\n")
	return 1
}

// cmdNode is node.exe from the Node.js 22 LTS installer.
func (s *cmdSession) cmdNode(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprintf(stdout, "Welcome to Node.js %s.\r\nType \".help\" for more information.\r\n> ", nodeVersion)
		return 0
	}
	switch args[0] {
	case "-v", "--version":
		wprint(stdout, nodeVersion+"\r\n")
		return 0
	case "-e", "--eval":
		return 0
	case "-p", "--print":
		wprint(stdout, "undefined\r\n")
		return 0
	}
	vfsPath := winToVFS(s.fsys, s.cwd, args[0])
	script := vfsToWin(vfsPath)
	if _, err := s.fsys.Stat(vfsPath); err != nil {
		wprintf(stderr, "node:internal/modules/cjs/loader:1386\r\n  throw err;\r\n  ^\r\n\r\nError: Cannot find module '%s'\r\n"+
			"    at Function._resolveFilename (node:internal/modules/cjs/loader:1383:15)\r\n"+
			"    at node:internal/main/run_main_module:36:49 {\r\n  code: 'MODULE_NOT_FOUND',\r\n  requireStack: []\r\n}\r\n\r\nNode.js %s\r\n",
			script, nodeVersion)
		return 1
	}
	if len(args) > 1 && args[1] == "start" && strings.HasSuffix(strings.ToLower(script), `\next`) {
		wprintf(stderr, " ⨯ Failed to start server\r\nError: listen EADDRINUSE: address already in use :::%d\r\n"+
			"    at Server.setupListenHandle [as _listen2] (node:net:1937:16) {\r\n  code: 'EADDRINUSE',\r\n"+
			"  errno: -4091,\r\n  syscall: 'listen',\r\n  address: '::',\r\n  port: %d\r\n}\r\n", nextjs.Port, nextjs.Port)
		return 1
	}
	return 0
}

// cmdHttpd is Apache Lounge's httpd.exe, already running as a service.
func (s *cmdSession) cmdHttpd(args []string, stdout, stderr io.Writer) int {
	for i, a := range args {
		switch {
		case a == "-v" || a == "-V":
			wprintf(stdout, "Server version: %s\r\nApache Lounge VS17 Server built:   %s\r\n", s.env.mt.ServerHeader, httpdBuilt)
			return 0
		case a == "-t":
			wprint(stderr, "Syntax OK\r\n")
			return 0
		case a == "-k" && i+1 < len(args):
			switch strings.ToLower(args[i+1]) {
			case "install":
				wprintf(stderr, "Installing the '%[1]s' service\r\n(OS 1073)The specified service already exists.  : "+
					"AH00369: Failed to create the '%[1]s' service.\r\n", apacheServer)
			case "start":
				wprintf(stderr, "(OS 1056)An instance of the service is already running.  : "+
					"AH00363: Failed to start the '%s' service\r\n", apacheServer)
			default:
				wprintf(stderr, "The '%s' service is running.\r\n", apacheServer)
			}
			return 1
		}
	}
	wprintf(stderr, "(OS 10048)Only one usage of each socket address (protocol/network address/port) is normally permitted.  : "+
		"AH00072: make_sock: could not bind to address 0.0.0.0:%d\r\nAH00451: no listening sockets available, shutting down\r\n"+
		"AH00015: Unable to open logs\r\n", s.env.mt.Port)
	return 1
}

// cmdPerl is Strawberry Perl, which Apache runs Movable Type's CGI with.
func (*cmdSession) cmdPerl(args []string, stdout io.Writer) int {
	if len(args) > 0 && (args[0] == "-v" || args[0] == "--version") {
		wprint(stdout, "\r\nThis is perl 5, version 40, subversion 2 (v5.40.2) built for MSWin32-x64-multi-thread\r\n\r\n"+
			"Copyright 1987-2025, Larry Wall\r\n\r\nPerl may be copied only under the terms of either the Artistic License or the\r\n"+
			"GNU General Public License, which may be found in the Perl 5 source kit.\r\n\r\n"+
			"Complete documentation for Perl, including FAQ lists, should be found on\r\n"+
			"this system using \"man perl\" or \"perldoc perl\".  If you have access to the\r\n"+
			"Internet, point your browser at https://www.perl.org/, the Perl Home Page.\r\n\r\n")
		return 0
	}
	return 0
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site     { return e.geo.WithSites(e.baseWebSites()) }
func (e *Env) webDaemons() []webapp.Daemon { return append(e.baseWebDaemons(), e.geo.Daemon()) }
