package windows11

import (
	"context"
	"io"
	"io/fs"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/aiapi"
	"github.com/tstromberg/confuSSHion/pkg/dockerapi"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/iis"
	"github.com/tstromberg/confuSSHion/pkg/kestra"
	"github.com/tstromberg/confuSSHion/pkg/laravel"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/movabletype"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/screenconnect"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Installed runtimes and servers.
const (
	nodeExe     = `C:\Program Files\nodejs\node.exe`
	nodeVersion = "v22.20.0"
	java17Exe   = `C:\Program Files\Eclipse Adoptium\jdk-17.0.13.11-hotspot\bin\java.exe`
	java17Ver   = "openjdk version \"17.0.13\" 2024-10-15\n" +
		"OpenJDK Runtime Environment Temurin-17.0.13+11 (build 17.0.13+11)\n" +
		"OpenJDK 64-Bit Server VM Temurin-17.0.13+11 (build 17.0.13+11, mixed mode, sharing)"
	kestraJava   = `C:\Program Files\Eclipse Adoptium\jdk-21.0.8.9-hotspot\bin\java.exe`
	httpdExe     = `C:\Apache24\bin\httpd.exe`
	httpdBuilt   = "Jul 23 2025 11:38:41"
	perlExe      = `C:\Strawberry\perl\bin\perl.exe`
	apacheServer = "Apache2.4"
)

// httpdConf is Apache Lounge's httpd.conf, trimmed of comments, with its
// default Listen 80 dropped for IIS and Movable Type's site included.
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

// systemUser, iisAppPoolUser, and networkServiceUser are built-in Windows
// service principals rather than local accounts, so `net user` does not list them.
var (
	systemUser = env.User{
		Name: "SYSTEM", Group: "Administrators", GECOS: "Local System",
		Home: "/C/Windows/System32/config/systemprofile", Shell: `C:\Windows\System32\cmd.exe`, UID: 18, GID: 544,
	}
	iisAppPoolUser = env.User{
		Name: iis.DefaultUser, Group: "IIS_IUSRS", GECOS: "IIS AppPool DefaultAppPool",
		Home: "/C/Windows/System32/inetsrv", Shell: `C:\Windows\System32\cmd.exe`, UID: 82, GID: 568,
	}
	networkServiceUser = env.User{
		Name: pgAccount, Group: pgAccount, GECOS: "Network Service",
		Home: "/C/Windows/ServiceProfiles/NetworkService", Shell: `C:\Windows\System32\cmd.exe`, UID: 20, GID: 20,
	}
)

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
	if e.flavor.UseXPApache {
		return []winService{
			{name: xpApacheService, display: "Apache2.2"},
		}
	}
	if e.flavor.WebKind != "" {
		if e.flavor.isVintageNT() {
			svcs := []winService{
				{name: "W3SVC", display: "World Wide Web Publishing Service"},
				{name: "TlntSvr", display: "Telnet"},
			}
			if e.flavor.WebKind == "iis4" {
				svcs = append(svcs, winService{name: "IISADMIN", display: "IIS Admin Service"})
			}
			return svcs
		}
		return nil
	}
	pgSvc := e.flavor.pgService()
	svcs := []winService{
		{name: "W3SVC", display: "World Wide Web Publishing Service"},
		{name: "WAS", display: "Windows Process Activation Service"},
		{name: apacheServer, display: apacheServer},
		{name: "docker", display: "Docker Engine"},
		{name: "kestra", display: "Kestra workflow orchestrator", wrapper: "kestra-service.exe", wrapperPID: 3688},
		{name: "geoserver", display: "GeoServer", wrapper: "geoserver-service.exe", wrapperPID: 23316},
		{name: e.next.Name, display: e.next.Title + " (Next.js)", wrapper: e.next.Name + "-service.exe", wrapperPID: 3584},
		{
			name:       pgSvc,
			display:    pgSvc + " - PostgreSQL Server " + strconv.Itoa(e.flavor.PGMajor),
			wrapper:    "pg_ctl.exe",
			wrapperPID: pgCtlPID,
			user:       pgAccount,
		},
	}
	if e.redis != nil {
		svcs = append(svcs, winService{name: "Redis", display: "Redis", user: pgAccount})
	}
	return svcs
}

// addWebApps installs the web applications this host serves. Windows XP serves
// Apache 2.2.25 (Win32) + PHP 5.3.28 on ports 80 and 443; Windows 11 and
// Windows Server serve IIS 10.0 on 80/443 plus Next.js, Kestra, GeoServer, and
// Apache Lounge + Movable Type.
func (e *Env) addWebApps(nodes map[string]*vfs.Node) {
	if e.flavor.UseXPApache {
		installed := flavorInstallTime(e.flavor.InstallDate, e.BootTime.AddDate(0, 0, -140))
		if built, err := time.Parse("Jan 2 2006 15:04:05", xpApacheBuilt); err == nil && built.After(installed) {
			installed = built.UTC()
		}
		e.xpApache = newApacheXP(e.BootTime.Add(34*time.Second), installed, e.Config.Hostname, e.Config.IPv4)
		e.xpApache.Seed(nodes, installed)
		for _, d := range []string{"/C/Windows/System32/config", systemUser.Home} {
			if _, ok := nodes[d]; !ok {
				nodes[d] = &vfs.Node{Mode: fs.ModeDir | 0o700, Owner: "SYSTEM", Group: "Administrators", MTime: e.BootTime, Size: 0}
			}
		}
		return
	}
	if e.flavor.WebKind != "" {
		installed := flavorInstallTime(e.flavor.InstallDate, e.BootTime.AddDate(0, 0, -90))
		e.legacyWeb = newLegacyWinWeb(e.flavor.WebKind, e.BootTime.Add(28*time.Second), installed, e.Config.Hostname)
		e.legacyWeb.Seed(nodes, installed)
		return
	}

	sys := webapp.Account{Name: systemUser.Name, Group: systemUser.Group}
	e.iis = iis.New(&iis.Install{
		Started:  e.BootTime.Add(42 * time.Second),
		Hostname: e.Config.Hostname,
		Title:    e.flavor.IISTitle,
		User:     iisAppPoolUser.Name,
		Group:    iisAppPoolUser.Group,
		PID:      3348,
		Leaks:    e.iisLeaks(),
	})
	e.iis.Seed(nodes, e.BootTime.AddDate(0, 0, -52))
	if e.flavor.ScreenConnect {
		e.sc = screenconnect.New(&screenconnect.Install{
			Started: e.BootTime.Add(47 * time.Second), Dir: `C:\Program Files (x86)\ScreenConnect`, PID: 3712,
		})
		e.sc.Seed(nodes, e.BootTime.AddDate(0, 0, -211))
	}

	e.geo = geoserver.New(geoserver.Install{
		Started: e.BootTime.Add(68 * time.Second), User: systemUser.Name, Group: systemUser.Group,
		Dir: `C:\geoserver`, Java: java17Exe, PID: 23348, Init: webapp.WindowsService,
	})
	e.geo.Seed(nodes, e.BootTime.AddDate(0, 0, -30))

	nextDir := `C:\inetpub\` + e.flavor.NextName
	e.next = nextjs.New(&nextjs.Install{
		Started:     e.BootTime.Add(71 * time.Second),
		Account:     sys,
		Hostname:    e.Config.Hostname,
		Title:       e.flavor.NextTitle,
		Name:        e.flavor.NextName,
		Dir:         nextDir,
		Node:        nodeExe,
		NodeVersion: nodeVersion,
		Comm:        "node.exe",
		// next start sets the console title, which tasklist and wmic do not show.
		Args:    `"` + nodeExe + `" ` + nextDir + `\node_modules\next\dist\bin\next start -p 3000`,
		LogFile: nextDir + `\` + e.flavor.NextName + `-service.out.log`,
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

	e.addDocker(nodes)
	e.addLaravel(nodes)
	e.addTelerik(nodes)
	e.addAIGateway(nodes)
	e.addMetabase(nodes)

	// The packages' seeders give files the Unix root's ownership; on Windows
	// the services' files belong to SYSTEM.
	for p, n := range nodes {
		if n.Owner == "root" || n.Group == "root" {
			c := *n
			c.Owner, c.Group = systemUser.Name, systemUser.Group
			nodes[p] = &c
		}
	}
	for _, d := range []string{"/C/Windows/System32/config", systemUser.Home, "/C/Windows/ServiceProfiles", networkServiceUser.Home} {
		if _, ok := nodes[d]; !ok {
			nodes[d] = &vfs.Node{Mode: fs.ModeDir | 0o700, Owner: "SYSTEM", Group: "Administrators", MTime: e.BootTime, Size: 0}
		}
	}
}

// IIS returns the IIS 10.0 server this persona runs on ports 80 and 443.
func (e *Env) IIS() *iis.App { return e.iis }

// Docker returns the Windows Docker Engine API decoy this persona runs on port 2375,
// or nil on vintage Windows flavors where Docker cannot run.
func (e *Env) Docker() *dockerapi.App { return e.docker }

// addDocker installs native Windows Docker Engine (dockerd.exe) on modern
// 64-bit Windows flavors (Windows 11, Server 2022, Server 2025).
func (e *Env) addDocker(nodes map[string]*vfs.Node) {
	installed := e.BootTime.AddDate(0, 0, -45)
	fl := e.flavor

	var (
		engine    dockerapi.Engine
		osStr     string
		kernel    string
		isolation string
		images    []dockerapi.Image
		container dockerapi.Container
		memBytes  int64
	)
	switch fl.Name {
	case "windows-server-2022":
		engine = dockerapi.Engine{
			BuildTime: time.Date(2024, 9, 20, 11, 41, 0, 0, time.UTC),
			Platform:  "Docker Engine - Community", Version: "27.3.1", APIVersion: "1.47", MinAPIVersion: "1.24",
			GitCommit: "41ca978", ClientCommit: "ce12230", GoVersion: "go1.22.7",
		}
		osStr = "Windows Server 2022 Standard Version 21H2 (OS Build 20348.2849)"
		kernel = "10.0 20348 (20348.2849.amd64fre.fe_release_svc_prod1.241101-1725)"
		isolation = "process"
		memBytes = 65536 << 20
		images = []dockerapi.Image{
			{
				Ref: "mcr.microsoft.com/windows/servercore:ltsc2022", Cmd: []string{"cmd.exe"},
				Size: 4_820_000_000, Created: installed.AddDate(0, -1, -4),
			},
			{
				Ref: "mcr.microsoft.com/windows/nanoserver:ltsc2022", Cmd: []string{"cmd.exe"},
				Size: 298_000_000, Created: installed.AddDate(0, -1, -12),
			},
		}
		container = dockerapi.Container{
			Created: installed.AddDate(0, 0, 3), Started: e.BootTime.Add(54 * time.Second),
			Name: "erp-worker", Image: "mcr.microsoft.com/windows/nanoserver:ltsc2022",
			Cmd: []string{"cmd.exe", "/c", `C:\app\worker.cmd`}, IP: "172.24.80.2",
			Comm: "cmd.exe", PID: 4212, RSSKB: 24_640, VSZKB: 112_800,
		}
	case "windows-server-2025":
		engine = dockerapi.Engine{
			BuildTime: time.Date(2025, 7, 25, 11, 34, 9, 0, time.UTC),
			Platform:  "Docker Engine - Community", Version: "28.3.3", APIVersion: "1.51", MinAPIVersion: "1.24",
			GitCommit: "bea959c", ClientCommit: "980b856", GoVersion: "go1.24.5",
		}
		osStr = "Windows Server 2025 Datacenter Version 24H2 (OS Build 26100.2894)"
		kernel = "10.0 26100 (26100.2894.amd64fre.ge_release_svc_prod1.250107-1700)"
		isolation = "process"
		memBytes = 131072 << 20
		images = []dockerapi.Image{
			{
				Ref: "mcr.microsoft.com/windows/servercore:ltsc2025", Cmd: []string{"cmd.exe"},
				Size: 4_650_000_000, Created: installed.AddDate(0, -1, -2),
			},
			{
				Ref: "mcr.microsoft.com/windows/nanoserver:ltsc2025", Cmd: []string{"cmd.exe"},
				Size: 312_000_000, Created: installed.AddDate(0, -1, -9),
			},
		}
		container = dockerapi.Container{
			Created: installed.AddDate(0, 0, 4), Started: e.BootTime.Add(56 * time.Second),
			Name: "telemetry-sync", Image: "mcr.microsoft.com/windows/nanoserver:ltsc2025",
			Cmd: []string{"cmd.exe", "/c", `C:\app\sync.cmd`}, IP: "172.24.80.2",
			Comm: "cmd.exe", PID: 4212, RSSKB: 28_420, VSZKB: 124_600,
		}
	default: // windows11
		engine = dockerapi.Engine{
			BuildTime: time.Date(2025, 4, 18, 10, 12, 0, 0, time.UTC),
			Platform:  "Docker Engine - Community", Version: "28.1.1", APIVersion: "1.49", MinAPIVersion: "1.24",
			GitCommit: "01f442b", ClientCommit: "4eba377", GoVersion: "go1.23.8",
		}
		osStr = "Microsoft Windows 11 Pro Version 25H2 (OS Build 26300.9974)"
		kernel = "10.0 26300 (26300.9974.amd64fre.ge_release.250822-1600)"
		isolation = "hyperv"
		memBytes = 32592 << 20
		images = []dockerapi.Image{
			{
				Ref: "mcr.microsoft.com/dotnet/aspnet:8.0-nanoserver-ltsc2022", Cmd: []string{"dotnet", "FieldAgent.dll"},
				Size: 412_000_000, Created: installed.AddDate(0, -1, -3),
			},
			{
				Ref: "mcr.microsoft.com/windows/nanoserver:ltsc2022", Cmd: []string{"cmd.exe"},
				Size: 298_000_000, Created: installed.AddDate(0, -1, -15),
			},
		}
		container = dockerapi.Container{
			Created: installed.AddDate(0, 0, 2), Started: e.BootTime.Add(52 * time.Second),
			Name: "field-agent", Image: "mcr.microsoft.com/dotnet/aspnet:8.0-nanoserver-ltsc2022",
			Cmd: []string{"dotnet", "FieldAgent.dll"}, IP: "172.24.80.2",
			Comm: "dotnet.exe", PID: 4212, RSSKB: 68_420, VSZKB: 284_200,
		}
	}

	var runtimes []string
	if fl.GPU != nil {
		runtimes = []string{"nvidia"}
	}
	e.docker = dockerapi.New(&dockerapi.Install{
		Started:      e.BootTime.Add(46 * time.Second),
		Engine:       engine,
		Hostname:     e.Config.Hostname,
		OS:           osStr,
		OSVersion:    "10.0." + fl.BuildNumber,
		OSType:       "windows",
		Kernel:       kernel,
		Arch:         "x86_64",
		Dockerd:      `C:\Program Files\Docker\dockerd.exe`,
		CLIPath:      `C:\Program Files\Docker\docker.exe`,
		DaemonComm:   "dockerd.exe",
		DaemonUser:   systemUser.Name,
		Args:         `"C:\Program Files\Docker\dockerd.exe" --run-service`,
		Isolation:    isolation,
		Runtimes:     runtimes,
		NoSystemd:    true,
		NoContainerd: true,
		Files: map[string]string{
			`C:\ProgramData\docker\config\daemon.json`: "{\r\n" +
				"  \"hosts\": [\r\n" +
				"    \"npipe:////./pipe/docker_engine\",\r\n" +
				"    \"tcp://0.0.0.0:2375\"\r\n" +
				"  ],\r\n" +
				"  \"exec-opts\": [\"isolation=" + isolation + "\"]\r\n" +
				"}\r\n",
		},
		Images:     images,
		Containers: []dockerapi.Container{container},
		MemTotal:   memBytes,
		NCPU:       fl.CPUCores,
		PID:        3820,
	})
	e.docker.Seed(nodes, installed)
}

// addLaravel copies a Laravel back office, whole, into IIS's web root, as
// someone without IIS experience deploys one: its .env, Git metadata and
// log are served as files, and a phpinfo.php they left shows the database
// password IIS's FastCGI settings hand PHP. Every path with no file goes to
// the back office, as its web.config's URL Rewrite rule sends it.
func (e *Env) addLaravel(nodes map[string]*vfs.Node) {
	build := strings.Split(e.flavor.VersionFull, ".")[2]
	// PHP 8.3's php_uname() names Windows from the build number, and it
	// predates Server 2025, which it calls 2022. That mapping is recalled,
	// not checked.
	product := "Windows 11"
	if strings.Contains(e.flavor.Name, "server") {
		product = "Windows Server 2022"
	}
	dockerPort := 0
	if e.docker != nil {
		dockerPort = dockerapi.Port
	}
	e.php = laravel.New(&laravel.Install{
		Started: e.BootTime.Add(44 * time.Second), Hostname: e.Config.Hostname, AppName: "backoffice",
		Root: iis.DefaultDocRoot, IIS: true, User: iisAppPoolUser.Name, Group: iisAppPoolUser.Group, DeployUser: "ops",
		// The windows.php.net 8.3 NTS x64 build PHP Manager installs.
		PHPVersion: "8.3.14", ServerHeader: iis.ServerHeader, FPMComm: "php-cgi.exe",
		FPMBin: `C:\Program Files\PHP\v8.3\php-cgi.exe`, PHPIni: `C:\Program Files\PHP\v8.3\php.ini`,
		System:    "Windows NT " + strings.ToUpper(e.Config.Hostname) + " 10.0 build " + build + " (" + product + ") AMD64",
		WorkerPID: e.iis.PID, FPMPID: 5164,
		DBPort: pgsql.Port, RedisPort: redis.Port, DockerPort: dockerPort,
	})
	e.php.Seed(nodes, e.BootTime.AddDate(0, 0, -37))
	e.iis.PHP = e.php
}

// aiGatewayPort is the loopback port of the AI gateway IIS proxies to.
const aiGatewayPort = 8090

// aiGatewayRule is the URL Rewrite rule, ahead of the back office's, that
// has ARR proxy the gateway's paths to it.
const aiGatewayRule = `        <rule name="AI gateway" stopProcessing="true">
          <match url="^(mcp|api/mcp|sse|run|v1/.*|code/blocks/exec/.*|api/v1/code/blocks/exec/.*|health/liveliness)$" />
          <action type="Rewrite" url="http://127.0.0.1:8090/{R:0}" />
        </rule>
`

// addAIGateway runs an AI gateway, the OpenAI-compatible, MCP and
// code-runner endpoints of package aiapi, as ops under uvicorn on loopback,
// with IIS proxying its paths on ports 80 and 443.
func (e *Env) addAIGateway(nodes map[string]*vfs.Node) {
	e.ai = &aiapi.App{User: "ops", Windows: true}
	installed := e.BootTime.AddDate(0, 0, -23)
	f := webapp.Files{Nodes: nodes, Owner: "ops", Group: "Users", MTime: installed}
	f.Synthetic(webapp.VFSPath(aiPython), "SYSTEM", "Administrators", 0o755, webapp.MagicPE, 103_192)
	f.Dir(webapp.VFSPath(`C:\ai-gateway`), "ops", "Users", 0o755)
	insertWebConfig(nodes, rulesTag, aiGatewayRule, installed)
}

// rulesTag opens the URL Rewrite rules in the web root's web.config;
// inserting after it puts a rule ahead of the back office's catch-all.
const rulesTag = "<rules>\n"

// insertWebConfig inserts text after the first line of the web root's
// web.config that is after.
func insertWebConfig(nodes map[string]*vfs.Node, after, text string, mtime time.Time) {
	conf := webapp.VFSPath(iis.DefaultDocRoot + `\web.config`)
	if n, ok := nodes[conf]; ok {
		webapp.Replace(nodes, conf, strings.Replace(env.ReadNodeText(n), after, after+text, 1), mtime)
	}
}

// telerikRule keeps URL Rewrite from sending Telerik's handler, which is no
// file, to the back office.
const telerikRule = `        <rule name="Telerik handler" stopProcessing="true">
          <match url="^Telerik\.Web\.UI\.WebResource\.axd$" />
          <action type="None" />
        </rule>
`

// telerikHandler registers Telerik UI's handler in the integrated pipeline.
const telerikHandler = `    <handlers>
      <add name="Telerik_Web_UI_WebResource_axd" verb="*" preCondition="integratedMode"
        path="Telerik.Web.UI.WebResource.axd" type="Telerik.Web.UI.WebResource" />
    </handlers>
`

// addTelerik leaves behind what the ASP.NET intranet, whose backup is in
// the web root, had there before the back office replaced it: Telerik UI
// 2017.1.118 in bin and its handler, kept registered in web.config.
func (e *Env) addTelerik(nodes map[string]*vfs.Node) {
	e.iis.Telerik = true
	installed := e.BootTime.AddDate(0, 0, -611)
	f := webapp.Files{Nodes: nodes, Owner: "Administrator", Group: "Administrators", MTime: installed}
	f.Dir(webapp.VFSPath(iis.DefaultDocRoot+`\bin`), "Administrator", "Administrators", 0o755)
	f.Synthetic(webapp.VFSPath(iis.DefaultDocRoot+`\bin\Telerik.Web.UI.dll`), "Administrator", "Administrators", 0o644,
		webapp.MagicPE, 15_734_784)
	insertWebConfig(nodes, rulesTag, telerikRule, installed)
	insertWebConfig(nodes, "<system.webServer>\n", telerikHandler, installed)
}

// metabasePort is the loopback port of the Metabase IIS proxies to; Next.js
// holds Metabase's default, 3000.
const metabasePort = 3001

// metabaseRules are the URL Rewrite rules that have ARR proxy Metabase's
// paths to it: /metabase/ with the prefix removed, and the absolute paths
// its pages call.
const metabaseRules = `        <rule name="Metabase" stopProcessing="true">
          <match url="^metabase/(.*)" />
          <action type="Rewrite" url="http://127.0.0.1:3001/{R:1}" />
        </rule>
        <rule name="Metabase API" stopProcessing="true">
          <match url="^(api/(session|setup|geojson|health|user|database|util)|app/|setup|auth/|embed/).*" />
          <action type="Rewrite" url="http://127.0.0.1:3001/{R:0}" />
        </rule>
`

// iisMetabase is Metabase behind IIS, which leaves /public/ to the back
// office, whose project directory it is.
type iisMetabase struct{ *metabase.App }

// Mounts implements webapp.Mounter.
func (m iisMetabase) Mounts() []webapp.Mount {
	return slices.DeleteFunc(m.App.Mounts(), func(mt webapp.Mount) bool { return mt.Prefix == "/public/" })
}

// addMetabase runs Metabase as a Windows service on loopback, with IIS
// proxying its paths on ports 80 and 443.
func (e *Env) addMetabase(nodes map[string]*vfs.Node) {
	e.mb = metabase.New(&metabase.Install{
		Started:  e.BootTime.Add(64 * time.Second),
		Hostname: e.Config.Hostname,
		User:     systemUser.Name,
		Group:    systemUser.Group,
		Dir:      `C:\metabase`,
		Java:     `C:\Program Files\Eclipse Adoptium\jre-11.0.25.9-hotspot\bin\java.exe`,
		JavaVersion: "openjdk version \"11.0.25\" 2024-10-15\n" +
			"OpenJDK Runtime Environment Temurin-11.0.25+9 (build 11.0.25+9)\n" +
			"OpenJDK 64-Bit Server VM Temurin-11.0.25+9 (build 11.0.25+9, mixed mode)",
		ConfigFile: `C:\metabase\metabase.env`,
		LogFile:    `C:\metabase\logs\metabase.log`,
		PID:        4416,
		Init:       metabase.WindowsService,
		HTTPPort:   metabasePort,
		JettyHost:  "127.0.0.1",
	})
	installed := e.BootTime.AddDate(0, 0, -64)
	e.mb.Seed(nodes, installed)
	insertWebConfig(nodes, rulesTag, metabaseRules, installed)
}

// Metabase returns the Metabase server IIS proxies to, or nil.
func (e *Env) Metabase() *metabase.App { return e.mb }

// NextJS returns the Next.js application this persona runs on port 3000.
func (e *Env) NextJS() *nextjs.App { return e.next }

// MovableType returns the Movable Type installation this persona serves.
func (e *Env) MovableType() *movabletype.App { return e.mt }

// Kestra returns the Kestra server this persona runs.
func (e *Env) Kestra() *kestra.App { return e.kestra }

// ScreenConnect returns the remote support server, nil on most editions.
func (e *Env) ScreenConnect() *screenconnect.App { return e.sc }

// PHPServer returns the web server that runs PHP itself, Windows XP's
// Apache 2.2 with php-cgi, and the account PHP runs as; app is nil on
// flavors without one.
func (e *Env) PHPServer() (app webapp.App, user string) {
	if e.xpApache == nil {
		return nil, "" // not a nil *apacheXPApp, which is a non-nil App
	}
	return e.xpApache, e.xpApache.User
}

// AI returns the AI API decoy this persona runs as ops, or nil.
func (e *Env) AI() *aiapi.App { return e.ai }

// aiPython is the interpreter the AI gateway runs under.
const aiPython = `C:\Program Files\Python312\python.exe`

// iisLeaks describes the intranet backup and sync config an operator left in
// the web root of the flavors that run PostgreSQL.
func (e *Env) iisLeaks() *iis.Leaks {
	if !e.flavor.isModern() {
		return nil
	}
	return &iis.Leaks{AppName: "intranet", DeployUser: "ops", DBPort: pgsql.Port}
}

// baseWebSites returns the other applications.
func (e *Env) baseWebSites() []webapp.Site {
	if e.flavor.UseXPApache {
		return e.xpApache.Sites()
	}
	if e.legacyWeb != nil {
		return e.legacyWeb.Sites()
	}
	sites := e.iis.Sites()
	sites = append(sites, e.next.Sites()...)
	sites = append(sites, e.kestra.Sites()...)
	sites = append(sites, e.mt.Sites()...)
	if e.docker != nil {
		sites = append(sites, e.docker.Sites()...)
	}
	var mounted []webapp.Site
	if e.sc != nil {
		// http.sys hands ScreenConnect's URL prefixes on IIS's ports to it.
		mounted = append(mounted, e.sc.Sites()...)
	}
	if e.ai != nil {
		// IIS's URL Rewrite has ARR proxy the gateway's paths to it.
		mounted = append(mounted, webapp.Site{App: e.ai, Addr: "127.0.0.1", Port: aiGatewayPort})
	}
	if e.mb != nil {
		mounted = append(mounted, webapp.Site{App: iisMetabase{e.mb}, Addr: "127.0.0.1", Port: metabasePort})
	}
	if len(mounted) > 0 {
		sites = webapp.FrontDoor(append(sites, mounted...), nil)
	}
	return sites
}

// webDaemons returns the web applications' processes, and PostgreSQL's.
func (e *Env) baseWebDaemons() []webapp.Daemon {
	if e.flavor.UseXPApache {
		return e.xpApache.Daemons()
	}
	if e.legacyWeb != nil {
		return e.legacyWeb.Daemons()
	}
	ds := []webapp.Daemon{e.iis.Daemon(), e.next.Daemon(), e.kestra.Daemon()}
	ds = append(ds, e.php.Daemons()...)
	if e.mb != nil {
		// Like the gateway's below, its loopback port is left out.
		mb := e.mb.Daemon()
		mb.Ports = nil
		ds = append(ds, mb)
	}
	if e.ai != nil {
		// Its loopback port is left out: netstat here shows every port on
		// 0.0.0.0, and the gateway is not reachable from outside.
		ds = append(ds, webapp.Daemon{
			PID: 6044, PPID: 1, User: "ops", Comm: "python.exe", Started: e.BootTime.Add(51 * time.Second),
			Args: `"` + aiPython + `" -m uvicorn gateway.app:app --app-dir C:\ai-gateway --host 127.0.0.1 --port ` +
				strconv.Itoa(aiGatewayPort),
			CPU: 14 * time.Second, RSSKB: 92_316, VSZKB: 41_220,
		})
	}
	ds = append(ds, e.mt.Daemons()...)
	if e.docker != nil {
		ds = append(ds, e.docker.Daemons()...)
	}
	if e.sc != nil {
		ds = append(ds, e.sc.Daemons()...)
	}
	if e.redis != nil {
		ds = append(ds, e.redis.Daemons()...)
	}
	return append(ds, e.pgDaemons()...)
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

func (e *Env) transfer() posixcmd.TransferConfig {
	return posixcmd.TransferConfig{
		Fetcher:    e.Fetcher,
		Sites:      e.WebSites(),
		LocalHosts: []string{strings.ToLower(e.Config.Hostname), strings.ToLower(e.Config.Hostname + "." + e.Config.Domain), e.Config.IPv4},
	}
}

// download fetches rawURL, answering requests for this machine from its
// own web applications (against fsys) rather than the network.
func (e *Env) download(ctx context.Context, fsys *vfs.FS, rawURL, userAgent string) (*fetch.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	return e.transfer().GetWithFS(ctx, fsys, rawURL, u, userAgent)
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
	if s.env.kestra == nil {
		wprintf(stderr, "'%s' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n", name)
		return 1
	}
	version, port := java17Ver, kestra.Port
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
	if s.env.next == nil {
		wprint(stderr, "'node' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n")
		return 1
	}
	return s.env.next.RunNode(args, &nextjs.NodeRuntime{
		FS: s.fsys, CWD: vfsToWin(s.cwd), FileMode: 0o666,
		Stdout: stdout, Stderr: stderr,
		Resolve: func(p string) string { return winToVFS(s.fsys, s.cwd, p) },
		LookupEnv: func(key string) (string, bool) {
			for k, v := range s.envVars {
				if strings.EqualFold(k, key) {
					return v, true
				}
			}
			return "", false
		},
	})
}

// cmdHttpd is Apache httpd.exe, already running as a service.
func (s *cmdSession) cmdHttpd(args []string, stdout, stderr io.Writer) int {
	if s.env.flavor.UseXPApache {
		for i, a := range args {
			switch {
			case a == "-v" || a == "-V":
				wprintf(stdout, "Server version: %s\r\nServer built:   %s\r\n", xpApacheShortVer, xpApacheBuilt)
				return 0
			case a == "-t":
				wprint(stderr, "Syntax OK\r\n")
				return 0
			case a == "-k" && i+1 < len(args):
				switch strings.ToLower(args[i+1]) {
				case "install":
					wprintf(stderr, "Installing the %s service\r\n(OS 1073)The specified service already exists.\r\n", xpApacheService)
				case "start":
					wprintf(stderr, "(OS 1056)An instance of the service is already running.  : Failed to start the %s service\r\n", xpApacheService)
				default:
					wprintf(stderr, "The %s service is running.\r\n", xpApacheService)
				}
				return 1
			}
		}
		wprint(stderr, "(OS 10048)Only one usage of each socket address (protocol/network address/port) "+
			"is normally permitted.  : make_sock: could not bind to address 0.0.0.0:80\r\n"+
			"no listening sockets available, shutting down\r\nUnable to open logs\r\n")
		return 1
	}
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

// cmdPHP is PHP 5.3 CLI on Windows XP + Apache.
func (s *cmdSession) cmdPHP(args []string, stdout, stderr io.Writer) int {
	if !s.env.flavor.UseXPApache {
		wprint(stderr, "'php' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n")
		return 1
	}
	if len(args) > 0 && (args[0] == "-v" || args[0] == "--version") {
		wprintf(stdout, "PHP %s (cli) (built: Dec 10 2013 22:09:42)\r\n"+
			"Copyright (c) 1997-2013 The PHP Group\r\n"+
			"Zend Engine v2.3.0, Copyright (c) 1998-2013 Zend Technologies\r\n", xpPHPVersion)
		return 0
	}
	return 0
}

// cmdPerl is Strawberry Perl, which Apache runs Movable Type's CGI with.
func (s *cmdSession) cmdPerl(args []string, stdout, stderr io.Writer) int {
	if s.env.flavor.UseXPApache {
		wprint(stderr, "'perl' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n")
		return 1
	}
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

// cmdDocker runs docker.exe against the host's simulated Windows Docker Engine.
func (s *cmdSession) cmdDocker(ctx context.Context, rawName string, args []string, stdout, stderr io.Writer) int {
	if s.env.docker == nil {
		wprint(stderr, s.env.flavor.unrecognizedMsg(rawName))
		return 1
	}
	return s.env.docker.RunWindowsCLI(ctx, args, stdout, stderr, func(rctx context.Context, cmd string, wOut, wErr io.Writer) int {
		return s.execLine(rctx, cmd, strings.NewReader(""), wOut, wErr)
	})
}

// GeoServer returns the GeoServer instance using this persona's JVM.
func (e *Env) GeoServer() *geoserver.App { return e.geo }

// WebSites routes GeoServer by context path on the default HTTP port.
func (e *Env) WebSites() []webapp.Site {
	if e.geo == nil {
		return e.baseWebSites()
	}
	return e.geo.WithSites(e.baseWebSites())
}

func (e *Env) webDaemons() []webapp.Daemon {
	if e.geo == nil {
		return e.baseWebDaemons()
	}
	return append(e.baseWebDaemons(), e.geo.Daemon())
}
