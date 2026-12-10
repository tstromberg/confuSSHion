package kestra

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// index returns the UI's single page.
func (a *App) index() string {
	return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <link rel="icon" href="/ui/favicon.ico">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Kestra</title>
    <script type="module" crossorigin src="/ui/assets/index-` + a.hash("js")[:8] + `.js"></script>
    <link rel="stylesheet" crossorigin href="/ui/assets/index-` + a.hash("css")[:8] + `.css">
</head>
<body>
    <noscript>
        <strong>We're sorry but Kestra doesn't work properly without JavaScript enabled. Please enable it to continue.</strong>
    </noscript>
    <div id="app-container"></div>
    <script>window.KESTRA_BASE_PATH = "/ui/"; window.KESTRA_UI_PATH = "./";</script>
</body>
</html>
`
}

// favicon returns a minimal valid 1x1 ICO image for /ui/favicon.ico so
// browsers and scanners do not receive Kestra's SPA HTML as an icon.
func (*App) favicon() webapp.Response {
	h := header("image/x-icon")
	h["cache-control"] = []string{"max-age=31536000, public"}
	return webapp.Response{Status: http.StatusOK, Header: h, Body: kestraFaviconICO}
}

var kestraFaviconICO = []byte{
	0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x18, 0x00, 0x30, 0x00,
	0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00,
	0x00, 0x00, 0x01, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x05,
	0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
}

// asset serves the UI bundle the page references. The bodies are stand-ins.
func (a *App) asset(name string) webapp.Response {
	var contentType, body string
	switch name {
	case "index-" + a.hash("js")[:8] + ".js":
		contentType = "application/javascript"
		body = `const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=[])))=>i.map(i=>d[i]);` +
			`import{c as e}from"./vue-` + a.hash("vue")[:8] + `.js";e({base:window.KESTRA_BASE_PATH}).mount("#app-container");` + "\n"
	case "index-" + a.hash("css")[:8] + ".css":
		contentType = "text/css"
		body = `:root{--ks-primary:#8405ff;--ks-background-body:#f9f9fa}html,body{margin:0;height:100%}` +
			`#app-container{height:100%}body{font-family:"Public Sans",sans-serif}` + "\n"
	default:
		return text(http.StatusNotFound, "application/json", `{"message":"Not Found","_embedded":{"errors":[{"message":"Page Not Found"}]}}`)
	}
	resp := text(http.StatusOK, contentType, body)
	resp.Header["cache-control"] = []string{"max-age=31536000, public"}
	return resp
}

// Seed installs Kestra's account, executable jar, configuration, and
// service into a persona's base tree, dated installed.
func (a *App) Seed(nodes map[string]*vfs.Node, installed time.Time) {
	if !a.windows() {
		acct := a.Account
		acct.Home = a.Dir
		webapp.AddAccount(nodes, acct, installed)
	}
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: webapp.RootGroup(nodes), MTime: installed}
	owner, group := a.Account.Name, a.Account.Group
	if a.windows() {
		owner, group = f.Owner, f.Group
	}
	file := func(mode fs.FileMode, content string, elem ...string) {
		f.File(webapp.VFSPath(a.join(elem...)), owner, group, mode, content)
	}
	if !f.Exists(webapp.VFSPath(a.Java)) {
		magic := webapp.MagicELF
		if a.windows() {
			magic = webapp.MagicPE
		}
		f.Synthetic(webapp.VFSPath(a.Java), f.Owner, f.Group, 0o755, magic, 12_872)
	}
	f.Dir(webapp.VFSPath(a.Dir), owner, group, 0o750)
	// The release is a jar behind a shell stub, so it runs as ./kestra.
	f.Synthetic(webapp.VFSPath(a.join("kestra")), owner, group, 0o755,
		[]byte("#!/bin/sh\nexec java $JAVA_OPTS -jar \"$0\" \"$@\"\nexit 0\n"+string(webapp.MagicJar)), 158_441_216)
	file(0o640, `datasources:
  postgres:
    url: jdbc:postgresql://127.0.0.1:5432/kestra
    driverClassName: org.postgresql.Driver
    username: kestra
    password: `+a.hash("db")[:24]+`

kestra:
  server:
    basicAuth:
      enabled: true
      username: admin@`+a.Hostname+`.local
      password: `+a.hash("admin")[:16]+`
  repository:
    type: postgres
  storage:
    type: local
    local:
      basePath: "`+a.join("storage")+`"
  queue:
    type: postgres
  tasks:
    tmpDir:
      path: "`+a.join("wd")+`"
  url: http://`+a.Hostname+`:8080/

micronaut:
  server:
    port: 8080
endpoints:
  all:
    port: 8081
`, "application.yaml")
	f.Dir(webapp.VFSPath(a.join("plugins")), owner, group, 0o755)
	for _, p := range []string{"plugin-script-shell-1.3.4.jar", "plugin-script-python-1.3.4.jar", "plugin-jdbc-postgres-1.3.2.jar"} {
		f.Synthetic(webapp.VFSPath(a.join("plugins", p)), owner, group, 0o644, webapp.MagicJar, int64(2_000_000+len(p)*91_337))
	}
	f.Dir(webapp.VFSPath(a.join("storage")), owner, group, 0o750)
	if a.LogFile != "" {
		f.MTime = a.Started
		at := func(d time.Duration) string { return a.Started.Add(d).UTC().Format("2006-01-02 15:04:05,000") }
		f.File(webapp.VFSPath(a.LogFile), owner, group, 0o640, strings.Join([]string{
			at(0) + " INFO  main         io.kestra.cli.App Starting Kestra " + Version + " with environments [cli]",
			at(2100*time.Millisecond) + " INFO  main         io.kestra.core.plugins.PluginScanner Registered 412 core plugins (scan done in 1840ms)",
			at(2400*time.Millisecond) + " INFO  main         io.kestra.core.plugins.PluginScanner " +
				"Registered 3 plugins from 3 groups (scan done in 312ms)",
			at(5800*time.Millisecond) + " INFO  main         org.flywaydb.core.internal.command.DbMigrate " +
				"Schema \"public\" is up to date. No migration necessary.",
			at(7300*time.Millisecond) + " INFO  standalone-runner_1 io.kestra.worker.DefaultWorker Worker started with 16 thread(s)",
			at(7900*time.Millisecond) + " INFO  main         io.kestra.cli.commands.servers.StandAloneCommand " +
				"Server Running: http://" + a.Hostname + ":8080, Management server on port http://" + a.Hostname + ":8081/health",
			"",
		}, "\n"))
		f.MTime = installed
	}
	webapp.Service{
		Name: "kestra", Description: "Kestra workflow orchestrator", User: owner, Group: group, Dir: a.Dir,
		Exec: a.Java, Args: a.args(), LogFile: a.LogFile, Match: "kestra server", Init: a.Init,
	}.Write(&f)
	a.seedProc(&f)
}

func (a *App) seedProc(f *webapp.Files) {
	if a.windows() || a.PID <= 0 {
		return
	}
	if !f.Exists("/proc/1") && !f.Exists("/proc/version") {
		return
	}
	u, g := a.Account.Name, a.Account.Group
	dir := "/proc/" + strconv.Itoa(a.PID)
	vars := []string{
		"USER=" + u,
		"LOGNAME=" + u,
		"HOME=" + a.Dir,
		"PWD=" + a.Dir,
		"KESTRA_CONFIGURATION_PATH=" + a.join("application.yaml"),
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	f.MTime = a.Started
	f.Dir(dir, u, g, 0o555)
	f.File(dir+"/environ", u, g, 0o400, strings.Join(vars, "\x00")+"\x00")
	f.File(dir+"/cmdline", u, g, 0o444, strings.Join(strings.Fields(a.Java+" "+a.args()), "\x00")+"\x00")
	f.File(dir+"/comm", u, g, 0o444, "java\n")
	ids := func(n int) string { v := strconv.Itoa(n); return v + "\t" + v + "\t" + v + "\t" + v }
	f.File(dir+"/status", u, g, 0o444, fmt.Sprintf("Name:\tjava\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t%d\nNgid:\t0\n"+
		"Pid:\t%d\nPPid:\t1\nTracerPid:\t0\nUid:\t%s\nGid:\t%s\nThreads:\t48\n",
		a.PID, a.PID, ids(a.Account.UID), ids(a.Account.GID)))
	f.Link(dir+"/cwd", a.Dir)
	f.Link(dir+"/exe", a.Java)
}

// JavaCommand returns the persona's Java 21 launcher, which refuses to start
// a second Kestra on its port.
func (a *App) JavaCommand() shell.Command {
	return webapp.JavaCommand(a.JavaVersion, func(p *shell.Proc, jar string, args []string) int {
		if !strings.HasSuffix(jar, "kestra") || len(args) == 0 || args[0] != "server" {
			return 0
		}
		return webapp.AddressInUse(p, Port)
	})
}

// Command returns the ./kestra stub, which runs its jar with the java on PATH.
func (a *App) Command() shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		if len(p.Args) > 1 && (p.Args[1] == "--version" || p.Args[1] == "-V") {
			p.Printf("%s\n", Version)
			return 0
		}
		return a.JavaCommand()(ctx, &shell.Proc{
			Sh: p.Sh, Env: p.Env, Stdin: p.Stdin, Stdout: p.Stdout, Stderr: p.Stderr,
			Path: a.Java, Args: append([]string{"java", "-jar", p.Path}, p.Args[1:]...), PID: p.PID,
		})
	}
}
