// Package vite simulates a Vite dev server a developer left running with
// --host on its default port. Vite 6.2.2 predates two fixes that scanners
// test for:
//
//   - CVE-2025-30208 and CVE-2025-31125: a ?raw??, ?import&raw??, or
//     ?import&?inline=1.wasm?init query reads files outside the serving
//     allow list. Files are read through the persona's shell, never the
//     sensor's.
//   - import.meta.glob options are evaluated with new Function, so a module
//     whose source a request can inject into, such as the externalized
//     module /@id/__vite-browser-external:<id> returns, runs code in the dev
//     server. The child_process commands in such code are read out as text
//     and run in the persona; the code itself is never evaluated.
package vite

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Version is the simulated Vite release.
const (
	Version = "6.2.2"
	Port    = 5173
)

// Install describes the project a developer is running vite in.
type Install struct {
	Started  time.Time
	Hostname string
	Title    string // the page title, such as "GPU Fleet Dashboard"
	Name     string // package name
	Dir      string // project root, in the developer's home
	Node     string // node executable
	// NPMAgent is npm's npm_config_user_agent, such as
	// "npm/10.9.4 node/v22.21.1 linux x64 workspaces/false".
	NPMAgent string
	Account  webapp.Account // the developer's existing account
	PID      int
	PPID     int // the shell vite was started from
}

// App is a running Vite dev server.
type App struct {
	Install

	installed time.Time // the dates of the project's files
	seeded    bool      // Seed put the project and /proc entry in a persona
}

// New returns the dev server described by in.
func New(in *Install) *App {
	a := &App{Install: *in, installed: in.Started.Truncate(time.Millisecond)}
	if a.Account.Group == "" {
		a.Account.Group = a.Account.Name
	}
	return a
}

// Sites returns the dev server's listener.
func (a *App) Sites() []webapp.Site { return []webapp.Site{{App: a, Port: Port}} }

// Daemon returns the node process running vite.
func (a *App) Daemon() webapp.Daemon {
	return webapp.Daemon{
		Started: a.Started, App: "vite", User: a.Account.Name, Comm: "node",
		Args:  a.Node + " " + a.Dir + "/node_modules/.bin/vite --host",
		Ports: []int{Port}, CPU: max(time.Since(a.Started), 0) / 1500,
		PID: a.PID, PPID: a.PPID, RSSKB: 164_208, VSZKB: 11_942_580,
	}
}

// hash returns a value that is stable for the project on its host.
func (a *App) hash(label string) string {
	h := sha256.Sum256([]byte(label + "|" + a.Hostname + "|" + a.Name))
	return hex.EncodeToString(h[:])
}

// apiToken is the token the page calls its API with.
func (a *App) apiToken() string { return a.hash("token")[:40] }

// indexHTML is the page's source, before vite adds its client to it.
func (a *App) indexHTML() string {
	return "<!doctype html>\n<html lang=\"en\">\n  <head>\n" +
		"    <meta charset=\"UTF-8\" />\n    <link rel=\"icon\" type=\"image/svg+xml\" href=\"/vite.svg\" />\n" +
		"    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n" +
		"    <title>" + html.EscapeString(a.Title) + "</title>\n  </head>\n  <body>\n    <div id=\"app\"></div>\n" +
		"    <script type=\"module\" src=\"/src/main.js\"></script>\n  </body>\n</html>\n"
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Seed installs the project, as the developer left it, into a persona's
// base tree, dated installed. The developer's account must already exist.
func (a *App) Seed(nodes map[string]*vfs.Node, installed time.Time) {
	a.seeded, a.installed = true, installed.Truncate(time.Millisecond)
	a.seed(nodes, installed)
}

func (a *App) seed(nodes map[string]*vfs.Node, installed time.Time) {
	u, g := a.Account.Name, a.Account.Group
	f := webapp.Files{Nodes: nodes, Owner: u, Group: g, MTime: installed}
	file := func(content string, elem ...string) {
		f.File(path.Join(append([]string{a.Dir}, elem...)...), u, g, 0o644, content)
	}
	f.Dir(a.Dir, u, g, 0o755)
	file(fmt.Sprintf("{\n  \"name\": %q,\n  \"private\": true,\n  \"version\": \"0.3.0\",\n  \"type\": \"module\",\n"+
		"  \"scripts\": {\n    \"dev\": \"vite --host\",\n    \"build\": \"vite build\",\n    \"preview\": \"vite preview\"\n  },\n"+
		"  \"dependencies\": {\n    \"vue\": \"^3.5.13\"\n  },\n  \"devDependencies\": {\n"+
		"    \"@vitejs/plugin-vue\": \"^5.2.1\",\n    \"vite\": %q\n  }\n}\n", a.Name, "^"+Version), "package.json")
	file("import { defineConfig } from 'vite'\nimport vue from '@vitejs/plugin-vue'\n\n"+
		"// https://vite.dev/config/\nexport default defineConfig({\n  plugins: [vue()],\n  server: { host: true },\n})\n", "vite.config.js")
	file(a.indexHTML(), "index.html")
	file("import { createApp } from 'vue'\nimport App from './App.vue'\n\ncreateApp(App).mount('#app')\n", "src", "main.js")
	file("<script setup>\nimport { ref, onMounted } from 'vue'\n\nconst rows = ref([])\n"+
		"onMounted(async () => {\n  const res = await fetch(import.meta.env.VITE_API_URL + '/nodes', {\n"+
		"    headers: { Authorization: 'Bearer ' + import.meta.env.VITE_API_TOKEN },\n  })\n  rows.value = await res.json()\n})\n</script>\n\n"+
		"<template>\n  <h1>"+html.EscapeString(a.Title)+"</h1>\n  <table>\n"+
		"    <tr v-for=\"r in rows\" :key=\"r.name\"><td>{{ r.name }}</td><td>{{ r.util }}%</td></tr>\n"+
		"  </table>\n</template>\n", "src", "App.vue")
	file("VITE_API_URL=http://127.0.0.1:8000/api\nVITE_API_TOKEN="+a.apiToken()+"\n", ".env.local")
	file(fmt.Sprintf("{\n  \"name\": \"vite\",\n  \"version\": %q\n}\n", Version), "node_modules", "vite", "package.json")
	f.Link(path.Join(a.Dir, "node_modules", ".bin", "vite"), "../vite/bin/vite.js")
	f.File(path.Join(a.Dir, "node_modules", "vite", "bin", "vite.js"), u, g, 0o755, "#!/usr/bin/env node\nimport '../dist/node/cli.js'\n")
	a.seedProc(&f)
}

// seedProc adds /proc/PID for the dev server: what /proc/self names to
// code it runs or files it serves, such as a CVE-2025-30208 read of
// /proc/self/environ. Its environment is the one npm run dev passed on.
func (a *App) seedProc(f *webapp.Files) {
	u, g := a.Account.Name, a.Account.Group
	dir := "/proc/" + strconv.Itoa(a.PID)
	home := path.Dir(a.Dir)
	bin := path.Join(a.Dir, "node_modules", ".bin")
	vars := []string{
		"SHELL=/bin/bash", "PWD=" + a.Dir, "LOGNAME=" + u, "XDG_SESSION_TYPE=tty", "MOTD_SHOWN=pam", "HOME=" + home,
		"LANG=C.UTF-8", "TERM=tmux-256color", "USER=" + u,
		"TMUX=/tmp/tmux-" + strconv.Itoa(a.Account.UID) + "/default," + strconv.Itoa(a.PID-41) + ",0",
		"SHLVL=2", "XDG_RUNTIME_DIR=/run/user/" + strconv.Itoa(a.Account.UID),
		"GH_TOKEN=ghp_" + a.hash("gh")[:36],
		"PATH=" + bin + ":" + home + "/node_modules/.bin:/home/node_modules/.bin:/node_modules/.bin:" +
			"/usr/lib/node_modules/npm/node_modules/@npmcli/run-script/lib/node-gyp-bin:" +
			"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"_=/usr/bin/npm", "OLDPWD=" + home,
		"npm_package_json=" + a.Dir + "/package.json", "npm_package_name=" + a.Name, "npm_package_version=0.3.0",
		"npm_lifecycle_event=dev", "npm_lifecycle_script=vite --host", "npm_command=run-script",
		"npm_execpath=/usr/lib/node_modules/npm/bin/npm-cli.js", "npm_node_execpath=" + a.Node,
		"NODE=" + a.Node, "INIT_CWD=" + a.Dir, "EDITOR=vi", "COLOR=0",
	}
	if a.NPMAgent != "" {
		vars = append(vars, "npm_config_user_agent="+a.NPMAgent)
	}
	f.Dir(dir, u, g, 0o555)
	f.ProcEnviron(dir, u, g, vars)
	f.File(dir+"/cmdline", u, g, 0o444, a.Node+"\x00"+bin+"/vite\x00--host\x00")
	f.File(dir+"/comm", u, g, 0o444, "node\n")
	ids := func(n int) string { s := strconv.Itoa(n); return s + "\t" + s + "\t" + s + "\t" + s }
	f.File(dir+"/status", u, g, 0o444, fmt.Sprintf("Name:\tnode\nUmask:\t0002\nState:\tS (sleeping)\nTgid:\t%d\nNgid:\t0\n"+
		"Pid:\t%d\nPPid:\t%d\nTracerPid:\t0\nUid:\t%s\nGid:\t%s\nThreads:\t11\n",
		a.PID, a.PID, a.PPID, ids(a.Account.UID), ids(a.Account.GID)))
	f.Link(dir+"/cwd", a.Dir)
	f.Link(dir+"/exe", a.Node)
}
