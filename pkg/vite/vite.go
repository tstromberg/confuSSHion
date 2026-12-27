// Package vite simulates a Vite dev server a developer left running with
// --host on its default port. Vite 6.2.2 predates two fixes that scanners
// test for:
//
//   - CVE-2025-30208: a ?raw?? or ?import&raw?? query lets /@fs/ read files
//     outside the serving allow list. Files are read through the persona's
//     shell, never the sensor's.
//   - import.meta.glob options are evaluated with new Function, so a module
//     whose source a request can inject into, such as the externalized
//     module /@id/__vite-browser-external:<id> returns, runs code in the dev
//     server. The child_process commands in such code are read out as text
//     and run in the persona; the code itself is never evaluated.
package vite

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/nextjs"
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

	seeded bool // Seed put the project and /proc entry in a persona
}

// New returns the dev server described by in.
func New(in *Install) *App {
	a := &App{Install: *in}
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
		Started: a.Started, User: a.Account.Name, Comm: "node",
		Args:  a.Node + " " + a.Dir + "/node_modules/.bin/vite --host",
		Ports: []int{Port}, CPU: max(time.Since(a.Started), 0) / 1500,
		PID: a.PID, PPID: a.PPID, RSSKB: 164_208, VSZKB: 11_942_580,
	}
}

// browserExternal prefixes the ids of Node built-ins externalized from the
// client bundle.
const browserExternal = "/@id/__vite-browser-external:"

// Respond answers r as vite's dev server.
func (a *App) Respond(r *http.Request, _ []byte, run webapp.Runner) webapp.Response {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		// connect's final handler, which vite leaves in place.
		return a.reply(http.StatusNotFound, "text/html; charset=utf-8",
			"<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n"+
				"<pre>Cannot "+html.EscapeString(r.Method)+" "+html.EscapeString(r.URL.Path)+"</pre>\n</body>\n</html>\n")
	}
	switch p := r.URL.Path; {
	case strings.HasPrefix(p, "/@fs/"):
		return a.fs(r, path.Clean(strings.TrimPrefix(p, "/@fs")), run)
	case strings.HasPrefix(p, browserExternal):
		return a.external(r, strings.TrimPrefix(p, browserExternal), run)
	case p == "/@vite/client":
		return a.reply(http.StatusOK, "text/javascript", client)
	case p == "/src/main.js":
		return a.reply(http.StatusOK, "text/javascript", a.mainJS())
	case strings.Contains(r.Header.Get("Accept"), "text/html") || strings.Contains(r.Header.Get("Accept"), "*/*") ||
		r.Header.Get("Accept") == "":
		return a.reply(http.StatusOK, "text/html", a.indexHTML()) // the SPA fallback
	default:
		return a.reply(http.StatusNotFound, "", "")
	}
}

// fs serves /@fs/name. Without a bypassing query, a file outside the
// project is refused as the allow list refuses it.
func (a *App) fs(r *http.Request, name string, run webapp.Runner) webapp.Response {
	q := r.URL.RawQuery
	bypass := strings.Contains(q, "raw??") || strings.Contains(q, "raw?import") || strings.Contains(q, "import&raw??")
	if !bypass && name != a.Dir && !strings.HasPrefix(name, a.Dir+"/") {
		return a.reply(http.StatusForbidden, "text/plain", fmt.Sprintf("The request url %q is outside of Vite serving allow list.\n\n"+
			"- %s\n\nRefer to docs https://vite.dev/config/server-options.html#server-fs-allow for configurations and more details.", name, a.Dir))
	}
	// To node, /proc/self is its own process, not the developer's shell.
	if name == "/proc/self" || strings.HasPrefix(name, "/proc/self/") {
		name = "/proc/" + strconv.Itoa(a.PID) + strings.TrimPrefix(name, "/proc/self")
	}
	if roots := []string{a.Dir, "/proc/" + strconv.Itoa(a.PID)}; !a.seeded && webapp.Within(name, roots...) {
		// No persona holds the project or /proc entry, so they are served from
		// memory; a link out of them, such as /proc/PID/exe, is read below.
		own := webapp.OwnTree(func(nodes map[string]*vfs.Node) { a.seed(nodes, a.Started) })
		if name = own.Resolve(name); webapp.Within(name, roots...) {
			webapp.RecordSubmission(r, run, "vite-fs", a.Account.Name, "cat -- "+shellQuote(name))
			if data, ok := own.Text(name); ok {
				return a.reply(http.StatusOK, "text/javascript", "export default "+jsString(data))
			}
			return a.reply(http.StatusNotFound, "", "")
		}
	}
	if run == nil {
		if data, err, ok := webapp.ReadFile(r, a.Account.Name, name); ok && err == nil {
			return a.reply(http.StatusOK, "text/javascript", "export default "+jsString(string(data)))
		}
		return a.reply(http.StatusNotFound, "", "")
	}
	res := webapp.RunResult(r, run, "vite-fs", a.Account.Name, "cat -- "+shellQuote(name))
	if res.ExitCode != 0 || res.Stderr != "" {
		return a.reply(http.StatusNotFound, "", "")
	}
	return a.reply(http.StatusOK, "text/javascript", "export default "+jsString(res.Stdout))
}

// external returns the module vite generates for an externalized Node
// built-in. An id that breaks out of its template literal to call
// import.meta.glob has its glob options evaluated, and the error vite
// reports for an unknown option carries what they evaluate to.
func (a *App) external(r *http.Request, id string, run webapp.Runner) webapp.Response {
	module := "export default new Proxy({}, {\n  get(_, key) {\n    throw new Error(`Module \"" + id +
		"\" has been externalized for browser compatibility. Cannot access \"" + id +
		".${key}\" in client code.  See " +
		"https://vite.dev/guide/troubleshooting.html#module-externalized-for-browser-compatibility for more details.`)\n  }\n})"
	if !strings.Contains(id, "import.meta.glob(") {
		return a.reply(http.StatusOK, "text/javascript", module)
	}
	if len(id) >= webapp.MinScriptBytes {
		webapp.RecordScript(r, "vite-glob.js", []byte(id))
	}
	key := literalReturn(id)
	if cmds := nextjs.ChildProcessCommands("`" + id + "`"); len(cmds) > 0 {
		res := webapp.RunObserved(r, run, "vite-glob", a.Account.Name, strings.Join(cmds, "\n"), id)
		key = res.Stdout
	} else {
		webapp.RunObserved(r, run, "vite-glob", a.Account.Name, "", id)
	}
	return a.transformError(browserExternal[1:]+id, `Invalid glob import syntax: Unknown glob option "`+key+`"`)
}

// returnConcat matches a function body returning concatenated string
// literals, as in Function`return"V0"+"_HIT"`.
var (
	returnConcat  = regexp.MustCompile(`return\s*((?:"[^"\\]*"|'[^'\\]*')(?:\s*\+\s*(?:"[^"\\]*"|'[^'\\]*'))*)`)
	stringLiteral = regexp.MustCompile(`"[^"\\]*"|'[^'\\]*'`)
)

// literalReturn returns the string the first such body returns, or what a
// function stringifies to when there is none.
func literalReturn(src string) string {
	m := returnConcat.FindStringSubmatch(src)
	if m == nil {
		return "[object Object]"
	}
	var b strings.Builder
	for _, part := range stringLiteral.FindAllString(m[1], -1) {
		b.WriteString(part[1 : len(part)-1])
	}
	return b.String()
}

// transformError renders vite's error middleware page for a failed
// transform of id.
func (a *App) transformError(id, msg string) webapp.Response {
	errJSON, err := json.Marshal(map[string]string{
		"message": msg,
		"stack":   "    at Object.transform (" + a.Dir + "/node_modules/vite/dist/node/chunks/dep-" + a.hash("chunk")[:8] + ".js:43892:13)",
		"id":      id, "plugin": "vite:import-glob",
	})
	if err != nil {
		errJSON = []byte("{}")
	}
	page := "\n<!DOCTYPE html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"UTF-8\" />\n    <title>Error</title>\n" +
		"    <script type=\"module\">\n      const error = " + strings.ReplaceAll(string(errJSON), "<", `\u003c`) + "\n" +
		"      try {\n        const { ErrorOverlay } = await import(\"/@vite/client\")\n" +
		"        document.body.appendChild(new ErrorOverlay(error))\n      } catch {\n" +
		"        const h = (tag, text) => {\n          const el = document.createElement(tag)\n" +
		"          el.textContent = text\n          return el\n        }\n" +
		"        document.body.appendChild(h('h1', 'Internal Server Error'))\n        document.body.appendChild(h('h2', error.message))\n" +
		"        document.body.appendChild(h('pre', error.stack))\n        document.body.appendChild(h('p', '(Error overlay failed to load)'))\n" +
		"      }\n    </script>\n  </head>\n  <body>\n  </body>\n</html>\n"
	// The error middleware writes the page directly, without the asset
	// sender's cache headers or content type.
	return webapp.Response{
		Status: http.StatusInternalServerError,
		Header: http.Header{
			"Vary":           {"Origin"},
			"Connection":     {"keep-alive"},
			"Keep-Alive":     {"timeout=5"},
			"Content-Length": {strconv.Itoa(len(page))},
			"Content-Type":   nil, // suppress net/http's content sniffing
		},
		Body: []byte(page),
	}
}

func (a *App) reply(status int, contentType, body string) webapp.Response {
	h := http.Header{
		"Vary":          {"Origin"},
		"Cache-Control": {"no-cache"},
		"Connection":    {"keep-alive"},
		"Keep-Alive":    {"timeout=5"},
	}
	if contentType != "" {
		h["Content-Type"] = []string{contentType}
		h["Etag"] = []string{`W/"` + strconv.FormatInt(int64(len(body)), 16) + "-" + a.hash(body)[:27] + `"`}
	}
	return webapp.Response{Status: status, Header: h, Body: []byte(body)}
}

func (a *App) hash(label string) string {
	h := sha256.Sum256([]byte(label + "|" + a.Hostname + "|" + a.Name))
	return hex.EncodeToString(h[:])
}

func (a *App) indexHTML() string {
	return "<!doctype html>\n<html lang=\"en\">\n  <head>\n    <script type=\"module\" src=\"/@vite/client\"></script>\n\n" +
		"    <meta charset=\"UTF-8\" />\n    <link rel=\"icon\" type=\"image/svg+xml\" href=\"/vite.svg\" />\n" +
		"    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n" +
		"    <title>" + html.EscapeString(a.Title) + "</title>\n  </head>\n  <body>\n    <div id=\"app\"></div>\n" +
		"    <script type=\"module\" src=\"/src/main.js\"></script>\n  </body>\n</html>\n"
}

func (a *App) mainJS() string {
	return "import { createApp } from \"/node_modules/.vite/deps/vue.js?v=" + a.hash("deps")[:8] + "\";\n" +
		"import App from \"/src/App.vue\";\n\ncreateApp(App).mount(\"#app\");\n"
}

// client stands in for /@vite/client, opening as the real one does.
const client = "import \"/node_modules/vite/dist/client/env.mjs\";\n\n" +
	"class HMRContext {\n  constructor(hmrClient, ownerPath) {\n    this.hmrClient = hmrClient;\n    this.ownerPath = ownerPath;\n" +
	"    if (!hmrClient.dataMap.has(ownerPath)) {\n      hmrClient.dataMap.set(ownerPath, {});\n    }\n  }\n}\n\n" +
	"const hmrConfigName = \"vite.config.js\";\nconst base$1 = \"/\" || \"/\";\n" +
	"const socketProtocol = null || (importMetaUrl.protocol === \"https:\" ? \"wss\" : \"ws\");\n"

// jsString renders s as JSON.stringify does: no HTML escaping.
func jsString(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return `""`
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Seed installs the project, as the developer left it, into a persona's
// base tree, dated installed. The developer's account must already exist.
func (a *App) Seed(nodes map[string]*vfs.Node, installed time.Time) {
	a.seeded = true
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
	file("VITE_API_URL=http://127.0.0.1:8000/api\nVITE_API_TOKEN="+a.hash("token")[:40]+"\n", ".env.local")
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
	f.File(dir+"/environ", u, g, 0o400, strings.Join(vars, "\x00")+"\x00")
	f.File(dir+"/cmdline", u, g, 0o444, a.Node+"\x00"+bin+"/vite\x00--host\x00")
	f.File(dir+"/comm", u, g, 0o444, "node\n")
	ids := func(n int) string { s := strconv.Itoa(n); return s + "\t" + s + "\t" + s + "\t" + s }
	f.File(dir+"/status", u, g, 0o444, fmt.Sprintf("Name:\tnode\nUmask:\t0002\nState:\tS (sleeping)\nTgid:\t%d\nNgid:\t0\n"+
		"Pid:\t%d\nPPid:\t%d\nTracerPid:\t0\nUid:\t%s\nGid:\t%s\nThreads:\t11\n",
		a.PID, a.PID, a.PPID, ids(a.Account.UID), ids(a.Account.GID)))
	f.Link(dir+"/cwd", a.Dir)
	f.Link(dir+"/exe", a.Node)
}
