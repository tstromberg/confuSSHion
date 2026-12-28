package nextjs

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Seed installs the application's account, Node.js runtime, project tree,
// build output, and service into a persona's base tree, dated installed.
func (a *App) Seed(nodes map[string]*vfs.Node, installed time.Time) {
	a.seeded = true
	a.seed(nodes, installed)
}

func (a *App) seed(nodes map[string]*vfs.Node, installed time.Time) {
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
	if !f.Exists(webapp.VFSPath(a.Node)) {
		magic := webapp.MagicELF
		if len(a.NodeMagic) > 0 {
			magic = a.NodeMagic
		} else if a.windows() {
			magic = webapp.MagicPE
		}
		f.Synthetic(webapp.VFSPath(a.Node), f.Owner, f.Group, 0o755, magic, 117_442_904)
	}
	if a.NodeLink != "" && !f.Exists(a.NodeLink) {
		f.Link(a.NodeLink, a.Node)
	}

	file := func(mode fs.FileMode, content string, elem ...string) {
		f.File(webapp.VFSPath(a.join(elem...)), owner, group, mode, content)
	}
	f.Dir(webapp.VFSPath(a.Dir), owner, group, 0o755)
	file(0o644, fmt.Sprintf(`{
  "name": %q,
  "version": "1.4.2",
  "private": true,
  "scripts": {
    "dev": "next dev --turbopack",
    "build": "next build",
    "start": "next start -p %d",
    "lint": "next lint"
  },
  "dependencies": {
    "next": %q,
    "react": %q,
    "react-dom": %q,
    "pg": "^8.13.1",
    "bcryptjs": "^2.4.3"
  },
  "devDependencies": {
    "@types/node": "^22",
    "@types/react": "^19",
    "typescript": "^5"
  }
}
`, a.Name, Port, Version, "^"+ReactVersion, "^"+ReactVersion), "package.json")
	file(0o644, "/** @type {import('next').NextConfig} */\nconst nextConfig = {\n  poweredByHeader: true,\n"+
		"  output: undefined,\n};\n\nexport default nextConfig;\n", "next.config.mjs")
	file(0o600, strings.Join(a.productionEnvironment(), "\n")+"\n", ".env.production")
	file(0o644, "import type { Metadata } from \"next\";\nimport \"./globals.css\";\n\n"+
		"export const metadata: Metadata = {\n  title: \""+a.Title+"\",\n  description: \"Sign in to "+a.Title+"\",\n};\n\n"+
		"export default function RootLayout({ children }: { children: React.ReactNode }) {\n"+
		"  return (\n    <html lang=\"en\">\n      <body>{children}</body>\n    </html>\n  );\n}\n", "app", "layout.tsx")
	file(0o644, "import { signIn } from \"./actions\";\n\nexport default function Page() {\n  return (\n    <main className=\"page\">\n"+
		"      <form action={signIn}>\n        <h1>"+a.Title+"</h1>\n"+
		"        <input name=\"email\" type=\"email\" placeholder=\"Email\" required />\n"+
		"        <input name=\"password\" type=\"password\" placeholder=\"Password\" required />\n"+
		"        <button type=\"submit\">Sign in</button>\n      </form>\n    </main>\n  );\n}\n", "app", "page.tsx")
	file(0o644, "\"use server\";\n\nimport { redirect } from \"next/navigation\";\nimport { verify } from \"@/lib/auth\";\n\n"+
		"export async function signIn(form: FormData) {\n  const ok = await verify(String(form.get(\"email\")), String(form.get(\"password\")));\n"+
		"  redirect(ok ? \"/dashboard\" : \"/login?error=1\");\n}\n", "app", "actions.ts")
	file(0o644, css, "app", "globals.css")

	built := installed.Add(14 * 24 * time.Hour)
	f.MTime = built
	file(0o644, a.buildID(), ".next", "BUILD_ID")
	file(0o644, a.html("/"), ".next", "server", "app", "index.html")
	file(0o644, a.flight("/"), ".next", "server", "app", "index.rsc")
	file(0o644, a.notFound(), ".next", "server", "app", "_not-found.html")
	for _, c := range chunks {
		file(0o644, c.body, append([]string{".next", "static", "chunks"}, strings.Split(a.chunk(c.name), "/")...)...)
	}
	file(0o644, css, ".next", "static", "css", a.hash("css")[:16]+".css")
	for _, pkg := range []struct{ name, version string }{{"next", Version}, {"react", ReactVersion}, {"react-dom", ReactVersion}} {
		file(0o644, fmt.Sprintf("{\n  \"name\": %q,\n  \"version\": %q\n}\n", pkg.name, pkg.version), "node_modules", pkg.name, "package.json")
	}
	file(0o755, "#!/usr/bin/env node\n\"use strict\";\nrequire(\"../dist/bin/next\");\n", "node_modules", "next", "dist", "bin", "next")
	if a.LogFile != "" {
		f.MTime = a.Started
		started := a.Started.Add(900 * time.Millisecond)
		f.File(webapp.VFSPath(a.LogFile), owner, group, 0o644, "\n> "+a.Name+"@1.4.2 start\n> next start -p 3000\n\n"+
			"   ▲ Next.js "+Version+"\n   - Local:        http://localhost:3000\n   - Network:      http://0.0.0.0:3000\n\n"+
			" ✓ Starting...\n ✓ Ready in "+strconv.FormatInt(started.Sub(a.Started).Milliseconds()+412, 10)+"ms\n")
	}
	f.MTime = installed

	exec, args := a.Node, a.join("node_modules", "next", "dist", "bin", "next")+" start -p 3000"
	webapp.Service{
		Name: a.Name, Description: a.Title + " (Next.js)", User: owner, Group: group, Dir: a.Dir,
		Exec: exec, Args: args, EnvFile: a.join(".env.production"), LogFile: a.LogFile, Match: "next-server",
		Init: a.Init,
	}.Write(&f)
	a.seedCloudMetadata(&f)
	a.seedProc(&f)
}

func (a *App) seedCloudMetadata(f *webapp.Files) {
	if !a.CloudMetadata || a.windows() {
		return
	}
	if !f.Exists(cloudUserDataPath) {
		userData := "#cloud-config\npreserve_hostname: true\n"
		if a.Hostname != "" {
			userData += "hostname: " + a.Hostname + "\n"
		}
		f.File(cloudUserDataPath, f.Owner, f.Group, 0o644, userData)
	}
	if !f.Exists(cloudIAMRolePath) {
		f.File(cloudIAMRolePath, f.Owner, f.Group, 0o644, metadataRole+"\n")
	}
}

func (a *App) productionEnvironment() []string {
	return []string{
		"NODE_ENV=production",
		"PORT=" + strconv.Itoa(Port),
		"DATABASE_URL=postgresql://" + a.Name + ":" + a.hash("db")[:20] + "@127.0.0.1:5432/" + a.Name,
		"SESSION_SECRET=" + a.hash("session")[:48],
		"SMTP_HOST=127.0.0.1",
		"SMTP_PORT=25",
	}
}

func (a *App) seedProc(f *webapp.Files) {
	if a.windows() || a.PID <= 0 {
		return
	}
	if !f.Exists("/proc/self/environ") {
		return
	}
	u, g := a.Account.Name, a.Account.Group
	dir := "/proc/" + strconv.Itoa(a.PID)
	vars := []string{
		"USER=" + u,
		"LOGNAME=" + u,
		"HOME=" + a.Dir,
		"PWD=" + a.Dir,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	if a.Account.Shell != "" && a.Init == webapp.Systemd {
		vars = append(vars, "SHELL="+a.Account.Shell)
	}
	vars = append(vars, a.productionEnvironment()...)
	f.MTime = a.Started
	f.Dir(dir, u, g, 0o555)
	f.ProcEnviron(dir, u, g, vars)
	f.File(dir+"/cmdline", u, g, 0o444, a.Node+"\x00"+a.join("node_modules", "next", "dist", "bin", "next")+"\x00start\x00-p\x00"+strconv.Itoa(Port)+"\x00")
	comm := cmp.Or(a.Comm, "next-server")
	f.File(dir+"/comm", u, g, 0o444, comm+"\n")
	ids := func(n int) string { v := strconv.Itoa(n); return v + "\t" + v + "\t" + v + "\t" + v }
	f.File(dir+"/status", u, g, 0o444, fmt.Sprintf("Name:\t%s\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t%d\nNgid:\t0\n"+
		"Pid:\t%d\nPPid:\t1\nTracerPid:\t0\nUid:\t%s\nGid:\t%s\nThreads:\t11\n",
		comm, a.PID, a.PID, ids(a.Account.UID), ids(a.Account.GID)))
	f.Link(dir+"/cwd", a.Dir)
	f.Link(dir+"/exe", a.Node)
}

// NodeCommand returns the simulated node executable. It models a small set
// of CLI operations and refuses to start a second server on the same port.
func (a *App) NodeCommand() shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		runtime := NodeRuntime{Stdout: p.Stdout, Stderr: p.Stderr, LookupEnv: func(key string) (string, bool) {
			value, ok := p.Env[key]
			return value, ok
		}}
		if p.Sh != nil {
			runtime.FS, runtime.Resolve, runtime.CWD = p.Sh.FS, p.Abs, p.Sh.Dir
			runtime.FileMode = 0o666 &^ fs.FileMode(p.Sh.Umask&0o777)
			if p.Sh.Unknown != nil {
				runtime.fallback = func(source string) int { return p.DelegateSource(ctx, source) }
			}
		}
		return a.RunNode(p.Args[1:], &runtime)
	}
}

// RunNode runs the finite virtual Node CLI operations. It never runs Node.js.
func (a *App) RunNode(args []string, p *NodeRuntime) int {
	if len(args) == 0 {
		p.Printf("Welcome to Node.js %s.\nType \".help\" for more information.\n> ", a.NodeVersion)
		return 0
	}
	switch args[0] {
	case "-v", "--version":
		p.Printf("%s\n", a.NodeVersion)
		return 0
	case "-e", "--eval", "-p", "--print":
		if len(args) == 1 {
			p.Errorf("node: %s requires an argument", args[0])
			return 9
		}
		return a.nodeEval(p, args[1], args[0] == "-p" || args[0] == "--print")
	case "-h", "--help":
		p.Printf("Usage: node [options] [ script.js ] [arguments]\n       node inspect [options] [ script.js | host:port ] [arguments]\n\n" +
			"Options:\n  -                           script read from stdin (default if no file name is provided, interactive mode if a tty)\n" +
			"  -e, --eval=...              evaluate script\n  -p, --print [...]           evaluate script and print result\n" +
			"  -v, --version               print Node.js version\n")
		return 0
	default:
	}
	script := args[0]
	if p.FS == nil || p.Resolve == nil {
		p.Errorf("Error: Cannot find module '%s'", script)
		return 1
	}
	abs := p.Resolve(script)
	if _, err := p.FS.Stat(abs); err != nil {
		p.Errorf("node:internal/modules/cjs/loader:1228\n  throw err;\n  ^\n\nError: Cannot find module '%s'\n"+
			"    at Module._resolveFilename (node:internal/modules/cjs/loader:1225:15)\n    at node:internal/main/run_main_module:28:49 {\n"+
			"  code: 'MODULE_NOT_FOUND',\n  requireStack: []\n}\n\nNode.js %s", script, a.NodeVersion)
		return 1
	}
	if strings.HasSuffix(strings.ToLower(abs), "/next") && len(args) > 1 && args[1] == "start" {
		p.Errorf(" ⨯ Failed to start server\nError: listen EADDRINUSE: address already in use :::%d\n"+
			"    at Server.setupListenHandle [as _listen2] (node:net:1908:16) {\n  code: 'EADDRINUSE',\n  errno: -98,\n"+
			"  syscall: 'listen',\n  address: '::',\n  port: %d\n}", Port, Port)
		return 1
	}
	source, err := nodeReadVirtual(p, script)
	if err != nil {
		p.Errorf("%s", err)
		return 1
	}
	return a.nodeEval(p, source, false)
}
