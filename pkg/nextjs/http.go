package nextjs

import (
	"html"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Header values next start sends.
const (
	vary          = "RSC, Next-Router-State-Tree, Next-Router-Prefetch, Next-Router-Segment-Prefetch, Accept-Encoding"
	noStore       = "private, no-cache, no-store, max-age=0, must-revalidate"
	prerendered   = "s-maxage=31536000"
	immutable     = "public, max-age=31536000, immutable"
	errorDigestID = "2971658870"
)

// Respond answers r as next start would. React Server Function calls (a POST
// with a Next-Action header) are the React2Shell entry point: the command an
// exploit's JavaScript would start through child_process is read out as
// text, never evaluated, and run through run as the account node runs as.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if r.Method == http.MethodPost {
		if g, ok := a.grafted(r.URL.RequestURI()); ok {
			return a.serveGraft(r, g, body, run)
		}
		if r.Header.Get("Next-Action") != "" {
			return a.action(r, body, run)
		}
	}
	p := path.Clean("/" + r.URL.Path)
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case a.CloudMetadata && r.Method == http.MethodGet && isMetadataUpgrade(r, p):
		return a.metadataFixture(r, p, run)
	case get && isPortalFlight(r, p):
		return a.portalFlight(r, p)
	case get && strings.HasPrefix(p, "/_next/static/"):
		return a.static(p)
	case get && p == "/favicon.ico":
		return a.file("image/x-icon", favicon, "public, max-age=0")
	case get && (p == "/" || p == "/login"):
		if r.Header.Get("Rsc") == "1" {
			return a.page(http.StatusOK, "text/x-component", a.flight(p))
		}
		return a.page(http.StatusOK, "text/html; charset=utf-8", a.html(p))
	case get && p == "/register":
		var resp webapp.Response
		if r.Header.Get("Rsc") == "1" {
			resp = a.page(http.StatusOK, "text/x-component", a.registerFlight())
		} else {
			resp = a.page(http.StatusOK, "text/html; charset=utf-8", a.registerHTML())
		}
		resp.Header["Cache-Control"] = []string{noStore}
		delete(resp.Header, "x-nextjs-cache")
		delete(resp.Header, "x-nextjs-prerender")
		delete(resp.Header, "ETag")
		return resp
	case r.Method == http.MethodPost && p == "/register":
		return a.dokployAuth(r, p, body, run)
	case p == "/api/auth" || strings.HasPrefix(p, "/api/auth/"):
		return a.dokployAuth(r, p, body, run)
	case p == "/api/trpc":
		return trpcNotFound()
	case strings.HasPrefix(p, "/api/trpc/"):
		return a.dokployTRPC(r, p, body, run)
	case isDokployREST(p):
		return a.dokployREST(r, p, body, run)
	case p == "/" || p == "/login" || p == "/register" || p == "/favicon.ico":
		// Only the prerendered routes refuse other methods. Advertising
		// GET for paths that do not exist would mark this as a decoy.
		return webapp.Response{Status: http.StatusMethodNotAllowed, Header: header("text/plain; charset=utf-8", noStore, "GET, HEAD")}
	default:
		// next start renders its not-found page whatever the method, so a
		// POST to /_next/mcp or /xmlrpc.php meets the same 404 as a GET.
		resp := a.page(http.StatusNotFound, "text/html; charset=utf-8", a.notFound())
		resp.Header["Cache-Control"] = []string{noStore}
		delete(resp.Header, "x-nextjs-cache")
		delete(resp.Header, "x-nextjs-prerender")
		delete(resp.Header, "ETag")
		return resp
	}
}

// HandlesExploit reports whether r is part of the stateful React Server
// Function attack surface: either a Next-Action call or a POST to a handler a
// previous action grafted onto Node's HTTP server. It lets a front door expose
// this exploit flow without claiming every ordinary route is a Next.js page.
func (a *App) HandlesExploit(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	if r.Header.Get("Next-Action") != "" {
		return true
	}
	_, ok := a.grafted(r.URL.RequestURI())
	return ok
}

// action answers a server function call. Recognized literal commands run
// in the persona; unresolved expressions are audit evidence. When the payload reports its result through a
// NEXT_REDIRECT digest, as React2Shell scanners do to confirm the bug, the
// answer carries it the same way, as a redirect. Recognized output digests
// carry the simulated result; other errors use an opaque digest. A payload that grafts a handler
// onto node's HTTP server leaves it in place for later requests.
func (a *App) action(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	src := actionSource(body)
	if len(src) >= webapp.MinScriptBytes && webapp.LooksLikeJS([]byte(src)) {
		webapp.RecordScript(r, "nextjs-action.js", []byte(src))
	}
	target := graftTarget(src)
	var observation string
	if target != "" {
		observation = "HTTP handler installation attempt observed. JavaScript was not evaluated."
	}
	var digest, output string
	var redirected, reported bool
	a.evaluate(r, run, "nextjs-action", src, observation, func(ev *evaluation) {
		digest, redirected = ev.redirectDigest()
		if !redirected {
			output, reported = ev.outputDigest()
		}
	})
	a.graft(src, target)
	h := header("text/x-component", noStore, "")
	if redirected {
		redirect := actionRedirect(digest)
		if redirect == "" {
			return actionError(h, a.buildID(), errorDigestID)
		}
		h["x-action-redirect"] = []string{redirect} // lower case, as Next.js sends it
		return webapp.Response{
			Status: http.StatusSeeOther, Header: h,
			Body: []byte(`0:{"a":"$@1","f":"","b":"` + a.buildID() + `"}` + "\n" + `1:E{"digest":` + jsonString(digest) + "}\n"),
		}
	}
	if !reported {
		output = errorDigestID
	}
	return actionError(h, a.buildID(), output)
}

func actionError(h http.Header, id, digest string) webapp.Response {
	return webapp.Response{
		Status: http.StatusInternalServerError, Header: h,
		Body: []byte(`0:{"a":"$@1","f":"","b":"` + id + `"}` + "\n" + `1:E{"digest":` + jsonString(digest) + "}\n"),
	}
}

// actionRedirect validates the digest before emitting an HTTP header.
// Split from both ends since the URL can itself contain semicolons.
func actionRedirect(raw string) string {
	rest, ok := strings.CutPrefix(raw, "NEXT_REDIRECT;")
	if !ok || !strings.HasSuffix(rest, ";") {
		return ""
	}
	kind, tail, ok := strings.Cut(strings.TrimSuffix(rest, ";"), ";")
	if !ok || (kind != "push" && kind != "replace") {
		return ""
	}
	target, status, ok := strings.CutLast(tail, ";")
	if !ok {
		return ""
	}
	if status != "303" && status != "307" && status != "308" {
		return ""
	}
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") ||
		strings.ContainsAny(target, "\\") || strings.IndexFunc(target, func(r rune) bool { return r < ' ' || r == 127 }) >= 0 {
		return ""
	}
	encoded := encodeRedirectURI(target)
	if _, err := url.ParseRequestURI(encoded); err != nil {
		return ""
	}
	return encoded + ";" + kind
}

// encodeRedirectURI percent-encodes characters that Next.js's encodeURI
// escapes in x-action-redirect headers (such as spaces from unencoded command
// output) while leaving URI syntax and existing %XX escapes intact.
func encodeRedirectURI(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		switch {
		case c == ' ', c == '"', c == '<', c == '>', c == '`', c == '{', c == '}', c == '^', c == '|', c >= 0x80:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0x0f])
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// runCalls runs the commands as node's account, as one command line so the
// request is one session, and returns each one's output. With no commands
// the request is still recorded.
func (a *App) runCalls(r *http.Request, run webapp.Runner, method string, calls []nodeCall, observation string) []string {
	outs, _ := a.runCallsResult(r, run, method, calls, observation)
	return outs
}

func (a *App) runCallsResult(r *http.Request, run webapp.Runner, method string, calls []nodeCall, observation string) ([]string, webapp.Result) {
	outs := make([]string, len(calls))
	var cmds []string
	var positions []int
	var evidence []string
	if observation != "" {
		evidence = append(evidence, observation)
	}
	for i, c := range calls {
		if c.dynamic {
			evidence = append(evidence, c.source)
			continue
		}
		cmds = append(cmds, c.cmd)
		positions = append(positions, i)
	}
	marker := "__next_" + a.hash("marker")[:12]
	res := webapp.RunObserved(r, run, method, a.Account.Name, script(cmds, marker, a.Init == webapp.WindowsService), strings.Join(evidence, "\n"))
	if len(cmds) == 0 {
		return outs, res
	}
	for i, out := range splitOutput(res.Stdout, marker, len(cmds)) {
		outs[positions[i]] = out
	}
	return outs, res
}

// header returns the headers next start sends with every response.
func header(contentType, cacheControl, allow string) http.Header {
	h := http.Header{
		"Vary":          {vary},
		"Cache-Control": {cacheControl},
		"X-Powered-By":  {"Next.js"},
		"Content-Type":  {contentType},
		"Connection":    {"keep-alive"},
		"Keep-Alive":    {"timeout=5"},
	}
	if allow != "" {
		h["Allow"] = []string{allow}
	}
	return h
}

// page wraps a prerendered route.
func (a *App) page(status int, contentType, body string) webapp.Response {
	h := header(contentType, prerendered, "")
	h["x-nextjs-cache"] = []string{"HIT"}
	h["x-nextjs-prerender"] = []string{"1"}
	h["x-nextjs-stale-time"] = []string{"4294967294"}
	h["ETag"] = []string{`"` + a.hash(body)[:13] + `"`}
	h["Content-Length"] = []string{strconv.Itoa(len(body))}
	return webapp.Response{Status: status, Header: h, Body: []byte(body)}
}

// file serves a static asset as next start's send module does.
func (a *App) file(contentType, body, cacheControl string) webapp.Response {
	built := a.Started.Add(-3 * time.Minute)
	return webapp.Response{Status: http.StatusOK, Body: []byte(body), Header: http.Header{
		"Cache-Control":  {cacheControl},
		"Accept-Ranges":  {"bytes"},
		"Last-Modified":  {built.UTC().Format(http.TimeFormat)},
		"ETag":           {`W/"` + strconv.FormatInt(int64(len(body)), 16) + "-" + strconv.FormatInt(built.UnixMilli(), 16) + `"`},
		"Content-Type":   {contentType},
		"Content-Length": {strconv.Itoa(len(body))},
		"Connection":     {"keep-alive"},
		"Keep-Alive":     {"timeout=5"},
	}}
}

// static serves the build's chunks, CSS, and manifests.
func (a *App) static(p string) webapp.Response {
	name := strings.TrimPrefix(p, "/_next/static/")
	for _, c := range chunks {
		if name == "chunks/"+a.chunk(c.name) {
			return a.file("application/javascript; charset=UTF-8", c.body, immutable)
		}
	}
	switch name {
	case "chunks/polyfills-42372ed130431b0a.js": // the same in every build
		return a.file("application/javascript; charset=UTF-8", "!function(){var t=\"undefined\"!=typeof globalThis?globalThis:self}();\n", immutable)
	case "css/" + a.hash("css")[:16] + ".css":
		return a.file("text/css; charset=UTF-8", css, immutable)
	case a.buildID() + "/_buildManifest.js":
		return a.file("application/javascript; charset=UTF-8",
			`self.__BUILD_MANIFEST={__rewrites:{afterFiles:[],beforeFiles:[],fallback:[]},sortedPages:["/_app","/_error"]},`+
				`self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();`+"\n", immutable)
	case a.buildID() + "/_ssgManifest.js":
		return a.file("application/javascript; charset=UTF-8",
			`self.__SSG_MANIFEST=new Set([]);self.__SSG_MANIFEST_CB&&self.__SSG_MANIFEST_CB()`+"\n", immutable)
	default:
	}
	resp := a.page(http.StatusNotFound, "text/html; charset=utf-8", a.notFound())
	resp.Header["Cache-Control"] = []string{noStore}
	return resp
}

// chunks are the client bundles the pages reference. Their bodies are
// stand-ins of the right shape.
var chunks = []struct{ name, body string }{
	{"webpack", `(()=>{"use strict";var e={},r={};function t(o){var n=r[o];if(void 0!==n)return n.exports;` +
		`var a=r[o]={exports:{}};return e[o](a,a.exports,t),a.exports}t.m=e,t.p="/_next/"})();` + "\n"},
	{"4bd1b696", `"use strict";(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[223],{4924:(e,t,n)=>{e.exports=n(9071)}}]);` + "\n"},
	{"main-app", `(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[358],{5871:(e,t,n)=>{Promise.resolve().then(n.bind(n,1959))}},` +
		`e=>{var t=t=>e(e.s=t);e.O(0,[441,684],()=>t(5871)),_N_E=e.O()}]);` + "\n"},
	{"app/page", `(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[974],` +
		`{1204:(e,t,n)=>{"use strict";n.r(t),n.d(t,{default:()=>s})}}]);` + "\n"},
}

const css = `:root{--background:#fff;--foreground:#171717}*{box-sizing:border-box;padding:0;margin:0}` +
	`html,body{max-width:100vw;overflow-x:hidden}body{color:var(--foreground);background:var(--background);` +
	`font-family:Arial,Helvetica,sans-serif}.page{display:grid;min-height:100svh;place-items:center;padding:64px}` +
	`form{display:flex;flex-direction:column;gap:12px;width:320px}input,button{padding:10px;border-radius:6px;border:1px solid #ccc}` +
	`button{background:#171717;color:#fff;border:0}` + "\n"

const favicon = "\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00\x20\x00\x68\x04\x00\x00\x16\x00\x00\x00"

// scripts returns the script tags every page loads.
func (a *App) scripts() string {
	var b strings.Builder
	b.WriteString(`<link rel="preload" as="script" fetchPriority="low" href="/_next/static/chunks/` + a.chunk("webpack") + `"/>`)
	for _, c := range chunks[1:] {
		b.WriteString(`<script src="/_next/static/chunks/` + a.chunk(c.name) + `" async=""></script>`)
	}
	return b.String()
}

// html renders a prerendered route of the application: a sign-in page.
func (a *App) html(route string) string {
	title := html.EscapeString(a.Title)
	return `<!DOCTYPE html><html lang="en"><head><meta charSet="utf-8"/>` +
		`<meta name="viewport" content="width=device-width, initial-scale=1"/>` +
		`<link rel="stylesheet" href="/_next/static/css/` + a.hash("css")[:16] + `.css" data-precedence="next"/>` +
		a.scripts() + `<title>` + title + `</title><meta name="description" content="Sign in to ` + title + `"/>` +
		`<link rel="icon" href="/favicon.ico" type="image/x-icon" sizes="16x16"/>` +
		`<script src="/_next/static/chunks/polyfills-42372ed130431b0a.js" noModule=""></script></head>` +
		`<body><div hidden=""><!--$--><!--/$--></div><main class="page"><form action="" encType="multipart/form-data" method="POST">` +
		`<input type="hidden" name="$ACTION_ID_` + a.hash("action")[:42] + `"/>` +
		`<h1>` + title + `</h1><input name="email" type="email" placeholder="Email" required=""/>` +
		`<input name="password" type="password" placeholder="Password" required=""/><button type="submit">Sign in</button></form></main>` +
		`<script src="/_next/static/chunks/` + a.chunk("webpack") + `" id="_R_" async=""></script>` +
		`<script>(self.__next_f=self.__next_f||[]).push([0])</script>` +
		`<script>self.__next_f.push([1,` + jsonString(a.flight(route)) + `])</script></body></html>`
}

// flight renders a route's React Server Components payload.
func (a *App) flight(route string) string {
	return a.flightBody(route, "{}")
}

func (a *App) flightBody(route, bodyProps string) string {
	return `1:"$Sreact.fragment"` + "\n" +
		`2:I[7555,[],""]` + "\n" + `3:I[1295,[],""]` + "\n" +
		`0:{"P":null,"b":"` + a.buildID() + `","p":"","c":["",` + jsonString(strings.TrimPrefix(route, "/")) + `],` +
		`"i":false,"f":[[["",{"children":["__PAGE__",{}]},"$undefined","$undefined",true],` +
		`["",["$","$1","c",{"children":[null,["$","html",null,{"lang":"en","children":["$","body",null,` + bodyProps + `]}]]}],` +
		`{},null,false],null]],"m":"$undefined","G":["$5",[]],"s":false,"S":true}` + "\n"
}

// notFound renders the built-in not-found page.
func (a *App) notFound() string {
	return `<!DOCTYPE html><html lang="en"><head><meta charSet="utf-8"/>` +
		`<meta name="viewport" content="width=device-width, initial-scale=1"/>` + a.scripts() +
		`<meta name="robots" content="noindex"/><title>404: This page could not be found.</title>` +
		`<title>` + html.EscapeString(a.Title) + `</title></head><body><div hidden=""><!--$--><!--/$--></div>` +
		`<div style="font-family:system-ui,&quot;Segoe UI&quot;,Roboto,Helvetica,Arial,sans-serif,` +
		`&quot;Apple Color Emoji&quot;,&quot;Segoe UI Emoji&quot;;` +
		`height:100vh;text-align:center;display:flex;flex-direction:column;align-items:center;justify-content:center">` +
		`<div><style>body{color:#000;background:#fff;margin:0}.next-error-h1{border-right:1px solid rgba(0,0,0,.3)}` +
		`@media (prefers-color-scheme:dark){body{color:#fff;background:#000}.next-error-h1{border-right:1px solid rgba(255,255,255,.3)}}</style>` +
		`<h1 class="next-error-h1" style="display:inline-block;margin:0 20px 0 0;padding:0 23px 0 0;` +
		`font-size:24px;font-weight:500;vertical-align:top;line-height:49px">404</h1>` +
		`<div style="display:inline-block"><h2 style="font-size:14px;font-weight:400;line-height:49px;margin:0">` +
		`This page could not be found.</h2></div></div></div>` +
		`<script src="/_next/static/chunks/` + a.chunk("webpack") + `" id="_R_" async=""></script></body></html>`
}
