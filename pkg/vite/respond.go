package vite

import (
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// The request handling below follows the order and the query string tests of
// Vite 6.2.2's own middlewares, and was checked against that release. Which
// queries reach past the allow list falls out of how Vite strips trailing
// separators: it tests "?raw??" before the last "?" has gone, and loads the
// module after.
var (
	rawQuery       = regexp.MustCompile(`(\?|&)raw(?:&|$)`)
	urlQuery       = regexp.MustCompile(`(\?|&)url(?:&|$)`)
	importQuery    = regexp.MustCompile(`(\?|&)import=?(?:&|$)`)
	inlineQuery    = regexp.MustCompile(`[?&]inline\b`)
	timestampQuery = regexp.MustCompile(`\bt=\d{13}&?\b`)
	svgFile        = regexp.MustCompile(`\.svg(?:$|\?)`)
	jsSource       = regexp.MustCompile(`\.(?:[jt]sx?|m[jt]s|vue|marko|svelte|astro|imba|mdx)(?:$|\?)`)
	cssSource      = regexp.MustCompile(`\.(css|less|sass|scss|styl|stylus|pcss|postcss|sss)(?:$|\?)`)
	localOrigin    = regexp.MustCompile(`^https?://(?:(?:[^:]+\.)?localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$`)
	hostPort       = regexp.MustCompile(`:\d+$`)
)

const (
	fsPrefix = "/@fs/"
	idPrefix = "/@id/"
	// inlineLimit is assetsInlineLimit's default.
	inlineLimit = 4096
)

// errno is how node names a failed read, or "" for none.
type errno string

const (
	enoent errno = "ENOENT"
	eacces errno = "EACCES"
	eisdir errno = "EISDIR"
)

// Respond answers r as vite's dev server.
func (a *App) Respond(r *http.Request, _ []byte, run webapp.Runner) webapp.Response {
	resp := a.respond(r, run)
	if origin := r.Header.Get("Origin"); localOrigin.MatchString(origin) {
		resp.Header["Access-Control-Allow-Origin"] = []string{origin}
	}
	return resp
}

func (a *App) respond(r *http.Request, run webapp.Runner) webapp.Response {
	if r.Method == http.MethodOptions {
		resp := reply(http.StatusNoContent, "")
		resp.Header["Vary"] = []string{"Origin, Access-Control-Request-Headers"}
		resp.Header["Access-Control-Allow-Methods"] = []string{"GET,HEAD,PUT,PATCH,POST,DELETE"}
		if h := r.Header.Get("Access-Control-Request-Headers"); h != "" {
			resp.Header["Access-Control-Allow-Headers"] = []string{h}
		}
		return resp
	}
	if !hostAllowed(r.Host) {
		host := "undefined"
		if r.Host != "" {
			host = jsString(hostPort.ReplaceAllString(r.Host, ""))
		}
		resp := chunked(http.StatusForbidden, "Blocked request. This host ("+host+") is not allowed.\n"+
			"To allow this host, add "+host+" to `server.allowedHosts` in vite.config.js.")
		resp.Header["Content-Type"] = []string{"text/plain"}
		return resp
	}

	target := r.RequestURI
	if !strings.HasPrefix(target, "/") {
		target = r.URL.RequestURI()
	}
	if p, _, _ := strings.Cut(target, "?"); p == "/__open-in-editor" {
		return reply(http.StatusInternalServerError, `launch-editor-middleware: required query param "file" is missing.`)
	}
	if r.Method == http.MethodGet && target != "/" && target != "/favicon.ico" {
		if resp, ok := a.transform(r, target, run); ok {
			return resp
		}
	}
	if resp, ok := a.static(r, target); ok {
		return resp
	}

	// The single-page app fallback.
	accept := r.Header.Get("Accept")
	wantsPage := accept == "" || strings.Contains(accept, "text/html") || strings.Contains(accept, "*/*")
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && target != "/favicon.ico" && wantsPage &&
		r.Header.Get("Sec-Fetch-Dest") != "script" {
		if data, code, _ := a.look(r, path.Join(a.Dir, "index.html")); code == "" {
			return a.send(r, "text/html", injectClient(string(data)), "")
		}
	}
	return reply(http.StatusNotFound, "")
}

// hostAllowed reports whether vite's DNS rebinding check passes host.
func hostAllowed(host string) bool {
	if rest, ok := strings.CutPrefix(host, "["); ok {
		rest, _, ok = strings.Cut(rest, "]")
		ip, err := netip.ParseAddr(rest)
		return ok && err == nil && ip.Is6()
	}
	name, _, _ := strings.Cut(host, ":")
	if ip, err := netip.ParseAddr(name); err == nil {
		return ip.Is4()
	}
	return name == "localhost" || strings.HasSuffix(name, ".localhost")
}

// cleanURL drops url's query and fragment.
func cleanURL(url string) string {
	if i := strings.IndexAny(url, "?#"); i >= 0 {
		return url[:i]
	}
	return url
}

// stripSeparator drops one trailing "?" or "&".
func stripSeparator(url string) string {
	if strings.HasSuffix(url, "?") || strings.HasSuffix(url, "&") {
		return url[:len(url)-1]
	}
	return url
}

// stripTimestamp drops the first t= cache-busting parameter.
func stripTimestamp(url string) string {
	if loc := timestampQuery.FindStringIndex(url); loc != nil {
		url = url[:loc[0]] + url[loc[1]:]
	}
	return stripSeparator(url)
}

// stripImport drops the first import parameter.
func stripImport(url string) string {
	if m := importQuery.FindStringSubmatchIndex(url); m != nil {
		url = url[:m[3]] + url[m[1]:] // keeps the separator before it
	}
	return stripSeparator(url)
}

// fsPath is the file a URL path names: /@fs/ names one outright, and any
// other path is read as if it did too, as Vite's allow list check reads it.
func fsPath(p string) string {
	if rest, ok := strings.CutPrefix(p, fsPrefix); ok {
		p = rest
	}
	return path.Clean("/" + p)
}

// extname is node's path.extname: a name's leading dot starts no extension.
func extname(p string) string {
	base := path.Base(p)
	if i := strings.LastIndexByte(base, '.'); i > 0 {
		return base[i:]
	}
	return ""
}

func isJSRequest(url string) bool {
	p := cleanURL(url)
	return jsSource.MatchString(p) || extname(p) == "" && !strings.HasSuffix(p, "/")
}

// transform is vite's transform middleware: it answers a request for a
// module, reporting false for one it passes on.
func (a *App) transform(r *http.Request, target string, run webapp.Runner) (webapp.Response, bool) {
	url, ok := decodeURI(stripTimestamp(target))
	if !ok {
		return a.errorPage(&viteError{Message: "URI malformed", Stack: a.stack(stackURI)}), true
	}
	if strings.HasSuffix(cleanURL(url), ".map") {
		return webapp.Response{}, false
	}
	if p := cleanURL(url); (rawQuery.MatchString(url) || urlQuery.MatchString(url)) && !a.allowed(fsPath(p)) {
		if strings.HasPrefix(p, fsPrefix) {
			return webapp.Response{}, false // vite looks for a file by that whole name
		}
		return a.refuse(r, path.Clean(p), url)
	}
	if r.Header.Get("Sec-Fetch-Dest") != "script" && !isJSRequest(url) && !importQuery.MatchString(url) && !cssSource.MatchString(url) {
		return webapp.Response{}, false
	}
	url = stripTimestamp(stripImport(url))
	name := target // the source map's name for the module
	if resp, ok := a.virtual(r, name, url, run); ok {
		return resp, true
	}

	file, query := cleanURL(url), url[len(cleanURL(url)):]
	if strings.HasPrefix(file, "/node_modules/.vite/deps/") {
		return reply(http.StatusNotFound, ""), true // no such optimized dependency
	}
	if strings.HasPrefix(file, idPrefix) {
		return webapp.Response{}, false // a bare import that does not resolve
	}
	if strings.HasPrefix(file, fsPrefix) {
		file = fsPath(file)
	} else {
		file = path.Clean(file)
		if inRoot := path.Join(a.Dir, file); a.exists(r, inRoot) {
			file = inRoot
		}
	}
	id := file + query

	switch {
	case strings.HasSuffix(id, ".wasm?init"):
		src := "/@fs" + id
		if inlineQuery.MatchString(id) || svgFile.MatchString(id) {
			data, code := a.read(r, file, run)
			if code != "" {
				return a.errorPage(a.readError(code, file, stackAsset)), true
			}
			if inlineQuery.MatchString(id) || len(data) < inlineLimit {
				src = dataURL(file, data)
			}
		}
		return a.sendModule(r, name, "\nimport initWasm from \"/@id/__x00__vite/wasm-helper.js\"\n"+
			"export default opts => initWasm(opts, "+jsString(src)+")\n"), true
	case rawQuery.MatchString(id):
		data, code := a.read(r, file, run)
		if code != "" {
			return a.errorPage(a.readError(code, file, stackRaw)), true
		}
		return a.sendModule(r, name, "export default "+jsString(strings.ToValidUTF8(string(data), "\uFFFD"))), true
	case urlQuery.MatchString(id):
		src := "/@fs" + file
		if rel, ok := strings.CutPrefix(file, a.Dir+"/"); ok {
			src = "/" + rel
		}
		return a.sendModule(r, name, "export default "+jsString(src)), true
	case strings.Contains(r.Header.Get("Accept"), "text/html"), !a.allowed(file):
		return webapp.Response{}, false
	case file == a.Dir:
		e := a.readError(eisdir, file, stackFile)
		e.Message += " " + file
		return a.errorPage(e), true
	default:
		data, code, _ := a.look(r, file)
		if code != "" || !jsSource.MatchString(file) {
			return webapp.Response{}, false
		}
		if strings.HasSuffix(file, ".vue") {
			if file != path.Join(a.Dir, "src", "App.vue") {
				return webapp.Response{}, false
			}
			return a.sendApp(r, string(data)), true
		}
		return a.sendModule(r, name, a.rewriteImports(string(data), strings.TrimPrefix(file, a.Dir))), true
	}
}

// refuse is vite's answer for file, which its allow list denies: a refusal
// naming url, or false, for the next middleware to answer, if the file
// cannot be read either.
func (a *App) refuse(r *http.Request, file, url string) (webapp.Response, bool) {
	if _, code, known := a.look(r, file); known && code != "" && code != eisdir {
		return webapp.Response{}, false
	}
	msg := html.EscapeString("The request url \"" + url + "\" is outside of Vite serving allow list.\n\n- " + a.Dir +
		"\n\nRefer to docs https://vite.dev/config/server-options.html#server-fs-allow for configurations and more details.")
	return chunked(http.StatusForbidden, "\n    <body>\n      <h1>403 Restricted</h1>\n      <p>"+
		strings.NewReplacer("&#34;", "&quot;", "\n", "<br/>").Replace(msg)+"</p>\n"+
		"      <style>\n        body {\n          padding: 1em 2em;\n        }\n      </style>\n    </body>\n  "), true
}

// allowed reports whether vite may serve file: one in the project that is
// not on server.fs.deny's default list.
func (a *App) allowed(file string) bool {
	base := path.Base(file)
	return webapp.Within(file, a.Dir) && base != ".env" && !strings.HasPrefix(base, ".env.") &&
		!strings.HasSuffix(base, ".crt") && !strings.HasSuffix(base, ".pem") && !strings.Contains(file+"/", "/.git/")
}

// static serves target's file as it is, reporting false if there is none.
func (a *App) static(r *http.Request, target string) (webapp.Response, bool) {
	p, _, _ := strings.Cut(target, "?")
	p, ok := decodeURI(p)
	if !ok || strings.HasPrefix(p, "//") || strings.ContainsRune(p, 0) {
		return webapp.Response{}, false
	}
	file := fsPath(p)
	if !strings.HasPrefix(p, fsPrefix) {
		if strings.HasSuffix(p, "/") || extname(p) == ".html" || strings.HasPrefix(p, idPrefix) ||
			p == "/@vite/client" || p == "/@vite/env" {
			return webapp.Response{}, false
		}
		file = path.Join(a.Dir, path.Clean(p))
	}
	if !a.allowed(file) {
		return a.refuse(r, file, file)
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead || strings.HasSuffix(p, "/") {
		return webapp.Response{}, false
	}
	data, code, _ := a.look(r, file)
	if code != "" {
		return webapp.Response{}, false
	}
	size := strconv.Itoa(len(data))
	etag := `W/"` + size + "-" + strconv.FormatInt(a.installed.UnixMilli(), 10) + `"`
	if r.Header.Get("If-None-Match") == etag {
		return reply(http.StatusNotModified, ""), true
	}
	resp := reply(http.StatusOK, string(data))
	resp.Header["Content-Length"] = []string{size}
	resp.Header["Content-Type"] = []string{contentType(file)}
	resp.Header["Last-Modified"] = []string{a.installed.UTC().Format(http.TimeFormat)}
	resp.Header["ETag"] = []string{etag}
	resp.Header["Cache-Control"] = []string{"no-cache"}
	return resp, true
}

// contentType is the type vite's static file server gives name, which is
// empty for an extension it does not know.
func contentType(name string) string {
	switch ext := extname(name); ext {
	case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx":
		return "text/javascript"
	case ".html":
		return "text/html;charset=utf-8"
	default:
		return mimeTypes[ext]
	}
}

var mimeTypes = map[string]string{
	".css": "text/css", ".csv": "text/csv", ".gif": "image/gif", ".gz": "application/gzip", ".html": "text/html",
	".ico": "image/x-icon", ".jpg": "image/jpeg", ".js": "text/javascript", ".json": "application/json", ".log": "text/plain",
	".map": "application/json", ".md": "text/markdown", ".mjs": "text/javascript", ".pdf": "application/pdf",
	".png": "image/png", ".sh": "application/x-sh", ".sql": "application/x-sql", ".svg": "image/svg+xml",
	".txt": "text/plain", ".wasm": "application/wasm", ".xml": "text/xml", ".yaml": "text/yaml", ".yml": "text/yaml",
	".conf": "text/plain", ".ini": "text/plain", ".zip": "application/zip",
}

// look reads file without a trace in the visitor's session, as vite's own
// checks do. known is false if there is nothing to read files through.
func (a *App) look(r *http.Request, file string) (data []byte, code errno, known bool) {
	file = a.procSelf(file)
	content, err, ok := webapp.ReadFile(r, a.Account.Name, file)
	if ok && (a.seeded || !webapp.Within(file, a.roots()...)) {
		switch {
		case err == nil:
			return content, "", true
		case errors.Is(err, vfs.ErrIsDir):
			return nil, eisdir, true
		case errors.Is(err, vfs.ErrPerm):
			return nil, eacces, true
		default:
			return nil, enoent, true
		}
	}
	if !webapp.Within(file, a.roots()...) {
		return nil, enoent, false
	}
	data, code, _ = a.own(file)
	return data, code, true
}

// exists reports whether file, in the project, is there.
func (a *App) exists(r *http.Request, file string) bool {
	_, code, _ := a.look(r, file)
	return code != enoent
}

// read reads file for a request that got past the allow list, through the
// persona's shell so that the visitor's session shows it.
func (a *App) read(r *http.Request, file string, run webapp.Runner) ([]byte, errno) {
	if strings.ContainsRune(file, 0) {
		return nil, enoent
	}
	file = a.procSelf(file)
	if !a.seeded && webapp.Within(file, a.roots()...) {
		// No persona holds the project or /proc entry, so they are served from
		// memory; a link out of them, such as /proc/PID/exe, is read below.
		data, code, resolved := a.own(file)
		if file = resolved; webapp.Within(file, a.roots()...) {
			webapp.RecordSubmission(r, run, "vite-fs", a.Account.Name, "cat -- "+shellQuote(file))
			return data, code
		}
	}
	if run == nil {
		data, code, _ := a.look(r, file)
		return data, code
	}
	res := webapp.RunResult(r, run, "vite-fs", a.Account.Name, "cat -- "+shellQuote(file))
	switch {
	case strings.Contains(res.Stderr, "Permission denied"):
		return nil, eacces
	case strings.Contains(res.Stderr, "s a directory"): // "Is a", or "is a" on BusyBox
		return nil, eisdir
	case res.ExitCode != 0 || res.Stderr != "":
		return nil, enoent
	default:
		return []byte(res.Stdout), ""
	}
}

// own reads file from the project and /proc entry as New's Install describes
// them, resolving links in its path.
func (a *App) own(file string) (data []byte, code errno, resolved string) {
	tree := webapp.OwnTree(func(nodes map[string]*vfs.Node) { a.seed(nodes, a.installed) })
	resolved = tree.Resolve(file)
	if text, ok := tree.Text(resolved); ok {
		return []byte(text), "", resolved
	}
	if n := tree.Nodes[resolved]; n != nil && n.Mode.IsDir() {
		return nil, eisdir, resolved
	}
	return nil, enoent, resolved
}

// roots are the trees the dev server itself accounts for.
func (a *App) roots() []string { return []string{a.Dir, "/proc/" + strconv.Itoa(a.PID)} }

// procSelf resolves /proc/self, which to node is its own process, not the
// developer's shell.
func (a *App) procSelf(file string) string {
	if file == "/proc/self" || strings.HasPrefix(file, "/proc/self/") {
		return "/proc/" + strconv.Itoa(a.PID) + strings.TrimPrefix(file, "/proc/self")
	}
	return file
}

// send answers with a page or module vite generated. sourceMap, if any, is
// appended to content but not counted in its ETag.
func (a *App) send(r *http.Request, contentType, content, sourceMap string) webapp.Response {
	tag := etag(content)
	if r.Header.Get("If-None-Match") == tag {
		return reply(http.StatusNotModified, "")
	}
	resp := reply(http.StatusOK, content+sourceMap)
	resp.Header["Content-Type"] = []string{contentType}
	resp.Header["Cache-Control"] = []string{"no-cache"}
	resp.Header["Etag"] = []string{tag}
	return resp
}

// reply is a response with the headers every one of vite's has.
func reply(status int, body string) webapp.Response {
	h := http.Header{
		"Vary":         {"Origin"},
		"Connection":   {"keep-alive"},
		"Keep-Alive":   {"timeout=5"},
		"Content-Type": nil, // suppress net/http's content sniffing
	}
	if status != http.StatusNotModified {
		h["Content-Length"] = []string{strconv.Itoa(len(body))}
	}
	return webapp.Response{Status: status, Header: h, Body: []byte(body)}
}

// chunked is a reply written without first giving its length.
func chunked(status int, body string) webapp.Response {
	resp := reply(status, body)
	delete(resp.Header, "Content-Length")
	resp.Header["Transfer-Encoding"] = []string{"chunked"}
	return resp
}

// decodeURI is JavaScript's decodeURI, which leaves escaped the characters
// that delimit a URI, such as %3B. It reports false where that throws.
func decodeURI(s string) (string, bool) {
	var b strings.Builder
	octet := func(i int) (byte, bool) {
		if i+3 > len(s) || s[i] != '%' {
			return 0, false
		}
		n, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		return byte(n), err == nil
	}
	for i := 0; i < len(s); {
		if s[i] != '%' {
			b.WriteByte(s[i])
			i++
			continue
		}
		c, ok := octet(i)
		if !ok {
			return "", false
		}
		if c < utf8.RuneSelf {
			if strings.IndexByte(";/?:@&=+$,#", c) >= 0 {
				b.WriteString(s[i : i+3])
			} else {
				b.WriteByte(c)
			}
			i += 3
			continue
		}
		enc := []byte{c}
		for i += 3; !utf8.FullRune(enc); i += 3 {
			if c, ok = octet(i); !ok {
				return "", false
			}
			enc = append(enc, c)
		}
		if ch, n := utf8.DecodeRune(enc); ch == utf8.RuneError && n == 1 {
			return "", false
		}
		b.Write(enc)
	}
	return b.String(), true
}

// readError is node's error for a read of file that failed with code.
func (a *App) readError(code errno, file string, where stackKind) *viteError {
	e := &viteError{}
	switch {
	case strings.ContainsRune(file, 0):
		e.Message = "The argument 'path' must be a string, Uint8Array, or URL without null bytes. Received '" +
			strings.ReplaceAll(file, "\x00", `\x00`) + "'"
		e.Stack = a.stack(stackNull)
	case code == eisdir:
		e.Message = "EISDIR: illegal operation on a directory, read"
		e.Stack = a.stack(where + stackDir)
	case code == eacces:
		e.Message = fmt.Sprintf("EACCES: permission denied, open '%s'", file)
		e.Stack = a.stack(where)
	default:
		e.Message = fmt.Sprintf("ENOENT: no such file or directory, open '%s'", file)
		e.Stack = a.stack(where)
	}
	return e
}
