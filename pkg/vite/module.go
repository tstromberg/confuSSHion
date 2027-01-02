package vite

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // vite's ETags are SHA-1
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// The modules directory holds what Vite 6.2.2 and @vitejs/plugin-vue 5.2.1,
// which are under the MIT license, serve for these module ids. Names in
// double braces are filled in per project.
var (
	//go:embed modules/client.js
	clientJS string
	//go:embed modules/env.js
	envJS string
	//go:embed modules/wasm-helper.js
	wasmHelperJS string
	//go:embed modules/export-helper.js
	exportHelperJS string
	//go:embed modules/App.vue.js
	appJS string
)

// browserExternal names the modules that stand in for Node built-ins in the
// client bundle.
const browserExternal = "__vite-browser-external:"

// virtual answers a request for a module that is not a file.
func (a *App) virtual(r *http.Request, name, url string, run webapp.Runner) (webapp.Response, bool) {
	id, isID := strings.CutPrefix(url, idPrefix)
	switch {
	case cleanURL(url) == "/@vite/client":
		token := base64.RawURLEncoding.EncodeToString([]byte(a.hash("ws" + a.Started.String())[:9]))
		return a.sendModule(r, name, strings.Replace(clientJS, "{{token}}", token, 1)), true
	case cleanURL(url) == "/@vite/env", cleanURL(url) == "/node_modules/vite/dist/client/env.mjs":
		return a.sendModule(r, name, envJS), true
	case id == "__x00__vite/wasm-helper.js":
		return a.sendModule(r, name, wasmHelperJS), true
	case id == "__x00__plugin-vue:export-helper":
		return a.sendModule(r, name, exportHelperJS), true
	case isID && strings.HasPrefix(id, browserExternal):
		return a.external(r, name, id, run), true
	case isID && slices.Contains(nodeBuiltins, strings.TrimPrefix(id, "node:")):
		return a.external(r, name, browserExternal+id, run), true
	default:
		return webapp.Response{}, false
	}
}

// nodeBuiltins are the Node modules an import by bare name may resolve to.
var nodeBuiltins = []string{
	"assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants", "crypto", "dgram", "dns",
	"domain", "events", "fs", "fs/promises", "http", "http2", "https", "inspector", "module", "net", "os", "path",
	"perf_hooks", "process", "punycode", "querystring", "readline", "repl", "stream", "string_decoder", "sys",
	"timers", "tls", "tty", "url", "util", "v8", "vm", "worker_threads", "zlib",
}

// globCall matches the calls vite's import-glob plugin expands. A call run
// into the characters before it, such as an undecoded %3B, is not one.
var globCall = regexp.MustCompile(`\bimport\.meta\.glob(?:<\w+>)?\s*\(`)

// external returns the module vite generates for an externalized Node
// built-in. An id that breaks out of its template literal to call
// import.meta.glob has its glob options evaluated, and the error vite
// reports for an unknown option carries what they evaluate to.
func (a *App) external(r *http.Request, name, id string, run webapp.Runner) webapp.Response {
	mod := strings.TrimPrefix(id, browserExternal)
	code := "export default new Proxy({}, {\n  get(_, key) {\n    throw new Error(`Module \"" + mod +
		"\" has been externalized for browser compatibility. Cannot access \"" + mod +
		".${key}\" in client code.  See " +
		"https://vite.dev/guide/troubleshooting.html#module-externalized-for-browser-compatibility for more details.`)\n  }\n})"
	if !strings.Contains(mod, "import.meta.glob") {
		return a.sendModule(r, name, code)
	}
	if len(mod) >= webapp.MinScriptBytes {
		webapp.RecordScript(r, "vite-glob.js", []byte(mod))
	}
	call := globCall.FindStringIndex(code)
	options := -1
	if call != nil {
		options = strings.IndexByte(code[call[1]:], '{')
	}
	if options < 0 {
		webapp.RunObserved(r, run, "vite-glob", a.Account.Name, "", mod)
		return a.sendModule(r, name, code)
	}

	e := &viteError{Stack: a.stack(stackGlob), ID: id, Plugin: "vite:import-glob", PluginCode: code}
	e.at(code, call[1]+options)
	// vite runs as an ES module, so the options' code has neither require nor
	// process.mainModule, and one that throws is merely "not static".
	cmds := nextjs.ChildProcessCommands("`" + mod + "`")
	if strings.Contains(mod, "mainModule") || bareRequire.MatchString(mod) {
		webapp.RunObserved(r, run, "vite-glob", a.Account.Name, "", mod)
		e.Message = "Vite is unable to parse the glob options as the value is not static"
		e.Stack = strings.Replace(e.Stack, ":17072:13)", ":17062:11)", 1)
		return a.errorPage(e)
	}
	key := literalReturn(mod)
	if len(cmds) > 0 {
		key = webapp.RunObserved(r, run, "vite-glob", a.Account.Name, strings.Join(cmds, "\n"), mod).Stdout
	} else {
		webapp.RunObserved(r, run, "vite-glob", a.Account.Name, "", mod)
	}
	e.Message = `Unknown glob option "` + key + `"`
	return a.errorPage(e)
}

var (
	bareRequire = regexp.MustCompile(`(?:^|[^.\w$])require\(`)
	// returnConcat matches a function body returning concatenated string
	// literals, as in Function`return"V0"+"_HIT"`.
	returnConcat  = regexp.MustCompile(`return\s*((?:"[^"\\]*"|'[^'\\]*')(?:\s*\+\s*(?:"[^"\\]*"|'[^'\\]*'))*)`)
	stringLiteral = regexp.MustCompile(`"[^"\\]*"|'[^'\\]*'`)
)

// literalReturn returns the string the first such body returns, or what an
// object stringifies to when there is none.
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

// viteError is an error as vite's error middleware gives it to its overlay.
type viteError struct {
	Message    string    `json:"message"`
	Stack      string    `json:"stack"`
	ID         string    `json:"id,omitempty"`
	Frame      string    `json:"frame"`
	Plugin     string    `json:"plugin,omitempty"`
	PluginCode string    `json:"pluginCode,omitempty"`
	Loc        *errorLoc `json:"loc,omitempty"`
}

type errorLoc struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

// at points e at the byte offset pos of code, with the lines around it.
func (e *viteError) at(code string, pos int) {
	const around = 2
	line := strings.Count(code[:pos], "\n")
	column := len(utf16.Encode([]rune(code[strings.LastIndexByte(code[:pos], '\n')+1 : pos])))
	e.Loc = &errorLoc{File: e.ID, Line: line + 1, Column: column + 1}
	lines := strings.Split(code, "\n")
	var frame []string
	for i := max(line-around, 0); i <= min(line+around, len(lines)-1); i++ {
		frame = append(frame, fmt.Sprintf("%-3d|  %s", i+1, lines[i]))
		if i == line {
			frame = append(frame, "   |  "+strings.Repeat(" ", column)+"^")
		}
	}
	e.Frame = strings.Join(frame, "\n")
}

// stackKind is where in vite an error arose.
type stackKind int

const (
	stackRaw   stackKind = iota // loading a ?raw module
	stackAsset                  // loading an inlined asset
	stackFile                   // loading a source file
	stackGlob
	stackURI
	stackNull // a path no file can have
	// stackDir is added to a load that failed on reading a directory, which
	// opens without error.
	stackDir stackKind = 100
)

// stack returns the frames of an error from where, in Vite 6.2.2 on Node 22.
func (a *App) stack(where stackKind) string {
	const (
		load      = "async EnvironmentPluginContainer.load (@47621:22)"
		transform = "async loadAndTransform (@41254:22)"
		call      = "call (@22745:7)"
		next      = "next (@22689:5)"
	)
	frames := map[stackKind][]string{
		stackRaw:   {"async LoadPluginContext.load (@13528:11)", load, transform},
		stackAsset: {"async fileToDevUrl (@13596:21)", "async LoadPluginContext.load (@46603:19)", load, transform},
		stackFile:  {"async loadAndTransform (@41262:16)"},
		stackGlob: {
			"err$1 (@17053:17)", "parseGlobOptions (@17072:13)", "@17190:17", "async Promise.all (index 0)",
			"async parseImportGlob (@17218:11)", "async transformGlobImport (@17249:19)",
			"async TransformPluginContext.transform (@16997:22)", "async EnvironmentPluginContainer.transform (@47649:18)",
			"async loadAndTransform (@41320:27)",
		},
		stackURI: {
			"decodeURI (<anonymous>)", "viteTransformMiddleware (@42710:13)", call, next,
			"viteServePublicMiddleware (@41020:14)", call, next, "viteHMRPingMiddleware (@44208:7)", call, next,
		},
		stackNull: {
			"open (node:internal/fs/promises:638:10)", "Object.readFile (node:internal/fs/promises:1245:20)",
			"LoadPluginContext.load (@13528:21)", "EnvironmentPluginContainer.load (@47622:17)",
			"process.processTicksAndRejections (node:internal/process/task_queues:105:5)", transform,
		},
	}[where%stackDir]
	switch {
	case where >= stackDir:
		frames = append([]string{"async readFileHandle (node:internal/fs/promises:557:24)"}, frames...)
	case where < stackGlob:
		frames = append([]string{
			"async open (node:internal/fs/promises:641:25)", "async Object.readFile (node:internal/fs/promises:1245:14)",
		}, frames...)
	default: // raised in vite itself
	}
	return strings.ReplaceAll("    at "+strings.Join(frames, "\n    at "), "@",
		"file://"+a.Dir+"/node_modules/vite/dist/node/chunks/dep-B0fRCRkQ.js:")
}

// errorPage is vite's error middleware's answer.
func (a *App) errorPage(e *viteError) webapp.Response {
	const in = "        " // the page's indentation in vite's source
	return reply(http.StatusInternalServerError, "\n"+in+"<!DOCTYPE html>\n"+in+"<html lang=\"en\">\n"+in+"  <head>\n"+
		in+"    <meta charset=\"UTF-8\" />\n"+in+"    <title>Error</title>\n"+in+"    <script type=\"module\">\n"+
		in+"      const error = "+strings.ReplaceAll(jsString(e), "<", `\u003c`)+"\n"+
		in+"      try {\n"+in+"        const { ErrorOverlay } = await import(\"/@vite/client\")\n"+
		in+"        document.body.appendChild(new ErrorOverlay(error))\n"+in+"      } catch {\n"+
		in+"        const h = (tag, text) => {\n"+in+"          const el = document.createElement(tag)\n"+
		in+"          el.textContent = text\n"+in+"          return el\n"+in+"        }\n"+
		in+"        document.body.appendChild(h('h1', 'Internal Server Error'))\n"+
		in+"        document.body.appendChild(h('h2', error.message))\n"+
		in+"        document.body.appendChild(h('pre', error.stack))\n"+
		in+"        document.body.appendChild(h('p', '(Error overlay failed to load)'))\n"+
		in+"      }\n"+in+"    </script>\n"+in+"  </head>\n"+in+"  <body>\n"+in+"  </body>\n"+in+"</html>\n      ")
}

// sendModule answers with a JavaScript module and the map vite makes for one
// it has none for, under the request target's last element.
func (a *App) sendModule(r *http.Request, target, code string) webapp.Response {
	return a.send(r, "text/javascript", code, mapComment(struct {
		Version        int      `json:"version"`
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
		Names          []string `json:"names"`
		Mappings       string   `json:"mappings"`
	}{3, []string{path.Base(stripTimestamp(target))}, []string{code}, []string{}, identityMappings(code)}))
}

// mapComment is the comment that carries a module's source map.
func mapComment(sourceMap any) string {
	return "\n//# sourceMappingURL=data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(jsString(sourceMap)))
}

// identityMappings maps code to itself, as magic-string does with its hires
// option "boundary": a segment for each run of word characters and each
// other character.
func identityMappings(code string) string {
	var b strings.Builder
	var lines, lastColumn int // since and in the last segment
	for i, line := range strings.Split(code, "\n") {
		if i > 0 {
			b.WriteByte(';')
			lines++
		}
		generated, inWord := 0, false
		for column, c := range utf16.Encode([]rune(line)) {
			word := c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
			if word && inWord {
				continue
			}
			inWord = word
			if column > 0 {
				b.WriteByte(',')
			}
			b.WriteString(vlq(column-generated) + vlq(0) + vlq(lines) + vlq(column-lastColumn))
			generated, lastColumn, lines = column, column, 0
		}
	}
	return b.String()
}

// vlq encodes n as a source map's base64 VLQ.
func vlq(n int) string {
	const digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	u := uint(max(n, 0)) << 1
	if n < 0 {
		u = uint(-n)<<1 | 1
	}
	var b []byte
	for {
		d := u & 31
		if u >>= 5; u > 0 {
			d |= 32
		}
		b = append(b, digits[d])
		if u == 0 {
			return string(b)
		}
	}
}

// dataURL is a file inlined as vite inlines assets.
func dataURL(file string, data []byte) string {
	mime := mimeTypes[extname(file)]
	if mime == "" {
		mime = "application/octet-stream"
	}
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data)
}

var importFrom = regexp.MustCompile(`(?m)^(import\s[^'"\n]*)(?:'([^'\n]+)'|"([^"\n]+)")`)

// rewriteImports resolves the imports of the project's module at url, as
// vite does so that a browser can follow them.
func (a *App) rewriteImports(src, url string) string {
	return importFrom.ReplaceAllStringFunc(src, func(stmt string) string {
		m := importFrom.FindStringSubmatch(stmt)
		spec := m[2] + m[3]
		switch {
		case strings.HasPrefix(spec, "."):
			spec = path.Join(path.Dir(url), spec)
		case !strings.HasPrefix(spec, "/"):
			spec = "/node_modules/.vite/deps/" + strings.ReplaceAll(spec, "/", "_") + ".js?v=" + a.depHash(spec)
		default: // already a URL
		}
		return m[1] + `"` + spec + `"`
	})
}

// depHash is the version vite gives the optimized dependency spec.
func (a *App) depHash(spec string) string {
	if spec == "vue" {
		return a.hash("deps")[:8]
	}
	return a.hash("deps " + spec)[:8]
}

// sendApp answers with App.vue as @vitejs/plugin-vue compiles it. src is the
// component, for its source map.
func (a *App) sendApp(r *http.Request, src string) webapp.Response {
	code := strings.NewReplacer("{{dir}}", a.Dir, "{{title}}", a.Title, "{{deps}}", a.depHash("vue"),
		"{{apiToken}}", a.apiToken()).Replace(appJS)
	n := len(utf16.Encode([]rune(a.Title)))
	// Only the heading's segments depend on the title.
	heading := vlq(20) + vlq(0) + vlq(0) + vlq(n+9) + "," + vlq(12) + vlq(0) + vlq(0) + vlq(-n-5) + "," +
		vlq(n+2) + vlq(0) + vlq(0) + vlq(n) + ";" + vlq(4) + vlq(0) + vlq(1) + vlq(-n-4)
	return a.send(r, "text/javascript", code, mapComment(struct {
		Version        int      `json:"version"`
		Names          []string `json:"names"`
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
		Mappings       string   `json:"mappings"`
		IgnoreList     []int    `json:"ignoreList"`
	}{3, []string{}, []string{"App.vue"}, []string{src}, strings.Replace(appMappings, "{{heading}}", heading, 1), []int{}}))
}

// etag is the weak tag the etag package gives content.
func etag(content string) string {
	sum := sha1.Sum([]byte(content)) //nolint:gosec // as above
	return `W/"` + strconv.FormatInt(int64(len(content)), 16) + "-" + base64.StdEncoding.EncodeToString(sum[:])[:27] + `"`
}

// injectClient adds vite's client to the project's page.
func injectClient(page string) string {
	return strings.Replace(page, "<head>\n", "<head>\n    <script type=\"module\" src=\"/@vite/client\"></script>\n\n", 1)
}

// jsString renders v as JSON.stringify does: no HTML escaping.
func jsString(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return `""`
	}
	// Unlike encoding/json, JSON.stringify leaves these two as they are.
	s := strings.NewReplacer(`\\`, `\\`, `\u2028`, "\u2028", `\u2029`, "\u2029").Replace(b.String())
	return strings.TrimSuffix(s, "\n")
}

// appMappings is App.vue's source map.
const appMappings = "" +
	"AACA,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC," +
	"CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC;;;;;;;;AAEnC,CAAC,CAAC,CAAC,CAAC,CAAC,CA" +
	"AC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC;AACnB,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,C" +
	"AAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC;AACtB,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC," +
	"CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC," +
	"CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC," +
	"CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC;AACnE,CAAC,CAAC,CAAC,CAAC" +
	",CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC" +
	",CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC" +
	",CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC" +
	",CAAC,CAAC,CAAC,CAAC;AAC1E,CAAC,CAAC,CAAC;AACH,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAA" +
	"C,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC,CAAC;AAC9B,CAAC;;;;;;;;;;;wB" +
	"ATD;8BAaE,{{heading}},oBAEQ;yBADN,oBAAoF,iBAfxF,YAeoB,WAAI,EAfxB,CAee,CAAC;8BAAZ,oBAAoF;UAA7D,GAAG,EAAE,CAAC,C" +
	"AAC,IAAI;;UAAE,oBAAqB,6BAAd,CAAC,CAAC,IAAI;UAAQ,oBAAsB,6BAAf,CAAC,CAAC,IAAI,IAAG,GAAC"
