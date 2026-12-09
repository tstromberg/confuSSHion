package nextjs

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"io"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Grafts are request handlers a React2Shell payload installs by patching
// node's http.Server.prototype.emit: a backdoor that runs code POSTed to a
// path of its choosing and answers with the result, for the attacker's
// later stages. Like the patched prototype, a graft lasts for the life of
// the server process and answers anyone.
const (
	maxGrafts    = 16
	maxGraftCode = 1 << 20 // bytes of decompressed code read from a request
)

// graft is one installed backdoor handler.
type graft struct {
	path   string // the request target it answers, or ends with
	prefix string // what its response starts with, such as RCE_B64:
	decode string // how it decompresses the body: raw, zlib, gzip, or ""
	b64    bool   // whether the result is base64-encoded
}

var (
	graftPath   = regexp.MustCompile(`req\.url\s*===?\s*['"](/[^'"]{1,128})['"]`)
	graftPrefix = regexp.MustCompile(`\.end\(\s*['"]([^'"]{0,64})['"]\s*\+`)
)

// graftTarget recognizes the request handler pattern shared by observation
// and the existing simulation.
func graftTarget(src string) string {
	if !strings.Contains(src, "prototype.emit") {
		return ""
	}
	m := graftPath.FindStringSubmatch(src)
	if m == nil {
		return ""
	}
	return m[1]
}

// graft records the simulated handler for subsequent requests.
func (a *App) graft(src, target string) {
	if target == "" {
		return
	}
	g := graft{path: target}
	if p := graftPrefix.FindStringSubmatch(src); p != nil {
		g.prefix = p[1]
	}
	switch {
	case strings.Contains(src, "inflateRawSync"):
		g.decode = "raw"
	case strings.Contains(src, "inflateSync") || strings.Contains(src, "unzipSync"):
		g.decode = "zlib"
	case strings.Contains(src, "gunzipSync"):
		g.decode = "gzip"
	default:
	}
	g.b64 = strings.Contains(src, "toString('base64')") || strings.Contains(src, `toString("base64")`)
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, old := range a.grafts {
		if old.path == g.path {
			a.grafts[i] = g
			return
		}
	}
	if len(a.grafts) >= maxGrafts {
		a.grafts = a.grafts[1:]
	}
	a.grafts = append(a.grafts, g)
}

// grafted returns the backdoor answering target, if one is installed.
func (a *App) grafted(target string) (graft, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, g := range a.grafts {
		if target == g.path || strings.HasSuffix(target, g.path) {
			return g, true
		}
	}
	return graft{}, false
}

// graftArtifactName derives the .js upload filename for a grafted handler path.
func graftArtifactName(target string) string {
	name := path.Base(strings.TrimRight(target, "/"))
	if name == "" || name == "." || name == "/" {
		return "graft.js"
	}
	if !strings.HasSuffix(strings.ToLower(name), ".js") {
		name += ".js"
	}
	return name
}

// serveGraft answers a request to an installed backdoor: the code it
// carries is decompressed, the commands it would start run, and the result
// returned as the patched handler would, straight from node's http module.
func (a *App) serveGraft(r *http.Request, g graft, body []byte, run webapp.Runner) webapp.Response {
	result := a.evalGraftBody(r, g, body, run)
	if g.b64 {
		result = base64.StdEncoding.EncodeToString([]byte(result))
	}
	out := g.prefix + result
	return webapp.Response{Status: http.StatusOK, Body: []byte(out), Header: http.Header{
		"Content-Type":   {"text/plain"},
		"Content-Length": {strconv.Itoa(len(out))},
		"Connection":     {"keep-alive"},
		"Keep-Alive":     {"timeout=5"},
	}}
}

func (a *App) evalGraftBody(r *http.Request, g graft, body []byte, run webapp.Runner) string {
	code, err := decompress(g.decode, body)
	if err != nil {
		if run != nil {
			run("nextjs-backdoor", a.Account.Name, "")
		}
		return "ERR:Error: " + err.Error()
	}
	if len(code) > 0 {
		name := graftArtifactName(g.path)
		webapp.RecordArtifact(r, name, code)
		webapp.RecordEmbeddedScripts(r, name, code)
	}
	// Function(code)() returns what its return statement does; without one,
	// non-empty command output stands in. Raw/decompressed bodies are already
	// UTF-8 JS (not JSON-escaped), so never run unescapeJS.
	result := "undefined" // String() of a function that returns nothing
	var resolved, sawReturn bool
	var lastEv *evaluation
	src := string(code)
	a.evaluate(r, run, "nextjs-backdoor", src, "", func(ev *evaluation) {
		v, ok, hasRet := ev.returned()
		if ev.dry {
			return
		}
		lastEv = ev
		sawReturn = hasRet
		if val, done := graftEvalResult(ev, v, ok, hasRet); done {
			result = val
			resolved = true
		}
	})
	if !resolved && sawReturn && strings.TrimSpace(src) != "" {
		uid := a.Account.UID
		if a.platform() == "win32" {
			uid = -1
		}
		req := &webapp.JSEvalRequest{
			Method:      "nextjs-backdoor",
			User:        a.Account.Name,
			UID:         uid,
			Hostname:    a.Hostname,
			Platform:    a.platform(),
			NodeVersion: a.NodeVersion,
			Dir:         a.Dir,
			Code:        src,
		}
		if lastEv != nil {
			req.SessionSID = lastEv.sid
			req.Env = lastEv.env()
		}
		if sim := webapp.SimulateJS(r, req); sim.OK && sim.Output != "" {
			result = sim.Output
		}
	}
	return result
}

func graftEvalResult(ev *evaluation, retVal string, retOK, hasRet bool) (string, bool) {
	if retOK {
		if retVal == "" && ev.exitCode != 0 && strings.TrimSpace(ev.stderr) != "" {
			return "ERR:Error: Command failed: " + strings.TrimSpace(ev.stderr), true
		}
		return retVal, true
	}
	if hasRet {
		return "", false
	}
	var nonEmpty []string
	for i, c := range ev.calls {
		if !c.dynamic && i < len(ev.outs) && strings.TrimSpace(ev.outs[i]) != "" {
			nonEmpty = append(nonEmpty, ev.outs[i])
		}
	}
	if len(nonEmpty) > 0 {
		return strings.TrimSpace(strings.Join(nonEmpty, "\n")), true
	}
	if ev.exitCode != 0 && strings.TrimSpace(ev.stderr) != "" {
		return "ERR:Error: Command failed: " + strings.TrimSpace(ev.stderr), true
	}
	return "", false
}

// decompress undoes how the backdoor's client packed its code, with
// node's zlib error messages.
func decompress(how string, body []byte) ([]byte, error) {
	var r io.Reader
	switch how {
	case "raw":
		r = flate.NewReader(bytes.NewReader(body))
	case "zlib":
		zr, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, errIncorrectHeader
		}
		r = zr
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, errIncorrectHeader
		}
		r = gr
	default:
		return body, nil
	}
	code, err := io.ReadAll(io.LimitReader(r, maxGraftCode))
	if err != nil {
		return nil, errInvalidBlock
	}
	return code, nil
}

// zlibError is an error worded as node's zlib reports it.
type zlibError string

func (e zlibError) Error() string { return string(e) }

const (
	errIncorrectHeader = zlibError("incorrect header check")
	errInvalidBlock    = zlibError("invalid block type")
)
