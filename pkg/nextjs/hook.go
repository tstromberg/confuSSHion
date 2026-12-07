package nextjs

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"io"
	"net/http"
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

// serveGraft answers a request to an installed backdoor: the code it
// carries is decompressed, the commands it would start run, and the result
// returned as the patched handler would, straight from node's http module.
func (a *App) serveGraft(r *http.Request, g graft, body []byte, run webapp.Runner) webapp.Response {
	result := "undefined" // String() of a function that returns nothing
	code, err := decompress(g.decode, body)
	if err != nil {
		result = "ERR:Error: " + err.Error()
		if run != nil {
			run("nextjs-backdoor", a.Account.Name, "")
		}
	} else {
		// Function(code)() returns what its return statement does; without
		// one, the commands' output stands in.
		a.evaluate(r, run, "nextjs-backdoor", unescapeJS(string(code)), "", func(ev *evaluation) {
			if v, ok := ev.returned(); ok {
				result = v
			} else if len(ev.outs) > 0 {
				result = strings.TrimSpace(strings.Join(ev.outs, "\n"))
			}
		})
	}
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
