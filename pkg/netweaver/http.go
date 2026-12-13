// Package netweaver simulates the exposed SAP NetWeaver Visual Composer
// metadata uploader and visitor-isolated JSP shells planted through it.
package netweaver

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	metadataPath = "/developmentserver/metadatauploader"
	maxClients   = 4096
	maxShells    = 16
	user         = "nw1adm"
)

var parameterRE = regexp.MustCompile(`(?i)getParameter\s*\(\s*["']([A-Za-z0-9_.-]{1,64})["']\s*\)`)

type shell struct {
	params []string
}

// App is a visitor-isolated NetWeaver upload surface.
type App struct {
	mu     sync.Mutex
	shells map[string]map[string]shell
}

// New returns an empty NetWeaver surface.
func New() *App { return &App{shells: make(map[string]map[string]shell)} }

// Handles reports whether r targets the metadata uploader or a JSP previously
// uploaded by the same visitor.
func (a *App) Handles(r *http.Request) bool {
	if strings.EqualFold(path.Clean("/"+r.URL.Path), metadataPath) {
		return true
	}
	_, ok := a.lookup(remoteIP(r.RemoteAddr), path.Base(r.URL.Path))
	return ok
}

// Respond simulates CVE-2025-31324 without running Java. Uploaded bytes are
// retained as artifacts; later JSP requests run only in the simulated shell.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if strings.EqualFold(path.Clean("/"+r.URL.Path), metadataPath) {
		return a.metadata(r, body, run)
	}
	return a.webshell(r, body, run)
}

func (a *App) metadata(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		webapp.RecordSubmission(r, run, "sap-netweaver-probe", user, r.Method+" "+r.URL.RequestURI())
		body := []byte("SAP NetWeaver Visual Composer Metadata Uploader\n")
		if r.Method == http.MethodHead {
			body = nil
		}
		return reply(http.StatusOK, "text/plain; charset=utf-8", body)
	case http.MethodPost:
		files := uploadedFiles(r, body)
		for _, file := range files {
			webapp.RecordArtifact(r, file.name, file.data)
			if isJSP(file.name) {
				a.remember(remoteIP(r.RemoteAddr), file.name, shellParameters(file.data))
			}
		}
		names := make([]string, 0, len(files))
		for _, file := range files {
			names = append(names, file.name)
		}
		evidence, _ := json.Marshal(map[string]any{
			"cve": "CVE-2025-31324", "files": names, "bytes": len(body),
		})
		webapp.RecordSubmission(r, run, "sap-netweaver-upload", user, string(evidence))
		return reply(http.StatusOK, "text/plain; charset=utf-8", []byte("File uploaded successfully\n"))
	default:
		resp := reply(http.StatusMethodNotAllowed, "text/plain; charset=utf-8", []byte("Method Not Allowed\n"))
		resp.Header.Set("Allow", "GET, HEAD, POST")
		return resp
	}
}

func (a *App) webshell(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	sh, ok := a.lookup(remoteIP(r.RemoteAddr), path.Base(r.URL.Path))
	if !ok {
		return reply(http.StatusNotFound, "text/html; charset=utf-8", []byte("<h1>404 Not Found</h1>\n"))
	}
	cmd := webapp.FormValue(r, body, sh.params...)
	result := webapp.RunResult(r, run, "sap-netweaver-webshell", user, cmd)
	out := result.Stdout + result.Stderr
	return reply(http.StatusOK, "text/html; charset=utf-8", []byte("<pre>"+html.EscapeString(out)+"</pre>\n"))
}

type upload struct {
	name string
	data []byte
}

func uploadedFiles(r *http.Request, body []byte) []upload {
	mediaType, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type")) //nolint:errcheck
	if mediaType == "multipart/form-data" && params["boundary"] != "" {
		reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		var files []upload
		for len(files) < maxShells {
			part, err := reader.NextPart()
			if err != nil {
				break
			}
			if part.FileName() == "" {
				continue
			}
			data, err := io.ReadAll(io.LimitReader(part, webapp.MaxBody+1))
			if err == nil && len(data) <= webapp.MaxBody {
				files = append(files, upload{name: safeName(part.FileName()), data: data})
			}
		}
		return files
	}
	if len(body) == 0 {
		return nil
	}
	_, params, _ = mime.ParseMediaType(r.Header.Get("Content-Disposition")) //nolint:errcheck
	name := params["filename"]
	if name == "" {
		name = "metadata-upload.bin"
	}
	return []upload{{name: safeName(name), data: body}}
}

func shellParameters(data []byte) []string {
	params := []string{"cmd", "c", "command", "exec"}
	seen := map[string]bool{}
	var out []string
	for _, match := range parameterRE.FindAllSubmatch(data, 16) {
		name := string(match[1])
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, name := range params {
		if !seen[name] {
			out = append(out, name)
		}
	}
	return out
}

func (a *App) remember(ip, name string, params []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.shells) >= maxClients && a.shells[ip] == nil {
		clear(a.shells)
	}
	if a.shells[ip] == nil {
		a.shells[ip] = make(map[string]shell)
	}
	if len(a.shells[ip]) >= maxShells {
		clear(a.shells[ip])
	}
	a.shells[ip][strings.ToLower(safeName(name))] = shell{params: params}
}

func (a *App) lookup(ip, name string) (shell, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	sh, ok := a.shells[ip][strings.ToLower(safeName(name))]
	return sh, ok
}

func isJSP(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	return ext == ".jsp" || ext == ".jspx"
}

func safeName(name string) string {
	name = path.Base(strings.ReplaceAll(name, `\`, "/"))
	if name == "." || name == "" {
		return "upload.bin"
	}
	return strings.ToValidUTF8(name[:min(len(name), 255)], "_")
}

func remoteIP(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func reply(status int, contentType string, body []byte) webapp.Response {
	return webapp.Response{Status: status, Body: body, Header: http.Header{
		"Content-Type":  {contentType},
		"Server":        {"SAP NetWeaver Application Server / AS Java 7.50"},
		"Cache-Control": {"no-store"},
	}}
}
