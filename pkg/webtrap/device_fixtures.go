package webtrap

import (
	"bytes"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const gponDiagOutputPath = "/tmp/gpon_diag.out"

// deviceFixture models two embedded management routes seen on shared web
// listeners, backed by the active persona's simulated per-IP VFS and shell.
func (s *Server) deviceFixture(r *http.Request, body []byte, run webapp.Runner) (webapp.Response, bool) {
	switch {
	case r.URL.Path == "/LAPI/V1.0/PTZ/CustomProtocal/Configuration":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			res := deviceReply(http.StatusMethodNotAllowed, "application/json", cameraReply(4, "Method Not Allowed", "null"))
			res.Header.Set("Allow", "GET, POST")
			return res, true
		}
		task, err := strconv.ParseUint(r.URL.Query().Get("TaskID"), 10, 16)
		if err != nil || task == 0 {
			return deviceReply(http.StatusBadRequest, "application/json", cameraReply(2, "Invalid Parameter", "null")), true
		}
		vfsPath := fmt.Sprintf("/tmp/ptz_cfg_%d.conf", task)
		if r.Method == http.MethodPost {
			name, data, ok := cameraUpload(r, body)
			if !ok {
				return deviceReply(http.StatusBadRequest, "application/json", cameraReply(2, "Invalid Configuration File", "null")), true
			}
			webapp.RecordSubmission(r, run, "camera-ptz-upload", "admin", fmt.Sprintf("ptzCfgFile filename=%q", name))
			_, _ = webapp.WriteFile(r, "admin", vfsPath, data, 0o644) //nolint:errcheck // best-effort VFS persistence
			s.deviceReceipts.remember(r, task, "")
		} else if !s.deviceReceipts.has(r, task) {
			if _, readErr, hasFS := webapp.ReadFile(r, "admin", vfsPath); !hasFS || readErr != nil {
				return deviceReply(http.StatusNotFound, "application/json", cameraReply(3, "Task Not Found", "null")), true
			}
		}
		data := fmt.Sprintf(`{"TaskID":%d,"TaskStatus":0}`, task)
		return deviceReply(http.StatusOK, "application/json", cameraReply(0, "Succeed", data)), true
	case r.URL.Path == "/GponForm/diag_Form" && r.Method == http.MethodPost:
		target := webapp.FormValue(r, body, "dest_host")
		if webapp.FormValue(r, body, "diag_action") != "ping" || target == "" {
			return gponReply(http.StatusBadRequest, "Invalid diagnostic parameters"), true
		}
		target = target[:min(len(target), 2048)]
		var out string
		if run != nil {
			// The form returns while the command runs, whose output is asked for later.
			unseen, _ := clock.Detached(r.Context())
			res := webapp.RunContainer(r.WithContext(unseen), run, "gpon-diagnostics", "root", "ping -c 4 "+target, nil)
			out = strings.TrimSpace(res.Stdout + res.Stderr)
		}
		if out == "" {
			out = "Ping completed. Sent: 4, Received: 4, Lost: 0."
		}
		_, _ = webapp.WriteFile(r, "root", gponDiagOutputPath, []byte(out+"\n"), 0o644) //nolint:errcheck // best-effort VFS persistence
		s.deviceReceipts.remember(r, 0, out)
		res := gponReply(http.StatusSeeOther, "Diagnostic started")
		res.Header.Set("Location", "/diag.html")
		return res, true
	case r.URL.Path == "/diag.html" &&
		(r.Method == http.MethodGet || r.Method == http.MethodHead):
		if out, ok := s.deviceReceipts.get(r, 0); ok {
			return gponReply(http.StatusOK, html.EscapeString(out)), true
		}
		if data, err, hasFS := webapp.ReadFile(r, "root", gponDiagOutputPath); hasFS && err == nil {
			return gponReply(http.StatusOK, html.EscapeString(strings.TrimSpace(string(data)))), true
		}
	}
	return webapp.Response{}, false
}

type deviceReceiptKey struct {
	ip   string
	task uint64 // zero denotes a GPON diagnostic
}

type deviceReceiptEntry struct {
	expires time.Time
	output  string
}

type deviceReceipts struct {
	entries map[deviceReceiptKey]deviceReceiptEntry
	mu      sync.Mutex
}

func receiptKey(r *http.Request, task uint64) deviceReceiptKey {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	return deviceReceiptKey{ip: ip, task: task}
}

func (d *deviceReceipts) remember(r *http.Request, task uint64, output string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.entries == nil {
		d.entries = make(map[deviceReceiptKey]deviceReceiptEntry)
	}
	if len(d.entries) >= 512 {
		var first deviceReceiptKey
		var earliest time.Time
		for k, entry := range d.entries {
			if earliest.IsZero() || entry.expires.Before(earliest) {
				first, earliest = k, entry.expires
			}
		}
		delete(d.entries, first)
	}
	d.entries[receiptKey(r, task)] = deviceReceiptEntry{
		expires: time.Now().Add(5 * time.Minute),
		output:  output,
	}
}

func (d *deviceReceipts) has(r *http.Request, task uint64) bool {
	_, ok := d.get(r, task)
	return ok
}

func (d *deviceReceipts) get(r *http.Request, task uint64) (string, bool) {
	key := receiptKey(r, task)
	d.mu.Lock()
	defer d.mu.Unlock()
	entry, ok := d.entries[key]
	if ok && entry.expires.After(time.Now()) {
		return entry.output, true
	}
	delete(d.entries, key)
	return "", false
}

func cameraUpload(r *http.Request, body []byte) (string, []byte, bool) {
	kind, boundary := uploadFormat(r)
	if kind != "multipart" || boundary == "" {
		return "", nil, false
	}
	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	for range maxUploadParts {
		part, err := reader.NextPart()
		if err != nil {
			return "", nil, false
		}
		if name := part.FileName(); part.FormName() == "ptzCfgFile" && name != "" {
			data, _ := io.ReadAll(io.LimitReader(part, webapp.MaxBody)) //nolint:errcheck // best-effort copy
			return name[:min(len(name), 255)], data, true
		}
	}
	return "", nil, false
}

func cameraReply(code int, message, data string) string {
	return fmt.Sprintf(`{"Response":{"ResponseURL":"/LAPI/V1.0/PTZ/CustomProtocal/Configuration",`+
		`"ResponseCode":%d,"ResponseString":%q,"StatusCode":%d,"StatusString":%q,"Data":%s}}`,
		code, message, code, message, data)
}

func gponReply(status int, message string) webapp.Response {
	res := deviceReply(status, "text/html; charset=utf-8", "<!doctype html><html><head><title>DZS ZNID-GPON-25xx</title></head>"+
		"<body><h2>Ping Diagnostic</h2><pre>"+message+"</pre></body></html>\n")
	res.Header.Set("Server", "Boa/0.94.14rc21")
	return res
}

func deviceReply(status int, mime, body string) webapp.Response {
	return webapp.Response{Status: status, Body: []byte(body), Header: http.Header{
		"Content-Type": {mime}, "Cache-Control": {"no-store"},
	}}
}
