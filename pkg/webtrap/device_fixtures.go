package webtrap

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// deviceFixture models two embedded management routes seen on shared web
// listeners. They have no backend. Submitted filenames and values are
// evidence, not arguments to a process, filesystem operation, or ping.
func (s *Server) deviceFixture(r *http.Request, body []byte, run webapp.Runner) (webapp.Response, bool) {
	if !s.DeviceFixtures {
		return webapp.Response{}, false
	}
	switch {
	case s.Port == 80 && r.URL.Path == "/LAPI/V1.0/PTZ/CustomProtocal/Configuration":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			res := deviceReply(http.StatusMethodNotAllowed, "application/json", cameraReply(4, "Method Not Allowed", "null"))
			res.Header.Set("Allow", "GET, POST")
			return res, true
		}
		task, err := strconv.ParseUint(r.URL.Query().Get("TaskID"), 10, 16)
		if err != nil || task == 0 {
			return deviceReply(http.StatusBadRequest, "application/json", cameraReply(2, "Invalid Parameter", "null")), true
		}
		if r.Method == http.MethodPost {
			name, ok := cameraUpload(r, body)
			if !ok {
				return deviceReply(http.StatusBadRequest, "application/json", cameraReply(2, "Invalid Configuration File", "null")), true
			}
			webapp.RecordSubmission(r, run, "camera-ptz-upload", "admin", fmt.Sprintf("ptzCfgFile filename=%q", name))
			s.deviceReceipts.remember(r, task)
		} else if !s.deviceReceipts.has(r, task) {
			return deviceReply(http.StatusNotFound, "application/json", cameraReply(3, "Task Not Found", "null")), true
		}
		data := fmt.Sprintf(`{"TaskID":%d,"TaskStatus":0}`, task)
		return deviceReply(http.StatusOK, "application/json", cameraReply(0, "Succeed", data)), true
	case (s.Port == 80 || s.Port == 8080) && r.URL.Path == "/GponForm/diag_Form" && r.Method == http.MethodPost:
		target := webapp.FormValue(r, body, "dest_host")
		if webapp.FormValue(r, body, "diag_action") != "ping" || target == "" {
			return gponReply(http.StatusBadRequest, "Invalid diagnostic parameters"), true
		}
		webapp.RecordSubmission(r, run, "gpon-diagnostics", "admin", fmt.Sprintf("dest_host=%q", target[:min(len(target), 2048)]))
		s.deviceReceipts.remember(r, 0)
		res := gponReply(http.StatusSeeOther, "Diagnostic started")
		res.Header.Set("Location", "/diag.html")
		return res, true
	case (s.Port == 80 || s.Port == 8080) && r.URL.Path == "/diag.html" &&
		(r.Method == http.MethodGet || r.Method == http.MethodHead) && s.deviceReceipts.has(r, 0):
		return gponReply(http.StatusOK, "Ping completed. Sent: 4, Received: 4, Lost: 0."), true
	}
	return webapp.Response{}, false
}

type deviceReceiptKey struct {
	ip   string
	task uint64 // zero denotes a GPON diagnostic
}

type deviceReceipts struct {
	expires map[deviceReceiptKey]time.Time
	mu      sync.Mutex
}

func receiptKey(r *http.Request, task uint64) deviceReceiptKey {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	return deviceReceiptKey{ip: ip, task: task}
}

func (d *deviceReceipts) remember(r *http.Request, task uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.expires == nil {
		d.expires = make(map[deviceReceiptKey]time.Time)
	}
	if len(d.expires) >= 512 {
		var first deviceReceiptKey
		var earliest time.Time
		for k, expiry := range d.expires {
			if earliest.IsZero() || expiry.Before(earliest) {
				first, earliest = k, expiry
			}
		}
		delete(d.expires, first)
	}
	d.expires[receiptKey(r, task)] = time.Now().Add(5 * time.Minute)
}

func (d *deviceReceipts) has(r *http.Request, task uint64) bool {
	key := receiptKey(r, task)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.expires[key].After(time.Now()) {
		return true
	}
	delete(d.expires, key)
	return false
}

func cameraUpload(r *http.Request, body []byte) (string, bool) {
	kind, boundary := uploadFormat(r)
	if kind != "multipart" || boundary == "" {
		return "", false
	}
	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	for range maxUploadParts {
		part, err := reader.NextPart()
		if err != nil {
			return "", false
		}
		if name := part.FileName(); part.FormName() == "ptzCfgFile" && name != "" {
			// The outer request recorder already captures the uploaded bytes.
			return name[:min(len(name), 255)], true
		}
	}
	return "", false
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
