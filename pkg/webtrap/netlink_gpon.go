package webtrap

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
)

const boaServerHeader = "Boa/0.94.14rc21"

// NewNetlinkGPON constructs an HTTP honeypot simulating a Netlink / V-SOL GPON
// router running Boa 0.94.14rc21, including the /boaform/admin/formPing
// command-injection surface (CVE-2020-8958) backed by Holodeck's VFS & shell.
func NewNetlinkGPON(run Runner) *Server {
	return &Server{
		ServerHeader: boaServerHeader,
		Runner:       run,
		Handlers: []Handler{
			handleMetabase, // personas running Metabase on 80/443 answer as it instead
			handleBoaFormPing,
			handleBoaFormLogin,
			handleBoaAdminPages,
			handleBoaNotFound,
		},
	}
}

// handleBoaFormPing simulates Boa's /boaform/admin/formPing diagnostic handler,
// running `ping -c 4 <target_addr>` inside the per-IP VFS shell as root.
func handleBoaFormPing(ctx context.Context, r *http.Request, body []byte, run Runner) (Response, bool) {
	if r.URL.Path != "/boaform/admin/formPing" && r.URL.Path != "/boaform/formPing" {
		return Response{}, false
	}

	target := extractFormParam(r, body, "target_addr", "dest_ip", "ipAddr", "pingAddr", "ping_addr")
	cmd := ""
	if target != "" {
		cmd = "ping -c 4 " + target
	}

	var out string
	if run != nil {
		res := run.Exec(ctx, holodeck.ExecRequest{
			RemoteAddr:    r.RemoteAddr,
			LocalAddr:     localAddrFromRequest(r),
			User:          "root",
			AuthMethod:    "http/netlink-gpon-rce",
			ClientVersion: r.UserAgent(),
			LoginCommand:  r.Method + " " + r.URL.Path,
			HTTPExchange:  formatHTTPExchange(r, body),
			Cmd:           cmd,
			RXBytes:       int64(len(body)),
		})
		out = res.Stdout + res.Stderr
	}

	page := fmt.Sprintf(
		"<html><head><title>Ping Result</title></head>\n<body>\n"+
			"<h3>Ping Result</h3>\n<pre>%s</pre>\n"+
			"<form><input type=\"button\" value=\"Back\" onclick=\"history.back()\"></form>\n"+
			"</body></html>\n",
		html.EscapeString(out),
	)
	return Response{Status: http.StatusOK, Body: page}, true
}

// handleBoaFormLogin accepts Boa admin panel login attempts, logs them, and
// redirects to the management index so automated multi-step scanners continue.
func handleBoaFormLogin(ctx context.Context, r *http.Request, body []byte, run Runner) (Response, bool) {
	if r.URL.Path != "/boaform/admin/formLogin" && r.URL.Path != "/boaform/formLogin" {
		return Response{}, false
	}
	user := extractFormParam(r, body, "username", "user")
	if user == "" {
		user = "admin"
	}
	if run != nil {
		run.Exec(ctx, holodeck.ExecRequest{
			RemoteAddr:    r.RemoteAddr,
			LocalAddr:     localAddrFromRequest(r),
			User:          user,
			AuthMethod:    "http/boa-login",
			ClientVersion: r.UserAgent(),
			LoginCommand:  r.Method + " " + r.URL.Path,
			HTTPExchange:  formatHTTPExchange(r, body),
			RXBytes:       int64(len(body)),
		})
	}
	return Response{
		Status: http.StatusFound,
		Headers: map[string]string{
			"Location":   "/admin/index.asp",
			"Set-Cookie": "SESSIONID=gpon_8a3f19c20e4d; Path=/",
		},
		Body: "<html><head><meta http-equiv=\"refresh\" content=\"0;url=/admin/index.asp\"></head></html>\n",
	}, true
}

func handleBoaAdminPages(_ context.Context, r *http.Request, _ []byte, _ Runner) (Response, bool) {
	switch r.URL.Path {
	case "/", "/index.html", "/index.asp", "/admin/login.asp":
		return Response{Status: http.StatusOK, Body: netlinkLoginHTML}, true
	case "/admin/index.asp", "/admin/ping.asp", "/diag_ping.asp":
		return Response{Status: http.StatusOK, Body: netlinkPingHTML}, true
	default:
		return Response{}, false
	}
}

func handleBoaNotFound(ctx context.Context, r *http.Request, body []byte, run Runner) (Response, bool) {
	if run != nil && (r.Method == http.MethodPost || strings.Contains(r.URL.Path, "boaform") || strings.Contains(r.URL.RawQuery, "=")) {
		run.Exec(ctx, holodeck.ExecRequest{
			RemoteAddr:    r.RemoteAddr,
			LocalAddr:     localAddrFromRequest(r),
			User:          "root",
			AuthMethod:    "http/boa-probe",
			ClientVersion: r.UserAgent(),
			LoginCommand:  r.Method + " " + r.URL.RequestURI(),
			HTTPExchange:  formatHTTPExchange(r, body),
			RXBytes:       int64(len(body)),
		})
	}
	return Response{
		Status: http.StatusNotFound,
		Body: fmt.Sprintf(
			"<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD>\n<BODY><H1>404 Not Found</H1>\n"+
				"The requested URL %s was not found on this server.\n</BODY></HTML>\n",
			html.EscapeString(r.URL.Path),
		),
	}, true
}

// extractFormParam checks URL-encoded POST body values first, then query
// parameters, returning the first non-empty match among keys.
func extractFormParam(r *http.Request, body []byte, keys ...string) string {
	if len(body) > 0 {
		if vals, err := url.ParseQuery(string(body)); err == nil {
			for _, k := range keys {
				if v := strings.TrimSpace(vals.Get(k)); v != "" {
					return v
				}
			}
		}
	}
	q := r.URL.Query()
	for _, k := range keys {
		if v := strings.TrimSpace(q.Get(k)); v != "" {
			return v
		}
	}
	return ""
}

const netlinkLoginHTML = `<!DOCTYPE html>
<html>
<head><title>GPON Home Gateway</title></head>
<body>
<h2>Netlink GPON Home Gateway</h2>
<form action="/boaform/admin/formLogin" method="POST">
  <label>Username: <input type="text" name="username" value=""></label><br>
  <label>Password: <input type="password" name="password" value=""></label><br>
  <input type="submit" value="Login">
</form>
</body>
</html>
`

const netlinkPingHTML = `<!DOCTYPE html>
<html>
<head><title>GPON Home Gateway - Ping Diagnostic</title></head>
<body>
<h2>Ping Diagnostic</h2>
<form action="/boaform/admin/formPing" method="POST">
  <label>Host Address: <input type="text" name="target_addr" size="32"></label>
  <input type="hidden" name="waninf" value="255">
  <input type="submit" value="Go">
</form>
</body>
</html>
`
