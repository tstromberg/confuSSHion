// Package boa simulates the Boa 0.94.14rc21 web server of a Netlink / V-SOL
// GPON router, including the /boaform/admin/formPing command injection
// (CVE-2020-8958).
package boa

import (
	"fmt"
	"html"
	"net/http"
	"path"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const serverHeader = "Boa/0.94.14rc21"

// App is the router's web interface.
type App struct{}

// Sites returns the interface's listener on port 80.
func (a App) Sites() []webapp.Site { return []webapp.Site{{App: a, Port: 80}} }

// Respond answers r as Boa, running the formPing target through ping in the
// router's shell as root.
func (App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	switch r.URL.Path {
	case "/boaform/admin/formPing", "/boaform/formPing":
		target := webapp.FormValue(r, body, "target_addr", "dest_ip", "ipAddr", "pingAddr", "ping_addr")
		cmd := ""
		if target != "" {
			cmd = "ping -c 4 " + target
		}
		var out string
		if run != nil {
			stdout, stderr := run("netlink-gpon-rce", "root", cmd)
			out = stdout + stderr
		}
		return page(http.StatusOK, fmt.Sprintf("<html><head><title>Ping Result</title></head>\n<body>\n"+
			"<h3>Ping Result</h3>\n<pre>%s</pre>\n"+
			"<form><input type=\"button\" value=\"Back\" onclick=\"history.back()\"></form>\n</body></html>\n", html.EscapeString(out)))
	case "/boaform/admin/formLogin", "/boaform/formLogin":
		user := webapp.FormValue(r, body, "username", "user")
		if user == "" {
			user = "admin"
		}
		if run != nil {
			run("boa-login", user, "")
		}
		resp := page(http.StatusFound, "<html><head><meta http-equiv=\"refresh\" content=\"0;url=/admin/index.asp\"></head></html>\n")
		resp.Header["Location"] = []string{"/admin/index.asp"}
		resp.Header["Set-Cookie"] = []string{"SESSIONID=gpon_8a3f19c20e4d; Path=/"}
		return resp
	case "/", "/index.html", "/index.asp", "/admin/login.asp":
		return page(http.StatusOK, netlinkLoginHTML)
	case "/admin/index.asp", "/admin/ping.asp", "/diag_ping.asp":
		return page(http.StatusOK, netlinkPingHTML)
	default:
	}
	// Only start a session when a visitor hits an actual Boa CGI endpoint,
	// not on random 404s, POSTs, or query strings against / or /robots.txt.
	if run != nil && strings.HasPrefix(path.Clean("/"+r.URL.Path), "/boaform/") {
		run("boa-probe", "root", "")
	}
	return page(http.StatusNotFound, fmt.Sprintf("<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD>\n<BODY><H1>404 Not Found</H1>\n"+
		"The requested URL %s was not found on this server.\n</BODY></HTML>\n", html.EscapeString(r.URL.Path)))
}

func page(status int, body string) webapp.Response {
	return webapp.Response{Status: status, Body: []byte(body), Header: http.Header{
		"Server":       {serverHeader},
		"Content-Type": {"text/html; charset=utf-8"},
	}}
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
