// Package boa simulates the Boa 0.94.14rc21 web server of a Netlink / V-SOL
// GPON router, including the /boaform/admin/formPing command injection
// (CVE-2020-8958), its siblings in the other diagnostic forms, and the
// formSysCmd debug console.
//
// Boa dispatches /boaform/ requests on the form's name, the last path
// element, while the login check passes any URL containing formLogout. A
// request such as /boaform/adminformLogout//boaform/admin/formSysCmd thus
// reaches the form without a session, as on the real firmware.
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
	p := r.URL.Path
	if strings.HasPrefix(p, "/boaform/") {
		p = "/boaform/" + path.Base(p) // the form's name is all Boa reads
	}
	switch p {
	case "/boaform/formPing":
		return diag(r, body, run, "Ping", "ping -c 4 ", "target_addr", "dest_ip", "ipAddr", "pingAddr", "ping_addr")
	case "/boaform/formPing6":
		return diag(r, body, run, "Ping", "ping6 -c 4 ", "pingAddr", "target_addr")
	case "/boaform/formTracert":
		return diag(r, body, run, "Traceroute", "traceroute ", "target_addr", "traceAddr")
	case "/boaform/formTracert6":
		return diag(r, body, run, "Traceroute", "traceroute6 ", "traceAddr", "target_addr")
	case "/boaform/formSysCmd":
		// The debug console runs sysCmd as written, then returns to the
		// page that submitted it.
		cmd := webapp.FormValue(r, body, "sysCmd")
		webapp.RecordScript(r, "boa-command.sh", []byte(cmd))
		if run != nil {
			run("netlink-gpon-rce", "root", cmd)
		}
		next := webapp.FormValue(r, body, "submit-url")
		if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\r\n") {
			next = "/syscmd.asp"
		}
		resp := page(http.StatusFound, "")
		resp.Header["Location"] = []string{next}
		return resp
	case "/boaform/formLogin":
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
	case "/boaform/formSaveConfig":
		return saveConfig(r, body, run)
	case "/", "/index.html", "/index.htm", "/index.asp", "/admin/login.asp", "/boaform/login.asp":
		return page(http.StatusOK, netlinkLoginHTML)
	case "/admin/index.asp", "/admin/ping.asp", "/diag_ping.asp", "/boaform/index.asp", "/boaform/ping.asp":
		return page(http.StatusOK, netlinkPingHTML)
	case "/syscmd.asp", "/admin/syscmd.asp", "/boaform/syscmd.asp":
		return page(http.StatusOK, netlinkSysCmdHTML)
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

// saveConfig models CVE-2026-105102: BDCOM's configuration backup form does
// not enforce authentication and returns plaintext device credentials. The
// values are decoy-only but deliberately shaped so exploit clients can parse
// them and continue into the diagnostic command-injection forms.
func saveConfig(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if r.Method != http.MethodPost {
		resp := page(http.StatusMethodNotAllowed, "")
		resp.Header.Set("Allow", http.MethodPost)
		return resp
	}
	backup := webapp.FormValue(r, body, "save_cs")
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(backup)), "backup") {
		return page(http.StatusBadRequest, "Invalid configuration operation\n")
	}
	webapp.RecordSubmission(r, run, "boa-config-export", "root", string(body))
	config := `<?xml version="1.0" encoding="UTF-8"?>
<Config Name="BDCOM-Router" Version="1.0">
  <Object Name="USER_ACCOUNT">
    <Value Name="SUSER_NAME" Value="superadmin"/>
    <Value Name="SUSER_PASSWORD" Value="Bdcom@123"/>
  </Object>
  <Object Name="CWMP">
    <Value Name="CWMP_ACS_URL" Value="http://acs.isp.example/cwmp"/>
    <Value Name="CWMP_ACS_USERNAME" Value="bdcom-cpe"/>
    <Value Name="CWMP_ACS_PASSWORD" Value="cpe@2026"/>
  </Object>
  <Object Name="WLAN">
    <Value Name="WLAN_SSID" Value="BDCOM_5G"/>
    <Value Name="WLAN_WPA_PSK" Value="HomeNet@2026"/>
  </Object>
  <Object Name="WAN_PPP">
    <Value Name="PPPOE_USERNAME" Value="subscriber@isp"/>
    <Value Name="PPPOE_PASSWORD" Value="pppoe@2026"/>
  </Object>
</Config>
`
	return webapp.Response{Status: http.StatusOK, Body: []byte(config), Header: http.Header{
		"Server":              {serverHeader},
		"Content-Type":        {"application/xml"},
		"Content-Disposition": {`attachment; filename="config.xml"`},
		"Cache-Control":       {"no-store"},
	}}
}

// diag runs a diagnostic form: tool followed by the address field, the
// first of keys present, through the router's shell as root, as the
// firmware's system() call does, and shows the output.
func diag(r *http.Request, body []byte, run webapp.Runner, title, tool string, keys ...string) webapp.Response {
	target := webapp.FormValue(r, body, keys...)
	cmd := ""
	if target != "" {
		cmd = tool + target
	}
	webapp.RecordScript(r, "boa-command.sh", []byte(target))
	var out string
	if run != nil {
		stdout, stderr := run("netlink-gpon-rce", "root", cmd)
		out = stdout + stderr
	}
	return page(http.StatusOK, fmt.Sprintf("<html><head><title>%s Result</title></head>\n<body>\n"+
		"<h3>%s Result</h3>\n<pre>%s</pre>\n"+
		"<form><input type=\"button\" value=\"Back\" onclick=\"history.back()\"></form>\n</body></html>\n",
		title, title, html.EscapeString(out)))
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

const netlinkSysCmdHTML = `<!DOCTYPE html>
<html>
<head><title>GPON Home Gateway - System Command</title></head>
<body>
<h2>System Command</h2>
<form action="/boaform/admin/formSysCmd" method="POST">
  <label>Command: <input type="text" name="sysCmd" size="48"></label>
  <input type="submit" name="save" value="Apply">
  <input type="hidden" name="submit-url" value="/syscmd.asp">
</form>
</body>
</html>
`
