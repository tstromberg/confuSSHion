// Package screenconnect simulates a self-hosted ConnectWise ScreenConnect
// 23.9.7 server on Windows. Its web server registers URL prefixes with
// http.sys, so it shares ports 80 and 443 with IIS by path as well as
// answering on its own port 8040.
//
// What visitors submit is recorded: setup wizard and login credentials,
// and uploaded extension packages, which are kept as artifacts. The
// client installer it serves is an inert Windows Installer database.
package screenconnect

import (
	_ "embed"
	"html"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Version is the ScreenConnect release, the last before 23.9.8.
const Version = "23.9.7.8804"

// Port is the web server's own port.
const Port = 8040

// serverHeader is the Server header the web server sends. The build suffix
// is unverified.
const serverHeader = "ScreenConnect/" + Version + "-3912218741 Microsoft-HTTPAPI/2.0"

// maxClients bounds the setups remembered, one per visitor address.
const maxClients = 4096

// Install describes the server on a persona.
type Install struct {
	Started time.Time
	Dir     string // such as C:\Program Files (x86)\ScreenConnect
	PID     int
}

// App is one simulated ScreenConnect server.
type App struct { //nolint:govet // Install leads, as embedded fields should
	Install

	mu     sync.Mutex
	admins map[string]string // visitor address to the administrator they created
}

// New returns the server described by in.
func New(in *Install) *App { return &App{Install: *in, admins: map[string]string{}} }

// Mounts implements webapp.Mounter.
func (*App) Mounts() []webapp.Mount {
	var ms []webapp.Mount
	for _, p := range []string{
		"/Bin/", "/SetupWizard.aspx", "/Login", "/Host", "/Administration", "/Services/", "/Guest", "/App_Extensions/", "/Script.ashx",
	} {
		ms = append(ms, webapp.Mount{Prefix: p})
	}
	return ms
}

// Sites returns the web server on its own port.
func (a *App) Sites() []webapp.Site { return []webapp.Site{{App: a, Port: Port}} }

// Daemons returns the service processes.
func (a *App) Daemons() []webapp.Daemon {
	return []webapp.Daemon{
		{
			PID: a.PID, PPID: 680, User: "SYSTEM", Comm: "ScreenConnect.Service.exe",
			Args:    `"` + a.Dir + `\Bin\ScreenConnect.Service.exe" "?s=Web"`,
			Started: a.Started, CPU: 3 * time.Minute, RSSKB: 182_400, VSZKB: 612_000, Ports: []int{Port},
		},
	}
}

// Seed writes the installation into nodes.
func (a *App) Seed(nodes map[string]*vfs.Node, installed time.Time) {
	f := webapp.Files{Nodes: nodes, Owner: "SYSTEM", Group: "Administrators", MTime: installed}
	for _, d := range []string{"", `\Bin`, `\App_Data`, `\App_Extensions`, `\App_ClientConfig`} {
		f.Dir(webapp.VFSPath(a.Dir+d), "SYSTEM", "Administrators", 0o755)
	}
	f.File(webapp.VFSPath(a.Dir+`\web.config`), "SYSTEM", "Administrators", 0o644, webConfig)
	f.File(webapp.VFSPath(a.Dir+`\Bin\ScreenConnect.ClientSetup.msi`), "SYSTEM", "Administrators", 0o644, clientSetup)
	f.Synthetic(webapp.VFSPath(a.Dir+`\Bin\ScreenConnect.Service.exe`), "SYSTEM", "Administrators", 0o755, []byte("MZ\x90\x00"), 92_160)
}

// Respond implements webapp.App.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	p := path.Clean("/" + r.URL.Path)
	ip := r.RemoteAddr
	if h, _, err := net.SplitHostPort(ip); err == nil {
		ip = h
	}
	switch {
	case strings.EqualFold(p, "/Bin/ScreenConnect.ClientSetup.msi"):
		if r.Method == http.MethodGet {
			webapp.RecordSubmission(r, run, "screenconnect-probe", "SYSTEM", r.Method+" "+r.URL.RequestURI())
		}
		resp := a.reply(http.StatusOK, "application/x-msi", clientSetup)
		resp.Header["Content-Disposition"] = []string{`attachment; filename="ScreenConnect.ClientSetup.msi"`}
		return resp
	case strings.HasPrefix(strings.ToLower(p), "/setupwizard.aspx"):
		if r.Method == http.MethodPost {
			user := webapp.FormValue(r, body, "ctl00$Main$userNameBox", "UserName", "username")
			pass := webapp.FormValue(r, body, "ctl00$Main$passwordBox", "Password", "password")
			if user != "" {
				a.remember(ip, user+"\x00"+pass)
				webapp.RecordSubmission(r, run, "screenconnect-setup", "SYSTEM", "administrator "+user+" password "+pass)
			}
			return a.redirect("/Administration")
		}
		return a.reply(http.StatusOK, "text/html; charset=utf-8", page("Setup", setupForm))
	case strings.EqualFold(p, "/Login"):
		if r.Method == http.MethodPost {
			user := webapp.FormValue(r, body, "ctl00$Main$userNameBox", "UserName", "username")
			pass := webapp.FormValue(r, body, "ctl00$Main$passwordBox", "Password", "password")
			webapp.RecordSubmission(r, run, "screenconnect-login", "SYSTEM", "login "+user+" password "+pass)
			if a.created(ip, user+"\x00"+pass) {
				resp := a.redirect("/Administration")
				resp.Header["Set-Cookie"] = []string{".ASPXAUTH=" + strings.Repeat("A1", 40) + "; path=/; secure; HttpOnly"}
				return resp
			}
			return a.reply(http.StatusOK, "text/html; charset=utf-8", page("Login", loginForm+`<p class="Failure">Invalid credentials.</p>`))
		}
		return a.reply(http.StatusOK, "text/html; charset=utf-8", page("Login", loginForm))
	case r.Method == http.MethodPost && (strings.HasPrefix(p, "/Services/") || strings.HasPrefix(p, "/Administration")):
		if len(body) > 0 {
			webapp.RecordArtifact(r, "screenconnect-upload.bin", body)
		}
		webapp.RecordSubmission(r, run, "screenconnect-admin", "SYSTEM", r.Method+" "+r.URL.RequestURI())
		if !a.authenticated(r) {
			return a.reply(http.StatusForbidden, "text/html; charset=utf-8", page("Forbidden", "<p>Access is denied.</p>"))
		}
		return a.reply(http.StatusOK, "application/json; charset=utf-8", "null")
	case strings.HasPrefix(p, "/Administration") || strings.HasPrefix(p, "/Host"):
		if !a.authenticated(r) {
			return a.redirect("/Login?ReturnUrl=" + p)
		}
		return a.reply(http.StatusOK, "text/html; charset=utf-8", page("Administration", "<div id=\"AdministrationPanel\"></div>"))
	default:
		return a.reply(http.StatusNotFound, "text/html; charset=utf-8", page("Not Found", "<p>The resource cannot be found.</p>"))
	}
}

func (a *App) remember(ip, cred string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.admins) >= maxClients {
		clear(a.admins)
	}
	a.admins[ip] = cred
}

func (a *App) created(ip, cred string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.admins[ip] == cred && cred != ""
}

func (*App) authenticated(r *http.Request) bool {
	c, err := r.Cookie(".ASPXAUTH")
	return err == nil && c.Value != ""
}

func (*App) reply(status int, contentType, body string) webapp.Response {
	return webapp.Response{Status: status, Body: []byte(body), Header: http.Header{
		"Server":        {serverHeader},
		"Content-Type":  {contentType},
		"Cache-Control": {"private"},
		"Date":          {time.Now().UTC().Format(http.TimeFormat)},
	}}
}

func (a *App) redirect(to string) webapp.Response {
	resp := a.reply(http.StatusFound, "text/html; charset=utf-8", `<html><head><title>Object moved</title></head><body>`+
		`<h2>Object moved to <a href="`+html.EscapeString(to)+`">here</a>.</h2></body></html>`)
	resp.Header["Location"] = []string{to}
	return resp
}

func page(title, content string) string {
	return "<!DOCTYPE html>\r\n<html><head><meta charset=\"utf-8\"><title>" + html.EscapeString(title) + "</title>" +
		"<script>SC={context:{productVersion:'" + Version + "'}};</script></head><body class=\"" + html.EscapeString(title) + "Page\">" +
		content + "</body></html>\r\n"
}

const loginForm = `<form method="post" action="./Login"><input name="ctl00$Main$userNameBox" type="text"/>` +
	`<input name="ctl00$Main$passwordBox" type="password"/><input type="submit" name="ctl00$Main$loginButton" value="Login"/></form>`

const setupForm = `<form method="post"><h1>Welcome to ScreenConnect</h1><p>Create the administrator account.</p>` +
	`<input name="ctl00$Main$userNameBox" type="text"/><input name="ctl00$Main$emailBox" type="text"/>` +
	`<input name="ctl00$Main$passwordBox" type="password"/><input name="ctl00$Main$verifyPasswordBox" type="password"/>` +
	`<input type="submit" name="ctl00$Main$nextButton" value="Next"/></form>`

const webConfig = `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <appSettings>
    <add key="WebServerListenUri" value="http://+:8040/" />
    <add key="RelayListenUri" value="relay://+:8041/" />
    <add key="WebServerAlternateListenUris" value="http://+:80/;https://+:443/" />
  </appSettings>
</configuration>
`

// clientSetup was generated with the Rust msi crate. Keep its product metadata
// synchronized with Version. It has a Property table, no action tables and no
// installable files.
//
//go:embed client-setup.msi
var clientSetup string
