// Package movabletype simulates a Movable Type install served as CGI by
// Apache and left unfinished, so its setup wizard is reachable. The XML-RPC
// endpoint evaluates handler names as Perl (CVE-2021-20837). The wizard's
// mail step pipes a test message to the submitted sendmail_path through a
// shell ("WizardShell", CVE-2026-125615), running shell syntax in it as the
// web server's user.
package movabletype

import (
	"context"
	"fmt"
	"html"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Version is the emulated Movable Type release.
const Version = "8.4.1"

// Install describes Apache and Movable Type on one persona. Paths are in
// the persona's own style; Windows paths start with a drive letter.
type Install struct {
	Started      time.Time
	Hostname     string
	ServerHeader string // Apache's Server header, such as "Apache/2.4.62 (Debian)"
	HttpdBuilt   string // what httpd -v reports as built, such as "2024-07-20T18:22:47"
	Httpd        string // httpd executable, created if missing
	Comm         string // its process name: httpd or apache2
	HttpdArgs    string // the parent's arguments as ps shows them, such as "-k start"
	User         string // the account Apache's workers and CGI run as; must exist
	Group        string
	RootGroup    string // owner group of the parent process; defaults to the persona's
	ConfFile     string // the virtual host configuration to write
	CGIDir       string // directory holding mt.cgi
	StaticDir    string // directory served as /mt-static
	DocRoot      string // directory served as /
	Perl         string // #! line interpreter for the CGI scripts
	IndexHTML    string // the document root's index page; defaults to Apache's "It works!"
	PIDs         []int  // parent first, then workers
	Service      string // service name, such as apache2 or httpd; empty leaves the persona's own
	ExtraConf    []string
	Port         int
	Init         webapp.Init
}

// App is one simulated Apache serving Movable Type.
type App struct {
	Install
}

// New returns the server described by in.
func New(in *Install) *App {
	a := &App{Install: *in}
	if a.IndexHTML == "" {
		a.IndexHTML = "<html><body><h1>It works!</h1></body></html>\n"
	}
	if a.RootGroup == "" {
		a.RootGroup = "root"
	}
	return a
}

// Daemons returns Apache's parent, running as root, and its workers.
func (a *App) Daemons() []webapp.Daemon {
	args := strings.TrimSpace(a.Httpd + " " + a.HttpdArgs)
	up := max(time.Since(a.Started), 0)
	ds := make([]webapp.Daemon, 0, len(a.PIDs))
	workerRSS := []int{9_844, 11_216, 10_392, 9_628, 10_764}
	for i, pid := range a.PIDs {
		div := time.Duration(7420 + i*1361 + (pid % 197))
		d := webapp.Daemon{
			Started: a.Started, App: "movabletype", User: a.User, Comm: a.Comm, Args: args, PID: pid, PPID: a.PIDs[0],
			CPU: up / div, RSSKB: workerRSS[i%len(workerRSS)] + (pid%19)*12, VSZKB: 1_998_336 + (pid%11)*128,
		}
		if i == 0 {
			d.User, d.PPID, d.Ports, d.RSSKB, d.VSZKB = "root", 1, []int{a.Port}, 5_212, 9_712
			d.CPU = up / 3140
		}
		ds = append(ds, d)
	}
	return ds
}

// Sites returns Apache's listener.
func (a *App) Sites() []webapp.Site { return []webapp.Site{{App: a, Port: a.Port}} }

// HttpdCommand returns the httpd executable, which reports its version and
// refuses to start a second server on the port.
func (a *App) HttpdCommand() shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		for _, arg := range p.Args[1:] {
			switch arg {
			case "-v":
				p.Printf("Server version: %s\nServer built:   %s\n", a.ServerHeader, a.HttpdBuilt)
				return 0
			case "-t":
				p.Errorf("Syntax OK")
				return 0
			case "-M":
				p.Printf("Loaded Modules:\n core_module (static)\n so_module (static)\n mpm_event_module (shared)\n" +
					" authz_core_module (shared)\n mime_module (shared)\n dir_module (shared)\n alias_module (shared)\n" +
					" cgid_module (shared)\n rewrite_module (shared)\n")
				return 0
			default:
			}
		}
		p.Errorf("(98)Address already in use: AH00072: make_sock: could not bind to address 0.0.0.0:%d\n"+
			"no listening sockets available, shutting down\nAH00015: Unable to open logs", a.Port)
		return 1
	}
}

// Respond answers r as Apache with Movable Type's CGI scripts and static
// files, recording wizard submissions through run.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	p := path.Clean("/" + r.URL.Path)
	switch {
	case r.Method == http.MethodOptions:
		return webapp.Response{
			Status: http.StatusOK,
			Header: http.Header{
				"Server":         {a.ServerHeader},
				"Allow":          {"GET,POST,OPTIONS,HEAD"},
				"Content-Length": {"0"},
			},
		}
	case path.Base(p) == "mt-wizard.cgi" && strings.HasPrefix(p, "/cgi-bin/"):
		return a.wizard(r, body, run)
	case p == "/cgi-bin/mt/mt-xmlrpc.cgi":
		return a.xmlrpc(r, body, run)
	case p == "/cgi-bin/mt/mt.cgi" || p == "/cgi-bin/mt/mt-check.cgi":
		// With no mt-config.cgi yet, every MT script sends visitors to the wizard.
		h := a.cgiHeader()
		h["Location"] = []string{"/cgi-bin/mt/mt-wizard.cgi"}
		return webapp.Response{Status: http.StatusFound, Header: h, Body: []byte("")}
	case r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost:
		return a.apacheError(r, http.StatusMethodNotAllowed, "Method Not Allowed",
			"<p>The requested method "+html.EscapeString(r.Method)+" is not allowed for this URL.</p>")
	case p == "/" || p == "/index.html":
		return a.static(a.IndexHTML, "text/html")
	case strings.HasPrefix(p, "/mt-static/"):
		if s, ok := staticFiles[strings.TrimPrefix(p, "/mt-static/")]; ok {
			return a.static(s.body, s.contentType)
		}
	default:
	}
	return a.apacheError(r, http.StatusNotFound, "Not Found", "<p>The requested URL was not found on this server.</p>")
}

// wizard answers mt-wizard.cgi. Its mail step pipes a test message to the
// submitted sendmail_path through a shell, so the decoy runs any shell
// syntax in it, and the output precedes the page, as a child sharing the
// CGI's stdout would produce.
func (a *App) wizard(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	mode := webapp.FormValue(r, body, "__mode")
	sendmail := webapp.FormValue(r, body, "sendmail_path")
	script := html.EscapeString(r.URL.Path)
	if sendmail == "" {
		page := welcome(script)
		if mode == "optional" || mode == "cfg_email" {
			page = mailForm(script, "")
		}
		return webapp.Response{Status: http.StatusOK, Header: a.cgiHeader(), Body: []byte(page)}
	}
	cmd := ""
	if strings.ContainsAny(sendmail, ";|&`$\n<>") {
		cmd = sendmail + " -oi -t"
	}
	var out string
	if run != nil {
		out, _ = run("movabletype-wizard", a.User, cmd)
	}
	page := mailForm(script, `<p class="msg msg-success">Your email configuration is complete. `+
		`A test message was sent using `+html.EscapeString(sendmail)+`.</p>`)
	return webapp.Response{Status: http.StatusOK, Header: a.cgiHeader(), Body: []byte(out + page)}
}

func (a *App) cgiHeader() http.Header {
	return http.Header{
		"Server":          {a.ServerHeader},
		"Content-Type":    {"text/html; charset=utf-8"},
		"Cache-Control":   {"no-cache"},
		"Pragma":          {"no-cache"},
		"Expires":         {"-1"},
		"X-Frame-Options": {"SAMEORIGIN"},
		"Vary":            {"Accept-Encoding"},
	}
}

// static serves a file as Apache's core handler does.
func (a *App) static(body, contentType string) webapp.Response {
	mtime := a.Started.Add(-30 * 24 * time.Hour)
	return webapp.Response{Status: http.StatusOK, Body: []byte(body), Header: http.Header{
		"Server":         {a.ServerHeader},
		"Last-Modified":  {mtime.UTC().Format(http.TimeFormat)},
		"ETag":           {fmt.Sprintf(`"%x-%x"`, len(body), mtime.UnixMicro())},
		"Accept-Ranges":  {"bytes"},
		"Content-Length": {strconv.Itoa(len(body))},
		"Vary":           {"Accept-Encoding"},
		"Content-Type":   {contentType},
	}}
}

// apacheError renders Apache's built-in error page, signed as Debian and
// most distributions configure ServerSignature.
func (a *App) apacheError(r *http.Request, status int, title, msg string) webapp.Response {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		host = a.Hostname
	}
	body := `<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">` + "\n<html><head>\n<title>" + strconv.Itoa(status) + " " + title +
		"</title>\n</head><body>\n<h1>" + title + "</h1>\n" + msg + "\n<hr>\n<address>" + html.EscapeString(a.ServerHeader) +
		" Server at " + html.EscapeString(host) + " Port " + strconv.Itoa(a.Port) + "</address>\n</body></html>\n"
	h := http.Header{
		"Server":         {a.ServerHeader},
		"Content-Length": {strconv.Itoa(len(body))},
		"Content-Type":   {"text/html; charset=iso-8859-1"},
	}
	if status == http.StatusMethodNotAllowed {
		h["Allow"] = []string{"GET,POST,OPTIONS,HEAD"}
	}
	return webapp.Response{Status: status, Header: h, Body: []byte(body)}
}

// pageHead is the start of every wizard page.
func pageHead(title string) string {
	v := "?v=" + Version
	return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="X-UA-Compatible" content="IE=edge" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>` + title + ` | Movable Type</title>
  <link rel="icon" href="/mt-static/images/favicon.ico" type="image/ico" />
  <link rel="stylesheet" href="/mt-static/css/simple.css` + v + `" type="text/css" />
  <script src="/mt-static/jquery/jquery.min.js` + v + `"></script>
  <script src="/mt-static/js/common/Core.js` + v + `"></script>
</head>
<body id="wizard" class="wizard">
<div id="container" class="container-fluid">
  <header id="header"><h1 id="brand"><img src="/mt-static/images/logo/movable-type-logo.svg" alt="Movable Type" width="230" /></h1></header>
  <div id="content" class="row"><div class="col">
`
}

const pageFoot = `  </div></div>
</div>
</body>
</html>
`

func welcome(script string) string {
	return pageHead("Welcome to Movable Type") + `    <h2 id="page-title">Welcome to Movable Type</h2>
    <p>Before you can begin blogging, you must complete the installation process by initializing your database and configuring Movable Type.</p>
    <p>Movable Type requires Perl, a database, and a web server. This wizard will configure them for you.</p>
    <form method="post" action="` + script + `">
      <input type="hidden" name="__mode" value="pre_start" />
      <input type="hidden" name="step" value="configure" />
      <div class="actions-bar"><button type="submit" name="continue" class="action primary button btn btn-primary">Begin</button></div>
    </form>
` + pageFoot
}

func mailForm(script, msg string) string {
	return pageHead("Mail Configuration") + `    <h2 id="page-title">Mail Configuration</h2>
    ` + msg + `
    <p>Your mail configuration is complete. To check your settings, enter an address and send a test message.</p>
    <form method="post" action="` + script + `">
      <input type="hidden" name="__mode" value="optional" />
      <input type="hidden" name="step" value="optional" />
      <div class="form-group">
        <label for="mail_transfer">Send email via:</label>
        <select id="mail_transfer" name="mail_transfer" class="custom-select form-control">
          <option value="sendmail" selected="selected">Sendmail</option>
          <option value="smtp">SMTP Server</option>
        </select>
      </div>
      <div class="form-group">
        <label for="sendmail_path">sendmail Path</label>
        <input type="text" id="sendmail_path" name="sendmail_path" class="text full form-control" value="/usr/sbin/sendmail" />
        <small class="form-text text-muted">The physical file path for your sendmail binary.</small>
      </div>
      <div class="form-group">
        <label for="test_mail_address">Send Test Email To</label>
        <input type="text" id="test_mail_address" name="test_mail_address" class="text full form-control" value="" />
      </div>
      <div class="actions-bar">
        <button type="submit" name="test" value="1" class="action button btn btn-default">Send Test Email</button>
        <button type="submit" name="continue" value="1" class="action primary button btn btn-primary">Continue</button>
      </div>
    </form>
` + pageFoot
}

// staticFiles are the mt-static files the wizard references. The bodies are
// stand-ins of the right type.
var staticFiles = map[string]struct{ contentType, body string }{
	"css/simple.css": {"text/css", `@charset "utf-8";body.wizard{background:#f3f3f3;font-family:"Helvetica Neue",Arial,sans-serif;color:#333}` +
		`#container{max-width:640px;margin:40px auto;background:#fff;padding:20px 30px;border:1px solid #ddd}#brand img{display:block}` +
		`.actions-bar{margin-top:20px}.msg-success{background:#e6f4ea;padding:10px;border:1px solid #9cd2a8}` + "\n"},
	"jquery/jquery.min.js": {"application/javascript", "/*! jQuery v3.7.1 | (c) OpenJS Foundation and other contributors | jquery.org/license */\n" +
		`!function(e,t){"use strict";"object"==typeof module&&"object"==typeof module.exports?` +
		`module.exports=e.document?t(e,!0):function(e){return t(e)}:t(e)}("undefined"!=typeof window?window:this,function(e,t){});` + "\n"},
	"js/common/Core.js": {"application/javascript", "/*\n * Movable Type (r) (C) Six Apart Ltd. All Rights Reserved.\n" +
		" * This code cannot be redistributed without permission from www.sixapart.com.\n" +
		" * For more information, consult your Movable Type license.\n *\n * $Id$\n */\n" +
		"MT = window.MT || {};\nMT.Core = { version: \"" + Version + "\" };\n"},
	"images/logo/movable-type-logo.svg": {"image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 230 30">` +
		`<text x="0" y="22" font-family="Helvetica" font-size="22" fill="#333">Movable Type</text></svg>` + "\n"},
	"images/favicon.ico": {"image/vnd.microsoft.icon", "\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00" +
		"\x20\x00\x68\x04\x00\x00\x16\x00\x00\x00"},
	"mt.js": {"application/javascript", "/* Movable Type " + Version + " */\nvar MT = window.MT || {};\n"},
}
