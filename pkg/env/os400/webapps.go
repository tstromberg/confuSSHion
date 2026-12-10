package os400

import (
	"fmt"
	"html"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Ports of the HTTP servers. The *ADMIN server (ADMIN job) answers on 2001
// and 2010 and sends the root to IBM Navigator for i, which the ADMIN1
// Liberty server runs on 2002 and 2003; Web Administration for i stays at
// /HTTPAdmin on 2001. The ERPWEB instance of IBM HTTP Server for i serves
// the customer portal on 80 and 443.
const (
	adminPort    = 2001
	adminTLSPort = 2010
	navPort      = 2002
	navTLSPort   = 2003
)

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site {
	admin := &adminApp{env: e}
	nav := &navigatorApp{env: e}
	erp := &erpWebApp{env: e}
	return []webapp.Site{
		{App: admin, Port: adminPort},
		{App: admin, Port: adminTLSPort, TLS: true},
		{App: nav, Port: navPort},
		{App: nav, Port: navTLSPort, TLS: true},
		{App: erp, Port: 80},
		{App: erp, Port: 443, TLS: true},
	}
}

// seedWeb adds the HTTP servers' configuration, documents, and logs.
func (e *Env) seedWeb(nodes map[string]*vfs.Node) {
	created := time.Date(2022, 10, 5, 18, 1, 44, 0, time.UTC)
	t := tree{nodes: nodes, mtime: created}
	host := e.Config.Hostname + "." + e.Config.Domain
	t.file("/www/ERPWEB/conf/httpd.conf", "qtmhhttp", "0", 0o644, created.AddDate(2, 1, 3),
		"# Configuration originally created by Create HTTP Server wizard on Wed Oct 05 2022 13:01:44 CDT\n"+
			"Listen *:80\nListen *:443\nDocumentRoot /www/ERPWEB/htdocs\nTraceEnable Off\nOptions -FollowSymLinks\n"+
			"LogFormat \"%h %T %l %u %t \\\"%r\\\" %>s %b \\\"%{Referer}i\\\" \\\"%{User-Agent}i\\\"\" combined\n"+
			"LogFormat \"%{Cookie}n \\\"%r\\\" %t\" cookie\nLogFormat \"%{User-agent}i\" agent\nLogFormat \"%{Referer}i -> %U\" referer\n"+
			"LogFormat \"%h %l %u %t \\\"%r\\\" %>s %b\" common\nCustomLog logs/access_log combined\n"+
			"LogMaint logs/access_log 7 0\nLogMaint logs/error_log 7 0\nErrorLog logs/error_log\n"+
			"ServerName "+host+"\nServerSignature Off\n"+
			"ScriptAliasMatch ^/cgi-bin/(.*)\\.pgm /QSYS.LIB/ERPWEB.LIB/$1.PGM\n"+
			"<Directory />\n   Require all denied\n</Directory>\n"+
			"<Directory /www/ERPWEB/htdocs>\n   Require all granted\n</Directory>\n"+
			"<Directory /QSYS.LIB/ERPWEB.LIB>\n   Require all granted\n   ServerUserID WEBERP\n</Directory>\n"+
			"# 2016 tn5250j applet page for the branches - DM: remove after ACS rollout\n"+
			"Alias /tn5250/ /www/ERPWEB/htdocs/tn5250/\n"+
			"<VirtualHost *:443>\n   SSLEnable\n   SSLAppName QIBM_HTTP_SERVER_ERPWEB\n</VirtualHost>\n")
	t.file("/www/ERPWEB/htdocs/index.html", "qtmhhttp", "0", 0o644, created.AddDate(1, 4, 0), erpIndexHTML)
	t.file("/www/ERPWEB/htdocs/tn5250/index.html", "qtmhhttp", "0", 0o644, time.Date(2016, 3, 2, 15, 12, 0, 0, time.UTC),
		tn5250HTML(host))
	t.synthetic("/www/ERPWEB/htdocs/tn5250/tn5250j.jar", "qtmhhttp", 0o644, jarMagic, tn5250jSize)
	// The logs roll at midnight shop time: yesterday's file is closed and
	// today's holds what has come in since.
	day, today := localDay(e.built, 1, 0, 0), localDay(e.built, 0, 0, 0)
	stamp := func(t time.Time) string { return t.In(shopZone).Format("060102") }
	t.file("/www/ERPWEB/logs/access_log.Q1"+stamp(day)+"00", "qtmhhttp", "0", 0o644, day.Add(23*time.Hour+59*time.Minute),
		erpAccessLog(day, e.built))
	t.file("/www/ERPWEB/logs/access_log.Q1"+stamp(today)+"00", "qtmhhttp", "0", 0o644, e.built,
		erpAccessLog(today, e.built))
	t.file("/www/ERPWEB/logs/error_log.Q1"+stamp(day)+"00", "qtmhhttp", "0", 0o644, day.Add(19*time.Hour),
		"["+day.Add(19*time.Hour).In(shopZone).Format("Mon Jan 02 15:04:05 2006")+"] [error] [client 10.20.4.211] "+
			"ZSRV_MSG0024: Error in file /QSYS.LIB/ERPWEB.LIB/ORDINQ.PGM: script not found or unable to stat\n")
	t.file("/QIBM/ProdData/HTTPA/admin/conf/admin-ibm.conf", "qsys", "0", 0o644, created,
		"# IBM Web Administration for i - do not edit\nListen *:2001\nListen *:2010\n"+
			"RewriteEngine On\nRewriteCond %{SERVER_PORT} =2001\nRewriteRule ^/$ http://%{SERVER_NAME}:2002/Navigator/ [R,L]\n"+
			"RewriteCond %{SERVER_PORT} =2010\nRewriteRule ^/$ https://%{SERVER_NAME}:2003/Navigator/ [R,L]\n"+
			"ProxyPass /HTTPAdmin http://127.0.0.1:2005/HTTPAdmin\n")
	t.file("/QIBM/UserData/HTTPA/admin/logs/access_log.Q1"+stamp(day)+"00", "qtmhhttp", "0", 0o644, day.Add(22*time.Hour),
		fmt.Sprintf("10.20.4.31 0 - - [%s] \"GET / HTTP/1.1\" 302 233 \"-\" \"%s\"\n"+
			"10.20.4.31 0 - DMUELLER [%s] \"GET /HTTPAdmin/ HTTP/1.1\" 200 4180 \"-\" \"%s\"\n",
			clf(day.Add(8*time.Hour+2*time.Minute)), "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
			clf(day.Add(8*time.Hour+3*time.Minute)), "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"))
}

// tn5250jSize is the size of the tn5250j 0.7.x applet jar.
const tn5250jSize = 1_284_377

// clf formats t as the common log format does, in shop time.
func clf(t time.Time) string { return t.In(shopZone).Format("02/Jan/2006:15:04:05 -0700") }

// erpAccessLog returns the ERP site's log for the shop day starting at
// day, up to now.
func erpAccessLog(day, now time.Time) string {
	const (
		win10 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
		ie11  = "Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko"
		java7 = "Mozilla/4.0 (Windows 7 6.1) Java/1.7.0_80"
	)
	type hit struct {
		host, req, ua string
		at            time.Duration
		code, size    int
	}
	hits := []hit{
		{at: 7*time.Hour + 2*time.Minute, host: "10.20.4.140", req: "GET / HTTP/1.1", code: 200, size: len(erpIndexHTML), ua: win10},
		{at: 7*time.Hour + 2*time.Minute, host: "10.20.4.140", req: "GET /cgi-bin/ordinq.pgm?ord=4810333 HTTP/1.1", code: 200, size: 1873, ua: win10},
		{at: 9*time.Hour + 41*time.Minute, host: "172.16.30.12", req: "GET /tn5250/ HTTP/1.1", code: 200, size: 1124, ua: ie11},
		{at: 9*time.Hour + 41*time.Minute, host: "172.16.30.12", req: "GET /tn5250/tn5250j.jar HTTP/1.1", code: 200, size: tn5250jSize, ua: java7},
		{at: 13*time.Hour + 15*time.Minute, host: "10.20.4.140", req: "POST /cgi-bin/cuslogin.pgm HTTP/1.1", code: 200, size: 1402, ua: win10},
		{
			at: 19*time.Hour + 6*time.Minute, host: "10.20.4.211", req: "GET /cgi-bin/ordinq.pgm?ord=1%27%20OR%201=1-- HTTP/1.1",
			code: 500, size: 528, ua: "sqlmap/1.8.2#stable (https://sqlmap.org)",
		},
	}
	var b strings.Builder
	for i := range hits {
		h := &hits[i]
		if day.Add(h.at).After(now) {
			break
		}
		fmt.Fprintf(&b, "%s 0 - - [%s] \"%s\" %d %d \"-\" \"%s\"\n",
			h.host, clf(day.Add(h.at)), h.req, h.code, h.size, h.ua)
	}
	return b.String()
}

// apacheHeaders are what IBM HTTP Server for i sends.
func apacheHeaders(contentType string) http.Header {
	return http.Header{
		"Date":         {time.Now().UTC().Format(http.TimeFormat)},
		"Server":       {"Apache"},
		"Content-Type": {contentType},
	}
}

// hostOf returns the host name a request was sent to, without the port.
func hostOf(r *http.Request, fallback string) string {
	h := r.Host
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	if h == "" {
		return fallback
	}
	return h
}

func notFound(r *http.Request) webapp.Response {
	body := "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n" +
		"<h1>Not Found</h1>\n<p>The requested URL " + html.EscapeString(r.URL.Path) + " was not found on this server.</p>\n</body></html>\n"
	return webapp.Response{Status: http.StatusNotFound, Header: apacheHeaders("text/html; charset=iso-8859-1"), Body: []byte(body)}
}

func forbidden(r *http.Request) webapp.Response {
	body := "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>403 Forbidden</title>\n</head><body>\n" +
		"<h1>Forbidden</h1>\n<p>You don't have permission to access " + html.EscapeString(r.URL.Path) + "\non this server.</p>\n</body></html>\n"
	return webapp.Response{Status: http.StatusForbidden, Header: apacheHeaders("text/html; charset=iso-8859-1"), Body: []byte(body)}
}

func redirect(location string) webapp.Response {
	body := "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>302 Found</title>\n</head><body>\n" +
		"<h1>Found</h1>\n<p>The document has moved <a href=\"" + html.EscapeString(location) + "\">here</a>.</p>\n</body></html>\n"
	h := apacheHeaders("text/html; charset=iso-8859-1")
	h["Location"] = []string{location}
	return webapp.Response{Status: http.StatusFound, Header: h, Body: []byte(body)}
}

// signOnError is what IBM i reports for a sign-on with user and a wrong
// password: CPF2204 for no such profile, CPF22E3 for a disabled one, and
// CPF22E2 otherwise.
func (e *Env) signOnError(r *http.Request, user string) string {
	user = strings.ToUpper(strings.TrimSpace(user))
	if user == "" {
		return "CPF2204: User profile *N not found."
	}
	data, err, ok := webapp.ReadFile(r, "root", usrprfPath(user))
	var p profile
	found := false
	if ok && err == nil {
		p, found = decodeProfile(data)
	} else if !ok {
		defs := profileDefs(e.built)
		for i := range defs {
			if defs[i].Name == user {
				p, found = defs[i], true
			}
		}
	}
	switch {
	case !found:
		return "CPF2204: User profile " + user + " not found."
	case p.Status == "*DISABLED":
		return "CPF22E3: User profile " + user + " is disabled."
	case p.Password == "*NONE":
		return "CPF22E5: No password associated with user " + user + "."
	default:
		return "CPF22E2: Password not correct for user profile " + user + "."
	}
}

// adminApp is the *ADMIN instance of IBM HTTP Server for i.
type adminApp struct{ env *Env }

func (a *adminApp) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	tls := r.TLS != nil
	p := path.Clean("/" + r.URL.Path)
	host := hostOf(r, a.env.Config.Hostname)
	switch {
	case p == "/" || p == "/index.html":
		if tls {
			return redirect("https://" + host + ":" + strconv.Itoa(navTLSPort) + "/Navigator/")
		}
		return redirect("http://" + host + ":" + strconv.Itoa(navPort) + "/Navigator/")
	case p == "/HTTPAdmin" && !strings.HasSuffix(r.URL.Path, "/"):
		return redirect(scheme(tls) + "://" + host + ":" + strconv.Itoa(portOf(tls)) + "/HTTPAdmin/")
	case p == "/HTTPAdmin" || p == "/HTTPAdmin/login.jsp":
		return htmlPage(http.StatusOK, httpAdminLogin(""))
	case p == "/HTTPAdmin/j_security_check" && r.Method == http.MethodPost:
		user := webapp.FormValue(r, body, "j_username")
		if run != nil {
			run("ibmi-httpadmin-login", strings.ToUpper(user), "")
		}
		return htmlPage(http.StatusOK, httpAdminLogin(a.env.signOnError(r, user)))
	case strings.HasPrefix(p, "/HTTPAdmin/"):
		if run != nil {
			webapp.RecordSubmission(r, run, "ibmi-httpadmin", "QTMHHTTP", r.URL.RequestURI())
		}
		return redirect(scheme(tls) + "://" + host + ":" + strconv.Itoa(portOf(tls)) + "/HTTPAdmin/login.jsp")
	case strings.HasPrefix(p, "/ibm/console"):
		return notFound(r)
	default:
		return notFound(r)
	}
}

func scheme(tls bool) string {
	if tls {
		return "https"
	}
	return "http"
}

func portOf(tls bool) int {
	if tls {
		return adminTLSPort
	}
	return adminPort
}

func htmlPage(status int, body string) webapp.Response {
	return webapp.Response{Status: status, Header: apacheHeaders("text/html; charset=UTF-8"), Body: []byte(body)}
}

func httpAdminLogin(errMsg string) string {
	msg := ""
	if errMsg != "" {
		msg = "<div class=\"error\" role=\"alert\">" + html.EscapeString(errMsg) + "</div>\n"
	}
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>IBM Web Administration for i</title>
<link rel="stylesheet" type="text/css" href="/HTTPAdmin/css/login.css">
</head>
<body>
<div class="banner"><span class="product">IBM Web Administration for i</span></div>
<div class="login">
<h1>Sign in</h1>
` + msg + `<form name="loginForm" method="post" action="/HTTPAdmin/j_security_check" autocomplete="off">
<label for="j_username">User ID</label>
<input type="text" id="j_username" name="j_username" maxlength="10" autofocus>
<label for="j_password">Password</label>
<input type="password" id="j_password" name="j_password" maxlength="128">
<input type="submit" value="Sign in">
</form>
<p class="copyright">Licensed Materials - Property of IBM Corp. &copy; IBM Corporation and other(s) 1999, 2022.</p>
</div>
</body>
</html>
`
}

// navigatorApp is IBM Navigator for i on the ADMIN1 server.
type navigatorApp struct{ env *Env }

func (a *navigatorApp) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	p := path.Clean("/" + r.URL.Path)
	hdr := func(ct string) http.Header {
		return http.Header{
			"Content-Type": {ct}, "Content-Language": {"en-US"}, "X-Frame-Options": {"SAMEORIGIN"},
			"Cache-Control": {"no-store"}, "Date": {time.Now().UTC().Format(http.TimeFormat)},
		}
	}
	switch {
	case p == "/" || p == "/Navigator" && !strings.HasSuffix(r.URL.Path, "/"):
		return webapp.Response{Status: http.StatusFound, Header: withLocation(hdr("text/html"), "/Navigator/")}
	case p == "/Navigator":
		return webapp.Response{Status: http.StatusFound, Header: withLocation(hdr("text/html"), "/Navigator/login")}
	case p == "/Navigator/login" && r.Method == http.MethodPost:
		user := webapp.FormValue(r, body, "user", "username", "userid")
		if run != nil {
			run("ibmi-navigator-login", strings.ToUpper(user), "")
		}
		msg := a.env.signOnError(r, user)
		return webapp.Response{
			Status: http.StatusUnauthorized, Header: hdr("application/json"),
			Body: []byte(`{"success":false,"msg":"` + strings.ReplaceAll(msg, `"`, `\"`) + `"}`),
		}
	case p == "/Navigator/login":
		return webapp.Response{Status: http.StatusOK, Header: hdr("text/html;charset=UTF-8"), Body: []byte(navigatorLogin(a.env.systemName()))}
	case strings.HasPrefix(p, "/Navigator/"):
		if run != nil {
			webapp.RecordSubmission(r, run, "ibmi-navigator", "QLWISVR", r.URL.RequestURI())
		}
		return webapp.Response{
			Status: http.StatusUnauthorized, Header: hdr("application/json"),
			Body: []byte(`{"success":false,"msg":"Session is not valid. Sign in again."}`),
		}
	default:
		return webapp.Response{
			Status: http.StatusNotFound, Header: hdr("text/html;charset=ISO-8859-1"),
			Body: []byte("Error 404: java.io.FileNotFoundException: SRVE0190E: File not found: " + html.EscapeString(p) + "\n"),
		}
	}
}

func withLocation(h http.Header, loc string) http.Header {
	h["Location"] = []string{loc}
	return h
}

func navigatorLogin(sys string) string {
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>IBM Navigator for i</title>
<link rel="icon" href="/Navigator/favicon.ico">
<link href="/Navigator/css/app.4f1c2e7b.css" rel="stylesheet">
</head>
<body>
<noscript><strong>IBM Navigator for i requires JavaScript to be enabled.</strong></noscript>
<div id="app">
<form class="login-form" method="post" action="/Navigator/login">
<h1>IBM Navigator for i</h1>
<p class="system">System: ` + html.EscapeString(sys) + `</p>
<label for="user">User ID</label><input id="user" name="user" type="text" maxlength="10">
<label for="password">Password</label><input id="password" name="password" type="password">
<button type="submit">Log in</button>
</form>
</div>
<script src="/Navigator/js/chunk-vendors.9d2a71c0.js"></script>
<script src="/Navigator/js/app.a83e5f12.js"></script>
</body>
</html>
`
}

// erpWebApp is the ERPWEB instance: the customer portal, its RPG CGI
// programs, and the forgotten tn5250j applet page.
type erpWebApp struct{ env *Env }

const erpIndexHTML = `<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
<html>
<head>
<title>Great Lakes Industrial Supply - Customer Portal</title>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1">
</head>
<body bgcolor="#FFFFFF">
<table width="760" border="0" cellpadding="4">
<tr><td bgcolor="#003366"><font color="#FFFFFF" face="Arial" size="5"><b>Great Lakes Industrial Supply</b></font></td></tr>
<tr><td><font face="Arial" size="2">
<p>Welcome to the customer portal. Check the status of an order, or sign in to see your account.</p>
<form method="get" action="/cgi-bin/ordinq.pgm">Order number: <input type="text" name="ord" size="10" maxlength="9">
<input type="submit" value="Check status"></form>
<p><a href="/cgi-bin/cuslogin.pgm">Customer sign in</a></p>
<p><font size="1">Branch users: <a href="/tn5250/">5250 terminal (Java)</a></font></p>
</font></td></tr>
</table>
</body>
</html>
`

func tn5250HTML(host string) string {
	return `<html>
<head><title>GLIS 5250 Terminal</title></head>
<body bgcolor="#000000" text="#00FF00">
<center>
<applet code="org.tn5250j.My5250Applet" archive="tn5250j.jar" codebase="/tn5250/" width="800" height="600">
<param name="host" value="` + host + `">
<param name="-p" value="23">
<param name="-cp" value="37">
<param name="-dn" value="BRANCH">
<param name="-e" value="">
Your browser does not support Java applets. Ask the help desk for IBM i Access Client Solutions.
</applet>
</center>
</body>
</html>
`
}

func (a *erpWebApp) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	raw := r.URL.RequestURI()
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "..") || strings.Contains(lower, "%2e%2e") || strings.Contains(lower, "/qsys.lib") ||
		strings.Contains(lower, "/qopensys") {
		if run != nil {
			webapp.RecordSubmission(r, run, "ibmi-erpweb-traversal", "QTMHHTTP", raw)
		}
		return forbidden(r)
	}
	p := path.Clean("/" + r.URL.Path)
	switch strings.ToLower(p) {
	case "/", "/index.html":
		return a.static(r, "/www/ERPWEB/htdocs/index.html", "text/html", []byte(erpIndexHTML))
	case "/robots.txt":
		return a.static(r, "/www/ERPWEB/htdocs/robots.txt", "text/plain", []byte("User-agent: *\nDisallow: /cgi-bin/\n"))
	case "/tn5250", "/tn5250/", "/tn5250/index.html":
		if !strings.HasSuffix(r.URL.Path, "/") && !strings.HasSuffix(r.URL.Path, ".html") {
			return redirect(scheme(r.TLS != nil) + "://" + hostOf(r, a.env.Config.Hostname) + "/tn5250/")
		}
		host := a.env.Config.Hostname + "." + a.env.Config.Domain
		return a.static(r, "/www/ERPWEB/htdocs/tn5250/index.html", "text/html", []byte(tn5250HTML(host)))
	case "/tn5250/tn5250j.jar":
		if run != nil {
			run("ibmi-tn5250j-applet", "QTMHHTTP", "")
		}
		jar := make([]byte, tn5250jSize)
		copy(jar, jarMagic)
		h := apacheHeaders("application/java-archive")
		h["Last-Modified"] = []string{time.Date(2016, 3, 2, 15, 12, 0, 0, time.UTC).Format(http.TimeFormat)}
		return webapp.Response{Status: http.StatusOK, Header: h, Body: jar}
	case "/cgi-bin/ordinq.pgm":
		return a.orderInquiry(r, body, run)
	case "/cgi-bin/cuslogin.pgm":
		return a.customerLogin(r, body, run)
	default:
		if strings.HasPrefix(strings.ToLower(p), "/cgi-bin/") {
			if run != nil {
				webapp.RecordSubmission(r, run, "ibmi-erpweb-cgi", "WEBERP", raw)
			}
			return htmlPage(http.StatusInternalServerError, cgiError())
		}
		return notFound(r)
	}
}

// static serves a document from the visitor's view of the IFS, so that
// changes made over SSH show, falling back to the base content.
func (*erpWebApp) static(r *http.Request, vfsPath, ct string, fallback []byte) webapp.Response {
	data := fallback
	if b, err, ok := webapp.ReadFile(r, "qtmhhttp", vfsPath); ok && err == nil {
		data = b
	}
	h := apacheHeaders(ct)
	h["Accept-Ranges"] = []string{"bytes"}
	return webapp.Response{Status: http.StatusOK, Header: h, Body: data}
}

func cgiError() string {
	return "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>500 Internal Server Error</title>\n</head><body>\n" +
		"<h1>Internal Server Error</h1>\n<p>The server encountered an internal error or\nmisconfiguration and was unable to complete\n" +
		"your request.</p>\n</body></html>\n"
}

// suspicious reports input no order number or customer would contain.
func suspicious(v string) bool {
	return strings.ContainsAny(v, "'\";|`$<>(){}") || strings.Contains(strings.ToLower(v), "select") ||
		strings.Contains(strings.ToLower(v), "union")
}

func (a *erpWebApp) orderInquiry(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	ord := webapp.FormValue(r, body, "ord", "order", "ohord")
	if suspicious(ord) {
		if run != nil {
			webapp.RecordSubmission(r, run, "ibmi-erpweb-ordinq", "WEBERP", ord)
		}
		return htmlPage(http.StatusInternalServerError, cgiError())
	}
	var row []string
	for _, tb := range erpTables(a.env.built) {
		if tb.Name != "ORDHDR" {
			continue
		}
		for _, rr := range tb.Rows {
			if rr[0] == strings.TrimSpace(ord) {
				row = rr
			}
		}
	}
	status := map[string]string{"O": "Open", "A": "Allocated", "S": "Shipped", "I": "Invoiced", "B": "Backordered"}
	var res string
	switch {
	case ord == "":
		res = "<p>Enter an order number.</p>"
	case row == nil:
		res = "<p>Order " + html.EscapeString(ord) + " was not found. Check the number on your confirmation.</p>"
	default:
		res = fmt.Sprintf("<table border=\"1\" cellpadding=\"3\"><tr><th>Order</th><th>Date</th><th>Your PO</th><th>Status</th></tr>"+
			"<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr></table>", row[0], row[2], html.EscapeString(row[6]), status[row[3]])
	}
	return htmlPage(http.StatusOK, "<html><head><title>Order Status</title></head><body><font face=\"Arial\" size=\"2\">\n"+
		"<h3>Order Status</h3>\n"+res+"\n<p><a href=\"/\">Back</a></p></font></body></html>\n")
}

func (*erpWebApp) customerLogin(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	form := "<form method=\"post\" action=\"/cgi-bin/cuslogin.pgm\">" +
		"Customer number: <input type=\"text\" name=\"cust\" size=\"10\" maxlength=\"8\"><br>\n" +
		"Password: <input type=\"password\" name=\"pwd\" size=\"10\" maxlength=\"10\"><br>\n<input type=\"submit\" value=\"Sign in\"></form>\n"
	msg := ""
	if r.Method == http.MethodPost {
		cust := webapp.FormValue(r, body, "cust", "user", "username")
		if run != nil {
			if suspicious(cust) {
				webapp.RecordSubmission(r, run, "ibmi-erpweb-cuslogin", "WEBERP", cust)
			} else {
				run("ibmi-erpweb-login", strings.ToUpper(cust), "")
			}
		}
		msg = "<p><font color=\"#CC0000\">Customer number or password not valid.</font></p>\n"
	}
	return htmlPage(http.StatusOK, "<html><head><title>Customer Sign In</title></head><body><font face=\"Arial\" size=\"2\">\n"+
		"<h3>Customer Sign In</h3>\n"+msg+form+"</font></body></html>\n")
}
