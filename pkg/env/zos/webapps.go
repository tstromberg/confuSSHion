package zos

import (
	"encoding/json"
	"html"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Web services of a z/OS shop:
//   - z/OSMF on 443 (Liberty, HTTPS): /zosmf/info, the login page, and the
//     REST APIs (jobs, files, consoles, TSO) whose payloads are recorded.
//   - IBM HTTP Server on 80 serving IBM Host On-Demand, the Java applet
//     3270 emulator, with its HTTP Basic protected admin page.
//   - The Zowe API Mediation Layer gateway on 7554 (HTTPS).
const (
	ihsServer   = "IBM_HTTP_Server/9.0.5.19"
	zosmfFull   = "29.0"
	zoweVersion = "2.18.0"
	hodVersion  = "14.0.8"
	maxRecorded = 4096
)

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site {
	zosmf := &zosmfApp{e: e}
	return []webapp.Site{
		{App: zosmf, Port: 443, TLS: true},
		{App: &ihsApp{e: e}, Port: 80},
		{App: &zoweApp{e: e, zosmf: zosmf}, Port: 7554, TLS: true},
	}
}

// record logs a login attempt for user, if the request came from outside.
func record(run webapp.Runner, method, user string) {
	if run != nil {
		run(method, user, "")
	}
}

func clip(b []byte) string {
	return string(b[:min(len(b), maxRecorded)])
}

// textResponse is a response of type ctype; extra holds header name and
// value pairs.
func textResponse(status int, ctype, body string, extra ...string) webapp.Response {
	h := http.Header{"Content-Type": {ctype}}
	for i := 0; i+1 < len(extra); i += 2 {
		h.Set(extra[i], extra[i+1])
	}
	return webapp.Response{Status: status, Header: h, Body: []byte(body)}
}

// zosmfApp is z/OSMF on its Liberty server.
type zosmfApp struct{ e *Env }

func (a *zosmfApp) info() string {
	plugins := []struct{ id, name string }{
		{"HSMA310;PH62314;2024-08-14", "z/OS Operator Consoles"},
		{"HSMA310;PH62314;2024-08-14", "Workflows"},
		{"HSMA310;PH61904;2024-06-20", "Software Management"},
		{"HSMA310;PH60877;2024-04-02", "Incident Log"},
		{"HSMA310;PH62314;2024-08-14", "ISPF"},
		{"HSMA310;PH59811;2024-02-12", "Sysplex Management"},
		{"HSMA310;PH61904;2024-06-20", "Resource Monitoring"},
	}
	type plugin struct {
		Version string `json:"pluginVersion"`
		Name    string `json:"pluginDefaultName"`
		Status  string `json:"pluginStatus"`
	}
	ps := make([]plugin, 0, len(plugins))
	for _, p := range plugins {
		ps = append(ps, plugin{Version: p.id, Name: p.name, Status: "ACTIVE"})
	}
	out, err := json.Marshal(struct {
		SAFRealm    string   `json:"zosmf_saf_realm"`
		Port        string   `json:"zosmf_port"`
		FullVersion string   `json:"zosmf_full_version"`
		APIVersion  string   `json:"api_version"`
		ZOSVersion  string   `json:"zos_version"`
		Version     string   `json:"zosmf_version"`
		Hostname    string   `json:"zosmf_hostname"`
		Plugins     []plugin `json:"plugins"`
	}{
		SAFRealm: "SAFRealm", Port: "443", FullVersion: zosmfFull, Plugins: ps, APIVersion: "1",
		ZOSVersion: "04." + unameRelease, Version: strings.TrimSuffix(unameRelease, ".00"), Hostname: a.e.fqdn(),
	})
	if err != nil {
		return "{}"
	}
	return string(out)
}

func (a *zosmfApp) loginPage(msg string) string {
	errHTML := ""
	if msg != "" {
		errHTML = `<div class="izuLoginError" role="alert">` + html.EscapeString(msg) + `</div>`
	}
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="X-UA-Compatible" content="IE=edge">
<title>IBM z/OS Management Facility</title>
<link rel="stylesheet" href="/zosmf/IzuUICommon/css/izuLogin.css">
<link rel="icon" href="/zosmf/IzuUICommon/images/favicon.ico">
</head>
<body class="oneui">
<div id="izuWelcome">
  <div class="izuBrand"><span class="izuIBM">IBM</span> z/OS Management Facility</div>
  <div class="izuHost">` + html.EscapeString(a.e.fqdn()) + `</div>
  <form id="izuLoginForm" name="izuLoginForm" method="post" action="/zosmf/LogOnPanel.jsp" autocomplete="off">
    <input type="hidden" name="requestType" value="Login">
    ` + errHTML + `
    <label for="username">User ID</label>
    <input id="username" name="username" type="text" maxlength="8">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" maxlength="100">
    <input id="izuLoginButton" type="submit" value="Log in">
  </form>
  <div class="izuCopyright">Licensed Materials - Property of IBM. 5650-ZOS &copy; Copyright IBM Corp. 2009, 2023.</div>
</div>
<script src="/zosmf/IzuUICommon/js/izuLogin.js"></script>
</body>
</html>
`
}

func unauthorized() webapp.Response {
	return webapp.Response{Status: http.StatusUnauthorized, Header: http.Header{
		"Www-Authenticate":       {`Basic realm="SAFRealm"`},
		"Content-Type":           {"text/html;charset=ISO-8859-1"},
		"Content-Language":       {"en-US"},
		"X-Content-Type-Options": {"nosniff"},
	}, Body: []byte("Error 401: SRVE0295E: Error reported: 401\n")}
}

// Respond implements webapp.App.
func (a *zosmfApp) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	p := path.Clean("/" + r.URL.Path)
	user, _, hasAuth := r.BasicAuth()
	if hasAuth {
		record(run, "zosmf-login", user)
	}
	switch {
	case p == "/":
		return textResponse(http.StatusFound, "text/html", "", "Location", "/zosmf/")
	case p == "/zosmf/info":
		return textResponse(http.StatusOK, "application/json; charset=UTF-8", a.info())
	case p == "/zosmf" || p == "/zosmf/LogOnPanel.jsp" && r.Method == http.MethodGet:
		return textResponse(http.StatusOK, "text/html;charset=UTF-8", a.loginPage(""), "Cache-Control", "no-store")
	case p == "/zosmf/LogOnPanel.jsp":
		u := webapp.FormValue(r, body, "username")
		record(run, "zosmf-login", u)
		page := a.loginPage("The user ID or password is not valid.")
		return textResponse(http.StatusOK, "text/html;charset=UTF-8", page, "Cache-Control", "no-store")
	case strings.HasPrefix(p, "/zosmf/restjobs/jobs") && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		if len(body) > 0 {
			webapp.RecordArtifact(r, "zosmf-restjobs.jcl", body)
			webapp.RecordSubmission(r, run, "zosmf-submit", user, clip(body))
		}
		return unauthorized()
	case strings.HasPrefix(p, "/zosmf/restfiles/") && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		if len(body) > 0 {
			webapp.RecordScript(r, path.Base(p), body)
			webapp.RecordSubmission(r, run, "zosmf-restfiles", user, p+"\n"+clip(body))
		}
		return unauthorized()
	case strings.HasPrefix(p, "/zosmf/restconsoles/") || strings.HasPrefix(p, "/zosmf/tsoApp"):
		if len(body) > 0 {
			webapp.RecordSubmission(r, run, "zosmf-console", user, p+"\n"+clip(body))
		}
		return unauthorized()
	case strings.HasPrefix(p, "/zosmf/"):
		return unauthorized()
	default:
		return textResponse(http.StatusNotFound, "text/html;charset=ISO-8859-1",
			"Error 404: java.io.FileNotFoundException: SRVE0190E: File not found: "+html.EscapeString(p)+"\n",
			"Content-Language", "en-US", "X-Content-Type-Options", "nosniff")
	}
}

// ihsApp is the IBM HTTP Server serving Host On-Demand.
type ihsApp struct{ e *Env }

// hodJars are the Host On-Demand applet archives the client pages load.
var hodJars = map[string]int64{
	"habase.jar": 1843712, "hodbase.jar": 2412544, "hodimg.jar": 611328, "ha3270.jar": 1036288,
	"hacp.jar": 284672, "hassl.jar": 905216, "hodcfg.jar": 512000,
}

const hodArchive = "habase.jar,hodbase.jar,hodimg.jar,ha3270.jar,hacp.jar,hassl.jar"

func (a *ihsApp) pages() map[string]string {
	host := a.e.fqdn()
	return map[string]string{
		"/": `<html><head><title>` + a.e.Config.Hostname + ` - Mainframe Web Services</title></head>
<body bgcolor="#ffffff">
<h2>` + a.e.Config.Hostname + ` Mainframe Web Services</h2>
<ul>
<li><a href="/hod/HODMain.html">Host On-Demand 3270 sessions</a></li>
<li><a href="https://` + host + `/zosmf/">z/OS Management Facility</a></li>
</ul>
<p><small>Problems? Call the Service Desk at x4400. Unauthorized access is prohibited.</small></p>
</body></html>
`,
		"/hod/HODMain.html": `<HTML>
<HEAD>
<META http-equiv="Content-Type" content="text/html; charset=iso-8859-1">
<TITLE>Host On-Demand</TITLE>
</HEAD>
<BODY BGCOLOR="#FFFFFF">
<H1>IBM Host On-Demand</H1>
<P>Version ` + hodVersion + `</P>
<TABLE BORDER="0" CELLPADDING="4">
<TR><TD><A HREF="HOD.html">Host On-Demand client</A></TD><TD>Start a 3270 session to ` + a.e.Config.Hostname + ` (TSO, CICS, IMS)</TD></TR>
<TR><TD><A HREF="HODCached.html">Cached client</A></TD><TD>Install the client in the Java cache</TD></TR>
<TR><TD><A HREF="HODAdmin.html">Administration client</A></TD><TD>Configure users, groups and sessions</TD></TR>
</TABLE>
<P><SMALL>Licensed Materials - Property of IBM. (C) Copyright IBM Corp. 1997, 2023. All Rights Reserved.</SMALL></P>
</BODY>
</HTML>
`,
		"/hod/HOD.html": a.appletPage("Host On-Demand", "com.ibm.eNetwork.HOD.HostOnDemand", "3270 Display"),
		"/hod/HODCached.html": a.appletPage("Host On-Demand Cached Client", "com.ibm.eNetwork.HOD.cached.wscache.Cached",
			"Cached"),
	}
}

func (a *ihsApp) appletPage(title, class, mode string) string {
	return `<HTML>
<HEAD>
<META http-equiv="Content-Type" content="text/html; charset=iso-8859-1">
<TITLE>` + title + `</TITLE>
<SCRIPT LANGUAGE="JavaScript">
function hodCheckJava() {
  if (!navigator.javaEnabled()) {
    document.getElementById("nojava").style.display = "block";
  }
}
</SCRIPT>
</HEAD>
<BODY BGCOLOR="#FFFFFF" onLoad="hodCheckJava()">
<DIV ID="nojava" STYLE="display:none">Host On-Demand requires a Java-enabled browser.
Use the Host On-Demand Web Start client or contact the Service Desk.</DIV>
<APPLET CODE="` + class + `.class" CODEBASE="/hod/" ARCHIVE="` + hodArchive + `"
        NAME="HOD" WIDTH="100%" HEIGHT="100%" MAYSCRIPT>
<PARAM NAME="ParameterFile" VALUE="HODData/HOD/params.txt">
<PARAM NAME="CachedClient" VALUE="false">
<PARAM NAME="SessionType" VALUE="` + mode + `">
<PARAM NAME="Host" VALUE="` + a.e.fqdn() + `">
<PARAM NAME="Port" VALUE="23">
<PARAM NAME="ServiceManagerPort" VALUE="8999">
<PARAM NAME="HostCodePage" VALUE="037">
<PARAM NAME="ScreenSize" VALUE="2">
<PARAM NAME="cabbase" VALUE="hodbase.cab">
Your browser does not support Java applets.
</APPLET>
</BODY>
</HTML>
`
}

func notFound(p string) webapp.Response {
	return textResponse(http.StatusNotFound, "text/html; charset=iso-8859-1", `<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>404 Not Found</title>
</head><body>
<h1>Not Found</h1>
<p>The requested URL `+html.EscapeString(p)+` was not found on this server.</p>
</body></html>
`, "Server", ihsServer)
}

// Respond implements webapp.App.
func (a *ihsApp) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	p := path.Clean("/" + r.URL.Path)
	if strings.EqualFold(p, "/hod") {
		return textResponse(http.StatusMovedPermanently, "text/html; charset=iso-8859-1", "", "Location", "/hod/HODMain.html", "Server", ihsServer)
	}
	if strings.HasPrefix(p, "/hod/HODAdmin") {
		user, _, ok := r.BasicAuth()
		if ok {
			record(run, "hod-admin-login", user)
		}
		return textResponse(http.StatusUnauthorized, "text/html; charset=iso-8859-1", `<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>401 Unauthorized</title>
</head><body>
<h1>Unauthorized</h1>
<p>This server could not verify that you
are authorized to access the document
requested.  Either you supplied the wrong
credentials (e.g., bad password), or your
browser doesn't understand how to supply
the credentials required.</p>
</body></html>
`, "Server", ihsServer, "WWW-Authenticate", `Basic realm="Host On-Demand Administration (RACF)"`)
	}
	if r.Method == http.MethodPost && len(body) > 0 {
		webapp.RecordSubmission(r, run, "ihs-post", "WEBSRV", p+"\n"+clip(body))
	}
	if page, ok := a.pages()[p]; ok {
		return textResponse(http.StatusOK, "text/html", page, "Server", ihsServer,
			"Last-Modified", time.Date(2024, 3, 17, 7, 40, 0, 0, time.UTC).Format(http.TimeFormat))
	}
	if size, ok := hodJars[path.Base(p)]; ok && path.Dir(p) == "/hod" {
		b := make([]byte, min(size, webapp.MaxReadBytes))
		copy(b, webapp.MagicJar)
		return webapp.Response{Status: http.StatusOK, Header: http.Header{
			"Content-Type": {"application/java-archive"}, "Server": {ihsServer},
			"Last-Modified": {time.Date(2024, 3, 17, 7, 40, 0, 0, time.UTC).Format(http.TimeFormat)},
		}, Body: b}
	}
	return notFound(p)
}

// zoweApp is the Zowe API Mediation Layer gateway.
type zoweApp struct {
	e     *Env
	zosmf *zosmfApp
}

func zoweError(status int, number, content, key string) webapp.Response {
	out, err := json.Marshal(map[string][]map[string]string{"messages": {{
		"messageType": "ERROR", "messageNumber": number, "messageContent": content, "messageKey": key,
	}}})
	if err != nil {
		out = []byte("{}")
	}
	return textResponse(status, "application/json", string(out))
}

// Respond implements webapp.App.
func (a *zoweApp) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	p := path.Clean("/" + r.URL.Path)
	switch {
	case p == "/":
		return textResponse(http.StatusFound, "text/html", "", "Location", "/apicatalog/ui/v1/")
	case p == "/gateway/api/v1/auth/login" || p == "/gateway/auth/login":
		var creds struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		_ = json.Unmarshal(body, &creds) //nolint:errcheck // a malformed body is a failed login
		if u, _, ok := r.BasicAuth(); ok && creds.Username == "" {
			creds.Username = u
		}
		record(run, "zowe-login", creds.Username)
		return zoweError(http.StatusUnauthorized, "ZWEAG120E",
			"Invalid username or password for URL '"+p+"'", "org.zowe.apiml.security.login.invalidCredentials")
	case p == "/application/version" || p == "/gateway/version":
		return textResponse(http.StatusOK, "application/json",
			`{"zowe":{"version":"`+zoweVersion+`","buildNumber":"1074","commitHash":"8b3a2d6"},`+
				`"apiml":{"version":"2.18.6","buildNumber":"3311","commitHash":"c41d2e9"}}`)
	case strings.HasPrefix(p, "/apicatalog/ui/v1"):
		return textResponse(http.StatusOK, "text/html", `<!doctype html><html lang="en"><head><meta charset="utf-8">`+
			`<title>API Catalog</title><link rel="icon" href="/apicatalog/ui/v1/favicon.ico"></head>`+
			`<body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div>`+
			`<script src="/apicatalog/ui/v1/static/js/main.4c1d7f2e.js"></script></body></html>`)
	case strings.HasPrefix(p, "/ibmzosmf/api/v1/"):
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/" + strings.TrimPrefix(p, "/ibmzosmf/api/v1/")
		resp := a.zosmf.Respond(r2, body, run)
		if resp.Status == http.StatusUnauthorized {
			return zoweError(http.StatusUnauthorized, "ZWEAO402E",
				"The request has not been applied because it lacks valid authentication credentials.", "org.zowe.apiml.security.authRequired")
		}
		return resp
	default:
		return zoweError(http.StatusNotFound, "ZWEAM104E",
			"The endpoint you are looking for '"+p+"' could not be located", "org.zowe.apiml.common.endPointNotFound")
	}
}

// addWebFiles installs the web servers' configuration, content, and logs.
func (e *Env) addWebFiles(files *tree) {
	now := time.Now().UTC()
	for _, d := range []string{"/etc/websrv1", "/etc/websrv1/conf", "/etc/websrv1/logs", "/etc/websrv1/htdocs"} {
		files.dir(d, "WEBSRV", "WEBGRP", 0o755)
	}
	files.file("/etc/websrv1/conf/httpd.conf", "WEBSRV", "WEBGRP", 0o644, `# IBM HTTP Server 9.0 for z/OS - instance websrv1
ServerRoot "/etc/websrv1"
PidFile logs/httpd.pid
Listen 80
User WEBSRV
Group WEBGRP
ServerName `+e.fqdn()+`
ServerTokens Prod
ServerSignature Off
LoadModule authnz_saf_module modules/mod_authnz_saf.so
LoadModule authz_core_module modules/mod_authz_core.so
DocumentRoot "/etc/websrv1/htdocs"
Alias /hod "/usr/lpp/HOD/hostondemand/HOD"
<Directory "/usr/lpp/HOD/hostondemand/HOD">
    Options None
    AllowOverride None
    Require all granted
    CharsetSourceEnc IBM-1047
    CharsetDefault ISO8859-1
</Directory>
<Location /hod/HODAdmin.html>
    AuthType Basic
    AuthName "Host On-Demand Administration (RACF)"
    AuthBasicProvider saf
    Require saf-group SYSPROG
</Location>
ErrorLog logs/error_log
LogLevel warn
CustomLog logs/access_log common
`)
	ihs := &ihsApp{e: e}
	files.file("/etc/websrv1/htdocs/index.html", "WEBSRV", "WEBGRP", 0o644, ihs.pages()["/"])
	hod := "/usr/lpp/HOD/hostondemand/HOD"
	for p, body := range ihs.pages() {
		if strings.HasPrefix(p, "/hod/") {
			files.file(hod+strings.TrimPrefix(p, "/hod"), "OMVSKERN", "SYS1", 0o644, body)
		}
	}
	for name, size := range hodJars {
		files.nodes[hod+"/"+name] = newSynthetic("OMVSKERN", "SYS1", files.mtime, webapp.MagicJar, size)
	}
	files.file(hod+"/HODAdmin.html", "OMVSKERN", "SYS1", 0o644,
		ihs.appletPage("Host On-Demand Administration", "com.ibm.eNetwork.HOD.admin.HODAdmin", "Admin"))
	files.dir("/usr/lpp/HOD/hostondemand/private", "WEBSRV", "WEBGRP", 0o750)
	files.file("/usr/lpp/HOD/hostondemand/private/NCoDServices.properties", "WEBSRV", "WEBGRP", 0o640,
		"# Host On-Demand Service Manager\nNCServicePort=8999\nConfigServerPort=8999\nRedirectorEnabled=false\n"+
			"LDAPEnabled=false\nUserAuth=native\n")
	ny := e.TimeZone()
	clf := func(ago time.Duration, from, req, tail string) string {
		return from + " - - [" + now.Add(-ago).In(ny).Format("02/Jan/2006:15:04:05 -0700") + `] "` + req + ` HTTP/1.1" ` + tail
	}
	files.fileAt("/etc/websrv1/logs/access_log", "WEBSRV", "WEBGRP", 0o640, now.Add(-20*time.Minute), strings.Join([]string{
		clf(26*time.Hour, "10.20.8.41", "GET /hod/HODMain.html", "200 1187"),
		clf(26*time.Hour-3*time.Second, "10.20.8.41", "GET /hod/HOD.html", "200 1694"),
		clf(26*time.Hour-4*time.Second, "10.20.8.41", "GET /hod/habase.jar", "304 -"),
		clf(9*time.Hour, "10.20.9.77", "GET /hod/HODAdmin.html", "401 381"),
		clf(20*time.Minute, "10.20.8.63", "GET /hod/HODMain.html", "200 1187"),
	}, "\n")+"\n")
	files.fileAt("/etc/websrv1/logs/error_log", "WEBSRV", "WEBGRP", 0o640, e.BootTime.Add(5*time.Minute),
		"["+e.BootTime.Add(5*time.Minute).In(ny).Format("Mon Jan 02 15:04:05.000000 2006")+"] [mpm_zos:notice] [pid 117440520] "+
			"AH00489: "+ihsServer+" configured -- resuming normal operations\n")
	files.dir("/global/zosmf/data", "IZUSVR", "IZUADMIN", 0o750)
	files.dir("/global/zosmf/data/logs", "IZUSVR", "IZUADMIN", 0o750)
	files.fileAt("/global/zosmf/data/logs/IZUG0.log", "IZUSVR", "IZUADMIN", 0o640, now.Add(-3*time.Hour),
		e.BootTime.Add(9*time.Minute).In(ny).Format("2006-01-02T15:04:05.000-07:00")+
			" IZUG400I The z/OSMF Web application services are initialized.\n")
	files.fileAt("/global/zowe/logs/zwe-start.log", "ZWESVUSR", "ZWEADMIN", 0o640, e.BootTime.Add(11*time.Minute),
		e.BootTime.Add(6*time.Minute).In(ny).Format("2006-01-02 15:04:05")+
			" <ZWELS:16842766> ZWESVUSR INFO (zwe-internal-start-prepare) Zowe version: v"+zoweVersion+"\n"+
			e.BootTime.Add(11*time.Minute).In(ny).Format("2006-01-02 15:04:05")+
			" <ZWELS:16842766> ZWESVUSR INFO (zwe-internal-start-component) starting gateway on port 7554\n")
}
