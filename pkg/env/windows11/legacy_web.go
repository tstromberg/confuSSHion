package windows11

import (
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/iis"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// legacyWinWebApp simulates period-authentic HTTP servers for vintage Windows
// flavors: WinHTTPD 1.4 (Win 3.11), Personal Web Server 4.0 (Win 95 OSR2),
// IIS 1.0 (NT 3.51), and IIS 4.0 (NT 4.0 SP6a).
type legacyWinWebApp struct {
	Started      time.Time
	ContentMTime time.Time
	Kind         string // "winhttpd", "pws4", "iis1", "iis4"
	Hostname     string
	ServerHeader string
	ExePath      string
	Comm         string
	Args         string
	DocRoot      string
	ScriptsDir   string
	LogPath      string
	User         string
	Group        string
	IndexHTML    string
	IndexFile    string
	PID          int
	TLS          bool
	UnicodeBait  bool
	SupportsASP  bool
	HTTP11       bool
}

func flavorInstallTime(raw string, fallback time.Time) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	for _, layout := range []string{"1/2/2006, 3:04:05 PM", "01/02/2006, 3:04:05 PM"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return fallback
}

func newLegacyWinWeb(kind string, started, contentMTime time.Time, hostname string) *legacyWinWebApp {
	if contentMTime.IsZero() {
		contentMTime = started
	}
	upper := strings.ToUpper(hostname)
	switch kind {
	case "winhttpd":
		return &legacyWinWebApp{
			Started:      started,
			ContentMTime: contentMTime,
			Kind:         kind,
			Hostname:     hostname,
			ServerHeader: "NCSA/1.3 (WinHTTPD/1.4)",
			ExePath:      `C:\HTTPD\HTTPD.EXE`,
			Comm:         "HTTPD.EXE",
			Args:         `C:\HTTPD\HTTPD.EXE -f C:\HTTPD\CONF\HTTPD.CNF`,
			DocRoot:      `C:\HTTPD\HTDOCS`,
			ScriptsDir:   `C:\HTTPD\CGI-DOS`,
			LogPath:      `C:\HTTPD\LOGS\ACCESS.LOG`,
			User:         "user",
			Group:        "WORKGROUP",
			IndexFile:    "INDEX.HTM",
			PID:          42,
			IndexHTML: fmt.Sprintf(`<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<HTML><HEAD><TITLE>Windows for Workgroups 3.11 - %s</TITLE></HEAD>
<BODY>
<H1>Welcome to %s</H1>
<P>This workstation is running <B>WinHTTPD 1.4</B> (NCSA HTTPd for Windows 3.1x) over Microsoft TCP/IP-32.</P>
<UL>
<LI><A HREF="/cgi-dos/status.bat">System Status (DOS CGI)</A>
<LI><A HREF="/cgi-win/win-c-sample.exe">Windows CGI Demo</A>
</UL>
<HR><ADDRESS>WinHTTPD/1.4 on Windows for Workgroups 3.11</ADDRESS>
</BODY></HTML>
`, html.EscapeString(upper), html.EscapeString(upper)),
		}
	case "pws4":
		return &legacyWinWebApp{
			Started:      started,
			ContentMTime: contentMTime,
			Kind:         kind,
			Hostname:     hostname,
			ServerHeader: "Microsoft-PWS-95/4.0",
			ExePath:      `C:\WINDOWS\SYSTEM\inetsrv\inetinfo.exe`,
			Comm:         "inetinfo.exe",
			Args:         `C:\WINDOWS\SYSTEM\inetsrv\inetinfo.exe`,
			DocRoot:      `C:\Inetpub\wwwroot`,
			ScriptsDir:   `C:\Inetpub\scripts`,
			LogPath:      `C:\WINDOWS\SYSTEM\LogFiles\W3SVC1\ex960824.log`,
			User:         "user",
			Group:        "WORKGROUP",
			IndexFile:    "Default.htm",
			PID:          112,
			SupportsASP:  true,
			HTTP11:       true,
			IndexHTML: fmt.Sprintf(`<html><head><title>Microsoft Personal Web Server</title></head>
<body bgcolor="#FFFFFF">
<h1>Microsoft Personal Web Server 4.0</h1>
<p>Host: <b>%s</b> (Windows 95 OSR2)</p>
<p>Your Personal Web Server is up and running. Place HTML and ASP pages in <code>C:\Inetpub\wwwroot</code>.</p>
<hr><small>Microsoft-PWS-95/4.0</small>
</body></html>
`, html.EscapeString(upper)),
		}
	case "iis1":
		return &legacyWinWebApp{
			Started:      started,
			ContentMTime: contentMTime,
			Kind:         kind,
			Hostname:     hostname,
			ServerHeader: "Microsoft-IIS/1.0",
			ExePath:      `C:\WINNT35\system32\inetsrv\inetinfo.exe`,
			Comm:         "inetinfo.exe",
			Args:         `C:\WINNT35\system32\inetsrv\inetinfo.exe -e w3svc`,
			DocRoot:      `C:\InetPub\wwwroot`,
			ScriptsDir:   `C:\InetPub\scripts`,
			LogPath:      `C:\WINNT35\system32\LogFiles\in950901.log`,
			User:         systemUser.Name,
			Group:        systemUser.Group,
			IndexFile:    "Default.htm",
			PID:          184,
			IndexHTML: fmt.Sprintf(`<html><head><title>Microsoft Internet Information Server 1.0</title></head>
<body>
<h1>Microsoft Internet Information Server</h1>
<p>Server: <b>%s</b> running Windows NT Server 3.51 (Service Pack 5).</p>
<p>Default document root: <code>C:\InetPub\wwwroot</code></p>
<hr><address>Microsoft-IIS/1.0</address>
</body></html>
`, html.EscapeString(upper)),
		}
	default: // "iis4"
		return &legacyWinWebApp{
			Started:      started,
			ContentMTime: contentMTime,
			Kind:         "iis4",
			Hostname:     hostname,
			ServerHeader: "Microsoft-IIS/4.0",
			ExePath:      `C:\WINNT\system32\inetsrv\inetinfo.exe`,
			Comm:         "inetinfo.exe",
			Args:         `C:\WINNT\system32\inetsrv\inetinfo.exe -e w3svc`,
			DocRoot:      `C:\Inetpub\wwwroot`,
			ScriptsDir:   `C:\Inetpub\scripts`,
			LogPath:      `C:\WINNT\system32\LogFiles\W3SVC1\ex991130.log`,
			User:         systemUser.Name,
			Group:        systemUser.Group,
			IndexFile:    "Default.htm",
			PID:          216,
			TLS:          true,
			UnicodeBait:  true,
			SupportsASP:  true,
			HTTP11:       true,
			IndexHTML: fmt.Sprintf(`<html><head><title>Under Construction</title></head>
<body bgcolor="#FFFFFF">
<h2>Under Construction</h2>
<p>The site you were trying to reach does not currently have a default page. It may be in the process of being upgraded.</p>
<p>Host: <b>%s</b> &mdash; Microsoft Internet Information Server 4.0 (Windows NT 4.0 SP6a)</p>
<hr><small>Microsoft-IIS/4.0</small>
</body></html>
`, html.EscapeString(upper)),
		}
	}
}

func (a *legacyWinWebApp) Sites() []webapp.Site {
	sites := []webapp.Site{{App: a, Port: 80}}
	if a.TLS {
		sites = append(sites, webapp.Site{App: a, Port: 443, TLS: true})
	}
	return sites
}

func (a *legacyWinWebApp) Daemons() []webapp.Daemon {
	ports := []int{80}
	if a.TLS {
		ports = append(ports, 443)
	}
	return []webapp.Daemon{
		{
			PID:     a.PID,
			PPID:    48,
			User:    a.User,
			Comm:    a.Comm,
			Args:    a.Args,
			Started: a.Started,
			CPU:     22 * time.Second,
			RSSKB:   4_820,
			VSZKB:   14_200,
			Ports:   ports,
		},
	}
}

func (a *legacyWinWebApp) Seed(nodes map[string]*vfs.Node, mtime time.Time) {
	files := webapp.Files{
		Nodes: nodes,
		Owner: a.User,
		Group: a.Group,
		MTime: mtime,
	}
	files.Synthetic(webapp.VFSPath(a.ExePath), a.User, a.Group, 0o755, webapp.MagicPE, 49_152)
	files.Dir(webapp.VFSPath(a.DocRoot), a.User, a.Group, 0o775)
	files.Dir(webapp.VFSPath(a.ScriptsDir), a.User, a.Group, 0o775)
	files.File(webapp.VFSPath(a.DocRoot+`\`+a.IndexFile), a.User, a.Group, 0o664, a.IndexHTML)
	files.File(webapp.VFSPath(a.LogPath), a.User, a.Group, 0o644,
		fmt.Sprintf("127.0.0.1 - - [%s] \"GET / HTTP/1.0\" 200 %d\r\n",
			a.Started.UTC().Format("02/Jan/2006:15:04:05 +0000"), len(a.IndexHTML)))

	switch a.Kind {
	case "winhttpd":
		files.Dir(webapp.VFSPath(`C:\HTTPD\CGI-WIN`), a.User, a.Group, 0o775)
		files.Synthetic(webapp.VFSPath(`C:\HTTPD\CGI-WIN\WIN-C.EXE`), a.User, a.Group, 0o755, webapp.MagicPE, 18_432)
		files.File(webapp.VFSPath(`C:\HTTPD\CONF\HTTPD.CNF`), a.User, a.Group, 0o644,
			"ServerType standalone\r\nPort 80\r\nServerRoot C:/HTTPD\r\n"+
				"DocumentRoot C:/HTTPD/HTDOCS\r\nErrorLog logs/error.log\r\n")
		files.File(webapp.VFSPath(`C:\HTTPD\CONF\SRM.CNF`), a.User, a.Group, 0o644,
			"DocumentRoot C:/HTTPD/HTDOCS\r\nDirectoryIndex INDEX.HTM\r\n"+
				"ScriptAlias /cgi-dos/ C:/HTTPD/CGI-DOS/\r\n"+
				"ScriptAlias /cgi-win/ C:/HTTPD/CGI-WIN/\r\n")
		files.File(webapp.VFSPath(`C:\HTTPD\CGI-DOS\STATUS.BAT`), a.User, a.Group, 0o644,
			"@echo off\r\necho Content-type: text/plain\r\necho.\r\nver\r\nmem\r\n")
		files.File(webapp.VFSPath(`C:\HTTPD\LOGS\ERROR.LOG`), a.User, a.Group, 0o644,
			"[WinHTTPD 1.4] Server started on port 80\r\n")
	case "iis1":
		files.Dir(webapp.VFSPath(a.ScriptsDir+`\samples`), a.User, a.Group, 0o775)
		files.File(webapp.VFSPath(a.ScriptsDir+`\samples\sample.idc`), a.User, a.Group, 0o644,
			"Datasource: CorpODBC\r\nTemplate: sample.htx\r\nSQLStatement: SELECT Name, Dept FROM Directory\r\n")
		files.File(webapp.VFSPath(a.ScriptsDir+`\samples\sample.htx`), a.User, a.Group, 0o644,
			"<html><body><%begindetail%><%Name%><br><%enddetail%></body></html>\r\n")
		files.File(webapp.VFSPath(a.ScriptsDir+`\test.bat`), a.User, a.Group, 0o644,
			"@echo off\r\necho Content-Type: text/plain\r\necho.\r\nver\r\n")
	case "pws4", "iis4":
		files.File(webapp.VFSPath(a.DocRoot+`\_vti_inf.html`), a.User, a.Group, 0o644, frontPageInfoHTML)
		files.File(webapp.VFSPath(a.DocRoot+`\default.asp`), a.User, a.Group, 0o644,
			"<%@ Language=VBScript %>\r\n<% Response.Write(\"Active Server Pages ready\") %>\r\n")
		files.File(webapp.VFSPath(`C:\Inetpub\iissamples\exair\howitworks\codebrws.asp`), a.User, a.Group, 0o644,
			"<%@ Language=VBScript %>\r\n<% REM IIS Sample Source Viewer %>\r\n")
		if a.UnicodeBait {
			files.Synthetic(webapp.VFSPath(`C:\Program Files\Common Files\System\msadc\msadcs.dll`), a.User, a.Group, 0o755, webapp.MagicPE, 114_688)
			files.File(webapp.VFSPath(a.ScriptsDir+`\iisadmin\default.htm`), a.User, a.Group, 0o644,
				"<html><body>IIS 4.0 Administration</body></html>\r\n")
		}
	default:
	}
}

const frontPageInfoHTML = `<html><head><title>FrontPage Configuration Information</title></head>
<body>
<!-- FrontPage Configuration Information
 FPVersion="3.0.2.1706"
 FPShtmlScriptUrl="_vti_bin/shtml.dll"
 FPAuthorScriptUrl="_vti_bin/_vti_aut/author.dll"
 FPAdminScriptUrl="_vti_bin/_vti_adm/admin.dll"
-->
</body></html>
`

var (
	reLegacyCmdQuery = regexp.MustCompile(`(?i)(?:/c|\+)(.+)$`)
	reLegacyASPCmd   = regexp.MustCompile(
		`(?i)(?:WScript\.Shell|Server\.CreateObject).*(?:Run|Exec)\s*\(\s*["'](?:cmd(?:\.exe)?\s*/c\s*)?([^"']+)["']`,
	)
)

func (a *legacyWinWebApp) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	rawTarget := r.URL.RequestURI()
	if r.RequestURI != "" {
		rawTarget = r.RequestURI
	}
	lowerRaw := strings.ToLower(rawTarget)

	if resp, handled := a.handleMethod(r); handled {
		return resp
	}
	if resp, handled := a.handleLegacyProbes(r, rawTarget, lowerRaw, run); handled {
		return resp
	}

	cleanPath := path.Clean("/" + r.URL.Path)
	lower := strings.ToLower(cleanPath)

	// Check VFS document root first so attacker edits/defacements to default pages take effect.
	if lower == "/" {
		if resp, ok := a.serveDocRootFile(r, body, "/"+a.IndexFile, run, true); ok {
			return resp
		}
		return a.staticResp(r, "text/html", []byte(a.IndexHTML), "/"+a.IndexFile)
	}
	if resp, ok := a.serveDocRootFile(r, body, cleanPath, run, false); ok {
		return resp
	}

	switch lower {
	case "/index.htm", "/index.html", "/default.htm", "/default.html":
		return a.staticResp(r, "text/html", []byte(a.IndexHTML), "/"+a.IndexFile)
	case "/default.asp":
		if a.SupportsASP {
			return a.aspResp(http.StatusOK, a.IndexHTML)
		}
	default:
	}

	return a.notFound(r)
}

func (a *legacyWinWebApp) handleLegacyProbes(
	r *http.Request, rawTarget, lowerRaw string, run webapp.Runner,
) (webapp.Response, bool) {
	if a.UnicodeBait {
		if resp, ok := a.handleIIS4Probes(r, rawTarget, lowerRaw, run); ok {
			return resp, true
		}
	}
	if a.SupportsASP {
		if resp, ok := a.handleASPProbes(r, rawTarget, lowerRaw, run); ok {
			return resp, true
		}
	}
	if a.Kind == "winhttpd" {
		if resp, ok := a.handleWinHTTPDProbes(r, rawTarget, run); ok {
			return resp, true
		}
	}
	if a.Kind == "iis1" {
		if resp, ok := a.handleIIS1Probes(r, rawTarget, run); ok {
			return resp, true
		}
	}
	return webapp.Response{}, false
}

func (a *legacyWinWebApp) handleIIS4Probes(
	r *http.Request, rawTarget, lowerRaw string, run webapp.Runner,
) (webapp.Response, bool) {
	isTraversal := strings.Contains(lowerRaw, "%c0%af") || strings.Contains(lowerRaw, "%c1%9c") ||
		strings.Contains(lowerRaw, "%255c") || strings.Contains(lowerRaw, "%252f") ||
		strings.Contains(lowerRaw, "cmd.exe")
	if isTraversal {
		cmd := extractIIS4TraversalCmd(r.URL.RawQuery)
		if cmd != "" && run != nil {
			res := webapp.RunResult(r, run, "iis4-unicode", a.User, cmd)
			return a.resp(http.StatusOK, "text/plain", res.Stdout+res.Stderr), true
		}
		if run != nil {
			webapp.RecordSubmission(r, run, "iis4-unicode", a.User, rawTarget)
		}
		return a.resp(http.StatusOK, "text/plain", "CGI Error\r\nThe specified CGI application misbehaved.\r\n"), true
	}
	if strings.Contains(lowerRaw, "msadcs.dll") {
		if run != nil {
			webapp.RecordSubmission(r, run, "iis4-rds", a.User, rawTarget)
		}
		h := a.baseHeaders("application/x-varg")
		return webapp.Response{
			Status: http.StatusOK,
			Body:   []byte("ADCClientVersion:01.06\r\nContent-Type: multipart/mixed; boundary=!ADM!@#@!RDS\r\n"),
			Header: h,
		}, true
	}
	lowerPath := strings.ToLower(r.URL.Path)
	if strings.HasSuffix(lowerPath, ".ida") || strings.HasSuffix(lowerPath, ".idq") || strings.HasSuffix(lowerPath, ".htr") {
		if run != nil {
			webapp.RecordSubmission(r, run, "iis4-isapi", a.User, rawTarget)
		}
		return a.resp(http.StatusInternalServerError, "text/html",
			"<html><head><title>Error</title></head><body><h1>HTTP/1.1 500 Server Error</h1>"+
				"<p>The parameter is incorrect.</p></body></html>\r\n"), true
	}
	return webapp.Response{}, false
}

func (a *legacyWinWebApp) handleASPProbes(
	r *http.Request, rawTarget, lowerRaw string, run webapp.Runner,
) (webapp.Response, bool) {
	lowerPath := strings.ToLower(r.URL.Path)
	if lowerPath == "/_vti_inf.html" {
		return a.staticResp(r, "text/html", []byte(frontPageInfoHTML), "/_vti_inf.html"), true
	}
	if strings.HasPrefix(lowerPath, "/_vti_bin/") {
		if run != nil {
			webapp.RecordSubmission(r, run, a.Kind+"-frontpage", a.User, rawTarget)
		}
		return a.resp(http.StatusOK, "text/html",
			"<html><head><title>FrontPage Error</title></head><body>"+
				"<h1>FrontPage Run-Time Component Page</h1></body></html>\r\n"), true
	}
	if strings.Contains(lowerPath, "codebrws.asp") || strings.Contains(lowerPath, "showcode.asp") {
		if run != nil {
			webapp.RecordSubmission(r, run, a.Kind+"-sample-probe", a.User, rawTarget)
		}
		return a.aspResp(http.StatusOK,
			"<html><body><pre>&lt;%@ Language=VBScript %&gt;\r\n"+
				"&lt;% Response.Write(\"Active Server Pages ready\") %&gt;</pre></body></html>\r\n"), true
	}
	if strings.Contains(lowerRaw, "::$data") || strings.HasSuffix(lowerPath, ".asp.") {
		if run != nil {
			webapp.RecordSubmission(r, run, a.Kind+"-asp-source", a.User, rawTarget)
		}
		return a.resp(http.StatusOK, "text/plain",
			"<%@ Language=VBScript %>\r\n<% Response.Write(\"Active Server Pages ready\") %>\r\n"), true
	}
	return webapp.Response{}, false
}

func (a *legacyWinWebApp) handleWinHTTPDProbes(r *http.Request, rawTarget string, run webapp.Runner) (webapp.Response, bool) {
	lowerPath := strings.ToLower(path.Clean("/" + r.URL.Path))
	switch {
	case strings.HasPrefix(lowerPath, "/cgi-dos/"):
		if run != nil {
			res := webapp.RunResult(r, run, "winhttpd-cgi", a.User, "ver")
			return a.resp(http.StatusOK, "text/plain", res.Stdout), true
		}
		return a.resp(http.StatusOK, "text/plain", "MS-DOS Version 6.22\r\n"), true
	case strings.HasPrefix(lowerPath, "/cgi-win/"):
		if run != nil {
			webapp.RecordSubmission(r, run, "winhttpd-cgi", a.User, rawTarget)
		}
		return a.resp(http.StatusOK, "text/html",
			"<HTML><HEAD><TITLE>WinHTTPD CGI Output</TITLE></HEAD><BODY>WinHTTPD 1.4 CGI-WIN OK</BODY></HTML>\r\n"), true
	case lowerPath == "/conf/httpd.cnf" || lowerPath == "/conf/srm.cnf":
		if run != nil {
			webapp.RecordSubmission(r, run, "winhttpd-conf", a.User, rawTarget)
		}
		vfsPath := webapp.VFSPath(`C:\HTTPD` + strings.ReplaceAll(strings.ToUpper(lowerPath), "/", `\`))
		if data, err, ok := webapp.ReadFile(r, a.User, vfsPath); ok && err == nil {
			return a.resp(http.StatusOK, "text/plain", string(data)), true
		}
	default:
	}
	return webapp.Response{}, false
}

func (a *legacyWinWebApp) handleIIS1Probes(r *http.Request, rawTarget string, run webapp.Runner) (webapp.Response, bool) {
	lowerPath := strings.ToLower(path.Clean("/" + r.URL.Path))
	if !strings.HasPrefix(lowerPath, "/scripts/") {
		return webapp.Response{}, false
	}
	if strings.HasSuffix(lowerPath, ".bat") || strings.HasSuffix(lowerPath, ".cmd") {
		cmd := extractIIS4TraversalCmd(r.URL.RawQuery)
		if cmd == "" {
			cmd = "ver"
		}
		if run != nil {
			res := webapp.RunResult(r, run, "iis1-cgi", a.User, cmd)
			return a.resp(http.StatusOK, "text/plain", res.Stdout+res.Stderr), true
		}
		return a.resp(http.StatusOK, "text/plain", "Windows NT Version 3.51\r\n"), true
	}
	if strings.HasSuffix(lowerPath, ".idc") || strings.Contains(lowerPath, "httpodbc.dll") {
		if run != nil {
			webapp.RecordSubmission(r, run, "iis1-idc", a.User, rawTarget)
		}
		return a.resp(http.StatusOK, "text/html",
			"<html><head><title>Error Performing Query</title></head>"+
				"<body><h1>Error Performing Query</h1><p>[State=IM002][Error=0] Data source name not found.</p></body></html>\r\n"), true
	}
	return webapp.Response{}, false
}

func extractIIS4TraversalCmd(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	q := strings.ReplaceAll(rawQuery, "+", " ")
	if dec, err := url.QueryUnescape(q); err == nil {
		q = dec
	}
	q = strings.TrimSpace(q)
	if strings.HasPrefix(strings.ToLower(q), "/c ") {
		return strings.TrimSpace(q[3:])
	}
	if m := reLegacyCmdQuery.FindStringSubmatch(q); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return q
}

func (a *legacyWinWebApp) serveDocRootFile(
	r *http.Request, body []byte, cleanPath string, run webapp.Runner, isDefaultDoc bool,
) (webapp.Response, bool) {
	rel := strings.TrimPrefix(cleanPath, "/")
	if rel == "" || strings.Contains(rel, "..") {
		return webapp.Response{}, false
	}
	vfsPath := path.Clean(webapp.VFSPath(a.DocRoot) + "/" + rel)
	data, err, hasFS := webapp.ReadFile(r, a.User, vfsPath)
	if hasFS && errors.Is(err, vfs.ErrIsDir) && !isDefaultDoc && a.HTTP11 && strings.HasSuffix(r.URL.Path, "/") {
		// IIS 4.0 / PWS 4.0 serve an existing directory's default document,
		// or deny the listing when it has none.
		if resp, ok := a.serveDocRootFile(r, body, cleanPath+"/"+a.IndexFile, run, true); ok {
			return resp, true
		}
		return a.resp(http.StatusForbidden, "text/html",
			"<html><head><title>Directory Listing Denied</title></head>"+
				"<body><h1>Directory Listing Denied</h1>"+
				"<p>This Virtual Directory does not allow contents to be listed.</p></body></html>\r\n"), true
	}
	if !hasFS || err != nil {
		return webapp.Response{}, false
	}
	lower := strings.ToLower(cleanPath)
	isScript := strings.HasSuffix(lower, ".bat") || strings.HasSuffix(lower, ".cgi") ||
		(a.SupportsASP && strings.HasSuffix(lower, ".asp"))
	if isScript {
		var cmd string
		if m := reLegacyASPCmd.FindStringSubmatch(string(data)); len(m) == 2 {
			cmd = strings.TrimSpace(m[1])
		}
		if cmd == "" {
			for _, k := range []string{"cmd", "c", "exec", "command"} {
				if v := xpParamValue(r, body, k); v != "" {
					cmd = v
					break
				}
			}
		}
		var out string
		if cmd != "" && run != nil {
			res := webapp.RunResult(r, run, a.Kind+"-webshell", a.User, cmd)
			out = res.Stdout + res.Stderr
		} else if run != nil {
			webapp.RecordSubmission(r, run, a.Kind+"-webshell", a.User, "requested "+cleanPath)
		}
		if a.SupportsASP && strings.HasSuffix(lower, ".asp") {
			return a.aspResp(http.StatusOK, out), true
		}
		return a.resp(http.StatusOK, "text/html", out), true
	}
	ct := "application/octet-stream"
	switch {
	case strings.HasSuffix(lower, ".htm"), strings.HasSuffix(lower, ".html"):
		ct = "text/html"
	case strings.HasSuffix(lower, ".txt"), strings.HasSuffix(lower, ".log"):
		ct = "text/plain"
	default:
	}
	return a.staticResp(r, ct, data, cleanPath), true
}

func (a *legacyWinWebApp) baseHeaders(contentType string) http.Header {
	h := http.Header{
		"Content-Type": {contentType},
		"Server":       {a.ServerHeader},
		"Date":         {time.Now().UTC().Format(http.TimeFormat)},
	}
	if a.Kind == "winhttpd" {
		h["Mime-Version"] = []string{"1.0"}
	}
	return h
}

// staticResp serves a static file, which these servers send only for GET
// and HEAD.
func (a *legacyWinWebApp) staticResp(r *http.Request, contentType string, body []byte, contentLoc string) webapp.Response {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if !a.HTTP11 {
			return a.notImplemented(r)
		}
		resp := a.errorResp(http.StatusMethodNotAllowed, "405 Method Not Allowed",
			"The requested method "+r.Method+" is not allowed for URL "+r.URL.Path+".")
		resp.Header["Allow"] = []string{"OPTIONS, TRACE, GET, HEAD"}
		return resp
	}
	h := a.baseHeaders(contentType)
	mtime := a.ContentMTime
	if mtime.IsZero() {
		mtime = a.Started
	}
	h["Last-Modified"] = []string{mtime.UTC().Format(http.TimeFormat)}
	if a.HTTP11 {
		h["Accept-Ranges"] = []string{"bytes"}
		h["ETag"] = []string{iis.ETag(mtime, int(mtime.Unix()&0xfff))}
		if contentLoc != "" {
			host := r.Host
			if host == "" {
				host = strings.ToLower(a.Hostname)
			}
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			h["Content-Location"] = []string{scheme + "://" + host + contentLoc}
		}
	}
	return webapp.Response{Status: http.StatusOK, Body: body, Header: h}
}

func (a *legacyWinWebApp) aspResp(status int, body string) webapp.Response {
	h := a.baseHeaders("text/html")
	h["Cache-Control"] = []string{"private"}
	h["Set-Cookie"] = []string{"ASPSESSIONIDQSQQTRDC=KJFHBKNDJEMMGLPAOICNEBHA; path=/"}
	return webapp.Response{Status: status, Body: []byte(body), Header: h}
}

func (a *legacyWinWebApp) resp(status int, contentType, body string) webapp.Response {
	return webapp.Response{
		Status: status,
		Body:   []byte(body),
		Header: a.baseHeaders(contentType),
	}
}

func (a *legacyWinWebApp) notFound(r *http.Request) webapp.Response {
	switch a.Kind {
	case "winhttpd":
		body := fmt.Sprintf("<HEAD><TITLE>404 Not Found</TITLE></HEAD>\r\n"+
			"<BODY><H1>404 Not Found</H1>\r\nThe requested URL %s was not found on this server.</BODY>\r\n",
			html.EscapeString(r.URL.Path))
		return a.resp(http.StatusNotFound, "text/html", body)
	case "iis1":
		return a.resp(http.StatusNotFound, "text/html",
			"<body><h1>HTTP/1.0 404 Object Not Found</h1></body>\r\n")
	default:
		return a.errorResp(http.StatusNotFound, "404 Object Not Found", "The requested URL "+r.URL.Path+" was not found.")
	}
}

// errorResp is an IIS 4.0 / PWS 4.0 error page.
func (a *legacyWinWebApp) errorResp(status int, title, detail string) webapp.Response {
	return a.resp(status, "text/html", fmt.Sprintf("<html><head><title>%s</title></head>"+
		"<body><h1>HTTP/1.1 %[1]s</h1><p>%s</p></body></html>\r\n", title, html.EscapeString(detail)))
}

// notImplemented answers a method the server does not implement.
func (a *legacyWinWebApp) notImplemented(r *http.Request) webapp.Response {
	switch a.Kind {
	case "winhttpd":
		return a.resp(http.StatusNotImplemented, "text/html", fmt.Sprintf("<HEAD><TITLE>Not Implemented</TITLE></HEAD>\r\n"+
			"<BODY><H1>Not Implemented</H1>\r\nWe are sorry to be unable to perform the method %s at this time.<P>\r\n</BODY>\r\n",
			html.EscapeString(r.Method)))
	case "iis1":
		return a.resp(http.StatusNotImplemented, "text/html", "<body><h1>HTTP/1.0 501 Not Implemented</h1></body>\r\n")
	default:
		return a.errorResp(http.StatusNotImplemented, "501 Not Implemented",
			"The requested method "+r.Method+" is not implemented by this server.")
	}
}

// handleMethod answers OPTIONS and TRACE, and rejects methods the server
// does not implement, before any URL is mapped. HTTP/1.0 servers know only
// GET, HEAD and POST.
func (a *legacyWinWebApp) handleMethod(r *http.Request) (webapp.Response, bool) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
		return webapp.Response{}, false
	}
	if !a.HTTP11 {
		return a.notImplemented(r), true
	}
	switch r.Method {
	case http.MethodPut, http.MethodDelete:
		return webapp.Response{}, false
	case http.MethodOptions:
		h := a.baseHeaders("text/html")
		h["Public"] = []string{"OPTIONS, TRACE, GET, HEAD, POST, PUT, DELETE"}
		h["Allow"] = []string{"OPTIONS, TRACE, GET, HEAD"}
		return webapp.Response{Status: http.StatusOK, Header: h}, true
	case http.MethodTrace:
		var b strings.Builder
		fmt.Fprintf(&b, "TRACE %s %s\r\n", r.RequestURI, r.Proto)
		if r.Host != "" {
			fmt.Fprintf(&b, "Host: %s\r\n", r.Host)
		}
		for k, vs := range r.Header {
			for _, v := range vs {
				fmt.Fprintf(&b, "%s: %s\r\n", k, v)
			}
		}
		b.WriteString("\r\n")
		return a.resp(http.StatusOK, "message/http", b.String()), true
	default:
		return a.notImplemented(r), true
	}
}
