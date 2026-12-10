// Package iis simulates Microsoft Internet Information Services (IIS) 10.0
// with classic ASP.NET on the .NET Framework 4.0.30319, including safe
// simulation of CVE-2026-142748 ("NemesIIS") dynamic-compilation injection
// requests and follow-up ASPX web shells.
package iis

import (
	"errors"
	"fmt"
	"html"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	// HTTPPort is the default IIS plain-HTTP listener port.
	HTTPPort = 80
	// HTTPSPort is the default IIS TLS listener port.
	HTTPSPort = 443

	// ServerHeader is the stock IIS 10.0 response banner.
	ServerHeader = "Microsoft-IIS/10.0"

	// AspNetVersion is the classic .NET Framework 4.x ASP.NET version header.
	AspNetVersion = "4.0.30319"

	// DefaultUser is the default IIS application pool identity name.
	DefaultUser = "DefaultAppPool"

	// DefaultDocRoot is the stock IIS web root on Windows.
	DefaultDocRoot = `C:\inetpub\wwwroot`

	// DefaultWorkerExe is the IIS worker process path.
	DefaultWorkerExe = `C:\Windows\System32\inetsrv\w3wp.exe`

	// DefaultWinSxSWebAdmin is a stock WinSxS ASP.NET WebAdmin directory
	// targeted by CVE-2026-142748 exploits.
	DefaultWinSxSWebAdmin = `C:\Windows\WinSxS\amd64_aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_6d3f12a87c4b0e12`
)

// Install describes an IIS 10.0 installation on a Windows persona.
type Install struct {
	Started  time.Time
	Hostname string
	Title    string
	User     string
	Group    string
	DocRoot  string
	LogDir   string
	AppPool  string
	PID      int
	Leaks    *Leaks  // files left in the web root, if any
	PHP      PHPSite // a PHP application deployed into the web root, if any
	Telerik  bool    // the web root's web.config still registers Telerik UI's handler
}

// PHPSite is a PHP application whose project directory is the web root, as
// a Laravel project is when copied there whole. PHP's FastCGI handler runs
// its *.php, and its web.config's URL Rewrite rule sends requests for what
// is neither file nor directory to its index.php; the static file handler
// serves the rest through Issue.
type PHPSite interface {
	webapp.App
	// Issue returns data, a file of the project as stored, as served to r,
	// such as a .env issued to its visitor.
	Issue(r *http.Request, data []byte) []byte
}

// App is an IIS 10.0 web server with ASP.NET 4.x support.
type App struct {
	Install
}

// New constructs an IIS App with Windows defaults filled in.
func New(cfg *Install) *App {
	inst := *cfg
	if inst.Hostname == "" {
		inst.Hostname = "WORKSTATION-01"
	}
	if inst.Title == "" {
		inst.Title = "IIS Windows"
	}
	if inst.User == "" {
		inst.User = DefaultUser
	}
	if inst.Group == "" {
		inst.Group = "IIS_IUSRS"
	}
	if inst.DocRoot == "" {
		inst.DocRoot = DefaultDocRoot
	}
	if inst.LogDir == "" {
		inst.LogDir = `C:\inetpub\logs\LogFiles\W3SVC1`
	}
	if inst.AppPool == "" {
		inst.AppPool = "DefaultAppPool"
	}
	if inst.PID == 0 {
		inst.PID = 3348
	}
	return &App{Install: inst}
}

// Sites returns IIS's HTTP (80) and HTTPS (443) listeners.
func (a *App) Sites() []webapp.Site {
	return []webapp.Site{
		{App: a, Port: HTTPPort},
		{App: a, Port: HTTPSPort, TLS: true},
	}
}

// Daemon returns the w3wp.exe IIS worker process as tasklist and netstat show it.
func (a *App) Daemon() webapp.Daemon {
	args := fmt.Sprintf(`%s -ap "%s" -v "v4.0" -l "webengine4.dll" -a \\.\pipe\iisipm3f8c2a10 `+
		`-h "C:\inetpub\temp\apppools\%s\%s.config" -w "" -m 0`,
		DefaultWorkerExe, a.AppPool, a.AppPool, a.AppPool)
	return webapp.Daemon{
		PID:     a.PID,
		PPID:    880,
		User:    a.User,
		Comm:    "w3wp.exe",
		Args:    args,
		Started: a.Started,
		CPU:     4 * time.Minute,
		RSSKB:   86_420,
		VSZKB:   412_800,
		Ports:   []int{HTTPPort, HTTPSPort},
	}
}

// Respond serves IIS 10.0 pages, simulates CVE-2026-142748 (NemesIIS)
// requests, and answers follow-up ASPX web shells stored in the visitor's VFS.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if resp, handled := a.handleNemesIIS(r, body, run); handled {
		return resp
	}

	if r.Method == http.MethodConnect {
		return a.methodNotAllowed(r)
	}

	if r.Method == http.MethodOptions {
		h := a.baseHeaders("text/html", false)
		h["Allow"] = []string{"OPTIONS, TRACE, GET, HEAD, POST"}
		h["Public"] = []string{"OPTIONS, TRACE, GET, HEAD, POST"}
		return webapp.Response{Status: http.StatusOK, Header: h}
	}

	cleanPath := path.Clean("/" + r.URL.Path)
	lower := strings.ToLower(cleanPath)

	// IIS 8.3 shortname (~1) scanner behavior: 404 for matching prefix, 400 for non-matching.
	if resp, handled := a.handleShortnameProbe(r, lower); handled {
		return resp
	}

	// IIS Request Filtering denies the stock ASP.NET hidden segments with 404.8.
	for seg := range strings.SplitSeq(lower, "/") {
		if hiddenSegments[seg] {
			return a.errorPage(http.StatusNotFound, "404.8", "Not Found",
				"The request filtering module is configured to deny a path in the URL that contains a hiddenSegment section.", r)
		}
	}

	if a.Telerik && lower == telerikPath {
		return a.handleTelerik(r, body)
	}

	// ASP.NET built-in .axd handlers (WebResource.axd, ScriptResource.axd, Trace.axd).
	if resp, handled := a.handleAXD(r, lower); handled {
		return resp
	}

	// Check VFS document root first so edits to iisstart.htm or other files take effect.
	if lower == "/" {
		if resp, ok := a.serveDocRootFile(r, body, "/iisstart.htm", run); ok {
			return resp
		}
		return a.staticResp(r, "text/html", []byte(a.defaultPage()))
	}
	if resp, ok := a.serveLeak(r, cleanPath); ok {
		return resp
	}
	if a.PHP != nil && strings.HasSuffix(lower, ".php") {
		return a.PHP.Respond(r, body, run)
	}
	if resp, ok := a.serveDocRootFile(r, body, cleanPath, run); ok {
		return resp
	}

	switch lower {
	case "/iisstart.htm", "/index.html", "/index.htm", "/default.htm", "/default.html":
		return a.staticResp(r, "text/html", []byte(a.defaultPage()))
	case "/default.aspx":
		return a.htmlResp(http.StatusOK, a.defaultPage(), true)
	case "/iisstart.png":
		return a.staticResp(r, "image/png", iisStartPNG)
	default:
	}

	// A directory that exists serves its default document, or 403.14 when
	// it has none. One that does not exist is 404.0 like any missing file.
	if strings.HasSuffix(r.URL.Path, "/") && a.docRootDir(r, cleanPath) {
		for _, doc := range defaultDocuments {
			if resp, ok := a.serveDocRootFile(r, body, cleanPath+"/"+doc, run); ok {
				return resp
			}
		}
		return a.errorPage(http.StatusForbidden, "403.14", "Forbidden",
			"The Web server is configured to not list the contents of this directory.", r)
	}
	if a.PHP != nil {
		// URL Rewrite runs before IIS picks a handler, so a missing .aspx
		// goes to index.php as well.
		return a.PHP.Respond(r, body, run)
	}

	return a.errorPage(http.StatusNotFound, "404.0", "Not Found",
		"The resource you are looking for has been removed, had its name changed, or is temporarily unavailable.", r)
}

// hiddenSegments are the hiddenSegments of IIS 10's stock request filtering,
// lowercased; IIS compares them case-insensitively.
var hiddenSegments = map[string]bool{
	"web.config": true, "bin": true, "app_code": true, "app_globalresources": true,
	"app_localresources": true, "app_webreferences": true, "app_data": true, "app_browsers": true,
}

// defaultDocuments is IIS 10's stock default document list, in order.
var defaultDocuments = []string{"Default.htm", "Default.asp", "index.htm", "index.html", "iisstart.htm", "default.aspx"}

// docRootDir reports whether cleanPath names a directory in the visitor's
// document root.
func (a *App) docRootDir(r *http.Request, cleanPath string) bool {
	rel := strings.TrimPrefix(cleanPath, "/")
	if rel == "" || strings.Contains(rel, "..") {
		return false
	}
	_, err, hasFS := webapp.ReadFile(r, a.User, path.Clean(webapp.VFSPath(a.DocRoot)+"/"+rel))
	return hasFS && errors.Is(err, vfs.ErrIsDir)
}

// methodNotAllowed is IIS 10's answer to a verb the static file handler
// does not serve.
func (a *App) methodNotAllowed(r *http.Request) webapp.Response {
	resp := a.errorPage(http.StatusMethodNotAllowed, "405.0", "Method Not Allowed",
		"The page you are looking for cannot be displayed because an invalid method (HTTP verb) is being used.", r)
	resp.Header["Allow"] = []string{"GET, HEAD, OPTIONS, TRACE"}
	return resp
}

var iisShortnames = []string{"iissta", "webcon", "aspnet", "defaul", "inetpu"}

func (a *App) handleShortnameProbe(r *http.Request, lower string) (webapp.Response, bool) {
	if !strings.Contains(lower, "~1") {
		return webapp.Response{}, false
	}
	seg := strings.TrimPrefix(lower, "/")
	if slash := strings.IndexByte(seg, '/'); slash >= 0 {
		seg = seg[:slash]
	}
	prefix, _, ok := strings.Cut(seg, "~1")
	if !ok {
		return webapp.Response{}, false
	}
	prefix = strings.Trim(prefix, "*")
	matched := prefix == ""
	for _, known := range iisShortnames {
		if strings.HasPrefix(known, prefix) {
			matched = true
			break
		}
	}
	if matched {
		return a.errorPage(http.StatusNotFound, "404.0", "Not Found",
			"The resource you are looking for has been removed, had its name changed, or is temporarily unavailable.", r), true
	}
	return a.errorPage(http.StatusBadRequest, "400.0", "Bad Request",
		"Bad Request - Invalid URL.", r), true
}

func (a *App) handleAXD(r *http.Request, lower string) (webapp.Response, bool) {
	switch lower {
	case "/trace.axd":
		return a.htmlResp(http.StatusInternalServerError,
			"<html><head><title>Trace Error</title></head><body><h1>Server Error in '/' Application.</h1>"+
				"<h2><i>Trace Error</i></h2><p>Trace.axd is only accessible from localhost.</p></body></html>\r\n", true), true
	case "/webresource.axd", "/scriptresource.axd":
		if r.URL.Query().Get("d") == "" {
			return a.errorPage(http.StatusNotFound, "404.0", "Not Found",
				"The resource you are looking for has been removed, had its name changed, or is temporarily unavailable.", r), true
		}
		return a.htmlResp(http.StatusInternalServerError,
			"<html><head><title>Runtime Error</title></head><body><h1>Server Error in '/' Application.</h1>"+
				"<h2><i>This is an invalid webresource request.</i></h2>"+
				"<p><b>Version Information:</b> Microsoft .NET Framework Version:4.0.30319; "+
				"ASP.NET Version:4.8.9282.0</p></body></html>\r\n", true), true
	default:
		return webapp.Response{}, false
	}
}

var (
	reASPXParam  = regexp.MustCompile(`(?i)Request(?:\.(?:QueryString|Form|Headers|Item|Params))?\s*(?:\[|\()\s*["']([^"']+)["']\s*(?:\]|\))`)
	reASPXCmdLit = regexp.MustCompile(`(?i)Process\.Start\s*\(\s*["'](?:cmd(?:\.exe)?|powershell(?:\.exe)?)["']\s*,\s*["'](?:/c\s+)?([^"']+)["']`)
)

// serveDocRootFile checks whether cleanPath exists inside the visitor's
// simulated C:\inetpub\wwwroot overlay; for .aspx files it simulates simple
// command-executing web shells via run rather than serving raw server code.
func (a *App) serveDocRootFile(r *http.Request, body []byte, cleanPath string, run webapp.Runner) (webapp.Response, bool) {
	rel := strings.TrimPrefix(cleanPath, "/")
	if rel == "" || strings.Contains(rel, "..") {
		return webapp.Response{}, false
	}
	vfsPath := path.Clean(webapp.VFSPath(a.DocRoot) + "/" + rel)
	data, err, hasFS := webapp.ReadFile(r, a.User, vfsPath)
	if !hasFS || err != nil {
		return webapp.Response{}, false
	}
	lower := strings.ToLower(cleanPath)
	if strings.HasSuffix(lower, ".aspx") || strings.HasSuffix(lower, ".ashx") {
		src := string(data)
		var cmd string
		if m := reASPXParam.FindStringSubmatch(src); len(m) == 2 {
			cmd = requestParamValue(r, body, m[1])
		}
		if cmd == "" {
			if m := reASPXCmdLit.FindStringSubmatch(src); len(m) == 2 {
				cmd = strings.TrimSpace(m[1])
			}
		}
		if cmd == "" {
			for _, key := range []string{"cmd", "c", "exec", "command"} {
				if v := requestParamValue(r, body, key); v != "" {
					cmd = v
					break
				}
			}
		}
		var out string
		if cmd != "" && run != nil {
			res := webapp.RunResult(r, run, "iis-webshell", a.User, cmd)
			out = res.Stdout + res.Stderr
		} else if run != nil {
			webapp.RecordSubmission(r, run, "iis-webshell", a.User, "requested "+cleanPath)
		}
		return webapp.Response{
			Status: http.StatusOK,
			Body:   []byte(out),
			Header: a.baseHeaders("text/html; charset=utf-8", true),
		}, true
	}
	ct := "application/octet-stream"
	switch {
	case strings.HasSuffix(lower, ".htm"), strings.HasSuffix(lower, ".html"):
		ct = "text/html"
	case strings.HasSuffix(lower, ".png"):
		ct = "image/png"
	case strings.HasSuffix(lower, ".txt"), strings.HasSuffix(lower, ".log"):
		ct = "text/plain"
	case strings.HasSuffix(lower, ".xml"):
		ct = "application/xml"
	case strings.HasSuffix(lower, ".json"):
		ct = "application/json"
	default:
	}
	if a.PHP != nil {
		data = a.PHP.Issue(r, data)
	}
	return a.staticResp(r, ct, data), true
}

func (*App) baseHeaders(contentType string, aspnet bool) http.Header {
	h := http.Header{
		"Content-Type": {contentType},
		"Server":       {ServerHeader},
		"X-Powered-By": {"ASP.NET"},
		"Date":         {time.Now().UTC().Format(http.TimeFormat)},
	}
	if aspnet {
		h["X-AspNet-Version"] = []string{AspNetVersion}
		h["Cache-Control"] = []string{"private"}
	}
	return h
}

// staticResp is the static file handler's answer, which serves only GET and
// HEAD.
func (a *App) staticResp(r *http.Request, contentType string, body []byte) webapp.Response {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return a.methodNotAllowed(r)
	}
	h := a.baseHeaders(contentType, false)
	h["Accept-Ranges"] = []string{"bytes"}
	h["Last-Modified"] = []string{a.Started.UTC().Format(http.TimeFormat)}
	h["ETag"] = []string{ETag(a.Started, 0)}
	return webapp.Response{
		Status: http.StatusOK,
		Body:   body,
		Header: h,
	}
}

func (a *App) htmlResp(status int, body string, aspnet bool) webapp.Response {
	return webapp.Response{
		Status: status,
		Body:   []byte(body),
		Header: a.baseHeaders("text/html; charset=utf-8", aspnet),
	}
}

func (a *App) errorPage(status int, subcode, title, detail string, r *http.Request) webapp.Response {
	reqURL := r.URL.Path
	if reqURL == "" {
		reqURL = "/"
	}
	host := r.Host
	if host == "" {
		host = a.Hostname
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	body := fmt.Sprintf(errorPageTemplate,
		html.EscapeString(subcode),
		html.EscapeString(title),
		html.EscapeString(detail),
		scheme,
		html.EscapeString(host),
		html.EscapeString(reqURL),
	)
	lower := strings.ToLower(reqURL)
	aspnet := strings.HasSuffix(lower, ".aspx") || strings.HasSuffix(lower, ".ashx") ||
		strings.HasSuffix(lower, ".asmx") || strings.HasSuffix(lower, ".axd")
	return webapp.Response{
		Status: status,
		Body:   []byte(body),
		Header: a.baseHeaders("text/html", aspnet),
	}
}

func (a *App) defaultPage() string {
	return strings.Replace(defaultPageHTML, "<title>IIS Windows</title>",
		"<title>"+html.EscapeString(a.Title)+"</title>", 1)
}

const defaultPageHTML = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1" />
<title>IIS Windows</title>
<style type="text/css">
<!--
body {
	color:#000000;
	background-color:#0072C6;
	margin:0;
}

#container {
	margin-left:auto;
	margin-right:auto;
	text-align:center;
	}

a img {
	border:none;
}

-->
</style>
</head>
<body>
<div id="container">
<a href="http://go.microsoft.com/fwlink/?linkid=66138&amp;clcid=0x409"><img src="iisstart.png" alt="IIS" width="960" height="600" /></a>
</div>
</body>
</html>
`

const errorPageTemplate = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1"/>
<title>%[1]s - %[2]s</title>
<style type="text/css">
<!--
body{margin:0;font-size:.7em;font-family:Verdana, Arial, Helvetica, sans-serif;background:#EEEEEE;}
fieldset{padding:0 15px 10px 15px;}
h1{font-size:2.4em;margin:0;color:#FFF;}
h2{font-size:1.7em;margin:0;color:#CC0000;}
h3{font-size:1.2em;margin:10px 0 0 0;color:#000000;}
#header{width:96%%;margin:0 0 0 0;padding:6px 2%% 6px 2%%;font-family:"trebuchet MS", Verdana, sans-serif;color:#FFF;background-color:#555555;}
#content{margin:0 0 0 2%%;position:relative;}
.content-container{background:#FFF;width:96%%;margin-top:8px;padding:10px;position:relative;}
-->
</style>
</head>
<body>
<div id="header"><h1>Server Error</h1></div>
<div id="content">
 <div class="content-container"><fieldset>
  <h2>HTTP Error %[1]s - %[2]s</h2>
  <h3>%[3]s</h3>
  <p>Requested URL: %[4]s://%[5]s%[6]s</p>
 </fieldset></div>
</div>
</body>
</html>
`

// iisStartPNG is a minimal valid 1x1 blue PNG returned for /iisstart.png.
var iisStartPNG = []byte{
	0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
	0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
	0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
	0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41,
	0x54, 0x08, 0xd7, 0x63, 0x60, 0xb0, 0xe4, 0x04,
	0x00, 0x01, 0x3b, 0x00, 0xc7, 0xf2, 0x08, 0x37,
	0x19, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
	0x44, 0xae, 0x42, 0x60, 0x82,
}

// ETag formats an entity tag as IIS does: the file's last-write FILETIME as
// little-endian bytes, each in unpadded hex, then a colon and the metabase
// change number (always 0 from IIS 7 on).
func ETag(modified time.Time, change int) string {
	ft := uint64(modified.UnixNano()/100) + 116444736000000000
	var b strings.Builder
	b.WriteByte('"')
	for range 8 {
		fmt.Fprintf(&b, "%x", byte(ft))
		ft >>= 8
	}
	fmt.Fprintf(&b, ":%x\"", change)
	return b.String()
}
