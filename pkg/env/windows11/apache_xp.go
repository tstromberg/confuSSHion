package windows11

import (
	"crypto/md5" //nolint:gosec // simulates PHP md5() scanner probe output
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	xpApacheRoot     = `C:\Program Files\Apache Software Foundation\Apache2.2`
	xpApacheExe      = xpApacheRoot + `\bin\httpd.exe`
	xpApacheDocRoot  = xpApacheRoot + `\htdocs`
	xpApacheConf     = xpApacheRoot + `\conf\httpd.conf`
	xpApacheService  = "Apache2.2"
	xpApacheHeader   = "Apache/2.2.25 (Win32) mod_ssl/2.2.25 OpenSSL/0.9.8y PHP/5.3.28"
	xpApacheShortVer = "Apache/2.2.25 (Win32)"
	xpApacheBuilt    = "Jul 10 2013 01:52:12"
	xpPHPExe         = `C:\PHP\php.exe`
	xpPHPVersion     = "5.3.28"
	xpDefaultPHPInfo = "<?php phpinfo(); ?>\r\n"
)

// apacheXPApp simulates Apache HTTP Server 2.2.25 (Win32) with mod_ssl and
// PHP 5.3.28 running as a Windows XP service on ports 80 and 443.
type apacheXPApp struct {
	Started      time.Time
	ContentMTime time.Time
	Hostname     string
	IPv4         string
	DocRoot      string
	User         string
	Group        string
	PIDs         []int
}

func newApacheXP(started, contentMTime time.Time, hostname, ipv4 string) *apacheXPApp {
	if contentMTime.IsZero() {
		contentMTime = started
	}
	return &apacheXPApp{
		Started:      started,
		ContentMTime: contentMTime,
		Hostname:     hostname,
		IPv4:         ipv4,
		DocRoot:      xpApacheDocRoot,
		User:         systemUser.Name,
		Group:        systemUser.Group,
		PIDs:         []int{1624, 1656},
	}
}

func (a *apacheXPApp) Sites() []webapp.Site {
	return []webapp.Site{
		{App: a, Port: 80},
		{App: a, Port: 443, TLS: true},
	}
}

func (a *apacheXPApp) Daemons() []webapp.Daemon {
	return []webapp.Daemon{
		{
			PID:     a.PIDs[0],
			PPID:    880,
			User:    a.User,
			Comm:    "httpd.exe",
			Args:    `"` + xpApacheExe + `" -k runservice`,
			Started: a.Started,
			CPU:     12 * time.Second,
			RSSKB:   11_840,
			VSZKB:   48_200,
			Ports:   []int{80, 443},
		},
		{
			PID:     a.PIDs[1],
			PPID:    a.PIDs[0],
			User:    a.User,
			Comm:    "httpd.exe",
			Args:    `"` + xpApacheExe + `" -d "` + xpApacheRoot + `" -f "` + xpApacheConf + `"`,
			Started: a.Started.Add(time.Second),
			CPU:     3 * time.Minute,
			RSSKB:   24_620,
			VSZKB:   132_400,
		},
	}
}

func (a *apacheXPApp) Seed(nodes map[string]*vfs.Node, mtime time.Time) {
	files := webapp.Files{
		Nodes: nodes,
		Owner: a.User,
		Group: a.Group,
		MTime: mtime,
	}
	files.Synthetic(webapp.VFSPath(xpApacheExe), a.User, a.Group, 0o755, webapp.MagicPE, 24_576)
	files.Synthetic(webapp.VFSPath(xpApacheRoot+`\bin\libhttpd.dll`), a.User, a.Group, 0o755, webapp.MagicPE, 315_392)
	files.Synthetic(webapp.VFSPath(xpApacheRoot+`\modules\mod_ssl.so`), a.User, a.Group, 0o755, webapp.MagicPE, 139_264)
	files.Synthetic(webapp.VFSPath(xpPHPExe), a.User, a.Group, 0o755, webapp.MagicPE, 65_536)
	files.Synthetic(webapp.VFSPath(`C:\PHP\php5apache2_2.dll`), a.User, a.Group, 0o755, webapp.MagicPE, 32_768)
	files.File(webapp.VFSPath(`C:\PHP\php.ini`), a.User, a.Group, 0o644,
		"[PHP]\r\nengine = On\r\nshort_open_tag = On\r\nexpose_php = On\r\ndisplay_errors = Off\r\n"+
			"extension_dir = \"C:\\PHP\\ext\"\r\nupload_tmp_dir = \"C:\\WINDOWS\\Temp\"\r\n")
	files.File(webapp.VFSPath(xpApacheConf), a.User, a.Group, 0o644, fmt.Sprintf(
		"ServerRoot \"%s\"\r\nListen 80\r\nListen 443\r\n"+
			"LoadModule alias_module modules/mod_alias.so\r\n"+
			"LoadModule authz_host_module modules/mod_authz_host.so\r\n"+
			"LoadModule cgi_module modules/mod_cgi.so\r\n"+
			"LoadModule dir_module modules/mod_dir.so\r\n"+
			"LoadModule info_module modules/mod_info.so\r\n"+
			"LoadModule mime_module modules/mod_mime.so\r\n"+
			"LoadModule ssl_module modules/mod_ssl.so\r\n"+
			"LoadModule status_module modules/mod_status.so\r\n"+
			"LoadModule php5_module \"C:/PHP/php5apache2_2.dll\"\r\n"+
			"PHPIniDir \"C:/PHP\"\r\n"+
			"ServerAdmin admin@%s\r\nServerName %s:80\r\n"+
			"DocumentRoot \"%s\"\r\n"+
			"DirectoryIndex index.html index.php\r\n"+
			"ErrorLog \"logs/error.log\"\r\n"+
			"CustomLog \"logs/access.log\" common\r\n"+
			"AddType application/x-httpd-php .php\r\n",
		strings.ReplaceAll(xpApacheRoot, `\`, "/"),
		strings.ToLower(a.Hostname), strings.ToLower(a.Hostname),
		strings.ReplaceAll(xpApacheDocRoot, `\`, "/"),
	))
	files.Dir(webapp.VFSPath(xpApacheDocRoot), a.User, a.Group, 0o775)
	files.File(webapp.VFSPath(xpApacheDocRoot+`\index.html`), a.User, a.Group, 0o664, xpApacheIndexHTML)
	files.File(webapp.VFSPath(xpApacheDocRoot+`\phpinfo.php`), a.User, a.Group, 0o664, xpDefaultPHPInfo)
	files.File(webapp.VFSPath(xpApacheRoot+`\logs\error.log`), a.User, a.Group, 0o644, fmt.Sprintf(
		"[%s] [notice] %s configured -- resuming normal operations\r\n"+
			"[%s] [notice] Server built: %s\r\n"+
			"[%s] [notice] Parent: Created child process %d\r\n",
		a.Started.UTC().Format("Mon Jan 02 15:04:05 2006"), xpApacheHeader,
		a.Started.UTC().Format("Mon Jan 02 15:04:05 2006"), xpApacheBuilt,
		a.Started.UTC().Format("Mon Jan 02 15:04:05 2006"), a.PIDs[1],
	))
	files.File(webapp.VFSPath(xpApacheRoot+`\logs\access.log`), a.User, a.Group, 0o644, fmt.Sprintf(
		"127.0.0.1 - - [%s] \"GET / HTTP/1.1\" 200 %d\r\n",
		a.Started.Add(2*time.Minute).UTC().Format("02/Jan/2006:15:04:05 +0000"), len(xpApacheIndexHTML),
	))
}

var (
	rePHPCmdParam = regexp.MustCompile(`(?i)\$_(?:GET|POST|REQUEST)\s*\[\s*['"]([^'"]+)['"]\s*\]`)
	rePHPCmdLit   = regexp.MustCompile(`(?i)(?:system|shell_exec|passthru|exec)\s*\(\s*['"]([^'"]+)['"]`)
	rePHPEchoLit  = regexp.MustCompile(`(?i)\b(?:echo|print)\s*\(?\s*['"]([^'"]+)['"]`)
	rePHPMD5Lit   = regexp.MustCompile(`(?i)\bmd5\s*\(\s*['"]([^'"]+)['"]\s*\)`)
)

func (a *apacheXPApp) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	// Apache 2.2 default TraceEnable On and OPTIONS method behavior.
	switch r.Method {
	case http.MethodTrace:
		var trace strings.Builder
		fmt.Fprintf(&trace, "TRACE %s HTTP/1.1\r\n", r.URL.RequestURI())
		if r.Host != "" {
			fmt.Fprintf(&trace, "Host: %s\r\n", r.Host)
		}
		for k, vs := range r.Header {
			for _, v := range vs {
				fmt.Fprintf(&trace, "%s: %s\r\n", k, v)
			}
		}
		trace.WriteString("\r\n")
		return webapp.Response{
			Status: http.StatusOK,
			Body:   []byte(trace.String()),
			Header: a.baseHeaders("message/http", false),
		}
	case http.MethodConnect:
		return a.methodNotAllowed(r)
	case http.MethodOptions:
		h := a.baseHeaders("text/html; charset=ISO-8859-1", false)
		h["Allow"] = []string{"GET,HEAD,POST,OPTIONS,TRACE"}
		return webapp.Response{Status: http.StatusOK, Header: h}
	default:
	}

	cleanPath := path.Clean("/" + r.URL.Path)
	lower := strings.ToLower(cleanPath)

	// Stock Apache 2.2 <FilesMatch "^\.ht"> Deny from all.
	if base := strings.ToLower(path.Base(cleanPath)); strings.HasPrefix(base, ".ht") {
		return a.forbidden(r)
	}

	// PHP-CGI argument injection probe (CVE-2012-1823) common against PHP 5.3 on Apache 2.2.
	if resp, handled := a.handlePHPCGIProbe(r, body, cleanPath, lower, run); handled {
		return resp
	}

	switch lower {
	case "/server-status":
		return a.htmlResp(http.StatusOK, a.serverStatusHTML(), false)
	case "/server-info":
		return a.htmlResp(http.StatusOK, a.serverInfoHTML(), false)
	default:
	}

	// Check VFS first so attacker modifications to index.html or phpinfo.php take effect.
	if lower == "/" {
		if resp, ok := a.serveDocRootFile(r, body, "/index.html", run); ok {
			return resp
		}
		return a.staticResp(http.StatusOK, "text/html; charset=ISO-8859-1", []byte(xpApacheIndexHTML))
	}
	if resp, ok := a.serveDocRootFile(r, body, cleanPath, run); ok {
		return resp
	}

	switch lower {
	case "/index.html", "/index.htm":
		return a.staticResp(http.StatusOK, "text/html; charset=ISO-8859-1", []byte(xpApacheIndexHTML))
	case "/phpinfo.php", "/info.php":
		return a.htmlResp(http.StatusOK, a.phpInfoHTML(), true)
	default:
	}
	return a.notFound(r)
}

func (a *apacheXPApp) handlePHPCGIProbe(
	r *http.Request, body []byte, cleanPath, lower string, run webapp.Runner,
) (webapp.Response, bool) {
	if !strings.HasSuffix(lower, ".php") && lower != "/" {
		return webapp.Response{}, false
	}
	rawQ := r.URL.RawQuery
	if rawQ == "" {
		return webapp.Response{}, false
	}
	decQ := rawQ
	if unesc, err := url.QueryUnescape(strings.ReplaceAll(rawQ, "+", " ")); err == nil {
		decQ = unesc
	}
	lowQ := strings.ToLower(decQ)

	// Classic CVE-2012-1823 source-view flag: GET /phpinfo.php?-s or ?%2ds
	if strings.TrimSpace(lowQ) == "-s" || strings.HasPrefix(lowQ, "-s ") {
		if run != nil {
			webapp.RecordSubmission(r, run, "apache-php-cgi", a.User, cleanPath+"?"+rawQ)
		}
		src := xpDefaultPHPInfo
		if data, err, hasFS := webapp.ReadFile(r, a.User, path.Clean(webapp.VFSPath(a.DocRoot)+cleanPath)); hasFS && err == nil {
			src = string(data)
		}
		highlighted := "<code><span style=\"color: #000000\">\n<span style=\"color: #0000BB\">" +
			html.EscapeString(src) + "</span>\n</span>\n</code>"
		return a.htmlResp(http.StatusOK, highlighted, true), true
	}

	// Classic CVE-2012-1823 RCE probe: -d allow_url_include=1 -d auto_prepend_file=php://input
	if strings.Contains(lowQ, "-d") && strings.Contains(lowQ, "auto_prepend_file") {
		if run != nil {
			webapp.RecordSubmission(r, run, "apache-php-cgi", a.User, r.URL.Path+"?"+rawQ)
		}
		if len(body) > 0 {
			if m := rePHPCmdLit.FindSubmatch(body); len(m) == 2 && run != nil {
				res := webapp.RunResult(r, run, "apache-php-cgi", a.User, string(m[1]))
				return a.phpTextResp(res.Stdout + res.Stderr), true
			}
			if m := rePHPMD5Lit.FindSubmatch(body); len(m) == 2 {
				sum := md5.Sum(m[1]) //nolint:gosec // simulates PHP md5() scanner probe output
				return a.phpTextResp(hex.EncodeToString(sum[:])), true
			}
			if m := rePHPEchoLit.FindSubmatch(body); len(m) == 2 {
				return a.phpTextResp(string(m[1])), true
			}
			if strings.Contains(strings.ToLower(string(body)), "phpinfo()") {
				return a.htmlResp(http.StatusOK, a.phpInfoHTML(), true), true
			}
		}
	}
	return webapp.Response{}, false
}

func (a *apacheXPApp) serveDocRootFile(r *http.Request, body []byte, cleanPath string, run webapp.Runner) (webapp.Response, bool) {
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
	if strings.HasSuffix(lower, ".php") || strings.HasSuffix(lower, ".phtml") {
		src := string(data)
		if strings.TrimSpace(src) == strings.TrimSpace(xpDefaultPHPInfo) {
			return a.htmlResp(http.StatusOK, a.phpInfoHTML(), true), true
		}
		var cmd string
		if m := rePHPCmdParam.FindStringSubmatch(src); len(m) == 2 {
			cmd = xpParamValue(r, body, m[1])
		}
		if cmd == "" {
			if m := rePHPCmdLit.FindStringSubmatch(src); len(m) == 2 {
				cmd = strings.TrimSpace(m[1])
			}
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
			res := webapp.RunResult(r, run, "apache-webshell", a.User, cmd)
			out = res.Stdout + res.Stderr
		} else if run != nil {
			webapp.RecordSubmission(r, run, "apache-webshell", a.User, "requested "+cleanPath)
		}
		return a.phpTextResp(out), true
	}
	ct := "application/octet-stream"
	switch {
	case strings.HasSuffix(lower, ".htm"), strings.HasSuffix(lower, ".html"):
		ct = "text/html; charset=ISO-8859-1"
	case strings.HasSuffix(lower, ".txt"), strings.HasSuffix(lower, ".log"):
		ct = "text/plain"
	default:
	}
	return a.staticResp(http.StatusOK, ct, data), true
}

func xpParamValue(r *http.Request, body []byte, key string) string {
	if v := r.URL.Query().Get(key); v != "" {
		return v
	}
	if len(body) > 0 {
		for pair := range strings.SplitSeq(string(body), "&") {
			k, v, ok := strings.Cut(pair, "=")
			if ok && strings.EqualFold(k, key) && v != "" {
				if dec, err := url.QueryUnescape(v); err == nil {
					return dec
				}
				return strings.ReplaceAll(v, "+", " ")
			}
		}
	}
	return ""
}

func (*apacheXPApp) baseHeaders(contentType string, php bool) http.Header {
	h := http.Header{
		"Content-Type": {contentType},
		"Server":       {xpApacheHeader},
		"Date":         {time.Now().UTC().Format(http.TimeFormat)},
	}
	if php {
		h["X-Powered-By"] = []string{"PHP/" + xpPHPVersion}
	}
	return h
}

func (a *apacheXPApp) staticResp(status int, contentType string, body []byte) webapp.Response {
	h := a.baseHeaders(contentType, false)
	mtime := a.ContentMTime
	if mtime.IsZero() {
		mtime = a.Started
	}
	h["Accept-Ranges"] = []string{"bytes"}
	h["Last-Modified"] = []string{mtime.UTC().Format(http.TimeFormat)}
	h["ETag"] = []string{fmt.Sprintf(`"200000001a4b2-%x-%x"`, len(body), mtime.Unix())}
	return webapp.Response{Status: status, Body: body, Header: h}
}

func (a *apacheXPApp) htmlResp(status int, body string, php bool) webapp.Response {
	return webapp.Response{
		Status: status,
		Body:   []byte(body),
		Header: a.baseHeaders("text/html; charset=ISO-8859-1", php),
	}
}

func (a *apacheXPApp) phpTextResp(body string) webapp.Response {
	return webapp.Response{
		Status: http.StatusOK,
		Body:   []byte(body),
		Header: a.baseHeaders("text/html; charset=ISO-8859-1", true),
	}
}

func (a *apacheXPApp) hostPort(r *http.Request) (host, port string) {
	host = r.Host
	if host == "" {
		host = strings.ToLower(a.Hostname)
	}
	port = "80"
	if r.TLS != nil {
		port = "443"
	}
	if h, p, ok := strings.Cut(host, ":"); ok {
		return h, p
	}
	return host, port
}

func (a *apacheXPApp) forbidden(r *http.Request) webapp.Response {
	host, port := a.hostPort(r)
	body := fmt.Sprintf(`<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>403 Forbidden</title>
</head><body>
<h1>Forbidden</h1>
<p>You don't have permission to access %s
on this server.</p>
<hr>
<address>%s Server at %s Port %s</address>
</body></html>
`, html.EscapeString(r.URL.Path), xpApacheHeader, html.EscapeString(host), html.EscapeString(port))
	return a.htmlResp(http.StatusForbidden, body, false)
}

func (a *apacheXPApp) methodNotAllowed(r *http.Request) webapp.Response {
	host, port := a.hostPort(r)
	reqPath := r.URL.Path
	if reqPath == "" {
		reqPath = "/"
	}
	body := fmt.Sprintf(`<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>405 Method Not Allowed</title>
</head><body>
<h1>Method Not Allowed</h1>
<p>The requested method %s is not allowed for the URL %s.</p>
<hr>
<address>%s Server at %s Port %s</address>
</body></html>
`, html.EscapeString(r.Method), html.EscapeString(reqPath), xpApacheHeader, html.EscapeString(host), html.EscapeString(port))
	resp := a.htmlResp(http.StatusMethodNotAllowed, body, false)
	resp.Header["Allow"] = []string{"GET,HEAD,POST,OPTIONS,TRACE"}
	return resp
}

func (a *apacheXPApp) notFound(r *http.Request) webapp.Response {
	host, port := a.hostPort(r)
	body := fmt.Sprintf(`<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>404 Not Found</title>
</head><body>
<h1>Not Found</h1>
<p>The requested URL %s was not found on this server.</p>
<hr>
<address>%s Server at %s Port %s</address>
</body></html>
`, html.EscapeString(r.URL.Path), xpApacheHeader, html.EscapeString(host), html.EscapeString(port))
	return a.htmlResp(http.StatusNotFound, body, false)
}

func (a *apacheXPApp) phpInfoHTML() string {
	return fmt.Sprintf(`<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "DTD/xhtml1-transitional.dtd">
<html><head><title>phpinfo()</title></head><body>
<h1>PHP Version %s</h1>
<table border="1" cellpadding="3">
<tr><td>System</td><td>Windows NT %s 5.1 build 2600 (Windows XP Professional Service Pack 3) i586</td></tr>
<tr><td>Server API</td><td>Apache 2.0 Handler</td></tr>
<tr><td>Loaded Configuration File</td><td>C:\PHP\php.ini</td></tr>
<tr><td>Apache Version</td><td>%s</td></tr>
<tr><td>DOCUMENT_ROOT</td><td>%s</td></tr>
</table></body></html>
`, xpPHPVersion, html.EscapeString(strings.ToUpper(a.Hostname)), xpApacheHeader, html.EscapeString(a.DocRoot))
}

func (a *apacheXPApp) serverStatusHTML() string {
	return fmt.Sprintf(`<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html><head><title>Apache Status</title></head><body>
<h1>Apache Server Status for %s</h1>
<dl><dt>Server Version: %s</dt>
<dt>Server Built: %s</dt></dl><hr />
<dl><dt>Current Time: %s</dt>
<dt>Restart Time: %s</dt>
<dt>Parent Server Generation: 0</dt>
<dt>1 requests currently being processed, 63 idle workers</dt></dl>
</body></html>
`, html.EscapeString(strings.ToLower(a.Hostname)), xpApacheHeader, xpApacheBuilt,
		time.Now().UTC().Format("Monday, 02-Jan-2006 15:04:05 UTC"),
		a.Started.UTC().Format("Monday, 02-Jan-2006 15:04:05 UTC"))
}

func (*apacheXPApp) serverInfoHTML() string {
	return fmt.Sprintf(`<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html><head><title>Server Information</title></head><body>
<h1>Apache Server Information</h1>
<dl><dt><strong>Server Version:</strong> %s</dt>
<dt><strong>Server Built:</strong> %s</dt>
<dt><strong>Server Root:</strong> %s</dt>
<dt><strong>Loaded Modules:</strong> core.c, mod_win32.c, mod_alias.c, mod_authz_host.c, mod_cgi.c,
 mod_dir.c, mod_info.c, mod_mime.c, mod_ssl.c, mod_status.c, mod_php5.c</dt>
</dl></body></html>
`, xpApacheHeader, xpApacheBuilt, html.EscapeString(strings.ReplaceAll(xpApacheRoot, `\`, "/")))
}

const xpApacheIndexHTML = `<html><body><h1>It works!</h1></body></html>
`
