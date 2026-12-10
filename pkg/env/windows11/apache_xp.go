package windows11

import (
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
)

// apacheXPApp simulates Apache HTTP Server 2.2.25 (Win32) with mod_ssl and
// PHP 5.3.28 running as a Windows XP service on ports 80 and 443.
type apacheXPApp struct {
	Started  time.Time
	Hostname string
	IPv4     string
	DocRoot  string
	User     string
	Group    string
	PIDs     []int
}

func newApacheXP(started time.Time, hostname, ipv4 string) *apacheXPApp {
	return &apacheXPApp{
		Started:  started,
		Hostname: hostname,
		IPv4:     ipv4,
		DocRoot:  xpApacheDocRoot,
		User:     systemUser.Name,
		Group:    systemUser.Group,
		PIDs:     []int{1624, 1656},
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
			"LoadModule mime_module modules/mod_mime.so\r\n"+
			"LoadModule ssl_module modules/mod_ssl.so\r\n"+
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
	files.File(webapp.VFSPath(xpApacheDocRoot+`\index.html`), a.User, a.Group, 0o644, xpApacheIndexHTML)
	files.File(webapp.VFSPath(xpApacheDocRoot+`\phpinfo.php`), a.User, a.Group, 0o644, "<?php phpinfo(); ?>\r\n")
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
)

func (a *apacheXPApp) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	cleanPath := path.Clean("/" + r.URL.Path)
	lower := strings.ToLower(cleanPath)

	// PHP-CGI argument injection probe (CVE-2012-1823) common against PHP 5.3 on Apache 2.2.
	if strings.HasSuffix(lower, ".php") && strings.Contains(r.URL.RawQuery, "-d") &&
		strings.Contains(strings.ToLower(r.URL.RawQuery), "auto_prepend_file") {
		if run != nil {
			webapp.RecordSubmission(r, run, "apache-php-cgi", a.User, r.URL.Path+"?"+r.URL.RawQuery)
		}
		if len(body) > 0 && run != nil {
			if m := rePHPCmdLit.FindSubmatch(body); len(m) == 2 {
				res := webapp.RunResult(r, run, "apache-php-cgi", a.User, string(m[1]))
				return a.textResp(http.StatusOK, res.Stdout+res.Stderr, true)
			}
		}
	}

	switch lower {
	case "/", "/index.html", "/index.htm":
		return a.htmlResp(http.StatusOK, xpApacheIndexHTML, false)
	case "/phpinfo.php", "/info.php":
		return a.htmlResp(http.StatusOK, a.phpInfoHTML(), true)
	case "/server-status":
		return a.htmlResp(http.StatusOK, a.serverStatusHTML(), false)
	default:
	}

	if resp, ok := a.serveDocRootFile(r, body, cleanPath, run); ok {
		return resp
	}
	return a.notFound(r)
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
		return a.textResp(http.StatusOK, out, true), true
	}
	ct := "application/octet-stream"
	switch {
	case strings.HasSuffix(lower, ".htm"), strings.HasSuffix(lower, ".html"):
		ct = "text/html; charset=ISO-8859-1"
	case strings.HasSuffix(lower, ".txt"), strings.HasSuffix(lower, ".log"):
		ct = "text/plain"
	default:
	}
	return webapp.Response{
		Status: http.StatusOK,
		Body:   data,
		Header: a.baseHeaders(ct, false),
	}, true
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

func (a *apacheXPApp) htmlResp(status int, body string, php bool) webapp.Response {
	return webapp.Response{
		Status: status,
		Body:   []byte(body),
		Header: a.baseHeaders("text/html; charset=ISO-8859-1", php),
	}
}

func (a *apacheXPApp) textResp(status int, body string, php bool) webapp.Response {
	return webapp.Response{
		Status: status,
		Body:   []byte(body),
		Header: a.baseHeaders("text/html; charset=ISO-8859-1", php),
	}
}

func (a *apacheXPApp) notFound(r *http.Request) webapp.Response {
	host := r.Host
	if host == "" {
		host = strings.ToLower(a.Hostname)
	}
	port := "80"
	if r.TLS != nil {
		port = "443"
	}
	if h, p, ok := strings.Cut(host, ":"); ok {
		host, port = h, p
	}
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

const xpApacheIndexHTML = `<html><body><h1>It works!</h1></body></html>
`
