package unicos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"net"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// The department web server: Apache 1.3 built from source into its default
// /usr/local/apache prefix, as sites did when the J90 was new. It serves a
// static facility page, a Perl CGI that shows the NQS queues, Apache's own
// sample CGIs, an account request form, and a Java 1.1 applet "system
// monitor" that polls a CGI feed. A J90 runs no JVM or Node.js, so the
// larger decoy applications the other personas host would not be credible.
const (
	apacheRoot    = "/usr/local/apache"
	apacheDocRoot = apacheRoot + "/htdocs"
	apacheCGIDir  = apacheRoot + "/cgi-bin"
	apacheHTTPD   = apacheRoot + "/bin/httpd"
	apacheServer  = "Apache/1.3.9 (Unix)"
	apacheBuilt   = "Oct 12 1999 16:40:07"
	apacheUser    = "nobody"
	apacheGroup   = "nogroup"
	apachePID     = 412
	webPort       = 80
)

// apache is the Apache 1.3 server and the site it serves.
type apache struct {
	env     *Env
	started time.Time
	static  map[string]staticFile // URL path to the file installed at seed time
}

// staticFile is a document as installed, served when a request carries no
// view of the visitor's filesystem (such as curl from inside the persona
// in tests).
type staticFile struct {
	mtime time.Time
	body  []byte
}

func newApache(e *Env) *apache {
	return &apache{env: e, started: e.BootTime.Add(3*time.Minute + 10*time.Second), static: map[string]staticFile{}}
}

// WebSites implements webapp.Host.
func (e *Env) WebSites() []webapp.Site { return []webapp.Site{{App: e.web, Port: webPort}} }

// daemons returns the Apache parent and its five preforked children.
func (a *apache) daemons() []webapp.Daemon {
	up := time.Since(a.started)
	ds := []webapp.Daemon{{
		PID: apachePID, PPID: 1, User: "root", Comm: "httpd", Args: apacheHTTPD, Started: a.started,
		CPU: up / 90000, Ports: []int{webPort},
	}}
	for i := range 5 {
		ds = append(ds, webapp.Daemon{
			PID: apachePID + 3 + i, PPID: apachePID, User: apacheUser, Comm: "httpd", Args: apacheHTTPD,
			Started: a.started.Add(time.Second), CPU: up / time.Duration(120000+i*9000),
		})
	}
	return ds
}

// seed installs the server, its configuration, logs, and the documents.
func (a *apache) seed(nodes map[string]*vfs.Node) {
	host := a.env.fqdn()
	built := time.Date(1999, 10, 12, 21, 40, 7, 0, time.UTC)
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "sys", MTime: built}
	f.Synthetic(apacheHTTPD, "root", "sys", 0o755, crayExecHeader(1310720), 1310720)
	f.File(apacheRoot+"/bin/apachectl", "root", "sys", 0o755, apachectl)
	f.Synthetic(apacheRoot+"/bin/htpasswd", "root", "sys", 0o755, crayExecHeader(212992), 212992)
	f.File(apacheRoot+"/conf/mime.types", "root", "sys", 0o644, mimeTypes)
	f.File(apacheRoot+"/conf/srm.conf", "root", "sys", 0o644, "# This is the default location of srm.conf; it is now empty.\n")
	f.File(apacheRoot+"/conf/access.conf", "root", "sys", 0o644, "# This is the default location of access.conf; it is now empty.\n")
	f.Dir(apacheRoot+"/htdocs/manual", "root", "sys", 0o755)
	f.Dir(apacheRoot+"/icons", "root", "sys", 0o755)

	f.MTime = time.Date(2001, 4, 23, 15, 2, 0, 0, time.UTC)
	f.File(apacheRoot+"/conf/httpd.conf", "root", "sys", 0o644, httpdConf(host))
	f.File(apacheCGIDir+"/test-cgi", "root", "sys", 0o755, testCGI)
	f.File(apacheCGIDir+"/printenv", "root", "sys", 0o755, printenvCGI)
	f.File(apacheCGIDir+"/qstat.cgi", "dkowalsk", "sysprog", 0o755, qstatCGI)
	f.File(apacheCGIDir+"/sysmon.cgi", "dkowalsk", "sysprog", 0o755, sysmonCGI)
	f.File(apacheCGIDir+"/acctreq.cgi", "dkowalsk", "sysprog", 0o755, acctreqCGI)

	docs := []struct {
		url   string
		mtime time.Time
		body  []byte
	}{
		{"/index.html", time.Date(2003, 3, 14, 17, 21, 0, 0, time.UTC), []byte(indexHTML(a.env.Config.Hostname))},
		{"/queues.html", time.Date(2002, 9, 3, 14, 5, 0, 0, time.UTC), []byte(queuesHTML)},
		{"/dmf.html", time.Date(2001, 11, 19, 10, 48, 0, 0, time.UTC), []byte(dmfHTML)},
		{"/accounts.html", time.Date(2002, 1, 8, 9, 12, 0, 0, time.UTC), []byte(accountsHTML)},
		{"/sysmon/index.html", time.Date(1999, 12, 2, 16, 33, 0, 0, time.UTC), []byte(sysmonHTML(a.env.Config.Hostname))},
		{"/sysmon/CrayMon.class", time.Date(1999, 12, 2, 16, 30, 0, 0, time.UTC), classFile("CrayMon", "java/applet/Applet", 9214)},
		{"/sysmon/CrayMon$Gauge.class", time.Date(1999, 12, 2, 16, 30, 0, 0, time.UTC), classFile("CrayMon$Gauge", "java/awt/Canvas", 2873)},
		{"/sysmon/FeedReader.class", time.Date(1999, 12, 2, 16, 30, 0, 0, time.UTC), classFile("FeedReader", "java/lang/Thread", 3418)},
		{"/sysmon/craymon.jar", time.Date(1999, 12, 2, 16, 31, 0, 0, time.UTC), jarFile(14987)},
		{"/images/j90.gif", time.Date(1998, 6, 17, 11, 0, 0, 0, time.UTC), gifFile(160, 200, 11342)},
	}
	for _, d := range docs {
		a.static[d.url] = staticFile{mtime: d.mtime, body: d.body}
		f.MTime = d.mtime
		if strings.HasSuffix(d.url, ".html") {
			f.File(apacheDocRoot+d.url, "dkowalsk", "sysprog", 0o644, string(d.body))
			continue
		}
		f.Synthetic(apacheDocRoot+d.url, "dkowalsk", "sysprog", 0o644, d.body, int64(len(d.body)))
	}

	f.MTime = a.started
	zone := a.env.TimeZone()
	stamp := a.started.In(zone).Format("Mon Jan _2 15:04:05 2006")
	f.File(apacheRoot+"/logs/httpd.pid", "root", "sys", 0o644, fmt.Sprintf("%d\n", apachePID))
	// Each log is dated by its last entry. Apache went down with the
	// machine at the start of the maintenance window.
	pmStart := a.env.BootTime.In(zone)
	pmStart = time.Date(pmStart.Year(), pmStart.Month(), pmStart.Day(), 7, 1, 52, 0, zone)
	f.MTime = a.started.Add(52 * time.Hour)
	f.File(apacheRoot+"/logs/error_log", "root", "sys", 0o644,
		"["+pmStart.Format("Mon Jan _2 15:04:05 2006")+"] [notice] caught SIGTERM, shutting down\n"+
			"["+stamp+"] [notice] "+apacheServer+" configured -- resuming normal operations\n"+
			"["+a.started.Add(52*time.Hour).In(a.env.TimeZone()).Format("Mon Jan _2 15:04:05 2006")+
			"] [error] [client 10.62.8.31] File does not exist: "+
			apacheDocRoot+"/favicon.ico\n")
	f.MTime = a.started.Add(accessHits[len(accessHits)-1].at)
	f.File(apacheRoot+"/logs/access_log", "root", "sys", 0o644, a.accessLog())
}

// accessLog is the department's own traffic since the last restart.
func (a *apache) accessLog() string {
	zone := a.env.TimeZone()
	var b strings.Builder
	for _, h := range accessHits {
		t := a.started.Add(h.at).In(zone).Format("02/Jan/2006:15:04:05 -0700")
		fmt.Fprintf(&b, "%s - - [%s] \"%s\" %d %d\n", h.from, t, h.req, h.code, h.bytes)
	}
	return b.String()
}

// accessHits are the department's requests since the restart, in order.
var accessHits = []struct {
	from  string
	req   string
	at    time.Duration // after Apache started
	code  int
	bytes int
}{
	{"10.62.8.31", "GET / HTTP/1.0", 26 * time.Hour, 200, 1694},
	{"10.62.8.31", "GET /images/j90.gif HTTP/1.0", 26*time.Hour + 9*time.Second, 200, 11342},
	{"10.62.8.31", "GET /cgi-bin/qstat.cgi HTTP/1.0", 26*time.Hour + 14*time.Second, 200, 1210},
	{"10.62.8.44", "GET /sysmon/ HTTP/1.1", 30 * time.Hour, 200, 933},
	{"10.62.8.44", "GET /sysmon/craymon.jar HTTP/1.1", 30*time.Hour + 2*time.Second, 200, 14987},
	{"10.62.8.44", "GET /cgi-bin/sysmon.cgi HTTP/1.1", 30*time.Hour + 5*time.Second, 200, 402},
	{"10.62.8.31", "GET /cgi-bin/qstat.cgi?u=mrivera HTTP/1.0", 77 * time.Hour, 200, 846},
	{"10.62.8.52", "GET /dmf.html HTTP/1.0", 101 * time.Hour, 200, 2210},
}

// Respond implements webapp.App.
func (a *apache) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	case http.MethodTrace:
		var b strings.Builder
		fmt.Fprintf(&b, "TRACE %s %s\r\n", r.URL.RequestURI(), r.Proto)
		for _, k := range slices.Sorted(func(yield func(string) bool) {
			for k := range r.Header {
				if !yield(k) {
					return
				}
			}
		}) {
			for _, v := range r.Header[k] {
				fmt.Fprintf(&b, "%s: %s\r\n", k, v)
			}
		}
		return webapp.Response{Status: http.StatusOK, Header: header("message/http"), Body: []byte(b.String())}
	case http.MethodOptions:
		h := header("")
		h["Allow"] = []string{"GET, HEAD, POST, OPTIONS, TRACE"}
		h["Content-Length"] = []string{"0"}
		return webapp.Response{Status: http.StatusOK, Header: h}
	default:
		return a.errorPage(http.StatusMethodNotAllowed, "Method Not Allowed",
			"The requested method "+html.EscapeString(r.Method)+" is not allowed for the URL "+html.EscapeString(r.URL.Path)+".<P>")
	}

	p := path.Clean("/" + r.URL.Path)
	if strings.HasPrefix(path.Base(p), ".ht") {
		return a.forbidden(p)
	}
	if name, ok := strings.CutPrefix(p, "/cgi-bin/"); ok {
		return a.cgi(r, body, run, name)
	}
	if p == "/cgi-bin" {
		return a.forbidden(p + "/")
	}
	if r.Method == http.MethodPost {
		return a.errorPage(http.StatusMethodNotAllowed, "Method Not Allowed",
			"The requested method POST is not allowed for the URL "+html.EscapeString(p)+".<P>")
	}
	return a.serveStatic(r, p)
}

// serveStatic answers a document request from the visitor's view of the
// filesystem, so files they change through the shell show on the web too.
func (a *apache) serveStatic(r *http.Request, p string) webapp.Response {
	urlPath := p
	if p == "/" || p == "/sysmon" && strings.HasSuffix(r.URL.Path, "/") {
		urlPath = strings.TrimSuffix(p, "/") + "/index.html"
	}
	if p == "/sysmon" && !strings.HasSuffix(r.URL.Path, "/") {
		h := header("text/html")
		h["Location"] = []string{"http://" + a.env.fqdn() + "/sysmon/"}
		return webapp.Response{Status: http.StatusMovedPermanently, Header: h, Body: []byte(errorBody(a.env.fqdn(),
			"301 Moved Permanently", "Moved Permanently",
			`The document has moved <A HREF="http://`+a.env.fqdn()+`/sysmon/">here</A>.<P>`))}
	}
	if slices.Contains([]string{"/manual", "/icons", "/images"}, strings.TrimSuffix(p, "/")) {
		return a.forbidden(p)
	}
	data, mtime, status := a.readDoc(r, urlPath)
	switch status {
	case http.StatusOK:
	case http.StatusForbidden:
		return a.forbidden(p)
	default:
		return a.notFound(p)
	}
	h := header(contentType(urlPath))
	h["Last-Modified"] = []string{mtime.UTC().Format(http.TimeFormat)}
	h["ETag"] = []string{fmt.Sprintf("\"%x-%x-%x\"", 0x2c00+len(urlPath), len(data), mtime.Unix())}
	h["Accept-Ranges"] = []string{"bytes"}
	return webapp.Response{Status: http.StatusOK, Header: h, Body: data}
}

func (a *apache) readDoc(r *http.Request, urlPath string) (data []byte, mtime time.Time, status int) {
	installed, known := a.static[urlPath]
	data, err, ok := webapp.ReadFile(r, apacheUser, apacheDocRoot+urlPath)
	if !ok {
		if !known {
			return nil, time.Time{}, http.StatusNotFound
		}
		return installed.body, installed.mtime, http.StatusOK
	}
	switch {
	case err == nil:
		mtime = installed.mtime
		if !known || !bytes.Equal(data, installed.body) {
			mtime = time.Now()
		}
		return data, mtime, http.StatusOK
	case errors.Is(err, fs.ErrPermission):
		return nil, time.Time{}, http.StatusForbidden
	default:
		return nil, time.Time{}, http.StatusNotFound
	}
}

func contentType(p string) string {
	switch path.Ext(p) {
	case ".html":
		return "text/html"
	case ".gif":
		return "image/gif"
	case ".class":
		return "application/octet-stream"
	case ".jar":
		return "application/x-java-archive"
	default:
		return "text/plain" // DefaultType
	}
}

// cgi runs one of the scripts in the cgi-bin directory.
func (a *apache) cgi(r *http.Request, body []byte, run webapp.Runner, name string) webapp.Response {
	switch name {
	case "qstat.cgi":
		return a.qstatCGI(r, body, run)
	case "sysmon.cgi":
		if r.Method == http.MethodPost && len(body) > 0 {
			webapp.RecordSubmission(r, run, "unicos-sysmon", apacheUser, "")
		}
		return cgiText(a.env.sysmonFeed())
	case "acctreq.cgi":
		return a.acctreqCGI(r, body, run)
	case "test-cgi":
		return cgiText(a.testCGIOutput(r))
	case "printenv":
		return cgiText(a.printenvOutput(r))
	default:
		return a.notFound("/cgi-bin/" + name)
	}
}

// qstatCGI is the department's qstat.cgi, a Perl script that passes its
// queue and user parameters to qstat through the shell without quoting
// them, so a visitor can append commands of their own.
func (a *apache) qstatCGI(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	queue := webapp.FormValue(r, body, "q")
	user := webapp.FormValue(r, body, "u")
	var out string
	if injected(queue) || injected(user) {
		cmd := "/usr/bin/qstat -a"
		if queue != "" {
			cmd += " " + queue
		}
		if user != "" {
			cmd += " -u " + user
		}
		res := webapp.RunResult(r, run, "unicos-qstat-cgi", apacheUser, cmd)
		out = res.Stdout + res.Stderr
	}
	if out == "" {
		out = qstatAll(a.env.Config.Hostname, queue, user)
	}
	page := "<HTML><HEAD><TITLE>NQS Status - " + a.env.Config.Hostname + "</TITLE></HEAD>\n" +
		"<BODY BGCOLOR=\"#FFFFFF\">\n<H2>NQS batch requests on " + a.env.Config.Hostname + "</H2>\n" +
		"<FORM METHOD=GET ACTION=\"/cgi-bin/qstat.cgi\">Queue: <INPUT NAME=q SIZE=10> User: <INPUT NAME=u SIZE=10> " +
		"<INPUT TYPE=submit VALUE=\"Show\"></FORM>\n<PRE>\n" + html.EscapeString(out) + "</PRE>\n<HR>\n" +
		"<I>" + time.Now().In(a.env.TimeZone()).Format("Mon Jan _2 15:04:05 MST 2006") + "</I>\n</BODY></HTML>\n"
	return webapp.Response{Status: http.StatusOK, Header: header("text/html"), Body: []byte(page)}
}

// injected reports whether a CGI parameter would make the shell do more
// than pass it to qstat as an argument.
func injected(v string) bool { return strings.ContainsAny(v, ";|&`$<>\n()") }

// acctreqCGI records an account request; the form asks for the login name
// and initial password wanted.
func (a *apache) acctreqCGI(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if r.Method != http.MethodPost {
		h := header("text/html")
		h["Location"] = []string{"http://" + a.env.fqdn() + "/accounts.html"}
		return webapp.Response{Status: http.StatusFound, Header: h, Body: []byte(errorBody(a.env.fqdn(), "302 Found", "Found",
			`The document has moved <A HREF="http://`+a.env.fqdn()+`/accounts.html">here</A>.<P>`))}
	}
	login := webapp.FormValue(r, body, "login")
	if login == "" {
		login = apacheUser
	}
	webapp.RecordSubmission(r, run, "unicos-acctreq", login, "")
	page := "<HTML><HEAD><TITLE>Account request received</TITLE></HEAD>\n<BODY BGCOLOR=\"#FFFFFF\">\n" +
		"<H2>Thank you</H2>\n<P>Your request has been mailed to the consultants. Accounts are normally created " +
		"within two working days once your PI has confirmed the allocation.\n<P><A HREF=\"/\">Return to the facility page</A>\n</BODY></HTML>\n"
	return webapp.Response{Status: http.StatusOK, Header: header("text/html"), Body: []byte(page)}
}

// cgiEnv is the environment Apache 1.3 gives a CGI script.
func (a *apache) cgiEnv(r *http.Request) map[string]string {
	remote, remotePort, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remote, remotePort = r.RemoteAddr, ""
	}
	env := map[string]string{
		"DOCUMENT_ROOT":     apacheDocRoot,
		"GATEWAY_INTERFACE": "CGI/1.1",
		"PATH":              "/bin:/usr/bin:/usr/ucb",
		"QUERY_STRING":      r.URL.RawQuery,
		"REMOTE_ADDR":       remote,
		"REMOTE_PORT":       remotePort,
		"REQUEST_METHOD":    r.Method,
		"REQUEST_URI":       r.URL.RequestURI(),
		"SCRIPT_FILENAME":   apacheCGIDir + "/" + path.Base(r.URL.Path),
		"SCRIPT_NAME":       "/cgi-bin/" + path.Base(r.URL.Path),
		"SERVER_ADDR":       a.env.Config.IPv4,
		"SERVER_ADMIN":      "consult@" + a.env.fqdn(),
		"SERVER_NAME":       a.env.fqdn(),
		"SERVER_PORT":       strconv.Itoa(webPort),
		"SERVER_PROTOCOL":   r.Proto,
		"SERVER_SIGNATURE":  "<ADDRESS>" + apacheServer + " Server at " + a.env.fqdn() + " Port 80</ADDRESS>\n",
		"SERVER_SOFTWARE":   apacheServer,
		"TZ":                zoneName,
	}
	for k, vs := range r.Header {
		env["HTTP_"+strings.ToUpper(strings.ReplaceAll(k, "-", "_"))] = strings.Join(vs, ", ")
	}
	if r.Host != "" {
		env["HTTP_HOST"] = r.Host
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		env["CONTENT_TYPE"] = ct
		delete(env, "HTTP_CONTENT_TYPE")
	}
	if r.ContentLength > 0 {
		env["CONTENT_LENGTH"] = strconv.FormatInt(r.ContentLength, 10)
		delete(env, "HTTP_CONTENT_LENGTH")
	}
	return env
}

// testCGIOutput runs Apache 1.3's test-cgi shell script.
func (a *apache) testCGIOutput(r *http.Request) string {
	env := a.cgiEnv(r)
	var b strings.Builder
	b.WriteString("CGI/1.0 test script report:\n\n")
	args := ""
	argc := 0
	if q := r.URL.RawQuery; q != "" && !strings.Contains(q, "=") {
		args = strings.ReplaceAll(q, "+", " ")
		argc = len(strings.Fields(args))
	}
	fmt.Fprintf(&b, "argc is %d. argv is %s.\n\n", argc, args)
	for _, k := range []string{
		"SERVER_SOFTWARE", "SERVER_NAME", "GATEWAY_INTERFACE", "SERVER_PROTOCOL", "SERVER_PORT", "REQUEST_METHOD",
		"HTTP_ACCEPT", "PATH_INFO", "PATH_TRANSLATED", "SCRIPT_NAME", "QUERY_STRING", "REMOTE_HOST", "REMOTE_ADDR",
		"REMOTE_USER", "AUTH_TYPE", "CONTENT_TYPE", "CONTENT_LENGTH",
	} {
		fmt.Fprintf(&b, "%s = %s\n", k, env[k])
	}
	return b.String()
}

// printenvOutput runs Apache 1.3's printenv Perl script.
func (a *apache) printenvOutput(r *http.Request) string {
	env := a.cgiEnv(r)
	var b strings.Builder
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range env {
			if !yield(k) {
				return
			}
		}
	}) {
		v := strings.ReplaceAll(strings.ReplaceAll(env[k], "\n", `\n`), `"`, `\"`)
		fmt.Fprintf(&b, "%s=\"%s\"\n", k, v)
	}
	return b.String()
}

func cgiText(body string) webapp.Response {
	return webapp.Response{Status: http.StatusOK, Header: header("text/plain"), Body: []byte(body)}
}

func header(ctype string) http.Header {
	h := http.Header{
		"Date":       {time.Now().UTC().Format(http.TimeFormat)},
		"Server":     {apacheServer},
		"Connection": {"close"},
	}
	if ctype != "" {
		h["Content-Type"] = []string{ctype}
	}
	return h
}

func (a *apache) notFound(p string) webapp.Response {
	return a.errorPage(http.StatusNotFound, "Not Found",
		"The requested URL "+html.EscapeString(p)+" was not found on this server.<P>")
}

func (a *apache) forbidden(p string) webapp.Response {
	return a.errorPage(http.StatusForbidden, "Forbidden",
		"You don't have permission to access "+html.EscapeString(p)+"\non this server.<P>")
}

func (a *apache) errorPage(code int, title, msg string) webapp.Response {
	status := fmt.Sprintf("%d %s", code, title)
	h := header("text/html; charset=iso-8859-1")
	if code == http.StatusMethodNotAllowed {
		h["Allow"] = []string{"GET, HEAD, POST, OPTIONS, TRACE"}
	}
	return webapp.Response{Status: code, Header: h, Body: []byte(errorBody(a.env.fqdn(), status, title, msg))}
}

func errorBody(host, status, title, msg string) string {
	return "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<HTML><HEAD>\n<TITLE>" + status +
		"</TITLE>\n</HEAD><BODY>\n<H1>" + title + "</H1>\n" + msg + "\n<HR>\n<ADDRESS>" + apacheServer +
		" Server at " + host + " Port 80</ADDRESS>\n</BODY></HTML>\n"
}

// sysmonFeed is what sysmon.cgi prints for the applet to draw.
func (e *Env) sysmonFeed() string {
	now := time.Now().In(e.TimeZone())
	sec := now.Second()
	var b strings.Builder
	fmt.Fprintf(&b, "HOST %s\nSERIAL %s\nTIME %s\nUPTIME %d\nNCPU %d\n", e.Config.Hostname, serial,
		now.Format("2006-01-02 15:04:05 MST"), int(time.Since(e.BootTime).Seconds()), ncpu)
	busy := []int{99, 97, 98, 96, 71, 68, 12, 4}
	for i, u := range busy {
		fmt.Fprintf(&b, "CPU %d %d\n", i, max(0, u-(sec+i*7)%5))
	}
	running, queued := 0, 0
	for i := range requests {
		r := &requests[i]
		if r.running() {
			running++
		} else {
			queued++
		}
	}
	fmt.Fprintf(&b, "MEM %d %d\nNQS %d %d\nDMF 3 0\nEND\n", memWords>>20, 103, running, queued)
	return b.String()
}

// cmdHttpd answers httpd and apachectl run from the shell.
func cmdHttpd(_ context.Context, p *shell.Proc) int {
	name := path.Base(p.Args[0])
	args := p.Args[1:]
	if name == "apachectl" {
		if len(args) == 0 {
			p.Printf("usage: %s (start|stop|restart|fullstatus|status|graceful|configtest|help)\n", p.Args[0])
			return 1
		}
		switch args[0] {
		case "configtest":
			p.Errorf("Syntax OK")
			return 0
		case "status", "fullstatus":
			p.Errorf("%s: lynx: not found", p.Args[0])
			return 1
		case "start":
			p.Printf("%s start: httpd (pid %d) already running\n", p.Args[0], apachePID)
			return 0
		default:
			if p.Sh.FS.User != "root" {
				p.Printf("%s %s: httpd could not be %sed\n", p.Args[0], args[0], args[0])
				return 3
			}
			p.Printf("%s %s: httpd %sed\n", p.Args[0], args[0], args[0])
			return 0
		}
	}
	for _, a := range args {
		switch a {
		case "-v":
			p.Printf("Server version: %s\nServer built:   %s\n", apacheServer, apacheBuilt)
			return 0
		case "-V":
			p.Printf("Server version: %s\nServer built:   %s\nServer's Module Magic Number: 19990320:6\n"+
				"Server compiled with....\n -D HAVE_MMAP\n -D USE_FCNTL_SERIALIZED_ACCEPT\n -D HTTPD_ROOT=\"%s\"\n"+
				" -D SUEXEC_BIN=\"%s/bin/suexec\"\n -D DEFAULT_PIDLOG=\"logs/httpd.pid\"\n"+
				" -D SERVER_CONFIG_FILE=\"conf/httpd.conf\"\n", apacheServer, apacheBuilt, apacheRoot, apacheRoot)
			return 0
		case "-t":
			p.Errorf("Syntax OK")
			return 0
		}
	}
	p.Errorf("[%s] [crit] (125)Address already in use: make_sock: could not bind to port 80",
		time.Now().Format("Mon Jan _2 15:04:05 2006"))
	return 1
}
