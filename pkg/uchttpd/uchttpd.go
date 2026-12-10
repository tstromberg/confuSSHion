// Package uchttpd simulates the embedded uc-httpd 1.0.0 web interface shipped
// on HiSilicon Hi3520D / NETSurveillance H.264 DVR appliances.
package uchttpd

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const serverHeader = "uc-httpd 1.0.0"

// App is the DVR's embedded HTTP management console.
type App struct{}

// Sites returns the interface's listener on port 80.
func (a App) Sites() []webapp.Site { return []webapp.Site{{App: a, Port: 80}} }

// Respond serves the NETSurveillance WEB login console and embedded CGI
// endpoints commonly probed on HiSilicon DVR hardware.
func (App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if r.Method == http.MethodConnect {
		return webapp.Response{
			Status: http.StatusMethodNotAllowed,
			Body: []byte("<html><head><title>405 Method Not Allowed</title></head>\n" +
				"<body><h1>405 Method Not Allowed</h1>\nMethod CONNECT is not allowed.\n</body></html>\n"),
			Header: http.Header{
				"Server":       {serverHeader},
				"Content-Type": {"text/html; charset=utf-8"},
				"Allow":        {"GET, POST, PUT"},
			},
		}
	}
	rawPath := r.URL.Path
	if target, ok := traversalTarget(rawPath); ok {
		webapp.RecordSubmission(r, run, "uchttpd-traversal", "root", target)
		if target != "/" {
			if data, err, hasFS := webapp.ReadFile(r, "root", target); hasFS && err == nil {
				return textPage(string(data))
			}
		}
		return notFoundPage(rawPath)
	}
	cleanPath := path.Clean("/" + rawPath)

	switch cleanPath {
	case "/", "/index.html", "/Login.htm", "/login.htm", "/Login.html":
		return htmlPage(http.StatusOK, loginHTML)
	case "/dvr.html", "/main.htm", "/Config.htm":
		return htmlPage(http.StatusOK, statusHTML)
	case "/login.rsp":
		user := webapp.FormValue(r, body, "user", "username", "UserName")
		if user == "" {
			user = "admin"
		}
		if run != nil {
			run("uchttpd-login", user, "")
		}
		resp := jsonPage(http.StatusOK, `{"result":0,"session":"0x0000001a","alive":60}`+"\n")
		resp.Header["Set-Cookie"] = []string{"uid=" + user + "; Path=/"}
		return resp
	case "/device.rsp":
		if mdc := webapp.FormValue(r, body, "mdc"); mdc != "" {
			var out string
			if run != nil {
				stdout, stderr := run("uchttpd-device-rce", "root", mdc)
				out = stdout + stderr
			}
			return textPage(out)
		}
		if run != nil {
			run("uchttpd-device-info", "admin", "")
		}
		return jsonPage(http.StatusOK,
			`{"result":0,"list":[{"uid":"admin","pwd":"admin","role":2,"en":1}]}`+"\n")
	case "/shell":
		cmd := strings.TrimSpace(r.URL.RawQuery)
		if decoded, err := url.QueryUnescape(cmd); err == nil {
			cmd = strings.TrimSpace(decoded)
		}
		if cmd == "" {
			cmd = strings.TrimSpace(string(body))
		}
		var out string
		if run != nil {
			stdout, stderr := run("hisilicon-dvr-shell", "root", cmd)
			out = stdout + stderr
		}
		return textPage(out)
	case "/cgi-bin/hi3510/param.cgi", "/cgi-bin/nobody/Machine.cgi":
		if run != nil {
			run("uchttpd-cgi-probe", "admin", "")
		}
		return textPage(
			"var model=\"HI3520D-8CH\";\n" +
				"var softVersion=\"V4.02.R11.00000117.12001.130600\";\n" +
				"var hardVersion=\"HI3520DV300\";\n" +
				"var webVersion=\"2.1.7.14\";\n")
	case "/SDK/webLanguage":
		if r.Method == http.MethodPut || r.Method == http.MethodPost {
			return sdkWebLanguage(body, run)
		}
	default:
	}

	if run != nil && (strings.HasPrefix(cleanPath, "/cgi-bin/") || strings.HasSuffix(cleanPath, ".rsp")) {
		run("uchttpd-probe", "admin", "")
	}
	return notFoundPage(rawPath)
}

// traversalTarget extracts the cleaned absolute target path when rawPath
// contains an actual ".." path segment (CVE-2017-16725). Paths with ".."
// embedded inside a filename or malformed encoding (such as /static../boot.ini
// or /..;/etc/passwd) do not match.
func traversalTarget(rawPath string) (string, bool) {
	hasDotDot := false
	for seg := range strings.SplitSeq(rawPath, "/") {
		if seg == ".." {
			hasDotDot = true
			break
		}
	}
	if !hasDotDot {
		return "", false
	}
	return path.Clean("/" + rawPath), true
}

func notFoundPage(rawPath string) webapp.Response {
	return htmlPage(http.StatusNotFound, fmt.Sprintf(
		"<html><head><title>404 Not Found</title></head>\n<body><h1>404 Not Found</h1>\n"+
			"The requested URL %s was not found on this server.\n</body></html>\n",
		html.EscapeString(rawPath)))
}

func htmlPage(status int, body string) webapp.Response {
	return webapp.Response{Status: status, Body: []byte(body), Header: http.Header{
		"Server":       {serverHeader},
		"Content-Type": {"text/html; charset=utf-8"},
	}}
}

func textPage(body string) webapp.Response {
	return webapp.Response{Status: http.StatusOK, Body: []byte(body), Header: http.Header{
		"Server":       {serverHeader},
		"Content-Type": {"text/plain; charset=utf-8"},
	}}
}

// sdkWebLanguage simulates Hikvision's PUT /SDK/webLanguage (CVE-2021-36260),
// running any shell substitution embedded in <language>...</language> as root.
func sdkWebLanguage(body []byte, run webapp.Runner) webapp.Response {
	cmd := extractLanguageCommand(string(body))
	if run != nil {
		run("hikvision-weblanguage", "root", cmd)
	}
	return webapp.Response{
		Status: http.StatusOK,
		Body: []byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
			`<ResponseStatus version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">` + "\n" +
			`<requestURL>/SDK/webLanguage</requestURL>` + "\n" +
			`<statusCode>1</statusCode>` + "\n" +
			`<statusString>OK</statusString>` + "\n" +
			`<subStatusCode>ok</subStatusCode>` + "\n" +
			`</ResponseStatus>` + "\n"),
		Header: http.Header{
			"Server":       {serverHeader},
			"Content-Type": {"application/xml; charset=utf-8"},
		},
	}
}

func extractLanguageCommand(s string) string {
	lower := strings.ToLower(s)
	start := strings.Index(lower, "<language>")
	if start >= 0 {
		s = s[start+len("<language>"):]
		if end := strings.Index(strings.ToLower(s), "</language>"); end >= 0 {
			s = s[:end]
		}
	}
	if i := strings.Index(s, "$("); i >= 0 {
		depth := 0
		for j := i + 1; j < len(s); j++ {
			switch s[j] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					return strings.TrimSpace(s[i+2 : j])
				}
			default:
			}
		}
	}
	if _, after, ok := strings.Cut(s, "`"); ok {
		if inner, _, closed := strings.Cut(after, "`"); closed {
			return strings.TrimSpace(inner)
		}
	}
	return ""
}

func jsonPage(status int, body string) webapp.Response {
	return webapp.Response{Status: status, Body: []byte(body), Header: http.Header{
		"Server":       {serverHeader},
		"Content-Type": {"application/json"},
	}}
}

const loginHTML = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>NETSurveillance WEB</title>
</head>
<body>
<h2>NETSurveillance WEB — H.264 Digital Video Recorder</h2>
<form action="/login.rsp" method="POST">
  <label>User Name: <input type="text" name="user" value="admin"></label><br>
  <label>Password: <input type="password" name="pwd" value=""></label><br>
  <input type="submit" value="Login">
</form>
<p>Device Model: HI3520D-8CH | Firmware: V4.02.R11.00000117</p>
</body>
</html>
`

const statusHTML = `<!DOCTYPE html>
<html>
<head><title>NETSurveillance WEB — System Status</title></head>
<body>
<h2>DVR System Status</h2>
<ul>
  <li>Hardware: HiSilicon Hi3520D (8-Channel H.264 DVR)</li>
  <li>Media Port: 34567 | RTSP Port: 554</li>
  <li>Storage: /mnt/hdd0 (1000 GB SATA — Recording)</li>
</ul>
</body>
</html>
`
