// Package luci simulates the LuCI login of an OpenWrt router, where every
// password is refused and each one tried is recorded, and the vendor web API
// beside it, whose set_wifi_client operation splices macaddr into an awk
// program, so an awk system() call in it runs as root.
package luci

import (
	"encoding/json"
	"html"
	"maps"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// App is the router's uhttpd serving LuCI.
type App struct {
	Hostname string
}

// Respond answers r as uhttpd with LuCI, recording login attempts through run.
func (a App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	p := path.Clean("/" + r.URL.Path)
	switch {
	case p == "/" || p == "/index.html":
		return respond(http.StatusOK, `<?xml version="1.0" encoding="utf-8"?>`+"\n"+
			`<!DOCTYPE html>`+"\n"+`<html><head><meta http-equiv="refresh" content="0; URL=cgi-bin/luci/" /></head>`+
			`<body><a href="cgi-bin/luci/">LuCI - Lua Configuration Interface</a></body></html>`+"\n")
	case p == "/cgi-bin/luci" || strings.HasPrefix(p, "/cgi-bin/luci/"):
		user, msg := "root", ""
		if r.Method == http.MethodPost {
			if name := webapp.FormValue(r, body, "luci_username"); name != "" {
				user = name
			}
			if run != nil {
				run("luci-login", user, "")
			}
			msg = `<div class="alert-message warning">Invalid username and/or password! Please try again.</div>` + "\n"
		}
		resp := respond(http.StatusForbidden, `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>`+html.EscapeString(a.Hostname)+` - LuCI</title>
<link rel="stylesheet" href="/luci-static/bootstrap/cascade.css"></head>
<body class="lang_en" data-page="admin">
<div id="maincontent" class="container">
`+msg+`<form method="post">
<div class="cbi-map"><h2 name="content">Authorization Required</h2>
<div class="cbi-map-descr">Please enter your username and password.</div>
<div class="cbi-value"><label class="cbi-value-title" for="luci_username">Username</label>
<input class="cbi-input-text" type="text" name="luci_username" id="luci_username" value="`+html.EscapeString(user)+`"></div>
<div class="cbi-value"><label class="cbi-value-title" for="luci_password">Password</label>
<input class="cbi-input-password" type="password" name="luci_password" id="luci_password"></div></div>
<div class="cbi-page-actions"><input type="submit" value="Login" class="btn cbi-button cbi-button-apply"></div>
</form>
</div>
</body>
</html>
`)
		resp.Header["X-LuCI-Login-Required"] = []string{"yes"}
		return resp
	case p == "/cgi-bin/webapi" && r.Method == http.MethodPost:
		return webAPI(body, run)
	default:
		return respond(http.StatusNotFound, "<h1>Not Found</h1>The requested URL "+html.EscapeString(p)+" was not found on this server.\n")
	}
}

func respond(status int, body string) webapp.Response {
	return webapp.Response{Status: status, Body: []byte(body), Header: http.Header{
		"Content-Type":  {"text/html; charset=utf-8"},
		"Cache-Control": {"no-cache"},
	}}
}

// awkSystem matches an awk system() call whose argument is a string literal.
var awkSystem = regexp.MustCompile(`system\(\s*"((?:[^"\\]|\\.)*)"\s*\)`)

// awkUnescape decodes the escapes of an awk string literal that matter to
// a shell command: \" and \\. Others are kept as written.
var awkUnescape = strings.NewReplacer(`\"`, `"`, `\\`, `\`)

// webAPI answers the vendor API's JSON calls. The commands in awk system()
// calls injected into any string field run in the router's shell as root,
// their output first in the body, as the CGI's stdout carries it. The awk
// program itself is never run.
func webAPI(body []byte, run webapp.Runner) webapp.Response {
	var req map[string]any
	if err := json.Unmarshal(body, &req); err != nil {
		if run != nil {
			run("openwrt-webapi", "root", "")
		}
		return webAPIResponse("", `{"code":-1,"msg":"invalid json"}`)
	}
	var cmds []string
	for _, k := range slices.Sorted(maps.Keys(req)) {
		v, ok := req[k].(string)
		if !ok {
			continue
		}
		for _, m := range awkSystem.FindAllStringSubmatch(v, -1) {
			cmds = append(cmds, awkUnescape.Replace(m[1]))
		}
	}
	var out strings.Builder
	switch {
	case run == nil:
	case len(cmds) == 0:
		run("openwrt-webapi", "root", "")
	default:
		for _, cmd := range cmds {
			stdout, _ := run("openwrt-webapi", "root", cmd)
			out.WriteString(stdout)
		}
	}
	if op, ok := req["operation"].(string); !ok || op == "" {
		return webAPIResponse(out.String(), `{"code":-1,"msg":"unknown operation"}`)
	}
	return webAPIResponse(out.String(), `{"code":0,"msg":"success"}`)
}

func webAPIResponse(prefix, result string) webapp.Response {
	return webapp.Response{Status: http.StatusOK, Body: []byte(prefix + result + "\n"), Header: http.Header{
		"Content-Type":  {"application/json"},
		"Cache-Control": {"no-cache"},
	}}
}
