package unicos

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func TestWebSite(t *testing.T) {
	e := newEnv(t)
	sites := e.WebSites()
	if len(sites) != 1 || sites[0].Port != 80 {
		t.Fatalf("WebSites = %+v", sites)
	}
	app := sites[0].App
	get := func(target string) webapp.Response {
		t.Helper()
		return app.Respond(httptest.NewRequest(http.MethodGet, target, http.NoBody), nil, nil)
	}
	for _, tc := range []struct {
		path   string
		status int
		want   string
	}{
		{"/", http.StatusOK, "sn9417"},
		{"/sysmon/", http.StatusOK, `<APPLET CODE="CrayMon.class" ARCHIVE="craymon.jar"`},
		{"/sysmon/CrayMon.class", http.StatusOK, "\xca\xfe\xba\xbe"},
		{"/sysmon/craymon.jar", http.StatusOK, "PK\x03\x04"},
		{"/cgi-bin/qstat.cgi", http.StatusOK, "4113.sn9417"},
		{"/cgi-bin/sysmon.cgi", http.StatusOK, "CPU 0"},
		{"/cgi-bin/test-cgi", http.StatusOK, "SERVER_SOFTWARE = Apache/1.3.9 (Unix)"},
		{"/nope.html", http.StatusNotFound, "Apache/1.3.9 (Unix) Server at sn9417.atmos.local Port 80"},
		{"/.htaccess", http.StatusForbidden, "Forbidden"},
	} {
		resp := get(tc.path)
		if resp.Status != tc.status || !strings.Contains(string(resp.Body), tc.want) {
			t.Errorf("GET %s = %d %q, want %d containing %q", tc.path, resp.Status, resp.Body, tc.status, tc.want)
		}
		if got := resp.Header.Get("Server"); got != "Apache/1.3.9 (Unix)" {
			t.Errorf("GET %s Server = %q", tc.path, got)
		}
	}

	// Shell metacharacters in qstat.cgi reach the shell through Perl's
	// backticks; the command is handed to the runner rather than answered.
	var ran string
	req := httptest.NewRequest(http.MethodGet, "/cgi-bin/qstat.cgi?u="+url.QueryEscape("x;cat /etc/passwd"), http.NoBody)
	req = webapp.WithResultRunner(req, func(method, user, cmd string) webapp.Result {
		ran = method + " " + user + " " + cmd
		return webapp.Result{Stdout: "root:x:0:0:Super-User:/:/bin/sh\n"}
	})
	resp := app.Respond(req, nil, nil)
	if !strings.Contains(ran, "unicos-qstat-cgi nobody") || !strings.Contains(ran, "cat /etc/passwd") {
		t.Errorf("injected qstat.cgi ran %q", ran)
	}
	if !strings.Contains(string(resp.Body), "root:x:0:0") {
		t.Errorf("injected qstat.cgi body = %q", resp.Body)
	}
}
