package os400

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

type call struct{ method, user, cmd string }

func respond(t *testing.T, port int, tls bool, method, target, body string) (webapp.Response, []call) {
	t.Helper()
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	var app webapp.App
	for _, s := range e.WebSites() {
		if s.Port == port && s.TLS == tls {
			app = s.App
		}
	}
	if app == nil {
		t.Fatalf("no site on port %d", port)
	}
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if !tls {
		r.TLS = nil
	}
	var calls []call
	run := func(m, u, c string) (string, string) {
		calls = append(calls, call{m, u, c})
		return "", ""
	}
	return app.Respond(r, []byte(body), run), calls
}

func TestAdminRedirectsToNavigator(t *testing.T) {
	resp, _ := respond(t, adminPort, false, http.MethodGet, "http://glisprd:2001/", "")
	if resp.Status != http.StatusFound || resp.Header.Get("Location") != "http://glisprd:2002/Navigator/" {
		t.Errorf("2001 / = %d %v", resp.Status, resp.Header)
	}
	resp, _ = respond(t, adminTLSPort, true, http.MethodGet, "https://glisprd:2010/", "")
	if resp.Header.Get("Location") != "https://glisprd:2003/Navigator/" {
		t.Errorf("2010 / = %d %v", resp.Status, resp.Header)
	}
	resp, _ = respond(t, adminPort, false, http.MethodGet, "http://glisprd:2001/HTTPAdmin/", "")
	if !strings.Contains(string(resp.Body), "IBM Web Administration for i") {
		t.Errorf("HTTPAdmin body = %q", resp.Body)
	}
}

func TestLoginsRecorded(t *testing.T) {
	for _, tc := range []struct {
		port         int
		target, body string
		method, want string
		msg          string
	}{
		{adminPort, "http://h:2001/HTTPAdmin/j_security_check", "j_username=qsecofr&j_password=x", "ibmi-httpadmin-login", "QSECOFR", "CPF22E2"},
		{navPort, "http://h:2002/Navigator/login", "user=nobody&password=x", "ibmi-navigator-login", "NOBODY", "CPF2204"},
		{navPort, "http://h:2002/Navigator/login", "user=tschmidt&password=x", "ibmi-navigator-login", "TSCHMIDT", "CPF22E3"},
		{80, "http://h/cgi-bin/cuslogin.pgm", "cust=C0010042&pwd=x", "ibmi-erpweb-login", "C0010042", "not valid"},
	} {
		resp, calls := respond(t, tc.port, false, http.MethodPost, tc.target, tc.body)
		if len(calls) != 1 || calls[0].method != tc.method || calls[0].user != tc.want {
			t.Errorf("%s: calls = %v", tc.target, calls)
		}
		if !strings.Contains(string(resp.Body), tc.msg) {
			t.Errorf("%s: body = %q, want %q", tc.target, resp.Body, tc.msg)
		}
	}
}

func TestERPWeb(t *testing.T) {
	resp, calls := respond(t, 80, false, http.MethodGet, "http://h/cgi-bin/ordinq.pgm?ord=4810200", "")
	if resp.Status != http.StatusOK || !strings.Contains(string(resp.Body), "PO-77310") || len(calls) != 0 {
		t.Errorf("order inquiry = %d %q %v", resp.Status, resp.Body, calls)
	}
	resp, calls = respond(t, 80, false, http.MethodGet, "http://h/cgi-bin/ordinq.pgm?ord=1'+OR+1=1--", "")
	if resp.Status != http.StatusInternalServerError || len(calls) != 1 || calls[0].method != "ibmi-erpweb-ordinq" {
		t.Errorf("injection = %d %v", resp.Status, calls)
	}
	resp, _ = respond(t, 80, false, http.MethodGet, "http://h/tn5250/", "")
	if !strings.Contains(string(resp.Body), `code="org.tn5250j.My5250Applet"`) {
		t.Errorf("tn5250 page = %q", resp.Body)
	}
	resp, _ = respond(t, 443, true, http.MethodGet, "https://h/tn5250/tn5250j.jar", "")
	if len(resp.Body) != tn5250jSize || string(resp.Body[:2]) != "PK" {
		t.Errorf("jar: %d bytes", len(resp.Body))
	}
	resp, calls = respond(t, 80, false, http.MethodGet, "http://h/QSYS.LIB/QSYS.LIB/QSECOFR.USRPRF", "")
	if resp.Status != http.StatusForbidden || len(calls) != 1 {
		t.Errorf("traversal = %d %v", resp.Status, calls)
	}
	if resp, _ = respond(t, 80, false, http.MethodGet, "http://h/wp-login.php", ""); resp.Status != http.StatusNotFound {
		t.Errorf("404 = %d", resp.Status)
	}
}

func TestCurlFromShell(t *testing.T) {
	s := newSession(t, "dmueller")
	if out, _, _ := s.run("curl -si http://localhost:2001/"); !strings.Contains(out, "302") || !strings.Contains(out, ":2002/Navigator/") {
		t.Errorf("curl 2001 = %q", out)
	}
	if out, _, _ := s.run("curl -s http://localhost:2002/Navigator/login"); !strings.Contains(out, "IBM Navigator for i") {
		t.Errorf("curl 2002 = %q", out)
	}
}
