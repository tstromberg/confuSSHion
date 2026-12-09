package movabletype

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func testApp() *App {
	return New(&Install{
		Started: time.Now().Add(-time.Hour), Hostname: "blog-01", ServerHeader: "Apache/2.4.62 (Debian)",
		Httpd: "/usr/sbin/apache2", Comm: "apache2", HttpdArgs: "-k start", User: "www-data", Group: "www-data",
		ConfFile: "/etc/apache2/sites-enabled/mt.conf", CGIDir: "/usr/lib/cgi-bin/mt", StaticDir: "/var/www/html/mt-static",
		DocRoot: "/var/www/html", Perl: "/usr/bin/perl", PIDs: []int{900, 901, 902}, Port: 8000, Init: webapp.Systemd,
	})
}

func TestRespond(t *testing.T) {
	a := testApp()
	var ran []string
	run := func(method, user, cmd string) (string, string) {
		ran = append(ran, method+"|"+user+"|"+cmd)
		return "mt-ok\n", ""
	}
	do := func(method, target, body string) webapp.Response {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Host = "blog-01:8000"
		return a.Respond(r, []byte(body), run)
	}

	w := do(http.MethodGet, "/cgi-bin/mt/mt-wizard.cgi", "")
	if w.Status != http.StatusOK || w.Header.Get("Server") != "Apache/2.4.62 (Debian)" || !strings.Contains(string(w.Body), "Welcome to Movable Type") {
		t.Errorf("wizard = %d %v", w.Status, w.Header)
	}
	// Every mt-static file a wizard page references is served.
	mail := do(http.MethodGet, "/cgi-bin/mt/mt-wizard.cgi?__mode=optional", "")
	for _, ref := range strings.Split(string(mail.Body), `"/mt-static/`)[1:] {
		p := "/mt-static/" + ref[:strings.IndexAny(ref, `"?`)]
		if r := do(http.MethodGet, p, ""); r.Status != http.StatusOK {
			t.Errorf("GET %s = %d", p, r.Status)
		}
	}
	if r := do(http.MethodGet, "/cgi-bin/mt/mt.cgi", ""); r.Status != http.StatusFound || r.Header.Get("Location") != "/cgi-bin/mt/mt-wizard.cgi" {
		t.Errorf("mt.cgi = %d %v", r.Status, r.Header)
	}
	nf := do(http.MethodGet, "/.env", "")
	if nf.Status != http.StatusNotFound || !strings.Contains(string(nf.Body), "<address>Apache/2.4.62 (Debian) Server at blog-01 Port 8000</address>") {
		t.Errorf("404 = %d %s", nf.Status, nf.Body)
	}
	opt := do(http.MethodOptions, "/", "")
	if opt.Status != http.StatusOK || opt.Header.Get("Allow") != "GET,POST,OPTIONS,HEAD" || opt.Header.Get("Server") != "Apache/2.4.62 (Debian)" || len(opt.Body) != 0 {
		t.Errorf("OPTIONS / = %d headers=%v body=%q", opt.Status, opt.Header, opt.Body)
	}
	if bad := do("MMUP", "/", ""); bad.Status != http.StatusMethodNotAllowed || bad.Header.Get("Allow") != "GET,POST,OPTIONS,HEAD" {
		t.Errorf("MMUP / = %d headers=%v", bad.Status, bad.Header)
	}
	if len(ran) != 0 {
		t.Errorf("page views recorded %q", ran)
	}

	// A plain sendmail path is just saved; shell syntax runs, output first.
	form := url.Values{"__mode": {"optional"}, "test": {"1"}, "sendmail_path": {"/usr/sbin/sendmail"}}.Encode()
	if r := do(http.MethodPost, "/cgi-bin/mt/mt-wizard.cgi", form); !strings.Contains(string(r.Body), "test message was sent") {
		t.Errorf("plain = %s", r.Body)
	}
	form = url.Values{"__mode": {"optional"}, "test": {"1"}, "sendmail_path": {"/usr/sbin/sendmail;id;"}}.Encode()
	r := do(http.MethodPost, "/cgi-bin/mt/mt-wizard.cgi", form)
	if !strings.HasPrefix(string(r.Body), "mt-ok\n<!DOCTYPE html>") {
		t.Errorf("injection = %.120q", r.Body)
	}
	want := []string{"movabletype-wizard|www-data|", "movabletype-wizard|www-data|/usr/sbin/sendmail;id; -oi -t"}
	if strings.Join(ran, "\n") != strings.Join(want, "\n") {
		t.Errorf("recorded %q, want %q", ran, want)
	}
}

func TestSeed(t *testing.T) {
	nodes := map[string]*vfs.Node{}
	testApp().Seed(nodes, time.Now().AddDate(0, -1, 0))
	for _, p := range []string{
		"/usr/lib/cgi-bin/mt/mt-wizard.cgi", "/usr/lib/cgi-bin/mt/lib/MT.pm", "/var/www/html/mt-static/css/simple.css",
		"/etc/apache2/sites-enabled/mt.conf", "/usr/sbin/apache2", "/var/www/html/index.html",
	} {
		if _, ok := nodes[p]; !ok {
			t.Errorf("Seed did not create %s", p)
		}
	}
	if n := nodes["/var/www/html/mt-static/support"]; n == nil || n.Owner != "www-data" {
		t.Errorf("mt-static/support = %+v, want owned by www-data", n)
	}
}
