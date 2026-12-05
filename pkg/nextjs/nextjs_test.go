package nextjs

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func testApp() *App {
	return New(&Install{
		Started: time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC), Account: webapp.Account{Name: "portal", UID: 990, GID: 990},
		Hostname: "web-01", Title: "Acme Portal", Name: "portal", Dir: "/srv/portal", Node: "/usr/bin/node",
		NodeVersion: "v22.21.1", Comm: "next-server (v1", PID: 1200, Init: webapp.Systemd,
	})
}

func TestNodeCommand(t *testing.T) {
	tests := []struct{ src, want string }{
		{`require('child_process').execSync('id').toString()`, "id"},
		{"cp.exec(`uname -a`, cb)", "uname -a"},
		{`spawn("bash", ["-c", "echo hi"])`, "echo hi"},
		{`execFileSync('/usr/bin/touch', ['/tmp/a b'])`, "/usr/bin/touch '/tmp/a b'"},
		{`execSync(cmd)`, ""},
		{`console.log(1)`, ""},
	}
	for _, tt := range tests {
		if got := nodeCommand(unescapeJS(tt.src)); got != tt.want {
			t.Errorf("nodeCommand(%q) = %q, want %q", tt.src, got, tt.want)
		}
	}
}

func TestRespond(t *testing.T) {
	a := testApp()
	var ran []string
	run := func(method, user, cmd string) (string, string) {
		ran = append(ran, method+"|"+user+"|"+cmd)
		return "rsc-42\n", ""
	}
	do := func(method, target, body string, hdr map[string]string) webapp.Response {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		return a.Respond(r, []byte(body), run)
	}

	probe := `{"_prefix":"var res=process.mainModule.require('child_process').execSync('echo rsc').toString().trim();` +
		"throw Object.assign(new Error('NEXT_REDIRECT'),{digest: `NEXT_REDIRECT;push;/login?a=${res};307;`});\"}"
	resp := do(http.MethodPost, "/", probe, map[string]string{"Next-Action": "x"})
	if resp.Status != http.StatusSeeOther || strings.Join(map[string][]string(resp.Header)["x-action-redirect"], "") != "/login?a=rsc-42;push" {
		t.Errorf("probe = %d %v %q", resp.Status, resp.Header, resp.Body)
	}
	if len(ran) != 1 || ran[0] != "nextjs-action|portal|echo rsc" {
		t.Errorf("recorded %q", ran)
	}
	resp = do(http.MethodPost, "/", `["$1:aa:aa"]`, map[string]string{"Next-Action": "x"})
	if resp.Status != http.StatusInternalServerError || !strings.Contains(string(resp.Body), `E{"digest":"`) {
		t.Errorf("side-channel check = %d %q", resp.Status, resp.Body)
	}

	page := do(http.MethodGet, "/", "", nil)
	if page.Status != http.StatusOK || page.Header.Get("X-Powered-By") != "Next.js" || !strings.Contains(string(page.Body), "<title>Acme Portal</title>") {
		t.Errorf("GET / = %d %v", page.Status, page.Header)
	}
	// Every script and stylesheet the page references is served.
	for _, ref := range strings.Split(string(page.Body), `"/_next/static/`)[1:] {
		p := "/_next/static/" + ref[:strings.IndexByte(ref, '"')]
		if r := do(http.MethodGet, p, "", nil); r.Status != http.StatusOK || r.Header.Get("Cache-Control") != immutable {
			t.Errorf("GET %s = %d %v", p, r.Status, r.Header)
		}
	}
	if r := do(http.MethodGet, "/", "", map[string]string{"RSC": "1"}); r.Header.Get("Content-Type") != "text/x-component" {
		t.Errorf("RSC fetch = %v", r.Header)
	}
	if r := do(http.MethodGet, "/wp-login.php", "", nil); r.Status != http.StatusNotFound ||
		!strings.Contains(string(r.Body), "This page could not be found.") || r.Header.Get("Cache-Control") != noStore {
		t.Errorf("404 = %d %v", r.Status, r.Header)
	}
	if r := do(http.MethodPut, "/", "", nil); r.Status != http.StatusMethodNotAllowed {
		t.Errorf("PUT = %d", r.Status)
	}
	if len(ran) != 2 {
		t.Errorf("page requests recorded sessions: %q", ran)
	}
}
