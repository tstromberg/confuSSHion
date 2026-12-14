package nextjs

import (
	"bytes"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// testApp returns an application installed in a persona, whose files the
// tests' fake shells answer for.
func testApp() *App {
	a := unseededApp()
	a.seeded = true
	return a
}

// unseededApp returns an application no persona was seeded with.
func unseededApp() *App {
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

func TestNodeEvalRequiresArgument(t *testing.T) {
	cmd := testApp().NodeCommand()
	for _, flag := range []string{"-e", "--eval"} {
		var stderr bytes.Buffer
		p := &shell.Proc{Args: []string{"node", flag}, Stderr: &stderr}
		if status := cmd(t.Context(), p); status != 9 || stderr.String() != "node: "+flag+" requires an argument\n" {
			t.Errorf("node %s = %d, stderr %q", flag, status, stderr.String())
		}
		stderr.Reset()
		p.Args = append(p.Args, "")
		if status := cmd(t.Context(), p); status != 0 || stderr.Len() != 0 {
			t.Errorf("node %s with an empty argument = %d, stderr %q", flag, status, stderr.String())
		}
	}
}

func TestNodeProgramReadsOnlyVirtualFiles(t *testing.T) {
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":           {Mode: fs.ModeDir | 0o755},
		"/program.js": {Mode: 0o644, Data: []byte(`console.log("from virtual script")`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	a := testApp()
	sh := shell.New(&vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root"}, 1, "/", nil)
	for _, tc := range []struct {
		args             []string
		out, errContains string
		status           int
	}{
		{[]string{"node", "/program.js"}, "from virtual script\n", "", 0},
		{[]string{"node", "-p", `require("node:fs").readFileSync("/missing", "utf8")`}, "", "ENOENT", 1},
		{[]string{"node", "-e", `unknownOperation()`}, "", "unsupported JavaScript operation", 1},
	} {
		var stdout, stderr bytes.Buffer
		status := a.NodeCommand()(t.Context(), &shell.Proc{Sh: sh, Args: tc.args, Stdout: &stdout, Stderr: &stderr})
		if status != tc.status || stdout.String() != tc.out ||
			(tc.errContains == "" && stderr.Len() != 0) ||
			!strings.Contains(stderr.String(), tc.errContains) {
			t.Errorf("%v -> status=%d stdout=%q stderr=%q", tc.args, status, &stdout, &stderr)
		}
	}
}

func TestDynamicCommandDoesNotRunLiteralPrefix(t *testing.T) {
	a := testApp()
	src := "cp.execSync('echo first'); cp.execSync('node -e ' + expression); cp.execSync('echo last')"
	calls := nodeCalls(src)
	if len(calls) != 3 || !calls[1].dynamic {
		t.Fatalf("calls = %+v, want a dynamic argument between two literals", calls)
	}
	var ran []string
	out := a.runCalls(httptest.NewRequest(http.MethodPost, "/", http.NoBody), fakeShell(t, a, map[string]string{"echo first": "first\n", "echo last": "last\n"}, &ran), "nextjs-action", calls, "")
	if len(ran) != 1 || strings.Contains(ran[0], "node -e") ||
		len(out) != 3 || out[0] != "first\n" || out[1] != "" || out[2] != "last\n" {
		t.Fatalf("ran = %q, output = %q", ran, out)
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
	// Unknown paths are not found whatever the method; a 405 would claim
	// they exist.
	for _, p := range []string{"/_next/mcp", "/xmlrpc.php", "/api/v1/auths/signin"} {
		r := do(http.MethodPost, p, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`, nil)
		if r.Status != http.StatusNotFound || r.Header.Get("Allow") != "" || !strings.Contains(string(r.Body), "This page could not be found.") {
			t.Errorf("POST %s = %d %v", p, r.Status, r.Header)
		}
	}
	if len(ran) != 2 {
		t.Errorf("page requests recorded sessions: %q", ran)
	}
}
