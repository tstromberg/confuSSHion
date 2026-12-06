package metabase

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func testApp() *App {
	return New(&Install{
		Started:     time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC),
		Hostname:    "bi-prod-02",
		User:        "metabase",
		UID:         995,
		GID:         995,
		Shell:       "/usr/sbin/nologin",
		Dir:         "/opt/metabase",
		Java:        "/usr/lib/jvm/java-11-openjdk-amd64/bin/java",
		JavaLink:    "/usr/bin/java",
		JavaVersion: "openjdk version \"11.0.25\" 2024-10-15",
		ConfigFile:  "/etc/default/metabase",
		LogFile:     "/var/log/metabase.log",
		PID:         1098,
		Init:        Systemd,
	})
}

func TestCommand(t *testing.T) {
	tests := []struct {
		name, db, want string
	}{
		{"none", "file:/tmp/x.db", ""},
		{"exec string", `zip:/x.jar!/s.db;TRACE_LEVEL_SYSTEM_OUT=1\;CREATE TRIGGER t BEFORE SELECT ON INFORMATION_SCHEMA.TABLES AS $$//javascript
java.lang.Runtime.getRuntime().exec('id')
$$--=x`, "id"},
		{"exec splits on whitespace", `AS $$//javascript
java.lang.Runtime.getRuntime().exec("uname -a")$$`, "uname -a"},
		{"sh -c script", `AS $$//javascript
java.lang.Runtime.getRuntime().exec('sh -c {echo,aWQ=}|{base64,-d}|sh')$$`, "{echo,aWQ=}|{base64,-d}|sh"},
		{"string array", `AS $$//javascript
java.lang.Runtime.getRuntime().exec(["/bin/sh", "-c", "touch /tmp/a b"])$$`, "touch /tmp/a b"},
		{"java array quoted", `AS $$ java.lang.Runtime.getRuntime().exec(new String[]{"ls", "-l", "/tmp/my dir"}) $$`, "ls -l '/tmp/my dir'"},
		{"process builder overload", `AS $$//javascript
new java.lang.ProcessBuilder["(java.lang.String[])"](["bash","-c","id"]).start()$$`, "id"},
		{"process builder varargs", `AS $$ new ProcessBuilder("bash", "-c", "whoami").start(); $$`, "whoami"},
		{"escapes", `x.exec("echo \"a\"\tb")`, `echo '"a"' b`},
		{"unterminated", `exec('id`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Command(tt.db); got != tt.want {
				t.Errorf("Command(%q) = %q, want %q", tt.db, got, tt.want)
			}
		})
	}
}

// call is one session a request recorded.
type call struct{ method, user, cmd string }

func get(t *testing.T, a *App, method, target, body string) (webapp.Response, []call) {
	t.Helper()
	var calls []call
	run := func(method, user, cmd string) (string, string) {
		calls = append(calls, call{method, user, cmd})
		return "", ""
	}
	return a.Respond(httptest.NewRequest(method, target, strings.NewReader(body)), []byte(body), run), calls
}

func TestRespond(t *testing.T) {
	a := testApp()

	resp, calls := get(t, a, http.MethodGet, "/api/session/properties", "")
	var props map[string]any
	if err := json.Unmarshal(resp.Body, &props); err != nil {
		t.Fatalf("properties: %v", err)
	}
	if props["setup-token"] != a.SetupToken() || resp.Status != http.StatusOK {
		t.Errorf("properties status=%d token=%v, want 200 %s", resp.Status, props["setup-token"], a.SetupToken())
	}
	if v, ok := props["version"].(map[string]any); !ok || v["tag"] != Version {
		t.Errorf("version = %v, want tag %s", props["version"], Version)
	}
	if resp.Header.Get("Server") != "" || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Errorf("headers = %v", resp.Header)
	}
	if want := []call{{"metabase-probe", "metabase", ""}}; !slices.Equal(calls, want) {
		t.Errorf("properties recorded %v, want %v", calls, want)
	}

	index, _ := get(t, a, http.MethodGet, "/auth/login", "")
	unmatched, _ := get(t, a, http.MethodGet, "/unrelated/client-route", "")
	if unmatched.Status != http.StatusOK || !bytes.Equal(unmatched.Body, index.Body) {
		t.Fatalf("unmatched GET should serve the same SPA as /auth/login, status = %d", unmatched.Status)
	}
	if index.Status != http.StatusOK || !strings.Contains(string(index.Body), a.SetupToken()) ||
		!strings.Contains(string(index.Body), "<title>Metabase</title>") {
		t.Errorf("index status=%d body=%.200q", index.Status, index.Body)
	}
	if r, _ := get(t, a, http.MethodGet, "/api/user/current", ""); r.Status != http.StatusUnauthorized {
		t.Errorf("/api/user/current = %d, want 401", r.Status)
	}
	if r, _ := get(t, a, http.MethodGet, "/api/health", ""); string(r.Body) != `{"status":"ok"}` {
		t.Errorf("/api/health = %q", r.Body)
	}
	if r, _ := get(t, a, http.MethodGet, "/app/dist/app-main.bundle.js?1bb88f5", ""); r.Status != http.StatusOK ||
		r.Header.Get("Content-Type") != "application/javascript" {
		t.Errorf("bundle = %d %v", r.Status, r.Header)
	}
	if r, _ := get(t, a, http.MethodGet, "/app/dist/nope.js", ""); r.Status != http.StatusNotFound {
		t.Errorf("missing asset = %d, want 404", r.Status)
	}

	login, calls := get(t, a, http.MethodPost, "/api/session", `{"username":"admin@example.com","password":"x"}`)
	if want := []call{{"metabase-login", "admin@example.com", ""}}; login.Status != http.StatusUnauthorized || !slices.Equal(calls, want) {
		t.Errorf("login = %d %v", login.Status, calls)
	}

	trigger := `AS $$//javascript\njava.lang.Runtime.getRuntime().exec('id')\n$$`
	validate := func(token, engine string) (webapp.Response, []call) {
		body, err := json.Marshal(map[string]any{
			"token":   token,
			"details": map[string]any{"engine": engine, "details": map[string]any{"db": "zip:/x!/s.db;" + trigger}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return get(t, a, http.MethodPost, "/api/setup/validate", string(body))
	}
	noCmd := []call{{"metabase-validate", "metabase", ""}}
	if r, calls := validate("wrong", "h2"); r.Status != http.StatusBadRequest || !slices.Equal(calls, noCmd) ||
		!strings.Contains(string(r.Body), "Token does not match") {
		t.Errorf("wrong token = %d %v %s", r.Status, calls, r.Body)
	}
	if _, calls := validate(a.SetupToken(), "postgres"); !slices.Equal(calls, noCmd) {
		t.Errorf("postgres = %v", calls)
	}
	if r, calls := validate(a.SetupToken(), "h2"); r.Status != http.StatusBadRequest || !slices.Equal(calls, []call{{"metabase-validate", "metabase", "id"}}) {
		t.Errorf("exploit = %d %v %s", r.Status, calls, r.Body)
	}
	if r, _ := get(t, a, http.MethodPost, "/api/setup/validate", "{"); r.Status != http.StatusBadRequest {
		t.Errorf("malformed = %d", r.Status)
	}

	// Requests from inside the persona get the same answers and record nothing.
	rec := httptest.NewRecorder()
	webapp.Local(a).ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/", http.NoBody))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD / = %d with %d body bytes", rec.Code, rec.Body.Len())
	}
}

func TestH2ValidationProbesAndHSTS(t *testing.T) {
	a := testApp()

	// Plaintext HTTP must not emit Strict-Transport-Security; HTTPS must.
	httpResp, _ := get(t, a, http.MethodGet, "http://bi-prod-02/api/health", "")
	if hsts := httpResp.Header.Get("Strict-Transport-Security"); hsts != "" {
		t.Errorf("plaintext HTTP unexpectedly emitted HSTS %q", hsts)
	}
	httpsResp, _ := get(t, a, http.MethodGet, "https://bi-prod-02/api/health", "")
	if hsts := httpsResp.Header.Get("Strict-Transport-Security"); hsts != "max-age=31536000" {
		t.Errorf("HTTPS HSTS = %q, want max-age=31536000", hsts)
	}

	// Leftover PHP route served through Metabase keeps baseline security headers.
	phpResp, _ := get(t, a, http.MethodPost, "http://bi-prod-02/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", `<?php echo md5('x'); ?>`)
	if phpResp.Header.Get("X-Frame-Options") != "DENY" || phpResp.Header.Get("Strict-Transport-Security") != "" {
		t.Errorf("leftover response headers = %v", phpResp.Header)
	}

	// H2 SQL probes against mem: and bundled sample-database.db return SQL errors, not 90146-214.
	for _, tc := range []struct{ db, want string }{
		{"mem:probe;INIT=SELECT * FROM METAPROBE_XYZ_7731", `Table "METAPROBE_XYZ_7731" not found`},
		{"zip:/app/metabase.jar!/sample-database.db;MODE=MSSQLServer;INIT=SELECT 1/0", `Division by zero`},
		{"zip:/app/metabase.jar!/sample-database.db;MODE=MSSQLServer;INIT=SELECT * FROM METAPROBE_XYZ_7731", `Table "METAPROBE_XYZ_7731" not found`},
		{"zip:/missing/nope.jar!/other.db;INIT=SELECT 1/0", `[90146-214]`},
	} {
		body, err := json.Marshal(map[string]any{
			"token":   a.SetupToken(),
			"details": map[string]any{"engine": "h2", "details": map[string]any{"db": tc.db}},
		})
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := get(t, a, http.MethodPost, "/api/setup/validate", string(body))
		var out struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal(resp.Body, &out); err != nil {
			t.Fatalf("db=%q invalid json %q: %v", tc.db, resp.Body, err)
		}
		if resp.Status != http.StatusBadRequest || !strings.Contains(out.Message, tc.want) {
			t.Errorf("db=%q => status=%d message=%q, want substring %q", tc.db, resp.Status, out.Message, tc.want)
		}
	}
}

func TestTokenStable(t *testing.T) {
	a, b := testApp(), testApp()
	if a.SetupToken() != b.SetupToken() {
		t.Error("setup token differs between restarts")
	}
	c := New(&Install{Hostname: "other"})
	if c.SetupToken() == a.SetupToken() {
		t.Error("setup token is the same for different hosts")
	}
}

func baseNodes() map[string]*vfs.Node {
	file := func(s string) *vfs.Node {
		return &vfs.Node{Mode: 0o644, Owner: "root", Group: "root", Data: []byte(s), Size: int64(len(s))}
	}
	dir := func() *vfs.Node { return &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"} }
	return map[string]*vfs.Node{
		"/":             dir(),
		"/etc":          dir(),
		"/usr":          dir(),
		"/usr/bin":      dir(),
		"/etc/passwd":   file("root:x:0:0:root:/root:/bin/bash\n"),
		"/etc/group":    file("root:x:0:\n"),
		"/etc/shadow":   file("root:$y$abc:20000:0:99999:7:::\n"),
		"/bin":          {Mode: fs.ModeSymlink | 0o777, Target: "usr/bin"},
		"/etc/hostname": file("bi-prod-02\n"),
	}
}

func TestSeed(t *testing.T) {
	a := testApp()
	nodes := baseNodes()
	a.Seed(nodes, a.Started.AddDate(0, 0, -30))
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatalf("NewBase after Seed: %v", err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	read := func(p string) string {
		data, err := fsys.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		return string(data)
	}

	users := env.ParsePasswdUsers(read("/etc/passwd"), read("/etc/group"))
	var found bool
	for _, u := range users {
		if u.Name == "metabase" {
			found = u.UID == 995 && u.Group == "metabase" && u.Home == "/opt/metabase"
		}
	}
	if !found {
		t.Errorf("metabase account missing or wrong: %+v", users)
	}
	if shadow := read("/etc/shadow"); !strings.Contains(shadow, "root:$y$abc:") || !strings.Contains(shadow, "\nmetabase:*:") {
		t.Errorf("shadow = %q", shadow)
	}
	for _, p := range []string{a.Jar(), "/opt/metabase/metabase.db.mv.db", a.ConfigFile, a.LogFile, a.Java, "/etc/systemd/system/metabase.service"} {
		if _, err := fsys.Stat(p); err != nil {
			t.Errorf("stat %s: %v", p, err)
		}
	}
	if st, _ := fsys.Stat(a.Jar()); st.Owner != "metabase" || st.Size < 100<<20 { //nolint:errcheck // checked above
		t.Errorf("jar owner=%s size=%d", st.Owner, st.Size)
	}
	if target, err := fsys.Real("/usr/bin/java"); err != nil || target != a.Java {
		t.Errorf("/usr/bin/java -> %q, %v", target, err)
	}
	if !strings.Contains(read(a.ConfigFile), "MB_JETTY_PORT=80") || !strings.Contains(read("/etc/systemd/system/metabase.service"), "User=metabase") {
		t.Error("config or unit lacks the listener settings")
	}
}

func TestSeedNativeStyles(t *testing.T) {
	nodes := baseNodes()
	nodes["/etc/passwd"].Data = []byte("root:*:0:0:Charlie &:/root:/bin/csh\n")
	nodes["/etc/group"].Data = []byte("wheel:*:0:root\n")
	nodes["/etc/master.passwd"] = &vfs.Node{Mode: 0o600, Data: []byte("root:$6$x:0:0:daemon:0:0:Charlie &:/root:/bin/csh\n")}
	delete(nodes, "/etc/shadow")
	a := testApp()
	a.Seed(nodes, a.Started)
	if got := string(nodes["/etc/passwd"].Data); !strings.Contains(got, "\nmetabase:*:995:995:") {
		t.Errorf("passwd = %q", got)
	}
	if got := string(nodes["/etc/group"].Data); !strings.Contains(got, "\nmetabase:*:995:") {
		t.Errorf("group = %q", got)
	}
	if got := string(nodes["/etc/master.passwd"].Data); !strings.Contains(got, "root:$6$x:") || !strings.Contains(got, "\nmetabase:*:995:995:") {
		t.Errorf("master.passwd = %q", got)
	}

	// A persona whose /etc/passwd is a symlink keeps it.
	nodes = baseNodes()
	nodes["/etc/passwd"] = &vfs.Node{Mode: fs.ModeSymlink | 0o777, Target: "/boot/etc/passwd"}
	a.Seed(nodes, a.Started)
	if nodes["/etc/passwd"].Mode&fs.ModeSymlink == 0 {
		t.Error("Seed replaced a symlinked /etc/passwd")
	}
}

func TestJavaCommand(t *testing.T) {
	a := testApp()
	nodes := baseNodes()
	a.Seed(nodes, a.Started)
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	tests := []struct {
		cmd, out, err string
		status        int
	}{
		{"java -version", "", "openjdk version \"11.0.25\" 2024-10-15\n", 0},
		{"java -jar /opt/metabase/metabase.jar version", "Metabase v0.46.6 (1bb88f5 release-x.46.x)\n", "", 0},
		{"java -jar /tmp/nope.jar", "", "Error: Unable to access jarfile /tmp/nope.jar\n", 1},
		{"java Main", "", "Error: Could not find or load main class Main\nCaused by: java.lang.ClassNotFoundException: Main\n", 1},
	}
	for _, tt := range tests {
		t.Run(tt.cmd, func(t *testing.T) {
			sh := shell.New(fsys, 100, "/", map[string]string{"PATH": "/usr/bin"})
			var out, errs strings.Builder
			sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &errs
			sh.Cmds = map[string]shell.Command{a.Java: a.JavaCommand()}
			if got := sh.RunCommand(t.Context(), tt.cmd); got != tt.status {
				t.Errorf("status = %d, want %d", got, tt.status)
			}
			if out.String() != tt.out || errs.String() != tt.err {
				t.Errorf("out=%q err=%q, want %q %q", out.String(), errs.String(), tt.out, tt.err)
			}
		})
	}
}
