package metabase

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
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
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	resp := a.Respond(r, []byte(body), run)
	return resp, calls
}

func TestRespond(t *testing.T) {
	a := testApp()

	resp, calls := get(t, a, http.MethodGet, "/api/session/properties", "")
	var props map[string]any
	if err := json.Unmarshal(resp.Body, &props); err != nil {
		t.Fatalf("properties: %v", err)
	}
	// A real v0.58.23 shows strangers 120 settings. The setup token is one of
	// them even once it is set up, but the site's name and UUID are not.
	if resp.Status != http.StatusOK || len(props) != 120 || props["has-user-setup"] != true || props["setup-token"] == nil ||
		props["site-name"] != nil || props["site-uuid"] != nil {
		t.Errorf("properties status=%d, %d settings, setup-token %v, site-name %v", resp.Status, len(props), props["setup-token"], props["site-name"])
	}
	if strings.Contains(string(resp.Body), "{{") {
		t.Error("properties has unfilled placeholders")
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
	generated := regexp.MustCompile(`"_metabaseNonce">"\w+"|name="uri" content="[^"]*"`)
	if unmatched.Status != http.StatusOK || !bytes.Equal(generated.ReplaceAll(unmatched.Body, nil), generated.ReplaceAll(index.Body, nil)) {
		t.Fatalf("unmatched GET should serve the same SPA as /auth/login, status = %d", unmatched.Status)
	}
	if index.Status != http.StatusOK || !strings.Contains(string(index.Body), Version) ||
		!strings.Contains(string(index.Body), "<title>Metabase</title>") {
		t.Errorf("index status=%d body=%.200q", index.Status, index.Body)
	}
	if r, _ := get(t, a, http.MethodGet, "/api/user/current", ""); r.Status != http.StatusUnauthorized {
		t.Errorf("/api/user/current = %d, want 401", r.Status)
	}
	if r, _ := get(t, a, http.MethodGet, "/api/health", ""); string(r.Body) != `{"status":"ok"}` {
		t.Errorf("/api/health = %q", r.Body)
	}
	// Each of these was asked of a real v0.58.23.
	const page = "text/html;charset=utf-8"
	for _, tt := range []struct {
		method, target string
		status         int
		contentType    string
		body           string // its start
	}{
		{"GET", "/app/dist/app-main.11fa44071da7be4a.js", 200, "text/javascript", `"use strict";`},
		{"GET", "/app/dist/nope.js", 404, "", "Not found."},
		{"GET", "/app/assets/img/favicon.ico", 200, "image/x-icon", "\x00\x00\x01\x00\x03\x00\x30\x30"},
		{"GET", "/app/assets/img/apple-touch-icon.png", 200, "image/png", "\x89PNG\r\n\x1a\n"},
		{"GET", "/favicon.ico", 200, page, "<!doctype html>"},
		{"GET", "/.git/config", 200, page, "<!doctype html>"},
		{"GET", "/admin/config.php", 200, page, "<!doctype html>"},
		{"GET", "/nice%20ports%2C/Tri%6Eity.txt%2ebak", 200, page, "<!doctype html>"},
		{"GET", "/Bin/ScreenConnect.ClientSetup.msi?e=Access&y=Guest", 200, page, "<!doctype html>"},
		{"GET", "/owa/auth/logon.aspx", 200, page, "<!doctype html>"},
		{"GET", "/docker-compose.yml", 200, page, "<!doctype html>"},
		{"GET", "/fonts/icon.woff2", 200, page, "<!doctype html>"},
		{"GET", "/api/nope", 404, "application/json;charset=utf-8", `"API endpoint does not exist."`},
		{"GET", "/api/database", 401, "text/plain", "Unauthenticated"},
		{"GET", "/api/database/1/nope", 401, "text/plain", "Unauthenticated"},
		{"POST", "/foo", 200, "", ""},
		{"OPTIONS", "/", 200, "", ""},
		{"GET", "/ews/exchange.asmx", 200, page, "<!doctype html>"},
		{"GET", "/@fs/etc/passwd", 200, page, "<!doctype html>"},
		{"GET", "/shell?id", 200, page, "<!doctype html>"},
		{"GET", "/@fs/..%2F..%2Fetc%2Fpasswd", 400, "text/html;charset=iso-8859-1", "<html>\n<head>"},
		{"GET", "/cgi-bin/.%2e/.%2e/bin/sh", 400, "text/html;charset=iso-8859-1", "<html>\n<head>"},
	} {
		r, _ := get(t, a, tt.method, tt.target, "")
		if r.Status != tt.status || r.Header.Get("Content-Type") != tt.contentType || !strings.HasPrefix(string(r.Body), tt.body) ||
			tt.body == "" && len(r.Body) > 0 {
			t.Errorf("%s %s = %d %q %.60q, want %d %q %q", tt.method, tt.target, r.Status, r.Header.Get("Content-Type"), r.Body,
				tt.status, tt.contentType, tt.body)
		}
	}

	login, calls := get(t, a, http.MethodPost, "/api/session", `{"username":"admin@example.com","password":"x"}`)
	if want := []call{{"metabase-login", "admin@example.com", ""}}; login.Status != http.StatusUnauthorized || !slices.Equal(calls, want) {
		t.Errorf("login = %d %v", login.Status, calls)
	}

	if resp, calls := get(t, a, http.MethodPost, "/api/setup/validate", `{"token":"example"}`); resp.Status != http.StatusNotFound || len(calls) != 0 {
		t.Errorf("setup validation = %d, calls %v", resp.Status, calls)
	}

	for _, tc := range []struct {
		name, body, wantBody string
	}{
		{"invalid token with extra field", `{"token":"x","password":"Password@123","user-id":{"select":{"raw":"1"}}}`, `"Invalid reset token"`},
		{"missing token", `{"password":"Password@123"}`, `"token"`},
		{"missing password", `{"token":"x"}`, `"password"`},
		{"malformed json", `{bad`, `{"error":"Unexpected character ('b' (code 98)): was expecting double-quote to start field name at 1:2"}`},
	} {
		resp, calls := get(t, a, http.MethodPost, "/api/session/reset_password", tc.body)
		want := []call{{"metabase-reset-password", "metabase", ""}}
		if resp.Status != http.StatusBadRequest || !strings.Contains(string(resp.Body), tc.wantBody) || !slices.Equal(calls, want) {
			t.Errorf("reset_password(%s) = %d %q calls=%v", tc.name, resp.Status, resp.Body, calls)
		}
	}

	// CVE-2026-72898: the reset still reports an invalid token, but a raw
	// HoneySQL expression that inserts core_session forges an admin session.
	const forgedID = "12345678-1234-4234-8234-123456789abc"
	exploit := `{"token":"x","password":"Password@123","user-id":{"raw":"1); INSERT INTO core_session (id, user_id) VALUES ('` + forgedID + `', 1); --"}}`
	reset, calls := get(t, a, http.MethodPost, "/api/session/reset_password", exploit)
	if want := []call{{"metabase-reset-password", "metabase", ""}}; reset.Status != http.StatusBadRequest || !slices.Equal(calls, want) {
		t.Fatalf("CVE reset = %d %q calls=%v", reset.Status, reset.Body, calls)
	}
	currentReq := httptest.NewRequest(http.MethodGet, "/api/user/current", http.NoBody)
	currentReq.Header.Set("X-Metabase-Session", forgedID)
	current := a.Respond(currentReq, nil, nil)
	if current.Status != http.StatusOK || !strings.Contains(string(current.Body), `"is_superuser":true`) {
		t.Errorf("forged session = %d %q, want admin", current.Status, current.Body)
	}
	unknownReq := httptest.NewRequest(http.MethodGet, "/api/user/current", http.NoBody)
	unknownReq.Header.Set("X-Metabase-Session", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if unknown := a.Respond(unknownReq, nil, nil); unknown.Status != http.StatusUnauthorized {
		t.Errorf("unknown session = %d, want 401", unknown.Status)
	}

	// Requests from inside the persona get the same answers and record nothing.
	rec := httptest.NewRecorder()
	webapp.Local(a).ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/", http.NoBody))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD / = %d with %d body bytes", rec.Code, rec.Body.Len())
	}
}

func TestHTTPSSecurityHeaders(t *testing.T) {
	a := testApp()

	// Metabase sends Strict-Transport-Security whatever the transport.
	httpResp, _ := get(t, a, http.MethodGet, "http://bi-prod-02/api/health", "")
	if hsts := httpResp.Header.Get("Strict-Transport-Security"); hsts != "max-age=31536000" {
		t.Errorf("plaintext HTTP HSTS = %q, want max-age=31536000", hsts)
	}
	httpsResp, _ := get(t, a, http.MethodGet, "https://bi-prod-02/api/health", "")
	if hsts := httpsResp.Header.Get("Strict-Transport-Security"); hsts != "max-age=31536000" {
		t.Errorf("HTTPS HSTS = %q, want max-age=31536000", hsts)
	}

	// Leftover PHP and AI/MCP routes served alongside Metabase keep generic
	// baseline security headers without leaking Metabase's CSP.
	phpResp, _ := get(t, a, http.MethodPost, "http://bi-prod-02/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", `<?php echo md5('x'); ?>`)
	if phpResp.Header.Get("X-Frame-Options") != "DENY" || phpResp.Header.Get("Strict-Transport-Security") != "" {
		t.Errorf("leftover response headers = %v", phpResp.Header)
	}
	if csp := phpResp.Header.Get("Content-Security-Policy"); csp != "" {
		t.Errorf("leftover response leaked Metabase CSP %q", csp)
	}
	mcpResp, _ := get(t, a, http.MethodGet, "https://bi-prod-02/mcp", "")
	if mcpResp.Header.Get("Strict-Transport-Security") != "max-age=31536000" {
		t.Errorf("HTTPS /mcp HSTS = %q, want max-age=31536000", mcpResp.Header.Get("Strict-Transport-Security"))
	}
	if csp := mcpResp.Header.Get("Content-Security-Policy"); csp != "" {
		t.Errorf("/mcp response leaked Metabase CSP %q", csp)
	}
	if mcpResp.Header.Get("Expires") != "" {
		t.Errorf("/mcp response leaked Metabase Expires %q", mcpResp.Header.Get("Expires"))
	}
}

// TestBadURI checks the request paths Jetty refuses. Each was sent to a real
// v0.58.23.
func TestBadURI(t *testing.T) {
	const empty, separator, suspicious = "Ambiguous URI empty segment", "Ambiguous URI path separator", "Suspicious Path Character"
	for raw, want := range map[string]string{
		"/": "", "/a/./b": "", "/a/../b": "", "/a%20b": "", "/a%3cb": "", "/a;x=../b": "", "/a%c3%a9": "",
		"//": empty, "/a//": empty, "//..//": empty, "/;/b": empty,
		"/a/%2e/b": "Ambiguous URI path segment", "/a%2fb": separator, "/static/..%5c..%5cetc": suspicious, "/a%0ab": suspicious,
		"/a/%252e%252e/": "Ambiguous URI path encoding", "/a/..;/b": "Ambiguous URI path parameter", "/<script>": "Illegal Path Character",
		"/a%2f%5c": separator + ", " + suspicious, "/a//%2f": empty + ", " + separator, "/a%ffb": "Bad UTF-8 encoding",
		"/a%u0041": "UTF-16 encoding", "/../x": "Bad Request", "/.%2e/x": "Bad Request", "/a%00b": "Bad Request", "/a%": "Bad Request",
	} {
		if got := badURI(raw); got != want {
			t.Errorf("badURI(%q) = %q, want %q", raw, got, want)
		}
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
		{"java -jar /opt/metabase/metabase.jar version", "Metabase v0.58.23 (fd1edda)\n", "", 0},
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

// TestGeoJSONUnseeded replays CVE-2021-41277 reads against an instance no
// persona was seeded with, as when it answers the probe on any host: its
// own /proc entry and configuration come from memory, anything else from
// the persona.
func TestGeoJSONUnseeded(t *testing.T) {
	a := testApp()
	var read []string
	geo := func(target string) (int, string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/geojson?url="+target, http.NoBody)
		r = webapp.WithFileReader(r, func(_, p string) ([]byte, error) {
			read = append(read, p)
			if p == "/etc/passwd" {
				return []byte("root:x:0:0:root:/root:/bin/bash\n"), nil
			}
			return nil, fs.ErrNotExist
		})
		resp := a.Respond(r, nil, nil)
		return resp.Status, string(resp.Body)
	}
	if code, body := geo("file:///proc/self/environ"); code != http.StatusOK || !strings.Contains(body, "MB_JETTY_PORT=") {
		t.Errorf("environ = %d %q", code, body)
	}
	if code, body := geo("file:///etc/default/metabase"); code != http.StatusOK || !strings.Contains(body, "MB_") {
		t.Errorf("config = %d %q", code, body)
	}
	if code, _ := geo("file:///proc/self/maps"); code != http.StatusNotFound {
		t.Errorf("missing /proc file = %d, want 404", code)
	}
	if len(read) != 0 {
		t.Errorf("own files read from the persona: %q", read)
	}
	if code, body := geo("file:///etc/passwd"); code != http.StatusOK || !strings.HasPrefix(body, "root:") || len(read) != 1 {
		t.Errorf("/etc/passwd = %d %q, read %q", code, body, read)
	}

	// Once seeded, every read is the persona's.
	a.Seed(map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755}}, a.Started)
	read = nil
	if code, _ := geo("file:///proc/self/environ"); code != http.StatusNotFound || len(read) != 1 || read[0] != "/proc/1098/environ" {
		t.Errorf("seeded environ = %d, read %q", code, read)
	}
}
