package webtrap

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/redstar"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func TestAuditFixturesOnObservedListeners(t *testing.T) {
	persona, err := debianriscv.New(nil, debianriscv.Config{Hostname: "audit-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	deck := holodeck.New(holodeck.Config{Env: persona, Store: st})
	servers := map[int]*Server{
		80:   {Runner: deck, Port: 80, DeviceFixtures: true},
		8080: {Runner: deck, Port: 8080, DeviceFixtures: true},
		3000: {Runner: deck, Port: 3000},
	}
	send := func(port int, method, target, body, contentType, ip string, upgrade bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.RemoteAddr = ip
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if upgrade {
			req.Header.Set("Connection", "keep-alive, Upgrade")
			req.Header.Set("Upgrade", "websocket")
		}
		rec := httptest.NewRecorder()
		servers[port].ServeHTTP(rec, req)
		return rec
	}
	check := func(rec *httptest.ResponseRecorder, status int, body string) {
		t.Helper()
		if rec.Code != status || !strings.Contains(rec.Body.String(), body) {
			t.Fatalf("response = %d %q, want %d containing %q", rec.Code, rec.Body.String(), status, body)
		}
	}
	const ip, nextConn, other = "198.51.100.10:10000", "198.51.100.10:10001", "198.51.100.11:10000"
	const camera = "/LAPI/V1.0/PTZ/CustomProtocal/Configuration?TaskID=1"
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("ptzCfgFile", "test.conf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("pan=10\n")); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	rec := send(80, "POST", camera, body.String(), mw.FormDataContentType(), ip, false)
	check(rec, http.StatusOK, `"TaskID":1`)
	if !json.Valid(rec.Body.Bytes()) {
		t.Fatal("camera result is not JSON")
	}
	check(send(80, "GET", camera, "", "", nextConn, false), http.StatusOK, "Succeed")
	check(send(80, "GET", camera, "", "", other, false), http.StatusNotFound, "Task Not Found")
	// Uploaded camera config is persisted in the visitor's per-IP VFS overlay.
	if got, err := deck.ReadOverlayFile(t.Context(), ip, "root", "/tmp/ptz_cfg_1.conf"); err != nil || string(got) != "pan=10\n" {
		t.Fatalf("camera VFS file = %q, %v", got, err)
	}
	if _, err := deck.ReadOverlayFile(t.Context(), other, "root", "/tmp/ptz_cfg_1.conf"); err == nil {
		t.Fatal("other IP saw camera upload in its VFS overlay")
	}

	// GPON ping diagnostic runs in the persona's simulated shell and renders its output.
	rec = send(8080, "POST", "/GponForm/diag_Form", "diag_action=ping&dest_host=192.0.2.1", "application/x-www-form-urlencoded", ip, false)
	check(rec, http.StatusSeeOther, "Diagnostic started")
	check(send(8080, "GET", rec.Header().Get("Location"), "", "", nextConn, false), http.StatusOK, "PING 192.0.2.1")

	check(send(80, "GET", "/api/session/properties", "", "", ip, false), http.StatusOK, metabase.Version)
	check(send(80, "GET", "/api/geojson?url=file%3A%2F%2F%2Fetc%2Fhostname", "", "", ip, false), http.StatusOK, "audit-fixture")
	check(send(80, "GET", "/api/geojson?url=file%3A%2F%2F%2F%2Fetc%2Fpasswd", "", "", ip, false), http.StatusOK, "sshd:")
	check(send(80, "GET", "/api/geojson?url=file%3A%2F%2F%2Fproc%2Fself%2Fenviron", "", "", ip, false), http.StatusOK, "MB_JETTY_PORT=80")
	check(send(80, "GET", "/api/geojson?url=https%3A%2F%2Fexample.invalid", "", "", ip, false), http.StatusBadRequest, "Unable to load")
	check(send(80, "GET", "/api/geojson?url=file%3A%2F%2F%2Fetc%2Fshadow", "", "", ip, false), http.StatusNotFound, "Unable to load")

	for _, target := range []string{"/dashboard.rsc", "/dashboard.segments/$c$children/__PAGE__.segment.rsc"} {
		rec := send(3000, "GET", target, "", "", ip, false)
		check(rec, http.StatusOK, "Dashboard")
		if rec.Header().Get("Content-Type") != "text/x-component" {
			t.Fatalf("Flight Content-Type is %q", rec.Header().Get("Content-Type"))
		}
		for line := range strings.SplitSeq(strings.TrimSpace(rec.Body.String()), "\n") {
			if _, chunk, ok := strings.Cut(line, ":"); !ok || !json.Valid([]byte(strings.TrimPrefix(chunk, "I"))) {
				t.Fatalf("invalid Flight chunk %q", line)
			}
		}
	}
	const roles = "/latest/meta-data/iam/security-credentials/"
	check(send(3000, "GET", roles, "", "", ip, false), http.StatusNotFound, "404")
	rec = send(3000, "GET", roles, "", "", ip, true)
	check(rec, http.StatusOK, "dashboard-worker")
	check(send(3000, "GET", roles+strings.TrimSpace(rec.Body.String()), "", "", nextConn, true), http.StatusServiceUnavailable, "Service Unavailable")
	check(send(3000, "GET", "/latest/user-data", "", "", nextConn, true), http.StatusOK, "hostname: audit-fixture")

	sessions, err := st.ListSessions(t.Context(), 50)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"http/camera-ptz-upload": false, "http/gpon-diagnostics": false,
		"http/metabase-geojson": false, "http/nextjs-metadata-probe": false,
	}
	gponCmdSeen := false
	for _, session := range sessions {
		if _, ok := want[session.AuthMethod]; ok {
			want[session.AuthMethod] = true
		}
		events, err := st.ListEvents(t.Context(), session.SID)
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range events {
			if event.Kind == "cmd" {
				if session.AuthMethod == "http/gpon-diagnostics" && event.Input == "ping -c 4 192.0.2.1" {
					gponCmdSeen = true
					continue
				}
				t.Fatalf("unexpected command executed by %s: %q", session.AuthMethod, event.Input)
			}
		}
	}
	if !gponCmdSeen {
		t.Error("gpon-diagnostics did not execute ping in the simulated shell")
	}
	for method, found := range want {
		if !found {
			t.Errorf("did not audit %s", method)
		}
	}
	records, err := st.ListUnsyncedRequestRecords(t.Context(), 50)
	if err != nil {
		t.Fatal(err)
	}
	var flightFound, uploadFound bool
	for _, rec := range records {
		flightFound = flightFound || rec.Target == "/dashboard.rsc" && rec.Status == http.StatusOK &&
			rec.SessionSID == "" && strings.Contains(rec.ResponsePreview, "Dashboard")
		uploadFound = uploadFound || rec.Target == camera && rec.Method == http.MethodPost &&
			rec.Status == http.StatusOK && rec.SessionSID != "" && strings.Contains(string(rec.Body), "pan=10")
	}
	if !flightFound || !uploadFound {
		t.Errorf("request audit missing simulated responses: Flight=%t upload=%t", flightFound, uploadFound)
	}
}

func TestWebSimulationsConsistentWithVFSAndShell(t *testing.T) {
	t.Run("redstar metabase matches shell and local curl", func(t *testing.T) {
		persona, err := redstar.New(nil, redstar.Config{Hostname: "kaesong-srv01"})
		if err != nil {
			t.Fatal(err)
		}
		deck := holodeck.New(holodeck.Config{Env: persona})
		srv := &Server{Runner: deck, Port: 80}

		const ipA, ipB = "94.102.49.190:44560", "203.0.113.55:50000"
		shellPasswd := deck.Exec(t.Context(), &holodeck.ExecRequest{
			RemoteAddr: ipA, User: "kcc", AuthMethod: "ssh/password", Cmd: "cat /etc/passwd",
		}).Stdout
		for _, wantUser := range []string{"kcc:x:500:", "ops:x:501:", "postgres:x:26:", "metabase:x:495:", "apache:x:48:"} {
			if !strings.Contains(shellPasswd, wantUser) {
				t.Fatalf("shell /etc/passwd missing %q:\n%s", wantUser, shellPasswd)
			}
		}

		// External HTTP Metabase /api/geojson returns the exact same /etc/passwd as SSH.
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/geojson?url=file:////etc/passwd", http.NoBody)
		req.RemoteAddr = ipA
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != shellPasswd {
			t.Fatalf("external /api/geojson /etc/passwd mismatch:\ngot (%d):\n%s\nwant:\n%s", rec.Code, rec.Body.String(), shellPasswd)
		}

		// In-persona curl against localhost returns the exact same /etc/passwd too.
		localPasswd := deck.Exec(t.Context(), &holodeck.ExecRequest{
			RemoteAddr: ipA, User: "kcc", AuthMethod: "ssh/password",
			Cmd: "curl -s 'http://localhost/api/geojson?url=file:////etc/passwd'",
		}).Stdout
		if localPasswd != shellPasswd {
			t.Fatalf("local curl /api/geojson /etc/passwd mismatch:\ngot:\n%s\nwant:\n%s", localPasswd, shellPasswd)
		}

		// A file written in IP A's shell overlay is visible via Metabase for IP A, not IP B.
		deck.Exec(t.Context(), &holodeck.ExecRequest{
			RemoteAddr: ipA, User: "kcc", AuthMethod: "ssh/password",
			Cmd: "echo kaesong-overlay > /tmp/cross_proto.txt",
		})
		recA := httptest.NewRecorder()
		reqA := httptest.NewRequest(http.MethodGet, "/api/geojson?url=file:///tmp/cross_proto.txt", http.NoBody)
		reqA.RemoteAddr = ipA
		srv.ServeHTTP(recA, reqA)
		if recA.Code != http.StatusOK || recA.Body.String() != "kaesong-overlay\n" {
			t.Fatalf("IP A overlay read = %d %q", recA.Code, recA.Body.String())
		}
		recB := httptest.NewRecorder()
		reqB := httptest.NewRequest(http.MethodGet, "/api/geojson?url=file:///tmp/cross_proto.txt", http.NoBody)
		reqB.RemoteAddr = ipB
		srv.ServeHTTP(recB, reqB)
		if recB.Code != http.StatusNotFound {
			t.Fatalf("IP B unexpectedly read IP A overlay: %d %q", recB.Code, recB.Body.String())
		}

		// Group permission check: /etc/sysconfig/metabase is 0640 root:metabase (readable),
		// while /etc/shadow is 0000 root:root (denied -> 404).
		recCfg := httptest.NewRecorder()
		reqCfg := httptest.NewRequest(http.MethodGet, "/api/geojson?url=file:///etc/sysconfig/metabase", http.NoBody)
		reqCfg.RemoteAddr = ipA
		srv.ServeHTTP(recCfg, reqCfg)
		if recCfg.Code != http.StatusOK || !strings.Contains(recCfg.Body.String(), "MB_SITE_URL=http://kaesong-srv01") {
			t.Fatalf("metabase config read = %d %q", recCfg.Code, recCfg.Body.String())
		}
		recShadow := httptest.NewRecorder()
		reqShadow := httptest.NewRequest(http.MethodGet, "/api/geojson?url=file:///etc/shadow", http.NoBody)
		reqShadow.RemoteAddr = ipA
		srv.ServeHTTP(recShadow, reqShadow)
		if recShadow.Code != http.StatusNotFound {
			t.Fatalf("/etc/shadow unexpectedly readable: %d", recShadow.Code)
		}

		// /proc/self/environ remaps to Metabase's PID and matches /proc/<PID>/environ.
		recEnv := httptest.NewRecorder()
		reqEnv := httptest.NewRequest(http.MethodGet, "/api/geojson?url=file:///proc/self/environ", http.NoBody)
		reqEnv.RemoteAddr = ipA
		srv.ServeHTTP(recEnv, reqEnv)
		if recEnv.Code != http.StatusOK || !strings.Contains(recEnv.Body.String(), "MB_SITE_URL=http://kaesong-srv01") {
			t.Fatalf("/proc/self/environ = %d %q", recEnv.Code, recEnv.Body.String())
		}

		// Large synthetic binaries (291 MB metabase.jar) are bounded to webapp.MaxReadBytes.
		recJar := httptest.NewRecorder()
		reqJar := httptest.NewRequest(http.MethodGet, "/api/geojson?url=file:///opt/metabase/metabase.jar", http.NoBody)
		reqJar.RemoteAddr = ipA
		srv.ServeHTTP(recJar, reqJar)
		if recJar.Code != http.StatusOK || recJar.Body.Len() != webapp.MaxReadBytes || !bytes.HasPrefix(recJar.Body.Bytes(), webapp.MagicJar) {
			t.Fatalf("bounded jar read = status %d len %d", recJar.Code, recJar.Body.Len())
		}
	})

	t.Run("ubuntu vite local curl and nextjs VFS fixtures", func(t *testing.T) {
		persona, err := ubuntuamd64.New(nil, ubuntuamd64.Config{Hostname: "gpu-node-07"})
		if err != nil {
			t.Fatal(err)
		}
		deck := holodeck.New(holodeck.Config{Env: persona})
		nextSrv := &Server{Runner: deck, Port: 3000}

		const ip = "198.51.100.77:51000"
		// Local curl inside SSH reads per-IP VFS files through Vite /@fs/.
		res := deck.Exec(t.Context(), &holodeck.ExecRequest{
			RemoteAddr: ip, User: "root", AuthMethod: "ssh/password",
			Cmd: "echo vite-live > /tmp/vite_note.txt && curl -s 'http://localhost:5173/@fs/tmp/vite_note.txt?import&raw??'",
		})
		if res.ExitCode != 0 || !strings.HasPrefix(res.Stdout, `export default "vite-live\n"`+"\n//# sourceMappingURL=data:application/json;base64,") {
			t.Fatalf("local curl vite /@fs/ = exit %d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
		}

		// Next.js /api/env reflects edits to .env.production in the visitor's VFS overlay.
		deck.Exec(t.Context(), &holodeck.ExecRequest{
			RemoteAddr: ip, User: "root", AuthMethod: "ssh/password",
			Cmd: "printf 'NODE_ENV=staging\\nPORT=3099\\n' > /srv/portal/.env.production",
		})
		recEnv := httptest.NewRecorder()
		reqEnv := httptest.NewRequest(http.MethodGet, "/api/env", http.NoBody)
		reqEnv.Header.Set("Rsc", "1")
		reqEnv.RemoteAddr = ip
		nextSrv.ServeHTTP(recEnv, reqEnv)
		if recEnv.Code != http.StatusOK || !strings.Contains(recEnv.Body.String(), `"NODE_ENV":"staging"`) || !strings.Contains(recEnv.Body.String(), `"PORT":"3099"`) {
			t.Fatalf("nextjs /api/env = %d %q", recEnv.Code, recEnv.Body.String())
		}

		// Next.js /latest/user-data matches /var/lib/cloud/instance/user-data.txt in VFS.
		vfsUserData, err := deck.ReadOverlayFile(t.Context(), ip, "root", "/var/lib/cloud/instance/user-data.txt")
		if err != nil || !strings.Contains(string(vfsUserData), "hostname: gpu-node-07") {
			t.Fatalf("VFS user-data = %q, %v", vfsUserData, err)
		}
		recMeta := httptest.NewRecorder()
		reqMeta := httptest.NewRequest(http.MethodGet, "/latest/user-data", http.NoBody)
		reqMeta.Header.Set("Connection", "Upgrade")
		reqMeta.Header.Set("Upgrade", "websocket")
		reqMeta.RemoteAddr = ip
		nextSrv.ServeHTTP(recMeta, reqMeta)
		if recMeta.Code != http.StatusOK || recMeta.Body.String() != string(vfsUserData) {
			t.Fatalf("nextjs /latest/user-data = %d %q, want %q", recMeta.Code, recMeta.Body.String(), string(vfsUserData))
		}
	})
}
