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
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/store"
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

	rec = send(8080, "POST", "/GponForm/diag_Form", "diag_action=ping&dest_host=192.0.2.1", "application/x-www-form-urlencoded", ip, false)
	check(rec, http.StatusSeeOther, "Diagnostic started")
	check(send(8080, "GET", rec.Header().Get("Location"), "", "", nextConn, false), http.StatusOK, "Ping completed")

	check(send(80, "GET", "/api/session/properties", "", "", ip, false), http.StatusOK, metabase.Version)
	check(send(80, "GET", "/api/geojson?url=file%3A%2F%2F%2Fetc%2Fhostname", "", "", ip, false), http.StatusOK, "audit-fixture")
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

	sessions, err := st.ListSessions(t.Context(), 50)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"http/camera-ptz-upload": false, "http/gpon-diagnostics": false,
		"http/metabase-geojson": false, "http/nextjs-metadata-probe": false,
	}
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
				t.Fatalf("fixture executed a command: %q", event.Input)
			}
		}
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
