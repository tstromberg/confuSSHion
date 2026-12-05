package web

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

func TestMasterWebEndToEnd(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	srv, err := New(Config{
		Store:     st,
		Tokens:    map[string]string{"tok-solaris": "sensor-sol"},
		PublicURL: "https://bots.atomdrift.org",
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	// Unauthorized ingest must be rejected.
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/session", strings.NewReader(`{}`))
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated ingest, got %d", unauthRec.Code)
	}

	// Authorized gzipped session upload.
	now := time.Now().UTC().Truncate(time.Second)
	bundle := ingest.SessionBundle{
		SID:           "deadbeef1234",
		Env:           "solaris11",
		Hostname:      "sparky-t4",
		OS:            "Oracle Solaris 11.2",
		Arch:          "sparc64",
		User:          "root",
		AuthMethod:    "password",
		Password:      "123456",
		ClientVersion: "SSH-2.0-libssh2_1.8.0",
		RemoteAddr:    "203.0.113.42:50000",
		RemoteIP:      "203.0.113.42",
		LocalAddr:     "10.0.0.1:22",
		StartTime:     now,
		EndTime:       now.Add(5 * time.Second),
		Events: []ingest.Event{
			{TS: now, Kind: "login", Output: "Oracle Corporation SunOS 5.11\n"},
			{TS: now.Add(time.Second), Kind: "cmd", Input: "apt-get update", Output: "\x1b]0;evil\x07-bash: apt-get: command not found\n", ExitCode: 127},
		},
	}
	var gz bytes.Buffer
	gzw := gzip.NewWriter(&gz)
	if err := json.NewEncoder(gzw).Encode(&bundle); err != nil {
		t.Fatalf("encode bundle: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/session", &gz)
	req.Header.Set("Authorization", "Bearer tok-solaris")
	req.Header.Set("Content-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		ID              string `json:"id"`
		PersonalityHash string `json:"personality_hash"`
		NewSpecies      bool   `json:"new_species"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode ingest response: %v", err)
	}
	if resp.ID == "" || resp.PersonalityHash == "" || !resp.NewSpecies {
		t.Fatalf("unexpected ingest response: %+v", resp)
	}

	// Verify all showcase routes render cleanly.
	routes := []struct {
		path    string
		wantCT  string
		contain string
	}{
		{"/", "text/html", "sparky-t4"},
		{"/s/" + resp.ID, "text/html", "apt-get update"},
		{"/s/" + resp.ID + ".txt", "text/plain", "ATOMDRIFT BOT BLOTTER"},
		{"/s/" + resp.ID + ".cast", "application/x-asciicast", `"version":2`},
		{"/s/" + resp.ID + "/card.svg", "image/svg+xml", "<svg"},
		{"/bots", "text/html", resp.PersonalityHash},
		{"/bot/" + resp.PersonalityHash, "text/html", "CANONICAL COMMAND SIGNATURE"},
		{"/ip/203.0.113.42", "text/html", "MOOD SWINGS BY TARGET OS"},
		{"/hosts", "text/html", "sparky-t4"},
		{"/host/sparky-t4", "text/html", "HONEYPOT DOSSIER"},
		{"/host/sensor-sol/sparky-t4/solaris11", "text/html", "HONEYPOT DOSSIER"},
		{"/sessions?password=123456&q=apt-get", "text/html", "203.0.113.42"},
		{"/stats", "text/html", "MOST OPTIMISTIC CREDENTIALS"},
		{"/stats.txt", "text/plain", "BOT SHAME TELEMETRY"},
		{"/awards", "text/html", "HALL OF SHAME"},
		{"/diff", "text/html", "CULTURE SHOCK DIFF"},
		{"/samples", "text/html", "CONFISCATED LOOT"},
		{"/live", "text/html", "LIVE POLICE SCANNER"},
		{"/robots.txt", "text/plain", "cousins"},
		{"/static/style.css", "text/css", "--accent"},
		{"/static/app.js", "javascript", "EventSource"},
	}

	for _, tc := range routes {
		r := httptest.NewRequest(http.MethodGet, tc.path, http.NoBody)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Errorf("GET %s: status=%d body=%s", tc.path, w.Code, w.Body.String())
			continue
		}
		if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, tc.wantCT) {
			t.Errorf("GET %s: content-type=%q want contains %q", tc.path, ct, tc.wantCT)
		}
		body := w.Body.String()
		if !strings.Contains(body, tc.contain) {
			t.Errorf("GET %s: body missing %q", tc.path, tc.contain)
		}
		// Ensure dangerous OSC escape sequence was stripped from rendered output.
		if strings.Contains(body, "\x1b]0;evil") {
			t.Errorf("GET %s: raw ANSI OSC leaked into output", tc.path)
		}
	}

	// Custom 404 check.
	r404 := httptest.NewRequest(http.MethodGet, "/nonexistent-path", http.NoBody)
	w404 := httptest.NewRecorder()
	h.ServeHTTP(w404, r404)
	if w404.Code != http.StatusNotFound || !strings.Contains(w404.Body.String(), "exit 127") {
		t.Errorf("expected custom 404 with exit 127, got %d: %s", w404.Code, w404.Body.String())
	}
}

func TestSessionsPaginationPreservesFilters(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	now := time.Now().UTC().Truncate(time.Second)
	for i, sid := range []string{"pg-1", "pg-2", "pg-3"} {
		_, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
			Sensor:    "s1",
			SID:       sid,
			Env:       "solaris11",
			Hostname:  "sparky-t4",
			OS:        "Oracle Solaris 11.2",
			Arch:      "sparc64",
			User:      "root",
			Password:  "hunter2",
			RemoteIP:  "203.0.113.7",
			StartTime: now.Add(time.Duration(i) * time.Minute),
			EndTime:   now.Add(time.Duration(i)*time.Minute + time.Second),
		})
		if err != nil {
			t.Fatalf("ingest %s: %v", sid, err)
		}
	}

	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	// Page 1 (limit=2): must show Next link preserving password=hunter2 and offset=2, no Prev link.
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, httptest.NewRequest(http.MethodGet, "/sessions?password=hunter2&limit=2", http.NoBody))
	if w1.Code != http.StatusOK {
		t.Fatalf("page 1 status %d", w1.Code)
	}
	b1 := w1.Body.String()
	if !strings.Contains(b1, "offset=2") || !strings.Contains(b1, "password=hunter2") {
		t.Fatalf("expected page 1 next link with offset=2 & password=hunter2, got:\n%s", b1)
	}

	// Page 2 (offset=2, limit=2): must show Prev link without offset, and no Next link (only 1 remaining row).
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/sessions?password=hunter2&limit=2&offset=2", http.NoBody))
	if w2.Code != http.StatusOK {
		t.Fatalf("page 2 status %d", w2.Code)
	}
	b2 := w2.Body.String()
	if !strings.Contains(b2, "page 2") || !strings.Contains(b2, "prev") || strings.Contains(b2, "offset=4") {
		t.Fatalf("unexpected page 2 pagination output:\n%s", b2)
	}
}
