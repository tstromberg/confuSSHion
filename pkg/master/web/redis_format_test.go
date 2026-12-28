package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

func TestRedisSessionViewsDistinguishSilentOutcomes(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck // in-memory store
	now := time.Now().UTC()
	const request = "GET / HTTP/1.1"
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "test", SID: "redis-view", AuthMethod: "redis/default", ClientVersion: "redis 5.0.14",
		StartTime: now, LoginCommand: request, RXBytes: 100,
		Events: []ingest.Event{
			{TS: now, Kind: "redis-payload", Input: "fixture.txt", Output: "captured_bytes=42 stored=true"},
			{TS: now, Kind: "redis", Input: request, Output: request + "\n-- (reply discarded before write) (error) ERR wrong number of arguments\n" +
				"Host: example.test\n-- (connection closed: possible security attack)\n", ExitCode: 1},
			{TS: now.Add(time.Second), Kind: "redis", Input: "(binary inline input)", Output: "(binary inline input)\n-- (no reply: NUL byte before the line terminator)\n"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	report := fetchJSON[store.SessionAuditReport](t, srv.Handler(), "/s/"+id+".json", nil)
	if report.Redis == nil || report.Redis.Commands != 1 || report.Redis.RepliesSent != 0 || report.Session.ErrorCount != 0 {
		t.Fatalf("audit session = %+v, Redis = %+v", report.Session, report.Redis)
	}
	for _, ext := range []string{"", ".txt", ".cast"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/"+id+ext, http.NoBody))
		body := rec.Body.String()
		if rec.Code != http.StatusOK {
			t.Fatalf("%q status = %d", ext, rec.Code)
		}
		for _, want := range []string{request, "Redis payload captured · fixture.txt", "Queued reply discarded before write", "Redis closed the connection", "No reply"} {
			if !strings.Contains(body, want) {
				t.Errorf("%q missing %q", ext, want)
			}
		}
		if strings.Count(body, request) != 1 || strings.Contains(body, "example.test") || strings.Contains(body, "[exit 1]") {
			t.Errorf("%q rendered duplicate input or misleading output", ext)
		}
		if ext != ".cast" && !strings.Contains(body, "0 replies sent") {
			t.Errorf("%q missing reply count", ext)
		}
	}
}
