package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

func TestReportBackfillBacksOff(t *testing.T) {
	ctx := t.Context()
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
	bundle := &ingest.SessionBundle{
		Sensor: "s1", SID: "r1", Env: "macos", Hostname: "studio-mini", OS: "macOS", User: "root",
		RemoteIP: "203.0.113.9", StartTime: now, EndTime: now.Add(time.Second),
	}
	for _, c := range "abc" {
		bundle.Samples = append(bundle.Samples, ingest.Sample{TS: now, SHA256: strings.Repeat(string(c), 64), Size: 100, Op: "write", Path: "/tmp/x"})
	}
	if _, _, err := st.IngestSession(ctx, bundle); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	status, requests := http.StatusInternalServerError, 0
	srv, err := New(Config{Store: st, ReportClient: &atomdrift.ReportClient{
		HTTP: &http.Client{Transport: testRoundTripFunc(func(*http.Request) (*http.Response, error) {
			requests++
			return &http.Response{StatusCode: status, Header: http.Header{"Retry-After": {"600"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
		})},
	}})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}

	// Samples whose fetch failed give way to the ones not tried yet.
	srv.RefreshPendingReports(ctx, 2)
	srv.RefreshPendingReports(ctx, 2)
	srv.RefreshPendingReports(ctx, 2)
	if requests != 3 {
		t.Errorf("requests after server errors = %d, want one for each of 3 samples", requests)
	}

	// One rate limit response stops everything, file pages included.
	status, requests = http.StatusTooManyRequests, 0
	for _, c := range "abc" {
		if err := st.SaveSampleReport(ctx, strings.Repeat(string(c), 64), nil, now.Add(-time.Hour)); err != nil {
			t.Fatalf("age report: %v", err)
		}
	}
	srv.RefreshPendingReports(ctx, 3)
	srv.RefreshPendingReports(ctx, 3)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/file/"+strings.Repeat("a", 64), http.NoBody))
	if w.Code != http.StatusOK {
		t.Errorf("GET /file while rate limited: status %d", w.Code)
	}
	if requests != 1 {
		t.Errorf("requests while rate limited = %d, want 1", requests)
	}
}

func TestSessionPageAbridgesLongTranscripts(t *testing.T) {
	now := time.Now().UTC()
	sess := &store.Session{ID: "long", AuthMethod: "telnet", Env: "dragonflybsd", User: "root", Hostname: "dfly-01"}
	for i := range maxTranscriptEvents + 25 {
		sess.Events = append(sess.Events, ingest.Event{TS: now, Kind: "cmd", Input: "step-" + strconv.Itoa(i) + "-end"})
	}
	var text strings.Builder
	omitted := 0
	for _, b := range abridgedTranscript(sess) {
		omitted += b.Omitted
		if b.Term != nil {
			for _, l := range b.Term.Lines {
				text.WriteString(l.Text + "\n")
			}
		}
	}
	if omitted != 25 {
		t.Errorf("omitted = %d, want 25", omitted)
	}
	half := maxTranscriptEvents / 2
	for i, want := range map[int]bool{0: true, half - 1: true, half: false, half + 24: false, half + 25: true, maxTranscriptEvents + 24: true} {
		if got := strings.Contains(text.String(), "step-"+strconv.Itoa(i)+"-end"); got != want {
			t.Errorf("event %d shown = %v, want %v", i, got, want)
		}
	}

	sess.Events = sess.Events[:maxTranscriptEvents]
	for _, b := range abridgedTranscript(sess) {
		if b.Omitted != 0 {
			t.Errorf("a session at the limit omitted %d events", b.Omitted)
		}
	}
}
