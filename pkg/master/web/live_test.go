package web

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

func seedLiveTestStore(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := t.Context()
	baseTS := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)

	if err := st.IngestRequestBatch(ctx, &ingest.RequestBatch{
		Sensor: "s-edge",
		Records: []ingest.RequestRecord{
			{
				LocalID: 1, TS: baseTS, Protocol: "http", Env: "windows-xp", Hostname: "OFFICE-XP01",
				OS: "Windows XP", RemoteIP: "198.51.100.10", Port: 80, Method: "GET", Target: "/phpinfo.php",
				Status: 200, UserAgent: "curl/8.4.0",
			},
			{
				LocalID: 2, TS: baseTS.Add(2 * time.Second), Protocol: "docker", Env: "ubuntu-amd64", Hostname: "ml-01",
				OS: "Ubuntu 24.04", RemoteIP: "198.51.100.11", Port: 2375, Method: "GET", Target: "/v1.41/containers/json",
				Status: 200, Disposition: "docker-probe",
			},
		},
	}); err != nil {
		t.Fatalf("IngestRequestBatch: %v", err)
	}

	if _, err := st.IngestAuthBatch(ctx, &ingest.AuthBatch{
		Sensor: "s-edge", Hostname: "WORKGRP-486", OS: "Windows 3.11",
		Attempts: []ingest.AuthAttempt{
			{
				TS: baseTS.Add(4 * time.Second), RemoteIP: "198.51.100.12",
				User: "admin", Method: "password", Secret: "1234", ClientVersion: "telnet", Accepted: true,
			},
		},
	}); err != nil {
		t.Fatalf("IngestAuthBatch: %v", err)
	}

	if _, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "s-pg", SID: "pg-01", Env: "windows-server-2022", Hostname: "APP-SRV01", OS: "Windows Server 2022",
		Arch: "amd64", User: "postgres", AuthMethod: "postgres", RemoteAddr: "198.51.100.13:51120",
		RemoteIP: "198.51.100.13", LocalAddr: "10.20.4.15:5432", StartTime: baseTS.Add(6 * time.Second),
		EndTime: baseTS.Add(8 * time.Second),
		Events: []ingest.Event{
			{TS: baseTS.Add(7 * time.Second), Kind: "sql", Input: "SELECT version();"},
		},
	}); err != nil {
		t.Fatalf("IngestSession pg: %v", err)
	}
}

func TestLivePageAndAllProtocolSSE(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() }) //nolint:errcheck // test cleanup

	seedLiveTestStore(t, st)

	srv, err := New(Config{Store: st, AllowUnauthIngest: true})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	h := srv.Handler()

	// 1. Verify /live HTML includes nav, retro themes, filters, and maximize button.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/live", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /live => %d", rec.Code)
	}
	html := rec.Body.String()
	for _, want := range []string{
		`href="/live" aria-current="page"`,
		`id="live-stage"`,
		`id="live-scope"`,
		`id="live-scanner"`,
		`id="live-fullscreen"`,
		`data-live-style="vt220-amber"`,
		`data-live-style="vt220-green"`,
		`data-live-style="openlook"`,
		`data-live-filter="net"`,
		`data-live-filter="cmds"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("GET /live missing %q", want)
		}
	}

	// 2. Connect to /events SSE via an in-process pipe response writer and verify both
	// backfill AND live real-time broadcasts for HTTP/Docker, auth, and SSH commands.
	sseCtx, cancelSSE := context.WithCancel(ctx)
	defer cancelSSE()
	pr, pw := io.Pipe()
	sseWriter := &pipeSSEWriter{header: make(http.Header), pw: pw}
	sseDone := make(chan struct{})
	go func() {
		defer close(sseDone)
		defer pw.Close() //nolint:errcheck // test pipe close
		req := httptest.NewRequest(http.MethodGet, "/events", http.NoBody).WithContext(sseCtx)
		h.ServeHTTP(sseWriter, req)
	}()

	gotEvents := make(chan store.LiveEvent, 64)
	go func() {
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			var ev store.LiveEvent
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev); err == nil {
				gotEvents <- ev
			}
		}
	}()

	waitFor := func(desc string, pred func(store.LiveEvent) bool) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case ev := <-gotEvents:
				if pred(ev) {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for SSE event: %s", desc)
			}
		}
	}

	// Wait for the initial backfill + carrier locked sys banner.
	var seenBackfill []store.LiveEvent
	deadline := time.After(3 * time.Second)
backfillLoop:
	for {
		select {
		case ev := <-gotEvents:
			seenBackfill = append(seenBackfill, ev)
			if ev.Kind == "sys" && strings.Contains(ev.Summary, "carrier locked") {
				break backfillLoop
			}
		case <-deadline:
			t.Fatalf("timed out waiting for SSE backfill banner; got %d events", len(seenBackfill))
		}
	}
	hasSummary := func(needle string) bool {
		for _, ev := range seenBackfill {
			if strings.Contains(ev.Summary, needle) {
				return true
			}
		}
		return false
	}
	for _, ev := range seenBackfill {
		if ev.TS.Year() < 2025 {
			t.Errorf("backfill event has bogus timestamp %v (expected Unix seconds vs nanos match): %+v", ev.TS, ev)
		}
	}
	for _, want := range []string{"/phpinfo.php", "/v1.41/containers/json", "admin:1234", "SELECT version();"} {
		if !hasSummary(want) {
			t.Errorf("SSE backfill missing %q (seen %+v)", want, seenBackfill)
		}
	}

	// Now ingest a live HTTP/Docker request and an SSH session with commands and verify live push!
	postJSON := func(path string, payload any) {
		t.Helper()
		body, mErr := json.Marshal(payload)
		if mErr != nil {
			t.Fatalf("marshal %s: %v", path, mErr)
		}
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
		if r.Code != http.StatusAccepted {
			t.Fatalf("POST %s => %d: %s", path, r.Code, r.Body.String())
		}
	}

	postJSON("/api/v1/ingest/requests", ingest.RequestBatch{
		Sensor: "s-live",
		Records: []ingest.RequestRecord{
			{
				LocalID: 99, TS: time.Now().UTC(), Protocol: "docker", Hostname: "gpu-node",
				OS: "Ubuntu 24.04", RemoteIP: "203.0.113.44", Port: 2375,
				Method: "POST", Target: "/v1.41/containers/create", Status: 201,
			},
		},
	})
	waitFor("live docker request", func(ev store.LiveEvent) bool {
		return ev.Proto == "DOCKER" && strings.Contains(ev.Summary, "/v1.41/containers/create")
	})

	postJSON("/api/v1/ingest/session", ingest.SessionBundle{
		Sensor: "s-live", SID: "ssh-live-1", Env: "windows11", Hostname: "WORKSTATION-01",
		OS: "Windows 11 Pro", Arch: "amd64", User: "Administrator", Password: "Password1!",
		AuthMethod: "password", ClientVersion: "SSH-2.0-PuTTY_0.81",
		RemoteAddr: "203.0.113.55:49200", RemoteIP: "203.0.113.55", LocalAddr: "10.9.8.10:22",
		StartTime: time.Now().UTC(), EndTime: time.Now().UTC().Add(time.Second),
		Events: []ingest.Event{
			{TS: time.Now().UTC(), Kind: "cmd", Input: "whoami /all"},
		},
	})
	waitFor("live ssh command", func(ev store.LiveEvent) bool {
		return ev.Kind == "cmd" && strings.Contains(ev.Summary, "whoami /all")
	})

	cancelSSE()
	<-sseDone
}

func TestLiveRequestMarksHostOnline(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() }) //nolint:errcheck // test cleanup

	srv, err := New(Config{Store: st, AllowUnauthIngest: true})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	h := srv.Handler()

	body, err := json.Marshal(ingest.RequestBatch{
		Sensor: "s-dvr",
		Records: []ingest.RequestRecord{
			{
				LocalID: 100, TS: time.Now().UTC(), Protocol: "http", Env: "hisilicon-dvr", Hostname: "hi3520d",
				OS: "HiLinux (HiSilicon Hi3520D ARMv7 DVR)", Arch: "arm", RemoteIP: "203.0.113.45", Port: 80,
				Method: "GET", Target: "/language/Swedish%7C%7Cecho%201", Status: 200,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal request batch: %v", err)
	}
	r := httptest.NewRecorder()
	h.ServeHTTP(r, httptest.NewRequest(http.MethodPost, "/api/v1/ingest/requests", bytes.NewReader(body)))
	if r.Code != http.StatusAccepted {
		t.Fatalf("POST /api/v1/ingest/requests => %d: %s", r.Code, r.Body.String())
	}

	if n := st.OnlineSensorCount(ctx); n != 1 {
		t.Errorf("OnlineSensorCount = %d, want 1", n)
	}
	hostsRec := httptest.NewRecorder()
	h.ServeHTTP(hostsRec, httptest.NewRequest(http.MethodGet, "/hosts?online=1", http.NoBody))
	if hostsRec.Code != http.StatusOK || !strings.Contains(hostsRec.Body.String(), "hi3520d") {
		t.Errorf("GET /hosts?online=1 should include active hi3520d sensor (code=%d)", hostsRec.Code)
	}
}

func TestLiveSSHBannerBackfillAndBroadcast(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() }) //nolint:errcheck // test cleanup

	srv, err := New(Config{Store: st, AllowUnauthIngest: true})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	h := srv.Handler()

	body, err := json.Marshal(ingest.RequestBatch{
		Sensor: "s-win",
		Records: []ingest.RequestRecord{
			{
				LocalID: 1, TS: time.Now().UTC(), Protocol: "ssh", Env: "windows11", Hostname: "WORKSTATION-01",
				OS: "Windows 11 Pro", Arch: "amd64", RemoteIP: "203.0.113.88", Port: 22,
				Method: "BANNER", Target: "SSH-2.0-OpenSSH_for_Windows_9.5", Disposition: "banner-sent",
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal banner batch: %v", err)
	}
	r := httptest.NewRecorder()
	h.ServeHTTP(r, httptest.NewRequest(http.MethodPost, "/api/v1/ingest/requests", bytes.NewReader(body)))
	if r.Code != http.StatusAccepted {
		t.Fatalf("POST /api/v1/ingest/requests => %d: %s", r.Code, r.Body.String())
	}

	evts, err := st.RecentLiveEvents(ctx, 20)
	if err != nil {
		t.Fatalf("RecentLiveEvents: %v", err)
	}
	if len(evts) != 1 {
		t.Fatalf("expected 1 live event, got %d: %+v", len(evts), evts)
	}
	ev := evts[0]
	if ev.Kind != "conn" || ev.Proto != "SSH" || ev.Host != "WORKSTATION-01" ||
		!strings.Contains(ev.Summary, ":22 BANNER -> SSH-2.0-OpenSSH_for_Windows_9.5") {
		t.Errorf("unexpected SSH banner LiveEvent: %+v", ev)
	}
}

type pipeSSEWriter struct {
	header http.Header
	pw     *io.PipeWriter
	status int
}

func (w *pipeSSEWriter) Header() http.Header         { return w.header }
func (w *pipeSSEWriter) WriteHeader(code int)        { w.status = code }
func (w *pipeSSEWriter) Write(p []byte) (int, error) { return w.pw.Write(p) }
func (*pipeSSEWriter) Flush()                        {}
