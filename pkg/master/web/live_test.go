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
		`class="live-legend"`,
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
			{
				LocalID: 2, TS: time.Now().UTC().Add(time.Second), Protocol: "telnet", Env: "windows-311", Hostname: "WORKGRP-486",
				OS: "Windows 3.11", Arch: "386", RemoteIP: "203.0.113.89", Port: 23,
				Method: "BANNER", Target: "WinQVT/Net Telnet Daemon v3.98", Disposition: "banner-sent",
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
	if len(evts) != 2 {
		t.Fatalf("expected 2 live events, got %d: %+v", len(evts), evts)
	}
	if evts[0].Kind != "resp" || evts[0].Proto != "SSH" || evts[0].Dir != "out" || evts[0].Scope != "net" || evts[0].Host != "WORKSTATION-01" ||
		evts[0].Summary != ":22 SSH-2.0-OpenSSH_for_Windows_9.5" {
		t.Errorf("unexpected SSH banner LiveEvent: %+v", evts[0])
	}
	if evts[1].Kind != "resp" || evts[1].Proto != "TELNET" || evts[1].Dir != "out" || evts[1].Scope != "net" || evts[1].Host != "WORKGRP-486" ||
		evts[1].Summary != ":23 WinQVT/Net Telnet Daemon v3.98" {
		t.Errorf("unexpected Telnet banner LiveEvent: %+v", evts[1])
	}
}

func TestLiveAllProtocolResponsesBackfillAndSSE(t *testing.T) {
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

	gotEvents := make(chan store.LiveEvent, 128)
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

	waitFor := func(desc string, pred func(store.LiveEvent) bool) store.LiveEvent {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case ev := <-gotEvents:
				if pred(ev) {
					return ev
				}
			case <-deadline:
				t.Fatalf("timed out waiting for SSE event: %s", desc)
			}
		}
	}

	waitFor("carrier locked", func(ev store.LiveEvent) bool {
		return ev.Kind == "sys" && strings.Contains(ev.Summary, "carrier locked")
	})

	now := time.Now().UTC().Truncate(time.Second)

	// 1. HTTP (body only, no headers), HTTPS binary body, and Docker JSON body.
	postJSON("/api/v1/ingest/requests", ingest.RequestBatch{
		Sensor: "s-web",
		Records: []ingest.RequestRecord{
			{
				LocalID: 1, TS: now, Protocol: "http", Hostname: "web-01", OS: "Ubuntu 24.04",
				RemoteIP: "198.51.100.20", Port: 80, Method: "GET", Target: "/login", Status: 200,
				ResponseHeaders: "Content-Type: text/html\r\nX-Secret-Header: should-not-appear\r\n",
				ResponsePreview: "<html><title>Admin Portal</title></html>",
				ResponseBytes:   40,
			},
			{
				LocalID: 2, TS: now.Add(time.Second), Protocol: "https", Hostname: "web-01", OS: "Ubuntu 24.04",
				RemoteIP: "198.51.100.20", Port: 443, Method: "GET", Target: "/favicon.ico", Status: 200,
				ResponseHeaders: "Content-Type: image/png\r\n",
				ResponsePreview: "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
				ResponseBytes:   1234,
			},
			{
				LocalID: 3, TS: now.Add(2 * time.Second), Protocol: "docker", Hostname: "ml-01", OS: "Ubuntu 24.04",
				RemoteIP: "198.51.100.21", Port: 2375, Method: "GET", Target: "/v1.41/version", Status: 200,
				ResponseHeaders: "Server: Docker/24.0.7\r\n",
				ResponsePreview: `{"Version":"24.0.7","ApiVersion":"1.43"}`,
				ResponseBytes:   40,
			},
		},
	})

	httpReq := waitFor("HTTP request", func(ev store.LiveEvent) bool {
		return ev.Kind == "req" && ev.Proto == "HTTP" && strings.Contains(ev.Summary, "GET /login")
	})
	if httpReq.Dir != "in" {
		t.Errorf("HTTP request Dir = %q, want %q", httpReq.Dir, "in")
	}
	httpResp := waitFor("HTTP body response", func(ev store.LiveEvent) bool {
		return ev.Kind == "resp" && ev.Proto == "HTTP" && strings.Contains(ev.Summary, "Admin Portal")
	})
	if strings.Contains(httpResp.Summary, "X-Secret-Header") || strings.Contains(httpResp.Summary, "Content-Type") {
		t.Errorf("HTTP live response leaked headers: %q", httpResp.Summary)
	}
	if httpResp.Dir != "out" || httpResp.Scope != "net" || !strings.HasPrefix(httpResp.Summary, "200 ") {
		t.Errorf("unexpected HTTP live response: %+v", httpResp)
	}

	waitFor("HTTPS binary response", func(ev store.LiveEvent) bool {
		return ev.Kind == "resp" && ev.Dir == "out" && ev.Proto == "HTTPS" && ev.Summary == "200 [binary 1234 B]"
	})
	dockerResp := waitFor("Docker JSON response", func(ev store.LiveEvent) bool {
		return ev.Kind == "resp" && ev.Dir == "out" && ev.Proto == "DOCKER" && strings.Contains(ev.Summary, `"Version":"24.0.7"`)
	})
	if strings.Contains(dockerResp.Summary, "Server: Docker") {
		t.Errorf("Docker live response leaked headers: %q", dockerResp.Summary)
	}

	// 2. SSH session with MOTD + ANSI shell output.
	postJSON("/api/v1/ingest/session", ingest.SessionBundle{
		Sensor: "s-ssh", SID: "ssh-resp-1", Env: "debian-riscv", Hostname: "rv64-01",
		OS: "Debian GNU/Linux 13", Arch: "riscv64", User: "root", Password: "123",
		AuthMethod: "password", ClientVersion: "SSH-2.0-libssh2",
		RemoteAddr: "198.51.100.30:40001", RemoteIP: "198.51.100.30", LocalAddr: "10.0.0.1:22",
		StartTime: now.Add(3 * time.Second), EndTime: now.Add(5 * time.Second),
		Events: []ingest.Event{
			{TS: now.Add(3 * time.Second), Kind: "login", Output: "Linux rv64-01 6.12.0-riscv64\n"},
			{TS: now.Add(4 * time.Second), Kind: "cmd", Input: "uname -m", Output: "\x1b[32mriscv64\x1b[0m\n", ExitCode: 0},
		},
	})
	waitFor("SSH MOTD response", func(ev store.LiveEvent) bool {
		return ev.Kind == "resp" && ev.Dir == "out" && ev.Proto == "SSH" && ev.Scope == "auth" && ev.Summary == "Linux rv64-01 6.12.0-riscv64"
	})
	waitFor("SSH shell output response", func(ev store.LiveEvent) bool {
		return ev.Kind == "resp" && ev.Dir == "out" && ev.Proto == "SSH" && ev.Scope == "cmds" && ev.Summary == "riscv64"
	})

	// 3. PostgreSQL session with SQL outcome + Styx 9P session with R-message replies.
	postJSON("/api/v1/ingest/session", ingest.SessionBundle{
		Sensor: "s-pg", SID: "pg-resp-1", Env: "ubuntu-amd64", Hostname: "db-01",
		OS: "Ubuntu 24.04", Arch: "amd64", User: "postgres", AuthMethod: "pgsql/postgres",
		RemoteAddr: "198.51.100.31:51000", RemoteIP: "198.51.100.31", LocalAddr: "10.0.0.2:5432",
		StartTime: now.Add(6 * time.Second), EndTime: now.Add(7 * time.Second),
		Events: []ingest.Event{
			{
				TS:     now.Add(6 * time.Second),
				Kind:   "sql",
				Input:  "SELECT version()",
				Output: "SELECT version();\n-- PostgreSQL 16.4 on x86_64-pc-linux-gnu\n",
			},
		},
	})
	waitFor("PGSQL outcome response", func(ev store.LiveEvent) bool {
		return ev.Kind == "resp" && ev.Dir == "out" && ev.Proto == "PGSQL" && ev.Scope == "cmds" &&
			strings.Contains(ev.Summary, "PostgreSQL 16.4")
	})

	postJSON("/api/v1/ingest/session", ingest.SessionBundle{
		Sensor: "s-9p", SID: "styx-resp-1", Env: "plan9", Hostname: "glenda-9",
		OS: "Plan 9", Arch: "amd64", User: "glenda", AuthMethod: "styx/glenda",
		ClientVersion: "9P2000", RemoteAddr: "198.51.100.32:52000", RemoteIP: "198.51.100.32",
		LocalAddr: "10.0.0.3:564", StartTime: now.Add(8 * time.Second), EndTime: now.Add(9 * time.Second),
		Events: []ingest.Event{
			{
				TS:    now.Add(8 * time.Second),
				Kind:  "styx",
				Input: "Tattach glenda",
				Output: "Tversion tag 65535 msize 8192 version \"9P2000\"\n" +
					"Rversion tag 65535 msize 8192 version \"9P2000\"\n" +
					"Tattach tag 0 fid 0 uname \"glenda\"\n" +
					"Rattach tag 0 qid (0000000000000001 0 d)\n",
			},
		},
	})
	waitFor("Styx reply response", func(ev store.LiveEvent) bool {
		return ev.Kind == "resp" && ev.Dir == "out" && ev.Proto == "STYX" && ev.Scope == "cmds" &&
			strings.Contains(ev.Summary, "Rversion tag 65535") && strings.Contains(ev.Summary, "Rattach tag 0")
	})

	// 4. Tripped HTTP session (session bundle + matching request record):
	//    verifies http-response emits body only (no headers) and deduplicates against request_records!
	postJSON("/api/v1/ingest/session", ingest.SessionBundle{
		Sensor: "s-web", SID: "http-trip-1", Env: "ubuntu-amd64", Hostname: "web-01",
		OS: "Ubuntu 24.04", Arch: "amd64", User: "www-data", AuthMethod: "http/nextjs-action",
		RemoteAddr: "198.51.100.33:53000", RemoteIP: "198.51.100.33", LocalAddr: "10.0.0.4:80",
		StartTime: now.Add(10 * time.Second), EndTime: now.Add(11 * time.Second),
		Events: []ingest.Event{
			{TS: now.Add(10 * time.Second), Kind: "http", Input: "POST /api/action", Output: "POST /api/action HTTP/1.1\r\n"},
			{TS: now.Add(10 * time.Second), Kind: "cmd", Input: "id", Output: "uid=33(www-data)\n"},
			{
				TS:   now.Add(11 * time.Second),
				Kind: "http-response",
				Output: "status=200 body_bytes=22 streamed=false\n" +
					"X-Internal-Hdr: secret\r\nContent-Type: application/json\r\n\n" +
					`body="{\"ok\":true,\"id\":33}"`,
			},
		},
	})
	waitFor("HTTP RCE shell response", func(ev store.LiveEvent) bool {
		return ev.Kind == "resp" && ev.Dir == "out" && ev.Proto == "HTTP" && ev.Scope == "cmds" && ev.Summary == "uid=33(www-data)"
	})
	sessHTTPResp := waitFor("HTTP session response body", func(ev store.LiveEvent) bool {
		return ev.Kind == "resp" && ev.Dir == "out" && ev.Proto == "HTTP" && ev.Scope == "net" && strings.Contains(ev.Summary, `"ok":true`)
	})
	if strings.Contains(sessHTTPResp.Summary, "X-Internal-Hdr") || strings.Contains(sessHTTPResp.Summary, "Content-Type") {
		t.Errorf("HTTP session live response leaked headers: %q", sessHTTPResp.Summary)
	}

	// Now ingest the matching RequestRecord for the same tripped session and verify backfill deduplicates!
	postJSON("/api/v1/ingest/requests", ingest.RequestBatch{
		Sensor: "s-web",
		Records: []ingest.RequestRecord{
			{
				LocalID: 4, TS: now.Add(11 * time.Second), Protocol: "http", Hostname: "web-01", OS: "Ubuntu 24.04",
				RemoteIP: "198.51.100.33", Port: 80, Method: "POST", Target: "/api/action", Status: 200,
				ResponseHeaders: "X-Internal-Hdr: secret\r\n",
				ResponsePreview: `{"ok":true,"id":33}`,
				ResponseBytes:   19,
				SessionSID:      "http-trip-1",
			},
		},
	})

	cancelSSE()
	<-sseDone

	// 5. Verify RecentLiveEvents backfill matches all protocols and has no duplicate tripped HTTP response.
	backfill, err := st.RecentLiveEvents(ctx, 100)
	if err != nil {
		t.Fatalf("RecentLiveEvents: %v", err)
	}
	wantResps := map[string]bool{
		"HTTP:200 <html><title>Admin Portal</title></html>":   false,
		"HTTPS:200 [binary 1234 B]":                           false,
		`DOCKER:200 {"Version":"24.0.7","ApiVersion":"1.43"}`: false,
		"SSH:Linux rv64-01 6.12.0-riscv64":                    false,
		"SSH:riscv64":                                         false,
		"PGSQL:PostgreSQL 16.4 on x86_64-pc-linux-gnu":        false,
		"HTTP:uid=33(www-data)":                               false,
	}
	trippedHTTPRespCount := 0
	styxFound := false
	for _, ev := range backfill {
		if ev.Kind == "req" || ev.Kind == "cmd" || ev.Kind == "sql" || ev.Kind == "styx" {
			if ev.Dir != "in" {
				t.Errorf("incoming backfill event missing Dir=in: %+v", ev)
			}
		}
		if ev.Kind != "resp" {
			continue
		}
		if ev.Dir != "out" {
			t.Errorf("outgoing backfill event missing Dir=out: %+v", ev)
		}
		if strings.Contains(ev.Summary, "X-Secret-Header") || strings.Contains(ev.Summary, "X-Internal-Hdr") {
			t.Errorf("backfill response leaked HTTP headers: %+v", ev)
		}
		key := ev.Proto + ":" + ev.Summary
		if _, ok := wantResps[key]; ok {
			wantResps[key] = true
		}
		if ev.Proto == "STYX" && strings.Contains(ev.Summary, "Rversion tag 65535") {
			styxFound = true
		}
		if ev.Proto == "HTTP" && strings.Contains(ev.Summary, `"ok":true`) {
			trippedHTTPRespCount++
		}
	}
	for k, seen := range wantResps {
		if !seen {
			t.Errorf("backfill missing response %q (got %+v)", k, backfill)
		}
	}
	if !styxFound {
		t.Errorf("backfill missing STYX reply response (got %+v)", backfill)
	}
	if trippedHTTPRespCount != 1 {
		t.Errorf("tripped HTTP session response emitted %d times in backfill, want 1", trippedHTTPRespCount)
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
