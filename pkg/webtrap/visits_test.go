package webtrap

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestVisitsDoNotCreateSessions checks that non-RCE requests (including POSTs
// that do not execute commands) are summarized for logging without creating
// sessions in the store.
func TestVisitsDoNotCreateSessions(t *testing.T) {
	ctx := t.Context()
	srv, st := newUbuntuServer(t, 3000)
	get := func(addr, target, ua string) {
		req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
		req.RemoteAddr = addr
		req.Header.Set("User-Agent", ua)
		srv.ServeHTTP(httptest.NewRecorder(), req)
	}
	get("198.51.100.40:50000", "/", "zgrab/0.x")
	get("198.51.100.40:50001", "/favicon.ico", "zgrab/0.x")
	get("198.51.100.40:50002", "/wp-login.php", "Mozilla/5.0")
	postReq := httptest.NewRequest(http.MethodPost, "/boaform/admin/formPing", strings.NewReader("target_addr=127.0.0.1;id&waninf=255"))
	postReq.RemoteAddr = "198.51.100.40:50003"
	postReq.Header.Set("User-Agent", "zgrab/0.x")
	srv.ServeHTTP(httptest.NewRecorder(), postReq)
	get("203.0.113.9:41000", "/robots.txt", "Googlebot")

	// Verify summary captures all requests and POST body.
	done, dropped := srv.visits.take(time.Now().UTC(), true)
	if len(done) != 2 || dropped != 0 {
		t.Fatalf("visits = %d (dropped %d), want 2", len(done), dropped)
	}
	for _, v := range done {
		if !strings.HasPrefix(v.remote, "198.51.100.40") {
			continue
		}
		out := v.summary(3000)
		for _, want := range []string{
			"4 request(s) to port 3000",
			"User-Agent: zgrab/0.x",
			"GET / 200",
			"GET /favicon.ico 200",
			`GET /wp-login.php 404 host=example.com ua="Mozilla/5.0"`,
			`POST /boaform/admin/formPing 404 host=example.com body="target_addr=127.0.0.1;id&waninf=255"`,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("visit summary missing %q:\n%s", want, out)
			}
		}
	}

	// Flushing visits must NOT create sessions in the store.
	srv.recordVisits(true)
	if sessions, err := st.ListSessions(ctx, 10); err != nil || len(sessions) != 0 {
		t.Fatalf("sessions after non-RCE visits = %d, %v; want 0", len(sessions), err)
	}
}

// TestVisitsBounded checks the limits on what visits hold.
func TestVisitsBounded(t *testing.T) {
	var vs visits
	for i := range maxVisitLines + 10 {
		req := httptest.NewRequest(http.MethodGet, "/"+strconv.Itoa(i), http.NoBody)
		req.RemoteAddr = "198.51.100.1:1"
		vs.note(req, "http", responseAudit{status: 404}, nil)
	}
	// One address is tracked; the rest fill the table, and the last six
	// requests, from addresses beyond it, are counted as dropped.
	for i := range maxVisitors + 5 {
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		req.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:1", i>>16&255, i>>8&255, i&255)
		vs.note(req, "http", responseAudit{status: 404}, nil)
	}
	done, dropped := vs.take(time.Now().UTC(), true)
	if len(done) != maxVisitors || dropped != 6 {
		t.Errorf("visits = %d, dropped = %d; want %d and 6", len(done), dropped, maxVisitors)
	}
	for _, v := range done {
		if v.remote == "198.51.100.1:1" && (v.requests != maxVisitLines+10 || len(v.lines) != maxVisitLines) {
			t.Errorf("visit requests = %d, lines = %d", v.requests, len(v.lines))
		}
	}
}
