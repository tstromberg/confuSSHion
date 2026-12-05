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

// TestVisitsRecorded checks that requests that run nothing are gathered per
// address into one session each, recorded when the visit ends.
func TestVisitsRecorded(t *testing.T) {
	ctx := t.Context()
	srv, st := newUbuntuServer(t, 3000)
	get := func(addr, target, ua string) {
		req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
		req.RemoteAddr = addr
		req.Header.Set("User-Agent", ua)
		srv.ServeHTTP(httptest.NewRecorder(), req)
	}
	get("198.51.100.40:50000", "/", "zgrab/0.x")
	get("198.51.100.40:50001", "/.env", "zgrab/0.x")
	get("198.51.100.40:50002", "/wp-login.php", "Mozilla/5.0")
	postReq := httptest.NewRequest(http.MethodPost, "/boaform/admin/formPing", strings.NewReader("target_addr=127.0.0.1;id&waninf=255"))
	postReq.RemoteAddr = "198.51.100.40:50003"
	postReq.Header.Set("User-Agent", "zgrab/0.x")
	srv.ServeHTTP(httptest.NewRecorder(), postReq)
	get("203.0.113.9:41000", "/robots.txt", "Googlebot")

	// Nothing is recorded while the visits are under way.
	srv.recordVisits(ctx, false)
	if sessions, err := st.ListSessions(ctx, 10); err != nil || len(sessions) != 0 {
		t.Fatalf("sessions before the visits end = %d, %v", len(sessions), err)
	}

	srv.recordVisits(ctx, true)
	sessions, err := st.ListSessions(ctx, 10)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("sessions = %d, %v; want one per address", len(sessions), err)
	}
	for _, s := range sessions {
		if s.AuthMethod != "http/visit" {
			t.Errorf("session %s method = %q, want http/visit", s.SID, s.AuthMethod)
		}
		if !strings.HasPrefix(s.RemoteIP, "198.51.100.40") {
			continue
		}
		events, err := st.ListEvents(ctx, s.SID)
		if err != nil || len(events) != 1 {
			t.Fatalf("events = %d, %v", len(events), err)
		}
		out := events[0].Output
		for _, want := range []string{
			"4 request(s) to port 3000",
			"User-Agent: zgrab/0.x",
			"GET / 200",
			"GET /.env 404",
			`GET /wp-login.php 404 host=example.com ua="Mozilla/5.0"`,
			`POST /boaform/admin/formPing 405 host=example.com body="target_addr=127.0.0.1;id&waninf=255"`,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("visit transcript missing %q:\n%s", want, out)
			}
		}
		if s.ClientVersion != "zgrab/0.x" || s.LoginCommand != "GET /" {
			t.Errorf("session client=%q login=%q", s.ClientVersion, s.LoginCommand)
		}
	}
}

// TestVisitsBounded checks the limits on what visits hold.
func TestVisitsBounded(t *testing.T) {
	var vs visits
	for i := range maxVisitLines + 10 {
		req := httptest.NewRequest(http.MethodGet, "/"+strconv.Itoa(i), http.NoBody)
		req.RemoteAddr = "198.51.100.1:1"
		vs.note(req, "http", 404, nil)
	}
	// One address is tracked; the rest fill the table, and the last six
	// requests, from addresses beyond it, are counted as dropped.
	for i := range maxVisitors + 5 {
		req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		req.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:1", i>>16&255, i>>8&255, i&255)
		vs.note(req, "http", 404, nil)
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
