package web

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

func TestPageCacheThunderingHerdCoalescing(t *testing.T) {
	pc := newPageCache()

	var renders atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	backend := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if renders.Add(1) == 1 {
			close(started)
		}
		<-release
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<h1>fresh bots</h1>")) //nolint:errcheck // test handler
	})

	const callers = 32
	var wg sync.WaitGroup
	wg.Add(callers)
	results := make([]*httptest.ResponseRecorder, callers)

	// Launch the first request so the singleflight entry is guaranteed in-flight.
	go func() {
		defer wg.Done()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/?view=latest", http.NoBody)
		pc.serve(req.Context(), rec, req, backend)
		results[0] = rec
	}()
	<-started

	// Fire the rest concurrently while the first render is still blocked.
	for i := 1; i < callers; i++ {
		go func(idx int) {
			defer wg.Done()
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/?view=latest", http.NoBody)
			pc.serve(req.Context(), rec, req, backend)
			results[idx] = rec
		}(i)
	}

	// Give waiters a moment to queue on fido's flightCall before releasing.
	time.Sleep(25 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := renders.Load(); got != 1 {
		t.Fatalf("backend renders = %d, want 1 (thundering herd was not coalesced)", got)
	}
	for i, rec := range results {
		if rec.Code != http.StatusOK || rec.Body.String() != "<h1>fresh bots</h1>" {
			t.Fatalf("caller %d got status=%d body=%q", i, rec.Code, rec.Body.String())
		}
	}

	// Subsequent request must be served from cache with X-Cache: HIT.
	hit := httptest.NewRecorder()
	hitReq := httptest.NewRequest(http.MethodGet, "/?view=latest", http.NoBody)
	pc.serve(hitReq.Context(), hit, hitReq, backend)
	if hit.Code != http.StatusOK || hit.Header().Get("X-Cache") != "HIT" {
		t.Fatalf("expected HIT, got status=%d x-cache=%q", hit.Code, hit.Header().Get("X-Cache"))
	}
	if got := renders.Load(); got != 1 {
		t.Fatalf("backend renders after cache HIT = %d, want 1", got)
	}
}

func TestPageCacheDetachesFirstCallerCancel(t *testing.T) {
	pc := newPageCache()

	started := make(chan struct{})
	release := make(chan struct{})
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		if r.Context().Err() != nil {
			http.Error(w, "canceled", http.StatusRequestTimeout)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("ok")) //nolint:errcheck // test handler
	})

	ctx1, cancel1 := context.WithCancel(t.Context())
	req1 := httptest.NewRequest(http.MethodGet, "/stats", http.NoBody).WithContext(ctx1)
	rec1 := httptest.NewRecorder()
	rec2 := httptest.NewRecorder()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pc.serve(req1.Context(), rec1, req1, backend)
	}()
	<-started
	go func() {
		defer wg.Done()
		req2 := httptest.NewRequest(http.MethodGet, "/stats", http.NoBody)
		pc.serve(req2.Context(), rec2, req2, backend)
	}()

	time.Sleep(20 * time.Millisecond)
	cancel1()
	close(release)
	wg.Wait()

	if rec2.Code != http.StatusOK || rec2.Body.String() != "ok" {
		t.Fatalf("second caller affected by first caller cancel: status=%d body=%q", rec2.Code, rec2.Body.String())
	}
}

func TestPageCacheKeyNormalizationAndBypass(t *testing.T) {
	pc := newPageCache()

	var hits atomic.Int32
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/api/v1/ingest/session", "/healthz", "/events", "/wp-login.php":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("dynamic")) //nolint:errcheck // test handler
		case "/s/huge":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("x"), maxCachedBodyBytes+1)) //nolint:errcheck // test handler
		case "/s/missing":
			http.NotFound(w, r)
		default:
			if wantsPlainText(r) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = w.Write([]byte("plain")) //nolint:errcheck // test handler
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("html")) //nolint:errcheck // test handler
		}
	})

	// Reordered query params must share one cache entry.
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/?view=funny&proto=ssh", http.NoBody)
	pc.serve(req1.Context(), rec1, req1, backend)
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/?proto=ssh&view=funny", http.NoBody)
	pc.serve(req2.Context(), rec2, req2, backend)
	if rec2.Header().Get("X-Cache") != "HIT" || hits.Load() != 1 {
		t.Fatalf("reordered query params missed cache: x-cache=%q hits=%d", rec2.Header().Get("X-Cache"), hits.Load())
	}

	// HEAD shares the GET entry without returning a body.
	headRec := httptest.NewRecorder()
	headReq := httptest.NewRequest(http.MethodHead, "/?proto=ssh&view=funny", http.NoBody)
	pc.serve(headReq.Context(), headRec, headReq, backend)
	if headRec.Code != http.StatusOK || headRec.Header().Get("X-Cache") != "HIT" || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD mismatch: code=%d x-cache=%q body=%d", headRec.Code, headRec.Header().Get("X-Cache"), headRec.Body.Len())
	}

	// Plain-text negotiation uses a distinct cache key from HTML.
	txtReq := httptest.NewRequest(http.MethodGet, "/?view=funny&proto=ssh", http.NoBody)
	txtReq.Header.Set("Accept", "text/plain")
	txtRec := httptest.NewRecorder()
	pc.serve(txtReq.Context(), txtRec, txtReq, backend)
	if txtRec.Body.String() != "plain" || txtRec.Header().Get("X-Cache") != "MISS" {
		t.Fatalf("text/plain collided with html: body=%q x-cache=%q", txtRec.Body.String(), txtRec.Header().Get("X-Cache"))
	}

	// 404s and oversized responses must not be retained in fido.
	beforeLen := pc.cache.Len()
	for _, path := range []string{"/s/missing", "/s/huge"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, http.NoBody)
		pc.serve(req.Context(), rec, req, backend)
		if rec.Header().Get("X-Cache") != "BYPASS" {
			t.Fatalf("%s x-cache = %q, want BYPASS", path, rec.Header().Get("X-Cache"))
		}
	}
	if pc.cache.Len() != beforeLen {
		t.Fatalf("cache len grew from %d to %d after 404/oversized bypass", beforeLen, pc.cache.Len())
	}

	// Dynamic and unknown paths must bypass cache completely.
	for _, path := range []string{"/api/v1/ingest/session", "/healthz", "/events", "/wp-login.php"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, http.NoBody)
		pc.serve(req.Context(), rec, req, backend)
		if rec.Header().Get("X-Cache") != "" {
			t.Fatalf("%s unexpectedly went through cache (x-cache=%q)", path, rec.Header().Get("X-Cache"))
		}
	}
}

func TestRenameBotFlushesPageCache(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})

	now := time.Now().UTC().Truncate(time.Second)
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "s1", SID: "cache-rename-1", Env: "solaris11", Hostname: "sparky-t4",
		OS: "Oracle Solaris 11.2", Arch: "sparc64", User: "root", AuthMethod: "password",
		Password: "123456", RemoteIP: "203.0.113.44", StartTime: now, EndTime: now.Add(time.Second),
		Events: []ingest.Event{{TS: now, Kind: "exec", Input: "uname -a", Output: "SunOS\n"}},
	})
	if err != nil {
		t.Fatalf("ingest session: %v", err)
	}
	sess, err := st.GetSession(ctx, id)
	if err != nil {
		t.Fatalf("get session: %v", err)
	}

	srv, err := New(Config{Store: st, Tokens: map[string]string{"tok-1": "s1"}})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	h := srv.Handler()

	// Warm /bot/<hash> in fido page cache.
	warm1 := httptest.NewRecorder()
	h.ServeHTTP(warm1, httptest.NewRequest(http.MethodGet, "/bot/"+sess.PersonalityHash, http.NoBody))
	warm2 := httptest.NewRecorder()
	h.ServeHTTP(warm2, httptest.NewRequest(http.MethodGet, "/bot/"+sess.PersonalityHash, http.NoBody))
	if warm2.Header().Get("X-Cache") != "HIT" {
		t.Fatalf("expected warm HIT before rename, got %q", warm2.Header().Get("X-Cache"))
	}

	// Rename via API must flush cached pages immediately.
	renameReq := httptest.NewRequest(http.MethodPost, "/api/v1/bots/"+sess.PersonalityHash, strings.NewReader(`{"name":"Freshly Renamed Bot"}`))
	renameReq.Header.Set("Authorization", "Bearer tok-1")
	renameRec := httptest.NewRecorder()
	h.ServeHTTP(renameRec, renameReq)
	if renameRec.Code != http.StatusOK {
		t.Fatalf("rename status = %d body=%s", renameRec.Code, renameRec.Body.String())
	}

	after := httptest.NewRecorder()
	h.ServeHTTP(after, httptest.NewRequest(http.MethodGet, "/bot/"+sess.PersonalityHash, http.NoBody))
	if after.Header().Get("X-Cache") != "MISS" || !strings.Contains(after.Body.String(), "Freshly Renamed Bot") {
		t.Fatalf("expected post-rename MISS with new name, got x-cache=%q", after.Header().Get("X-Cache"))
	}
}

func TestPageCacheServesStaleWhileRefreshing(t *testing.T) {
	pc := newPageCache()
	var renders atomic.Int32
	status := http.StatusOK
	backend := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "render %d", renders.Add(1)) //nolint:errcheck // test handler
	})
	get := func() (state, body string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/hosts", http.NoBody)
		pc.serve(req.Context(), rec, req, backend)
		return rec.Header().Get("X-Cache"), rec.Body.String()
	}
	// expire makes the cached page stale without waiting for its TTL.
	expire := func() *cachedPage {
		t.Helper()
		page, ok := pc.cache.Get("html\x00/hosts")
		if !ok {
			t.Fatal("page not cached")
		}
		page.freshUntil = time.Now().Add(-time.Second)
		return page
	}
	settle := func(page *cachedPage) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); page.refreshing.Load(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("refresh did not finish")
			}
		}
	}

	if state, body := get(); state != "MISS" || body != "render 1" {
		t.Fatalf("first = %s %q, want MISS render 1", state, body)
	}
	old := expire()
	if state, body := get(); state != "STALE" || body != "render 1" {
		t.Errorf("expired = %s %q, want STALE render 1", state, body)
	}
	settle(old)
	if state, body := get(); state != "HIT" || body != "render 2" {
		t.Errorf("refreshed = %s %q, want HIT render 2", state, body)
	}

	// A failed refresh keeps the last good page.
	status = http.StatusInternalServerError
	old = expire()
	get()
	settle(old)
	if state, body := get(); state != "STALE" || body != "render 2" {
		t.Errorf("after failed refresh = %s %q, want STALE render 2", state, body)
	}
	settle(old)
}
