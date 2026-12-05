package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
	"github.com/tstromberg/confuSSHion/pkg/notify"
)

type canaryRoundTripFunc func(*http.Request) (*http.Response, error)

func (f canaryRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCanaryWebhookLifecycleAndAlerts(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("store.Close() error = %v", closeErr)
		}
	})

	// Seed a honeypot session from 198.51.100.77 so /canaries correlates KnownSuspect.
	if _, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:     "sensor-1",
		SID:        "sess-canary-1",
		Env:        "fedora",
		Hostname:   "fed-01",
		OS:         "Linux",
		Arch:       "x86_64",
		User:       "root",
		RemoteAddr: "198.51.100.77:54321",
		RemoteIP:   "198.51.100.77",
		LocalAddr:  "10.0.0.1:22",
		StartTime:  time.Now().UTC().Add(-time.Minute),
		EndTime:    time.Now().UTC(),
	}); err != nil {
		t.Fatalf("IngestSession() error = %v", err)
	}

	type ntfyRec struct {
		title string
		click string
		prio  string
		body  string
	}
	var mu sync.Mutex
	var alerts []ntfyRec

	notifier, err := notify.New(notify.DefaultTopic, "", 16)
	if err != nil {
		t.Fatalf("notify.New() error = %v", err)
	}
	notifier.SetHTTPClient(&http.Client{
		Transport: canaryRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, readErr := io.ReadAll(r.Body)
			if readErr != nil {
				return nil, readErr
			}
			mu.Lock()
			alerts = append(alerts, ntfyRec{
				title: r.Header.Get("Title"),
				click: r.Header.Get("Click"),
				prio:  r.Header.Get("Priority"),
				body:  string(raw),
			})
			mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		}),
	})
	notifier.Start(ctx)

	const secret = "test-canary-secret-0123456789abcdef"
	srv, err := New(Config{
		Store:               st,
		Notifier:            notifier,
		CanaryWebhookSecret: secret,
		PublicURL:           "https://bots.atomdrift.org",
		SiteTitle:           "bots.atomdrift.org",
	})
	if err != nil {
		t.Fatalf("web.New() error = %v", err)
	}
	h := srv.Handler()

	// 1. Wrong secret -> 401; GET -> 405.
	reqBad := httptest.NewRequest(http.MethodPost, canaryWebhookPrefix+"wrong-secret", strings.NewReader(`{}`))
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("wrong secret status = %d, want 401", recBad.Code)
	}

	reqGet := httptest.NewRequest(http.MethodGet, canaryWebhookPrefix+secret, http.NoBody)
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET webhook status = %d, want 405", recGet.Code)
	}

	// 2. Validation probes (both bare /<secret> and /<secret>/<purpose>) -> 200 OK, zero stored rows, zero ntfy alerts.
	probes := []struct {
		path string
		body string
	}{
		{canaryWebhookPrefix + secret, `{"Description":"Fake Location","Timestamp":"2026-02-02 14:10:14 (UTC)","CanaryName":"DummyDevice"}`},
		{canaryWebhookPrefix + secret + "/webbug", `{"text":"Congratulations! The newly saved webhook works"}`},
		{canaryWebhookPrefix + secret + "/kubectl", `{"channel":"DNS","token":"example-canary-token-id","memo":"Test Webhook Payload"}`},
	}
	for _, probe := range probes {
		req := httptest.NewRequest(http.MethodPost, probe.path, strings.NewReader(probe.body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("probe %s status = %d, want 200 (body=%q)", probe.path, rec.Code, rec.Body.String())
		}
	}
	if n, err := st.CountCanaryHits(ctx); err != nil || n != 0 {
		t.Fatalf("CountCanaryHits after probes = %d, err=%v; want 0", n, err)
	}

	// 3. Real Canarytoken trip -> 200 OK, stored without manage_url, fires ntfy alert, visible on /canaries.
	realPayload := `{
		"channel": "HTTP",
		"token_type": "aws_keys",
		"token": "0c4zezwc20e4i6helz999999",
		"time": "2026-12-05 12:34:56 (UTC)",
		"memo": "confusshion:fedora:aws-creds",
		"manage_url": "https://canarytokens.org/manage?token=0c4zezwc20e4i6helz999999&auth=SUPERSECRET999",
		"src_ip": "198.51.100.77",
		"additional_data": {
			"useragent": "aws-cli/2.15.0 Python/3.11",
			"manage_url": "https://canarytokens.org/manage?auth=NESTEDSECRET",
			"geo_info": {
				"city": "Frankfurt",
				"region": "Hesse",
				"country": "DE",
				"org": "AS24940 Hetzner Online GmbH"
			}
		}
	}`
	reqReal := httptest.NewRequest(http.MethodPost, canaryWebhookPrefix+secret+"/aws", strings.NewReader(realPayload))
	recReal := httptest.NewRecorder()
	h.ServeHTTP(recReal, reqReal)
	if recReal.Code != http.StatusOK {
		t.Fatalf("real trip status = %d, want 200 (body=%q)", recReal.Code, recReal.Body.String())
	}

	notifier.Close()

	// Verify ntfy alert fired ONLY for the real trip and contains no secret manage_url.
	mu.Lock()
	defer mu.Unlock()
	if len(alerts) != 1 {
		t.Fatalf("got %d ntfy alerts, want 1: %+v", len(alerts), alerts)
	}
	al := alerts[0]
	if al.prio != "high" || al.click != "https://bots.atomdrift.org/canaries" {
		t.Errorf("alert headers = %+v", al)
	}
	if !strings.Contains(al.title, "confusshion:fedora:aws-creds") {
		t.Errorf("alert title = %q", al.title)
	}
	if !strings.Contains(al.body, "198.51.100.77") || !strings.Contains(al.body, "Frankfurt, Hesse, DE") {
		t.Errorf("alert body = %q", al.body)
	}
	if strings.Contains(al.body, "SUPERSECRET999") || strings.Contains(al.body, "NESTEDSECRET") {
		t.Errorf("alert body leaked manage_url secret: %q", al.body)
	}

	// Verify /canaries HTML page shows the hit, links to /ip/198.51.100.77, and strips manage_url.
	reqPage := httptest.NewRequest(http.MethodGet, "/canaries", http.NoBody)
	recPage := httptest.NewRecorder()
	h.ServeHTTP(recPage, reqPage)
	if recPage.Code != http.StatusOK {
		t.Fatalf("GET /canaries status = %d, want 200", recPage.Code)
	}
	pageHTML := recPage.Body.String()
	for _, want := range []string{
		"confusshion:fedora:aws-creds",
		"aws_keys",
		`/ip/198.51.100.77`,
		"seen in honeypot",
		"Frankfurt, Hesse, DE",
		"aws-cli/2.15.0",
	} {
		if !strings.Contains(pageHTML, want) {
			t.Errorf("/canaries HTML missing %q", want)
		}
	}
	if strings.Contains(pageHTML, "SUPERSECRET999") || strings.Contains(pageHTML, "NESTEDSECRET") {
		t.Errorf("/canaries HTML leaked manage_url secret")
	}
}

func TestCanaryWebhookDisabledWhenUnconfigured(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("store.Close() error = %v", closeErr)
		}
	})

	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatalf("web.New() error = %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, canaryWebhookPrefix+"anything", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled webhook status = %d, want 404", rec.Code)
	}
}
