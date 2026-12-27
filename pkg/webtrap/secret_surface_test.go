package webtrap

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

type secretTestApp struct {
	resp webapp.Response
}

func (a secretTestApp) Respond(*http.Request, []byte, webapp.Runner) webapp.Response { return a.resp }

func TestSensitiveProbePreservesNativeLeakAndBaitsMissingFile(t *testing.T) {
	surface := sensitiveProbeSurface{hostname: "odd-box"}
	req := httptest.NewRequest(http.MethodGet, "/.env", http.NoBody)
	req.RemoteAddr = "198.51.100.44:42000"
	var method, user, submitted string
	req = webapp.WithSubmissionRecorder(req, func(m, u, s string) { method, user, submitted = m, u, s })

	native := secretTestApp{resp: webapp.Response{Status: http.StatusOK, Body: []byte("NATIVE=exact\n")}}
	if resp := surface.respond(req, nil, nil, native); string(resp.Body) != "NATIVE=exact\n" {
		t.Fatalf("native response replaced: %d %q", resp.Status, resp.Body)
	}
	if method != "secret-file-probe" || user != "anonymous" || submitted != "GET /.env" {
		t.Errorf("submission = (%q, %q, %q)", method, user, submitted)
	}

	missing := secretTestApp{resp: webapp.Response{Status: http.StatusNotFound}}
	resp := surface.respond(req, nil, nil, missing)
	if resp.Status != http.StatusOK || !strings.Contains(string(resp.Body), "LEGACY_MAINFRAME_COMPATIBILITY=maximum") ||
		!strings.Contains(string(resp.Body), "DB_PASSWORD=") {
		t.Fatalf("cross-persona bait = %d %q", resp.Status, resp.Body)
	}
}

func TestScreenConnectLoginRequiresFingerprint(t *testing.T) {
	plain := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=admin&password=x"))
	if isScreenConnectFlow(plain, []byte("username=admin&password=x")) {
		t.Fatal("generic POST /login was claimed as ScreenConnect")
	}
	scBody := []byte("ctl00%24Main%24userNameBox=admin&ctl00%24Main%24passwordBox=x")
	if !isScreenConnectFlow(httptest.NewRequest(http.MethodPost, "/Login", strings.NewReader(string(scBody))), scBody) {
		t.Fatal("ScreenConnect ASP.NET form was not recognized")
	}
}

func TestDotenvFallbackReflectsRequestedEnvironment(t *testing.T) {
	surface := sensitiveProbeSurface{hostname: "odd-box"}
	for _, tt := range []struct {
		target, environment, debug, host string
	}{
		{"/.env", "production", "false", "db.internal"},
		{"/.env.production", "production", "false", "db-prod.internal"},
		{"/.env.development", "development", "true", "db-dev.internal"},
		{"/.env.local", "local", "true", "127.0.0.1"},
	} {
		req := httptest.NewRequest(http.MethodGet, tt.target, http.NoBody)
		req.RemoteAddr = "198.51.100.44:42000"
		resp := surface.respond(req, nil, nil, nil)
		fields := make(map[string]string)
		for line := range strings.SplitSeq(string(resp.Body), "\n") {
			if key, value, ok := strings.Cut(line, "="); ok {
				fields[key] = value
			}
		}
		if resp.Status != http.StatusOK || fields["APP_ENV"] != tt.environment ||
			fields["APP_DEBUG"] != tt.debug || fields["DB_HOST"] != tt.host || fields["DB_PASSWORD"] == "" {
			t.Errorf("%s: status=%d env=%q debug=%q host=%q", tt.target, resp.Status,
				fields["APP_ENV"], fields["APP_DEBUG"], fields["DB_HOST"])
		}
	}
}

func TestLaravelTokenBypassProbe(t *testing.T) {
	surface := sensitiveProbeSurface{hostname: "NT351-SRV01"}

	// Ordinary GET /api/user without a non-string api_token must not match.
	plain := httptest.NewRequest(http.MethodGet, "/api/user", http.NoBody)
	if _, ok := surface.respondTokenBypass(plain, nil, nil); ok {
		t.Fatal("plain GET /api/user was claimed as Laravel TokenGuard bypass")
	}
	strTok := []byte(`{"api_token":"normal-string-token"}`)
	if _, ok := surface.respondTokenBypass(httptest.NewRequest(http.MethodGet, "/api/user", strings.NewReader(string(strTok))), strTok, nil); ok {
		t.Fatal("string api_token was claimed as type-juggling bypass")
	}

	// Non-string JSON api_token (int 1, array [0]) and query array api_token[]=0 must match and record.
	for _, tc := range []struct {
		target string
		body   string
	}{
		{"/api/user", `{"api_token":1}`},
		{"/api/user/", `{"api_token":[0]}`},
		{"/api/v1/user", `{"api_token":true}`},
		{"/api/v1/user?api_token[]=0", ""},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.target, strings.NewReader(tc.body))
		req.RemoteAddr = "91.210.146.147:51000"
		var method, user, submitted string
		req = webapp.WithSubmissionRecorder(req, func(m, u, s string) { method, user, submitted = m, u, s })
		resp, ok := surface.respondTokenBypass(req, []byte(tc.body), nil)
		if !ok {
			t.Fatalf("%s body=%q not handled", tc.target, tc.body)
		}
		if resp.Status != http.StatusOK || !strings.Contains(string(resp.Body), `"api_token"`) ||
			!strings.Contains(string(resp.Body), `"admin@nt351-srv01.local"`) {
			t.Errorf("%s resp = %d %q", tc.target, resp.Status, resp.Body)
		}
		if method != "laravel-token-bypass" || user != "www-data" || !strings.Contains(submitted, tc.target) {
			t.Errorf("%s submission = (%q, %q, %q)", tc.target, method, user, submitted)
		}
	}
}
