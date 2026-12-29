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

func TestSensitiveProbePreservesMissingResponseOutsideCanaryPaths(t *testing.T) {
	surface := sensitiveProbeSurface{hostname: "odd-box"}
	native := secretTestApp{resp: webapp.Response{
		Status: http.StatusNotFound,
		Header: http.Header{"Content-Type": {"text/html"}},
		Body:   []byte("<h1>File not found</h1>"),
	}}
	for _, tt := range []struct{ method, target string }{
		{http.MethodGet, "/portal/.env?format=text"},
		{http.MethodHead, "/portal/.env"},
		{http.MethodGet, "/.env.backup"},
		{http.MethodGet, "/.env/"},
		{http.MethodGet, "/.ENV"},
		{http.MethodGet, "/legacy/.git/config"},
		{http.MethodGet, "/legacy/credentials.json"},
		{http.MethodGet, "/appsettings.Unknown.json"},
	} {
		t.Run(tt.method+" "+tt.target, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.target, http.NoBody)
			if !surface.handles(req) {
				t.Fatal("request was not recognized for recording")
			}
			var submissions int
			req = webapp.WithSubmissionRecorder(req, func(method, user, evidence string) {
				submissions++
				if method != "secret-file-probe" || user != "anonymous" || evidence != tt.method+" "+tt.target {
					t.Errorf("submission = (%q, %q, %q)", method, user, evidence)
				}
			})
			resp := surface.respond(req, nil, nil, native)
			if resp.Status != native.resp.Status || resp.Header.Get("Content-Type") != native.resp.Header.Get("Content-Type") ||
				string(resp.Body) != string(native.resp.Body) {
				t.Errorf("native 404 changed, got status %d and content type %q", resp.Status, resp.Header.Get("Content-Type"))
			}
			if submissions != 1 {
				t.Errorf("recorded %d submissions, want 1", submissions)
			}
			if resp := surface.respond(req, nil, nil, nil); resp.Status != http.StatusNotFound {
				t.Errorf("response without a native app = %d, want 404", resp.Status)
			}
		})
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

func TestGitCanaryFormatsAndConsistency(t *testing.T) {
	surface := sensitiveProbeSurface{hostname: "sun-01"}

	cfgReq := httptest.NewRequest(http.MethodGet, "/.git/config", http.NoBody)
	cfgReq.RemoteAddr = "198.51.100.44:42000"
	cfgResp := surface.respond(cfgReq, nil, nil, nil)
	if cfgResp.Status != http.StatusOK || !strings.Contains(string(cfgResp.Body), "[core]") || !strings.Contains(string(cfgResp.Body), "sun-01.git") {
		t.Fatalf("/.git/config = %d %q", cfgResp.Status, cfgResp.Body)
	}

	headReq := httptest.NewRequest(http.MethodGet, "/.git/HEAD", http.NoBody)
	if !surface.handles(headReq) {
		t.Fatal("/.git/HEAD not handled")
	}
	headResp := surface.respond(headReq, nil, nil, nil)
	if headResp.Status != http.StatusOK || string(headResp.Body) != "ref: refs/heads/main\n" {
		t.Fatalf("/.git/HEAD = %d %q", headResp.Status, headResp.Body)
	}

	credReq := httptest.NewRequest(http.MethodGet, "/.git-credentials", http.NoBody)
	credReq.RemoteAddr = "198.51.100.44:42000"
	credResp := surface.respond(credReq, nil, nil, nil)
	if credResp.Status != http.StatusOK || strings.Contains(string(credResp.Body), "[core]") ||
		!strings.HasPrefix(string(credResp.Body), "https://deploy:") || !strings.HasSuffix(string(credResp.Body), "@git.internal\n") {
		t.Fatalf("/.git-credentials = %d %q", credResp.Status, credResp.Body)
	}
}
