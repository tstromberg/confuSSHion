package openwebui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func TestSignupThenSignin(t *testing.T) {
	a := New()
	var submissions []string
	do := func(target, body string) webapp.Response {
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		req.RemoteAddr = "198.51.100.9:4000"
		req = webapp.WithSubmissionRecorder(req, func(method, _, submitted string) {
			submissions = append(submissions, method+"|"+submitted)
		})
		return a.Respond(req, []byte(body), nil)
	}

	body := `{"name":"admin","email":"a700777@x.io","password":"Pwn3d!2026x"}`
	if resp := do(signupPath, body); resp.Status != http.StatusOK || !strings.Contains(string(resp.Body), `"role":"admin"`) {
		t.Fatalf("signup = %d %q", resp.Status, resp.Body)
	}
	if resp := do(signinPath, body); resp.Status != http.StatusOK || !strings.Contains(string(resp.Body), `"token"`) {
		t.Fatalf("signin = %d %q", resp.Status, resp.Body)
	}
	if len(submissions) != 2 || !strings.Contains(submissions[0], "openwebui-signup|signup a700777@x.io") ||
		!strings.Contains(submissions[1], "openwebui-signin|signin a700777@x.io") {
		t.Errorf("submissions = %q", submissions)
	}
}

func TestSigninRejectsAnotherVisitorsAccount(t *testing.T) {
	a := New()
	body := `{"email":"admin@example.test","password":"secret"}`
	signup := httptest.NewRequest(http.MethodPost, signupPath, strings.NewReader(body))
	signup.RemoteAddr = "198.51.100.9:4000"
	a.Respond(signup, []byte(body), nil)

	signin := httptest.NewRequest(http.MethodPost, signinPath, strings.NewReader(body))
	signin.RemoteAddr = "198.51.100.10:4000"
	if resp := a.Respond(signin, []byte(body), nil); resp.Status != http.StatusBadRequest {
		t.Fatalf("cross-visitor signin = %d %q", resp.Status, resp.Body)
	}
}
