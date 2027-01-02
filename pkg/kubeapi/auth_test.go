package kubeapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestBadCredentials checks that a made-up token is refused, and that a made-up
// password, which the API server does not take, leaves the client anonymous.
func TestBadCredentials(t *testing.T) {
	a := testApp(t, 1)
	get := func(set func(*http.Request)) (int, string) {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/namespaces", http.NoBody)
		set(r)
		resp := a.Respond(r, nil, idle)
		return resp.Status, string(resp.Body)
	}
	if code, body := get(func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }); code != http.StatusUnauthorized ||
		!strings.Contains(body, `"message":"Unauthorized"`) {
		t.Errorf("bearer token: %d %s", code, body)
	}
	if code, body := get(func(r *http.Request) { r.SetBasicAuth("a", "b") }); code != http.StatusOK || !strings.Contains(body, "NamespaceList") {
		t.Errorf("password: %d %s", code, body)
	}
}
