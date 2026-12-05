package luci

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestRespond(t *testing.T) {
	var ran []string
	run := func(method, user, _ string) (string, string) {
		ran = append(ran, method+" "+user)
		return "", ""
	}
	for _, tt := range []struct {
		method, path, body, want string
		status                   int
		ran                      []string
	}{
		{http.MethodGet, "/", "", "cgi-bin/luci/", http.StatusOK, nil},
		{http.MethodGet, "/cgi-bin/luci", "", "Authorization Required", http.StatusForbidden, nil},
		{http.MethodPost, "/cgi-bin/luci/", "luci_username=admin&luci_password=x", "Invalid username", http.StatusForbidden, []string{"luci-login admin"}},
		{http.MethodGet, "/.env", "", "Not Found", http.StatusNotFound, nil},
	} {
		ran = nil
		r := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
		w := App{Hostname: "OpenWrt"}.Respond(r, []byte(tt.body), run)
		if w.Status != tt.status || !strings.Contains(string(w.Body), tt.want) || !slices.Equal(ran, tt.ran) {
			t.Errorf("%s %s = %d %.200q, ran %q", tt.method, tt.path, w.Status, w.Body, ran)
		}
	}
}
