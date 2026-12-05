package movabletype

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// TestXMLRPC checks the CVE-2021-20837 request shape: a Perl expression with
// a shell command, base64-encoded, as the handler name.
func TestXMLRPC(t *testing.T) {
	a := testApp()
	var ran []string
	run := func(_, _, cmd string) (string, string) {
		ran = append(ran, cmd)
		return "secret-output", ""
	}
	call := func(method, expr string) string {
		return `<?xml version="1.0" encoding="UTF-8"?><methodCall><methodName>` + method + `</methodName><params><param><value><base64>` +
			base64.StdEncoding.EncodeToString([]byte(expr)) + `</base64></value></param></params></methodCall>`
	}
	for _, tt := range []struct {
		method, body, want string
		status             int
		ran                []string
	}{
		{http.MethodGet, "", "Length Required", http.StatusLengthRequired, nil},
		{http.MethodPost, call("mt.handler_to_coderef", "`id; uname -a`"), "<methodResponse><params>", http.StatusOK, []string{"id; uname -a"}},
		{http.MethodPost, call("mt.handler_to_coderef", `system("touch /tmp/x")`), "<params>", http.StatusOK, []string{"touch /tmp/x"}},
		{http.MethodPost, call("mt.handler_to_coderef", "1+1"), "<params>", http.StatusOK, []string{""}},
		{http.MethodPost, call("blogger.getUsersBlogs", "`id`"), "Failed to locate method", http.StatusOK, nil},
		{http.MethodPost, "<nonsense", "<fault>", http.StatusOK, nil},
	} {
		ran = nil
		r := httptest.NewRequest(tt.method, "/cgi-bin/mt/mt-xmlrpc.cgi", strings.NewReader(tt.body))
		w := a.Respond(r, []byte(tt.body), run)
		if w.Status != tt.status || !strings.Contains(string(w.Body), tt.want) || strings.Contains(string(w.Body), "secret") || !slices.Equal(ran, tt.ran) {
			t.Errorf("%s %.80s = %d %s, ran %q", tt.method, tt.body, w.Status, w.Body, ran)
		}
	}
}
