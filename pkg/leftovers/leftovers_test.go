package leftovers

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestRespondConcatenatedLiterals(t *testing.T) {
	for _, tt := range []struct {
		name, body, want string
	}{
		{"split marker", `<?php echo "first"."second"; ?>`, "firstsecond"},
		{"mixed quotes", `<?php print('first' . "second" . 'it\'s'); echo '!'; ?>`, "firstsecondit's!"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, evalStdin, strings.NewReader(tt.body))
			resp, ok := Respond(r, []byte(tt.body), "www", nil)
			if !ok || resp.Status != http.StatusOK || string(resp.Body) != tt.want {
				t.Fatalf("handled=%t status=%d body=%q, want 200 with %q", ok, resp.Status, resp.Body, tt.want)
			}
		})
	}
}

func TestRespond(t *testing.T) {
	var ran []string
	run := func(method, user, cmd string) (string, string) {
		ran = append(ran, method+" "+user+" "+cmd)
		return "[out]", ""
	}
	const eval = "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"
	const rec = "phpunit-eval-stdin www "
	for _, tt := range []struct {
		method, path, body, want string
		ran                      []string
	}{
		{http.MethodGet, eval, "", "", nil},
		{http.MethodGet, eval, `<?php echo(md5("Hello PHPUnit"));`, "6a9f35012f4290369bcf45fd7ccf29cf", []string{rec}},
		{http.MethodGet, eval, `<?php system('id');`, "[out]", []string{rec + "id"}},
		{http.MethodPost, "/lib" + eval, `<?php echo(md5("Hello PHPUnit"));`, "6a9f35012f4290369bcf45fd7ccf29cf", []string{rec}},
		{http.MethodPost, eval, `<?php system('id');`, "[out]", []string{rec + "id"}},
		{http.MethodPost, eval, `<?php proc_open('/bin/sh -i', [], $p);`, "", []string{rec + "/bin/sh -i"}},
		{http.MethodPost, eval, `<?php shell_exec(base64_decode("dG91Y2ggL3RtcC94"));`, "", []string{rec + "touch /tmp/x"}},
		{http.MethodPost, eval, "<?php echo `uname -a`;", "[out]", []string{rec + "uname -a"}},
		{http.MethodPost, eval, `<?php eval(base64_decode('ZWNobyAiaGkiOw=='));`, "hi", []string{rec}},
		{http.MethodGet, "/wp-login.php", "", `name="pwd"`, nil},
		{http.MethodPost, "/wp-login.php", "log=<admin>&pwd=x", "&lt;admin&gt;", []string{"wordpress-login <admin> "}},
		{http.MethodPost, "/hello.world?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input", `<?php shell_exec(base64_decode("dG91Y2ggL3RtcC94")); echo(md5("Hello CVE-2024-4577")); ?>`, "d5c6a2deb8ac3d4e74d79d582b9f3898", []string{"php-cgi-inject www touch /tmp/x"}},
		{http.MethodPost, "/index.php?%25ADd+allow_url_include%3D1+%25ADd+auto_prepend_file%3Dphp://input", `<?php echo(md5("Hello CVE-2024-4577")); ?>`, "d5c6a2deb8ac3d4e74d79d582b9f3898", []string{"php-cgi-inject www "}},
		{http.MethodPost, "/index.php?-d+allow_url_include%3don+-d+auto_prepend_file%3dphp%3a//input", `<?php system('id'); ?>`, "[out]", []string{"php-cgi-inject www id"}},
	} {
		ran = nil
		r := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
		w, ok := Respond(r, []byte(tt.body), "www", run)
		if !ok || w.Status != http.StatusOK || !strings.Contains(string(w.Body), tt.want) || !slices.Equal(ran, tt.ran) {
			t.Errorf("%s %s %q = %v %.200q, ran %q", tt.method, tt.path, tt.body, ok, w.Body, ran)
		}
	}
	for _, miss := range []struct{ method, target, body string }{
		{http.MethodGet, "/.env", ""},
		{http.MethodPost, "/index.php?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input", "not php"},
		{http.MethodPost, "/index.php?foo=bar", `<?php system('id'); ?>`},
	} {
		if _, ok := Respond(httptest.NewRequest(miss.method, miss.target, strings.NewReader(miss.body)), []byte(miss.body), "www", run); ok {
			t.Errorf("unexpectedly answered %s %s", miss.method, miss.target)
		}
	}
}
