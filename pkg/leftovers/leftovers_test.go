package leftovers

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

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
	} {
		ran = nil
		r := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
		w, ok := Respond(r, []byte(tt.body), "www", run)
		if !ok || w.Status != http.StatusOK || !strings.Contains(string(w.Body), tt.want) || !slices.Equal(ran, tt.ran) {
			t.Errorf("%s %s %q = %v %.200q, ran %q", tt.method, tt.path, tt.body, ok, w.Body, ran)
		}
	}
	if _, ok := Respond(httptest.NewRequest(http.MethodGet, "/.env", http.NoBody), nil, "www", run); ok {
		t.Error("answered /.env")
	}
}
