package solaris11

import (
	"strings"
	"testing"
)

func TestWebApps(t *testing.T) {
	e, err := New(syntheticNodes(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	run := func(cmd string, args ...string) string {
		t.Helper()
		out, errOut, _ := runSolarisCmd(t, e, "root", "root", cmd, args...)
		return out + errOut
	}

	ps := run("/usr/bin/ps", "-ef")
	for _, want := range []string{"webservd", "/usr/apache2/2.4/bin/httpd -k start", "metabase", "metabase.jar"} {
		if !strings.Contains(ps, want) {
			t.Errorf("ps -ef missing %q:\n%s", want, ps)
		}
	}
	netstat := run("/usr/bin/netstat", "-an")
	for _, want := range []string{"*.80 ", "*.443 ", "*.8000 ", "*.22 "} {
		if !strings.Contains(netstat, want) {
			t.Errorf("netstat -an missing %q:\n%s", want, netstat)
		}
	}
	if svcs := run("/usr/bin/svcs"); !strings.Contains(svcs, "svc:/network/http:apache24") {
		t.Errorf("svcs missing apache24:\n%s", svcs)
	}
	if v := run("/usr/apache2/2.4/bin/httpd", "-v"); !strings.Contains(v, "Server version: Apache/2.4.10 (Unix)") {
		t.Errorf("httpd -v = %q", v)
	}
	if u, ok := e.LookupPersonaUser("webservd"); !ok || u.UID != 80 {
		t.Errorf("webservd = %+v, %v", u, ok)
	}

	if page := run("/usr/bin/curl", "-s", "http://localhost:8000/cgi-bin/mt/mt-wizard.cgi"); !strings.Contains(page, "Welcome to Movable Type") {
		t.Errorf("curl wizard = %.300q", page)
	}
	// A request from inside the persona is answered but runs nothing.
	page := run("/usr/bin/curl", "-s", "http://127.0.0.1:8000/cgi-bin/mt/mt-wizard.cgi?sendmail_path=%2Fusr%2Flib%2Fsendmail%3Becho%20mt-42")
	if !strings.Contains(page, "Mail Configuration") || !strings.HasPrefix(page, "<!DOCTYPE html>") {
		t.Errorf("local injection = %.300q", page)
	}
	if page := run("/usr/bin/curl", "-s", "http://localhost/api/health"); !strings.Contains(page, `"status":"ok"`) {
		t.Errorf("curl metabase = %q", page)
	}
	if page := run("/usr/bin/curl", "-s", "http://localhost:3000/"); strings.Contains(page, "Next.js") {
		t.Errorf("port 3000 answered on Solaris: %q", page)
	}
}
