package freebsdamd64

import (
	"strings"
	"testing"
)

func TestWebApps(t *testing.T) {
	e := newTestEnv(t)
	tests := []struct {
		cmd  string
		want []string
	}{
		{"ps auxww", []string{"node: next-server (v15.2.2) (node)", "kestra server standalone", "/usr/local/sbin/httpd -DNOHTTPACCEPT", "metabase.jar"}},
		{"top", []string{" httpd", " node", "kestra"}},
		{"sockstat -4l", []string{"custport node       934", "tcp46  *:3000", "*:8000", "*:8080", "*:8081", "tcp4   *:80 "}},
		{"netstat -an", []string{"tcp46      0      0 *.3000", "*.8081", "tcp4       0      0 *.443"}},
		{"pgrep -l httpd", []string{"902"}},
		{"service -e", []string{"/usr/local/etc/rc.d/apache24", "/usr/local/etc/rc.d/custportal", "/usr/local/etc/rc.d/kestra"}},
		{"service kestra status", []string{"kestra is running as pid 948."}},
		{"fetch -q -o - http://localhost:3000/", []string{"<title>Customer Portal</title>"}},
		{"curl -s http://127.0.0.1:8080/api/v1/configs", []string{`"edition":"OSS"`}},
		{"curl -s http://beastie-01:8000/cgi-bin/mt/mt-wizard.cgi", []string{"Welcome to Movable Type"}},
		{"curl -s http://localhost:8000/missing", []string{"Apache/2.4.65 (FreeBSD) Server at localhost Port 8000"}},
		{"node -v", []string{"v22.20.0"}},
		{"/usr/local/openjdk21/bin/java -version", []string{"build 21.0.8+9-1"}},
		{"java -version", []string{"17.0.13"}},
		{"/usr/local/kestra/kestra --version", []string{"1.3.18"}},
		{"/usr/local/sbin/httpd -v", []string{"Server version: Apache/2.4.65 (FreeBSD)"}},
		{"grep -E '^(www|kestra|custportal):' /etc/passwd", []string{"www:*:80:80:", "kestra:*:879:879:", "custportal:*:878:878:"}},
		{"grep -E 'apache24|custportal|kestra' /etc/rc.conf", []string{`apache24_enable="YES"`, `custportal_enable="YES"`, `kestra_enable="YES"`}},
		{"cat /usr/local/etc/apache24/Includes/mt.conf", []string{"Listen 8000", "ScriptAlias /cgi-bin/mt/"}},
	}
	for _, tt := range tests {
		out, errOut, code := runShell(t, e, "root", tt.cmd)
		for _, w := range tt.want {
			if !strings.Contains(out+errOut, w) {
				t.Errorf("%q (exit %d) missing %q:\n%s%s", tt.cmd, code, w, out, errOut)
			}
		}
	}

	// A request from inside the persona is answered but runs nothing.
	out, _, code := runShell(t, e, "root",
		"fetch -q -o - 'http://localhost:8000/cgi-bin/mt/mt-wizard.cgi?sendmail_path=/usr/sbin/sendmail;touch%20/tmp/mt-local' >/dev/null; ls /tmp/mt-local")
	if code == 0 {
		t.Errorf("a local wizard request ran its command: %q", out)
	}
	if out, _, code := runShell(t, e, "root", "curl -s http://localhost:9999/"); code == 0 {
		t.Errorf("curl to an unused port succeeded: %q", out)
	}
}

func TestRedis(t *testing.T) {
	e := newTestEnv(t)
	for cmd, want := range map[string]string{
		"ps auxww":                "redis-server: /usr/local/bin/redis-server *:6379 (redis-server)",
		"sockstat -l":             "redis    redis-serv 896",
		"netstat -an":             "tcp4       0      0 *.6379",
		"service -e":              "/usr/local/etc/rc.d/redis",
		"grep redis /etc/rc.conf": `redis_enable="YES"`,
		"ls -ld /var/db/redis":    "redis    redis",
	} {
		if out, errOut, code := runShell(t, e, "root", cmd); !strings.Contains(out, want) {
			t.Errorf("%q (exit %d) missing %q:\n%s%s", cmd, code, want, out, errOut)
		}
	}
}
