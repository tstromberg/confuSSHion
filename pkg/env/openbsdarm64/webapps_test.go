package openbsdarm64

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
		{"ps aux", []string{"metabase.jar", "node: next-server (v15.2.2) (node)", "kestra server standalone", "/usr/local/sbin/httpd2"}},
		{"netstat -an", []string{"*.443 ", "*.3000 ", "*.8000 ", "*.8080 ", "*.8081 "}},
		{"top", []string{"node", "httpd2", "java"}},
		{"pgrep -l httpd2", []string{"httpd2"}},
		{"rcctl ls on", []string{"apache2", "kestra", "portal"}},
		{"pkg_info", []string{"apache-httpd-2.4.65", "jdk-21", "node-22"}},
		{"grep -E '^(www|portal|kestra):' /etc/master.passwd", []string{"www:*:67:67:", "portal:*:1005:1005:", "kestra:*:1006:1006:"}},
		{"cat /etc/rc.conf.local", []string{"pkg_scripts=metabase geoserver portal kestra apache2"}},
		{"node -v", []string{"v22.19.0"}},
		{"/usr/local/jdk-21/bin/java -version 2>&1", []string{`openjdk version "21.0.8"`}},
		{"/usr/local/kestra/kestra --version", []string{"1.3.18"}},
		{"/usr/local/sbin/httpd2 -v", []string{"Server version: Apache/2.4.65 (Unix)"}},
		{"curl -s http://localhost:3000/", []string{"<title>Edge Device Portal</title>"}},
		{"curl -s http://127.0.0.1:8080/api/v1/configs", []string{`"edition":"OSS"`}},
		{"curl -s http://localhost:8000/cgi-bin/mt/mt-wizard.cgi", []string{"Welcome to Movable Type"}},
		{"curl -s http://localhost:8000/nope", []string{"Apache/2.4.65 (Unix) Server at localhost Port 8000"}},
	}
	for _, tt := range tests {
		out, stderr, code := runShell(t, e, "root", tt.cmd)
		for _, want := range tt.want {
			if !strings.Contains(out, want) {
				t.Errorf("%q: exit %d, output lacks %q:\n%s%s", tt.cmd, code, want, out, stderr)
			}
		}
	}

	// A request from inside the persona is answered but runs nothing.
	out, _, _ := runShell(t, e, "root",
		"curl -s 'http://localhost:8000/cgi-bin/mt/mt-wizard.cgi?sendmail_path=/usr/sbin/sendmail%3Btouch%20/tmp/mt-local%3B'; ls /tmp/mt-local")
	if !strings.Contains(out, "Mail Configuration") {
		t.Errorf("wizard submission output = %q", out)
	}
	if _, _, code := runShell(t, e, "root", "test -e /tmp/mt-local"); code == 0 {
		t.Error("a local request ran its command")
	}
}

func TestRedis(t *testing.T) {
	e := newTestEnv(t)
	for cmd, want := range map[string]string{
		"ps auxww":                "redis-server: /usr/local/sbin/redis-server *:6379 (redis-server)",
		"netstat -an":             "tcp6         0      0  *.6379 ",
		"rcctl ls on":             "redis",
		"cat /etc/rc.conf.local":  "redis_flags=/etc/redis/redis.conf --protected-mode no",
		"grep _redis /etc/passwd": "_redis:*:686:686:",
		"ls -ld /var/redis":       "_redis   _redis",
	} {
		if out, errOut, code := runShell(t, e, "root", cmd); !strings.Contains(out, want) {
			t.Errorf("%q (exit %d) missing %q:\n%s%s", cmd, code, want, out, errOut)
		}
	}
}
