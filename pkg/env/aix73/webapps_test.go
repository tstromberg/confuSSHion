package aix73

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestWebApps(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}
	run := func(cmd string) (string, int) {
		t.Helper()
		var out bytes.Buffer
		sh := shell.New(fsys, 1200, "/", e.InitialEnv("root"))
		sh.Cmds = e.Commands()
		sh.Stdout, sh.Stderr = &out, &out
		code := sh.RunCommand(t.Context(), cmd)
		return out.String(), code
	}

	tests := []struct {
		cmd  string
		want []string
	}{
		{"ps -ef", []string{"metabase.jar", "next-server (v15.5.6)", "kestra server standalone", "/opt/freeware/sbin/httpd -k start"}},
		{"ps aux", []string{"portal", "kestra", "apache"}},
		{"netstat -an", []string{"*.443 ", "*.3000 ", "*.8000 ", "*.8080 ", "*.8081 "}},
		{"topas", []string{"node", "httpd", "java"}},
		{"cat /etc/inittab", []string{"metabase:2:once:", "portal:2:once:", "kestra:2:once:", "httpd:2:once:"}},
		{"lslpp -l", []string{"Java21_64.jre"}},
		{"grep -E '^(apache|portal|kestra):' /etc/passwd", []string{"portal:!:210:210:", "kestra:!:211:211:", "apache:!:212:212:"}},
		{"node -v", []string{"v20.18.1"}},
		{"/usr/java21_64/bin/java -version", []string{"IBM Semeru Runtime Open Edition 21.0.8.0", "Eclipse OpenJ9 VM"}},
		{"java -version", []string{"11.0.24"}},
		{"/opt/kestra/kestra --version", []string{"1.3.18"}},
		{"/opt/freeware/sbin/httpd -v", []string{"Server version: Apache/2.4.64 (Unix)"}},
		{"curl -s http://localhost:3000/", []string{"<title>Claims Self-Service Portal</title>"}},
		{"curl -s http://127.0.0.1:8080/api/v1/configs", []string{`"edition":"OSS"`}},
		{"curl -s http://localhost:8000/cgi-bin/mt/mt-wizard.cgi", []string{"Welcome to Movable Type"}},
		{"curl -s http://localhost:8000/nope", []string{"Apache/2.4.64 (Unix) Server at localhost Port 8000"}},
	}
	for _, tt := range tests {
		out, code := run(tt.cmd)
		for _, want := range tt.want {
			if !strings.Contains(out, want) {
				t.Errorf("%q: exit %d, output lacks %q:\n%s", tt.cmd, code, want, out)
			}
		}
	}

	// A request from inside the persona is answered but runs nothing.
	out, _ := run("curl -s 'http://localhost:8000/cgi-bin/mt/mt-wizard.cgi?sendmail_path=/usr/sbin/sendmail%3Btouch%20/tmp/mt-local%3B'")
	if !strings.Contains(out, "Mail Configuration") {
		t.Errorf("wizard submission output = %q", out)
	}
	if _, code := run("test -e /tmp/mt-local"); code == 0 {
		t.Error("a local request ran its command")
	}
}
