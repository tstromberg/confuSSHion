package netbsdvax

import (
	"bytes"
	"context"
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
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	run := func(cmd string) string {
		t.Helper()
		var out bytes.Buffer
		sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
		sh.Cmds = e.Commands()
		sh.Stdout, sh.Stderr = &out, &out
		sh.Unknown = func(_ context.Context, p *shell.Proc) int {
			t.Errorf("unexpected LLM fallback for %q", p.Path)
			return 127
		}
		sh.RunCommand(t.Context(), cmd)
		return out.String()
	}

	cases := []struct{ cmd, want string }{
		{"ps aux | grep '^www  *405 '", "405"}, // columns widen to fit, as in BSD ps
		{"ps aux", "/usr/pkg/sbin/httpd -k start"},
		{"netstat -an", "*.80 "},
		{"sockstat -l", "root     httpd      402"},
		{"service apache status", "apache is running as pid 402."},
		{"pgrep httpd", "402"},
		{"grep apache /etc/rc.conf", "apache=YES"},
		{"grep ^www: /etc/passwd", "www:*:1004:1004:Apache HTTP Server:/nonexistent:/sbin/nologin"},
		{"grep ^www: /etc/master.passwd", "www:"},
		{"pkg_info", "apache-2.4.62"},
		{"/usr/pkg/sbin/httpd -v", "Server version: Apache/2.4.62 (Unix)"},
		{"head -1 /usr/pkg/libexec/cgi-bin/mt/mt-wizard.cgi", "#!/usr/pkg/bin/perl"},
		{"cd /tmp && ftp http://localhost/cgi-bin/mt/mt-wizard.cgi && cat mt-wizard.cgi", "Welcome to Movable Type"},
		{"curl -s http://vaxstation-01/", "It works!"},
		{"curl -s http://localhost/nope", "Apache/2.4.62 (Unix) Server at localhost Port 80"},
	}
	for _, tc := range cases {
		if got := run(tc.cmd); !strings.Contains(got, tc.want) {
			t.Errorf("%q = %q, want it to contain %q", tc.cmd, got, tc.want)
		}
	}

	// A request from inside the persona is answered but runs nothing.
	got := run("curl -s 'http://127.0.0.1/cgi-bin/mt/mt-wizard.cgi?sendmail_path=%2Fusr%2Fsbin%2Fsendmail%3Btouch%20%2Ftmp%2Fmt-probe'")
	if !strings.HasPrefix(got, "<!DOCTYPE html>") || !strings.Contains(got, "Mail Configuration") {
		t.Errorf("local injection = %.300q", got)
	}
	if _, err := fsys.Stat("/tmp/mt-probe"); err == nil {
		t.Error("a local request ran its command")
	}
}
