package fedora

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
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var out, errOut bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout, sh.Stderr = &out, &errOut
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}
	run := func(cmd string) (string, int) {
		out.Reset()
		errOut.Reset()
		code := sh.RunCommand(context.Background(), cmd)
		return out.String() + errOut.String(), code
	}

	tests := []struct {
		cmd  string
		want []string
	}{
		{"ps aux", []string{"next-server (v15.2.2)", "kestra server standalone", "/usr/sbin/httpd -DFOREGROUND", "metabase.jar"}},
		{"ss -tlnp", []string{"*:3000", "*:8000", "*:8080", "*:8081", "0.0.0.0:80 ", `"next-server (v1",pid=1093`, `*:6379 `, `"redis-server",pid=958`}},
		{"netstat -tlnp", []string{":::3000", ":::8081", "1121/java", "1031/httpd"}},
		{"curl -s http://localhost:3000/", []string{"<title>Operations Portal</title>", "/_next/static/chunks/"}},
		{"curl -s http://127.0.0.1:8080/api/v1/configs", []string{`"edition":"OSS"`, `"version":"1.3.18"`}},
		{"curl -s http://localhost:8000/cgi-bin/mt/mt-wizard.cgi", []string{"Welcome to Movable Type"}},
		{"curl -s http://localhost:8000/nope", []string{"Apache/2.4.63 (Fedora Linux) Server at localhost Port 8000"}},
		{"node -v", []string{"v22.19.0"}},
		{"/usr/lib/jvm/java-21-openjdk/bin/java -version", []string{"Red_Hat-21.0.8.0.9-1"}},
		{"java -version", []string{"Temurin-17"}},
		{"/opt/kestra/kestra --version", []string{"1.3.18"}},
		{"httpd -v", []string{"Server built:   Jul 24 2025 00:00:00"}},
		{"/usr/sbin/httpd -v", []string{"Server version: Apache/2.4.63 (Fedora Linux)"}},
		{"systemctl status kestra", []string{"active (running)"}},
		{"systemctl status httpd", []string{"active (running)"}},
		{"grep -E '^(apache|kestra|opsportal):' /etc/passwd", []string{"apache:x:48:48:", "kestra:x:983:", "opsportal:x:984:"}},
		{"cat /srv/opsportal/node_modules/next/package.json", []string{`"version": "15.2.2"`}},
	}
	for _, tt := range tests {
		got, code := run(tt.cmd)
		for _, w := range tt.want {
			if !strings.Contains(got, w) {
				t.Errorf("%q (exit %d) missing %q:\n%s", tt.cmd, code, w, got)
			}
		}
	}

	// A request from inside the persona is answered but runs nothing.
	run("curl -s 'http://localhost:8000/cgi-bin/mt/mt-wizard.cgi?sendmail_path=/usr/sbin/sendmail;touch%20/tmp/mt-local'")
	if _, code := run("ls /tmp/mt-local"); code == 0 {
		t.Error("a local wizard request ran its command")
	}
	if got, code := run("curl -s http://localhost:9999/"); code == 0 {
		t.Errorf("curl to an unused port succeeded: %q", got)
	}
}

func TestDocker(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var out, errOut bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds, sh.Stdout, sh.Stderr = e.Commands(), &out, &errOut
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}
	for _, tt := range []struct{ cmd, want string }{
		{"ps aux", "/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375"},
		{"ps aux", "redis-server *:6379"},
		{"ss -tlnp", `0.0.0.0:2375       0.0.0.0:*         users:(("dockerd",pid=905,`},
		{"netstat -tlnp", "0.0.0.0:2375            0.0.0.0:*               LISTEN      905/dockerd"},
		{"systemctl status docker", "active (running)"},
		{"docker ps", "ops-redis"},
		{"docker version", "Version:          28.3.3"},
		{"curl -s http://localhost:2375/info", `"OperatingSystem":"Fedora Linux 42 (Server Edition)"`},
		{"chroot / sh -c 'echo inside'", "inside"},
	} {
		out.Reset()
		errOut.Reset()
		if code := sh.RunCommand(context.Background(), tt.cmd); code != 0 || !strings.Contains(out.String(), tt.want) {
			t.Errorf("%s = %d %.600q %q, want %q", tt.cmd, code, out.String(), errOut.String(), tt.want)
		}
	}
}
