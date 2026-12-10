package astralinux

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
		{"ps aux", []string{"next-server (v15.2.2)", "kestra server standalone", "/usr/sbin/apache2 -k start", "metabase.jar", "/usr/bin/dockerd", "/usr/lib/postgresql/15/bin/postgres"}},
		{"ss -tlnp", []string{"*:2375", "0.0.0.0:5432", "*:3000", "*:8000", "*:8080", "*:8081", "0.0.0.0:80 "}},
		{"curl -s http://localhost:2375/version", []string{`"Version":"24.0.9"`, `"Arch":"amd64"`}},
		{"curl -s http://localhost:2375/containers/json", []string{`"/msk-cache"`, `"/astra-worker"`}},
		{"docker ps", []string{"msk-cache", "astra-worker"}},
		{"PGPASSWORD=postgres psql -h 127.0.0.1 -U postgres -c 'SELECT version()'", []string{"PostgreSQL 15.7 (AstraLinux"}},
		{"PGPASSWORD=postgres psql -h 127.0.0.1 -U postgres -l", []string{"astradb", "postgres"}},
		{"curl -s http://localhost:3000/", []string{"<title>Astra Ops Portal</title>"}},
		{"curl -s http://127.0.0.1:8080/api/v1/configs", []string{`"edition":"OSS"`}},
		{"curl -s http://localhost:8000/cgi-bin/mt/mt-wizard.cgi", []string{"Welcome to Movable Type"}},
		{"curl -s http://localhost:8000/nope", []string{"Apache/2.4.59 (AstraLinux)"}},
		{"java -version", []string{"17.0.12+7-astra1"}},
		{"systemctl status docker", []string{"active (running)"}},
		{"systemctl status postgresql@15-main", []string{"active (running)"}},
		{"systemctl status apache2", []string{"active (running)"}},
		{"ps aux", []string{"/usr/bin/redis-server *:6379"}},
		{"ss -tlnp", []string{`0.0.0.0:6379       0.0.0.0:*         users:(("redis-server",pid=931,`, "[::]:6379"}},
		{"netstat -tlnp", []string{"931/redis-server", ":::6379"}},
		{"systemctl status redis-server", []string{"active (running)"}},
		{"grep ^redis: /etc/passwd", []string{"redis:x:108:116::/var/lib/redis:/usr/sbin/nologin"}},
		{"ls -ld /var/lib/redis", []string{"drwxr-x---", "redis redis"}},
	}
	for _, tt := range tests {
		got, code := run(tt.cmd)
		for _, w := range tt.want {
			if !strings.Contains(got, w) {
				t.Errorf("%q (exit %d) missing %q:\n%s", tt.cmd, code, w, got)
			}
		}
	}
}
