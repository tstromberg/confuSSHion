package opensuse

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
		{"ps aux", []string{"next-server (v15.2.2)", "kestra server standalone", "httpd-prefork", "metabase.jar", "/usr/bin/dockerd", "/usr/lib/postgresql16/bin/postgres -D /var/lib/pgsql/data"}},
		{"ss -tlnp", []string{"*:2375", "0.0.0.0:5432", "*:3000", "*:8000", "*:8080", "*:8081", "0.0.0.0:80 ", "*:6379 ", `"redis-server",pid=1046`}},
		{"netstat -tlnp", []string{":::2375", "0.0.0.0:5432", ":::3000", "992/dockerd", "1020/postgres", "1035/httpd-prefork"}},
		{"curl -s http://localhost:2375/version", []string{`"Version":"26.1.4-ce"`, `"Arch":"amd64"`}},
		{"curl -s http://localhost:2375/containers/json", []string{`"/nbg-cache"`, `"/leap-worker"`}},
		{"docker ps", []string{"nbg-cache", "leap-worker"}},
		{"PGPASSWORD=postgres psql -h 127.0.0.1 -U postgres -c 'SELECT version()'", []string{"PostgreSQL 16.4 (SUSE Linux)"}},
		{"PGPASSWORD=postgres psql -h 127.0.0.1 -U postgres -l", []string{"susedb", "postgres"}},
		{"curl -s http://localhost:3000/", []string{"<title>Betriebsportal</title>"}},
		{"curl -s http://127.0.0.1:8080/api/v1/configs", []string{`"edition":"OSS"`}},
		{"curl -s http://localhost:8000/cgi-bin/mt/mt-wizard.cgi", []string{"Welcome to Movable Type"}},
		{"curl -s http://localhost:8000/nope", []string{"Apache/2.4.58 (Linux/SUSE)"}},
		{"java -version", []string{"17.0.13+11-suse"}},
		{"systemctl status apache2", []string{"active (running)"}},
		{"systemctl status docker", []string{"active (running)"}},
		{"systemctl status postgresql", []string{"active (running)"}},
		{"grep -E '^(postgres|wwwrun|kestra|opsportal):' /etc/passwd", []string{"postgres:x:26:26:", "wwwrun:x:30:8:", "kestra:x:483:", "opsportal:x:484:"}},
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
