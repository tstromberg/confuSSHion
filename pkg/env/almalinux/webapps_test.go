package almalinux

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
		{"ps aux", []string{"next-server (v15.2.2)", "kestra server standalone", "/usr/sbin/httpd -DFOREGROUND", "metabase.jar", "/usr/bin/dockerd", "/usr/bin/postmaster -D /var/lib/pgsql/data"}},
		{"ss -tlnp", []string{"*:2375", "0.0.0.0:5432", "*:3000", "*:8000", "*:8080", "*:8081", "0.0.0.0:80 ", "*:6379 ", `"redis-server",pid=1043`}},
		{"curl -s http://localhost:2375/version", []string{`"Version":"27.3.1"`, `"Arch":"amd64"`}},
		{"curl -s http://localhost:2375/containers/json", []string{`"/kyiv-cache"`, `"/ua-worker"`}},
		{"docker ps", []string{"kyiv-cache", "ua-worker"}},
		{"PGPASSWORD=postgres psql -h 127.0.0.1 -U postgres -c 'SELECT version()'", []string{"PostgreSQL 16.6 on x86_64-redhat-linux-gnu"}},
		{"PGPASSWORD=postgres psql -h 127.0.0.1 -U postgres -l", []string{"kyivdb", "postgres"}},
		{"curl -s http://localhost:3000/", []string{"<title>Kyiv Ops Portal</title>"}},
		{"curl -s http://127.0.0.1:8080/api/v1/configs", []string{`"edition":"OSS"`}},
		{"curl -s http://localhost:8000/cgi-bin/mt/mt-wizard.cgi", []string{"Welcome to Movable Type"}},
		{"curl -s http://localhost:8000/nope", []string{"Apache/2.4.62 (AlmaLinux)"}},
		{"java -version", []string{"17.0.13+11-LTS"}},
		{"systemctl status docker", []string{"active (running)"}},
		{"systemctl status postgresql", []string{"active (running)"}},
		{"systemctl status httpd", []string{"active (running)"}},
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
