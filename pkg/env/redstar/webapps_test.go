package redstar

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
		{"ps aux", []string{"/usr/sbin/httpd", "metabase.jar", "/usr/bin/postmaster -D /var/lib/pgsql/data", "writer process", "/usr/bin/docker -d"}},
		{"ss -tlnp", []string{"0.0.0.0:2375", "0.0.0.0:5432", "*:8000", "0.0.0.0:80 "}},
		{"netstat -tlnp", []string{"0.0.0.0:2375", "0.0.0.0:5432", "1060/postmaster", "1088/httpd", "1140/docker", ":::6379", "1156/redis-server"}},
		{"docker ps", []string{"kcc-cache"}},
		{"docker info", []string{"Storage Driver: devicemapper", "Cgroup Driver: cgroupfs", "Cgroup Version: 1"}},
		{"curl -s http://localhost:2375/version", []string{`"Version":"1.7.1"`, `"Arch":"386"`}},
		{"service docker status", []string{"docker (pid  1140) is running"}},
		{"rpm -q docker-io", []string{"docker-io-1.7.1-2.RSS3.i686"}},
		{"cat /var/run/docker.pid", []string{"1140"}},
		{"ls -l /var/run/docker.sock", []string{"docker.sock"}},
		{"PGPASSWORD=postgres psql -h 127.0.0.1 -U postgres -c 'SELECT version()'", []string{"PostgreSQL 8.4.13 on i686-redstar-linux-gnu"}},
		{"PGPASSWORD=postgres psql -h 127.0.0.1 -U postgres -l", []string{"kccdb", "postgres"}},
		{"cat /var/lib/pgsql/data/PG_VERSION", []string{"8"}},
		{"curl -s http://localhost:8000/cgi-bin/mt/mt-wizard.cgi", []string{"Welcome to Movable Type"}},
		{"curl -s http://localhost:8000/nope", []string{"Apache/2.2.15 (RedStar)"}},
		{"java -version", []string{"11.0.21"}},
		{"service postgresql status", []string{"postgresql (pid  1060) is running"}},
		{"service httpd status", []string{"httpd (pid  1088) is running"}},
		{"service metabase status", []string{"metabase (pid  1112) is running"}},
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
