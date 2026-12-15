package openeuler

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
		{"ps aux", []string{"next-server (v15.2.2)", "kestra server standalone", "/usr/sbin/httpd -DFOREGROUND", "metabase.jar", "/usr/bin/isulad", "/usr/bin/dockerd", "/usr/bin/containerd", "/usr/bin/postmaster -D /var/lib/pgsql/data"}},
		{"ss -tlnp", []string{"*:2375", "0.0.0.0:5432", "*:3000", "*:8000", "*:8080", "*:8081", "0.0.0.0:80 ", `"next-server (v1",pid=1097`, "*:6379 ", `"redis-server",pid=1163`}},
		{"netstat -tlnp", []string{":::2375", "0.0.0.0:5432", ":::3000", ":::8081", "992/dockerd", "1020/postmaster", "1125/java", "1035/httpd"}},
		// dockerd reports Go's architecture name; docker info keeps the kernel's.
		{"curl -s http://localhost:2375/version", []string{`"Version":"24.0.9"`, `"Arch":"loong64"`, `"Os":"linux"`}},
		{"curl -s http://localhost:2375/containers/json", []string{`"/loong-cache"`, `"/euler-worker"`}},
		{"docker version", []string{"24.0.9", "linux/loong64"}},
		{"docker ps", []string{"loong-cache", "euler-worker"}},
		{"docker images", []string{"hub.oepkgs.net/openeuler/openeuler", "memcached"}},
		{"docker info", []string{"openEuler 24.03 (LTS)", "loongarch64"}},
		{"docker exec euler-worker uname -m", []string{"loongarch64"}},
		{"PGPASSWORD=postgres psql -h 127.0.0.1 -U postgres -c 'SELECT version()'", []string{"PostgreSQL 15.8 on loongarch64-openEuler-linux-gnu"}},
		{"PGPASSWORD=postgres psql -h 127.0.0.1 -U postgres -l", []string{"eulerdb", "postgres"}},
		{"cat /var/lib/pgsql/data/PG_VERSION", []string{"15"}},
		{"curl -s http://localhost:3000/", []string{"<title>Operations Portal</title>", "/_next/static/chunks/"}},
		{"curl -s http://127.0.0.1:8080/api/v1/configs", []string{`"edition":"OSS"`, `"version":"1.3.18"`}},
		{"curl -s http://localhost:8000/cgi-bin/mt/mt-wizard.cgi", []string{"Welcome to Movable Type"}},
		{"curl -s http://localhost:8000/nope", []string{"Apache/2.4.58 (openEuler) Server at localhost Port 8000"}},
		{"node -v", []string{"v20.18.0"}},
		{"/usr/lib/jvm/java-21-openjdk/bin/java -version", []string{"21.0.3+9-oe2403"}},
		{"java -version", []string{"17.0.11+9-oe2403"}},
		{"/opt/kestra/kestra --version", []string{"1.3.18"}},
		{"/usr/sbin/httpd -v", []string{"Server version: Apache/2.4.58 (openEuler)"}},
		{"systemctl status docker", []string{"active (running)"}},
		{"systemctl status postgresql", []string{"active (running)"}},
		{"systemctl status kestra", []string{"active (running)"}},
		{"systemctl status httpd", []string{"active (running)"}},
		{"grep -E '^(postgres|apache|kestra|opsportal):' /etc/passwd", []string{"postgres:x:26:26:", "apache:x:48:48:", "kestra:x:983:", "opsportal:x:984:"}},
		{"grep ^docker: /etc/group", []string{"docker:x:982:"}},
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
