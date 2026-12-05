package openeuler

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// TestPostgres checks the postgresql-server package as openEuler's
// Fedora-derived spec installs it, and that PGMiner's COPY ... FROM PROGRAM
// runs as the server's account.
func TestPostgres(t *testing.T) {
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
	run := func(cmd string) (stdout, stderr string, code int) {
		out.Reset()
		errOut.Reset()
		code = sh.RunCommand(t.Context(), cmd)
		return out.String(), errOut.String(), code
	}

	for _, tt := range []struct{ cmd, want string }{
		{"ps aux", "/usr/bin/postmaster -D /var/lib/pgsql/data"},
		{"ss -tlnp", `0.0.0.0:5432       0.0.0.0:*         users:(("postmaster",pid=1020,`},
		{"ss -tlnp", `[::]:5432          [::]:*            users:(("postmaster",pid=1020,`},
		{"netstat -tlnp", ":::5432                 :::*                    LISTEN      1020/postmaster"},
		{"cat /usr/lib/systemd/system/postgresql.service", "ExecStart=/usr/bin/postmaster -D ${PGDATA}"},
		{"ls -l /etc/systemd/system/multi-user.target.wants/postgresql.service", "/usr/lib/systemd/system/postgresql.service"},
		{"ls -l /usr/bin/postmaster", "/usr/bin/postmaster -> postgres"},
		{"psql --version", "psql (PostgreSQL) 15.8"},
		{"rpm -qa", "postgresql-server-15.8-1.oe2403.loongarch64"},
		{"cat /var/lib/pgsql/data/pg_hba.conf", "0.0.0.0/0               password"},
		{"cat /var/lib/pgsql/initdb_postgresql.log", "selecting default time zone ... Asia/Shanghai"},
		{"sudo -u postgres psql -tAc 'show server_version'", "15.8"},
	} {
		if got, stderr, code := run(tt.cmd); code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s = %d %.800q %q, want %q", tt.cmd, code, got, stderr, tt.want)
		}
	}
	if _, stderr, code := run("psql -c 'select 1'"); code != 2 || !strings.Contains(stderr, `FATAL:  role "root" does not exist`) {
		t.Errorf("psql as root = %d %q", code, stderr)
	}
	got, stderr, code := run(`sudo -u postgres psql -c 'CREATE TABLE o(t text)' -c "COPY o FROM PROGRAM 'id'" -tAc 'TABLE o'`)
	if code != 0 || !strings.Contains(got, "uid=26(postgres)") {
		t.Errorf("COPY FROM PROGRAM = %d %q %q", code, got, stderr)
	}
}
