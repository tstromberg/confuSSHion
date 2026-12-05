package fedora

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestFedoraPostgres(t *testing.T) {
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
	exec := func(cmd string) (stdout, stderr string, code int) {
		out.Reset()
		errOut.Reset()
		code = sh.RunCommand(context.Background(), cmd)
		return out.String(), errOut.String(), code
	}
	for _, tt := range []struct{ cmd, want string }{
		{"ps aux", "/usr/bin/postmaster -D /var/lib/pgsql/data"},
		{"ps aux", "postgres: checkpointer"},
		{"ss -tlnp", `0.0.0.0:5432       0.0.0.0:*         users:(("postmaster",pid=930,`},
		{"ss -tlnp", `[::]:5432          [::]:*            users:(("postmaster",pid=930,fd=7))`},
		{"netstat -tlnp", ":::5432                 :::*                    LISTEN      930/postmaster"},
		{"systemctl status postgresql", "active (running)"},
		{"cat /usr/lib/systemd/system/postgresql.service", "ExecStart=/usr/bin/postmaster -D ${PGDATA}"},
		{"psql --version", "psql (PostgreSQL) 16.9"},
		{"getent passwd postgres", "postgres:x:26:26:PostgreSQL Server:/var/lib/pgsql:/bin/bash"},
		{"cat /var/lib/pgsql/data/pg_hba.conf", "0.0.0.0/0               password"},
		{"sudo -u postgres psql -l", "inventory"},
	} {
		if got, stderr, code := exec(tt.cmd); code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s = %d %.800q %q, want %q", tt.cmd, code, got, stderr, tt.want)
		}
	}
	if _, stderr, code := exec("psql -c 'select 1'"); code != 2 || !strings.Contains(stderr, `FATAL:  role "root" does not exist`) {
		t.Errorf("psql as root = %d %q", code, stderr)
	}
	// COPY ... FROM PROGRAM runs as the server's account.
	got, stderr, code := exec(`sudo -u postgres psql -c 'CREATE TABLE o(t text)' -c "COPY o FROM PROGRAM 'id'" -tAc 'TABLE o'`)
	if code != 0 || !strings.Contains(got, "uid=26(postgres)") {
		t.Errorf("COPY FROM PROGRAM = %d %q %q", code, got, stderr)
	}
	if e.PostgreSQL() == nil {
		t.Error("PostgreSQL() = nil")
	}
}
