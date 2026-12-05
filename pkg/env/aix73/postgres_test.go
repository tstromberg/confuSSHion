package aix73

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestPostgres(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	over := vfs.NewOverlay(nil)
	run := func(user, cmd string) (string, int) {
		t.Helper()
		var out bytes.Buffer
		sh := shell.New(&vfs.FS{Base: e.Base, Over: over, User: user, Group: user}, 1200, "/", e.InitialEnv(user))
		sh.Cmds = e.Commands()
		sh.Stdout, sh.Stderr = &out, &out
		code := sh.RunCommand(t.Context(), cmd)
		return out.String(), code
	}
	for _, tt := range []struct{ user, cmd, want string }{
		{"root", "ps -ef", "postgres  4325462        1"},
		{"root", "ps -ef", "/opt/freeware/bin/postgres -D /var/lib/pgsql/data"},
		{"root", "ps -ef", "postgres  4456538  4325462   0   Aug 08"},
		{"root", "ps -ef", "postgres: checkpointer"},
		{"root", "netstat -an", "*.5432 "},
		{"root", "cat /etc/inittab", "postgres:2:once:/etc/rc.d/init.d/postgresql start"},
		{"root", "psql --version", "psql (PostgreSQL) 15.10"},
		{"root", "grep '^postgres:' /etc/passwd", "postgres:!:213:213:PostgreSQL Server:/var/lib/pgsql:/usr/bin/ksh"},
		{"root", "cat /var/lib/pgsql/data/pg_hba.conf", "0.0.0.0/0               password"},
		{"postgres", "psql -tAc 'select version()'", "PostgreSQL 15.10 on powerpc-ibm-aix7.2.0.0"},
		{"postgres", "psql -l", "claims"},
	} {
		if got, code := run(tt.user, tt.cmd); code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s as %s = %d %.800q, want %q", tt.cmd, tt.user, code, got, tt.want)
		}
	}
	if got, code := run("root", "psql -c 'select 1'"); code != 2 || !strings.Contains(got, `FATAL:  role "root" does not exist`) {
		t.Errorf("psql as root = %d %q", code, got)
	}
	// COPY ... FROM PROGRAM runs as the server's account.
	got, code := run("postgres", `psql -c 'CREATE TABLE o(t text)' -c "COPY o FROM PROGRAM 'id'" -tAc 'TABLE o'`)
	if code != 0 || !strings.Contains(got, "uid=213(postgres)") {
		t.Errorf("COPY FROM PROGRAM = %d %q", code, got)
	}
	if e.PostgreSQL() == nil {
		t.Error("PostgreSQL() = nil")
	}
}
