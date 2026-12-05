package ubuntuamd64

import (
	"strings"
	"testing"
)

func TestUbuntuPostgres(t *testing.T) {
	e, sh, out, errb := newTestShell(t)
	exec := func(cmd string) (int, string, string) {
		t.Helper()
		return run(t, sh, out, errb, cmd)
	}
	for _, tt := range []struct{ cmd, want string }{
		{"ps aux", "/usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main -c config_file=/etc/postgresql/16/main/postgresql.conf"},
		{"ps aux", "postgres: 16/main: checkpointer"},
		{"ss -tlnp", `0.0.0.0:5432        0.0.0.0:*         users:(("postgres",pid=961,fd=6))`},
		{"ss -tlnp", `[::]:5432           [::]:*            users:(("postgres",pid=961,fd=7))`},
		{"netstat -tlnp", ":::5432"},
		{"systemctl status postgresql@16-main", "active (running)"},
		{"pg_lsclusters", "16  main    5432 online postgres /var/lib/postgresql/16/main /var/log/postgresql/postgresql-16-main.log"},
		{"psql --version", "psql (PostgreSQL) 16.10 (Ubuntu 16.10-0ubuntu0.24.04.1)"},
		{"getent passwd postgres", "postgres:x:114:120:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash"},
		{"cat /etc/postgresql/16/main/pg_hba.conf", "0.0.0.0/0               password"},
		{"ls -l /usr/bin/psql", "/usr/bin/psql -> ../share/postgresql-common/pg_wrapper"},
		{"sudo -u postgres psql -tAc 'select current_database()'", "postgres"},
		{"sudo -u postgres psql -l", "mlflow"},
	} {
		if code, got, stderr := exec(tt.cmd); code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s = %d %.600q %q, want %q", tt.cmd, code, got, stderr, tt.want)
		}
	}
	if code, _, stderr := exec("psql -c 'select 1'"); code != 2 || !strings.Contains(stderr, `FATAL:  role "root" does not exist`) {
		t.Errorf("psql as root = %d %q", code, stderr)
	}
	// COPY ... FROM PROGRAM runs as the server's account.
	code, got, stderr := exec(`sudo -u postgres psql -c 'CREATE TABLE o(t text)' -c "COPY o FROM PROGRAM 'id'" -tAc 'TABLE o'`)
	if code != 0 || !strings.Contains(got, "uid=114(postgres)") {
		t.Errorf("COPY FROM PROGRAM = %d %q %q", code, got, stderr)
	}
	if e.PostgreSQL() == nil {
		t.Error("PostgreSQL() = nil")
	}
}
