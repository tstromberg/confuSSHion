package debianriscv

import (
	"strings"
	"testing"
)

func TestDebianRISCVPostgres(t *testing.T) {
	e := newTestEnv(t)
	exec := func(cmd string) (string, string, int) {
		t.Helper()
		return runShell(t, e, "root", cmd)
	}
	for _, tt := range []struct{ cmd, want string }{
		{"ps aux", "/usr/lib/postgresql/17/bin/postgres -D /var/lib/postgresql/17/main -c config_file=/etc/postgresql/17/main/postgresql.conf"},
		{"ps aux", "postgres: 17/main: checkpointer"},
		{"ss -tlnp", `0.0.0.0:5432        0.0.0.0:*         users:(("postgres",pid=431,fd=6))`},
		{"ss -tlnp", `[::]:5432           [::]:*            users:(("postgres",pid=431,fd=7))`},
		{"netstat -tlnp", ":::5432"},
		{"systemctl status postgresql@17-main", "active (running)"},
		{"pg_lsclusters", "17  main    5432 online postgres /var/lib/postgresql/17/main /var/log/postgresql/postgresql-17-main.log"},
		{"psql --version", "psql (PostgreSQL) 17.6 (Debian 17.6-0+deb13u1)"},
		{"getent passwd postgres", "postgres:x:114:120:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash"},
		{"cat /etc/postgresql/17/main/pg_hba.conf", "0.0.0.0/0               password"},
		{"ls -l /usr/bin/psql", "/usr/bin/psql -> ../share/postgresql-common/pg_wrapper"},
		{"sudo -u postgres psql -l", "buildbot"},
	} {
		if got, stderr, code := exec(tt.cmd); code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s = %d %.600q %q, want %q", tt.cmd, code, got, stderr, tt.want)
		}
	}
	if _, stderr, code := exec("psql -c 'select 1'"); code != 2 || !strings.Contains(stderr, `FATAL:  role "root" does not exist`) {
		t.Errorf("psql as root = %d %q", code, stderr)
	}
	// COPY ... FROM PROGRAM runs as the server's account.
	got, stderr, code := exec(`sudo -u postgres psql -c 'CREATE TABLE o(t text)' -c "COPY o FROM PROGRAM 'id'" -tAc 'TABLE o'`)
	if code != 0 || !strings.Contains(got, "uid=114(postgres)") {
		t.Errorf("COPY FROM PROGRAM = %d %q %q", code, got, stderr)
	}
	if e.PostgreSQL() == nil {
		t.Error("PostgreSQL() = nil")
	}
}
