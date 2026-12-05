package haiku

import (
	"strings"
	"testing"
)

func TestHaikuPostgres(t *testing.T) {
	e := newTestEnv(t)
	for _, tt := range []struct{ cmd, want string }{
		{"ps", "326  326    user     /boot/system/bin/postgres -D /boot/home/config/var/postgresql/data"},
		{"ps", "328  328    user     /boot/system/bin/postgres -D /boot/home/config/var/postgresql/data"},
		{"top", "postgres"},
		{"netstat", "*:5432"},
		{"cat /boot/home/config/settings/launch/postgresql", "launch /boot/system/bin/postgres -D /boot/home/config/var/postgresql/data"},
		{"cat /boot/home/config/var/postgresql/data/pg_hba.conf", "0.0.0.0/0               password"},
		{"cat /boot/home/config/var/postgresql/data/PG_VERSION", "15"},
		{"psql --version", "psql (PostgreSQL) 15.8"},
		{"PGPASSWORD=postgres psql -h localhost -U postgres -tAc 'select version()'", "PostgreSQL 15.8 on x86_64-unknown-haiku"},
		{"PGPASSWORD=postgres psql -h localhost -U postgres -l", "gallery"},
	} {
		out, errOut, code := runShell(t, e, tt.cmd)
		if code != 0 || !strings.Contains(out, tt.want) {
			t.Errorf("%s = %d %.600q %q, want %q", tt.cmd, code, out, errOut, tt.want)
		}
	}
	// The OS user is "user", not the postgres role, so the socket refuses it.
	if _, errOut, code := runShell(t, e, "psql -U postgres -c 'select 1'"); code != 2 || !strings.Contains(errOut, `Peer authentication failed for user "postgres"`) {
		t.Errorf("psql over the socket = %d %q", code, errOut)
	}
	if e.PostgreSQL() == nil {
		t.Error("PostgreSQL() = nil")
	}
}
