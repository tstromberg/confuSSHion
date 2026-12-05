package solaris11

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestPostgres(t *testing.T) {
	nodes := syntheticNodes()
	nodes["/usr/bin"] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512}
	nodes["/usr/bin/id"] = &vfs.Node{Mode: 0o555, Owner: "root", Group: "bin", Size: 19_812} // the real image's id, for COPY ... PROGRAM
	e, err := New(nodes, Config{})
	if err != nil {
		t.Fatal(err)
	}
	run := func(cmd string, args ...string) (string, int) {
		t.Helper()
		out, errOut, code := runSolarisCmd(t, e, "root", "root", cmd, args...)
		return out + errOut, code
	}
	const psql = "/usr/postgres/9.3/bin/64/psql"
	for _, tt := range []struct {
		cmd  string
		args []string
		want string
	}{
		{"/usr/bin/ps", []string{"-ef"}, "postgres   770     1"},
		{"/usr/bin/ps", []string{"-ef"}, "/usr/postgres/9.3/bin/64/postgres -D /var/postgres/9.3/data_64"},
		{"/usr/bin/netstat", []string{"-an"}, "*.5432 "},
		{"/usr/bin/svcs", nil, pgFMRI},
		{psql, []string{"--version"}, "psql (PostgreSQL) 9.3.4"},
		{"/usr/bin/cat", []string{"/var/postgres/9.3/data_64/pg_hba.conf"}, "0.0.0.0/0               password"},
		{"/usr/bin/cat", []string{"/var/postgres/9.3/data_64/PG_VERSION"}, "9\n"},
		{"/usr/bin/cat", []string{"/lib/svc/method/postgres_93"}, "pg_ctl -D $PGDATA -l $PGDATA/$PGLOG start"},
		{"/usr/bin/getent", []string{"passwd", "postgres"}, "postgres:x:90:90:PostgreSQL Reserved UID:/:/usr/bin/pfksh"},
		{"/usr/bin/sudo", []string{"-u", "postgres", psql, "-tAc", "select version()"}, "PostgreSQL 9.3.4 on sparc-sun-solaris2.11"},
		{"/usr/bin/sudo", []string{"-u", "postgres", psql, "-l"}, "inventory"},
	} {
		if got, code := run(tt.cmd, tt.args...); code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s %q = %d %.800q, want %q", tt.cmd, tt.args, code, got, tt.want)
		}
	}
	if got, code := run(psql, "-c", "select 1"); code != 2 || !strings.Contains(got, `psql: FATAL:  role "root" does not exist`) {
		t.Errorf("psql as root = %d %q", code, got)
	}
	// COPY ... FROM PROGRAM runs as the server's account.
	got, code := run("/usr/bin/sudo", "-u", "postgres", psql, "-c", "CREATE TABLE o(t text)", "-c", "COPY o FROM PROGRAM 'id'", "-tAc", "TABLE o")
	if code != 0 || !strings.Contains(got, "uid=90(postgres)") {
		t.Errorf("COPY FROM PROGRAM = %d %q", code, got)
	}
	if e.PostgreSQL() == nil {
		t.Error("PostgreSQL() = nil")
	}
}
