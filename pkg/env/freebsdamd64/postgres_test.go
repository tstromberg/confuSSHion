package freebsdamd64

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestPostgres(t *testing.T) {
	e := newTestEnv(t)
	tests := []struct {
		cmd  string
		want []string
	}{
		{"ps auxww", []string{"/usr/local/bin/postgres -D /var/db/postgres/data17", "postgres: checkpointer    (postgres)"}},
		{"top", []string{" postgres"}},
		{"sockstat -4l", []string{"postgres postgres   887", "tcp4   *:5432", "tcp6   *:5432"}},
		{"netstat -an", []string{"tcp4       0      0 *.5432", "tcp6       0      0 *.5432"}},
		{"service -e", []string{"/usr/local/etc/rc.d/postgresql"}},
		{"service postgresql status", []string{"postgresql is running as pid 887."}},
		{"pkg info", []string{"postgresql17-server-17.6"}},
		{"grep '^postgres:' /etc/passwd", []string{"postgres:*:770:770:PostgreSQL Daemon:/var/db/postgres:/bin/sh"}},
		{"grep postgresql /etc/rc.conf", []string{`postgresql_enable="YES"`}},
		{"cat /usr/local/etc/rc.d/postgresql", []string{"command=/usr/local/bin/pg_ctl", ": ${postgresql_flags:=-w -s -m fast}"}},
		{"cat /var/db/postgres/data17/pg_hba.conf", []string{"0.0.0.0/0               password"}},
		{"cat /var/db/postgres/data17/PG_VERSION", []string{"17"}},
		{"psql --version", []string{"psql (PostgreSQL) 17.6"}},
		{"sudo -u postgres psql -tAc 'select version()'", []string{"PostgreSQL 17.6 on amd64-portbld-freebsd15.0"}},
		{"sudo -u postgres psql -l", []string{"custportal"}},
	}
	for _, tt := range tests {
		out, errOut, code := runShell(t, e, "root", tt.cmd)
		for _, w := range tt.want {
			if !strings.Contains(out+errOut, w) {
				t.Errorf("%q (exit %d) missing %q:\n%s%s", tt.cmd, code, w, out, errOut)
			}
		}
	}
	if _, errOut, code := runShell(t, e, "root", "psql -c 'select 1'"); code != 2 || !strings.Contains(errOut, `role "root" does not exist`) {
		t.Errorf("psql as root = %d %q", code, errOut)
	}
	// COPY ... FROM PROGRAM runs as the server's account.
	out, errOut, code := runShell(t, e, "postgres",
		`psql -c 'CREATE TABLE o(t text)' -c "COPY o FROM PROGRAM 'id'" -tAc 'TABLE o'`)
	if code != 0 || !strings.Contains(out, "uid=770(postgres)") {
		t.Errorf("COPY FROM PROGRAM = %d %q %q", code, out, errOut)
	}
	// The socket lives in /tmp, which stays world-writable and sticky.
	root := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	if n, err := root.Stat("/tmp"); err != nil || n.Owner != "root" || n.Mode&fs.ModeSticky == 0 {
		t.Errorf("/tmp = %+v, %v", n, err)
	}
	if e.PostgreSQL() == nil {
		t.Error("PostgreSQL() = nil")
	}
}
