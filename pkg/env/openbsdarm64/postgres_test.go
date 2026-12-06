package openbsdarm64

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
		{"ps auxww", []string{"/usr/local/bin/postgres -D /var/postgresql/data", "postgres: checkpointer (postgres)"}},
		{"top", []string{"_postgres", " postgres"}},
		{"netstat -an", []string{"tcp          0      0  *.5432", "tcp6         0      0  *.5432"}},
		{"pgrep -l postgres", []string{"52817 postgres"}},
		{"rcctl ls on", []string{"postgresql"}},
		{"pkg_info", []string{"postgresql-server-17.6"}},
		{"grep '^_postgresql:' /etc/passwd", []string{"_postgresql:*:503:503:PostgreSQL Manager:/var/postgresql:/bin/sh"}},
		{"cat /etc/rc.conf.local", []string{"pkg_scripts=metabase geoserver portal kestra apache2 postgresql"}},
		{"cat /etc/rc.d/postgresql", []string{`daemon="/usr/local/bin/pg_ctl"`, "daemon_user=\"_postgresql\""}},
		{"cat /var/postgresql/data/pg_hba.conf", []string{"0.0.0.0/0               password", "scram-sha-256"}},
		{"psql --version", []string{"psql (PostgreSQL) 17.6"}},
		{"PGPASSWORD=postgres psql -U postgres -h localhost -tAc 'select version()'", []string{"PostgreSQL 17.6 on aarch64-unknown-openbsd8.0"}},
		{"PGPASSWORD=postgres psql -U postgres -h 127.0.0.1 -l", []string{"portal"}},
	}
	for _, tt := range tests {
		out, errOut, code := runShell(t, e, "root", tt.cmd)
		for _, w := range tt.want {
			if !strings.Contains(out+errOut, w) {
				t.Errorf("%q (exit %d) missing %q:\n%s%s", tt.cmd, code, w, out, errOut)
			}
		}
	}
	if _, errOut, code := runShell(t, e, "root", "PGPASSWORD=wrong psql -U postgres -h localhost -c 'select 1'"); code != 2 ||
		!strings.Contains(errOut, `password authentication failed for user "postgres"`) {
		t.Errorf("psql with a wrong password = %d %q", code, errOut)
	}
	// COPY ... FROM PROGRAM runs as the server's account.
	out, errOut, code := runShell(t, e, "root",
		`PGPASSWORD=postgres psql -U postgres -h localhost -c 'CREATE TABLE o(t text)' -c "COPY o FROM PROGRAM 'id'" -tAc 'TABLE o'`)
	if code != 0 || !strings.Contains(out, "uid=503(_postgresql)") {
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
