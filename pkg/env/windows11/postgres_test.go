package windows11

import (
	"strings"
	"testing"
)

func TestWindows11Postgres(t *testing.T) {
	e, fsys := newTestFS(t)
	const psql = `"C:\Program Files\PostgreSQL\17\bin\psql.exe"`
	for _, tc := range []struct{ cmd, want string }{
		{"tasklist", "pg_ctl.exe                    2948"},
		{"tasklist", "postgres.exe                  2976"},
		{"tasklist", "postgres.exe                  3004"},
		{"tasklist /v", `NT AUTHORITY\NETWORK SERVICE`},
		{"netstat -ano", "0.0.0.0:5432           0.0.0.0:0              LISTENING       2976"},
		{"netstat -ano", "[::]:5432              [::]:0                 LISTENING       2976"},
		{"sc query postgresql-x64-17", "postgresql-x64-17 - PostgreSQL Server 17"},
		{"powershell Get-Service", "postgresql-x64-17"},
		{`type "C:\Program Files\PostgreSQL\17\data\pg_hba.conf"`, "0.0.0.0/0               password"},
		{`dir "C:\Program Files\PostgreSQL\17\bin"`, "psql.exe"},
		{psql + " --version", "psql (PostgreSQL) 17.6\r\n"},
		{"set PGPASSWORD=postgres& " + psql + ` -U postgres -tAc "select version()"`, "PostgreSQL 17.6 on x86_64-windows"},
		{"set PGPASSWORD=postgres& " + psql + " -U postgres -l", "fieldservice"},
	} {
		code, stdout, stderr := runWin(e, fsys, tc.cmd, nil)
		if !strings.Contains(stdout, tc.want) {
			t.Errorf("%s => %d, want %q in:\n%s%s", tc.cmd, code, tc.want, stdout, stderr)
		}
	}
	if code, _, stderr := runWin(e, fsys, psql+` -U postgres -c "select 1"`, nil); code != 2 ||
		!strings.Contains(stderr, `psql: error: connection to server at "localhost" (127.0.0.1), port 5432 failed: fe_sendauth: no password supplied`) {
		t.Errorf("psql without a password => %d %q", code, stderr)
	}
	if code, _, stderr := runWin(e, fsys, "psql --version", nil); code != 1 || !strings.Contains(stderr, "is not recognized") {
		t.Errorf("psql off PATH => %d %q", code, stderr)
	}
	if e.PostgreSQL() == nil {
		t.Error("PostgreSQL() = nil")
	}
}
