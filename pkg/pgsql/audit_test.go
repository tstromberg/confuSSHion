package pgsql

import "testing"

func TestRedactRolePasswords(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`CREATE ROLE "demo" LOGIN PASSWORD 'exam''ple';`, `CREATE ROLE "demo" LOGIN PASSWORD '[redacted]';`},
		{`ALTER USER demo ENCRYPTED PASSWORD E'sample\'value';`, `ALTER USER demo ENCRYPTED PASSWORD '[redacted]';`},
		{`ALTER ROLE demo PASSWORD $tag$sample;value$tag$;`, `ALTER ROLE demo PASSWORD '[redacted]';`},
		{`ALTER ROLE demo PASSWORD U&'sample\0061';`, `ALTER ROLE demo PASSWORD '[redacted]';`},
		{`ALTER ROLE demo PASSWORD N'sample';`, `ALTER ROLE demo PASSWORD '[redacted]';`},
		{"ALTER ROLE demo PASSWORD 'first'\n'second';", "ALTER ROLE demo PASSWORD '[redacted]';"},
		{"ALTER ROLE demo PASSWORD 'trunc", "ALTER ROLE demo PASSWORD '[redacted]'"},
		{"-- database: \"demo\"\nALTER ROLE demo /* option */ PASSWORD 'example';\n-- ALTER ROLE\nCREATE USER another PASSWORD 'sample';\n-- CREATE ROLE\n",
			"-- database: \"demo\"\nALTER ROLE demo /* option */ PASSWORD '[redacted]';\n-- ALTER ROLE\nCREATE USER another PASSWORD '[redacted]';\n-- CREATE ROLE\n"},
		{`ALTER ROLE demo PASSWORD NULL; SELECT 'PASSWORD';`, `ALTER ROLE demo PASSWORD NULL; SELECT 'PASSWORD';`},
		{`ALTER ROLE demo VALID UNTIL 'password';`, `ALTER ROLE demo VALID UNTIL 'password';`},
	} {
		if got := RedactRolePasswords(tc.in); got != tc.want {
			t.Errorf("RedactRolePasswords(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if got := RedactRolePasswords(tc.want); got != tc.want {
			t.Errorf("redaction changed on second pass: %q", got)
		}
	}
}
