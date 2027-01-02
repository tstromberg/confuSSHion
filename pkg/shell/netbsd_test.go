package shell

import (
	"bytes"
	"strings"
	"testing"
)

// The expectations are read from the source of NetBSD 10's /bin/sh.
func TestNetBSDShell(t *testing.T) {
	for _, tc := range []struct {
		src, out, errs string
		status         int
	}{
		{"nosuch; echo $?", "127\n", "nosuch: not found\n", 0},
		{"./nosuch; echo $?", "127\n", "sh: ./nosuch: not found\n", 0},
		{"fi", "", "sh: 1: Syntax error: \"fi\" unexpected\n", 2},
		{"case x y in", "", "sh: 1: Syntax error: Word \"y\" unexpected (expecting \"in\")\n", 2},
		{"case x averylongwordhere in", "", "sh: 1: Syntax error: Word \"averylongw...\" unexpected (expecting \"in\")\n", 2},
		{"echo 'a", "", "sh: 1: Syntax error: Unterminated quoted string\n", 2},
		{"if true; then echo a", "", "sh: 1: Syntax error: end of file unexpected (expecting \"fi\")\n", 2},
		{"cd /nosuch; echo $?", "2\n", "cd: can't cd to /nosuch\n", 0},
		{"cd /etc && cd - ", "/root\n", "", 0},
		{"cat </nosuch; echo $?", "2\n", "sh: cannot open /nosuch: no such file\n", 0},
		{"echo a >/no/such; echo $?", "2\n", "sh: cannot create /no/such: directory nonexistent\n", 0},
		{"type cd if nosuch :; echo $?", "cd is a shell builtin\nif is a shell keyword\nnosuch: not found\n: is a special shell builtin\n127\n", "", 0},
		{"command -v cd nosuch; echo $?", "cd\n127\n", "", 0},
		{"alias a='b c' d=e; alias; alias q", "alias a='b c'\nalias d=e\n", "alias: q not found\n", 1},
		{"x=\"it's\"; export x; readonly x; readonly -p", "readonly x='it'\\''s'\n", "", 0},
		{"readonly R=1; R=2; echo no", "", "sh: R: is read only\n", 2},
		{"echo ${x:?}; echo no", "", "sh: x: parameter null or not set\n", 2},
		{"echo ${x:?gone}; echo no", "", "gone\n", 2},
		{"set -u; echo $x; echo no", "", "sh: x: parameter not set\n", 2},
		{"echo $((1/0)); echo no", "", "sh: arithmetic expression: division by zero: \"1/0\"\n", 2},
		{"set -o nosuch; echo no", "", "set: Unknown option -o nosuch\n", 2},
		{"set +o", "set -o default\n", "", 0},
		{"set -eo pipefail; set +o", "set -o default -o errexit -o pipefail\n", "", 0},
		{"trap 'echo bye' EXIT; trap; trap '' INT QUIT; trap", "trap -- 'echo bye' EXIT\ntrap -- '' INT QUIT\ntrap -- 'echo bye' EXIT\nbye\n", "", 0},
		{"trap x NOSUCH; echo $?", "1\n", "trap: 'NOSUCH' bad condition\n", 0},
		{"shift 3; echo no", "", "shift: can't shift that many\n", 2},
		{"umask 9; echo $?; umask 77; umask", "2\n0077\n", "umask: Not a valid octal number: '9'\n", 0},
		{"ulimit -n; ulimit -ts", "128\n512\n", "", 0},
		{"[ a -eq 1 ]; echo $?", "2\n", "[: 'a': bad number\n", 0},
		{"[ a", "", "[: missing ]\n", 2},
		{"if then echo; fi; { }; echo ok", "\nok\n", "", 0},
		{"echo -e 'a\\tb'; echo 'a\\tb'", "a\tb\na\\tb\n", "", 0},
	} {
		s, _, _ := newTestShell(t)
		if err := s.FS.WriteFile("/netbsd", []byte("kernel"), 0o644, false); err != nil {
			t.Fatal(err)
		}
		s.Cmds["/bin/sh"] = AshSh
		var out, errs bytes.Buffer
		s.Stdout, s.Stderr, s.Stdin = &out, &errs, strings.NewReader("")
		status := AshSh(t.Context(), &Proc{
			Args: []string{"sh", "-c", tc.src}, Env: s.env(), Sh: s,
			Stdin: s.Stdin, Stdout: &out, Stderr: &errs, PID: 99,
		})
		if out.String() != tc.out || errs.String() != tc.errs || status != tc.status {
			t.Errorf("%q:\n got %q, %q, %d\nwant %q, %q, %d", tc.src, out.String(), errs.String(), status, tc.out, tc.errs, tc.status)
		}
	}
}
