package multics

import (
	"strings"
	"testing"
)

func TestWhoForms(t *testing.T) {
	e := newTestEnv(t)
	fsys := newFS(e, "Hollis", "SysAdmin")
	// who.pl1 ends every command invocation with an empty line.
	cases := []struct{ cmd, want, wantErr string }{
		{"who Varga", "Varga.History \n\n", ""},
		{"who nobody", "User not logged in.\n\n", ""},
		{"who -bf", "Lindqvist.Multics \nVarga.History \nHollis.SysAdmin \n\n", ""},
		{"who -nhe", "", "who: Specified control argument is not accepted. -nhe\n"},
		{"hmu -nm", "", "how_many_users: Specified control argument is not accepted. -nm\n"},
	}
	for _, tc := range cases {
		out, errOut := run(t, e, fsys, tc.cmd)
		if out != tc.want || errOut != tc.wantErr {
			t.Errorf("%q:\nstdout=%q\nstderr=%q\nwant   %q\n       %q", tc.cmd, out, errOut, tc.want, tc.wantErr)
		}
	}
	if out, _ := run(t, e, fsys, "hmu .SysAdmin"); !strings.HasSuffix(out, "\n.SysAdmin = 1 + 0*\n") || !strings.HasPrefix(out, "\nMultics MR12.8, load ") {
		t.Errorf("hmu .SysAdmin:\n%q", out)
	}
	out, _ := run(t, e, fsys, "who -a")
	if strings.Contains(out, " D\n") || strings.Contains(out, "SysDaemon D") {
		t.Errorf("who -a flags daemons as disconnected:\n%s", out)
	}
	if !strings.Contains(out, "Utility.SysDaemon \n") {
		t.Errorf("who -a lacks the daemons:\n%s", out)
	}
	long, _ := run(t, e, fsys, "who -lg Lindqvist")
	if !strings.Contains(long, "  none  1.0   Lindqvist.Multics \n") || strings.Contains(long, "Load = ") {
		t.Errorf("who -lg Lindqvist:\n%q", long)
	}
}
