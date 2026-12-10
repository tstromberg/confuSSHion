package unixcmd

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

func TestPSFormat(t *testing.T) {
	h := host(Linux)
	mem := Memory{TotalKB: 1048576}
	procs := func(p *shell.Proc) []Proc {
		return []Proc{
			{PID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "systemd", Args: "/sbin/init splash", CPU: 14 * time.Second},
			{PID: 912, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "sshd", Args: "sshd: /usr/sbin/sshd -D"},
			{PID: p.Sh.PID, PPID: 912, User: p.Sh.FS.User, TTY: SessionTTY(p), Stat: "Ss", Cmd: "bash", Args: "-bash", Start: p.Sh.Login},
		}
	}
	lstart := h.Boot.UTC().Format("Mon Jan _2 15:04:05 2006")
	tests := []struct {
		cmd, want string
		code      int
	}{
		// Each want is the whole output; verified against procps-ng 4.0.4.
		{"ps -o lstart= -p 1", lstart + "\n", 0},
		{"ps -o pid,ppid,comm -p 1", "    PID    PPID COMMAND\n      1       0 systemd\n", 0},
		{"ps -o pid= -o comm= -p 1,912", "      1 systemd\n    912 sshd\n", 0},
		{"ps -p1 -o etime=", "03-02:05:00\n", 0},
		{"ps -o etimes= -p 1", " 266700\n", 0}, // the column keeps its width without a header
		{"ps -o pid,cmd=COMMAND -p 1", "    PID COMMAND\n      1 /sbin/init splash\n", 0},
		{"ps -o user:20,pid -p 1", "USER                     PID\nroot                       1\n", 0},
		{"ps -C sshd -o pid=,cmd=", "    912 sshd: /usr/sbin/sshd -D\n", 0},
		{"ps --ppid 912 -o pid=", "    100\n", 0},
		{"ps h -o pid -p 1", "      1\n", 0},
		{"ps -o pid,lstart -p 1 --no-headers", "      1 " + lstart + "\n", 0},
		{"ps -p 99999", "    PID TTY          TIME CMD\n", 1},
		{"ps -o pid,uid,state,time -p 1", "    PID   UID S     TIME\n      1     0 S 00:00:14\n", 0},
	}
	for _, tt := range tests {
		out, errOut, code := run(t, PS(h, mem, procs), "ps", tt.cmd, false)
		if out != tt.want || code != tt.code {
			t.Errorf("%s = %q (err %q, code %d), want %q (code %d)", tt.cmd, out, errOut, code, tt.want, tt.code)
		}
	}
	out, errOut, code := run(t, PS(h, mem, procs), "ps", "ps -o bogus -p 1", false)
	if out != "" || code != 1 || !strings.HasPrefix(errOut, "error: unknown user-defined format specifier \"bogus\"\n\nUsage:\n ps [options]\n") {
		t.Errorf("ps -o bogus = %q (err %q, code %d)", out, errOut, code)
	}
}

func TestBSDPSFormat(t *testing.T) {
	h := host(Darwin)
	tt := BSDTTY{Header: "TT", None: "??", Session: "ttys000"}
	procs := func(*shell.Proc) []Proc {
		return []Proc{{PID: 1, User: "root", TTY: "??", Stat: "Ss", Cmd: "launchd", Args: "/sbin/launchd", CPU: 6358800 * time.Millisecond}}
	}
	lstart := h.Boot.UTC().Format("Mon Jan _2 15:04:05 2006")
	tests := []struct {
		cmd, want string
		code      int
	}{
		// Each want is the whole output, in the layout macOS 27 prints.
		{"ps -o lstart= -p 1", lstart + "    \n", 0},
		{"ps -o etime= -p 1", "03-02:05:00\n", 0},
		{"ps -o pid= -o comm= -p 1", "    1 /sbin/launchd\n", 0},
		{"ps -p 1", "  PID TTY           TIME CMD\n    1 ??       105:58.80 /sbin/launchd\n", 0},
		{"ps -o pid,ucomm,stat -p 1", "  PID UCOMM   STAT\n    1 launchd Ss\n", 0},
		{"ps -o pid -p 99999", "  PID\n", 1},
	}
	for _, tc := range tests {
		out, errOut, code := run(t, BSDPS(h, 8<<20, tt, procs), "ps", tc.cmd, false)
		if out != tc.want || code != tc.code {
			t.Errorf("%s = %q (err %q, code %d), want %q (code %d)", tc.cmd, out, errOut, code, tc.want, tc.code)
		}
	}
	if _, errOut, code := run(t, BSDPS(h, 8<<20, tt, procs), "ps", "ps -o bogus -p 1", false); code != 1 ||
		!strings.HasPrefix(errOut, "ps: bogus: keyword not found\nps: no valid keywords; valid keywords:\n") {
		t.Errorf("ps -o bogus = err %q, code %d", errOut, code)
	}
}

func TestWhoLayouts(t *testing.T) {
	tests := []struct {
		style Style
		who   WhoLayout
		want  string
	}{
		{Darwin, WhoFreeBSD, "                 system boot  "},
		{BSD, WhoNetBSD, "reboot   ~        "},
		{Linux, Who44BSD, "         system boot  "},
	}
	for _, tt := range tests {
		h := host(tt.style)
		h.Who = tt.who
		out, _, code := run(t, Who(h), "who", "who -b", false)
		if code != 0 || !strings.HasPrefix(out, tt.want) {
			t.Errorf("who -b (style %d, layout %d) = %q, want prefix %q", tt.style, tt.who, out, tt.want)
		}
	}
	h := host(BSD) // Rhapsody's 4.4BSD-Lite who has no -b
	if _, errOut, code := run(t, Who(h), "who", "who -b", false); code != 1 || !strings.HasPrefix(errOut, "who: illegal option -- b") {
		t.Errorf("4.4BSD who -b = err %q, code %d", errOut, code)
	}
	h = host(Darwin)
	h.Who = WhoFreeBSD
	before := time.Now().UTC()
	out, _, _ := run(t, Who(h), "who", "who", true)
	row := func(at time.Time) string {
		return "root             pts/0        " + at.Format("Jan _2 15:04") + " (203.0.113.9)\n"
	}
	if out != row(before) && out != row(before.Add(time.Minute)) { // the login may fall in the next minute
		t.Errorf("macOS who = %q, want %q", out, row(before))
	}
}

// TestSysVWhoRecords checks the SVR4 who options that read utmp's boot and
// run-level records rather than login entries.
func TestSysVWhoRecords(t *testing.T) {
	h := host(SysV)
	h.RunLevel = '3'
	if out, _, _ := run(t, Who(h), "who", "who -r", false); !regexp.MustCompile(`^   \.       run-level 3  \w{3} [ \d]\d \d\d:\d\d     3      0  S\n$`).MatchString(out) {
		t.Errorf("who -r = %q", out)
	}
	if out, _, _ := run(t, Who(h), "who", "who -q", true); out != "root\n# users=1\n" {
		t.Errorf("who -q = %q", out)
	}
	out, _, _ := run(t, Who(h), "who", "who -a", true)
	if lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n"); len(lines) != 3 ||
		!strings.Contains(lines[0], "system boot") || !strings.Contains(lines[1], "run-level 3") || !strings.HasPrefix(lines[2], "root ") {
		t.Errorf("who -a = %q, want boot, run-level and login records", out)
	}
	h.RunLevel = 0
	if out, _, _ := run(t, Who(h), "who", "who -r", false); out != "" {
		t.Errorf("who -r without a run level = %q, want nothing", out)
	}
}
