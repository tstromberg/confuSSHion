package unixcmd

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

type fakeTTY struct{}

func (fakeTTY) ReadLine() (string, error)           { return "", nil }
func (fakeTTY) ReadPassword(string) (string, error) { return "", nil }
func (fakeTTY) SetPrompt(string)                    {}

// run executes cmd as user on a shell where name runs fn, returning stdout,
// stderr, and the exit status.
func run(t *testing.T, fn shell.Command, name, cmd string, tty bool) (stdout, stderr string, code int) {
	t.Helper()
	return runAs(t, "root", fn, name, cmd, tty)
}

// runAs is run as user.
func runAs(t *testing.T, user string, fn shell.Command, name, cmd string, tty bool) (stdout, stderr string, code int) {
	t.Helper()
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":                {Mode: fs.ModeDir | 0o755},
		"/usr":             {Mode: fs.ModeDir | 0o755},
		"/usr/bin":         {Mode: fs.ModeDir | 0o755},
		"/usr/bin/" + name: {Mode: 0o755, Size: 1},
		"/root":            {Mode: fs.ModeDir | 0o700},
	})
	if err != nil {
		t.Fatalf("NewBase: %v", err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: user, Group: user}
	fsys.SetMeta(env.MetaPeer, "203.0.113.9:50122")
	sh := shell.New(fsys, 100, "/root", map[string]string{"PATH": "/usr/bin"})
	var out, errb strings.Builder
	sh.Stdout, sh.Stderr, sh.Stdin = &out, &errb, strings.NewReader("")
	if tty {
		sh.TTY = fakeTTY{}
	}
	sh.Cmds = map[string]shell.Command{"/usr/bin/" + name: fn}
	if tty {
		sh.Run(t.Context(), cmd) // RunCommand is the non-interactive path and drops the TTY
		return out.String(), errb.String(), sh.Status
	}
	code = sh.RunCommand(t.Context(), cmd)
	return out.String(), errb.String(), code
}

func host(style Style) *Host {
	return &Host{
		Style:    style,
		Hostname: "web01",
		Domain:   "example.net",
		Kernel:   Kernel{Name: "Linux", Release: "6.1.0", Version: "#1 SMP", Machine: "x86_64", OS: "GNU/Linux"},
		Boot:     time.Now().Add(-(3*24*time.Hour + 2*time.Hour + 5*time.Minute)),
		Load:     [3]float64{0.08, 0.12, 0.09},
		JumpIP:   "10.0.0.2",
		Procps:   "4.0.4",
		BadFlag:  "uptime: illegal option -- %c\nusage: uptime",
	}
}

func TestUptime(t *testing.T) {
	legacy := host(LinuxLegacy)
	legacy.Procps = "3.2.8"
	tests := []struct {
		name   string
		h      *Host
		cmd    string
		tty    bool
		out    string // regexp
		errOut string // regexp
		code   int
	}{
		{"ng", host(Linux), "uptime", true, `^ \d\d:\d\d:\d\d up 3 days,  2:0[45],  1 user,  load average: \d+\.\d\d, \d+\.\d\d, \d+\.\d\d\n$`, `^$`, 0},
		{"ng no tty", host(Linux), "uptime", false, ` 0 users, `, `^$`, 0},
		{"ng pretty", host(Linux), "uptime -p", false, `^up 3 days, 2 hours, [45] minutes\n$`, `^$`, 0},
		{"ng since", host(Linux), "uptime --since", false, `^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\n$`, `^$`, 0},
		{"ng version", host(Linux), "uptime -V", false, `^uptime from procps-ng 4\.0\.4\n$`, `^$`, 0},
		{"ng bad", host(Linux), "uptime -x", false, `^$`, `^uptime: invalid option -- 'x'\n\nUsage:\n uptime \[options\]`, 1},
		{"ng bad long", host(Linux), "uptime --nope", false, `^$`, `^uptime: unrecognized option '--nope'\n`, 1},
		{"legacy", legacy, "uptime", true, `^ \d\d:\d\d:\d\d up 3 days,  2:0[45],  1 user,  load average: `, `^$`, 0},
		{"legacy -p", legacy, "uptime -p", false, `^$`, `^usage: uptime \[-V\]\n    -V    display version\n$`, 1},
		{"legacy -V", legacy, "uptime -V", false, `^procps version 3\.2\.8\n$`, `^$`, 0},
		{"bsd", host(BSD), "uptime", true, `^[ 1]\d:\d\d[AP]M  up 3 days,  2:0[45], 1 user, load averages: \d+\.\d\d, \d+\.\d\d, \d+\.\d\d\n$`, `^$`, 0},
		{"bsd bad", host(BSD), "uptime -p", false, `^$`, `^uptime: illegal option -- p\nusage: uptime\n$`, 1},
		{"bsd43", host(BSD43), "uptime", true, `^ [ 1]\d:\d\d[ap]m  up 3 days,  2:0[45],  1 user,  load average: \d+\.\d\d, \d+\.\d\d, \d+\.\d\d\n$`, `^$`, 0},
		{"darwin", host(Darwin), "uptime", true, `^[ 12]\d:\d\d  up 3 days,  2:0[45], 1 user, load averages: \d+\.\d\d \d+\.\d\d \d+\.\d\d\n$`, `^$`, 0},
		{"sysv", host(SysV), "uptime", true, `^ [ 1]\d:\d\d[ap]m  up 3 day\(s\),  2:0[45],  1 user,  load average: `, `^$`, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, errOut, code := run(t, Uptime(tt.h), "uptime", tt.cmd, tt.tty)
			if code != tt.code || !regexp.MustCompile(tt.out).MatchString(out) || !regexp.MustCompile(tt.errOut).MatchString(errOut) {
				t.Errorf("%s = (%d, %q, %q), want (%d, /%s/, /%s/)", tt.cmd, code, out, errOut, tt.code, tt.out, tt.errOut)
			}
		})
	}
}

func TestUptimeLineShortSpans(t *testing.T) {
	h := host(Linux)
	h.Boot = time.Now().Add(-7 * time.Minute)
	if got := UptimeLine(h, 2); !strings.Contains(got, " up 7 min,  2 users,") {
		t.Errorf("Linux UptimeLine = %q, want 7 min and 2 users", got)
	}
	h.Style = BSD
	h.Boot = time.Now().Add(-(24*time.Hour + 3*time.Hour + 30*time.Second))
	if got := UptimeLine(h, 1); !strings.Contains(got, " up 1 day, 3 hrs, 1 user,") {
		t.Errorf("BSD UptimeLine = %q, want 1 day, 3 hrs", got)
	}
}

func TestWAndWho(t *testing.T) {
	h := host(Linux)
	out, _, _ := run(t, W(h), "w", "w", true)
	if !strings.Contains(out, "PCPU  WHAT\n") || !strings.Contains(out, "root     pts/0    203.0.113.9") {
		t.Errorf("w = %q, want procps-ng 4 header and peer address", out)
	}
	if out, _, _ = run(t, W(h), "w", "w", false); strings.Contains(out, "pts/0") || !strings.Contains(out, " 0 users,") {
		t.Errorf("non-interactive w = %q, want no sessions", out)
	}
	if out, _, _ = run(t, W(h), "w", "w -h", true); strings.Contains(out, "load average") {
		t.Errorf("w -h = %q, want no header", out)
	}
	if out, _, _ = run(t, Who(h), "who", "who", true); !regexp.MustCompile(`^root     pts/0        \d{4}-\d\d-\d\d \d\d:\d\d \(203\.0\.113\.9\)\n$`).MatchString(out) {
		t.Errorf("who = %q", out)
	}
	if out, _, _ = run(t, Who(h), "who", "who", false); out != "" {
		t.Errorf("non-interactive who = %q, want empty", out)
	}
}

func TestUname(t *testing.T) {
	h := host(Linux)
	tests := []struct{ cmd, out, errOut string }{
		{"uname", "Linux\n", ""},
		{"uname -a", "Linux web01 6.1.0 #1 SMP x86_64 GNU/Linux\n", ""},
		{"uname -p", "unknown\n", ""},
		{"uname -nrm", "web01 6.1.0 x86_64\n", ""},
		{"uname -x", "", "uname: invalid option -- 'x'\nTry 'uname --help' for more information.\n"},
		{"uname foo", "", "uname: extra operand 'foo'\nTry 'uname --help' for more information.\n"},
	}
	for _, tt := range tests {
		out, errOut, _ := run(t, Uname(h), "uname", tt.cmd, false)
		if out != tt.out || errOut != tt.errOut {
			t.Errorf("%s = (%q, %q), want (%q, %q)", tt.cmd, out, errOut, tt.out, tt.errOut)
		}
	}
	h.Kernel.Processor, h.Kernel.Platform = "x86_64", "x86_64"
	if out, _, _ := run(t, Uname(h), "uname", "uname -a", false); out != "Linux web01 6.1.0 #1 SMP x86_64 x86_64 x86_64 GNU/Linux\n" {
		t.Errorf("RHEL uname -a = %q", out)
	}
	h.Style = LinuxLegacy
	if _, errOut, _ := run(t, Uname(h), "uname", "uname foo", false); errOut != "uname: extra operand `foo'\nTry `uname --help' for more information.\n" {
		t.Errorf("coreutils 8.4 uname foo stderr = %q", errOut)
	}
}

func TestFree(t *testing.T) {
	mem := Memory{TotalKB: 16334848, FreeKB: 11842600, BuffersKB: 184200, CachedKB: 2640120, AvailableKB: 14000000, SwapTotalKB: 8388604, SwapFreeKB: 8388604}
	out, _, _ := run(t, Free(host(LinuxLegacy), mem), "free", "free", false)
	if !strings.Contains(out, "-/+ buffers/cache:    1667928   14666920\n") {
		t.Errorf("procps 3.2 free = %q", out)
	}
	if _, errOut, code := run(t, Free(host(LinuxLegacy), mem), "free", "free -h", false); code != 1 ||
		!strings.HasPrefix(errOut, "free: invalid option -- 'h'\nusage: free [-b|-k|-m|-g]") {
		t.Errorf("procps 3.2 free -h = (%d, %q), want invalid option", code, errOut)
	}
	out, _, _ = run(t, Free(host(Linux), mem), "free", "free -h", false)
	if !strings.Contains(out, "Mem:            15Gi") || !strings.Contains(out, "          0B") {
		t.Errorf("procps-ng free -h = %q", out)
	}
}

func TestLspci(t *testing.T) {
	devs := []PCIDevice{
		{Slot: "01:00.0", Class: "Ethernet controller", ClassID: "0200", Desc: "Intel Corporation I350 (rev 01)", ID: "8086:1521", Driver: "igb"},
		{Slot: "02:00.0", Class: "VGA compatible controller", ClassID: "0300", Desc: "NVIDIA Corporation GB202GL (rev a1)", ID: "10de:2bb1", Driver: "nvidia"},
	}
	tests := []struct{ cmd, out string }{
		{"lspci -s 01:00.0", "01:00.0 Ethernet controller: Intel Corporation I350 (rev 01)\n"},
		{"lspci -n -s 01:00.0", "01:00.0 0200: 8086:1521 (rev 01)\n"},
		{"lspci -nn -d 10de:", "02:00.0 VGA compatible controller [0300]: NVIDIA Corporation GB202GL [10de:2bb1] (rev a1)\n"},
		{"lspci -k -s 01:00.0", "01:00.0 Ethernet controller: Intel Corporation I350 (rev 01)\n\tKernel driver in use: igb\n\tKernel modules: igb\n"},
	}
	for _, tt := range tests {
		if out, _, _ := run(t, Lspci(devs), "lspci", tt.cmd, false); out != tt.out {
			t.Errorf("%s = %q, want %q", tt.cmd, out, tt.out)
		}
	}
}

func TestHumanKB(t *testing.T) {
	for kb, want := range map[int]string{0: "0B", 65685280: "62Gi", 4404019: "4.2Gi", 26624: "26Mi", 1024000: "1.0Gi", 1022976: "999Mi", 900: "900Ki"} {
		if got := humanKB(kb); got != want {
			t.Errorf("humanKB(%d) = %q, want %q", kb, got, want)
		}
	}
}

func TestRootPower(t *testing.T) {
	cmd := RootPower("%s: Operation not permitted", "Shutdown NOW!")
	out, errOut, code := run(t, cmd, "reboot", "reboot", false)
	if code != 0 || out != "Shutdown NOW!\n" || errOut != "" {
		t.Errorf("root reboot = (%d, %q, %q), want the banner", code, out, errOut)
	}
	out, errOut, code = runAs(t, "deploy", cmd, "reboot", "reboot", false)
	if code != 1 || out != "" || errOut != "reboot: Operation not permitted\n" {
		t.Errorf("user reboot = (%d, %q, %q), want refusal", code, out, errOut)
	}
}

func TestHostnameAndUnameInfo(t *testing.T) {
	h := host(Linux)
	h.Addrs = []string{"192.0.2.10", "10.1.2.3"}
	h.Coreutils = "9.4"
	tests := []struct {
		fn       shell.Command
		name     string
		cmd, out string
	}{
		{Hostname(h), "hostname", "hostname", "web01\n"},
		{Hostname(h), "hostname", "hostname -f", "web01.example.net\n"},
		{Hostname(h), "hostname", "hostname -I", "192.0.2.10 10.1.2.3 \n"},
		{Hostname(h), "hostname", "hostname -i", "192.0.2.10 10.1.2.3\n"}, // no /etc/hosts entry
		{Uname(h), "uname", "uname --version", "uname (GNU coreutils) 9.4\nCopyright (C) 2023 Free Software Foundation, Inc.\n"},
		{Uname(h), "uname", "uname --help", "Usage: uname [OPTION]...\n"},
	}
	for _, tt := range tests {
		if out, _, _ := run(t, tt.fn, tt.name, tt.cmd, false); !strings.HasPrefix(out, tt.out) {
			t.Errorf("%s = %q, want prefix %q", tt.cmd, out, tt.out)
		}
	}
}

func TestPSAndTop(t *testing.T) {
	h := host(Linux)
	mem := Memory{TotalKB: 1048576, FreeKB: 524288, AvailableKB: 786432}
	procs := func(p *shell.Proc) []Proc {
		return []Proc{
			{PID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "systemd", Args: "/sbin/init", VSZKB: 22410, RSSKB: 12180, SHRKB: 6090, CPU: 14 * time.Second},
			{PID: p.Sh.PID, PPID: 1, User: p.Sh.FS.User, TTY: SessionTTY(p), Stat: "Ss", Cmd: "bash", Args: "-bash", Start: time.Now()},
		}
	}
	tests := []struct {
		cmd  string
		want []string // substrings
		not  []string
	}{
		{"ps -e", []string{"      1 ?        00:00:14 systemd\n"}, nil},
		{"ps -ef", []string{"UID          PID    PPID  C STIME TTY          TIME CMD\n", "root           1       0  0 "}, nil},
		{"ps aux", []string{"USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n", " 22410 12180 ?        Ss   ", "   0:14 /sbin/init\n"}, nil},
		{"ps -auxwm", []string{"USER         PID %CPU %MEM", "   0:14 /sbin/init\n"}, nil},
		{"ps ax", []string{"    PID TTY      STAT   TIME COMMAND\n", "      1 ?        Ss     0:14 /sbin/init\n"}, nil},
		{"top -bn1", []string{"top - ", "MiB Mem :   1024.0 total,    512.0 free,    256.0 used,      0.0 buff/cache     \n", "      1 root      20   0   22410  12180   6090 S   0.0   1.2   0:14.00 systemd\n"}, nil},
	}
	for _, tt := range tests {
		fn, name := PS(h, mem, procs), "ps"
		if strings.HasPrefix(tt.cmd, "top") {
			fn, name = Top(h, mem, procs), "top"
		}
		out, errOut, _ := run(t, fn, name, tt.cmd, false)
		for _, w := range tt.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s = %q (err %q), want %q", tt.cmd, out, errOut, w)
			}
		}
		for _, w := range tt.not {
			if strings.Contains(out, w) {
				t.Errorf("%s = %q, want no %q", tt.cmd, out, w)
			}
		}
	}
	// Bare ps selects the caller's processes on its terminal (none, for an exec).
	if out, _, _ := runAs(t, "deploy", PS(h, mem, procs), "ps", "ps", false); out != "    PID TTY          TIME CMD\n    100 ?        00:00:00 bash\n" {
		t.Errorf("ps as deploy = %q, want only the shell", out)
	}
	if out, _, _ := runAs(t, "deploy", PS(h, mem, procs), "ps", "ps -u root", false); out != "    PID TTY          TIME CMD\n      1 ?        00:00:14 systemd\n" {
		t.Errorf("ps -u root as deploy = %q, want only systemd", out)
	}
	// BSD ps x as non-root shows only that user's processes (with or without TTY), never root daemons.
	psXProcs := func(p *shell.Proc) []Proc {
		return []Proc{
			{PID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "systemd", Args: "/sbin/init", CPU: 14 * time.Second},
			{PID: 912, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "sshd", Args: "sshd: /usr/sbin/sshd -D"},
			{PID: 99, PPID: 912, User: "deploy", TTY: "?", Stat: "S", Cmd: "sshd", Args: "sshd: deploy@pts/0"},
			{PID: 100, PPID: 99, User: "deploy", TTY: "pts/0", Stat: "Ss", Cmd: "bash", Args: "-bash"},
			{PID: 101, PPID: 100, User: "deploy", TTY: "pts/0", Stat: "R+", Cmd: "ps", Args: "ps x"},
		}
	}
	if out, _, _ := runAs(t, "deploy", PS(h, mem, psXProcs), "ps", "ps x", true); strings.Contains(out, "/sbin/init") || !strings.Contains(out, "sshd: deploy@pts/0") || !strings.Contains(out, "-bash") {
		t.Errorf("ps x as deploy = %q, want only deploy procs (including no-TTY sshd) and no root procs", out)
	}
	if out, _, _ := runAs(t, "deploy", PS(h, mem, psXProcs), "ps", "ps a", true); strings.Contains(out, "/sbin/init") || strings.Contains(out, "sshd: deploy@pts/0") || !strings.Contains(out, "-bash") {
		t.Errorf("ps a as deploy = %q, want only TTY procs", out)
	}
	if out, _, _ := runAs(t, "deploy", PS(h, mem, psXProcs), "ps", "ps ax", true); !strings.Contains(out, "/sbin/init") || !strings.Contains(out, "sshd: deploy@pts/0") {
		t.Errorf("ps ax as deploy = %q, want all procs", out)
	}
	if _, errOut, code := run(t, Top(h, mem, procs), "top", "top", false); code != 1 || errOut == "" {
		t.Errorf("non-interactive top = (%d, %q), want a tty error", code, errOut)
	}
	legacy := host(LinuxLegacy)
	out, _, _ := run(t, PS(legacy, mem, procs), "ps", "ps -ef", false)
	if !strings.HasPrefix(out, "UID        PID  PPID  C STIME TTY          TIME CMD\n") {
		t.Errorf("procps 3.2 ps -ef = %q", out)
	}
	out, _, _ = run(t, Top(legacy, mem, procs), "top", "top -b", false)
	if !strings.Contains(out, "\n    1 root      20   0 22410  11m 6090 S  0.0  1.2   0:14.00 systemd\n") {
		t.Errorf("procps 3.2 top = %q", out)
	}
}

func TestBSDPS(t *testing.T) {
	h := host(BSD)
	tt := BSDTTY{Header: "TT", None: "-", Session: "0"}
	procs := func(p *shell.Proc) []Proc {
		return append([]Proc{
			{PID: 1, User: "root", TTY: "-", Stat: "ILs", Cmd: "init", Args: "/sbin/init", VSZKB: 12840, RSSKB: 1240, CPU: 1140 * time.Millisecond},
			{PID: 52817, User: "_postgresql", TTY: "-", Stat: "I", Cmd: "postgres", Args: "postgres: checkpointer", VSZKB: 1, RSSKB: 1},
		}, LoginProcs(p, tt, "sh", "-sh (sh)", 14120, 3420)...)
	}
	out, _, _ := run(t, BSDPS(h, 32<<20, tt, procs), "ps", "ps aux", false)
	for _, want := range []string{
		"USER          PID %CPU %MEM   VSZ  RSS TT STAT STARTED    TIME COMMAND\n", // columns fit the widest cell
		"root            1  0.0  0.0 12840 1240 -  ILs  ",
		"0:01.14 /sbin/init\n",
		"_postgresql 52817 ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("ps aux = %q, want %q", out, want)
		}
	}
	// Bare ps lists only the caller's processes on a terminal: none for an exec.
	if out, _, _ := run(t, BSDPS(h, 32<<20, tt, procs), "ps", "ps", false); out != "  PID TT STAT TIME COMMAND\n" {
		t.Errorf("non-interactive ps = %q, want the header only", out)
	}
	if out, _, _ := run(t, BSDPS(h, 32<<20, tt, procs), "ps", "ps -ax", false); !strings.Contains(out, "    1 -  ILs  0:01.14 /sbin/init\n") {
		t.Errorf("ps -ax = %q", out)
	}
}

func TestBSDStarted(t *testing.T) {
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		ago  time.Duration
		want string
	}{
		{5 * time.Hour, "10:00AM"},
		{14 * time.Hour, " 1:00AM"},
		{3 * 24 * time.Hour, "Thu03PM"},
		{40 * 24 * time.Hour, "27Oct26"},
		{62 * 24 * time.Hour, " 5Oct26"},
	} {
		if got := bsdStarted(now.Add(-tt.ago), now); got != tt.want {
			t.Errorf("bsdStarted(-%v) = %q, want %q", tt.ago, got, tt.want)
		}
	}
}

func TestBSDWAndHostname(t *testing.T) {
	h := host(BSD)
	if out, _, _ := run(t, BSDW(h, "p0", 17, "0"), "w", "w", true); !strings.Contains(out, "USER    TTY FROM              LOGIN@  IDLE WHAT\nroot    p0  ") ||
		!strings.HasSuffix(out, "     0 w\n") {
		t.Errorf("w = %q", out)
	}
	for _, tt := range []struct {
		fqdn bool
		cmd  string
		want string
	}{
		{true, "hostname", "web01.example.net\n"},
		{true, "hostname -s", "web01\n"},
		{false, "hostname", "web01\n"},
	} {
		if out, _, _ := run(t, BSDHostname(h, tt.fqdn), "hostname", tt.cmd, false); out != tt.want {
			t.Errorf("%s (fqdn=%v) = %q, want %q", tt.cmd, tt.fqdn, out, tt.want)
		}
	}
}

func TestPrintLscpuFlat(t *testing.T) {
	lines := []string{
		"Architecture:             x86_64",
		"Vendor ID:                GenuineIntel",
		"  Model name:             Xeon",
		"    Thread(s) per core:   1",
		"Caches (sum of all):",
		"  L1d:                    192 KiB (4 instances)",
		"Vulnerabilities:",
		"  Spectre v1:             Mitigation; usercopy/swapgs barriers",
	}
	out, _, _ := run(t, Lscpu(lines), "lscpu", "lscpu", false)
	want := "Architecture:             x86_64\n" +
		"Vendor ID:                GenuineIntel\n" +
		"Model name:               Xeon\n" +
		"Thread(s) per core:       1\n" +
		"L1d cache:                192 KiB (4 instances)\n" +
		"Vulnerability Spectre v1: Mitigation; usercopy/swapgs barriers\n"
	if out != want {
		t.Errorf("piped lscpu =\n%s\nwant\n%s", out, want)
	}
	tree := "Architecture:           x86_64\n" +
		"Vendor ID:              GenuineIntel\n" +
		"  Model name:           Xeon\n" +
		"    Thread(s) per core: 1\n" +
		"Caches (sum of all):    \n" +
		"  L1d:                  192 KiB (4 instances)\n" +
		"Vulnerabilities:        \n" +
		"  Spectre v1:           Mitigation; usercopy/swapgs barriers\n"
	if out, _, _ := run(t, Lscpu(lines), "lscpu", "lscpu", true); out != tree {
		t.Errorf("lscpu on a terminal =\n%s\nwant\n%s", out, tree)
	}
}

func TestFreeVersionAndSReclaimable(t *testing.T) {
	h := host(Linux)
	h.Procps = "4.0.7"
	mem := Memory{
		TotalKB:        131773716,
		FreeKB:         40141028,
		SharedKB:       3289848,
		BuffersKB:      132772,
		CachedKB:       7900276,
		SReclaimableKB: 13163864,
		AvailableKB:    64230292,
		SwapTotalKB:    1000444,
		SwapFreeKB:     944548,
	}
	if out, _, rc := run(t, Free(h, mem), "free", "free -V", false); rc != 0 || out != "free from procps-ng 4.0.7\n" {
		t.Errorf("free -V = (%d, %q), want (0, %q)", rc, out, "free from procps-ng 4.0.7\n")
	}
	out, _, rc := run(t, Free(h, mem), "free", "free -m", false)
	if rc != 0 || !strings.Contains(out, "128685") || !strings.Contains(out, "65960") || !strings.Contains(out, "20700") {
		t.Errorf("free -m = (%d, %q), want total=128685 used=65960 buff/cache=20700", rc, out)
	}
	legacy := host(LinuxLegacy)
	legacy.Procps = "3.2.8"
	if out, _, rc := run(t, Free(legacy, mem), "free", "free -V", false); rc != 0 || out != "procps version 3.2.8\n" {
		t.Errorf("legacy free -V = (%d, %q), want (0, %q)", rc, out, "procps version 3.2.8\n")
	}
}

func TestDmidecodeMultiType(t *testing.T) {
	dmi := DMI{
		Version:          "3.7",
		SMBIOSVersion:    "3.0.0",
		Manufacturer:     "System manufacturer",
		Product:          "System Product Name",
		Extra:            []string{"Version: System Version", "UUID: 317348c0-79fe-11e7-82cc-107b4491394e"},
		BIOSVendor:       "American Megatrends Inc.",
		BIOSVersion:      "1901",
		BIOSDate:         "05/10/2019",
		BaseboardVendor:  "ASUSTeK COMPUTER INC.",
		BaseboardProduct: "ROG ZENITH EXTREME",
		BaseboardExtra:   []string{"Version: Rev 1.xx"},
	}
	out, _, rc := run(t, Dmidecode(dmi), "dmidecode", "dmidecode -t bios -t system -t baseboard", false)
	if rc != 0 {
		t.Fatalf("dmidecode multi-type rc=%d", rc)
	}
	for _, want := range []string{
		"# dmidecode 3.7",
		"SMBIOS 3.0.0 present.",
		"Platform Firmware Information",
		"Vendor: American Megatrends Inc.",
		"Version: 1901",
		"System Information",
		"Product Name: System Product Name",
		"Base Board Information",
		"Manufacturer: ASUSTeK COMPUTER INC.",
		"Product Name: ROG ZENITH EXTREME",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dmidecode output missing %q:\n%s", want, out)
		}
	}
	if out, _, rc := run(t, Dmidecode(dmi), "dmidecode", "dmidecode -s system-uuid", false); rc != 0 || out != "317348c0-79fe-11e7-82cc-107b4491394e\n" {
		t.Errorf("dmidecode -s system-uuid = (%d, %q)", rc, out)
	}
}

func TestNproc(t *testing.T) {
	h := host(Linux)
	h.Coreutils = "8.32"
	legacy := host(LinuxLegacy)
	legacy.Coreutils = "8.4"

	tests := []struct {
		name   string
		h      *Host
		cpus   int
		cmd    string
		out    string
		errOut string
		code   int
	}{
		{"bare", h, 16, "nproc", "16\n", "", 0},
		{"all", h, 16, "nproc --all", "16\n", "", 0},
		{"ignore eq", h, 16, "nproc --ignore=2", "14\n", "", 0},
		{"ignore space", h, 16, "nproc --ignore 5", "11\n", "", 0},
		{"ignore clamp", h, 16, "nproc --ignore=99", "1\n", "", 0},
		{"omp num threads", h, 16, "OMP_NUM_THREADS=4,2 nproc", "4\n", "", 0},
		{"omp all ignores env", h, 16, "OMP_NUM_THREADS=4 nproc --all", "16\n", "", 0},
		{"omp thread limit", h, 16, "OMP_THREAD_LIMIT=6 nproc", "6\n", "", 0},
		{"version", h, 16, "nproc --version", "nproc (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\n", "", 0},
		{"help", h, 16, "nproc --help", "Usage: nproc [OPTION]...\n", "", 0},
		{"bad short", h, 16, "nproc -x", "", "nproc: invalid option -- 'x'\nTry 'nproc --help' for more information.\n", 1},
		{"bad long", h, 16, "nproc --nope", "", "nproc: unrecognized option '--nope'\nTry 'nproc --help' for more information.\n", 1},
		{"extra operand", h, 16, "nproc extra", "", "nproc: extra operand 'extra'\nTry 'nproc --help' for more information.\n", 1},
		{"after double dash", h, 16, "nproc -- --help", "", "nproc: extra operand '--help'\nTry 'nproc --help' for more information.\n", 1},
		{"missing ignore arg", h, 16, "nproc --ignore", "", "nproc: option '--ignore' requires an argument\nTry 'nproc --help' for more information.\n", 1},
		{"bad ignore val", h, 16, "nproc --ignore=abc", "", "nproc: invalid number: 'abc'\n", 1},
		{"neg ignore val", h, 16, "nproc --ignore=-1", "", "nproc: invalid number: '-1'\n", 1},
		{"legacy quotes", legacy, 4, "nproc extra", "", "nproc: extra operand `extra'\nTry `nproc --help' for more information.\n", 1},
		{"legacy version", legacy, 4, "nproc --version", "nproc (GNU coreutils) 8.4\nCopyright (C) 2010 Free Software Foundation, Inc.\n", "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, errOut, code := run(t, Nproc(tt.h, tt.cpus), "nproc", tt.cmd, false)
			if code != tt.code {
				t.Errorf("%s rc = %d, want %d (out=%q err=%q)", tt.cmd, code, tt.code, out, errOut)
			}
			if tt.out != "" && !strings.HasPrefix(out, tt.out) {
				t.Errorf("%s out = %q, want prefix %q", tt.cmd, out, tt.out)
			}
			if tt.out == "" && out != "" {
				t.Errorf("%s out = %q, want empty", tt.cmd, out)
			}
			if errOut != tt.errOut {
				t.Errorf("%s err = %q, want %q", tt.cmd, errOut, tt.errOut)
			}
		})
	}
}

func TestTopColumnScalingAndKernelThreads(t *testing.T) {
	if got := topProcpsKB(22874316, 7); got != "21.8g" {
		t.Errorf("topProcpsKB(22874316, 7) = %q, want 21.8g", got)
	}
	if got := topProcpsKB(1284512, 6); got != "1.2g" {
		t.Errorf("topProcpsKB(1284512, 6) = %q, want 1.2g", got)
	}
	if got := topProcpsKB(7841232, 7); got != "7841232" {
		t.Errorf("topProcpsKB(7841232, 7) = %q, want 7841232", got)
	}

	kts := LinuxKernelThreads(16, false, 40*24*time.Hour, "btrfs-cleaner", "btrfs-transacti")
	seen := make(map[string]bool, len(kts))
	for _, kt := range kts {
		seen[kt.Cmd] = true
	}
	for _, want := range []string{"migration/15", "ksoftirqd/15", "cpuhp/15", "btrfs-cleaner", "btrfs-transacti", "kworker/u32:2"} {
		if !seen[want] {
			t.Errorf("LinuxKernelThreads(16, btrfs) missing %q", want)
		}
	}
	if seen["jbd2/sda2-8"] {
		t.Errorf("LinuxKernelThreads(16, btrfs) unexpectedly included jbd2/sda2-8")
	}
}

// A process's CPU time never falls from one run of top or ps to the next,
// and interactive top shows only whole clock ticks.
func TestTopCPUTimeOnlyGrows(t *testing.T) {
	h := host(Linux)
	now := h.Now()
	boot := now.Add(-27 * 24 * time.Hour)
	r := Proc{PID: 1120, PPID: 1, User: "kestra", TTY: "?", Stat: "Ssl", Cmd: "java", RSSKB: 4096, VSZKB: 8192, CPU: 160 * time.Hour, Start: boot}
	total, shownTicks := 0, 0
	for frame := range 400 {
		n := topTicks(h, &r, 42, frame, 3*time.Second)
		if n < 0 {
			t.Fatalf("frame %d: %d ticks", frame, n)
		}
		total += n
		shownTicks++
	}
	// 160 hours in 27 days is a quarter of a CPU: 74 ticks in 3 seconds.
	if avg := total / shownTicks; avg < 60 || avg > 90 {
		t.Errorf("a process averaging 25%% used %d ticks a frame, want about 74", avg)
	}
	idle := Proc{PID: 115, PPID: 2, User: "root", TTY: "?", Stat: "S", Cmd: "oom_reaper", Start: boot}
	for frame := range 400 {
		if n := topTicks(h, &idle, 42, frame, 3*time.Second); n != 0 {
			t.Fatalf("oom_reaper, which has never run, used %d ticks", n)
		}
	}
}
