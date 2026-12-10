package zos

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
)

// expect runs each command and checks its output holds every wanted string.
func expect(t *testing.T, s *session, cases []struct {
	cmd  string
	want []string
},
) {
	t.Helper()
	for _, tc := range cases {
		out, errOut, _ := s.run(tc.cmd)
		for _, w := range tc.want {
			if !strings.Contains(out+errOut, w) {
				t.Errorf("%q lacks %q:\n%s%s", tc.cmd, w, out, errOut)
			}
		}
	}
}

func TestShellUtilities(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "kmorgan")
	for _, tc := range []struct {
		cmd, want string
		code      int
	}{
		{"whoami", "KMORGAN\n", 0},
		{"sysvar SYSNAME", "SYSA\n", 0},
		{"sysvar '&SYSCLONE.'", "SA\n", 0},
		{"sysvar SYSR1", "Z31RS1\n", 0},
		{"getconf PAGESIZE", "4096\n", 0},
		{"logger -t test hello", "", 0},
		{"sysvar", "", 2},
		{"sysvar NOSUCH", "", 1},
		{"uname -x", "", 2},
		{"getconf NOSUCH", "", 1},
	} {
		if out, errOut, code := s.run(tc.cmd); out != tc.want || code != tc.code {
			t.Errorf("%q = %q (stderr %q, exit %d), want %q exit %d", tc.cmd, out, errOut, code, tc.want, tc.code)
		}
	}
	expect(t, s, []struct {
		cmd  string
		want []string
	}{
		{"uptime", []string{" up 4", "day(s)", "load average: 0.00, 0.00, 0.00"}},
		{"uptime -x", []string{"uptime: Unknown option -x"}},
		{"locale", []string{"LANG=C\n", "LC_ALL=\n"}},
		{"ipcs", []string{"IPC status as of ", "Shared Memory:", "IZUSVR IZUADMIN", "Semaphores:"}},
		{"ls /bin/whoami /bin/uptime /bin/ipcs /bin/sysvar /bin/locale /bin/getconf /bin/logger", []string{"/bin/sysvar"}},
		{"extattr /bin/su", []string{"Program controlled = YES", "APF authorized = NO"}},
	})
	// After su the effective user is the superuser, whatever the login.
	s.run("su")
	if out, _, _ := s.run("whoami"); out != "BPXROOT\n" {
		t.Errorf("whoami after su = %q", out)
	}
}

func TestProcessVisibility(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "kmorgan")
	// Without superuser authority ps sees only the caller's processes.
	out, _, _ := s.run("ps -ef")
	if strings.Contains(out, "BPXPINPR") || strings.Contains(out, "OMVSKERN") || !strings.Contains(out, " KMORGAN ") ||
		!strings.Contains(out, "-sh") {
		t.Errorf("ps -ef as an ordinary user:\n%s", out)
	}
	if out, _, _ := s.run("ps -A -o user="); strings.Trim(strings.ReplaceAll(out, "KMORGAN\n", ""), " ") != "" {
		t.Errorf("ps -A shows other users:\n%s", out)
	}
	expect(t, s, []struct {
		cmd  string
		want []string
	}{
		{"ps", []string{"      PID TTY       TIME COMMAND\n", " ttyp0000   0:00 -sh\n"}},
		{"ps -o pid,ppid,jobname,user,args", []string{"JOBNAME", "KMORGAN2 KMORGAN -sh\n"}},
		{"ps -o pid,comm=PROGRAM", []string{"PROGRAM\n", " -sh\n"}},
		{"ps -o bogus", []string{"ps: Format specification bogus is not valid"}},
		{"ps -k", []string{"ps: Unknown option -k"}},
	})
	if out, _, _ := s.run("ps -u KMORGAN -o pid=,comm="); strings.Contains(out, "PID") || !strings.Contains(out, " -sh\n") ||
		!strings.Contains(out, " sshd\n") {
		t.Errorf("ps -u with empty headings:\n%s", out)
	}

	// A superuser sees every daemon.
	s.run("su")
	expect(t, s, []struct {
		cmd  string
		want []string
	}{
		{"ps -ef", []string{
			"     UID      PID     PPID   C    STIME TTY       TIME CMD", "BPXPINPR", "/usr/sbin/sshd -f /etc/ssh/sshd_config",
			"bbgzsrv --clean=N zosmfServer", "/usr/lpp/ihsa_zos/bin/httpd", "gateway-service.jar", "ServiceManager", "-sh",
			"sshd: KMORGAN [priv]", "sshd: KMORGAN@ttyp0000",
		}},
		{"ps -u OMVSKERN -o jobname,args", []string{"SSHD     /usr/sbin/sshd", "BPXOINIT BPXPINPR"}},
	})
}

func TestNetstatReports(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "kmorgan")
	s.fsys.SetMeta(env.MetaPeer, "198.51.100.7:40122")
	expect(t, s, []struct {
		cmd  string
		want []string
	}{
		{"netstat -a", []string{"User Id  Conn     Local Socket", "198.51.100.7..40122    Establsh"}},
		{"netstat -c", []string{"User Id  Conn     Local Socket"}},
		{"netstat -s", []string{"Sockets interface status:", "Name: SYSLOGD", "Dgram  0.0.0.0..514"}},
		{"netstat -A", []string{"Client Name: SSHD", "Foreign Socket: 198.51.100.7..40122", "StartDate:", "State:             Establsh"}},
		{"netstat -p TCPIP -h", []string{"Home address list:"}},
		{"netstat -pTCPIP -r", []string{"IPv4 Destinations"}},
		{"netstat -rh", []string{"IPv4 Destinations"}},
	})
	// The session's socket is listed under the same client as sshd's listener.
	if out, _, _ := s.run("netstat -s"); strings.Count(out, "Name: SSHD ") != 1 || !strings.Contains(out, "198.51.100.7..40122") {
		t.Errorf("netstat -s groups sockets by client:\n%s", out)
	}
	if out, _, _ := s.run("netstat -s"); strings.Contains(out, "User Id") {
		t.Errorf("netstat -s gave the connection report:\n%s", out)
	}
}

func TestMountAndZfs(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "kmorgan")
	if _, errOut, code := s.run("mount"); code != 1 || !strings.Contains(errOut, "mount -q [-d destsys] [-v] pathname") {
		t.Errorf("mount with no operands: %d %q", code, errOut)
	}
	if out, _, code := s.run("mount -q /u"); code != 0 || out != "" {
		t.Errorf("mount -q /u: %d %q", code, out)
	}
	if _, errOut, code := s.run("mount -f OMVS.EVIL.ZFS /tmp/x"); code != 1 || !strings.Contains(errOut, "EDC5139I") {
		t.Errorf("mount -f without authority: %d %q", code, errOut)
	}
	out, _, _ := s.run("zfsadm aggrinfo")
	if !strings.Contains(out, "OMVS.USERS.ZFS (R/W COMP): 1107472 K free out of total 2880000\n") ||
		!strings.Contains(out, "OMVS.ROOT.ZOS31.ZFS (R/O COMP): ") || strings.Contains(out, "Aggregate") {
		t.Errorf("zfsadm aggrinfo:\n%s", out)
	}
	if out, _, _ := s.run("zfsadm aggrinfo -aggregate omvs.users.zfs"); strings.Count(out, "\n") != 1 {
		t.Errorf("zfsadm aggrinfo -aggregate:\n%s", out)
	}
	// zFS shows file slots in use, so the counts differ by file system.
	out, _, _ = s.run("df")
	if strings.Count(out, "4294967295") > 1 {
		t.Errorf("df Files column is uniform:\n%s", out)
	}
}

func TestConsoleDisplays(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "kmorgan")
	s.fsys.SetMeta(env.MetaPeer, "198.51.100.7:40122")
	expect(t, s, []struct {
		cmd  string
		want []string
	}{
		{"opercmd 'D M=CPU'", []string{"IEE174I", "CORE STATUS: HD=Y   MT=1", "CPC SI = 3931.708.IBM", "I        INTEGRATED INFORMATION PROCESSOR (zIIP)"}},
		{"opercmd 'D A,L'", []string{"IEE114I", "TCPIP    TCPIP    TCPIP    NSW  SO", "JES2     JES2     IEFPROC  NSW  S"}},
		{"opercmd 'D OMVS,F'", []string{"BPXO045I", "  NAME=OMVS.USERS.ZFS", "  PATH=/u\n", "ZFS             1 ACTIVE"}},
		{"opercmd 'D OMVS,P'", []string{"BPXO068I", "PFS CONFIGURATION INFORMATION"}},
		{"opercmd 'D OMVS'", []string{"BPXO042I"}},
		{"opercmd 'D SYMBOLS'", []string{"IEA007I STATIC SYSTEM SYMBOL VALUES", `&SYSNAME.         = "SYSA"`, `&SYSALVL.         = "2"`}},
		{"opercmd 'D U'", []string{"IEE457I", " UNIT TYPE STATUS        VOLSER     VOLSTATE      SS", "0A80 3390 S             Z31RS1"}},
		{"opercmd 'D TCPIP,,N,CONN'", []string{"EZD0101I NETSTAT CS V3R1 TCPIP", "  FOREIGN SOCKET: 198.51.100.7..40122", "END OF THE REPORT"}},
		{"opercmd 'D TCPIP,,N,HOME'", []string{"HOME ADDRESS LIST:", "LINKNAME:   OSAQDIO1"}},
		{"opercmd 'D IPLINFO'", []string{"ARCHLVL = 2", "IODF DEVICE: ORIGINAL(0A80) CURRENT(0A80)"}},
		{"opercmd 'D FROB'", []string{"IEE305I FROB     COMMAND INVALID"}},
	})
	// SDSF's log layout: system, Julian date, time, then message text at
	// column 43, continuation lines indented to it; reply IDs advance.
	out, _, _ := s.run("opercmd 'D A'")
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	stamp := regexp.MustCompile(`^SYSA {7}\d{7} {2}\d\d:\d\d:\d\d\.\d\d {13}`)
	if len(lines) < 4 || !stamp.MatchString(lines[0]) || !strings.Contains(lines[1], "            -D A") ||
		!stamp.MatchString(lines[2]) || !strings.HasPrefix(lines[3], strings.Repeat(" ", 42)+" JOBS     M/S") {
		t.Errorf("opercmd layout:\n%s", out)
	}
	id := func(out string) string { return regexp.MustCompile(`IEE114I .* (\d{3})\n`).FindStringSubmatch(out)[1] }
	again, _, _ := s.run("opercmd 'D A'")
	if id(out) == id(again) {
		t.Errorf("reply ID repeated: %s", id(out))
	}
}

func TestProfilesAndCron(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "kmorgan")
	expect(t, s, []struct {
		cmd  string
		want []string
	}{
		{"env", []string{"PS1=$LOGNAME:$PWD: >\n", "EDITOR=oedit\n"}},
		{"crontab -l", []string{"30 6 * * 1-5 /u/kmorgan/bin/zfsfree.sh >/u/kmorgan/zfsfree.out 2>&1"}},
		{"cat /u/kmorgan/bin/zfsfree.sh", []string{"zfsadm aggrinfo"}},
		{"cat /etc/init.options", []string{"\n-sc /etc/rc\n", "-e TZ=EST5EDT"}},
		{"ls /usr/local/zopen/etc/zopen-config", []string{"zopen-config"}},
	})
	if out, _, _ := s.run("cat .profile /etc/rc"); strings.Contains(out, "PS1=") || strings.Contains(out, "init.options") ||
		strings.Contains(out, ".X11-unix") {
		t.Errorf(".profile or /etc/rc:\n%s", out)
	}
	// zfsfree.out is what the script wrote: df rows over 75% full, then
	// zfsadm aggrinfo.
	out, _, _ := s.run("cat zfsfree.out")
	if strings.Contains(out, "Filesystem") || !strings.Contains(out, "% /\n") ||
		!strings.Contains(out, "OMVS.USERS.ZFS (R/W COMP): 1107472 K free out of total 2880000\n") {
		t.Errorf("zfsfree.out:\n%s", out)
	}

	// crontab reaches the spool, which the user cannot read directly.
	d := newSession(t, e, "dchen")
	if _, _, code := d.run("cat /var/spool/cron/crontabs/KMORGAN"); code == 0 {
		t.Error("DCHEN read another user's crontab")
	}
	if _, errOut, code := d.run("crontab -l"); code != 1 || !strings.Contains(errOut, "no crontab for DCHEN") {
		t.Errorf("crontab -l without one: %d %q", code, errOut)
	}
	if _, errOut, code := d.run("echo '0 2 * * * /u/dchen/x.sh' | crontab"); code != 0 {
		t.Fatalf("crontab from stdin: %d %q", code, errOut)
	}
	if out, _, _ := d.run("crontab -l"); out != "0 2 * * * /u/dchen/x.sh\n" {
		t.Errorf("crontab -l after install = %q", out)
	}
	if out, _, _ := s.run("crontab -l"); !strings.Contains(out, "zfsfree.sh") {
		t.Errorf("DCHEN's crontab replaced KMORGAN's: %q", out)
	}
	if _, _, code := d.run("crontab -r && crontab -l"); code != 1 {
		t.Errorf("crontab -r left the file")
	}
}

func TestRACFAndCatalogDetail(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "kmorgan")
	expect(t, s, []struct {
		cmd  string
		want []string
	}{
		{`tso "SETROPTS LIST"`, []string{"ACTIVE CLASSES = DATASET USER GROUP", "PASSWORD PROCESSING OPTIONS:", "PROTECT-ALL OPTION IS ACTIVE"}},
		{`tso "SEARCH CLASS(FACILITY)"`, []string{"STGADMIN.** (G)\n", "BPX.SUPERUSER\n"}},
		{`tso "LG SYSPROG"`, []string{"    SUPERIOR GROUP=SYS1         OWNER=SYS1      CREATED=19.143\n"}},
		{"dls 'SYS1.*'", []string{"SYS1.IODF99\n", "SYS1.LPALIB\n", "SYS1.NUCLEUS\n"}},
		{`cat "//'SYS1.PARMLIB(IEASYS00)'"`, []string{"GRS=NONE"}},
		{`cat "//'SYS1.PARMLIB(LPALST00)'"`, []string{"SYS1.LPALIB"}},
		{`tso "LISTDS 'SYS1.IPLPARM'"`, []string{"Z31RS1"}},
	})
	// LISTUSER and LISTGRP count a user's connects to a group alike.
	lu, _, _ := s.run(`tso "LU"`)
	lg, _, _ := s.run(`tso "LG SYSPROG"`)
	n := regexp.MustCompile(`GROUP=SYSPROG .*\n +CONNECTS= +(\d+)`).FindStringSubmatch(lu)
	if len(n) != 2 || !strings.Contains(lg, "KMORGAN       USE           "+strings.Repeat("0", 6-len(n[1]))+n[1]) {
		t.Errorf("connect counts differ:\n%s\n%s", lu, lg)
	}
	if out, _, _ := newSession(t, e, "dchen").run(`tso "SETROPTS LIST"`); strings.Contains(out, "PASSWORD PROCESSING") {
		t.Errorf("SETROPTS LIST without SPECIAL:\n%s", out)
	}

	r := newSession(t, e, "rpatel")
	r.run(`printf '//RPATEL1 JOB (1),CLASS=A\n//S1 EXEC PGM=IEFBR14\n' > /tmp/j.jcl && submit /tmp/j.jcl`)
	if out, _, _ := r.run(`tso status`); !regexp.MustCompile(`IKJ56192I JOB RPATEL1\(JOB\d+\) ON OUTPUT QUEUE`).MatchString(out) {
		t.Errorf("STATUS with a job = %q", out)
	}
}

func TestZOSFileCommands(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "kmorgan")
	for _, tc := range []struct {
		cmd  string
		code int
		want string
	}{
		{"ls -El /bin/su", 0, "-rwxr-xr-x  -ps- 1 OMVSKERN SYS1"},
		{"ls -lE /bin/sh", 0, "  --s- 1 OMVSKERN"},
		{"ls -T /etc/profile", 0, "t ISO8859-1   T=on  /etc/profile\n"},
		{"ls -T /bin/sh", 0, "- untagged    T=off /bin/sh\n"},
		{"ls -lT /etc", 0, "- untagged    T=off drwxr-xr-x"},
		{"ls /nonexistent", 1, "FSUM6785"},
		{"ls -Z", 2, "ls: Unknown option -Z"},
		{"ls --color=auto", 2, "ls: Unknown option --"},
		{"chtag -p /bin/sh", 0, "- untagged    T=off /bin/sh\n"},
		{"java -version", 0, "java version \"17.0.12\" 2024-07-16\nIBM Semeru Runtime Certified Edition for z/OS 17.0.12.0 (build 17.0.12+7)\n"},
		{"java -version", 0, "\nOpenJ9   - "},
		{"/usr/local/zopen/usr/local/bin/curl -V", 0, "(s390x-ibm-zos) libcurl/8.7.1"},
		{"ls -l /dev/null", 0, " 4,   0 "},
		{"ls -l /dev/ttyp0001", 0, "crw--w---- 1 OMVSKERN TTY 2,   1 "},
		{"ls /dev/console /dev/ptyp0000", 0, "/dev/ptyp0000"},
	} {
		out, errOut, code := s.run(tc.cmd)
		if code != tc.code || !strings.Contains(out+errOut, tc.want) {
			t.Errorf("%q: exit %d %q%q, want %d %q", tc.cmd, code, out, errOut, tc.code, tc.want)
		}
	}
	if out, _, _ := s.run("ls -l /bin/sh"); strings.Contains(out, "--s-") {
		t.Errorf("ls -l shows extended attributes unasked: %q", out)
	}
}

func TestLastCronRun(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	for _, tc := range []struct{ now, want string }{
		{"2026-12-10 07:00", "2026-12-10 06:30"}, // Thursday after the run
		{"2026-12-10 06:00", "2026-12-09 06:30"}, // Thursday before it
		{"2026-12-13 12:00", "2026-12-11 06:30"}, // Sunday: Friday's run
		{"2026-12-14 06:29", "2026-12-11 06:30"}, // Monday before the run
	} {
		now, err := time.ParseInLocation("2006-01-02 15:04", tc.now, ny)
		if err != nil {
			t.Fatal(err)
		}
		if got := lastCronRun(now).In(ny).Format("2006-01-02 15:04"); got != tc.want {
			t.Errorf("lastCronRun(%s) = %s, want %s", tc.now, got, tc.want)
		}
	}
}
