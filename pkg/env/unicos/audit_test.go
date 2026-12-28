package unicos

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
)

// The tests in this file pin behaviour against the UNICOS 10.0 manuals
// (SR-2011 user commands, SR-2022 administrator commands, SR-2014 file
// formats, SG-2416 J90 administration guide).

func mustRun(t *testing.T, s *session, cmd string) string {
	t.Helper()
	out, errOut, rc := s.run(cmd)
	if rc != 0 {
		t.Fatalf("%q: rc=%d stdout=%q stderr=%q", cmd, rc, out, errOut)
	}
	return out
}

func TestRecordsAreStable(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "dkowalsk")
	first := mustRun(t, s, "last")
	if again := mustRun(t, s, "last"); again != first {
		t.Errorf("last changed between runs:\n%s\n%s", first, again)
	}
	minutes := map[string]bool{}
	for _, r := range wtmp {
		start, _ := e.session(r)
		minutes[start.Format("04:05")] = true
	}
	if len(minutes) < len(wtmp)-1 {
		t.Errorf("wtmp sessions share minutes and seconds: %v", minutes)
	}
	for _, d := range []time.Duration{0, time.Minute, 29 * time.Hour, 40 * 24 * time.Hour} {
		got := e.ago(d)
		if got != e.ago(d) || got.After(e.clock.Add(-d)) || got.Before(e.clock.Add(-d-47*time.Minute)) {
			t.Errorf("ago(%v) = %v, clock %v", d, got, e.clock)
		}
	}
	// A shell history is written at logout.
	_, out := e.lastSession("dkowalsk")
	st, err := s.sh.FS.Stat("/home/dkowalsk/.history")
	if err != nil || !st.MTime.Equal(out) {
		t.Errorf(".history mtime = %v, %v; logout %v", st.MTime, err, out)
	}
}

func TestLastSortsBootIntoPlace(t *testing.T) {
	e := newEnv(t)
	out := mustRun(t, newSession(t, e, "root"), "last")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	boot := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "reboot") })
	if boot < 0 {
		t.Fatalf("last has no reboot line:\n%s", out)
	}
	for i, r := range wtmp {
		start, _ := e.session(r)
		if after := start.After(e.BootTime); after != (i < boot) {
			t.Errorf("wtmp[%d] (%v) on the wrong side of the boot (%v):\n%s", i, start, e.BootTime, out)
		}
	}
	if !strings.Contains(out, "\nwtmp begins ") {
		t.Errorf("last = %q", out)
	}
}

func TestBootFollowsMaintenance(t *testing.T) {
	zone := env.Zone(zoneName)
	for _, now := range []time.Time{
		time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC), // nine days after the Dec 1 PM
		time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),  // two days after: too soon
		time.Date(2027, 1, 5, 18, 0, 0, 0, time.UTC),   // the PM day itself
	} {
		boot := lastPM(now).In(zone)
		if boot.Weekday() != time.Tuesday || boot.Day() > 7 || boot.Hour() != 10 || now.Sub(boot) < 5*24*time.Hour ||
			now.Sub(boot) > 45*24*time.Hour {
			t.Errorf("lastPM(%v) = %v", now, boot)
		}
	}
	if got := firstTuesday(2026, time.December).Day(); got != 1 {
		t.Errorf("first Tuesday of December 2026 = %d", got)
	}
}

func TestLoginEnvironmentMatchesStartupFiles(t *testing.T) {
	e := newEnv(t)
	dk := newSession(t, e, "dkowalsk")
	if got := mustRun(t, dk, "echo $PATH"); got != "/bin:/usr/bin:/etc:/usr/ucb:/usr/lib:/opt/ctl/bin:/usr/local/bin:/home/dkowalsk/bin:.\n" {
		t.Errorf("dkowalsk PATH = %q", got)
	}
	if out := mustRun(t, dk, "mount"); !strings.Contains(out, "/ on /dev/dsk/root") {
		t.Errorf("mount via .cshrc PATH = %q", out)
	}
	if got := mustRun(t, newSession(t, e, "mrivera"), "echo $PATH"); got != defaultPath+":/home/mrivera/bin\n" {
		t.Errorf("mrivera PATH = %q", got)
	}
	if got := mustRun(t, newSession(t, e, "oper"), "echo $PATH"); got != "/bin:/usr/bin:/etc:/usr/ucb:/usr/local/bin\n" {
		t.Errorf("oper PATH = %q", got)
	}
	// Every csh user's prompt is the plain `hostname`% the Prompt method gives.
	for _, u := range []string{"dkowalsk", "hpark", "lindqvst"} {
		rc := mustRun(t, newSession(t, e, "root"), "cat /home/"+u+"/.cshrc")
		if strings.Contains(rc, "set prompt") && !strings.Contains(rc, "set prompt=\"`hostname`% \"") {
			t.Errorf("%s .cshrc prompt disagrees with Prompt: %q", u, rc)
		}
	}
}

func TestNewCommands(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "dkowalsk")
	for _, tc := range []struct{ cmd, want string }{
		{"vi notes/TODO </dev/null", "\"notes/TODO\" 6 lines,"},
		{"vi newfile </dev/null", "\"newfile\" [New file]"},
		{"/etc/errpt -a", "VECTOR REGISTER PARITY ERROR"},
		{"/etc/errpt -q", "Quick Summary Report"},
		{"tpstat", "CART + idle tp3"},
		{"locale", "LANG=\nLC_CTYPE=\"C\"\n"},
		{"locale -ck decimal_point", "LC_NUMERIC\ndecimal_point=\".\"\n"},
		{"man ps", "ps - Reports process status"},
		{"man 1 uname", "uname [-a] [-m] [-n] [-r] [-s] [-v]"},
		{"man -k tape", "tpstat (1)"},
		{"whatis df", "df (1)"},
	} {
		if out := mustRun(t, s, tc.cmd); !strings.Contains(out, tc.want) {
			t.Errorf("%q = %q, want %q", tc.cmd, out, tc.want)
		}
	}
	if _, errOut, rc := s.run("man nosuch"); rc != 1 || errOut != "No manual entry for nosuch.\n" {
		t.Errorf("man nosuch: rc=%d stderr=%q", rc, errOut)
	}
	if _, errOut, rc := s.run("/etc/telnetd"); rc != 1 || !strings.Contains(errOut, "Socket operation on non-socket") {
		t.Errorf("/etc/telnetd: rc=%d stderr=%q", rc, errOut)
	}
	if _, errOut, rc := s.run("/etc/fsck"); rc != 1 || errOut != "fsck: Permission denied\n" {
		t.Errorf("/etc/fsck as a user: rc=%d stderr=%q", rc, errOut)
	}
	// Root running an administrative program keeps the session.
	root := newSession(t, e, "root")
	if _, _, rc := root.run("/etc/wall </dev/null"); rc != 0 || root.sh.Exited {
		t.Errorf("/etc/wall as root: rc=%d exited=%v", rc, root.sh.Exited)
	}
}

func TestEtcFiles(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "root")
	if out := mustRun(t, s, "head -1 /etc/passwd"); out != "root:*:0:0:Super-User:/:/bin/sh\n" {
		t.Errorf("/etc/passwd = %q", out)
	}
	if out := mustRun(t, s, "cat /etc/networks"); !strings.Contains(out, "atmos-net\t10.62.8\n") {
		t.Errorf("/etc/networks = %q", out)
	}
	if out := mustRun(t, s, "head -1 /etc/inittab"); out != "is:S:initdefault:\n" {
		t.Errorf("/etc/inittab = %q", out)
	}
	for _, p := range []string{
		"/etc/telnetd", "/etc/ftpd", "/etc/rshd", "/etc/rlogind", "/etc/rexecd", "/etc/fingerd", "/etc/getty",
		"/etc/bcheckrc", "/etc/brc", "/etc/sdaemon", "/etc/initif", "/etc/setdate", "/etc/powerfail",
		"/etc/exportfs", //nolint:misspell // exportfs(8) is the program's name
		"/etc/utmp", "/etc/wtmp", "/etc/mnttab", "/etc/acid", "/etc/magic", "/etc/udb_2/udb.index",
		"/usr/ucb/last", "/bin/udbsee", "/usr/bin/vi", "/etc/errpt", "/usr/bin/tpstat", "/usr/bin/locale",
	} {
		if _, err := s.sh.FS.Stat(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{"/usr/bin/last", "/usr/bin/udbsee"} {
		if _, err := s.sh.FS.Stat(p); err == nil {
			t.Errorf("%s exists; it lives elsewhere on UNICOS", p)
		}
	}
	for _, p := range []string{"/usr/local/bin/ssh", "/usr/local/sbin/sshd", "/usr/local/bin/scp", "/usr/local/libexec/sftp-server"} {
		if st, err := s.sh.FS.Stat(p); err != nil || !st.MTime.Equal(sshBuilt) {
			t.Errorf("%s mtime = %v, %v; want %v", p, st.MTime, err, sshBuilt)
		}
	}
}

func TestPsShowsCommandNames(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "root")
	out := mustRun(t, s, "ps -ef")
	if strings.Contains(out, "/") || strings.Contains(out, "<") || strings.Contains(out, "sshd:") {
		t.Errorf("ps -ef shows arguments:\n%s", out)
	}
	out = mustRun(t, s, "ps -u mrivera")
	if strings.Contains(out, " ps\n") {
		t.Errorf("ps -u mrivera lists the caller's ps:\n%s", out)
	}
	if got := strings.Count(out, " ccm3.x\n"); got != requests[0].tasks {
		t.Errorf("ps shows %d ccm3.x tasks, want %d:\n%s", got, requests[0].tasks, out)
	}
	if out, _, rc := s.run("ps -u nobody,lp -p 99999"); rc != 0 || !strings.Contains(out, "httpd") {
		t.Errorf("ps -u nobody: rc=%d %q", rc, out)
	}
	if _, _, rc := s.run("ps -p 99999"); rc != 1 {
		t.Errorf("ps -p 99999 rc = %d, want 1", rc)
	}
	// /proc has an entry for every process but the visitor's own session.
	names, err := s.sh.FS.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	for _, pr := range e.systemProcs() {
		if !slices.Contains(names, strconv.Itoa(100000 + pr.pid)[1:]) {
			t.Errorf("/proc lacks %05d (%s)", pr.pid, pr.cmd)
		}
	}
}

func TestBatchAccountingIsConsistent(t *testing.T) {
	for _, r := range requests {
		if !r.running() {
			continue
		}
		if r.cpuUsed() >= time.Duration(r.reqTim)*time.Second {
			t.Errorf("request %d used %v of a %ds CPU limit", r.seq, r.cpuUsed(), r.reqTim)
		}
		if r.cpus > float64(r.tasks) {
			t.Errorf("request %d keeps %.1f CPUs busy with %d tasks", r.seq, r.cpus, r.tasks)
		}
		if want := strconv.Itoa(r.tasks + 1); strings.TrimLeft(r.state[1:], "0") != want {
			t.Errorf("request %d state %s, want %s processes (shell and tasks)", r.seq, r.state, want)
		}
		if r.sz/2 > r.reqMem {
			t.Errorf("request %d uses %dkw of %dkw", r.seq, r.sz/2, r.reqMem)
		}
	}
	e := newEnv(t)
	s := newSession(t, e, "dkowalsk")
	for _, tc := range []struct{ cmd, want string }{
		{"qstat 4113", "4113.sn9417   ccm3_t4 mrivera  long@sn9417           2207   31  44460  83808 R05\n"},
		{"qstat -f 4120", "  Per-req CPU time   14400          9418\n"},
		{"qstat -a -f", "NQS 3.3 BATCH REQUEST: ens_post        Status: WAITING"},
		{"jstat", "  2207  mrivera    5   98     0  ****  88966   98304  348192  432000  ccm3.x\n"},
		{"jstat", " dkowalsk   2   16     0  ****"},
	} {
		if out := mustRun(t, s, tc.cmd); !strings.Contains(out, tc.want) {
			t.Errorf("%q = %q, want %q", tc.cmd, out, tc.want)
		}
	}
	if out := mustRun(t, s, "jstat"); !strings.HasSuffix(out, "jstat\n") {
		t.Errorf("jstat does not name itself for the session job: %q", out)
	}
	if out := mustRun(t, s, "udbsee"); !strings.Contains(out, "jproclim[i]       :16:") {
		t.Errorf("udbsee = %q", out)
	}
}

func TestJobAccountingMustBeEnabled(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "hpark")
	if _, errOut, rc := s.run("ja -s"); rc != 1 || !strings.Contains(errOut, "/tmp/.jacct") {
		t.Errorf("ja -s before ja: rc=%d stderr=%q", rc, errOut)
	}
	mustRun(t, s, "ja")
	if out := mustRun(t, s, "ja -st"); !strings.Contains(out, "Job Accounting - Summary Report") {
		t.Errorf("ja -st = %q", out)
	}
	if _, _, rc := s.run("ja -s"); rc != 1 {
		t.Errorf("ja -s after ja -st: rc=%d, want accounting disabled", rc)
	}
}

func TestNetworkFormats(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "root")
	out := mustRun(t, s, "netstat -i")
	if strings.Contains(out, "Coll") || strings.Count(out, "<Link>") != 2 ||
		!strings.HasPrefix(out, "Name  Mtu   Network     Address            Ipkts Ierrs    Opkts Oerrs\n") {
		t.Errorf("netstat -i =\n%s", out)
	}
	if !strings.Contains(mustRun(t, s, "netstat -in"), "en0   1496  10.62.8/24  10.62.8.17") {
		t.Errorf("netstat -in is not numeric")
	}
	out = mustRun(t, s, "netstat -rn")
	if strings.Contains(out, "localhost") || strings.Contains(out, "loopback") || strings.Contains(out, "gw-atmos") ||
		!strings.Contains(out, "10.62.8/24       link#1             UC") || !strings.Contains(out, "UHL") {
		t.Errorf("netstat -rn =\n%s", out)
	}
	if out := mustRun(t, s, "netstat -r"); !strings.Contains(out, "atmos-net/24     link#1             UC") {
		t.Errorf("netstat -r =\n%s", out)
	}
	out = mustRun(t, s, "netstat -a")
	if !strings.Contains(out, "*.ssh ") || !strings.Contains(out, "*.http ") || !strings.Contains(out, "*.nfs ") ||
		strings.Contains(out, "*.22 ") {
		t.Errorf("netstat -a does not name services:\n%s", out)
	}
	if out := mustRun(t, s, "netstat -an"); !strings.Contains(out, "*.22 ") {
		t.Errorf("netstat -an =\n%s", out)
	}
	if _, errOut, rc := s.run("/etc/ifconfig -a"); rc == 0 || !strings.Contains(errOut, "-a") {
		t.Errorf("/etc/ifconfig -a: rc=%d stderr=%q", rc, errOut)
	}
	if _, errOut, rc := s.run("/etc/ifconfig"); rc == 0 || !strings.HasPrefix(errOut, "usage: ifconfig interface") {
		t.Errorf("/etc/ifconfig: rc=%d stderr=%q", rc, errOut)
	}
}

func TestSarAverage(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "root")
	for _, cmd := range []string{"sar", "sar -u 1 1", "sar -u 1 3", "sar -q 1 2"} {
		out := mustRun(t, s, cmd)
		var rows [][]string
		var avg []string
		for line := range strings.SplitSeq(out, "\n") {
			f := strings.Fields(line)
			switch {
			case len(f) < 3 || strings.ContainsAny(f[1], "%#rs"):
			case f[0] == "Average":
				avg = f[1:]
			case strings.Count(f[0], ":") == 2:
				rows = append(rows, f[1:])
			default:
			}
		}
		if len(rows) == 0 || len(avg) != len(rows[0]) {
			t.Fatalf("%s:\n%s", cmd, out)
		}
		usr, _ := strconv.ParseFloat(avg[0], 64) //nolint:errcheck // checked below
		sum := 0.0
		for _, r := range rows {
			v, _ := strconv.ParseFloat(r[0], 64) //nolint:errcheck // a bad field fails the comparison
			sum += v
		}
		if mean := sum / float64(len(rows)); usr < mean-0.51 || usr > mean+0.51 {
			t.Errorf("%s: Average %v, mean of samples %v:\n%s", cmd, usr, mean, out)
		}
		if strings.Contains(cmd, "-q") {
			continue
		}
		total := 0
		for _, j := range []int{0, 1, 4, 6} { // %usr + %sys + %idle + %guest
			n, _ := strconv.Atoi(avg[j]) //nolint:errcheck // a bad field fails the sum
			total += n
		}
		if total != 100 {
			t.Errorf("%s: average adds to %d:\n%s", cmd, total, out)
		}
	}
}

func TestDfAndMount(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "dkowalsk")
	lines := strings.Split(strings.TrimSpace(mustRun(t, s, "df")), "\n")
	if !strings.HasPrefix(lines[0], "/proc        (/proc            ): ") || !strings.HasSuffix(lines[0], " procs") ||
		strings.Contains(lines[0], "(-") || !strings.HasPrefix(lines[len(lines)-1], "/            (/dev/dsk/root    ): ") {
		t.Errorf("df is not in reverse mount order with /proc first:\n%s", strings.Join(lines, "\n"))
	}
	if out := mustRun(t, s, "df -k -t /usr"); !strings.Contains(out, "1K blocks") || !strings.Contains(out, "total: ") {
		t.Errorf("df -k -t /usr = %q", out)
	}
	out := mustRun(t, s, "/etc/mount")
	for _, want := range []string{
		"/ on /dev/dsk/root read/write on ", `/usr on /dev/dsk/usr read/write,rw,CRI_RC="NO" on `,
		`/tmp on /dev/dsk/tmp read/write,rw,CRI_RC="NO" on `, "/home on /dev/dsk/home read/write,rw on ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("mount lacks %q:\n%s", want, out)
		}
	}
}

func TestSmallValues(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "root")
	for _, tc := range []struct{ cmd, want string }{
		{"perl -V", "archname=CRAY_J90-unicos"},
		{"getconf OPEN_MAX", strconv.Itoa(openMax) + "\n"},
		{"sysconf", "OPEN_MAX= " + strconv.Itoa(openMax) + "\n"},
		{"target", "    bankbusy  = 14\n"},
		{"who -r", "run-level 2"},
		{"finger", "No one logged on.\n"},
	} {
		if out := mustRun(t, s, tc.cmd); !strings.Contains(out, tc.want) {
			t.Errorf("%q = %q, want %q", tc.cmd, out, tc.want)
		}
	}
	if out, errOut, rc := s.run("ls -l /etc/passwd /nonexist"); rc != 2 || errOut != "/nonexist: No such file or directory\n" ||
		!strings.HasPrefix(out, "-rw-r--r--   1 root     sys      ") {
		t.Errorf("ls: rc=%d out=%q err=%q", rc, out, errOut)
	}
}

func TestLogsAreChronological(t *testing.T) {
	e := newEnv(t)
	s := newSession(t, e, "root")
	zone := e.TimeZone()
	for _, tc := range []struct{ file, layout string }{
		{"/usr/adm/authlog", "Jan _2 15:04:05"},
		{"/usr/adm/syslog", "Jan _2 15:04:05"},
		{"/usr/spool/nqs/log", "01/02/06 15:04:05"},
	} {
		out := mustRun(t, s, "cat "+tc.file)
		var prev time.Time
		for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
			at, err := time.ParseInLocation(tc.layout, line[:len(tc.layout)], zone)
			if err != nil {
				t.Fatalf("%s: %q: %v", tc.file, line, err)
			}
			if at.Year() == 0 { // syslog stamps omit the year
				at = at.AddDate(e.clock.In(zone).Year(), 0, 0)
				if at.After(e.clock) {
					at = at.AddDate(-1, 0, 0)
				}
			}
			if at.Before(prev) {
				t.Errorf("%s is out of order at %q:\n%s", tc.file, line, out)
			}
			prev = at
		}
		st, err := s.sh.FS.Stat(tc.file)
		if err != nil || st.MTime.In(zone).Format("Jan _2 15:04") != prev.Format("Jan _2 15:04") {
			t.Errorf("%s mtime %v, last entry %v", tc.file, st.MTime.In(zone), prev)
		}
	}
	for _, f := range []string{"error_log", "access_log"} {
		st, err := s.sh.FS.Stat(apacheRoot + "/logs/" + f)
		if err != nil || !st.MTime.After(e.web.started) || st.MTime.After(e.clock) {
			t.Errorf("%s mtime %v (started %v, now %v)", f, st.MTime, e.web.started, e.clock)
		}
	}
}

func TestUnicosConsistencyAuditFixes(t *testing.T) {
	e := newEnv(t)
	root := newSession(t, e, "root")

	// 1. qdel -k on a running batch job removes its processes from ps and jstat.
	if out := mustRun(t, root, "ps -ef"); !strings.Contains(out, "ccm3.x") {
		t.Fatalf("expected ccm3.x before qdel -k")
	}
	mustRun(t, root, "qdel -k 4113.sn9417")
	if out := mustRun(t, root, "ps -ef"); strings.Contains(out, "ccm3.x") {
		t.Errorf("ps -ef still lists ccm3.x after qdel -k:\n%s", out)
	}
	if out := mustRun(t, root, "jstat"); strings.Contains(out, "ccm3.x") {
		t.Errorf("jstat still lists ccm3.x after qdel -k:\n%s", out)
	}

	// 2. ps -u and -p are OR'd (System V union).
	if out := mustRun(t, root, "ps -u nosuch -p 1"); !strings.Contains(out, "init") {
		t.Errorf("ps -u nosuch -p 1 = %q, want PID 1 init", out)
	}

	// 3. qstat on non-existent request returns non-zero.
	if _, errOut, rc := root.run("qstat 9999"); rc == 0 || !strings.Contains(errOut, "does not exist") {
		t.Errorf("qstat 9999: rc=%d err=%q", rc, errOut)
	}

	// 4. Dynamic user gets acid=gid (not acid=0(root)) in id -a and ja -s.
	guest := newSession(t, e, "visitor")
	if out := mustRun(t, guest, "id -a"); out != "acid=1(other)\n" {
		t.Errorf("visitor id -a = %q, want acid=1(other)", out)
	}

	// 5. dmput transitions DMF file back to (OFL) after dmget.
	mr := newSession(t, e, "mrivera")
	const dmfFile = "/dmf/mrivera/ccm3/t42_amip_1989-1998.tar"
	mustRun(t, mr, "dmget "+dmfFile)
	if out := mustRun(t, mr, "dmls -l "+dmfFile); !strings.Contains(out, "(DUL)") {
		t.Fatalf("dmls after dmget = %q", out)
	}
	mustRun(t, mr, "dmput "+dmfFile)
	if out := mustRun(t, mr, "dmls -l "+dmfFile); !strings.Contains(out, "(OFL)") {
		t.Errorf("dmls after dmput = %q, want (OFL)", out)
	}

	// 6. nslookup resolves localhost to 127.0.0.1 and /etc/hosts peers consistently.
	if out := mustRun(t, root, "nslookup localhost"); !strings.Contains(out, "127.0.0.1") {
		t.Errorf("nslookup localhost = %q", out)
	}
	if out := mustRun(t, root, "nslookup stratus"); !strings.Contains(out, "10.62.8.5") {
		t.Errorf("nslookup stratus = %q", out)
	}

	// 7. Startup hooks referenced in /etc/rc and /etc/config/daemons exist.
	for _, p := range []string{"/etc/rc.pre", "/etc/rc.post", "/etc/newsys"} {
		if _, err := root.sh.FS.Stat(p); err != nil {
			t.Errorf("expected %s to exist: %v", p, err)
		}
	}
}
