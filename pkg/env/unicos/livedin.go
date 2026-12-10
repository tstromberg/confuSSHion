package unicos

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// seedLivedIn adds what years of use leave behind: home directories with
// shell histories, notes, job scripts and model source, then the records.
func (e *Env) seedLivedIn(nodes map[string]*vfs.Node) {
	zone := e.TimeZone()
	ago := func(d time.Duration) time.Time { return e.ago(d).In(zone) }
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "sys", MTime: e.BootTime}
	home := func(user string) {
		a, _ := lookupAccount(user)
		f.MTime = ago(26 * time.Hour)
		f.Dir(a.home, user, groupName(a.gid), 0o755)
	}
	file := func(p, user string, mtime time.Time, body string) {
		a, _ := lookupAccount(user)
		f.MTime = mtime
		f.File(p, user, groupName(a.gid), 0o644, body)
	}
	private := func(p, user string, mtime time.Time, body string) {
		a, _ := lookupAccount(user)
		f.MTime = mtime
		f.File(p, user, groupName(a.gid), 0o600, body)
	}
	dir := func(p, user string, mtime time.Time) {
		a, _ := lookupAccount(user)
		f.MTime = mtime
		f.Dir(p, user, groupName(a.gid), 0o755)
	}
	exec := func(p, user string, mtime time.Time, size int64) {
		a, _ := lookupAccount(user)
		f.MTime = mtime
		f.Synthetic(p, user, groupName(a.gid), 0o755, crayExecHeader(size), size)
	}
	day := 24 * time.Hour

	// root, whose home is /.
	private("/.profile", "root", time.Date(2001, 5, 2, 10, 4, 0, 0, time.UTC),
		"PATH=/bin:/usr/bin:/etc:/usr/ucb:/usr/lib:/opt/ctl/bin:/usr/local/bin\n"+
			"TZ=CST6CDT\nEDITOR=vi\nPS1=\"`hostname`# \"\nexport PATH TZ EDITOR PS1\n")
	// Shell histories are written when the shell exits: root's when dk left
	// su, the users' when they logged out.
	dkIn, dkOut := e.lastSession("dkowalsk")
	private("/.sh_history", "root", dkIn.Add(41*time.Minute), rootHistory)

	// dkowalsk: the systems programmer who has kept the J90 alive.
	home("dkowalsk")
	file("/home/dkowalsk/.cshrc", "dkowalsk", time.Date(2000, 2, 9, 9, 30, 0, 0, time.UTC), dkCshrc)
	file("/home/dkowalsk/.login", "dkowalsk", time.Date(1999, 8, 20, 11, 2, 0, 0, time.UTC),
		"stty erase '^H' kill '^U' intr '^C'\nsetenv TERM vt100\nsetenv EDITOR vi\njstat | head -5\nqstat -a\n")
	private("/home/dkowalsk/.history", "dkowalsk", dkOut, dkHistory)
	f.MTime = time.Date(2002, 7, 30, 14, 0, 0, 0, time.UTC)
	f.Dir("/home/dkowalsk/.ssh", "dkowalsk", "sysprog", 0o700)
	dir("/home/dkowalsk/notes", "dkowalsk", ago(9*day))
	file("/home/dkowalsk/notes/cpu5-vector-parity.txt", "dkowalsk", ago(9*day), vectorNotes(ago(9*day), ago(37*day)))
	file("/home/dkowalsk/notes/tape-library.txt", "dkowalsk", ago(60*day), tapeNotes)
	file("/home/dkowalsk/notes/y2k-checklist.txt", "dkowalsk", time.Date(1999, 12, 30, 16, 45, 0, 0, time.UTC), y2kNotes)
	file("/home/dkowalsk/notes/TODO", "dkowalsk", ago(3*day), dkTodo)
	dir("/home/dkowalsk/bin", "dkowalsk", time.Date(2001, 3, 1, 8, 0, 0, 0, time.UTC))
	f.MTime = time.Date(2001, 3, 1, 8, 0, 0, 0, time.UTC)
	f.File("/home/dkowalsk/bin/nqsreport", "dkowalsk", "sysprog", 0o755, nqsReport)
	f.File("/home/dkowalsk/bin/dmfcheck", "dkowalsk", "sysprog", 0o755, dmfCheck)
	dir("/home/dkowalsk/src/craymon", "dkowalsk", time.Date(1999, 12, 2, 16, 30, 0, 0, time.UTC))
	file("/home/dkowalsk/src/craymon/CrayMon.java", "dkowalsk", time.Date(1999, 12, 2, 16, 28, 0, 0, time.UTC), crayMonJava)
	file("/home/dkowalsk/src/craymon/README", "dkowalsk", time.Date(1999, 12, 2, 16, 40, 0, 0, time.UTC),
		"CrayMon - applet for the web page.  Built on koala with JDK 1.1.8:\n\n  javac -target 1.1 *.java\n"+
			"  jar cf craymon.jar *.class\n  cp craymon.jar *.class /usr/local/apache/htdocs/sysmon/\n\n"+
			"Feed comes from /cgi-bin/sysmon.cgi (plain text, one value per line).\n")

	// mrivera: CCM3 climate runs, the machine's main workload.
	home("mrivera")
	file("/home/mrivera/.profile", "mrivera", time.Date(2003, 9, 15, 13, 0, 0, 0, time.UTC), mrProfile)
	_, mrOut := e.lastSession("mrivera")
	private("/home/mrivera/.sh_history", "mrivera", mrOut, mrHistory)
	private("/home/mrivera/.netrc", "mrivera", time.Date(2004, 2, 11, 10, 20, 0, 0, time.UTC),
		"machine stratus login mrivera password Tr0posph\nmachine banff login mrivera password Tr0posph\n")
	dir("/home/mrivera/ccm3", "mrivera", ago(requests[0].started))
	file("/home/mrivera/ccm3/run_ccm3.nqs", "mrivera", ago(32*time.Hour), ccm3Job)
	file("/home/mrivera/ccm3/namelist", "mrivera", ago(32*time.Hour), ccm3Namelist)
	exec("/home/mrivera/ccm3/ccm3.x", "mrivera", ago(40*day), 6_291_456)
	file("/home/mrivera/ccm3/ccm3_t42.o4098", "mrivera", ago(9*day), ccm3Output(ago(10*day), ago(9*day)))
	file("/home/mrivera/ccm3/ccm3_t42.o4113", "mrivera", ago(5*time.Minute), ccm3Output(ago(requests[0].started), time.Time{}))
	dir("/home/mrivera/ccm3/src", "mrivera", ago(40*day))
	file("/home/mrivera/ccm3/src/radctl.F", "mrivera", ago(40*day), radctl)
	file("/home/mrivera/ccm3/src/Makefile", "mrivera", ago(40*day), ccm3Makefile)
	dir("/home/mrivera/ccm3/restart", "mrivera", ago(7*time.Hour))
	f.MTime = ago(7 * time.Hour)
	f.Synthetic("/home/mrivera/ccm3/restart/r0042.0124", "mrivera", "climate", 0o644, []byte("CCM3 RESTART  "), 41_943_040)
	dir("/home/mrivera/post", "mrivera", ago(12*day))
	file("/home/mrivera/post/zonal_mean.f90", "mrivera", ago(12*day), zonalMean)
	file("/home/mrivera/post/ens_post.nqs", "mrivera", ago(8*day),
		"#QSUB -q weekend\n#QSUB -r ens_post\n#QSUB -lT 8:00:00\n#QSUB -lM 8Mw\n"+
			"#QSUB -eo\ncd $HOME/post\ndmget /dmf/mrivera/ccm3/*.tar\n./zonal_mean.x\n")

	// hpark: wing CFD validation.
	home("hpark")
	file("/home/hpark/.cshrc", "hpark", time.Date(2004, 9, 1, 9, 0, 0, 0, time.UTC),
		"source /etc/cshrc\nset prompt=\"`hostname`% \"\nalias ll 'ls -l'\nalias qs 'qstat -a'\nsetenv CFDHOME $HOME/cfd\n")
	_, hpOut := e.lastSession("hpark")
	private("/home/hpark/.history", "hpark", hpOut, hpHistory)
	wingSubmitted := ago(requests[1].started).Add(-6 * time.Minute)
	dir("/home/hpark/cfd", "hpark", wingSubmitted)
	file("/home/hpark/cfd/wing3d.f90", "hpark", ago(6*day), wing3d)
	file("/home/hpark/cfd/m6_fine.inp", "hpark", ago(4*day),
		"! ONERA M6 wing, fine grid\n&flow  mach=0.8395, alpha=3.06, re=11.72e6 /\n"+
			"&grid  file='m6_fine.grd', ni=289, nj=65, nk=49 /\n&solve cfl=4.0, nsteps=6000, resid=1.0e-10 /\n")
	file("/home/hpark/cfd/job.csh", "hpark", wingSubmitted,
		"#QSUB -q medium\n#QSUB -r wing3d\n#QSUB -lT 4:00:00\n#QSUB -lM 16Mw\n"+
			"#QSUB -eo\n#QSUB -s /bin/csh\ncd $HOME/cfd\n./wing3d.x -i m6_fine.inp\n")
	exec("/home/hpark/cfd/wing3d.x", "hpark", ago(6*day), 2_752_512)
	f.MTime = ago(6 * day)
	f.Synthetic("/home/hpark/cfd/core", "hpark", "cfd", 0o600, []byte("\x00\x00\x00\x00\x00\x00\x00\x09CORE"), 8_388_608)
	file("/home/hpark/cfd/README", "hpark", ago(20*day),
		"wing3d -- explicit Runge-Kutta Euler/NS solver, structured grid.\nBuilt with: f90 -O3 -o wing3d.x wing3d.f90\n"+
			"Validation case: ONERA M6, AGARD AR-138.  Coarse grid on /dmf (dmget first!).\n")

	// lindqvst: emeritus, logs in once in a while from his old Indy.
	home("lindqvst")
	file("/home/lindqvst/.cshrc", "lindqvst", time.Date(1997, 4, 2, 15, 10, 0, 0, time.UTC),
		"set path=(/bin /usr/bin /usr/ucb /opt/ctl/bin /usr/local/bin .)\nset prompt=\"`hostname`% \"\nset history=40\n")
	file("/home/lindqvst/.rhosts", "lindqvst", time.Date(1996, 10, 7, 9, 0, 0, 0, time.UTC),
		"nimbus lindqvst\nkoala lindqvst\ncumulus.met.local erik\n")
	file("/home/lindqvst/.plan", "lindqvst", time.Date(2006, 6, 1, 12, 0, 0, 0, time.UTC),
		"Professor emeritus.  Usually in on Thursdays, room 412.\nStill finishing the CCM2/CCM3 intercomparison write-up.\n")
	dir("/home/lindqvst/papers", "lindqvst", ago(19*day))
	file("/home/lindqvst/papers/intercomp-notes.txt", "lindqvst", ago(19*day), lindqvstNotes)

	// oper: the machine room account for tape mounts and shutdowns.
	home("oper")
	file("/home/oper/.profile", "oper", time.Date(1999, 8, 20, 11, 30, 0, 0, time.UTC),
		"PATH=/bin:/usr/bin:/etc:/usr/ucb:/usr/local/bin\nexport PATH\necho 'Remember: log every manual tape mount in ~oper/tapelog'\n")
	_, operOut := e.lastSession("oper")
	private("/home/oper/.sh_history", "oper", operOut,
		"tpstat\nqstat -b\nmount\ndf\njstat\ntpstat\ndmls -l /dmf/hpark\nexit\n")
	file("/home/oper/tapelog", "oper", ago(73*time.Hour), tapeLog(ago))
	e.seedRecords(nodes)
}

// seedRecords adds the machine's paper trail: mail, crontabs, the NQS and
// system logs, accounting files, and the DMF archive.
func (e *Env) seedRecords(nodes map[string]*vfs.Node) {
	zone := e.TimeZone()
	now := e.clock.In(zone)
	ago := func(d time.Duration) time.Time { return e.ago(d).In(zone) }
	day := 24 * time.Hour
	f := webapp.Files{Nodes: nodes, Owner: "root", Group: "sys", MTime: e.BootTime}
	dir := func(p, user string, mtime time.Time) {
		a, _ := lookupAccount(user)
		f.MTime = mtime
		f.Dir(p, user, groupName(a.gid), 0o755)
	}
	// Mail. mrivera wrote soon after CPU 5 killed her run.
	parityKill := ago(errRecords[len(errRecords)-1].d)
	mail := func(user, body string, mtime time.Time) {
		f.MTime = mtime
		f.File("/usr/mail/"+user, user, "mail", 0o660, body)
	}
	mail("dkowalsk", mailbox([]message{
		{"root", "Output from cron", ago(4 * day), "/usr/lib/acct/csarun: WARNING: /usr/adm/acct/day/pacct3 grew past 8 MB\n"},
		{
			"tpdaemon", "tape VSN A00417: read error, marked DOWN", ago(9 * day),
			"Device tp2 reported a permanent read error on VSN A00417 at block 18322.\nThe volume has been marked DOWN in the catalog.\n",
		},
		{
			"mrivera", "ccm3 restart", parityKill.Add(26 * time.Minute),
			"Dan -- the T42 run died at day 117 again with the vector parity error on cpu 5.\n" +
				"I resubmitted with cpu 0-3 only (cpu -n 0-3 in the script).  Can we get CE in?\n  Maria\n",
		},
	}), parityKill.Add(26*time.Minute))
	mail("mrivera", mailbox([]message{
		{
			"root", "NQS request 4098.sn9417 completed", ago(9 * day),
			"Request 4098.sn9417 (ccm3_t42) completed.\nExit status: 0\nCPU time used: 312411 seconds\n",
		},
		{
			"lindqvst", "AMIP comparison", ago(19 * day),
			"Maria, can you dmget the 1979-1988 tar for me?  The tape library only lets one of us at a time.\n  -E\n",
		},
	}), ago(9*day))
	mail("hpark", mailbox([]message{
		{
			"root", "NQS request 4102.sn9417 aborted", ago(6 * day),
			"Request 4102.sn9417 (wing3d) aborted: Operand range error\nA core file was written to /home/hpark/cfd/core.\n",
		},
	}), ago(6*day))

	// cron.
	f.MTime = time.Date(2001, 3, 1, 8, 0, 0, 0, time.UTC)
	f.File("/usr/spool/cron/crontabs/root", "root", "sys", 0o600, rootCrontab)
	f.File("/usr/spool/cron/crontabs/adm", "adm", "adm", 0o600,
		"0 * * * * /usr/lib/acct/ckpacct\n0 23 * * 0-6 /usr/lib/acct/dodisk -a -v 2> /usr/adm/acct/nite/dk2log\n"+
			"0 0 * * 0-6 /usr/lib/acct/csarun 2> /usr/adm/acct/nite/fd2log\n15 5 1 * * /usr/lib/acct/csaperiod -r 2> /usr/adm/acct/nite/pd2log\n")
	f.File("/usr/spool/cron/crontabs/dkowalsk", "dkowalsk", "sysprog", 0o600,
		"# weekly NQS usage report to the department chair\n0 7 * * 1 /home/dkowalsk/bin/nqsreport | mail -s 'J90 weekly' chair\n"+
			"30 6 * * * /home/dkowalsk/bin/dmfcheck\n")

	// Logs.
	f.MTime = e.BootTime
	f.File("/usr/tmp/nqs.log", "root", "sys", 0o644, nqsBootLog(e.BootTime.In(zone)))
	startup := e.BootTime.In(zone).Add(41 * time.Second).Format("Mon Jan _2 15:04:05 MST 2006")
	f.File("/etc/rc.log", "root", "sys", 0o644, "Multiuser startup "+startup+"\n")
	f.MTime = ago(requests[1].started).Add(51 * time.Second) // the latest entry in both
	f.File("/usr/spool/nqs/log", "root", "sys", 0o644, nqsLog(ago))
	f.File("/usr/adm/syslog", "root", "sys", 0o644, e.syslog())
	dkIn, _ := e.lastSession("dkowalsk")
	f.MTime = dkIn.Add(7 * time.Minute)
	f.File("/usr/adm/sulog", "root", "sys", 0o600, e.sulog())
	f.MTime, _ = e.session(wtmp[0])
	f.File("/usr/adm/authlog", "root", "sys", 0o600, e.authlog())
	f.MTime = ago(errRecords[len(errRecords)-1].d)
	f.Synthetic("/usr/adm/errfile", "root", "sys", 0o644, []byte("\x00\x00\x00\x00\x00\x00\x01\x2c"), 51_200)
	for i := range 7 {
		d := now.AddDate(0, 0, -i)
		f.MTime = d
		f.Synthetic(fmt.Sprintf("/usr/adm/sa/sa%02d", d.Day()), "adm", "adm", 0o644, []byte("SAR\x00"), 147_456-int64(i)*512)
	}
	f.MTime = ago(10 * time.Minute)
	f.Synthetic("/usr/adm/acct/day/pacct", "adm", "adm", 0o664, []byte("\x00\x00\x00\x00\x00\x00\x00\x03"), 2_301_440)
	f.Synthetic("/usr/adm/acct/day/nqacct", "adm", "adm", 0o664, []byte("\x00\x00\x00\x00\x00\x00\x00\x03"), 40_960)
	// csarun runs from adm's crontab at midnight.
	f.MTime = time.Date(now.Year(), now.Month(), now.Day(), 0, 3, 41, 0, zone)
	if f.MTime.After(now) {
		f.MTime = f.MTime.AddDate(0, 0, -1)
	}
	f.File("/usr/adm/acct/nite/fd2log", "adm", "adm", 0o644, "csarun: started "+f.MTime.Format("Mon Jan _2 15:04:05 2006")+"\ncsarun: completed\n")

	// The DMF archive.
	f.MTime = time.Date(2002, 1, 15, 12, 0, 0, 0, time.UTC)
	for _, u := range []string{"mrivera", "lindqvst", "hpark"} {
		a, _ := lookupAccount(u)
		f.Dir("/dmf/"+u, u, groupName(a.gid), 0o755)
	}
	dir("/dmf/mrivera/ccm3", "mrivera", time.Date(2004, 3, 9, 10, 0, 0, 0, time.UTC))
	dir("/dmf/lindqvst/archive", "lindqvst", time.Date(1998, 5, 20, 10, 0, 0, 0, time.UTC))
	dmf := []struct {
		mtime time.Time
		path  string
		size  int64
	}{
		{time.Date(2001, 3, 3, 14, 2, 0, 0, time.UTC), "/dmf/mrivera/ccm3/t42_amip_1979-1988.tar", 641_728_512},
		{time.Date(2001, 5, 21, 9, 47, 0, 0, time.UTC), "/dmf/mrivera/ccm3/t42_amip_1989-1998.tar", 655_360_000},
		{ago(12 * day), "/dmf/mrivera/ccm3/t42_2xco2_spinup.tar", 318_767_104},
		{time.Date(1997, 2, 11, 17, 30, 0, 0, time.UTC), "/dmf/lindqvst/archive/ccm2_1994_runs.tar.Z", 201_326_592},
		{ago(3 * time.Hour), "/dmf/hpark/m6_fine_restart.dat", 94_371_840},
		{time.Date(2005, 10, 4, 11, 20, 0, 0, time.UTC), "/dmf/hpark/m6_coarse_sol.dat", 23_068_672},
	}
	for _, d := range dmf {
		user := strings.Split(d.path, "/")[2]
		a, _ := lookupAccount(user)
		f.MTime = d.mtime
		f.Synthetic(d.path, user, groupName(a.gid), 0o644, []byte(strings.TrimPrefix(d.path, "/dmf/")), d.size)
	}
}

type message struct {
	from    string
	subject string
	at      time.Time
	body    string
}

func mailbox(msgs []message) string {
	var b strings.Builder
	for _, m := range msgs {
		fmt.Fprintf(&b, "From %s %s\nDate: %s\nFrom: %s\nSubject: %s\n\n%s\n", m.from, m.at.Format("Mon Jan _2 15:04:05 2006"),
			m.at.Format("Mon, _2 Jan 2006 15:04:05 -0700"), m.from, m.subject, m.body)
	}
	return b.String()
}

// sulog is /usr/adm/sulog. The recent su attempts fall inside the users'
// login sessions.
func (e *Env) sulog() string {
	zone := e.TimeZone()
	dkIn, _ := e.lastSession("dkowalsk")
	operIn, _ := e.lastSession("oper")
	hpIn, _ := e.lastSession("hpark")
	var b strings.Builder
	for _, s := range []struct {
		at  time.Time
		ok  string
		tty string
		who string
	}{
		{e.ago(37 * 24 * time.Hour), "+", "ttyp001", "dkowalsk-root"},
		{e.ago(9*24*time.Hour + 2*time.Hour), "+", "ttyp001", "dkowalsk-root"},
		{operIn.Add(3 * time.Minute), "+", "ttyp000", "oper-root"},
		{hpIn.Add(20 * time.Minute), "-", "ttyp003", "hpark-root"},
		{dkIn.Add(7 * time.Minute), "+", "ttyp001", "dkowalsk-root"},
	} {
		fmt.Fprintf(&b, "SU %s %s %s %s\n", s.at.In(zone).Format("01/02 15:04"), s.ok, s.tty, s.who)
	}
	return b.String()
}

// authlog is /usr/adm/authlog: sshd's record of the wtmp logins and one
// failed root password, in the order syslogd appended them.
func (e *Env) authlog() string {
	type entry struct {
		at   time.Time
		line string // without the PID
	}
	var entries []entry
	for i, r := range wtmp {
		start, _ := e.session(r)
		entries = append(entries, entry{start, fmt.Sprintf("Accepted password for %s from %s port %d ssh2", r.user, r.from, 1022+i*3)})
	}
	hpIn, _ := e.lastSession("hpark")
	entries = append(entries, entry{hpIn.Add(24 * time.Minute), "Failed password for root from 10.62.8.57 port 1047 ssh2"})
	slices.SortFunc(entries, func(a, b entry) int { return a.at.Compare(b.at) })
	var b strings.Builder
	for i, en := range entries {
		fmt.Fprintf(&b, "%s %s sshd[%d]: %s\n", en.at.In(e.TimeZone()).Format("Jan _2 15:04:05"), e.Config.Hostname, 30100+i*411, en.line)
	}
	return b.String()
}

// syslog is /usr/adm/syslog, oldest first: the last boot's messages fall
// among the others wherever the boot did.
func (e *Env) syslog() string {
	h := e.Config.Hostname
	zone := e.TimeZone()
	boot := e.BootTime
	type line struct {
		at  time.Time
		msg string
	}
	lines := []line{
		{boot.Add(12 * time.Second), "unicos: UNICOS " + release + " " + version + " " + model + " sn" + serial},
		{boot.Add(13 * time.Second), fmt.Sprintf("unicos: %d CPUs, %d words memory, clock period %d ps", ncpu, memWords, clockPS)},
		{boot.Add(15 * time.Second), "unicos: IOS-V iop0 iop1 online"},
		{boot.Add(38 * time.Second), "fsck: /dev/dsk/home: 168410 files, 13785684 used, 2214316 free"},
		{boot.Add(51 * time.Second), "dmdaemon[166]: DMF 2.6 started, 4 tape drives configured"},
		{boot.Add(53 * time.Second), "nqsdaemon[174]: NQS 3.3 started, 5 queues"},
		{e.ago(9 * 24 * time.Hour), "tpdaemon[158]: tp2 VSN A00417 permanent read error, volume DOWN"},
		{e.ago(errRecords[len(errRecords)-1].d), "unicos: CPU 5 vector register parity error, process 30912 (ccm3.x) killed"},
		{e.ago(requests[0].started), "nqsdaemon[174]: request 4113.sn9417 started, jid 2207"},
		{e.ago(7 * time.Hour), "dmdaemon[166]: recall complete, /dmf/hpark/m6_fine_restart.dat"},
		{e.ago(requests[1].started), "nqsdaemon[174]: request 4120.sn9417 started, jid 2231"},
		{e.ago(requests[1].started).Add(51 * time.Second), "nqsdaemon[174]: request 4121.sn9417 queued, medium user limit"},
	}
	slices.SortStableFunc(lines, func(a, b line) int { return a.at.Compare(b.at) })
	var b strings.Builder
	for _, l := range lines {
		fmt.Fprintf(&b, "%s %s %s\n", l.at.In(zone).Format("Jan _2 15:04:05"), h, l.msg)
	}
	return b.String()
}

// nqsLog is /usr/spool/nqs/log, oldest first.
func nqsLog(ago func(time.Duration) time.Time) string {
	type entry struct {
		at  time.Time
		msg string
	}
	entries := []entry{
		{ago(10 * 24 * time.Hour), "Request <4098.sn9417>: Started, jid 2101."},
		{ago(9 * 24 * time.Hour), "Request <4098.sn9417>: Completed, exit status 0."},
		{ago(6*24*time.Hour + 2*time.Hour), "Request <4102.sn9417>: Started, jid 2142."},
		{ago(6 * 24 * time.Hour), "Request <4102.sn9417>: Aborted by signal 8 (operand range error)."},
		{ago(8 * 24 * time.Hour), "Request <4117.sn9417>: Queued in <weekend>, waiting for queue start."},
		{ago(errRecords[len(errRecords)-1].d), "Request <4111.sn9417>: Aborted by signal 9 (killed by system)."},
		{ago(requests[0].started), "Request <4113.sn9417>: Started, jid 2207."},
		{ago(requests[1].started), "Request <4120.sn9417>: Started, jid 2231."},
		{ago(requests[1].started).Add(51 * time.Second), "Request <4121.sn9417>: Queued in <medium>, user run limit reached."},
	}
	slices.SortStableFunc(entries, func(a, b entry) int { return a.at.Compare(b.at) })
	var b strings.Builder
	for _, l := range entries {
		fmt.Fprintf(&b, "%s NQS(INFO): %s\n", l.at.Format("01/02/06 15:04:05"), l.msg)
	}
	return b.String()
}

func nqsBootLog(boot time.Time) string {
	return "NQS(INFO): local mid = 9417\n" +
		"NQS(INFO): nqs_boot(): TZ=CST6CDT\n" +
		"NQS(INFO): gen_shrpri_tree(): Fair Share turned off, Share_wt sched factor set.\n" +
		"NQS(INFO): upp_setlogfil(): Logfilename - /usr/spool/nqs/log\n" +
		"NQS(INFO): netdaemon(): Listening on TCP/IP port: nqs\n" +
		"NQS(INFO): nqs_rbuild(): Set flag for first time thru spawn.\n" +
		"NQS(INFO): nqs_boot(): BOOTDONE, Database present.\n" +
		"NQS(INFO): upp_setchkpntdir(): New directory = /usr/spool/nqs/private/root/chkt\n" +
		"NQS(INFO): nqs_boot(): started " + boot.Add(53*time.Second).Format("Mon Jan _2 15:04:05 2006") + "\n"
}

func tapeLog(ago func(time.Duration) time.Time) string {
	var b strings.Builder
	b.WriteString("date        time   drive  VSN     req by     note\n")
	for _, t := range []struct {
		drive string
		vsn   string
		who   string
		note  string
		d     time.Duration
	}{
		{"tp1", "A00311", "lindqvst", "ccm2 archive, ok", 40 * 24 * time.Hour},
		{"tp2", "A00417", "dmf", "READ ERROR - pulled, sent to vault for copy", 9 * 24 * time.Hour},
		{"tp0", "A00418", "dmf", "replacement copy of A00417, ok", 8 * 24 * time.Hour},
		{"tp3", "C00102", "oper", "cleaning cartridge, tp3 was flagging", 73 * time.Hour},
	} {
		fmt.Fprintf(&b, "%s  %s  %-5s  %s  %-9s  %s\n", ago(t.d).Format("2006-01-02"), ago(t.d).Format("15:04"), t.drive, t.vsn, t.who, t.note)
	}
	return b.String()
}

func vectorNotes(latest, first time.Time) string {
	return "CPU 5 vector register parity errors\n====================================\n\n" +
		first.Format("01/02/2006") + "  first one.  ccm3.x killed, errpt shows VREG PARITY cpu 5 V3.\n" +
		"            Ran onl diags (olnet) overnight - clean.  Probably a module going.\n" +
		latest.Format("01/02/2006") + "  three more this month, always cpu 5, always under ccm3 load.\n" +
		"            Took cpu 5 out with 'cpu -n 5 -d' for a day, no errors on 0-4,6,7.\n" +
		"            Put it back - users want all 8 for the long queue.\n\n" +
		"Options:\n" +
		"  - CE says no PM-0 modules left in the region.  eBay had one last year (!).\n" +
		"  - Run long queue on 7 CPUs: edit nqs_config, CPU mask for long.\n" +
		"  - Tell Maria to restart from the nightly checkpoint, which she does anyway.\n\n" +
		"DON'T reboot to clear it: the IOS-V boot disk on iop1 is the last one we have.\n"
}

const tapeNotes = `StorageTek 4400 / DMF notes
---------------------------

Drives tp0-tp3 (4480/4490 cartridges).  tp3 needs cleaning every ~2 weeks.
DMF 2.6, two copies of everything (MSPs: silo1, silo2).

  dmdstat -v            DMF daemon status
  dmvoladm -m silo1     volume admin
  tpstat                what is mounted

Free scratch cartridges left: 31.  No more on order -- vendor is gone.
When we run out, start recycling A001xx-A002xx (pre-1997 ccm2 copies
are also on the DLT set in the vault).

Vault contact: J. Ortiz, x3390.
`

const y2kNotes = `Y2K checklist for sn9417                                        12/30/99
------------------------
[x] UNICOS 10.0.0.5 installed (Y2K compliant per CRI field notice)
[x] SWS: Solaris 2.6 patches applied
[x] IOS-V kernel 3.0.0.5
[x] NQS dates: tested request with -a 01/01/2000, OK
[x] csarun/ckpacct over the rollover: dry run with setdate on test system
[x] DMF catalog date fields: CRI says fine
[ ] Apache: 1.3.9 is fine.  CGI scripts use localtime, fine.
[x] Plan: shut down NQS at 22:00 12/31, bring up 01/01 09:00 after checks.
`

const dkTodo = `- CE visit for cpu 5 (see notes/cpu5-vector-parity.txt)
- order cleaning cartridges (who still sells 3480/3490 cleaners?)
- hpark keeps hitting operand range errors in wing3d -- talk to him about -ei
- Apache: someone on the outside is hitting /cgi-bin again (error_log). firewall rule?
- the account request form still mails consult@ which nobody reads
- write the decommission plan the chair asked for (again)
`

const dkCshrc = `# .cshrc  dkowalsk
source /etc/cshrc
set path=(/bin /usr/bin /etc /usr/ucb /usr/lib /opt/ctl/bin /usr/local/bin ~/bin .)
if ($?prompt) then
	set prompt="` + "`hostname`" + `% "
	set history=200
	set savehist=200
	alias ll 'ls -l'
	alias qa 'qstat -a'
	alias j 'jstat'
	alias errs '/etc/errpt -a | tail -40'
endif
`

const dkHistory = `jstat
qstat -a
errpt -a | tail -40
cpu -d
su
target
sar -u | tail
tail -20 /usr/adm/syslog
dmls -l /dmf/mrivera/ccm3
vi notes/cpu5-vector-parity.txt
tpstat
df
qstat -b
vi /usr/local/apache/logs/error_log
grep cgi-bin /usr/local/apache/logs/access_log | wc -l
ps -ef | grep httpd
mail
exit
`

const rootHistory = `cd /etc/config
vi nqs_config
qmgr
cpu -d
errpt -a
/etc/cpu -n 5 -d
/etc/cpu -n 5 -u
tail -50 /usr/adm/syslog
udbsee hpark
udbgen -c 'update :hpark: jcpulim[b] :unlimited:'
ls -l /usr/local/apache/logs
/usr/local/apache/bin/apachectl configtest
exit
`

const mrProfile = `# .profile  mrivera
. /etc/profile
PATH=$PATH:$HOME/bin
CCM3=$HOME/ccm3
EDITOR=vi
PS1='$ '
export PATH CCM3 EDITOR PS1
umask 022
`

const mrHistory = `cd ccm3
qstat -a
tail -30 ccm3_t42.o4111
ls -l restart
vi run_ccm3.nqs
qsub run_ccm3.nqs
qstat -a
jstat
dmls -l /dmf/mrivera/ccm3
dmget /dmf/mrivera/ccm3/t42_2xco2_spinup.tar
cd ../post
f90 -O3 -o zonal_mean.x zonal_mean.f90
vi ens_post.nqs
qsub ens_post.nqs
qstat -a
mail dkowalsk
exit
`

const hpHistory = `cd cfd
ls -la
qstat -a
f90 -O3 -ei -o wing3d.x wing3d.f90
f90 -O3 -o wing3d.x wing3d.f90
qsub job.csh
qstat -a
ls -l core
debug wing3d.x core
totalview wing3d.x core
su
exit
`

const ccm3Job = `#QSUB -q long
#QSUB -r ccm3_t42
#QSUB -lT 120:00:00
#QSUB -lM 48Mw
#QSUB -eo
#QSUB -o ccm3_t42.o$QSUB_REQID
#
# CCM3.6 T42L18, AMIP SST, restart run.  Uses CPUs 0-3 only until
# Dan gets cpu 5 fixed (vector parity errors kill the run).
#
set -x
cd $HOME/ccm3
ja
NCPUS=4
export NCPUS
cpu -n 0-3 ./ccm3.x < namelist
ja -st
`

const ccm3Namelist = ` &CCMEXP
 CASEID   = 'amip_t42_r6',
 CTITLE   = 'CCM3.6 T42L18 AMIP restart, sn9417',
 NSREST   = 1,
 NESTEP   = -365,
 NHTFRQ   = -24,
 MFILT    = 30,
 IRT      = 365,
 REST_PFILE = '/home/mrivera/ccm3/restart/r0042.0124',
 BNDTVS   = '/dmf/mrivera/ccm3/sst_amip_t42.nc',
 &END
`

func ccm3Output(start, end time.Time) string {
	var b strings.Builder
	b.WriteString("+ cd /home/mrivera/ccm3\n+ ja\n+ NCPUS=4\n+ export NCPUS\n+ cpu -n 0-3 ./ccm3.x\n")
	fmt.Fprintf(&b, " CCM3.6 T42L18  sn9417  %s\n NSTEP=     0  DAY  0  restart from r0042.0124\n", start.Format("01/02/06 15:04:05"))
	for d := 1; d <= 6; d++ {
		fmt.Fprintf(&b, " NSTEP=%6d  DAY %2d  GLOBAL MEAN TS= %7.3f  PS= %8.2f\n",
			d*72, d, 287.41+float64(d%3)*0.013, 985.12+float64(d%4)*0.02)
	}
	if !end.IsZero() {
		fmt.Fprintf(&b, " RUN COMPLETED %s\n+ ja -st\n", end.Format("01/02/06 15:04:05"))
	}
	return b.String()
}

const radctl = `      subroutine radctl(lat     ,hbuf    ,clat    ,coslat  ,ts      ,
     $                  pmid    ,pint    ,pmln    ,piln    ,t       ,
     $                  h2ommr  ,cld     ,effcld  ,clwp    ,coszrs  ,
     $                  qrs     ,qrl     ,flwds   ,fsns    ,fsnt    )
C-----------------------------------------------------------------------
C
C Driver for radiation computation.
C
C Radiation uses cgs units, so conversions must be done from
C model fields to radiation fields.
C
C---------------------------Code history--------------------------------
C
C Original version:  CCM1
C Standardized:      J. Rosinski, June 1992
C Reviewed:          J. Kiehl, B. Briegleb, August 1992
C Local change:      M. Rivera, CDIR$ IVDEP on the cloud loop (sn9417)
C
C-----------------------------------------------------------------------
#include <implicit.h>
#include <pmgrid.h>
CDIR$ IVDEP
      do i=1,plon
         fsns(i) = 0.
         fsnt(i) = 0.
      end do
`

const ccm3Makefile = `# CCM3 on the J90.  CF90 3.3, -O3 vectorizes the physics loops.
FC      = f90
FFLAGS  = -O3 -dp -e0 -Ca
LDFLAGS = -Wl"-f indef"
OBJS    = $(SRCS:.F=.o)

ccm3.x: $(OBJS)
	$(FC) $(LDFLAGS) -o $@ $(OBJS) -L/usr/local/lib -lnetcdf

clean:
	rm -f *.o ccm3.x
`

const zonalMean = `program zonal_mean
  ! Zonal-mean surface temperature from the CCM3 history tapes.
  implicit none
  integer, parameter :: nlon = 128, nlat = 64
  real :: ts(nlon, nlat), zm(nlat)
  integer :: j, rec
  open(10, file='h0001.dat', form='unformatted', access='direct', recl=nlon*nlat)
  do rec = 1, 30
     read(10, rec=rec) ts
     do j = 1, nlat
        zm(j) = sum(ts(:, j)) / nlon
     end do
     write(*, '(i4, 64f8.2)') rec, zm
  end do
end program zonal_mean
`

const wing3d = `program wing3d
  ! Explicit 5-stage Runge-Kutta Euler solver, structured grid.
  ! H. Park.  Vectorizes on the J90 with -O3 (check with -rm listing).
  implicit none
  integer :: ni, nj, nk, nsteps, n
  real, allocatable :: q(:,:,:,:), res(:,:,:,:)
  real :: cfl, resid
  namelist /grid/ ni, nj, nk
  namelist /solve/ cfl, nsteps, resid
  read(*, nml=grid)
  read(*, nml=solve)
  allocate(q(5, ni, nj, nk), res(5, ni, nj, nk))
  call init_flow(q)
  do n = 1, nsteps
     call rk5_step(q, res, cfl)
     if (mod(n, 100) == 0) write(*, '(a,i6,a,es12.4)') ' step', n, '  L2(res)=', sqrt(sum(res**2))
  end do
end program wing3d
`

const lindqvstNotes = `CCM2 / CCM3 intercomparison -- notes for the write-up
=====================================================

The 1994 CCM2 runs are on /dmf/lindqvst/archive (compressed tar).  Maria
has the CCM3 T42 AMIP set.  Both need dmget; ask her first, the library
only mounts one tape at a time for us now.

Table 3 still needs the DJF zonal means.  The old plotting code is on
nimbus, not here.
`

const nqsReport = `#!/bin/sh
# nqsreport -- weekly CPU usage by user from CSA accounting.  dk 3/2001
echo "J90 (sn9417) usage for the week ending ` + "`date +%m/%d/%y`" + `"
echo
/usr/lib/acct/csacom -U /usr/adm/acct/sum/data/pacct.week 2>/dev/null | head -20
echo
qstat -b
`

const dmfCheck = `#!/bin/sh
# dmfcheck -- complain if DMF free space or scratch tapes run low.  dk 3/2001
FREE=` + "`df /dmf | awk '{print $6}' | tr -d '(%)'`" + `
if [ ${FREE%.*} -lt 10 ]; then
	echo "/dmf is below 10% free" | mail -s "DMF space" dkowalsk
fi
`

const crayMonJava = `// CrayMon.java -- system monitor applet for sn9417.  dk 12/99
import java.applet.Applet;
import java.awt.*;
import java.io.*;
import java.net.*;

public class CrayMon extends Applet implements Runnable {
    Thread poller;
    int[] cpu = new int[8];
    String status = "connecting...";

    public void start() {
        poller = new Thread(this);
        poller.start();
    }

    public void run() {
        int interval = Integer.parseInt(getParameter("interval"));
        while (poller != null) {
            try {
                URL u = new URL(getCodeBase(), getParameter("feed"));
                BufferedReader in = new BufferedReader(new InputStreamReader(u.openStream()));
                String line;
                while ((line = in.readLine()) != null) {
                    if (line.startsWith("CPU ")) {
                        int sp = line.indexOf(' ', 4);
                        cpu[Integer.parseInt(line.substring(4, sp))] = Integer.parseInt(line.substring(sp + 1));
                    }
                }
                in.close();
                status = "ok";
            } catch (Exception e) {
                status = e.toString();
            }
            repaint();
            try { Thread.sleep(interval * 1000); } catch (InterruptedException e) { }
        }
    }
}
`

const rootCrontab = `0 2 * * 0,4 /etc/cron.d/logchecker
5 4 * * * find /tmp -type f -mtime +7 -exec rm -f {} \;
10 4 * * * find /usr/tmp -type f -mtime +14 -exec rm -f {} \;
0 3 * * * /usr/lib/dm/dmfsfree -a
30 3 * * 0 /usr/lib/dm/dmaudit -r > /usr/adm/dmaudit.out 2>&1
`
