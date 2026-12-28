package os400

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// endOfListing closes every printed listing.
const endOfListing = "                     * * * * *  E N D  O F  L I S T I N G  * * * * *\n"

// header is the first line of a spooled listing: product, release, title,
// system name, date, time, and page. The listings here fit on one page.
func (j *clJob) header(title string) string {
	pad := max(0, 52-len(title))
	return fmt.Sprintf(" 5770SS1 %s  %s %*s%s%*s %-8s  %s  %s     Page %4d\n",
		vrm, sfBuild, pad/2, "", title, pad-pad/2, "", j.env.systemName(),
		j.now.Format("01/02/06"), j.now.Format("15:04:05"), 1)
}

// field formats a "Label . . . :   value" line as IBM i prints prompts:
// the leader alternates dots and blanks so that its dots line up in the
// same columns on every line, ending in " :" at width.
func field(indent int, label string, width int, value string) string {
	lead := []byte(strings.Repeat(" ", max(width-len(label), 2)))
	for i := len(lead) - 3; i >= 1; i -= 2 {
		lead[i] = '.'
	}
	lead[len(lead)-1] = ':'
	return fmt.Sprintf("%*s%s%s   %s\n", indent, "", label, lead, value)
}

// systemLibl is QSYSLIBL; userLibl is QUSRLIBL.
var (
	systemLibl = []string{"QSYS", "QSYS2", "QHLPSYS", "QUSRSYS"}
	userLibl   = []string{"QGPL", "QTEMP", "ERPDTA", "ERPOBJ"}
)

// libl returns the job's library list.
func (j *clJob) libl() []string {
	out := slices.Clone(systemLibl)
	cur := j.profile().CurLib
	if cur != "" && cur != "*CRTDFT" {
		out = append(out, cur)
	}
	for _, l := range userLibl {
		if l != cur {
			out = append(out, l)
		}
	}
	return out
}

func (j *clJob) dsplibl(*clCommand) clResult {
	var b strings.Builder
	b.WriteString(j.header("Library List"))
	b.WriteString("                         ASP\n Library     Type      Device      Text Description\n")
	cur := j.profile().CurLib
	for _, l := range j.libl() {
		text, _ := libraryText(l)
		var typ string
		switch {
		case slices.Contains(systemLibl, l):
			typ = "SYS"
		case l == cur && cur != "":
			typ = "CUR"
		default:
			typ = "USR"
		}
		if l == "QTEMP" {
			text = ""
		}
		fmt.Fprintf(&b, " %-10s  %-4s                  %s\n", l, typ, text)
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

// subsystems are the active subsystems, in WRKACTJOB order.
var subsystems = []string{"ERPSBS", "QBATCH", "QCMN", "QCTL", "QHTTPSVR", "QINTER", "QSERVER", "QSPL", "QSYSWRK", "QUSRWRK"}

// activeJob is a job WRKACTJOB lists.
type activeJob struct {
	Sbs        string
	Name       string
	User       string
	Type       string
	Fn         string
	Status     string
	Port       []int
	Number     int
	Pool       int
	Pty        int
	CPU        float64
	CPUPercent float64
	Threads    int
}

// jobTable lists the jobs that are always active, the way WRKACTJOB shows
// them; "-" is an empty field. The last two rows are the caller's own
// PASE bash and system jobs.
const jobTable = `
# SBS    JOB        USER     TYPE FUNCTION         STATUS POOL PTY CPU    THREADS PORTS
ERPSBS   ERPSBS     QSYS     SBS  -                DEQW   0    0   0      0       -
ERPSBS   ERPMON     ERPBATCH ASJ  PGM-ERPMON       DEQW   2    50  512.3  0       -
ERPSBS   ORDIMPORT  ERPBATCH BCH  PGM-ORD050R      DLYW   2    50  2214.9 0       -
QBATCH   QBATCH     QSYS     SBS  -                DEQW   0    0   0      0       -
QCMN     QCMN       QSYS     SBS  -                DEQW   0    0   0      0       -
QCTL     QCTL       QSYS     SBS  -                DEQW   0    0   0      0       -
QCTL     QSYSSCD    QPGMR    BCH  PGM-QEZSCNEP     EVTW   2    10  18.4   0       -
QHTTPSVR QHTTPSVR   QSYS     SBS  -                DEQW   0    0   0      0       -
QHTTPSVR ADMIN      QTMHHTTP BCH  PGM-QZHBMAIN     SIGW   2    25  3.1    2       -
QHTTPSVR ADMIN      QTMHHTTP BCI  PGM-QZSRLOG      SIGW   2    25  .8     2       -
QHTTPSVR ADMIN      QTMHHTTP BCI  PGM-QZSRHTTP     SIGW   2    25  41.6   26      2001,2010
QHTTPSVR ADMIN1     QLWISVR  BCI  JVM-com.ibm.lang THDW   2    25  1873.2 141     2002,2003
QHTTPSVR ADMIN2     QLWISVR  BCI  JVM-com.ibm.lang THDW   2    25  402.7  97      -
QHTTPSVR ADMIN3     QLWISVR  BCI  JVM-com.ibm.lang THDW   2    25  96.1   63      -
QHTTPSVR ADMIN4     QLWISVR  BCI  JVM-com.ibm.lang THDW   2    25  118.0  71      -
QHTTPSVR ADMIN5     QLWISVR  BCI  JVM-com.ibm.lang THDW   2    25  77.5   58      -
QHTTPSVR ERPWEB     QTMHHTTP BCH  PGM-QZHBMAIN     SIGW   2    25  2.2    2       -
QHTTPSVR ERPWEB     QTMHHTTP BCI  PGM-QZSRLOG      SIGW   2    25  6.4    2       -
QHTTPSVR ERPWEB     QTMHHTTP BCI  PGM-QZSRHTTP     SIGW   2    25  388.9  46      80,443
QHTTPSVR ERPWEB     QTMHHTP1 BCI  PGM-QZSRCGI      TIMW   2    25  214.0  1       -
QINTER   QINTER     QSYS     SBS  -                DEQW   0    0   0      0       -
QINTER   QPADEV0007 LNGUYEN  INT  MNU-ERPMENU      DSPW   3    20  4.6    0       -
QINTER   QPADEV0011 DMUELLER INT  CMD-WRKACTJOB    DSPW   3    20  1.9    0       -
QSERVER  QSERVER    QSYS     SBS  -                DEQW   0    0   0      0       -
QSERVER  QPWFSERVSD QUSER    BCH  -                SELW   2    20  .4     0       8473,9473
QSERVER  QPWFSERVSO QUSER    PJ   -                PSRW   2    20  0      0       -
QSERVER  QSERVER    QPGMR    ASJ  -                EVTW   2    0   1.1    0       -
QSERVER  QZLSSERVER QPGMR    BCH  PGM-QZLSSERVER   EVTW   2    20  12.0   0       139,445
QSPL     QSPL       QSYS     SBS  -                DEQW   0    0   0      0       -
QSPL     PRT01      QSPLJOB  WTR  -                MSGW   2    15  .3     0       -
QSYSWRK  QSYSWRK    QSYS     SBS  -                DEQW   0    0   0      0       -
QSYSWRK  QTCPIP     QTCP     BCH  -                DEQW   2    15  4.0    0       -
QSYSWRK  QTCPMONITR QTCP     BCH  -                DEQW   2    15  9.5    0       -
QSYSWRK  QTFTP01244 QTCP     BCH  -                TIMW   2    25  .6     0       21
QSYSWRK  QTGTELNETS QTCP     BCH  -                DEQW   2    20  2.1    0       23
QSYSWRK  QZDASRVSD  QUSER    BCH  -                SELW   2    20  .7     0       8471,9471
QSYSWRK  QZRCSRVSD  QUSER    BCH  -                SELW   2    20  .2     0       8475,9475
QSYSWRK  QZSCSRVSD  QUSER    BCH  -                SELW   2    20  .3     0       8470,9470
QSYSWRK  QZSOSGND   QUSER    BCH  -                SELW   2    20  .5     0       8476,9476
QSYSWRK  QZSOSMAPD  QUSER    BCH  -                SELW   2    20  .1     0       449
QSYSWRK  QRWTLSTN   QUSER    BCH  -                SELW   2    20  .2     0       446
QSYSWRK  QZHQSSRV   QUSER    BCH  -                SELW   2    20  .1     0       8472,9472
QUSRWRK  QUSRWRK    QSYS     SBS  -                DEQW   0    0   0      0       -
QUSRWRK  QP0ZSPWP   QSECOFR  BCI  PGM-sshd         SELW   2    20  61.2   1       22
QUSRWRK  QP0ZSPWP   POSTGRES BCI  PGM-postgres     SELW   2    50  88.3   1       5432
QUSRWRK  QP0ZSPWP   POSTGRES BCI  PGM-postgres     SELW   2    50  .4     1       -
QUSRWRK  QP0ZSPWP   POSTGRES BCI  PGM-postgres     SELW   2    50  .4     1       -
QUSRWRK  QP0ZSPWP   POSTGRES BCI  PGM-postgres     SELW   2    50  .4     1       -
QUSRWRK  QP0ZSPWP   POSTGRES BCI  PGM-postgres     SELW   2    50  .4     1       -
QUSRWRK  QP0ZSPWP   POSTGRES BCI  PGM-postgres     SELW   2    50  .4     1       -
QUSRWRK  QP0ZSPWP   POSTGRES BCI  PGM-postgres     SELW   2    50  .4     1       -
QUSRWRK  QZDASOINIT QUSER    PJ   PGM-QZDASOINIT   TIMW   2    20  .2     0       -
QUSRWRK  QZDASOINIT QUSER    PJ   PGM-QZDASOINIT   TIMW   2    20  .2     0       -
QUSRWRK  QZDASOINIT QUSER    PJ   PGM-QZDASOINIT   TIMW   2    20  .2     0       -
QUSRWRK  QZDASOINIT QUSER    PJ   PGM-QZDASOINIT   TIMW   2    20  .2     0       -
QUSRWRK  QZDASOINIT ERPBATCH PJ   PGM-QZDASOINIT   TIMW   2    20  31.0   0       -
QUSRWRK  QZRCSRVS   QUSER    PJ   PGM-QZRCSRVS     PSRW   2    20  0      0       -
QUSRWRK  QSQSRVR    QUSER    PJ   PGM-QSQSRVR      PSRW   2    20  0      0       -
QUSRWRK  QP0ZSPWP   -        BCI  PGM-bash         SELW   2    20  .1     1       -
QUSRWRK  QP0ZSPWP   -        BCI  PGM-system       RUN    2    20  0      1       -
`

// parseJobs parses jobTable, skipping rows that do not parse; the tests
// check that none are skipped.
func parseJobs(table string) []activeJob {
	var jobs []activeJob
	for line := range strings.Lines(table) {
		f := strings.Fields(line)
		if len(f) != 11 || f[0] == "#" {
			continue
		}
		for i, v := range f {
			if v == "-" {
				f[i] = ""
			}
		}
		pool, err1 := strconv.Atoi(f[6])
		pty, err2 := strconv.Atoi(f[7])
		cpu, err3 := strconv.ParseFloat(f[8], 64)
		threads, err4 := strconv.Atoi(f[9])
		if errors.Join(err1, err2, err3, err4) != nil {
			continue
		}
		jb := activeJob{
			Sbs: f[0], Name: f[1], User: f[2], Type: f[3], Fn: f[4], Status: f[5],
			Pool: pool, Pty: pty, CPU: cpu, Threads: threads,
		}
		for p := range strings.SplitSeq(f[10], ",") {
			if n, err := strconv.Atoi(p); err == nil {
				jb.Port = append(jb.Port, n)
			}
		}
		jobs = append(jobs, jb)
	}
	return jobs
}

// activeJobs returns the jobs running now, including the caller's own.
func (j *clJob) activeJobs() []activeJob {
	base := 313000 // the first job numbers after the last IPL

	jobs := parseJobs(jobTable)
	bash, system := jobs[len(jobs)-2], jobs[len(jobs)-1]
	bash.User, bash.Number = j.user, jobNumber(j.p.Sh.PID)
	system.User, system.Number = j.user, j.number
	jobs = append(jobs[:len(jobs)-2], bash, system)
	for i := range jobs {
		if jobs[i].Number == 0 {
			jobs[i].Number = base + i*37 + int(fnvHash(jobs[i].Name+jobs[i].User)%31)
		}
	}
	workers, _, _ := j.p.Sh.FS.Workload().Snapshot()
	for _, w := range workers {
		jobs = append(jobs, activeJob{Sbs: "QBATCH", Name: w.Cmd, User: w.User, Number: jobNumber(w.PID),
			Type: "BCH", Fn: "CMD-" + w.Cmd, Status: "RUN", Pool: 2, Pty: 50, CPU: w.CPU.Seconds(), Threads: 1,
			CPUPercent: w.CPUPct / 4})
	}
	return jobs
}

func (j *clJob) wrkactjob(c *clCommand) clResult {
	sbsFilter := c.get("SBS")
	jobs := j.activeJobs()
	var b strings.Builder
	b.WriteString(j.header("Work with Active Jobs"))
	b.WriteString(field(1, "Reset", 40, "*NO"))
	b.WriteString(field(1, "Subsystems", 40, orAll(sbsFilter)))
	b.WriteString(field(1, "CPU Percent Limit", 40, "*NONE"))
	b.WriteString(field(1, "Response Time Limit", 40, "*NONE"))
	b.WriteString(field(1, "Sequence", 40, "*SBS"))
	b.WriteString(field(1, "Job name", 40, "*ALL"))
	_, _, busy := j.p.Sh.FS.Workload().Snapshot()
	b.WriteString(field(1, "CPU %", 40, fmt.Sprintf("%9.1f", min(3.8+busy*100, 100))))
	b.WriteString(field(1, "Elapsed time", 40, "00:00:00"))
	b.WriteString(field(1, "Active jobs", 40, strconv.Itoa(len(jobs))))
	b.WriteString("                                                          --------Elapsed---------\n")
	b.WriteString(" Subsystem/Job  User        Number   Type  Pool  Pty      CPU  Int    Rsp  AuxIO  CPU %  Function        Status  Threads\n")
	for i := range jobs {
		jb := &jobs[i]
		if sbsFilter != "" && sbsFilter != "*ALL" && jb.Sbs != sbsFilter {
			continue
		}
		name := "  " + jb.Name
		if jb.Type == "SBS" {
			name = jb.Name
			fmt.Fprintf(&b, " %-14s %-10s  %06d   %-4s  %4d  %3d %8.1f                0     .0                  %-6s  %5d\n",
				name, jb.User, jb.Number, jb.Type, 2, 0, 0.3, jb.Status, 2)
			continue
		}
		thr := max(jb.Threads, 1)
		cpuPct := jb.cpuPercent()
		fmt.Fprintf(&b, " %-14s %-10s  %06d   %-4s  %4d  %3d %8.1f                %d  %5.1f  %-15s %-6s  %5d\n",
			name, jb.User, jb.Number, jb.Type, jb.Pool, jb.Pty, jb.CPU, int(jb.CPU*3)%97, cpuPct, jb.Fn, jb.Status, thr)
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

func orAll(v string) string {
	if v == "" {
		return "*ALL"
	}
	return v
}

func (j *clJob) wrksyssts(*clCommand) clResult {
	var b strings.Builder
	b.WriteString(j.header("Work with System Status"))
	fmt.Fprintf(&b, " %% CPU used . . . . . . . :        3.8    Auxiliary storage:\n"+
		" %% DB capability  . . . . :         .6      System ASP . . . . . . :    1876 G\n"+
		" Elapsed time . . . . . . :   00:00:01      %% system ASP used  . . :    63.4182\n"+
		" Jobs in system . . . . . :       %4d      Total  . . . . . . . . :    1876 G\n"+
		" %% perm addresses . . . . :       .009      Current unprotect used :   21448 M\n"+
		" %% temp addresses . . . . :       .024      Maximum unprotect  . . :   26912 M\n\n",
		jobsInSystem(j.env))
	b.WriteString(" Sys      Pool   Reserved    Max   -----DB-----  ---Non-DB---\n" +
		" Pool   Size M   Size M    Active  Fault  Pages  Fault  Pages\n" +
		"   1   4096.00    902.37   +++++     .0     .0     .4    1.1\n" +
		"   2  51200.00     61.04     814     .1    3.9    1.0    6.2\n" +
		"   3   4096.00       .00      60     .0     .0     .0     .1\n" +
		"   4   5632.00       .00     160     .0     .2     .1     .4\n")
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

func (j *clJob) dspusrprf(c *clCommand) clResult {
	name := c.get("USRPRF")
	if name == "" {
		return analyzerError("CPD0071", "Parameter USRPRF required.")
	}
	pr, ok := loadProfile(j.p.Sh.FS, name)
	if !ok {
		return escape("CPF2204", "User profile %s not found.", name)
	}
	if name != j.user && !j.hasSpcAut("*ALLOBJ") && !j.hasSpcAut("*SECADM") {
		return escape("CPF2217", "Not authorized to user profile %s.", name)
	}
	date := func(t time.Time) string {
		if t.IsZero() {
			return "*NONE"
		}
		return t.In(shopZone).Format("01/02/06")
	}
	expires := "*NONE"
	if pr.Password != "*NONE" && pr.PwdExpItv != "*NOMAX" {
		expires = date(pr.PwdChanged.AddDate(0, 0, 90))
	}
	noPwd := "*NO"
	if pr.Password == "*NONE" {
		noPwd = "*YES"
	}
	spc := strings.Join(pr.SpcAut, "\n"+strings.Repeat(" ", 56))
	if spc == "" {
		spc = "*NONE"
	}
	gid := "*NONE"
	if pr.GID != 0 {
		gid = fmt.Sprintf("%010d", pr.GID)
	}
	prv := "*NONE"
	if !pr.PrvSignon.IsZero() {
		prv = pr.PrvSignon.In(shopZone).Format("01/02/06  15:04:05")
	}
	curlib, inlpgm := pr.CurLib, pr.InlPgm
	if curlib == "" {
		curlib = "*CRTDFT"
	}
	if inlpgm == "" {
		inlpgm = "*NONE"
	}
	var b strings.Builder
	b.WriteString(j.header("Display User Profile - Basic"))
	w := 52
	b.WriteString(field(1, "User profile", w, pr.Name))
	b.WriteString(field(1, "Previous sign-on", w, prv))
	b.WriteString(field(1, "Sign-on attempts not valid", w, strconv.Itoa(pr.Invalid)))
	b.WriteString(field(1, "Status", w, pr.Status))
	b.WriteString(field(1, "Date password last changed", w, date(pr.PwdChanged)))
	b.WriteString(field(1, "Password is *NONE", w, noPwd))
	b.WriteString(field(1, "Password expiration interval", w, pr.PwdExpItv))
	b.WriteString(field(1, "Date password expires", w, expires))
	b.WriteString(field(1, "Password expired", w, "*NO"))
	b.WriteString(field(1, "Block password change", w, "*SYSVAL"))
	b.WriteString(field(1, "Local password management", w, "*YES"))
	b.WriteString(field(1, "User expiration date", w, "*NONE"))
	b.WriteString(field(1, "User expiration interval", w, "0"))
	b.WriteString(field(1, "User class", w, pr.Class))
	b.WriteString(field(1, "Special authority", w, spc))
	b.WriteString(field(1, "Group profile", w, orNone(pr.GrpPrf)))
	b.WriteString(field(1, "Owner", w, pr.Owner))
	b.WriteString(field(1, "Group authority", w, "*NONE"))
	b.WriteString(field(1, "Group authority type", w, "*PRIVATE"))
	b.WriteString(field(1, "Supplemental groups", w, "*NONE"))
	b.WriteString(field(1, "Assistance level", w, "*SYSVAL"))
	b.WriteString(field(1, "Current library", w, curlib))
	if pgmLib, pgm, ok := strings.Cut(inlpgm, "/"); ok {
		b.WriteString(field(1, "Initial program", w, pgm))
		b.WriteString(field(3, "Library", w-2, pgmLib))
	} else {
		b.WriteString(field(1, "Initial program", w, inlpgm))
	}
	b.WriteString(field(1, "Initial menu", w, pr.InlMnu))
	if pr.InlMnu != "*SIGNOFF" {
		b.WriteString(field(3, "Library", w-2, "*LIBL"))
	}
	b.WriteString(field(1, "Limit capabilities", w, pr.LmtCpb))
	b.WriteString(field(1, "Text", w, pr.Text))
	b.WriteString(field(1, "Display sign-on information", w, "*SYSVAL"))
	b.WriteString(field(1, "Limit device sessions", w, "*SYSVAL"))
	b.WriteString(field(1, "Keyboard buffering", w, "*SYSVAL"))
	b.WriteString(field(1, "Maximum allowed storage", w, "*NOMAX"))
	b.WriteString(field(1, "Storage used", w, strconv.Itoa(1024+int(fnvHash(pr.Name)%90_000))))
	b.WriteString(field(1, "Highest scheduling priority", w, "3"))
	b.WriteString(field(1, "Job description", w, pr.JobD))
	b.WriteString(field(3, "Library", w-2, map[bool]string{true: "ERPOBJ", false: "QGPL"}[pr.JobD == "ERPJOBD"]))
	b.WriteString(field(1, "Accounting code", w, ""))
	b.WriteString(field(1, "Message queue", w, pr.Name))
	b.WriteString(field(3, "Library", w-2, "QUSRSYS"))
	b.WriteString(field(1, "Message queue delivery", w, "*NOTIFY"))
	b.WriteString(field(1, "Message queue severity", w, "00"))
	b.WriteString(field(1, "Output queue", w, "*WRKSTN"))
	b.WriteString(field(1, "Printer device", w, "*WRKSTN"))
	b.WriteString(field(1, "Special environment", w, "*SYSVAL"))
	b.WriteString(field(1, "Attention key handling program", w, "*SYSVAL"))
	b.WriteString(field(1, "Sort sequence", w, "*SYSVAL"))
	b.WriteString(field(1, "Language ID", w, "*SYSVAL"))
	b.WriteString(field(1, "Country or region ID", w, "*SYSVAL"))
	b.WriteString(field(1, "Coded character set ID", w, "*SYSVAL"))
	b.WriteString(field(1, "Character identifier control", w, "*SYSVAL"))
	b.WriteString(field(1, "Locale job attributes", w, "*SYSVAL"))
	b.WriteString(field(1, "Locale", w, "*SYSVAL"))
	b.WriteString(field(1, "User options", w, "*NONE"))
	b.WriteString(field(1, "User ID number", w, fmt.Sprintf("%10d", pr.UID)))
	b.WriteString(field(1, "Group ID number", w, gid))
	b.WriteString(field(1, "Home directory", w, pr.Home))
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

func orNone(v string) string {
	if v == "" {
		return "*NONE"
	}
	return v
}

// profileArgs applies CRTUSRPRF/CHGUSRPRF parameters to pr, reporting a
// rejected value.
func (j *clJob) profileArgs(c *clCommand, pr *profile) *clResult {
	if v := c.get("PASSWORD"); v != "" {
		pr.Password, pr.PwdChanged = "", j.now
		if v == "*NONE" {
			pr.Password = "*NONE"
		} else if len(v) < 8 {
			r := escape("CPF4AC2", "Password does not meet all password rules.")
			return &r
		}
	}
	set := func(kw string, dst *string) {
		if v := c.get(kw); v != "" {
			*dst = v
		}
	}
	set("TEXT", &pr.Text)
	set("USRCLS", &pr.Class)
	set("STATUS", &pr.Status)
	set("CURLIB", &pr.CurLib)
	set("INLPGM", &pr.InlPgm)
	set("INLMNU", &pr.InlMnu)
	set("LMTCPB", &pr.LmtCpb)
	set("PWDEXPITV", &pr.PwdExpItv)
	set("HOMEDIR", &pr.Home)
	set("OWNER", &pr.Owner)
	if v := c.get("SPCAUT"); v != "" {
		auts := strings.Fields(strings.Trim(v, "()"))
		if len(auts) == 1 && auts[0] == "*USRCLS" {
			auts = nil
			if pr.Class == "*SECOFR" {
				auts = allSpcAut
			}
		}
		if slices.Contains(auts, "*NONE") {
			auts = nil
		}
		for _, a := range auts {
			if !j.hasSpcAut(a) {
				r := escape("CPF2291", "User profile does not have all special authorities being granted.")
				return &r
			}
		}
		pr.SpcAut = auts
	}
	if v := c.get("GRPPRF"); v != "" {
		if v != "*NONE" {
			if g, ok := loadProfile(j.p.Sh.FS, v); !ok || g.GID == 0 {
				r := escape("CPF2259", "Group profile %s not found.", v)
				return &r
			}
		}
		pr.GrpPrf = v
	}
	return nil
}

func (j *clJob) crtusrprf(c *clCommand) clResult {
	name := c.get("USRPRF")
	if name == "" {
		return analyzerError("CPD0071", "Parameter USRPRF required.")
	}
	if len(name) > 10 || !isCLName(name) {
		return analyzerError("CPD0078", "Value '%s' for parameter USRPRF not a valid name.", name)
	}
	if !j.hasSpcAut("*SECADM") {
		return escape("CPF2292", "*SECADM required to create or change user profiles.")
	}
	if _, ok := loadProfile(j.p.Sh.FS, name); ok {
		return escape("CPF2214", "User profile %s already exists.", name)
	}
	pr := profile{
		Name: name, Class: "*USER", GrpPrf: "*NONE", Status: "*ENABLED", InlMnu: "MAIN", LmtCpb: "*NO",
		JobD: "QDFTJOBD", Home: "/home/" + name, Owner: "*USRPRF", PwdExpItv: "*SYSVAL", Created: j.now,
		PwdChanged: j.now, UID: 1100 + int(fnvHash(name)%800),
	}
	if r := j.profileArgs(c, &pr); r != nil {
		return *r
	}
	if err := storeProfile(j.p.Sh.FS, &pr); err != nil {
		return escape("CPF2225", "Not able to allocate internal system object.")
	}
	j.notifyPassword(c, name)
	return completion("CPC2202", "User profile %s created.", name)
}

func (j *clJob) chgusrprf(c *clCommand) clResult {
	name := c.get("USRPRF")
	pr, ok := loadProfile(j.p.Sh.FS, name)
	if !ok {
		return escape("CPF2204", "User profile %s not found.", name)
	}
	if !j.hasSpcAut("*SECADM") {
		return escape("CPF2217", "Not authorized to user profile %s.", name)
	}
	if r := j.profileArgs(c, &pr); r != nil {
		return *r
	}
	if pr.Status == "*ENABLED" {
		pr.Invalid = 0
	}
	if err := storeProfile(j.p.Sh.FS, &pr); err != nil {
		return escape("CPF2213", "Not able to allocate user profile %s.", name)
	}
	j.notifyPassword(c, name)
	return completion("CPC2205", "User profile %s changed.", name)
}

// notifyPassword reports a PASSWORD() given to a stored profile under the
// lower-case name PASE logins use, so the next SSH login needs it.
func (j *clJob) notifyPassword(c *clCommand, name string) {
	if v := c.get("PASSWORD"); v != "" && v != "*NONE" {
		j.p.Sh.FS.NotifyPasswordChange(strings.ToLower(name), v)
	}
}

func (j *clJob) dltusrprf(c *clCommand) clResult {
	name := c.get("USRPRF")
	if _, ok := loadProfile(j.p.Sh.FS, name); !ok {
		return escape("CPF2204", "User profile %s not found.", name)
	}
	if !j.hasSpcAut("*SECADM") {
		return escape("CPF2217", "Not authorized to user profile %s.", name)
	}
	if strings.HasPrefix(name, "Q") || name == j.user {
		return escape("CPF2203", "User profile %s not correct.", name)
	}
	if err := sysFS(j.p.Sh.FS).Remove(usrprfPath(name)); err != nil {
		return escape("CPF2213", "Not able to allocate user profile %s.", name)
	}
	return completion("CPC2191", "Object %s in QSYS type *USRPRF deleted.", name)
}

func (j *clJob) dspautusr(*clCommand) clResult {
	if !j.hasSpcAut("*SECADM") && !j.hasSpcAut("*ALLOBJ") {
		return escape("CPF2217", "Not authorized to user profile %s.", "*ALL")
	}
	var b strings.Builder
	b.WriteString(j.header("Display Authorized Users"))
	b.WriteString("                Password\n User     Group    Last       No\n Profile  Profile  Changed    Password  Text\n")
	profs := listProfiles(j.p.Sh.FS)
	for i := range profs {
		pr := &profs[i]
		chg, none := pr.PwdChanged.In(shopZone).Format("01/02/06"), ""
		if pr.Password == "*NONE" {
			none = "  X"
		}
		grp := pr.GrpPrf
		if grp == "*NONE" {
			grp = "*NO"
		}
		fmt.Fprintf(&b, " %-10s %-10s %s %-5s   %s\n", pr.Name, grp, chg, none, pr.Text)
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

// matchName reports whether name matches a CL generic name (ABC*) or *ALL.
func matchName(pattern, name string) bool {
	switch {
	case pattern == "" || pattern == "*ALL":
		return true
	case strings.HasSuffix(pattern, "*"):
		return strings.HasPrefix(name, strings.TrimSuffix(pattern, "*"))
	default:
		return pattern == name
	}
}

// objects lists lib's objects matching name and type from the IFS.
func (j *clJob) objects(lib, name, typ string) []object {
	names, err := sysFS(j.p.Sh.FS).ReadDir(libPath(lib))
	if err != nil {
		return nil
	}
	var out []object
	for _, n := range names {
		base, ext, ok := strings.Cut(n, ".")
		if !ok {
			continue
		}
		t, known := objectTypes[ext]
		if !known || !matchName(name, base) || (typ != "" && typ != "*ALL" && typ != t) {
			continue
		}
		out = append(out, describe(lib, base, t))
	}
	slices.SortFunc(out, func(a, b object) int {
		return strings.Compare(a.Name+a.Type, b.Name+b.Type)
	})
	return out
}

// findObjects resolves OBJ and OBJTYPE, as WRKOBJ and DSPOBJD take them.
func (j *clJob) findObjects(c *clCommand) ([]object, *clResult) {
	spec := c.get("OBJ")
	if spec == "" {
		r := analyzerError("CPD0071", "Parameter OBJ required.")
		return nil, &r
	}
	lib, name := qualified(spec, "*LIBL")
	typ := c.get("OBJTYPE")
	libs := []string{lib}
	if lib == "*LIBL" {
		libs = j.libl()
	} else if _, err := j.p.Sh.FS.Stat(libPath(lib)); err != nil {
		r := escape("CPF9810", "Library %s not found.", lib)
		return nil, &r
	}
	var found []object
	for _, l := range libs {
		found = append(found, j.objects(l, name, typ)...)
	}
	if len(found) == 0 {
		r := escape("CPF9801", "Object %s in library %s not found.", name, lib)
		return nil, &r
	}
	return found, nil
}

func (j *clJob) wrkobj(c *clCommand) clResult {
	found, fail := j.findObjects(c)
	if fail != nil {
		return *fail
	}
	var b strings.Builder
	b.WriteString(j.header("Work with Objects"))
	b.WriteString(" Object      Type      Library     Attribute   Text\n")
	for _, o := range found {
		fmt.Fprintf(&b, " %-10s  %-8s  %-10s  %-10s  %s\n", o.Name, o.Type, o.Lib, o.Attr, o.Text)
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

// dspobjd is DSPOBJD DETAIL(*BASIC), which from a batch setting prints its
// listing to the QPRTOBJD spooled file.
func (j *clJob) dspobjd(c *clCommand) clResult {
	if c.get("OBJ") != "" && c.get("OBJTYPE") == "" {
		return analyzerError("CPD0071", "Parameter OBJTYPE required.")
	}
	found, fail := j.findObjects(c)
	if fail != nil {
		return *fail
	}
	var b strings.Builder
	b.WriteString(j.header("Display Object Description - Basic"))
	libs := []string{}
	for _, o := range found {
		if !slices.Contains(libs, o.Lib) {
			libs = append(libs, o.Lib)
		}
	}
	for i, lib := range libs {
		fmt.Fprintf(&b, " Library %d of %d\n", i+1, len(libs))
		b.WriteString(field(3, "Library", 36, lib))
		b.WriteString("\n Object      Type      Attribute   Owner          Size  Text\n")
		for _, o := range found {
			if o.Lib != lib {
				continue
			}
			owner := "QSYS"
			if n, err := sysFS(j.p.Sh.FS).Stat(objectPath(lib, o.Name, o.Type)); err == nil {
				owner = strings.ToUpper(n.Owner)
			}
			fmt.Fprintf(&b, " %-10s  %-8s  %-10s  %-10s %8d  %s\n", o.Name, o.Type, o.Attr, owner, o.Size, o.Text)
		}
		b.WriteString("\n")
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

func (j *clJob) dsplib(c *clCommand) clResult {
	lib := c.get("LIB")
	if lib == "" || lib == "*LIBL" {
		lib = "QGPL"
	}
	if _, err := j.p.Sh.FS.Stat(libPath(lib)); err != nil {
		return escape("CPF2110", "Library %s not found.", lib)
	}
	// DSPLIB shows the library's TYPE, *PROD or *TEST; the SYS and USR
	// of DSPLIBL are where it sits in the library list.
	text, _ := libraryText(lib)
	typ := "PROD"
	if testLibraries[lib] {
		typ = "TEST"
	}
	objs := j.objects(lib, "*ALL", "")
	var b strings.Builder
	b.WriteString(j.header("Display Library"))
	b.WriteString(field(1, "Library", 30, lib))
	b.WriteString(field(1, "Type", 30, typ))
	b.WriteString(field(1, "Number of objects", 30, strconv.Itoa(len(objs))))
	b.WriteString(field(1, "ASP number", 30, "1"))
	b.WriteString(field(1, "ASP device", 30, "*SYSBAS"))
	b.WriteString(field(1, "Create authority", 30, "*SYSVAL"))
	b.WriteString(field(1, "Create object auditing", 30, "*SYSVAL"))
	b.WriteString(field(1, "Text description", 30, text))
	b.WriteString("\n Object      Type      Attribute          Size  Text\n")
	var total int64
	for _, o := range objs {
		size := o.Size
		if n, err := j.p.Sh.FS.Stat(objectPath(lib, o.Name, o.Type)); err == nil && size == 0 {
			size = n.Size
		}
		total += size
		fmt.Fprintf(&b, " %-10s  %-8s  %-10s %12d  %s\n", o.Name, o.Type, o.Attr, size, o.Text)
	}
	fmt.Fprintf(&b, "\n   Total size :  %22d\n", total)
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

// sysvals are the system values DSPSYSVAL shows at now: description and
// value.
func sysvals(now time.Time) map[string][2]string {
	return map[string][2]string{
		"QSECURITY":  {"System security level", "40"},
		"QPWDEXPITV": {"Password expiration interval", "90"},
		"QPWDLVL":    {"Password level", "2"},
		"QPWDMINLEN": {"Minimum password length", "8"},
		"QPWDMAXLEN": {"Maximum password length", "128"},
		"QPWDRULES":  {"Password rules", "*PWDSYSVAL"},
		"QMAXSIGN":   {"Maximum sign-on attempts allowed", "5"},
		"QMAXSGNACN": {"Action to take for failed signon attempts", "3"},
		"QAUDCTL":    {"Auditing control", "*AUDLVL     *OBJAUD"},
		"QAUDLVL":    {"Security auditing level", "*AUTFAIL    *CREATE     *DELETE     *SECURITY   *SAVRST"},
		"QCRTAUT":    {"Create default public authority", "*CHANGE"},
		"QALWOBJRST": {"Allow object restore operation", "*ALL"},
		"QINACTITV":  {"Inactive job time-out", "*NONE"},
		"QLMTSECOFR": {"Limit security officer device access", "1"},
		"QRETSVRSEC": {"Retain server security data", "1"},
		"QAUTOVRT":   {"Autoconfigure virtual devices", "*NOMAX"},
		"QDSPSGNINF": {"Sign-on display information control", "1"},
		"QDATE":      {"System date", now.Format("01/02/06")},
		"QTIME":      {"Time of day", now.Format("15:04:05")},
		"QTIMZON":    {"Time zone", "QN0500EST3"},
		"QUTCOFFSET": {"Coordinated universal time offset", now.Format("-0700")},
		"QMODEL":     {"System model number", machineModel},
		"QSRLNBR":    {"System serial number", serialNumber},
		"QPRCFEAT":   {"Processor feature", "EPG0"},
		"QSYSLIBL":   {"System part of the library list", strings.Join(systemLibl, "        ")},
		"QUSRLIBL":   {"User part of the library list", strings.Join(userLibl, "       ")},
		"QCCSID":     {"Coded character set identifier", "37"},
		"QLANGID":    {"Language identifier", "ENU"},
		"QCNTRYID":   {"Country or region identifier", "US"},
		"QSTRUPPGM":  {"Startup program", "QSTRUP     QGPL"},
		"QIPLTYPE":   {"Type of IPL to perform", "0"},
		"QIPLDATTIM": {"Date and time to automatically IPL", "*NONE"},
		"QPWRRSTIPL": {"Automatic IPL after power restored", "0"},
		"QLMTDEVSSN": {"Limit device sessions", "0"},
		"QSHRMEMCTL": {"Shared memory control", "0"},
		"QUSEADPAUT": {"Use adopted authority", "*NONE"},
		"QVFYOBJRST": {"Verify object on restore", "3"},
	}
}

func (j *clJob) dspsysval(c *clCommand) clResult {
	name := c.get("SYSVAL")
	if name == "" {
		return analyzerError("CPD0071", "Parameter SYSVAL required.")
	}
	sv, ok := sysvals(j.now)[name]
	if !ok {
		return analyzerError("CPD0084", "Value '%s' for parameter SYSVAL not a valid value.", name)
	}
	var b strings.Builder
	b.WriteString(j.header("Display System Value"))
	b.WriteString(field(1, "System value", 24, name))
	b.WriteString(field(1, "Description", 24, sv[0]))
	b.WriteString("\n")
	if name == "QSECURITY" {
		b.WriteString(field(1, "Security level", 24, sv[1]+"     10=Physical security only") +
			"                                    20=Password security only\n" +
			"                                    30=Password and object security\n" +
			"                                    40=Password, object, and operating\n" +
			"                                       system integrity\n" +
			"                                    50=Password, object, and enhanced\n" +
			"                                       operating system integrity\n")
	} else {
		b.WriteString(field(1, "Value", 24, sv[1]))
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

func (j *clJob) dspjoblog(*clCommand) clResult {
	var b strings.Builder
	b.WriteString(j.header("Display Job Log"))
	fmt.Fprintf(&b, "  Job name . . . . . . . . . . :   QP0ZSPWP        User  . . . . . . :   %-10s   Number . . . . . . . . . . . :   %06d\n",
		j.user, j.number)
	b.WriteString("  Job description  . . . . . . :   QDFTJOBD        Library . . . . . :   QGPL\n")
	b.WriteString(" MSGID      TYPE                    SEV  DATE      TIME             " +
		"FROM PGM     LIBRARY     INST     TO PGM      LIBRARY     INST\n")
	d, t := j.now.Format("01/02/06"), j.now.Format("15:04:05")
	fmt.Fprintf(&b, " CPF1124    Information             00   %s  %s.104520  "+
		"QWTPIIPP     QSYS        0699     *EXT                    *N\n", d, t)
	fmt.Fprintf(&b, "                                      Message . . . . :   Job %06d/%s/QP0ZSPWP started on %s at\n", j.number, j.user, d)
	fmt.Fprintf(&b, "                                        %s in subsystem QUSRWRK in QSYS. Job entered system on %s at\n"+
		"                                        %s.\n", t, d, t)
	for i, req := range j.log {
		fmt.Fprintf(&b, " *NONE      Request                      %s  %s.%06d  "+
			"QP0ZPCPN     QSYS        *STMT    QP0ZPCPN    QSYS        *STMT\n", d, t, 106412+i*977)
		fmt.Fprintf(&b, "                                      Message . . . . :  -%s\n", req)
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

// qsysoprMessages are the recent messages on QSYSOPR, oldest first.
func (j *clJob) qsysoprMessages() []struct {
	At           time.Time
	From, ID, Tx string
} {
	day := func(n, hh, mm int) time.Time {
		return localDay(j.now, n, hh, mm)
	}
	return []struct {
		At           time.Time
		From, ID, Tx string
	}{
		{day(2, 23, 30), "ERPBATCH", "", "NIGHTBKUP: ending ERPSBS for backup"},
		{day(2, 23, 59), "JKOWALSKI", "", "TAP01 asked for cleaning again, answered G - JK"},
		{day(1, 0, 52), "ERPBATCH", "", "NIGHTBKUP: backup complete"},
		{day(1, 7, 41), "QSYS", "CPF1393", "Subsystem QINTER disabled user profile LNGUYEN on device QPADEV0007."},
		{day(1, 7, 55), "DMUELLER", "", "LNGUYEN re-enabled per phone call - DM"},
		{day(1, 23, 30), "ERPBATCH", "", "NIGHTBKUP: ending ERPSBS for backup"},
		{day(0, 0, 49), "ERPBATCH", "", "NIGHTBKUP: backup complete"},
		{day(0, 6, 0), "QSYS", "CPF0907", "Serious storage condition may exist. Press HELP."},
		{day(0, 6, 3), "DMUELLER", "", "ignore storage msg - cleaned up /tmp and old SAVFs in BKUPLIB - DM"},
	}
}

func (j *clJob) dspmsg(c *clCommand) clResult {
	q := c.get("MSGQ")
	if q == "" || q == "*WRKUSR" || q == "*USRPRF" {
		q = j.user
	}
	_, q = qualified(q, "")
	var b strings.Builder
	b.WriteString(j.header("Display Messages"))
	b.WriteString(field(1, "Queue", 20, q) + field(1, "Library", 20, map[bool]string{true: "QSYS", false: "QUSRSYS"}[q == "QSYSOPR"]))
	b.WriteString(field(1, "Severity", 20, "00"))
	b.WriteString("\n")
	if q == "QSYSOPR" {
		for _, m := range j.qsysoprMessages() {
			fmt.Fprintf(&b, " %s\n", m.Tx)
			at := m.At.In(shopZone)
			fmt.Fprintf(&b, "   From  . . . :   %-10s  %s  %s   %s\n", m.From, at.Format("01/02/06"), at.Format("15:04:05"), m.ID)
		}
	} else if _, err := j.p.Sh.FS.Stat(objectPath("QUSRSYS", q, "*MSGQ")); err != nil {
		return escape("CPF2403", "Message queue %s in *LIBL not found.", q)
	} else {
		b.WriteString(" No messages available.\n")
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

func (j *clJob) dspneta(*clCommand) clResult {
	sys := j.env.systemName()
	var b strings.Builder
	b.WriteString(j.header("Display Network Attributes"))
	w := 40
	b.WriteString(field(1, "Current system name", w, sys))
	b.WriteString(field(3, "Pending system name", w-2, ""))
	b.WriteString(field(1, "Local network ID", w, "APPN"))
	b.WriteString(field(1, "Local control point name", w, sys))
	b.WriteString(field(1, "Default local location", w, sys))
	b.WriteString(field(1, "Default mode", w, "BLANK"))
	b.WriteString(field(1, "APPN node type", w, "*ENDNODE"))
	b.WriteString(field(1, "Server network ID/control point name", w, "*LCLNETID  *ANY"))
	b.WriteString(field(1, "Alert status", w, "*OFF"))
	b.WriteString(field(1, "Message queue", w, "QSYSOPR"))
	b.WriteString(field(3, "Library", w-2, "QSYS"))
	b.WriteString(field(1, "DDM request access", w, "*OBJAUT"))
	b.WriteString(field(1, "Client request access", w, "*OBJAUT"))
	b.WriteString(field(1, "Allow add to cluster", w, "*NONE"))
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

// portNames are the service table's names for well-known ports, as NETSTAT
// prints them (truncated, with ">" marking a cut name).
var portNames = map[int]string{
	21: "ftp-con >", 22: "ssh", 23: "telnet", 80: "www-http", 139: "netbios >", 443: "https", 445: "cifs",
	446: "ddm", 449: "as-svrm >", 2001: "2001", 2002: "2002", 2003: "2003", 2010: "2010", 5432: "5432",
	8470: "as-cent >", 8471: "as-data >", 8472: "as-dtaq", 8473: "as-file", 8475: "as-rmtc >", 8476: "as-sign >",
	9470: "as-cent >", 9471: "as-data >", 9472: "as-dtaq >", 9473: "as-file >", 9475: "as-rmtc >", 9476: "as-sign >",
}

// portName is how NETSTAT shows a port: its service name, cut to fit.
func portName(port string) string {
	n, err := strconv.Atoi(port)
	if err != nil || portNames[n] == "" {
		return port
	}
	return portNames[n]
}

func (j *clJob) netstat(c *clCommand) clResult {
	if opt := c.get("OPTION"); opt != "" && opt != "*CNN" {
		return analyzerError("CPD0084", "Value '%s' for parameter OPTION not a valid value.", opt)
	}
	var b strings.Builder
	b.WriteString(j.header("Work with IPv4 Connection Status"))
	b.WriteString("    Remote           Remote     Local\n    Address          Port       Port       Idle Time  State\n")
	for _, c := range j.connections() {
		remote, rport, state := c.remote, strconv.Itoa(c.rport), "Established"
		if c.state == "LISTEN" {
			remote, rport, state = "*", "*", "Listen"
		}
		d := c.idle
		idle := fmt.Sprintf("%03d:%02d:%02d", int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60)
		fmt.Fprintf(&b, "    %-16s %-10s %-9s  %s  %s\n", remote, portName(rport), portName(strconv.Itoa(c.lport)), idle, state)
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

// licensedPrograms are what DSPSFWRSC lists.
var licensedPrograms = [][3]string{
	{"5770999", "*BASE", "Licensed Internal Code"},
	{"5770SS1", "*BASE", "IBM i"},
	{"5770SS1", "1", "IBM i - Extended Base Support"},
	{"5770SS1", "3", "IBM i - Extended Base Directory Support"},
	{"5770SS1", "12", "IBM i - Host Servers"},
	{"5770SS1", "13", "IBM i - System Openness Includes"},
	{"5770SS1", "30", "IBM i - Qshell"},
	{"5770SS1", "33", "IBM i - Portable App Solutions Environment"},
	{"5770SS1", "34", "IBM i - Digital Certificate Manager"},
	{"5770SS1", "39", "IBM i - International Components for Unicode"},
	{"5770TC1", "*BASE", "IBM TCP/IP Connectivity Utilities for i"},
	{"5770DG1", "*BASE", "IBM HTTP Server for i"},
	{"5770JV1", "*BASE", "IBM Developer Kit for Java"},
	{"5770JV1", "17", "Java SE 8 64 bit"},
	{"5770XE1", "*BASE", "IBM i Access Family"},
	{"5770WDS", "*BASE", "Rational Development Studio for i"},
	{"5770WDS", "31", "Compiler - ILE RPG IV"},
	{"5733SC1", "*BASE", "IBM Portable Utilities for i"},
	{"5733SC1", "1", "OpenSSH, OpenSSL, zlib"},
}

func (j *clJob) dspsfwrsc(*clCommand) clResult {
	var b strings.Builder
	b.WriteString(j.header("Display Software Resources"))
	b.WriteString(" Resource\n ID         Option  Feature  Description\n")
	// Each product has its code, feature 5050, and for all but the
	// Licensed Internal Code its English language feature, 2924.
	for _, lp := range licensedPrograms {
		fmt.Fprintf(&b, " %-10s %-5s   5050     %s\n", lp[0], lp[1], lp[2])
		if lp[0] != "5770999" {
			fmt.Fprintf(&b, " %-10s %-5s   2924     %s\n", lp[0], lp[1], lp[2])
		}
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

func (j *clJob) dspptf(c *clCommand) clResult {
	lp := c.get("LICPGM")
	if lp == "" {
		lp = "5770SS1"
	}
	var b strings.Builder
	b.WriteString(j.header("Display PTF Status"))
	b.WriteString(field(1, "Product ID", 30, lp))
	b.WriteString(field(1, "IPL source", 30, "##MACH#B"))
	b.WriteString(field(1, "Release of base option", 30, vrm+" L00"))
	b.WriteString("\n PTF        IPL\n ID         Status                    Action\n")
	// The cumulative package's marker PTF, then the PTFs: those from
	// before the last cume are permanently applied.
	marker := "TC2" + cumeLevel[1:5] // C5162750 is 2025 day 162
	if lp == "5770999" {
		marker = "TL2" + cumeLevel[1:5]
	}
	fmt.Fprintf(&b, " %-10s Temporarily applied       None\n", marker)
	prefix, start := "SI", 79_012
	if lp == "5770999" {
		prefix, start = "MF", 70_408
	}
	for i := range 120 {
		status := "Permanently applied "
		if i >= 84 {
			status = "Temporarily applied "
		}
		fmt.Fprintf(&b, " %s%05d    %s      None\n", prefix, start+i*83+int(fnvHash(lp+strconv.Itoa(i))%61), status)
	}
	b.WriteString(endOfListing)
	return clResult{Spool: b.String()}
}

func (job *activeJob) cpuPercent() float64 {
	if job.CPUPercent > 0 {
		return job.CPUPercent
	}
	return job.CPU / 9000
}
