package os400

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// session runs commands as user in a fresh overlay; the LLM fallback fails
// the test.
type session struct {
	t  *testing.T
	e  *Env
	fs *vfs.FS
}

func newSession(t *testing.T, user string) *session {
	t.Helper()
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	u, _ := e.LookupPersonaUser(user)
	over := vfs.NewOverlay(nil)
	// As holodeck does: the account with UID 0, QSECOFR, is the superuser.
	over.SetSuperuser(func(name string) bool {
		pu, _ := e.LookupPersonaUser(name)
		return pu.UID == 0
	})
	return &session{t: t, e: e, fs: &vfs.FS{Base: e.Base, Over: over, User: u.Name, Group: u.Group}}
}

func (s *session) run(cmd string) (stdout, stderr string, code int) {
	s.t.Helper()
	var out, errb bytes.Buffer
	u, _ := s.e.LookupPersonaUser(s.fs.User)
	sh := shell.New(s.fs, 1200, u.Home, s.e.InitialEnv(s.fs.User))
	sh.Cmds = s.e.Commands()
	sh.Stdout, sh.Stderr = &out, &errb
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		s.t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}
	code = sh.RunCommand(context.Background(), cmd)
	return out.String(), errb.String(), code
}

func TestPASECommands(t *testing.T) {
	s := newSession(t, "DMUELLER")
	for _, tc := range []struct{ cmd, want string }{
		{"uname -a", "OS400 glisprd 5 7 00F8C3D2481B"},
		{"uname", "OS400"},
		{"uname -rv", "5 7"},
		{"uname -p", "powerpc"},
		{"uname -M", "IBM,9105-41B"},
		{"id", "uid=512(dmueller) gid=401(opsgrp)"},
		{"id qsecofr", "uid=0(qsecofr) gid=0"},
		{"hostname", "glisprd"},
		{"echo $HOME", "/home/DMUELLER"},
		{"echo $PATH", "/QOpenSys/pkgs/bin:/QOpenSys/usr/bin"},
		{"ls /QSYS.LIB", "ERPDTA.LIB"},
		{"ls /QSYS.LIB", "QSECOFR.USRPRF"},
		{"ls /QSYS.LIB/ERPSRC.LIB/QCLSRC.FILE", "NIGHTBKUP.MBR"},
		{"cat /QSYS.LIB/ERPSRC.LIB/QCLSRC.FILE/NIGHTBKUP.MBR", "SAVLIB     LIB(ERPDTA ERPOBJ ERPSRC ERPWEB) DEV(TAP01)"},
		{"cat /QSYS.LIB/ERPSRC.LIB/QDDSSRC.FILE/ORDHDR.MBR", "     A          R ORDHDRR                   TEXT('Order header')"},
		{"cat /QSYS.LIB/ERPSRC.LIB/QDDSSRC.FILE/ORDHDR.MBR", "     A            OHTOTL        11P 2"},
		{"head -1 /QSYS.LIB/ERPDTA.LIB/ORDHDR.FILE/ORDHDR.MBR", "C00"},
		{"cat notes/TODO.txt", "QSECOFR password expires"},
		{"ls /QOpenSys/pkgs/bin", "bash"},
		{"ls -l /home", "postgres"},
		{"ps -ef", "/QOpenSys/usr/sbin/sshd"},
		{"ps -ef", "postgres -D /home/postgres"},
		{"ps -ef", "sshd: dmueller@notty"},
		{"df", "/dev/QASP01"},
		{"rpm -qa", "postgresql12-server-12.17-2.ibmi7.3.ppc64"},
		{"yum list installed", "bash.ppc64"},
		{"java -version 2>&1", "OS/400 ppc64-64-Bit"},
		{"psql --version", "psql (PostgreSQL) 12.17"},
		{"sysval QSECURITY", "40"},
		{"getjobid", "/DMUELLER/QP0ZSPWP"},
		{"cat /QOpenSys/QIBM/UserData/SC1/OpenSSH/etc/sshd_config", "sftp-server"},
		{"cat /www/ERPWEB/conf/httpd.conf", "ScriptAliasMatch"},
		{"git --version", "git version 2.47.0"},
		{"file /QOpenSys/usr/bin/ls", "64-bit XCOFF executable or object module not stripped"},
		{"cd /home/RPATEL/erp-src && git status", "nothing to commit, working tree clean"},
	} {
		out, errs, code := s.run(tc.cmd)
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want %q", tc.cmd, code, out, errs, tc.want)
		}
	}
}

func TestLinuxProbesFail(t *testing.T) {
	s := newSession(t, "dmueller")
	for _, tc := range []struct{ cmd, want string }{
		{"cat /etc/passwd", "cat: 0652-050 Cannot open /etc/passwd."},
		{"cat /proc/cpuinfo", "cat: 0652-050 Cannot open /proc/cpuinfo."},
		{"cat /QSYS.LIB/QSECOFR.USRPRF", "0652-050 Cannot open"},
		{"netstat -an", "netstat: command not found"},
		{"ifconfig -a", "ifconfig: command not found"},
		{"uptime", "uptime: command not found"},
		{"busybox", "busybox: command not found"},
		{"whoami", "whoami: command not found"},
		{"base64 /dev/null", "base64: command not found"},
		{"oslevel", "oslevel: command not found"},
		{"df -h", "df: Not a recognized flag: h"},
		{"uname -o", "uname: Not a recognized flag: o"},
		{"db2 'select 1 from sysibm.sysdummy1'", "db2: command not found"},
	} {
		_, errs, code := s.run(tc.cmd)
		if code == 0 || !strings.Contains(errs, tc.want) {
			t.Errorf("%q: code=%d stderr=%q want %q", tc.cmd, code, errs, tc.want)
		}
	}
	if msg := s.e.CheckELF([]byte("\x7fELF\x02\x01\x01\x00"), "./x86"); msg != "bash: ./x86: cannot execute binary file: Exec format error" {
		t.Errorf("CheckELF(ELF) = %q", msg)
	}
	if msg := s.e.CheckELF([]byte{0x01, 0xf7, 0, 0}, "./aix"); msg != "" {
		t.Errorf("CheckELF(XCOFF64) = %q", msg)
	}
}

func TestSystemCL(t *testing.T) {
	s := newSession(t, "dmueller")
	for _, tc := range []struct{ cmd, want string }{
		{`system "DSPLIBL"`, "ERPDTA      USR"},
		{`system "DSPLIBL"`, "QGPL        CUR"},
		{`system "DSPLIBL"`, "E N D  O F  L I S T I N G"},
		{`system "WRKACTJOB"`, "Work with Active Jobs"},
		{`system "WRKACTJOB"`, "ADMIN1"},
		{`system "WRKACTJOB SBS(QUSRWRK)"`, "PGM-postgres"},
		{`system "WRKSYSSTS"`, "% system ASP used"},
		{`system "DSPUSRPRF QSECOFR"`, "*ALLOBJ"},
		{`system "DSPUSRPRF USRPRF(QSECOFR)"`, "Date password expires"},
		{`system -i "DSPSYSVAL QSECURITY"`, "40=Password, object, and operating"},
		{`system "DSPOBJD OBJ(ERPOBJ/NIGHTBKUP) OBJTYPE(*PGM)"`, "Nightly backup to TAP01"},
		{`system "DSPOBJD OBJ(ERPOBJ/NIGHTBKUP) OBJTYPE(*PGM)"`, "Display Object Description - Basic"},
		{`system "DSPOBJD ERPOBJ/ORD1* *ALL"`, "ORD110R"},
		{`system "DSPOBJD QGPL/QDFTJOBD *JOBD"`, "Default job description"},
		{`system "DSPLIB QGPL"`, "Type . . . . . . . . . . . . :   PROD"},
		{`system "DSPLIB QGPL"`, "Number of objects"},
		{`system "DSPLIB ERPTST"`, "TEST"},
		{`system "DSPSYSVAL QTIMZON"`, "QN0500EST3"},
		{`system "DSPMSG QSYSOPR"`, "NIGHTBKUP: backup complete"},
		{`system "DSPJOBLOG"`, "CPF1124"},
		{`system "DSPSFWRSC"`, "5733SC1"},
		{`system "DSPNETA"`, "GLISPRD"},
		{`system "DSPAUTUSR"`, "TSCHMIDT"},
		{`system "DSPDTAARA ERPOBJ/BKUPCFG"`, "backup.lakeside-dr.net"},
		{`system -v "DSPLIBL"`, "DSPLIBL\n"},
		{`system "ADDLIBLE RPATEL"`, "CPC2196: Library RPATEL added to library list."},
		{`qsh -c "db2 'select ohord, ohstat from erpdta.ordhdr fetch first 2 rows only'"`, "2 RECORD(S) SELECTED."},
		{`qsh -c "db2 'select count(*) from erpdta.ordhdr'"`, "24"},
		{`qsh -c "liblist"`, "QSYS       SYS"},
		{`qsh -c "db2 'select * from qsys2.user_info'"`, "QSECOFR"},
	} {
		out, errs, code := s.run(tc.cmd)
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%q: code=%d stdout=%.600q stderr=%q want %q", tc.cmd, code, out, errs, tc.want)
		}
	}
	for _, tc := range []struct{ cmd, want string }{
		{`system "DSPUSRPRF NOBODY"`, "CPF2204: User profile NOBODY not found."},
		{`system "DSPOBJD OBJ(QGPL/NOPE) OBJTYPE(*ALL)"`, "CPF9801: Object NOPE in library QGPL not found."},
		{`system "DSPOBJD OBJ(QGPL/QDFTJOBD)"`, "CPD0071: Parameter OBJTYPE required."},
		// NETSTAT and WRKOBJ run only interactively: they have no OUTPUT.
		{`system "NETSTAT *CNN"`, "CPD0031: Command NETSTAT not allowed in this setting."},
		{`system "WRKOBJ OBJ(ERPOBJ/NIGHTBKUP) OBJTYPE(*PGM)"`, "CPD0031: Command WRKOBJ not allowed in this setting."},
		{`system "FOOBAR"`, "CPD0030: Command FOOBAR in library *LIBL not found."},
		{`system "FOOBAR"`, "CPF0006: Errors occurred in command."},
		{`system "CALL PGM(QGPL/HACK)"`, "CPF9811: Program HACK in library QGPL not found."},
		{`system "STRSQL"`, "CPD0031"},
		{`system -n "DSPUSRPRF NOBODY"`, "User profile NOBODY not found."},
	} {
		_, errs, code := s.run(tc.cmd)
		if code != 255 || !strings.Contains(errs, tc.want) {
			t.Errorf("%q: code=%d stderr=%q want 255 and %q", tc.cmd, code, errs, tc.want)
		}
	}
}

func TestUserProfileLifecycle(t *testing.T) {
	s := newSession(t, "qsecofr")
	if out, errs, code := s.run(`system "CRTUSRPRF USRPRF(HACKER) PASSWORD(Passw0rd99) USRCLS(*SECOFR) SPCAUT(*ALLOBJ)"`); code != 0 ||
		!strings.Contains(out, "User profile HACKER created.") {
		t.Fatalf("CRTUSRPRF: %d %q %q", code, out, errs)
	}
	if _, errs, code := s.run(`system "CRTUSRPRF HACKER"`); code != 255 || !strings.Contains(errs, "CPF2214: User profile HACKER already exists.") {
		t.Errorf("duplicate CRTUSRPRF: %d %q", code, errs)
	}
	if out, _, _ := s.run(`system "DSPUSRPRF HACKER"`); !strings.Contains(out, "*SECOFR") {
		t.Errorf("DSPUSRPRF HACKER = %q", out)
	}
	if out, _, code := s.run(`system "DLTUSRPRF HACKER"`); code != 0 || !strings.Contains(out, "CPC2191") {
		t.Errorf("DLTUSRPRF = %d %q", code, out)
	}
	if _, errs, code := s.run(`system "DSPUSRPRF HACKER"`); code != 255 || !strings.Contains(errs, "CPF2204") {
		t.Errorf("deleted profile still shown: %d %q", code, errs)
	}

	op := newSession(t, "jkowalski")
	if _, errs, code := op.run(`system "CRTUSRPRF USRPRF(EVIL)"`); code != 255 || !strings.Contains(errs, "CPF2292") {
		t.Errorf("operator CRTUSRPRF = %d %q", code, errs)
	}
	// QCMDEXC through SQL runs CL too.
	if out, _, _ := s.run(`qsh -c "db2 \"call qsys2.qcmdexc('CRTUSRPRF USRPRF(SQLUSR) PASSWORD(Abcdefg12)')\""`); !strings.Contains(out, "DB20000I") {
		t.Errorf("QCMDEXC = %q", out)
	}
	if out, _, code := s.run(`system "DSPUSRPRF SQLUSR"`); code != 0 || !strings.Contains(out, "SQLUSR") {
		t.Errorf("profile from QCMDEXC = %d %q", code, out)
	}
}

func TestPrompt(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Prompt("QSECOFR", "/"); got != "-bash-5.2# " {
		t.Errorf("Prompt(QSECOFR) = %q", got)
	}
	if got := e.Prompt("rpatel", "/"); got != "-bash-5.2$ " {
		t.Errorf("Prompt(rpatel) = %q", got)
	}
	if tc := e.Info().Telnet; tc == nil || tc.MaxAttempts != 5 {
		t.Errorf("Info().Telnet = %+v, want Telnet offered with QMAXSIGN 5 attempts", tc)
	}
}

func TestJobTable(t *testing.T) {
	rows := 0
	for line := range strings.Lines(jobTable) {
		if f := strings.Fields(line); len(f) > 0 && f[0] != "#" {
			rows++
		}
	}
	if got := len(parseJobs(jobTable)); got != rows {
		t.Errorf("parseJobs parsed %d of %d rows", got, rows)
	}
}

// TestProfilePasswordReachesLogin checks that a password set with CL reaches
// the overlay under the lower-case login name, upper-cased unless quoted as
// CL does, and that *NONE and refused changes report nothing.
func TestProfilePasswordReachesLogin(t *testing.T) {
	s := newSession(t, "qsecofr")
	type change struct{ user, pw string }
	var got []change
	s.fs.Over.SetOnPasswordChange(func(u, pw string) { got = append(got, change{u, pw}) })
	for _, cmd := range []string{
		`system "CHGUSRPRF USRPRF(QSECOFR) PASSWORD('L0ckedOut99')"`,
		`system "CRTUSRPRF USRPRF(BKDOOR) PASSWORD(letmein123) USRCLS(*SECOFR)"`,
		`system "CHGUSRPRF USRPRF(DMUELLER) PASSWORD(*NONE)"`,
		`system "CHGUSRPRF USRPRF(LNGUYEN) PASSWORD(short)"`,
	} {
		s.run(cmd)
	}
	want := []change{{"qsecofr", "L0ckedOut99"}, {"bkdoor", "LETMEIN123"}}
	if len(got) != len(want) {
		t.Fatalf("password changes = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("change %d = %q, want %q", i, got[i], want[i])
		}
	}
}

// TestSecurityOfficerIsSuperuser checks that QSECOFR, UID 0, passes the
// permission checks that stop other users.
func TestSecurityOfficerIsSuperuser(t *testing.T) {
	const private = "/home/RPATEL/.bash_history"
	dm := newSession(t, "dmueller")
	if _, errs, code := dm.run("cat " + private); code == 0 {
		t.Fatalf("dmueller read %s; stderr=%q", private, errs)
	}
	if _, _, code := dm.run("echo x >> " + private); code == 0 {
		t.Errorf("dmueller wrote %s", private)
	}
	sec := newSession(t, "qsecofr")
	if out, errs, code := sec.run("echo audited >> " + private + " && tail -1 " + private); code != 0 || out != "audited\n" {
		t.Errorf("qsecofr write/read %s: code=%d out=%q err=%q", private, code, out, errs)
	}
	if out, _, code := sec.run("ls /home/postgres"); code != 0 || !strings.Contains(out, "logfile") {
		t.Errorf("qsecofr ls /home/postgres: code=%d out=%q", code, out)
	}
	if out, _, _ := sec.run("echo $(id -u)"); out != "0\n" {
		t.Errorf("id -u = %q", out)
	}
	if out, _, _ := dm.run("ls -l /QSYS.LIB/CRTUSRPRF.CMD"); !strings.HasPrefix(out, "-rw------- 1 qsys") {
		t.Errorf("CRTUSRPRF.CMD should be *PUBLIC *EXCLUDE: %q", out)
	}
}

// fakeTTY makes a shell interactive, as a pty session is.
type fakeTTY struct{}

func (fakeTTY) ReadLine() (string, error)           { return "", io.EOF }
func (fakeTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (fakeTTY) SetPrompt(string)                    {}

// TestPsSessionTerminal checks that ps shows the session's pty only when
// there is one: ssh host command runs without a terminal.
func TestPsSessionTerminal(t *testing.T) {
	s := newSession(t, "dmueller")
	u, _ := s.e.LookupPersonaUser("dmueller")
	var out bytes.Buffer
	sh := shell.New(s.fs, 1200, u.Home, s.e.InitialEnv("dmueller"))
	sh.Cmds = s.e.Commands()
	sh.Stdout, sh.Stderr, sh.TTY = &out, &out, fakeTTY{}
	sh.Run(context.Background(), "ps -ef") // Run, unlike RunCommand, keeps the terminal
	for _, want := range []string{"sshd: dmueller@pts/0", "pts/0  0:00 -bash"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("pty ps -ef lacks %q:\n%s", want, out.String())
		}
	}
	out2, _, _ := s.run("ps aux")
	_, jvm, ok := strings.Cut(out2, "qlwisvr")
	if !ok || strings.Contains(out2, "pts/0") {
		t.Errorf("exec ps aux = %q", out2)
	} else if !strings.Contains(jvm[:80], "812544") {
		t.Errorf("JVM SZ should be hundreds of MB: %q", jvm[:80])
	}
}
