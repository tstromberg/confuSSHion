package multics

import (
	"bytes"
	"context"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func newTestEnv(t *testing.T) *Env {
	t.Helper()
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e
}

func newFS(e *Env, user, group string) *vfs.FS {
	return &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: user, Group: group}
}

// run executes one command line as Hollis.SysAdmin.
func run(t *testing.T, e *Env, fsys *vfs.FS, cmd string) (stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	e.RunExec(context.Background(), env.ExecRequest{
		FS: fsys, Home: homeOf(fsys.User, fsys.Group), Cmd: cmd,
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
	})
	return out.String(), errb.String()
}

func TestCommands(t *testing.T) {
	e := newTestEnv(t)
	fsys := newFS(e, "Hollis", "SysAdmin")
	cases := []struct{ cmd, want string }{
		{"pwd", ">user_dir_dir>SysAdmin>Hollis\n"},
		{"print_wdir", ">user_dir_dir>SysAdmin>Hollis"},
		{"ls", "Segments = "},
		{"ls", "r w    1  todo.text"},
		{"list -dr -pn >", "s    user_dir_dir\n       udd\n"},
		{"ls >udd", "Directories = 1."},
		{"ls -pn >udd>SysAdmin -dr", "s    Repair\nsma  Hollis\n"},
		{"cwd >udd>CompSci>Okafor; pwd", ">udd>CompSci>Okafor"},
		{"cwd <Repair; pwd", ">user_dir_dir>SysAdmin>Repair"},
		{"pr todo.text", "review new account requests"},
		{"print >sc1>message_of_the_day", "Welcome to the public access Multics system."},
		{"who", "Multics MR12.8, load 7.0/90.0; 7 users, 3 interactive, 4 daemons.\nAbsentee users 0/3\n"},
		{"who", "Hollis.SysAdmin \n"},
		{"who -lg", "    Login at      TTY  Load   User ID"},
		{"who -a -lg", "  cord  1.0   Utility.SysDaemon \n          "},
		{"hmu", "7 users, 3 interactive, 4 daemons."},
		{"user name", "Hollis\n"},
		{"user project", "SysAdmin\n"},
		{"string [user name].[user project]", "Hollis.SysAdmin\n"},
		{"wd", ">user_dir_dir>SysAdmin>Hollis\n"},
		{"la todo.text", "rw    Hollis.SysAdmin.*\nrw    *.SysDaemon.*\nr     *.*.*\n"},
		{"sa todo.text r Okafor.CompSci; la todo.text Okafor.CompSci", "r     Okafor.CompSci.*"},
		{"st todo.text", "type:               segment"},
		{"gq", "quota = 2000; used = "},
		{"psr", ">system_library_standard\n"},
		{"help list", "Syntax as a command:  ls {entrynames} {-control_args}"},
		{"lh mail", "read_mail (rdm)\n"},
		{"cd scratch; ls -dr", "sma  scratch"},
		{"cr notes; an notes n2; ls notes", "n2"},
		{"cp todo.text todo.save; pr todo.save", "MR12.9 is out"},
		{"rn todo.save todo.old; ls todo.*", "todo.old"},
		{"ioa_ \"^a and ^a\" one two", "one and two\n"},
		{"ear >udd>SysAdmin>Repair>weekly_accounting", "already requested."},
		{"date_time", " pst "},
		{"ru", "Hollis.SysAdmin  Report from"},
		{"mail", "3 messages."},
		{"read_mail", "You have 3 messages."},
		{"lk >udd>Multics>Lindqvist>dps8m_notes.text; ls -lk", "dps8m_notes.text                  >udd>Multics>Lindqvist>dps8m_notes.text\n"},
		{"pl1 >udd>CompSci>Pellegrini>cs201>sort", "PL/1 33f\n"},
		{"forum sysadmin", "214 transactions"},
		{"ls (todo backup_tapes).*", "todo.text"},
		{"date", "/"},
	}
	for _, tc := range cases {
		out, errOut := run(t, e, fsys, tc.cmd)
		if !strings.Contains(out, tc.want) {
			t.Errorf("%q:\nstdout=%q\nstderr=%q\nwant %q", tc.cmd, out, errOut, tc.want)
		}
	}
}

func TestErrors(t *testing.T) {
	e := newTestEnv(t)
	fsys := newFS(e, "Guest", "Guest")
	cases := []struct{ cmd, want string }{
		{"uname -a", "Segment uname not found.\n"},
		{"cat /proc/cpuinfo", "Segment cat not found.\n"},
		{"wget http://198.51.100.7/x.sh", "Segment wget not found.\n"},
		{"echo $SHELL", "Segment echo not found.\n"},
		{"uname -a; wget x; ls", "Segment uname not found.\n"},
		{"/bin/sh", "Segment /bin/sh not found.\n"},
		{"cwd >udd>X", "change_wdir: Entry not found. >udd>X\n"},
		{"cwd >nonesuch>X", "change_wdir: Some directory in path specified does not exist. >nonesuch>X\n"},
		{"ls foo", "list: \"foo\" not found.\n"},
		{"ls -la", "list: Specified control argument is not accepted. -la\n"},
		{"pr nothing", "print: Entry not found. >user_dir_dir>Guest>Guest>nothing\n"},
		{"echo \"unbalanced", "command_processor_: Quotes do not balance.\n"},
		{"ls [date", "command_processor_: Brackets do not balance.\n"},
		{"ls []", "command_processor_: Null bracket set encountered.\n"},
		{"cwd /tmp", "change_wdir: Entry not found. >user_dir_dir>Guest>Guest>/tmp\n"},
		{"dl >sc1>PNT.pnt", "delete: Incorrect access to directory containing entry. >sc1>PNT.pnt\n"},
		{"bound_fscom1_", "Entry point bound_fscom1_ not found in segment bound_fscom1_.\n"},
		{"pl1 missing", "pl1: Entry not found. missing\n"},
		{"stty -a", "set_tty: Specified control argument is not accepted. -a\n"},
		{"print Guest.mbx", "print: Incorrect access on entry."},
	}
	for _, tc := range cases {
		out, errOut := run(t, e, fsys, tc.cmd)
		if !strings.Contains(errOut, tc.want) {
			t.Errorf("%q:\nstdout=%q\nstderr=%q\nwant %q", tc.cmd, out, errOut, tc.want)
		}
	}
	// A Unix-style "cd /tmp" makes a directory named "/tmp", as Multics would.
	run(t, e, fsys, "cd /tmp")
	if out, _ := run(t, e, fsys, "ls -dr"); !strings.Contains(out, "sma  /tmp") {
		t.Errorf("cd /tmp did not create the directory: %q", out)
	}
	// After the failed uname, the rest of the line is abandoned.
	if out, _ := run(t, e, fsys, "uname; pwd"); out != "" {
		t.Errorf("command after a missing command ran: %q", out)
	}
}

func TestDateTimeFormat(t *testing.T) {
	e := newTestEnv(t)
	ts := time.Date(2026, 12, 10, 17, 42, 7, 0, time.UTC)
	if got, want := e.dateTime(ts), "12/10/26  0942.1 pst Thu"; got != want {
		t.Errorf("dateTime = %q, want %q", got, want)
	}
}

func TestParseLogin(t *testing.T) {
	cases := []struct{ in, person, project string }{
		{"login Guest", "Guest", ""},
		{"l Repair SysAdmin", "Repair", "SysAdmin"},
		{"l Repair.SysAdmin", "Repair", "SysAdmin"},
		{"login Okafor CompSci -brief", "Okafor", "CompSci"},
		{"root", "root", ""},
	}
	for _, tc := range cases {
		p, pj := parseLogin(tc.in)
		if p != tc.person || pj != tc.project {
			t.Errorf("parseLogin(%q) = %q, %q; want %q, %q", tc.in, p, pj, tc.person, tc.project)
		}
	}
	e := newTestEnv(t)
	if u, ok := e.LookupPersonaUser("l Hollis"); !ok || u.Group != "SysAdmin" {
		t.Errorf("LookupPersonaUser(l Hollis) = %+v, %v", u, ok)
	}
	if u, ok := e.LookupPersonaUser("admin"); ok || u.Group != guestProject || u.Home != "/user_dir_dir/Guest/admin" {
		t.Errorf("LookupPersonaUser(admin) = %+v, %v", u, ok)
	}
}

// pipeRW feeds scripted input to an interactive session and collects output.
type pipeRW struct {
	in  io.Reader
	out bytes.Buffer
}

func (p *pipeRW) Read(b []byte) (int, error)  { return p.in.Read(b) }
func (p *pipeRW) Write(b []byte) (int, error) { return p.out.Write(b) }

func TestInteractive(t *testing.T) {
	e := newTestEnv(t)
	fsys := newFS(e, "Okafor", "CompSci")
	fsys.SetMeta(env.MetaService, "telnet")
	rw := &pipeRW{in: strings.NewReader("pwd\r\n\r\nls\r\nlogout\r\n")}
	e.RunInteractive(context.Background(), fsys, homeOf("Okafor", "CompSci"), rw, nil, nil, nil)
	out := strings.ReplaceAll(rw.out.String(), "\r\n", "\n")
	for _, want := range []string{
		"You are protected from preemption until ",
		"Okafor.CompSci logged in ",
		" from ASCII terminal \"none\".\nLast login ",
		"New messages in message_of_the_day:\n\nWelcome",
		">user_dir_dir>CompSci>Okafor\n",
		"r  1  hello.pl1",
		"Okafor.CompSci logged out ",
		"CPU usage ",
		"hangup\n",
	} {
		if !strings.Contains(out, want) && !strings.Contains(out, strings.ReplaceAll(want, "r  1", "r w    1")) {
			t.Errorf("interactive output missing %q:\n%s", want, out)
		}
	}
	ready := regexp.MustCompile(`(?m)^r \d\d:\d\d \d+\.\d{3} \d+\n\n`)
	if n := len(ready.FindAllString(out, -1)); n != 3 {
		t.Errorf("got %d ready messages, want 3 (start_up, pwd, ls; none for the empty line):\n%s", n, out)
	}
	if strings.Contains(out, "Multics MR12.8:") {
		t.Errorf("telnet session repeated the dialup greeting:\n%s", out)
	}
}

func TestInfoGreeting(t *testing.T) {
	e := newTestEnv(t)
	tc := e.Info().Telnet
	re := regexp.MustCompile(`^Multics MR12\.8: LARK Public Access Multics \(Channel a\.h000\)\n` +
		`Load = 6\.0 out of 90\.0 units: users = 6, \d\d/\d\d/\d\d  \d{4}\.\d p[sd]t \w{3}$`)
	if g := e.greeting(time.Now(), "a.h000"); !re.MatchString(g) {
		t.Errorf("greeting = %q", g)
	}
	// A telnet client first meets the DPS8M FNP's line prompt.
	if want := "HSLA Port (a.h000,a.h001,a.h002,a.h004,"; !strings.HasPrefix(tc.Banner, want) ||
		!strings.HasSuffix(tc.Banner, ",a.h010,a.h012,a.h013,a.h014,a.h015,a.h016,a.h017,a.h018,a.h019,a.h020,"+
			"a.h021,a.h022,a.h023,a.h024,a.h025,a.h026,a.h027,a.h028,a.h029,a.h030,a.h031)? ") {
		t.Errorf("banner = %q", tc.Banner)
	}
	if msg := e.CheckELF([]byte("\x7fELF"), "./x"); msg != "Entry point ./x not found in segment ./x." {
		t.Errorf("CheckELF = %q", msg)
	}
}

func TestProvisionUser(t *testing.T) {
	e := newTestEnv(t)
	root := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	u, _ := e.LookupPersonaUser("login scanner")
	home := e.ProvisionUser(root, u)
	if home != "/user_dir_dir/Guest/scanner" {
		t.Fatalf("home = %q", home)
	}
	fsys := newFS(e, "scanner", "Guest")
	if out, _ := run(t, e, fsys, "pwd; ls"); !strings.Contains(out, ">user_dir_dir>Guest>scanner\n") {
		t.Errorf("provisioned session: %q", out)
	}
}
