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
)

// runStatus executes one command line and returns its output and status.
func runStatus(t *testing.T, e *Env, cmd string) (stdout, stderr string, status int) {
	t.Helper()
	fsys := newFS(e, "Hollis", "SysAdmin")
	var out, errb bytes.Buffer
	status = e.RunExec(context.Background(), env.ExecRequest{
		FS: fsys, Home: homeOf("Hollis", "SysAdmin"), Cmd: cmd,
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
	})
	return out.String(), errb.String(), status
}

func TestRealCommandsAreUnknown(t *testing.T) {
	for n := range realCommands {
		if command(n) != nil || activeFunction(n) != nil {
			t.Errorf("%s is implemented but listed as unimplemented", n)
		}
	}
	e := newTestEnv(t)
	for _, cmd := range []string{"probe", "dprint todo.text", "new_proc", "pwd; calendar; pwd", "string [value_get x]", "where probe"} {
		out, errOut, status := runStatus(t, e, cmd)
		if status != unknownStatus {
			t.Errorf("%q: status %d, want %d", cmd, status, unknownStatus)
		}
		if strings.Contains(out+errOut, "not found") || strings.Count(out, ">user_dir_dir") > 1 {
			t.Errorf("%q: stdout=%q stderr=%q; want nothing after the unimplemented command", cmd, out, errOut)
		}
	}
	if _, errOut, status := runStatus(t, e, "uname -a"); status != 1 || errOut != "Segment uname not found.\n" {
		t.Errorf("uname: status %d stderr %q, want 1 and Segment uname not found.", status, errOut)
	}
}

func TestNewCommands(t *testing.T) {
	e := newTestEnv(t)
	cases := []struct{ cmd, want, wantErr string }{
		{"where list", ">system_library_standard>bound_fscom1_\n", ""},
		{"where -a ls", ">system_library_standard>bound_fscom1_ (re) Search rule \">system_library_standard\"\n", ""},
		{"where", "", "where: Usage:  where refnames {-control_args}\n"},
		{"where nosuch", "", "where: Segment not found. nosuch\n"},
		{"where -ihe nosuch", "", ""},
		{"string [where who]", ">system_library_standard>bound_info_rtns_\n", ""},
		{"system installation_id", "LARK Public Access Multics\n", ""},
		{"string [system sysid]", "MR12.8\n", ""},
		{"system last_down_reason", "\n", ""},
		{"system next_down_date", "none\n", ""},
		{"system bogus", "", "system: Specified control argument is not accepted. \"bogus\"\n"},
		{"ppa", "\nCurrent authorization is un-named.\n\n", ""},
		{"ppa -a", "\nCurrent authorization is un-named.\nMaximum authorization is un-named.\n\n", ""},
		{"ppa x", "", "print_proc_auth: Usage:  ppa {-control_args}\n"},
		{"pat", "user_i/o            tty_ -login_channel\n          stream_input_output\n" +
			"user_input          syn_ user_i/o\nuser_output         syn_ user_i/o\nerror_output        syn_ user_i/o\n", ""},
		{"pat -bf", "", "print_attach_table: No non-standard I/O switches found.\n"},
		{"pat user_output", "user_output         syn_ user_i/o\n", ""},
		{"pat foo*", "", "print_attach_table: No I/O switches matching the star name foo*.\n"},
		{"pat foo", "", "print_attach_table: No I/O switch matching the name foo.\n"},
		{"string [pat]", "user_i/o user_input user_output error_output\n", ""},
		{"ready x", "", "Usage:  ready\n"},
		{"nothing", "", ""},
		{"string [user all]", "", "user: Specified control argument is not accepted. The \"all\" keyword is invalid in an active function invocation.\n"},
		{"lh", "", "list_help: Wrong number of arguments supplied. \nYou must specify topics or use the -all control_arg.  For details, type,\n\n     help lh\n"},
		{"lh -a list", "", "list_help: Inconsistent combination of control arguments. \nTopics cannot be specified with -all.\n"},
		{"lh -x", "", "list_help: Specified control argument is not accepted. \"-x\"\n"},
		{"lh -bf mail", "read_mail\nmail\n", ""},
		{"lh -absp who", ">documentation>info_segments>who.info\n", ""},
		{"lh nosuchtopic", "No files found.\n", ""},
	}
	for _, tc := range cases {
		out, errOut, _ := runStatus(t, e, tc.cmd)
		if out != tc.want || errOut != tc.wantErr {
			t.Errorf("%q:\nstdout=%q\nstderr=%q\nwant   %q\n       %q", tc.cmd, out, errOut, tc.want, tc.wantErr)
		}
	}
}

func TestSystemAll(t *testing.T) {
	e := newTestEnv(t)
	out, _, _ := runStatus(t, e, "system all")
	for _, want := range []string{
		"company:                   LARK Public Access Multics\n",
		"date_up:                   " + e.BootTime.In(e.zone).Format("01/02/06") + "\n",
		"last_down_time:            " + e.lastShutdown().In(e.zone).Format("15:04") + "\n",
		"max_units:                 90.0\n",
		"session_type:              normal\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("system all missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "last_down_reason") {
		t.Errorf("system all printed an empty last_down_reason:\n%s", out)
	}
	if _, errOut, _ := runStatus(t, e, "string [system all]"); !strings.HasPrefix(errOut, "system: ") {
		t.Errorf("[system all] stderr %q, want a diagnostic", errOut)
	}
}

func TestShiftAt(t *testing.T) {
	e := newTestEnv(t)
	at := func(s string) time.Time {
		t.Helper()
		v, err := time.ParseInLocation("2006-01-02 15:04", s, e.zone)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	cases := []struct {
		now         string
		shift, next int
		change      string
	}{
		{"2026-12-10 12:00", 1, 2, "2026-12-10 18:00"},
		{"2026-12-10 07:00", 2, 1, "2026-12-10 08:00"},
		{"2026-12-10 20:00", 2, 1, "2026-12-11 08:00"},
		{"2026-12-11 20:00", 2, 3, "2026-12-12 00:00"},
		{"2026-12-12 10:00", 3, 2, "2026-12-14 00:00"},
	}
	for _, tc := range cases {
		shift, next, change := e.shiftAt(at(tc.now))
		if shift != tc.shift || next != tc.next || !change.Equal(at(tc.change)) {
			t.Errorf("shiftAt(%s) = %d, %d, %v; want %d, %d, %s", tc.now, shift, next, change, tc.shift, tc.next, tc.change)
		}
	}
}

func TestUserAll(t *testing.T) {
	e := newTestEnv(t)
	out, errOut, _ := runStatus(t, e, "user all")
	if errOut != "" {
		t.Fatalf("user all: stderr %q", errOut)
	}
	for _, re := range []string{
		`(?m)^256k_switch:           false$`,
		`(?m)^name:                  Hollis$`,
		`(?m)^process_id:            [0-7]{12}$`,
		`(?m)^ring_range:            4:5$`,
	} {
		if !regexp.MustCompile(re).MatchString(out) {
			t.Errorf("user all does not match %s:\n%s", re, out)
		}
	}
	if pid, _, _ := runStatus(t, e, "user process_id"); pid == "012345671234\n" || !regexp.MustCompile(`^[0-7]{12}\n$`).MatchString(pid) {
		t.Errorf("user process_id = %q, want a 12-digit octal word", pid)
	}
}

func TestClockNeedsFormat(t *testing.T) {
	e := newTestEnv(t)
	_, errOut, _ := runStatus(t, e, "clock")
	if !strings.HasPrefix(errOut, "clock: Expected argument missing. \nUsage:\tclock format_string") {
		t.Errorf("clock stderr = %q", errOut)
	}
}

func TestListRefNames(t *testing.T) {
	e := newTestEnv(t)
	out, _, _ := runStatus(t, e, "who; lrn")
	for _, want := range []string{
		"\n   230 >process_dir_dir>" + processDirs[len(processDirs)-1] + ">pit\npit_\n",
		">system_library_standard>bound_info_rtns_\nwho\nlrn\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lrn output missing %q:\n%s", want, out)
		}
	}
	if out, _, _ := runStatus(t, e, "lrn -bf"); strings.Contains(out, "pit_") {
		t.Errorf("lrn -bf printed reference names:\n%s", out)
	}
}

func TestHelpHeader(t *testing.T) {
	e := newTestEnv(t)
	out, _, _ := runStatus(t, e, "help list")
	re := regexp.MustCompile(`^\n>documentation>info_segments>list\.info   \(\d+ lines follow; \d+ lines in info\)\n\n02/18/85  list, ls\n\nSyntax as a command:`)
	if !re.MatchString(out) {
		t.Errorf("help list header:\n%s", out)
	}
}

func TestReadyOff(t *testing.T) {
	e := newTestEnv(t)
	fsys := newFS(e, "Okafor", "CompSci")
	fsys.SetMeta(env.MetaService, "telnet")
	rw := &pipeRW{in: strings.NewReader("ready_off\r\npwd\r\nready\r\nready_on\r\npwd\r\nlogout\r\n")}
	e.RunInteractive(context.Background(), fsys, homeOf("Okafor", "CompSci"), rw, nil, nil, nil)
	ready := regexp.MustCompile(`(?m)^r \d\d:\d\d \d+\.\d{3} \d+\n\n`)
	out := strings.ReplaceAll(rw.out.String(), "\r\n", "\n")
	// start_up, the explicit ready, ready_on's line and the last pwd.
	if n := len(ready.FindAllString(out, -1)); n != 4 {
		t.Errorf("got %d ready messages, want 4:\n%s", n, out)
	}
}

func TestPrintMail(t *testing.T) {
	e := newTestEnv(t)
	out, _, _ := runStatus(t, e, "print_mail")
	if !strings.HasPrefix(out, "You have 3 messages.\n\n #1 (") || !strings.Contains(out, " ---(1)---\nDelete #1?  ") {
		t.Errorf("print_mail:\n%s", out)
	}
	if out, _, _ := runStatus(t, e, "prm -bf"); !strings.HasPrefix(out, "3 messages.\n") {
		t.Errorf("print_mail -bf:\n%s", out)
	}

	fsys := newFS(e, "Hollis", "SysAdmin")
	fsys.SetMeta(env.MetaService, "telnet")
	rw := &pipeRW{in: strings.NewReader("prm\r\nmaybe\r\ny\r\nn\r\nq\r\nprm\r\nabort\r\nlogout\r\n")}
	e.RunInteractive(context.Background(), fsys, homeOf("Hollis", "SysAdmin"), rw, nil, nil, nil)
	got := strings.ReplaceAll(rw.out.String(), "\r\n", "\n")
	for _, want := range []string{
		"Please answer \"yes\", \"no\", \"reprint\", \"quit\", \"abort\" or \"?\".\n",
		"You have 3 messages.\n",
		"You have 2 messages.\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("interactive print_mail missing %q:\n%s", want, got)
		}
	}
}

// TestRealCommandsGoToFallback checks that a real command the persona does
// not implement is handed to the host's fallback as its bound segment, and
// that what the fallback prints and returns becomes the command's result.
func TestRealCommandsGoToFallback(t *testing.T) {
	e := newTestEnv(t)
	fsys := newFS(e, "Hollis", "SysAdmin")
	var gotFile string
	var gotArgs []string
	fallback := func(_ context.Context, file string, args []string, _ io.Reader, stdout, _ io.Writer) int {
		gotFile, gotArgs = file, args
		io.WriteString(stdout, "December 2026\n") //nolint:errcheck // test fallback
		return 0
	}
	var out, errb bytes.Buffer
	status := e.RunExec(context.Background(), env.ExecRequest{
		FS: fsys, Home: homeOf("Hollis", "SysAdmin"), Cmd: "calendar 12/26; print_wdir",
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Fallback: fallback,
	})
	mx, ok := boundPath("calendar")
	if !ok {
		mx = ">system_library_standard>calendar"
	}
	if status != 0 || gotFile != toVFS(mx) || strings.Join(gotArgs, " ") != "calendar 12/26" {
		t.Errorf("status %d, fallback got %q %q; want 0, %q, [calendar 12/26]", status, gotFile, gotArgs, toVFS(mx))
	}
	if want := "December 2026\n>user_dir_dir>SysAdmin>Hollis\n"; out.String() != want || errb.Len() != 0 {
		t.Errorf("stdout %q stderr %q, want %q", out.String(), errb.String(), want)
	}
}
