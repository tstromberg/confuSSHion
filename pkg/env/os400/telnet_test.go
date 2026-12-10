package os400

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
)

// fakeTerm is a Telnet client in character mode typing in, ending with EOF.
type fakeTerm struct {
	in  io.Reader
	out bytes.Buffer
}

// newFakeTerm types typed as the Telnet layer delivers it: CR LF, CR NUL and
// a bare CR all arrive as one LF (RFC 854 NVT, pkg/telnet).
func newFakeTerm(typed string) *fakeTerm {
	nvt := strings.NewReplacer("\r\n", "\n", "\r\x00", "\n", "\r", "\n")
	return &fakeTerm{in: strings.NewReader(nvt.Replace(typed))}
}

func (f *fakeTerm) Read(p []byte) (int, error)       { return f.in.Read(p) }
func (f *fakeTerm) Write(p []byte) (int, error)      { return f.out.Write(p) }
func (*fakeTerm) ReadLine(int, bool) (string, error) { return "", io.EOF }
func (*fakeTerm) SetServerEcho(bool) error           { return nil }
func (*fakeTerm) TermType() string                   { return "VT220" }
func (*fakeTerm) WindowSize() (width, height int)    { return 80, 24 }

type attempt struct{ user, password string }

func signOn(t *testing.T, typed, goodPassword string) (term *fakeTerm, user string, ok bool, tries []attempt) {
	t.Helper()
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	term = newFakeTerm(typed)
	maxSign := e.Info().Telnet.MaxAttempts
	check := func(u, pw string) bool {
		if len(tries) >= maxSign {
			return false
		}
		tries = append(tries, attempt{u, pw})
		return pw == goodPassword
	}
	user, _, ok = e.TelnetSignOn(context.Background(), term, check)
	return term, user, ok, tries
}

func TestTelnetSignOn(t *testing.T) {
	// A bot typing line by line: Enter in User moves to Password.
	term, user, ok, tries := signOn(t, "qsecofr\r\nS3cret!\r\n", "S3cret!")
	if !ok || user != "qsecofr" || len(tries) != 1 || tries[0] != (attempt{"qsecofr", "S3cret!"}) {
		t.Fatalf("sign-on = %q %t, attempts %v", user, ok, tries)
	}
	out := term.out.String()
	for _, want := range []string{
		"Sign On", "System  . . . . . :   GLISPRD", "Subsystem . . . . :   QINTER",
		"Display . . . . . :   QPADEV", "User  . . . . . . . . . . . . . .", "Program/procedure", copyright, "QSECOFR",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("sign-on display lacks %q", want)
		}
	}
	if strings.Contains(out, "S3cret!") {
		t.Error("password was echoed")
	}
}

func TestTelnetSignOnFailures(t *testing.T) {
	typed := "nobody\r\nx\r\n" + "tschmidt\tx\r" + "dmueller\r\nwrong\r\n" + "dmueller\twrong2\r" + "dmueller\r\nright\r\n"
	term, user, ok, tries := signOn(t, typed, "right")
	if !ok || user != "dmueller" || len(tries) != 5 {
		t.Fatalf("sign-on = %q %t after %v", user, ok, tries)
	}
	out := term.out.String()
	for _, want := range []string{
		"User NOBODY does not exist.",
		"User profile TSCHMIDT cannot sign on.",
		"Password not correct for user profile.",
		"Next not valid sign-on disables user profile.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("message line never showed %q", want)
		}
	}

	// QMAXSIGN failures end the session.
	_, _, ok, tries = signOn(t, strings.Repeat("qsecofr\r\nguess\r\n", 7), "never")
	if ok || len(tries) != 5 {
		t.Errorf("after QMAXSIGN: ok=%t attempts=%d, want false 5", ok, len(tries))
	}
}

type recorded struct {
	cmd  string
	code int
	out  string
}

func runMenu(t *testing.T, user, typed string) (term *fakeTerm, cmds []recorded, shells int) {
	t.Helper()
	s := newSession(t, user)
	term = newFakeTerm(typed)
	u, _ := s.e.LookupPersonaUser(user)
	code := s.e.RunTelnet(context.Background(), env.TelnetSession{
		FS: s.fs, Home: u.Home, Term: term,
		OnStart: func(string) {},
		OnCmd:   func(cmd, out string, code int) { cmds = append(cmds, recorded{cmd, code, out}) },
		Shell:   func(context.Context) int { shells++; return 0 },
	})
	if code != 0 {
		t.Errorf("RunTelnet = %d, want 0 after sign-off", code)
	}
	return term, cmds, shells
}

func TestTelnetMainMenu(t *testing.T) {
	typed := "\r" + // Sign-on Information
		"DSPLIBL\r" + "\r" + // the listing, one page
		"FOO\r" +
		"CALL QP2TERM\r" +
		"call pgm(qsys/qp2term)\r" +
		"90\r"
	term, cmds, shells := runMenu(t, "qsecofr", typed)
	out := term.out.String()
	for _, want := range []string{
		"Sign-on Information", "Days until password expires", "MAIN", "IBM i Main Menu", "90. Sign off",
		"Selection or command", "===>", "Library List", "ERPDTA", "Press Enter to continue.",
		"Command FOO in library *LIBL not found.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("display lacks %q", want)
		}
	}
	if shells != 2 {
		t.Errorf("QP2TERM started %d shells, want 2", shells)
	}
	want := []recorded{{"DSPLIBL", 0, ""}, {"FOO", 1, ""}, {"CALL QP2TERM", 0, ""}, {"call pgm(qsys/qp2term)", 0, ""}, {"90", 0, ""}}
	if len(cmds) != len(want) {
		t.Fatalf("recorded %+v", cmds)
	}
	for i := range want {
		if cmds[i].cmd != want[i].cmd || cmds[i].code != want[i].code {
			t.Errorf("command %d = %q exit %d, want %q exit %d", i, cmds[i].cmd, cmds[i].code, want[i].cmd, want[i].code)
		}
	}
	if !strings.Contains(cmds[0].out, "QGPL") || !strings.Contains(cmds[1].out, "CPD0030") {
		t.Errorf("recorded output: %q / %q", cmds[0].out, cmds[1].out)
	}
}

func TestTelnetQshAndSignoff(t *testing.T) {
	term, cmds, _ := runMenu(t, "dmueller", "\rSTRQSH\rliblist\r\x1b3SIGNOFF *LIST\r")
	out := term.out.String()
	if !strings.Contains(out, "QSH Command Entry") || !strings.Contains(out, "> liblist") || !strings.Contains(out, "QSYS       SYS") {
		t.Errorf("QSH display: %q", out)
	}
	if n := len(cmds); n != 3 || cmds[0].cmd != "liblist" || cmds[2].cmd != "SIGNOFF *LIST" {
		t.Errorf("recorded %+v", cmds)
	}
	// F3 on the main menu signs off too.
	if _, cmds, _ := runMenu(t, "dmueller", "\r\x1bOR"); len(cmds) != 1 || cmds[0].cmd != "F3=Exit" {
		t.Errorf("F3: recorded %+v", cmds)
	}
}

func TestTelnetChangePassword(t *testing.T) {
	s := newSession(t, "dmueller")
	var changed []attempt
	s.fs.Over.SetOnPasswordChange(func(u, pw string) { changed = append(changed, attempt{u, pw}) })
	term := newFakeTerm("\rCHGPWD\rOld\tWinter2026!\tWinter2026!\rWRKUSRPRF\r\r90\r")
	u, _ := s.e.LookupPersonaUser("dmueller")
	s.e.RunTelnet(context.Background(), env.TelnetSession{FS: s.fs, Home: u.Home, Term: term, Shell: func(context.Context) int { return 0 }})
	if len(changed) != 1 || changed[0] != (attempt{"dmueller", "Winter2026!"}) {
		t.Errorf("password changes = %v", changed)
	}
	out := term.out.String()
	for _, want := range []string{"Change Password", "Password changed successfully.", "Work with User Profiles", "JKOWALSKI"} {
		if !strings.Contains(out, want) {
			t.Errorf("display lacks %q", want)
		}
	}
	if strings.Contains(out, "Winter2026!") {
		t.Error("new password was echoed")
	}
}

// TestTelnetInteractiveCommands checks that commands limited to
// interactive jobs, refused by PASE's system, run on a 5250 display.
func TestTelnetInteractiveCommands(t *testing.T) {
	term, cmds, _ := runMenu(t, "qsecofr", "\rNETSTAT *CNN\r\x1b3WRKOBJ ERPOBJ/NIGHTBKUP\r\r90\r")
	out := term.out.String()
	for _, want := range []string{"ssh", "NIGHTBKUP", "Nightly backup"} {
		if !strings.Contains(out, want) {
			t.Errorf("display lacks %q", want)
		}
	}
	if len(cmds) < 2 || cmds[0].code != 0 || cmds[1].code != 0 || strings.Contains(cmds[0].out, "CPD0031") {
		t.Errorf("recorded %+v", cmds)
	}
}
