package multics

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
)

// fakeTelnet is a scripted env.TelnetTerminal: each ReadLine returns the
// next scripted line, then io.EOF as if the client hung up.
type fakeTelnet struct {
	lines []string
	echo  []bool
	out   bytes.Buffer
}

func (f *fakeTelnet) Read([]byte) (int, error) { return 0, io.EOF }

func (f *fakeTelnet) Write(p []byte) (int, error) { return f.out.Write(p) }

func (f *fakeTelnet) ReadLine(_ int, echo bool) (string, error) {
	if len(f.lines) == 0 {
		return "", io.EOF
	}
	line := f.lines[0]
	f.lines = f.lines[1:]
	f.echo = append(f.echo, echo)
	return line, nil
}

func (*fakeTelnet) SetServerEcho(bool) error        { return nil }
func (*fakeTelnet) TermType() string                { return "XTERM" }
func (*fakeTelnet) WindowSize() (width, height int) { return 80, 24 }

// attempt is one call of the check function.
type attempt struct{ user, password string }

// signOnResult is what one scripted sign-on produced.
type signOnResult struct {
	user, pw string
	out      string
	tries    []attempt
	ok       bool
}

// runSignOn drives TelnetSignOn with the scripted lines; check accepts
// the passwords in good.
func runSignOn(t *testing.T, e *Env, good map[string]string, lines ...string) signOnResult {
	t.Helper()
	// A bare Enter at the FNP's line prompt attaches the first free line.
	ft := &fakeTelnet{lines: append([]string{""}, lines...)}
	var r signOnResult
	check := func(u, p string) bool {
		r.tries = append(r.tries, attempt{u, p})
		return good[u] == p
	}
	r.user, r.pw, r.ok = e.TelnetSignOn(context.Background(), ft, check)
	r.out = strings.ReplaceAll(ft.out.String(), "\r\n", "\n")
	return r
}

func TestSignOnHelpThenLogin(t *testing.T) {
	e := newTestEnv(t)
	r := runSignOn(t, e, map[string]string{"Hollis": "s3cret"},
		"help", "login Hollis", "wrong", "l Hollis", "s3cret")
	user, pw, ok, out, tries := r.user, r.pw, r.ok, r.out, r.tries
	if !ok || user != "Hollis" || pw != "s3cret" {
		t.Fatalf("TelnetSignOn = %q, %q, %v\n%s", user, pw, ok, out)
	}
	want := []attempt{{"Hollis", "wrong"}, {"Hollis", "s3cret"}}
	if len(tries) != 2 || tries[0] != want[0] || tries[1] != want[1] {
		t.Errorf("check calls = %+v, want %+v", tries, want)
	}
	for _, s := range []string{
		"\nMultics MR12.8: LARK Public Access Multics (Channel a.h0",
		"\nLoad = 6.0 out of 90.0 units: users = 6, ",
		"To log in, type\n\n     login Person_id {Project_id}\n",
		"Accounts are given out by the system administrator, Hollis.SysAdmin.\nType \"hangup\" to disconnect.\n\n" +
			"Please try to login again or type \"help\" for instructions.\n",
		"Password:\nIncorrect password supplied.\nPlease try to login again or type \"help\" for instructions.\nPassword:\n",
		"Your password was given incorrectly at ",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("sign-on output missing %q:\n%s", s, out)
		}
	}
	so, ok := e.takeSignOn("Hollis")
	if !ok || so.project != "SysAdmin" || !strings.HasPrefix(so.channel, "a.h0") {
		t.Errorf("recorded sign-on = %+v, %v", so, ok)
	}
}

func TestSignOnProject(t *testing.T) {
	e := newTestEnv(t)
	good := map[string]string{"Okafor": "pw", "visitor": "x"}
	cases := []struct {
		name    string
		project string
		want    string
		lines   []string
		ok      bool
	}{
		{"positional", "CompSci", "Password:\n", []string{"login Okafor CompSci", "pw"}, true},
		{"dotted", "CompSci", "Password:\n", []string{"l Okafor.CompSci", "pw"}, true},
		{"wrong project", "", msgNotInPDT + "\n" + msgTryAgain, []string{"l Okafor History", "pw"}, false},
		{"no such project", "", msgBadProject + "\n" + msgTryAgain, []string{"l Okafor Zork", "pw"}, false},
		{"no -project in MR12.8", "", "login: Invalid argument \"-project\".\n" + msgTryAgain, []string{"l Okafor -project CompSci"}, false},
		{"missing operand", "", "login: Expected argument missing, after \"-hd\".\n", []string{"l Okafor -hd"}, false},
		{"unregistered on Guest", "Guest", "Password:\n", []string{"login visitor", "x"}, true},
		{"args asked for", "CompSci", msgLoginArgs + "\nPassword:\n", []string{"login", "Okafor", "pw"}, true},
		{
			"home_dir refused", "",
			"You do not have permission to use the \"-home_dir\" argument.\n",
			[]string{"l Okafor -hd >udd>Multics", "pw"},
			false,
		},
	}
	for _, tc := range cases {
		r := runSignOn(t, e, good, tc.lines...)
		user, ok, out := r.user, r.ok, r.out
		if ok != tc.ok || !strings.Contains(out, tc.want) {
			t.Errorf("%s: ok=%v user=%q, want ok=%v and %q in:\n%s", tc.name, ok, user, tc.ok, tc.want, out)
			continue
		}
		if ok {
			if so, _ := e.takeSignOn(user); so.project != tc.project {
				t.Errorf("%s: project = %q, want %q", tc.name, so.project, tc.project)
			}
		}
	}
}

func TestSignOnRequests(t *testing.T) {
	e := newTestEnv(t)
	cases := []struct {
		name  string
		want  string
		lines []string
	}{
		{"hangup", "hangup\n", []string{"hangup"}},
		{"logout", "hangup\n", []string{"logout"}},
		{"logout -hold greets again", ")\nLoad = ", []string{"logout -hold", "hangup"}},
		{"unknown word", "Incorrect login word \"root\".\n" + msgTryAgain + "\n", []string{"root"}},
		{"who is not a preaccess request", "Incorrect login word \"who\".\n", []string{"who"}},
		{"enter refused", msgNotInPDT + "\n" + msgTryAgain, []string{"enter Guest"}},
		{"enterp refused", "Password:\n" + msgBadProject + "\n", []string{"enterp Anon Zork", "pw"}},
		{"terminal type", "Current terminal type is \"VT100\".\n", []string{"ttp vt100", "ttp"}},
		{"after login only", "The connect request is only valid after a successful login.\n", []string{"connect"}},
		{"quotes", "Quotes do not balance.\n", []string{"login \"Hollis"}},
		{"quit at password", "Password:\nLogin stopped by \"quit\".\n" + msgTryAgain, []string{"l Hollis", "quit"}},
		{"help at password", "You must enter your password, or \"quit\" to not log in.\nPassword:\n", []string{"l Hollis", "?"}},
	}
	for _, tc := range cases {
		r := runSignOn(t, e, nil, tc.lines...)
		ok, out := r.ok, r.out
		if ok || !strings.Contains(out, tc.want) {
			t.Errorf("%s: ok=%v, want %q in:\n%s", tc.name, ok, tc.want, out)
		}
	}
	// Six failures hang the channel up without another invitation.
	out := runSignOn(t, e, nil, "x", "x", "x", "x", "x", "x", "x").out
	if n := strings.Count(out, msgTryAgain); n != 5 || !strings.HasSuffix(out, "Incorrect login word \"x\".\nhangup\n") {
		t.Errorf("%d invitations, output:\n%s", n, out)
	}
}

func TestSignOnChangePassword(t *testing.T) {
	e := newTestEnv(t)
	r := runSignOn(t, e, map[string]string{"Varga": "old"},
		"login Varga -cpw", "old", "new1", "new1")
	pw, ok, out, tries := r.pw, r.ok, r.out, r.tries
	if !ok || pw != "old" || len(tries) != 1 || tries[0] != (attempt{"Varga", "old"}) {
		t.Fatalf("ok=%v pw=%q tries=%+v\n%s", ok, pw, tries, out)
	}
	if !strings.Contains(out, "Password:\nNew Password:\nNew Password Again:\nPassword changed.\n") {
		t.Errorf("cpw dialog:\n%s", out)
	}
	so, _ := e.takeSignOn("Varga")
	if so.newPassword != "new1" {
		t.Errorf("newPassword = %q", so.newPassword)
	}
	r = runSignOn(t, e, map[string]string{"Varga": "old"},
		"login Varga -cpw", "old", "new1", "new2")
	ok, out = r.ok, r.out
	if ok || !strings.Contains(out, "New password typed incorrectly second time.\n") {
		t.Errorf("mismatch: ok=%v\n%s", ok, out)
	}
}

func TestSignOnTimeout(t *testing.T) {
	e := newTestEnv(t)
	r, w := io.Pipe()
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Log(err)
		}
	})
	a := e.newAnswering(&blockingTerm{r: r}, "a.h010", func(string, string) bool { return false })
	a.timeout = 20 * time.Millisecond
	if _, _, ok := a.dialog(context.Background()); ok {
		t.Fatal("dialog succeeded with no input")
	}
}

// blockingTerm never delivers a line.
type blockingTerm struct {
	r   io.Reader
	out bytes.Buffer
}

func (b *blockingTerm) Write(p []byte) (int, error) { return b.out.Write(p) }

func (b *blockingTerm) ReadLine(int, bool) (string, error) {
	_, err := b.r.Read(make([]byte, 1))
	return "", err
}

// The persona's telnet session takes up the sign-on: no second greeting,
// the terminal type given at login, and a -cpw password recorded.
func TestTelnetSessionAfterSignOn(t *testing.T) {
	e := newTestEnv(t)
	if r := runSignOn(t, e, map[string]string{"Okafor": "pw"},
		"ttp VT100", "login Okafor -cpw", "pw", "fresh", "fresh"); !r.ok {
		t.Fatalf("sign-on failed:\n%s", r.out)
	}
	fsys := newFS(e, "Okafor", "CompSci")
	fsys.SetMeta(env.MetaService, "telnet")
	var changed []string
	fsys.Over.SetOnPasswordChange(func(user, pw string) { changed = append(changed, user+":"+pw) })
	rw := &pipeRW{in: strings.NewReader("user terminal_type\r\nlogout\r\n")}
	e.RunInteractive(context.Background(), fsys, homeOf("Okafor", "CompSci"), rw, nil, nil, nil)
	out := strings.ReplaceAll(rw.out.String(), "\r\n", "\n")
	if strings.Contains(out, "Multics MR12.8:") {
		t.Errorf("greeting repeated:\n%s", out)
	}
	if !strings.Contains(out, "logged in ") || !strings.Contains(out, " from VT100 terminal \"none\".") ||
		!strings.Contains(out, "\nVT100\n") {
		t.Errorf("session output:\n%s", out)
	}
	if len(changed) != 1 || changed[0] != "Okafor:fresh" {
		t.Errorf("password changes = %v", changed)
	}
}

// logout -hold hands the channel back to the answering service, which
// checks the password against the session's credentials.
func TestLogoutHoldRelogin(t *testing.T) {
	e := newTestEnv(t)
	fsys := newFS(e, "Okafor", "CompSci")
	fsys.SetMeta(env.MetaService, "telnet")
	fsys.Over.SetPasswordCheck(func(user, pw string) (match, known bool) { return user == "Okafor" && pw == "good", true })
	rw := &pipeRW{in: strings.NewReader("logout -hold\r\nl Okafor\r\nbad\r\nl Lindqvist\r\ngood\r\nl Okafor\r\ngood\r\npwd\r\nlogout\r\n")}
	e.RunInteractive(context.Background(), fsys, homeOf("Okafor", "CompSci"), rw, nil, nil, nil)
	out := strings.ReplaceAll(rw.out.String(), "\r\n", "\n")
	if n := strings.Count(out, msgBadPass); n != 2 {
		t.Errorf("%d incorrect-password messages, want 2:\n%s", n, out)
	}
	for _, s := range []string{
		"Okafor.CompSci logged out ",
		"\nMultics MR12.8: LARK Public Access Multics (Channel a.h017)\n",
		"Your password was given incorrectly at ",
		"\n>user_dir_dir>CompSci>Okafor\n",
		"hangup\n",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q:\n%s", s, out)
		}
	}
	if n := strings.Count(out, "Okafor.CompSci logged in "); n != 2 {
		t.Errorf("%d login messages, want 2:\n%s", n, out)
	}
}

// The DPS8M FNP asks for a line before Multics hears of the connection:
// bad replies are refused as dps8_fnp2.c refuses them, and the greeting
// names the line attached.
func TestSignOnLineSelection(t *testing.T) {
	e := newTestEnv(t)
	ft := &fakeTelnet{lines: []string{"x", "a.h003", "b.h000", "a.h040", "A.h001", "a.h7", "hangup"}}
	if _, _, ok := e.TelnetSignOn(context.Background(), ft, func(string, string) bool { return false }); ok {
		t.Fatal("sign-on succeeded")
	}
	out := strings.ReplaceAll(ft.out.String(), "\r\n", "\n")
	prompt := "HSLA Port (a.h000,a.h001,a.h002,a.h004,"
	for _, s := range []string{
		prompt, ")? can't parse\n" + prompt, ")? not available\n" + prompt,
		"Attached to line a.h007\n\nMultics MR12.8: LARK Public Access Multics (Channel a.h007)\n",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q:\n%s", s, out)
		}
	}
	if n := strings.Count(out, "can't parse"); n != 2 {
		t.Errorf("%d parse refusals, want 2 (x, A.h001):\n%s", n, out)
	}
	if n := strings.Count(out, "not available"); n != 3 {
		t.Errorf("%d busy refusals, want 3 (a.h003, b.h000, a.h040):\n%s", n, out)
	}
	if !strings.HasPrefix(out, prompt) {
		t.Errorf("output does not start with the line prompt:\n%s", out)
	}
	r := runSignOn(t, e, nil, "hangup")
	if !strings.Contains(r.out, "Attached to line a.h000\n") {
		t.Errorf("bare Enter did not take the first free line:\n%s", r.out)
	}
}
