package unixcmd

import (
	"bytes"
	"io"
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// answerTTY is a terminal that types answers, writing each prompt and the
// CRLF after Enter to out as golang.org/x/term does.
type answerTTY struct {
	out     io.Writer
	answers []string
}

func (a *answerTTY) ReadLine() (string, error) { return "", io.EOF }
func (a *answerTTY) SetPrompt(string)          {}
func (a *answerTTY) ReadPassword(prompt string) (string, error) {
	io.WriteString(a.out, prompt) //nolint:errcheck // test buffer
	if len(a.answers) == 0 {
		return "", io.EOF
	}
	s := a.answers[0]
	a.answers = a.answers[1:]
	io.WriteString(a.out, "\r\n") //nolint:errcheck // test buffer
	return s, nil
}

// pwCase runs passwd as user. With tty set the session is interactive and
// the terminal types its answers; otherwise there is no terminal, as for
// `ssh host cmd`. Current passwords on record: root's is "rootpw" and
// mara's "marapw".
type pwCase struct {
	name, user, cmd string
	tty             []string
	stdout, stderr  string
	code            int
	changed         string // the new password passwd reports, if any
}

func runPasswdCases(t *testing.T, fn shell.Command, cases []pwCase) {
	t.Helper()
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":               {Mode: fs.ModeDir | 0o755},
		"/etc":            {Mode: fs.ModeDir | 0o755},
		"/etc/passwd":     {Mode: 0o644, Data: []byte("root:x:0:0:root:/root:/bin/sh\nmara:x:501:20:Mara Lind:/home/mara:/bin/sh\n")},
		"/etc/group":      {Mode: 0o644, Data: []byte("root:x:0:\nstaff:x:20:\n")},
		"/usr":            {Mode: fs.ModeDir | 0o755},
		"/usr/bin":        {Mode: fs.ModeDir | 0o755},
		"/usr/bin/passwd": {Mode: 0o755, Size: 1},
		"/root":           {Mode: fs.ModeDir | 0o700},
		"/home":           {Mode: fs.ModeDir | 0o755},
		"/home/mara":      {Mode: fs.ModeDir | 0o755},
	})
	if err != nil {
		t.Fatalf("NewBase: %v", err)
	}
	for i := range cases {
		tc := &cases[i]
		t.Run(tc.name, func(t *testing.T) {
			current := map[string]string{"root": "rootpw", "mara": "marapw"}
			var changed string
			over := vfs.NewOverlay(nil)
			over.SetOnPasswordChange(func(u, p string) { changed, current[u] = p, p })
			over.SetPasswordCheck(func(u, p string) (match, known bool) {
				pw, ok := current[u]
				return ok && pw == p, ok
			})
			fsys := &vfs.FS{Base: base, Over: over, User: tc.user, Group: tc.user}
			sh := shell.New(fsys, 300, "/", map[string]string{"PATH": "/usr/bin", "HOME": "/"})
			sh.Cmds = map[string]shell.Command{"/usr/bin/passwd": fn}
			var stdout, stderr bytes.Buffer
			sh.Stdin = strings.NewReader("")
			sh.Stdout, sh.Stderr = &stdout, &stderr
			var code int
			if tc.tty == nil {
				code = sh.RunCommand(t.Context(), tc.cmd)
			} else {
				sh.TTY = &answerTTY{out: &stdout, answers: tc.tty}
				sh.Run(t.Context(), tc.cmd)
				code = sh.Status
			}
			if code != tc.code || stdout.String() != tc.stdout || stderr.String() != tc.stderr {
				t.Errorf("%s as %s:\n got code=%d stdout=%q stderr=%q\nwant code=%d stdout=%q stderr=%q",
					tc.cmd, tc.user, code, stdout.String(), stderr.String(), tc.code, tc.stdout, tc.stderr)
			}
			if changed != tc.changed {
				t.Errorf("%s as %s: password changed to %q, want %q", tc.cmd, tc.user, changed, tc.changed)
			}
		})
	}
}

const pamFail = "passwd: Authentication token manipulation error\npasswd: password unchanged\n"

func TestShadowPasswd(t *testing.T) {
	// Ubuntu 24.04: shadow 4.13 without --stdin, pam_unix alone.
	runPasswdCases(t, ShadowPasswd(LinuxPAM{}, false), []pwCase{
		{
			name: "root piped", user: "root", cmd: `printf 'NewPass1\nNewPass1\n' | passwd`,
			stderr: "New password: Retype new password: passwd: password updated successfully\n", changed: "NewPass1",
		},
		{
			name: "literal backslash-n is one line", user: "root", cmd: `echo "NewPass1\nNewPass1\n" | passwd`,
			stderr: "New password: Retype new password: Password change has been aborted.\n" + pamFail, code: 10,
		},
		{
			name: "root mismatch", user: "root", cmd: `printf 'A1\nB2\n' | passwd`,
			stderr: "New password: Retype new password: Sorry, passwords do not match.\n" + pamFail, code: 10,
		},
		{
			name: "user piped", user: "mara", cmd: `printf 'marapw\nNewPass1\nNewPass1\n' | passwd`,
			stdout: "Changing password for mara.\n",
			stderr: "Current password: New password: Retype new password: passwd: password updated successfully\n", changed: "NewPass1",
		},
		{
			name: "user wrong current", user: "mara", cmd: `printf 'nope\nNewPass1\nNewPass1\n' | passwd`,
			stdout: "Changing password for mara.\n", stderr: "Current password: " + pamFail, code: 10,
		},
		{
			name: "user two lines", user: "mara", cmd: `printf 'marapw\nNewPass1\n' | passwd`,
			stdout: "Changing password for mara.\n",
			stderr: "Current password: New password: Retype new password: Password change has been aborted.\n" + pamFail, code: 10,
		},
		{
			name: "user short", user: "mara", cmd: `printf 'marapw\nab\nab\nab\nab\nab\nab\n' | passwd`,
			stdout: "Changing password for mara.\n",
			stderr: "Current password: " + strings.Repeat("New password: Retype new password: You must choose a longer password.\n", 3) + pamFail, code: 10,
		},
		{
			name: "other user", user: "mara", cmd: "passwd root",
			stderr: "passwd: You may not view or modify password information for root.\n", code: 1,
		},
		{name: "unknown user", user: "root", cmd: "passwd admin", stderr: "passwd: user 'admin' does not exist\n", code: 1},
		{
			name: "terminal", user: "root", cmd: "passwd", tty: []string{"NewPass1", "NewPass1"},
			stdout: "New password: \r\nRetype new password: \r\n", stderr: "passwd: password updated successfully\n", changed: "NewPass1",
		},
	})
	t.Run("no --stdin", func(t *testing.T) {
		runPasswdCases(t, ShadowPasswd(LinuxPAM{}, false), []pwCase{{
			name: "rejected", user: "root", cmd: `echo pw | passwd --stdin`,
			stderr: "passwd: unrecognized option '--stdin'\n" + shadowUsage + "\n", code: 6,
		}})
	})
}

func TestShadowPasswdFedora(t *testing.T) {
	fedora := ShadowPasswd(LinuxPAM{Quality: PWQuality}, true)
	runPasswdCases(t, fedora, []pwCase{
		{
			name: "root weak is warned", user: "root", cmd: `printf 'abc\nabc\n' | passwd`,
			stderr:  "New password: BAD PASSWORD: The password is shorter than 8 characters\nRetype new password: passwd: password updated successfully\n",
			changed: "abc",
		},
		{
			name: "root dictionary", user: "root", cmd: `printf 'Password123\nPassword123\n' | passwd`,
			stderr:  "New password: BAD PASSWORD: The password fails the dictionary check - it is based on a dictionary word\nRetype new password: passwd: password updated successfully\n",
			changed: "Password123",
		},
		{
			name: "user weak is refused", user: "mara", cmd: `printf 'marapw\nabc\nabc\n' | passwd`,
			stdout: "Changing password for mara.\n",
			stderr: "Current password: New password: BAD PASSWORD: The password is shorter than 8 characters\n" + pamFail, code: 10,
		},
		{
			name: "stdin", user: "root", cmd: `echo 'Tr1cky!Horse' | passwd --stdin`,
			stdout: "passwd: password updated successfully\n", changed: "Tr1cky!Horse",
		},
		{
			name: "stdin needs root", user: "mara", cmd: `echo 'Tr1cky!Horse' | passwd --stdin`,
			stderr: "passwd: only root can use --stdin/-s option\n" + shadowUsageText(true) + "\n", code: 6,
		},
	})
}

func TestLibuserPasswd(t *testing.T) {
	alma := LibuserPasswd(LinuxPAM{Quality: PWQuality})
	runPasswdCases(t, alma, []pwCase{
		{
			name: "stdin", user: "root", cmd: `echo 'Tr1cky!Horse' | passwd --stdin root`,
			stdout:  "Changing password for user root.\npasswd: all authentication tokens updated successfully.\n",
			changed: "Tr1cky!Horse",
		},
		{
			name: "piped", user: "root", cmd: `printf 'Tr1cky!Horse\nTr1cky!Horse\n' | passwd`,
			stdout: "Changing password for user root.\npasswd: all authentication tokens updated successfully.\n",
			stderr: "New password: Retype new password: ", changed: "Tr1cky!Horse",
		},
		{
			name: "no input", user: "root", cmd: "passwd",
			stdout: "Changing password for user root.\n",
			stderr: "New password: Password change has been aborted.\npasswd: Authentication token manipulation error\n", code: 1,
		},
		{
			name: "user", user: "mara", cmd: `printf 'marapw\nTr1cky!Horse\nTr1cky!Horse\n' | passwd`,
			stdout:  "Changing password for user mara.\nChanging password for mara.\npasswd: all authentication tokens updated successfully.\n",
			stderr:  "Current password: New password: Retype new password: ",
			changed: "Tr1cky!Horse",
		},
		{name: "other user", user: "mara", cmd: "passwd root", stderr: "passwd: Only root can specify a user name.\n", code: 1},
		{name: "stdin needs root", user: "mara", cmd: "echo x | passwd --stdin", stderr: "Only root can do that.\n", code: 1},
		{name: "unknown user", user: "root", cmd: "passwd admin", stderr: "passwd: Unknown user name 'admin'.\n", code: 1},
	})
	redstar := LibuserPasswd(LinuxPAM{Quality: PAMCracklib, Retries: 3, Cracklib: true, CurrentPrompt: LegacyPAM, Aborted: "Password change aborted."})
	runPasswdCases(t, redstar, []pwCase{
		{
			name: "cracklib retries on no input", user: "root", cmd: "passwd",
			stdout: "Changing password for user root.\n",
			stderr: strings.Repeat("New password: Password change aborted.\n", 3) + "passwd: Have exhausted maximum number of retries for service\n", code: 1,
		},
		{
			name: "cracklib warns root", user: "root", cmd: `printf 'abc\nabc\n' | passwd`,
			stdout:  "Changing password for user root.\npasswd: all authentication tokens updated successfully.\n",
			stderr:  "New password: BAD PASSWORD: it is WAY too short\nRetype new password: ",
			changed: "abc",
		},
		{
			name: "legacy current prompt", user: "mara", cmd: `printf 'nope\n' | passwd`,
			stdout: "Changing password for user mara.\nChanging password for mara.\n",
			stderr: "(current) UNIX password: passwd: Authentication token manipulation error\n", code: 1,
		},
	})
}

func TestFreeBSDPasswd(t *testing.T) {
	runPasswdCases(t, FreeBSDPasswd(), []pwCase{
		{
			name: "root piped", user: "root", cmd: `printf 'NewPass1\nNewPass1\n' | passwd`,
			stdout: "New Password:Retype New Password:", stderr: "Changing local password for root\n", changed: "NewPass1",
		},
		{
			// The mismatch loop meets end of input, which reads as an empty
			// pair, and nullok lets it through.
			name: "one line", user: "root", cmd: `echo NewPass1 | passwd`,
			stdout: "New Password:Retype New Password:New Password:Retype New Password:",
			stderr: "Changing local password for root\nMismatch; try again, EOF to quit.\n",
		},
		{
			name: "user", user: "mara", cmd: `printf 'marapw\nNewPass1\nNewPass1\n' | passwd`,
			stdout: "Old Password:New Password:Retype New Password:", stderr: "Changing local password for mara\n", changed: "NewPass1",
		},
		{
			name: "user wrong old", user: "mara", cmd: `printf 'nope\nNewPass1\nNewPass1\n' | passwd`,
			stdout: "Old Password:", stderr: "Changing local password for mara\npasswd: sorry\n", code: 1,
		},
		{name: "other user", user: "mara", cmd: "passwd root", stderr: "passwd: permission denied\n", code: 1},
		{name: "unknown user", user: "root", cmd: "passwd admin", stderr: "passwd: admin: no such user\n", code: 1},
		{
			name: "bad option", user: "root", cmd: "passwd -x",
			stderr: "passwd: illegal option -- x\nusage: passwd [-ly] [-d domain] [-h host] [user]\n", code: 1,
		},
		{
			name: "terminal ignores pipe", user: "root", cmd: "echo junk | passwd", tty: []string{"NewPass1", "NewPass1"},
			stdout: "New Password:\r\nRetype New Password:\r\n", stderr: "Changing local password for root\n", changed: "NewPass1",
		},
	})
}

func TestNetBSDPasswd(t *testing.T) {
	runPasswdCases(t, NetBSDPasswd(), []pwCase{
		{
			name: "root piped", user: "root", cmd: `printf 'NewPass1\nNewPass1\n' | passwd`,
			stdout: "Changing password for root.\nNew Password:Retype New Password:", changed: "NewPass1",
		},
		{
			name: "no input", user: "root", cmd: "passwd",
			stdout: "Changing password for root.\nNew Password:Retype New Password:Password unchanged.\n",
		},
		{
			name: "short once", user: "root", cmd: `printf 'abc\nabc\nabcdefgh\nabcdefgh\n' | passwd`,
			// abcdefgh is all lower case, but the short attempt used the try.
			stdout:  "Changing password for root.\n" + strings.Repeat("New Password:Retype New Password:", 2),
			stderr:  "Please enter a longer password.\n",
			changed: "abcdefgh",
		},
		{
			name: "user names root", user: "mara", cmd: "passwd root",
			stdout: "Changing password for root.\nUnable to change auth token: permission denied\n", code: 1,
		},
	})
}

func TestOpenBSDPasswd(t *testing.T) {
	const advice = "Please use a different password. Unusual capitalization,\ncontrol characters, or digits are suggested.\n"
	runPasswdCases(t, OpenBSDPasswd(), []pwCase{
		{
			name: "root piped", user: "root", cmd: `printf 'NewPass1\nNewPass1\n' | passwd`,
			stderr:  "Changing password for root.\nNew password:Retype new password:passwd: password updated successfully\n",
			changed: "NewPass1",
		},
		{
			name: "short", user: "root", cmd: `printf 'abc\n' | passwd`,
			stderr: "Changing password for root.\nNew password:Please enter a longer password.\nNew password:Password unchanged.\n",
		},
		{
			name: "all lower case", user: "root", cmd: `printf 'abcdef\n' | passwd`,
			stderr: "Changing password for root.\nNew password:Please don't use an all-lower case password.\n" + advice + "New password:Password unchanged.\n",
		},
		{
			name: "checks give way on the fourth try", user: "root", cmd: `printf 'abc\nabc\nabc\nabc\nabc\n' | passwd`,
			stderr: "Changing password for root.\n" + strings.Repeat("New password:Please enter a longer password.\n", 3) +
				"New password:Retype new password:passwd: password updated successfully\n",
			changed: "abc",
		},
		{
			name: "user wrong old", user: "mara", cmd: `printf 'nope\n' | passwd`,
			stderr: "Changing password for mara.\nOld password:passwd: Permission denied\npasswd: /etc/master.passwd: unchanged\n", code: 1,
		},
		{name: "unknown user", user: "root", cmd: "passwd admin", stderr: "passwd: unknown user admin.\n", code: 1},
	})
}

func TestSolarisPasswd(t *testing.T) {
	var typed []string
	solaris := SolarisPasswd(func(_, pw string) { typed = append(typed, pw) })
	runPasswdCases(t, solaris, []pwCase{
		{name: "pipe never reaches it", user: "root", cmd: `printf 'NewPass1\nNewPass1\n' | passwd`, stderr: "passwd: Permission denied\n", code: 1},
		{
			name: "terminal", user: "root", cmd: "passwd", tty: []string{"NewPass1", "NewPass1"},
			stdout:  "New Password: \r\nRe-enter new Password: \r\npasswd: password successfully changed for root\n",
			stderr:  "passwd: Changing password for root\n",
			changed: "NewPass1",
		},
		{
			name: "mismatch then match", user: "root", cmd: "passwd root", tty: []string{"NewPass1", "Other1", "NewPass1", "NewPass1"},
			stdout: "New Password: \r\nRe-enter new Password: \r\n\nPlease try again\nNew Password: \r\nRe-enter new Password: \r\n" +
				"passwd: password successfully changed for root\n",
			stderr:  "passwd: They don't match.\n",
			changed: "NewPass1",
		},
		{
			name: "user weak three times", user: "mara", cmd: "passwd", tty: []string{"marapw", "abc", "abcdefg", "1234567"},
			stdout: "Enter existing login password: \r\n" + "New Password: \r\n\nPlease try again\nNew Password: \r\n\nPlease try again\nNew Password: \r\n",
			stderr: "passwd: Changing password for mara\npasswd: Password too short - must be at least 6 characters.\n" +
				"passwd: The password must contain at least 1 numeric or special character(s).\n" +
				"passwd: The password must contain at least 2 alphabetic character(s).\npasswd: Permission denied\n",
			code: 1,
		},
		{name: "unknown user", user: "root", cmd: "passwd admin", stderr: "passwd: User unknown: admin\n", code: 1},
	})
	if len(typed) == 0 {
		t.Errorf("typed passwords were not reported")
	}
}

func TestHaikuPasswd(t *testing.T) {
	runPasswdCases(t, HaikuPasswd(), []pwCase{
		{
			name: "no terminal", user: "root", cmd: `printf 'a\na\n' | passwd`,
			stderr: "Error: Failed to open tty: Device not found\n", code: 1,
		},
		{
			name: "terminal", user: "root", cmd: "passwd", tty: []string{"NewPass1", "NewPass1"},
			stdout: "new password: \r\nrepeat new password: \r\n", changed: "NewPass1",
		},
		{
			name: "mismatch", user: "root", cmd: "passwd", tty: []string{"NewPass1", "NewPass2"},
			stdout: "new password: \r\nrepeat new password: \r\n", stderr: "Error: passwords don't match\n", code: 1,
		},
	})
}

func TestAIXPasswd(t *testing.T) {
	runPasswdCases(t, AIXPasswd(), []pwCase{{
		name: "root piped", user: "root", cmd: `printf 'NewPass1\nNewPass1\n' | passwd`,
		stdout: "Changing password for \"root\"\n", stderr: "root's New password: Enter the new password again:", changed: "NewPass1",
	}})
}

func TestQuality(t *testing.T) {
	for _, tc := range []struct {
		pw, pwq, crack string
	}{
		{"abc", "The password is shorter than 8 characters", "it is WAY too short"},
		{"abcde", "The password is shorter than 8 characters", "it is too short"},
		{"aaaaaaaa", "The password is a palindrome", "it does not contain enough DIFFERENT characters"},
		{"12345678", "The password fails the dictionary check - it is too simplistic/systematic", "it is too simplistic/systematic"},
		{"P@ssw0rd!", "The password fails the dictionary check - it is based on a dictionary word", "it is based on a dictionary word"},
		{"xmara2024x", "The password contains the user name in some form", ""},
		{"abcxyzq", "The password is shorter than 8 characters", "is too simple"},
		{"Tr1cky!Horse", "", ""},
	} {
		if got := PWQuality(tc.pw, "mara"); got != tc.pwq {
			t.Errorf("PWQuality(%q) = %q, want %q", tc.pw, got, tc.pwq)
		}
		if got := PAMCracklib(tc.pw, "mara"); got != tc.crack {
			t.Errorf("PAMCracklib(%q) = %q, want %q", tc.pw, got, tc.crack)
		}
	}
}
