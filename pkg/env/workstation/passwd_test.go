package workstation_test

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/macos"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// answerTTY replays typed passwords and records the prompts, writing them
// to out as golang.org/x/term does: the prompt, then CRLF after Enter.
type answerTTY struct {
	out     *bytes.Buffer
	answers []string
}

func (a *answerTTY) ReadLine() (string, error) { return "", io.EOF }
func (a *answerTTY) SetPrompt(string)          {}
func (a *answerTTY) ReadPassword(prompt string) (string, error) {
	a.out.WriteString(prompt)
	if len(a.answers) == 0 {
		return "", io.EOF
	}
	s := a.answers[0]
	a.answers = a.answers[1:]
	a.out.WriteString("\r\n")
	return s, nil
}

const keychainWarning = `
################################### WARNING ###################################
# This tool does not update the login keychain password.                      #
# To update it, run ` + "`security set-keychain-password`" + ` as the user in question, #
# or as root providing a path to such user's login keychain.                  #
###############################################################################

`

// TestMacOSPasswd checks passwd(1) against Apple's system_cmds sources
// (passwd.c, pam_passwd.c, od_passwd.c), pam_opendirectory, and runs of
// /usr/bin/passwd on macOS: PAM for users, OpenDirectory for root.
func TestMacOSPasswd(t *testing.T) {
	m, err := macos.New(nil, macos.Config{})
	if err != nil {
		t.Fatal(err)
	}
	e := m.Env
	user := e.Profile.User

	tests := []struct {
		name      string
		user, cmd string
		stdin     string
		tty       []string // nil: no terminal
		wantOut   string
		wantCode  int
		wantPass  string // password handed to the overlay; "" for none
		wantWhose string
	}{
		{
			name: "bad option", user: user, cmd: "passwd -x",
			wantOut: "passwd: illegal option -- x\nusage: passwd [-i infosystem] -l location]] [-u authname] [name]\n", wantCode: 1,
		},
		{
			name: "bad infosystem", user: user, cmd: "passwd -i ldap",
			wantOut: "passwd: Unknown info system 'ldap'.\nusage:", wantCode: 1,
		},
		{name: "PAM rejects location", user: user, cmd: "passwd -l /Local/Default", wantOut: "usage:", wantCode: 1},
		{name: "two names", user: "root", cmd: "passwd a b", wantOut: "usage:", wantCode: 1},
		{name: "PAM unknown user", user: user, cmd: "passwd admin", wantOut: "passwd: unknown user\n"},
		{
			name: "PAM ignores piped input", user: user, cmd: "printf 'a\\nB1\\nB1\\n' | passwd",
			wantOut: "Changing password for " + user + ".\npasswd: conversation failure\n",
		},
		{
			name: "PAM no terminal", user: user, cmd: "passwd root",
			wantOut: "Changing password for root.\npasswd: conversation failure\n",
		},
		{
			name: "PAM self", user: user, cmd: "passwd", tty: []string{"old", "Secret9", "Secret9"},
			wantOut:  "Changing password for " + user + ".\nOld Password:\r\nNew Password:\r\nRetype New Password:\r\n" + keychainWarning,
			wantPass: "Secret9", wantWhose: user,
		},
		{
			name: "PAM mismatch", user: user, cmd: "passwd", tty: []string{"old", "Secret9", "Secret8"},
			wantOut: "Changing password for " + user + ".\nOld Password:\r\nNew Password:\r\nRetype New Password:\r\npasswd: try again\n",
		},
		{
			name: "PAM other user", user: user, cmd: "passwd root", tty: []string{"guess", "Secret9", "Secret9"},
			wantOut: "Changing password for root.\nOld Password:\r\nNew Password:\r\nRetype New Password:\r\npasswd: authentication token failure\n",
		},
		{
			name: "PAM hangup", user: user, cmd: "passwd", tty: []string{},
			wantOut: "Changing password for " + user + ".\nOld Password:passwd: conversation failure\n",
		},
		{name: "OD unknown user", user: "root", cmd: "passwd admin", wantOut: "passwd: Unknown user name 'admin'.\n"},
		{
			name: "OD empty stdin", user: "root", cmd: "passwd",
			wantOut: "Changing password for root.\nNew password:Password unchanged.\n",
		},
		{
			name: "OD piped", user: "root", cmd: "printf 'NewPass99\\nNewPass99\\n' | passwd",
			wantOut:  "Changing password for root.\nNew password:Retype new password:" + keychainWarning,
			wantPass: "NewPass99", wantWhose: "root",
		},
		{
			name: "OD piped mismatch", user: "root", cmd: "printf 'A1\\nB2\\n' | passwd",
			wantOut: "Changing password for root.\nNew password:Retype new password:Mismatch; try again, EOF to quit.\nNew password:Password unchanged.\n",
		},
		{
			name: "OD SecureToken user", user: "root", cmd: "printf 'old\\nUserPass42\\nUserPass42\\n' | passwd " + user,
			wantOut:  "Changing password for " + user + ".\nOld password:New password:Retype new password:" + keychainWarning,
			wantPass: "UserPass42", wantWhose: user,
		},
		{
			name: "OD terminal ignores pipe", user: "root", cmd: "echo junk | passwd", tty: []string{"Root4", "Root4"},
			wantOut:  "Changing password for root.\nNew password:\r\nRetype new password:\r\n" + keychainWarning,
			wantPass: "Root4", wantWhose: "root",
		},
		{
			name: "forced PAM as root", user: "root", cmd: "passwd -i PAM",
			wantOut: "Changing password for root.\npasswd: conversation failure\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, _ := e.LookupPersonaUser(tt.user)
			var whose, pass string
			over := vfs.NewOverlay(nil)
			over.SetOnPasswordChange(func(u, p string) { whose, pass = u, p })
			fsys := &vfs.FS{Base: e.Base, Over: over, User: tt.user, Group: u.Group}
			initEnv := e.InitialEnv(tt.user)
			sh := shell.New(fsys, 1200, u.Home, initEnv)
			sh.Cmds = m.Commands()
			sh.SetBash(e.Bash(), initEnv["SHELL"])
			var out bytes.Buffer
			sh.Stdin = strings.NewReader(tt.stdin)
			sh.Stdout, sh.Stderr = &out, &out
			var code int
			if tt.tty == nil {
				code = sh.RunCommand(t.Context(), tt.cmd)
			} else {
				// RunCommand drops the terminal, as `ssh host cmd` has none.
				sh.TTY = &answerTTY{out: &out, answers: tt.tty}
				sh.Run(t.Context(), tt.cmd)
				code = sh.Status
			}
			got := out.String()
			if code != tt.wantCode {
				t.Errorf("%s: code=%d, want %d (out=%q)", tt.cmd, code, tt.wantCode, got)
			}
			if tt.wantCode != 0 && !strings.Contains(got, tt.wantOut) || tt.wantCode == 0 && got != tt.wantOut {
				t.Errorf("%s:\n got %q\nwant %q", tt.cmd, got, tt.wantOut)
			}
			if whose != tt.wantWhose || pass != tt.wantPass {
				t.Errorf("%s: password change=(%q, %q), want (%q, %q)", tt.cmd, whose, pass, tt.wantWhose, tt.wantPass)
			}
		})
	}
}
