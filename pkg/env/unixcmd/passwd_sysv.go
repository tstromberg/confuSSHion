package unixcmd

import (
	"context"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// SolarisPasswd is Solaris 11's passwd(1): PAM with pam_passwd_auth,
// pam_authtok_get, pam_authtok_check and pam_authtok_store. Its
// getpassphrase(3C) reads only /dev/tty, so piped passwords never arrive;
// root holds solaris.passwd.nocheck and skips the strength checks; three
// failed attempts end in "Permission denied". typed, if set, sees every
// new password entered.
func SolarisPasswd(typed func(user, password string)) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		denied := func() int {
			p.Errorf("passwd: Permission denied")
			return 1
		}
		_, operands := splitOperands(p.Args[1:])
		target := passwdTarget(p, operands)
		if !accountExists(p, target) {
			p.Errorf("passwd: User unknown: %s", target)
			return 1
		}
		root := isRoot(p)
		if !root && target != p.Sh.FS.User {
			return denied()
		}
		r := NewPassReader(p, TTYOnly)
		// getlogin(3C) only names the caller on a terminal.
		if len(operands) == 0 && p.Sh.TTY != nil {
			p.Errorf("passwd: Changing password for %s", target)
		}
		if !root {
			if old, ok := r.Read("Enter existing login password: "); !ok || !IsCurrentPassword(p, target, old) {
				p.Errorf("passwd: Sorry, wrong passwd")
				return 1
			}
		}
		for attempt := 1; ; attempt++ {
			pw, ok := r.Read("New Password: ")
			if !ok {
				return denied()
			}
			if typed != nil && pw != "" {
				typed(target, pw)
			}
			var msg string
			switch {
			case pw == "":
				msg = "passwd: Sorry."
			case !root:
				msg = solarisWeak(pw, target)
			default:
			}
			if msg == "" {
				again, ok := r.Read("Re-enter new Password: ")
				switch {
				case !ok:
					return denied()
				case again == pw:
					p.Sh.FS.NotifyPasswordChange(target, pw)
					p.Printf("passwd: password successfully changed for %s\n", target)
					return 0
				}
				msg = "passwd: They don't match."
			}
			p.Errorf("%s", msg)
			if attempt == 3 {
				return denied()
			}
			p.Printf("\nPlease try again\n")
		}
	}
}

// solarisWeak applies /etc/default/passwd's shipped policy: PASSLENGTH=6,
// NAMECHECK=YES, MINALPHA=2, MINNONALPHA=1.
func solarisWeak(pw, user string) string {
	var alpha, nonalpha int
	for _, c := range pw {
		if isLower(c) || isUpper(c) {
			alpha++
		} else {
			nonalpha++
		}
	}
	switch {
	case len(pw) < 6:
		return "passwd: Password too short - must be at least 6 characters."
	case strings.Contains(strings.ToLower(pw+pw), strings.ToLower(user)) && len(user) >= 3:
		return "passwd: Password cannot be circular shift of logonid."
	case alpha < 2:
		return "passwd: The password must contain at least 2 alphabetic character(s)."
	case nonalpha < 1:
		return "passwd: The password must contain at least 1 numeric or special character(s)."
	}
	return ""
}

// AIXPasswd is AIX's passwd(1), with its quoted user name and
// possessive prompts.
func AIXPasswd() shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		_, operands := splitOperands(p.Args[1:])
		target := passwdTarget(p, operands)
		if !accountExists(p, target) {
			p.Errorf("3004-687 User \"%s\" does not exist.", target)
			return 1
		}
		root := isRoot(p)
		if !root && target != p.Sh.FS.User {
			p.Errorf("3004-664 You are not authorized to change \"%s's\" password.", target)
			return 1
		}
		p.Printf("Changing password for \"%s\"\n", target)
		r := NewPassReader(p, DevTTY)
		if !root {
			if old, _ := r.Read(target + "'s Old password: "); !IsCurrentPassword(p, target, old) { // DevTTY never fails
				p.Errorf("3004-604 Your entry does not match the old password.")
				return 1
			}
		}
		for range 3 {
			pw, _ := r.Read(target + "'s New password: ") // as above
			if pw == "" {
				p.Errorf("3004-709 Error changing password for \"%s\".", target)
				return 1
			}
			if again, _ := r.Read("Enter the new password again:"); again == pw { // as above
				p.Sh.FS.NotifyPasswordChange(target, pw)
				return 0
			}
			p.Printf("The password entry does not match, please try again.\n")
		}
		p.Errorf("3004-709 Error changing password for \"%s\".", target)
		return 1
	}
}

// SysVPasswd is the System V passwd(1) of UnixWare and IRIX. Its
// getpass(3) reads only /dev/tty, like Solaris's, which descends from it.
// unknown formats the message for an unknown account.
func SysVPasswd(unknown string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		denied := func() int {
			p.Errorf("passwd: Permission denied")
			return 1
		}
		_, operands := splitOperands(p.Args[1:])
		target := passwdTarget(p, operands)
		if !accountExists(p, target) {
			p.Errorf(unknown, target)
			return 1
		}
		root := isRoot(p)
		if !root && target != p.Sh.FS.User {
			return denied()
		}
		r := NewPassReader(p, TTYOnly)
		if !root {
			if old, ok := r.Read("Old password:"); !ok || !IsCurrentPassword(p, target, old) {
				p.Errorf("passwd: Sorry.")
				return 1
			}
		}
		for range 3 {
			pw, ok := r.Read("New password:")
			if !ok {
				return denied()
			}
			if pw == "" {
				p.Errorf("passwd: Password unchanged.")
				return 1
			}
			again, ok := r.Read("Re-enter new password:")
			if !ok {
				return denied()
			}
			if again == pw {
				p.Sh.FS.NotifyPasswordChange(target, pw)
				return 0
			}
			p.Errorf("passwd: They don't match; try again.")
		}
		p.Errorf("passwd: Too many tries; try again later.")
		return 1
	}
}

// HaikuPasswd is Haiku's passwd(1), which talks to the terminal through
// /dev/tty and nothing else, and says nothing when it succeeds.
func HaikuPasswd() shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		_, operands := splitOperands(p.Args[1:])
		target := passwdTarget(p, operands)
		root := isRoot(p)
		if !root && target != p.Sh.FS.User {
			p.Errorf("Error: Only root can change the passwd for other users.")
			return 1
		}
		if !accountExists(p, target) {
			p.Errorf("Error: No user with name \"%s\".", target)
			return 1
		}
		r := NewPassReader(p, TTYOnly)
		noTTY := func() int {
			p.Errorf("Error: Failed to open tty: Device not found")
			return 1
		}
		if !root {
			if old, ok := r.Read("old password: "); !ok {
				return noTTY()
			} else if !IsCurrentPassword(p, target, old) {
				p.Errorf("Incorrect password.")
				return 1
			}
		}
		pw, ok := r.Read("new password: ")
		if !ok {
			return noTTY()
		}
		again, ok := r.Read("repeat new password: ")
		if !ok {
			return noTTY()
		}
		if pw != again {
			p.Errorf("Error: passwords don't match")
			return 1
		}
		p.Sh.FS.NotifyPasswordChange(target, pw)
		return 0
	}
}
