package unixcmd

import (
	"context"
	"regexp"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// getopt parses p's arguments as getopt(3) with optstring does, printing
// its diagnostics under prog. It returns the options with their arguments
// and the operands, or ok=false after a diagnostic.
func getopt(p *shell.Proc, prog, optstring, illegal string) (opts map[byte]string, operands []string, ok bool) {
	opts = map[byte]string{}
	args := p.Args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		if a == "--" {
			break
		}
		for i := 1; i < len(a); i++ {
			c := a[i]
			at := strings.IndexByte(optstring, c)
			if at < 0 || c == ':' {
				p.Errorf("%s: %s option -- %c", prog, illegal, c)
				return nil, nil, false
			}
			if at+1 >= len(optstring) || optstring[at+1] != ':' {
				opts[c] = ""
				continue
			}
			arg := a[i+1:]
			if arg == "" {
				if len(args) == 0 {
					p.Errorf("%s: option requires an argument -- %c", prog, c)
					return nil, nil, false
				}
				arg, args = args[0], args[1:]
			}
			opts[c] = arg
			break
		}
	}
	return opts, args, true
}

// FreeBSDPasswd is FreeBSD's passwd(1), which DragonFly BSD shares: PAM
// with pam_unix (nullok, no strength checks) and OpenPAM's tty
// conversation. Root accepts any matching pair, even an empty one, so a
// mismatch followed by end of input leaves an empty password.
func FreeBSDPasswd() shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		usage := func() int {
			p.Errorf("usage: passwd [-ly] [-d domain] [-h host] [user]")
			return 1
		}
		_, operands, ok := getopt(p, "passwd", "d:h:loy", "illegal")
		if !ok || len(operands) > 1 {
			return usage()
		}
		target := passwdTarget(p, operands)
		if !accountExists(p, target) {
			p.Errorf("passwd: %s: no such user", target)
			return 1
		}
		root := isRoot(p)
		if !root && target != p.Sh.FS.User {
			p.Errorf("passwd: permission denied")
			return 1
		}
		p.Errorf("Changing local password for %s", target)
		r := NewPassReader(p, DevTTYStdout)
		if !root {
			if old, _ := r.Read("Old Password:"); old == "" { //nolint:errcheck // DevTTYStdout never fails
				p.Errorf("passwd: sorry")
				return 1
			}
		}
		for {
			pw, _ := r.Read("New Password:")           //nolint:errcheck // as above
			again, _ := r.Read("Retype New Password:") //nolint:errcheck // as above
			if pw == again {
				p.Sh.FS.NotifyPasswordChange(target, pw)
				return 0
			}
			p.Errorf("Mismatch; try again, EOF to quit.")
		}
	}
}

// NetBSDPasswd is NetBSD's passwd(1) in its default PAM personality, with
// NetBSD's pam_unix: messages on stdout, failures as "Unable to change auth
// token", and an empty new password leaving the old one in place.
func NetBSDPasswd() shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		_, operands, ok := getopt(p, "passwd", "d:l", "illegal")
		if !ok || len(operands) > 1 {
			p.Errorf("usage: passwd [user]")
			p.Errorf("       passwd [-d files | -l] [user]")
			return 1
		}
		target := passwdTarget(p, operands)
		p.Printf("Changing password for %s.\n", target)
		fail := func(reason string) int {
			p.Printf("Unable to change auth token: %s\n", reason)
			return 1
		}
		if !accountExists(p, target) {
			return fail("failed to recover old authentication token")
		}
		root := isRoot(p)
		r := NewPassReader(p, DevTTYStdout)
		if !root {
			if target == "root" {
				return fail("permission denied")
			}
			// Another account's current password cannot be known here.
			if old, _ := r.Read("Old Password:"); old == "" || target != p.Sh.FS.User { //nolint:errcheck // never fails
				return fail("permission denied")
			}
		}
		tries := 0
		for {
			pw, _ := r.Read("New Password:")           //nolint:errcheck // as above
			again, _ := r.Read("Retype New Password:") //nolint:errcheck // as above
			switch {
			case pw != again:
				p.Errorf("Mismatch; try again, EOF to quit.")
				continue
			case pw == "":
				p.Printf("Password unchanged.\n")
				return 0
			case len(pw) <= 5 && tries < 1:
				tries++
				p.Errorf("Please enter a longer password.")
				continue
			case strings.TrimFunc(pw, isLower) == "" && tries < 1:
				tries++
				p.Errorf("Please don't use an all-lower case password.\nUnusual capitalization, control characters or digits are suggested.")
				continue
			}
			p.Sh.FS.NotifyPasswordChange(target, pw)
			return 0
		}
	}
}

// openBSDWeak is pwd_check's built-in pattern table.
var openBSDWeak = []struct {
	re  *regexp.Regexp
	msg string
}{
	{regexp.MustCompile(`^[0-9]*$`), "Please don't use all-digit passwords."},
	{regexp.MustCompile(`^[a-z]{1,9}$`), "Please don't use an all-lower case password."},
	{regexp.MustCompile(`(?i)^[a-z]{1,6}[0-9]+$`), "Please use a more complicated password."},
	{regexp.MustCompile(`(?i)^([a-z][0-9]){1,4}$`), "Please use a more complicated password."},
	{regexp.MustCompile(`(?i)^([0-9][a-z]){1,4}$`), "Please use a more complicated password."},
}

// OpenBSDPasswd is OpenBSD's local_passwd: readpassphrase(3), pwd_check's
// default rules for everyone including root, and passwordtries=3, after
// which the checks give way.
func OpenBSDPasswd() shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		_, operands, ok := getopt(p, "passwd", "", "unknown")
		if !ok || len(operands) > 1 {
			p.Errorf("usage: passwd [user]")
			return 1
		}
		target := passwdTarget(p, operands)
		if !accountExists(p, target) {
			p.Errorf("passwd: unknown user %s.", target)
			return 1
		}
		root := isRoot(p)
		if !root && target != p.Sh.FS.User {
			p.Errorf("passwd: login/uid mismatch, username argument required.")
			return 1
		}
		p.Errorf("Changing password for %s.", target)
		r := NewPassReader(p, DevTTY)
		if !root {
			if old, _ := r.Read("Old password:"); old == "" { //nolint:errcheck // DevTTY never fails
				p.Errorf("Password unchanged.")
				return 0
			}
		}
		for tries := -1; ; {
			pw, _ := r.Read("New password:") //nolint:errcheck // as above
			if pw == "" {
				p.Errorf("Password unchanged.")
				return 0
			}
			if pw == "s/key" {
				p.Errorf("That password collides with a system feature. Choose another.")
				continue
			}
			if tries++; tries < 3 && !openBSDCheck(p, pw) {
				continue
			}
			if again, _ := r.Read("Retype new password:"); again == pw { //nolint:errcheck // as above
				p.Sh.FS.NotifyPasswordChange(target, pw)
				p.Errorf("passwd: password updated successfully")
				return 0
			}
			p.Errorf("Mismatch; try again, EOF to quit.")
		}
	}
}

func openBSDCheck(p *shell.Proc, pw string) bool {
	if len(pw) < 6 {
		p.Errorf("Please enter a longer password.")
		return false
	}
	for _, w := range openBSDWeak {
		if w.re.MatchString(pw) {
			p.Errorf("%s", w.msg)
			p.Errorf("Please use a different password. Unusual capitalization,")
			p.Errorf("control characters, or digits are suggested.")
			return false
		}
	}
	return true
}

// BSD43Passwd is 4.3BSD's passwd(1), which Ultrix and NeXTSTEP carry:
// getpass(3), two chances to improve a weak password, and no second chance
// at a mismatch.
func BSD43Passwd() shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		opts, operands := splitOperands(p.Args[1:])
		for _, o := range opts {
			if o != "-f" && o != "-s" {
				p.Errorf("Usage: passwd [-f] [-s] [user]")
				return 1
			}
		}
		target := passwdTarget(p, operands)
		if !accountExists(p, target) {
			p.Errorf("passwd: %s: unknown user.", target)
			return 1
		}
		root := isRoot(p)
		if !root && target != p.Sh.FS.User {
			p.Printf("Permission denied.\n")
			return 1
		}
		p.Printf("Changing password for %s.\n", target)
		r := NewPassReader(p, DevTTY)
		if !root {
			if old, _ := r.Read("Old password:"); old == "" { //nolint:errcheck // DevTTY never fails
				p.Printf("Sorry.\n")
				return 1
			}
		}
		for insist := 0; ; insist++ {
			pw, _ := r.Read("New password:") //nolint:errcheck // as above
			if pw == "" {
				p.Printf("Password unchanged.\n")
				return 1
			}
			if why := bsd43Weak(pw); why != "" && insist < 2 {
				p.Printf("Please use %s.\n", why)
				continue
			}
			if again, _ := r.Read("Retype new password:"); again != pw { //nolint:errcheck // as above
				p.Printf("Mismatch - password unchanged.\n")
				return 1
			}
			p.Sh.FS.NotifyPasswordChange(target, pw)
			return 0
		}
	}
}

// bsd43Weak applies 4.3BSD's composition rule: four characters with three
// classes, five with two, or six with one.
func bsd43Weak(pw string) string {
	var flags int
	for _, c := range pw {
		switch {
		case isLower(c):
			flags |= 2
		case isUpper(c):
			flags |= 4
		case isDigit(c):
			flags |= 1
		default:
			flags |= 8
		}
	}
	n := len(pw)
	switch {
	case flags >= 7 && n >= 4,
		(flags == 2 || flags == 4) && n >= 6,
		(flags == 3 || flags == 5 || flags == 6) && n >= 5:
		return ""
	case flags == 1:
		return "at least one non-numeric character"
	}
	return "a longer password"
}

// RhapsodyPasswd is the NetInfo passwd(1) of Apple's Rhapsody, the
// getpasswd() that macOS still keeps for its file backend.
func RhapsodyPasswd() shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		_, operands := splitOperands(p.Args[1:])
		target := passwdTarget(p, operands)
		if !accountExists(p, target) {
			p.Errorf("passwd: Unknown user name '%s'.", target)
			return 1
		}
		root := isRoot(p)
		if !root && target != p.Sh.FS.User {
			p.Errorf("passwd: you may only change your own password")
			return 1
		}
		p.Printf("Changing password for %s.\n", target)
		r := NewPassReader(p, DevTTY)
		if !root {
			if old, _ := r.Read("Old password:"); old == "" { //nolint:errcheck // DevTTY never fails
				p.Errorf("Sorry")
				return 1
			}
		}
		for tries := 1; ; tries++ {
			pw, _ := r.Read("New password:") //nolint:errcheck // as above
			if pw == "" {
				p.Printf("Password unchanged.\n")
				return 0
			}
			// An insistent root wins on the third try, anyone on the fifth.
			if len(pw) < 5 && !(root && tries > 2) && tries <= 4 {
				p.Printf("Password must be at least 5 characters long.\n")
				continue
			}
			if again, _ := r.Read("Retype new password:"); again == pw { //nolint:errcheck // as above
				p.Sh.FS.NotifyPasswordChange(target, pw)
				return 0
			}
			p.Printf("Mismatch; try again, EOF to quit.\n")
		}
	}
}

const macUsage = `usage: passwd [-i infosystem] -l location]] [-u authname] [name]
  infosystem:
    file
    NIS
    OpenDirectory
    PAM
  location (for infosystem):
    file           location is path to file (default is /etc/master.passwd)
    NIS            location is NIS domain name
    OpenDirectory  location is directory node name
    PAM            location is not used`

// macKeychainWarning is printed to stdout after any successful change.
const macKeychainWarning = `
################################### WARNING ###################################
# This tool does not update the login keychain password.                      #
# To update it, run ` + "`security set-keychain-password`" + ` as the user in question, #
# or as root providing a path to such user's login keychain.                  #
###############################################################################

`

// MacOSPasswd simulates passwd(1) from Apple's system_cmds. Ordinary users
// go through PAM (pam_passwd.c with pam_opendirectory and Apple's OpenPAM,
// whose tty conversation needs stdin to be the terminal); root goes to
// OpenDirectory (od_passwd.c, getpass prompts), which still asks for the
// old password of secureTokenUser's record. main() ignores the backend's
// result, so every failure past option parsing exits 0.
func MacOSPasswd(secureTokenUser string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		usage := func() int {
			p.Errorf("%s", macUsage)
			return 1
		}
		// getopt reports under argv[0] as typed; the rest says "passwd".
		opts, operands, ok := getopt(p, p.Args[0], "i:l:u:", "illegal")
		if !ok {
			return usage()
		}
		pam := !isRoot(p)
		if is, set := opts['i']; set {
			// file and NIS fall back to the OpenDirectory flow: both use the
			// same getpass prompts and messages.
			switch strings.ToLower(is) {
			case "pam":
				pam = true
			case "file", "nis", "yp", "opendirectory":
				pam = false
			default:
				p.Errorf("passwd: Unknown info system '%s'.", is)
				return usage()
			}
		}
		_, locn := opts['l']
		if len(operands) > 1 || (pam && locn) {
			return usage()
		}
		target := passwdTarget(p, operands)
		if pam {
			return macPAM(p, target)
		}
		return macOD(p, target, opts['u'], target == secureTokenUser)
	}
}

// macPAM follows pam_passwd.c. pam_acct_mgmt rejects unknown users before
// anything is printed, and piped passwords never get in.
func macPAM(p *shell.Proc, target string) int {
	if !accountExists(p, target) {
		p.Errorf("passwd: unknown user")
		return 0
	}
	p.Printf("Changing password for %s.\n", target)
	r := NewPassReader(p, StdinTTY)
	if _, ok := r.Read("Old Password:"); !ok {
		p.Errorf("passwd: conversation failure")
		return 0
	}
	pw, ok := r.Read("New Password:")
	if !ok {
		p.Errorf("passwd: conversation failure")
		return 0
	}
	again, ok := r.Read("Retype New Password:")
	if !ok {
		p.Errorf("passwd: conversation failure")
		return 0
	}
	if pw != again {
		p.Errorf("passwd: try again")
		return 0
	}
	// OpenDirectory rejects an empty password on quality grounds. Another
	// user's old password cannot be known here, and root is disabled on a
	// stock Mac, so changing anyone else's password fails as a wrong old
	// password would: kODErrorCredentialsInvalid maps to PAM_AUTHTOK_ERR.
	if pw == "" || target != p.Sh.FS.User {
		p.Errorf("passwd: authentication token failure")
		return 0
	}
	p.Sh.FS.NotifyPasswordChange(target, pw)
	p.Printf("%s", macKeychainWarning)
	return 0
}

// macOD follows od_passwd.c as run by root.
func macOD(p *shell.Proc, target, authname string, secureToken bool) int {
	if !accountExists(p, target) {
		p.Errorf("passwd: Unknown user name '%s'.", target)
		return 0
	}
	r := NewPassReader(p, DevTTY)
	p.Printf("Changing password for %s.\n", target)
	if secureToken {
		prompt := "Old password:"
		if authname != "" && authname != target {
			prompt = "Password for " + authname + ":"
		}
		r.Read(prompt) //nolint:errcheck,gosec // DevTTY never fails; the answer cannot be checked
	}
	for {
		pw, _ := r.Read("New password:") //nolint:errcheck // as above
		if pw == "" {
			p.Printf("Password unchanged.\n")
			return 0
		}
		if again, _ := r.Read("Retype new password:"); again == pw { //nolint:errcheck // as above
			p.Sh.FS.NotifyPasswordChange(target, pw)
			p.Printf("%s", macKeychainWarning)
			return 0
		}
		p.Printf("Mismatch; try again, EOF to quit.\n")
	}
}
