package workstation

import (
	"bufio"
	"context"
	"io"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

func (e *Env) passwd(_ context.Context, p *shell.Proc) int {
	if e.Profile.Name == "macos" {
		return e.macPasswd(p)
	}
	target := p.Sh.FS.User
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			target = arg
			break
		}
	}
	if target != "" && target != p.Sh.FS.User && p.Sh.FS.User == "root" {
		if _, ok := shell.ResolveIDFromFS(p.Sh.FS, target); !ok {
			if e.Profile.Name == "irix" {
				p.Errorf("passwd: User %s does not exist.", target)
			} else {
				p.Errorf("passwd: unknown user %s", target)
			}
			return 1
		}
	}
	return shell.RunPasswd(p, "")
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
    PAM            location is not used
`

// macKeychainWarning is printed to stdout after any successful change.
const macKeychainWarning = `
################################### WARNING ###################################
# This tool does not update the login keychain password.                      #
# To update it, run ` + "`security set-keychain-password`" + ` as the user in question, #
# or as root providing a path to such user's login keychain.                  #
###############################################################################

`

// macPasswd simulates passwd(1) from Apple's system_cmds. Ordinary users go
// through PAM (pam_passwd.c with pam_opendirectory and OpenPAM's tty
// conversation); root goes straight to OpenDirectory (od_passwd.c, getpass
// prompts). main() ignores the backend's result, so every failure past
// option parsing still exits 0.
func (e *Env) macPasswd(p *shell.Proc) int {
	usage := func() int {
		p.Errorf("%s", strings.TrimSuffix(macUsage, "\n"))
		return 1
	}
	pam := p.Sh.FS.User != "root"
	var locn bool
	var authname string
	args := p.Args[1:]
	// getopt("i:l:u:"): every option takes an argument, so only a[1] is a flag.
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		a := args[0]
		args = args[1:]
		if a == "--" {
			break
		}
		c, optarg := a[1], a[2:]
		if !strings.ContainsRune("ilu", rune(c)) {
			p.Errorf("%s: illegal option -- %c", p.Args[0], c)
			return usage()
		}
		if optarg == "" {
			if len(args) == 0 {
				p.Errorf("%s: option requires an argument -- %c", p.Args[0], c)
				return usage()
			}
			optarg, args = args[0], args[1:]
		}
		switch c {
		case 'i':
			// file and NIS fall back to the OpenDirectory flow: both use the
			// same getpass prompts and messages.
			switch strings.ToLower(optarg) {
			case "pam":
				pam = true
			case "file", "nis", "yp", "opendirectory":
				pam = false
			default:
				p.Errorf("passwd: Unknown info system '%s'.", optarg)
				return usage()
			}
		case 'l':
			locn = true
		default: // 'u'
			authname = optarg
		}
	}
	if len(args) > 1 || (pam && locn) {
		return usage()
	}
	target := p.Sh.FS.User
	if len(args) == 1 {
		target = args[0]
	}
	_, known := shell.ResolveIDFromFS(p.Sh.FS, target)
	if pam {
		return macPAMPasswd(p, target, known)
	}
	return e.macODPasswd(p, target, authname, known)
}

// macPAMPasswd follows pam_passwd.c. pam_acct_mgmt rejects unknown users
// before anything is printed, and OpenPAM's openpam_ttyconv fails unless
// standard input is the terminal, so piped passwords never get in.
func macPAMPasswd(p *shell.Proc, target string, known bool) int {
	if !known {
		p.Errorf("passwd: unknown user")
		return 0
	}
	p.Printf("Changing password for %s.\n", target)
	if p.Sh.TTY == nil || p.Stdin != p.Sh.Stdin {
		p.Errorf("passwd: conversation failure")
		return 0
	}
	tty := p.Sh.TTY
	if _, err := tty.ReadPassword("Old Password:"); err != nil {
		p.Errorf("passwd: conversation failure")
		return 0
	}
	pw1, err := tty.ReadPassword("New Password:")
	if err != nil {
		p.Errorf("passwd: conversation failure")
		return 0
	}
	pw2, err := tty.ReadPassword("Retype New Password:")
	if err != nil {
		p.Errorf("passwd: conversation failure")
		return 0
	}
	if pw1 != pw2 {
		p.Errorf("passwd: try again")
		return 0
	}
	// OpenDirectory rejects an empty password on quality grounds. Another
	// user's old password cannot be known here, and root is disabled on a
	// stock Mac, so changing anyone else's password fails as a wrong old
	// password would: kODErrorCredentialsInvalid maps to PAM_AUTHTOK_ERR.
	if pw1 == "" || target != p.Sh.FS.User {
		p.Errorf("passwd: authentication token failure")
		return 0
	}
	p.Sh.FS.NotifyPasswordChange(target, pw1)
	p.Printf("%s", macKeychainWarning)
	return 0
}

// macODPasswd follows od_passwd.c as run by root. getpass(3) reads from
// /dev/tty whenever there is one, ignoring a redirected standard input; with
// no terminal it prompts on stderr and reads stdin without echoing a newline.
func (e *Env) macODPasswd(p *shell.Proc, target, authname string, known bool) int {
	if !known {
		p.Errorf("passwd: Unknown user name '%s'.", target)
		return 0
	}
	var in *bufio.Reader
	if p.Sh.TTY == nil && p.Stdin != nil {
		in = bufio.NewReader(io.LimitReader(p.Stdin, 4<<10))
	}
	getpass := func(prompt string) string {
		if p.Sh.TTY != nil {
			s, _ := p.Sh.TTY.ReadPassword(prompt) //nolint:errcheck // getpass returns "" on a closed terminal
			return s
		}
		io.WriteString(p.Stderr, prompt) //nolint:errcheck,gosec // a lost prompt changes nothing
		if in == nil {
			return ""
		}
		s, _ := in.ReadString('\n') //nolint:errcheck // EOF reads as an empty password
		return strings.TrimRight(s, "\r\n")
	}

	p.Printf("Changing password for %s.\n", target)
	// Root still authenticates for a record holding a SecureToken, which
	// the Mac's first administrator account always has.
	if target == e.Profile.User {
		prompt := "Old password:"
		if authname != "" && authname != target {
			prompt = "Password for " + authname + ":"
		}
		getpass(prompt)
	}
	for {
		pw1 := getpass("New password:")
		if pw1 == "" {
			p.Printf("Password unchanged.\n")
			return 0
		}
		if pw1 == getpass("Retype new password:") {
			p.Sh.FS.NotifyPasswordChange(target, pw1)
			p.Printf("%s", macKeychainWarning)
			return 0
		}
		p.Printf("Mismatch; try again, EOF to quit.\n")
	}
}
