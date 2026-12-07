package unixcmd

import (
	"cmp"
	"context"
	"slices"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Linux-PAM's pam_strerror texts.
const (
	pamAuthtokErr = "Authentication token manipulation error"
	pamMaxTries   = "Have exhausted maximum number of retries for service"
)

// LinuxPAM describes the "password" stack passwd(1) runs on Linux.
type LinuxPAM struct {
	// Quality is the strength module before pam_unix (pam_pwquality or
	// pam_cracklib); nil means pam_unix alone, as Debian ships it.
	Quality Quality
	// CurrentPrompt is pam_unix's prompt for the caller's password:
	// "(current) UNIX password: " before Linux-PAM 1.4, and by default
	// "Current password: ".
	CurrentPrompt string
	// Aborted is libpam's message when input runs out; Linux-PAM 1.1.1
	// says "Password change aborted.", and by default it is "Password
	// change has been aborted.".
	Aborted string
	// Retries is the quality module's retry= (both modules default to 1).
	Retries int
	// Cracklib is pam_cracklib, which asks again rather than giving up
	// when reading the new password fails.
	Cracklib bool
}

// LegacyPAM is the prompt text of Linux-PAM before 1.4.
const LegacyPAM = "(current) UNIX password: "

// chauthtok runs pam_chauthtok for target and returns the new password, or
// the pam_strerror text it failed with. Prompts and module messages go
// where misc_conv puts them: PAM_TEXT_INFO on stdout, the rest on stderr.
func (s LinuxPAM) chauthtok(p *shell.Proc, r *PassReader, target string, root bool) (pass, failure string) {
	aborted := cmp.Or(s.Aborted, "Password change has been aborted.")
	current := cmp.Or(s.CurrentPrompt, "Current password: ")
	var old string
	if !root {
		// pam_unix's preliminary round.
		p.Printf("Changing password for %s.\n", target)
		var ok bool
		// pam_unix checks it at once; its failure, like any other, ends at
		// pam_deny with PAM_AUTHTOK_ERR.
		if old, ok = r.Read(current); !ok || !IsCurrentPassword(p, target, old) {
			return "", pamAuthtokErr
		}
	}
	if s.Quality == nil {
		return pamUnix(p, r, old, root, aborted)
	}
	retries := max(s.Retries, 1)
	for range retries {
		pw, ok := r.Read("New password: ")
		if !ok {
			p.Errorf("%s", aborted)
			if s.Cracklib {
				continue // pam_cracklib logs the failure and asks again
			}
			return "", pamAuthtokErr
		}
		if msg := s.Quality(pw, target); msg != "" {
			// Root is warned but not stopped, unless enforce_for_root.
			p.Errorf("BAD PASSWORD: %s", msg)
			if !root {
				continue
			}
		}
		again, ok := r.Read("Retype new password: ")
		if !ok {
			p.Errorf("%s", aborted)
			return "", pamAuthtokErr
		}
		if again != pw {
			p.Errorf("Sorry, passwords do not match.")
			continue
		}
		return pw, ""
	}
	if retries > 1 {
		return "", pamMaxTries
	}
	return "", pamAuthtokErr
}

// pamUnix is pam_unix's own update round: up to three tries at a password
// it approves, giving up at once on a mismatch (pam_get_authtok returns
// PAM_TRY_AGAIN, and Debian's pam_deny then fails the stack).
func pamUnix(p *shell.Proc, r *PassReader, old string, root bool, aborted string) (pass, failure string) {
	for range 3 {
		pw, ok := r.Read("New password: ")
		if !ok {
			p.Errorf("%s", aborted)
			return "", pamAuthtokErr
		}
		again, ok := r.Read("Retype new password: ")
		if !ok {
			p.Errorf("%s", aborted)
			return "", pamAuthtokErr
		}
		if again != pw {
			p.Errorf("Sorry, passwords do not match.")
			return "", pamAuthtokErr
		}
		switch {
		case pw == "":
			p.Errorf("No password has been supplied.")
		case !root && pw == old:
			p.Errorf("The password has not been changed.")
		case !root && len(pw) < 6:
			p.Errorf("You must choose a longer password.")
		default:
			return pw, ""
		}
	}
	return "", pamAuthtokErr
}

// shadowUsage is shadow-utils' passwd --help text, without the -s line.
const shadowUsage = `Usage: passwd [options] [LOGIN]

Options:
  -a, --all                     report password status on all accounts
  -d, --delete                  delete the password for the named account
  -e, --expire                  force expire the password for the named account
  -h, --help                    display this help message and exit
  -k, --keep-tokens             change password only if expired
  -i, --inactive INACTIVE       set password inactive after expiration
                                to INACTIVE
  -l, --lock                    lock the password of the named account
  -n, --mindays MIN_DAYS        set minimum number of days before password
                                change to MIN_DAYS
  -q, --quiet                   quiet mode
  -r, --repository REPOSITORY   change password in REPOSITORY repository
  -R, --root CHROOT_DIR         directory to chroot into
  -P, --prefix PREFIX_DIR       directory prefix
  -S, --status                  report password status on the named account
  -u, --unlock                  unlock the password of the named account
  -w, --warndays WARN_DAYS      set expiration warning days to WARN_DAYS
  -x, --maxdays MAX_DAYS        set maximum number of days before password
                                change to MAX_DAYS
`

// ShadowPasswd is shadow-utils' passwd(1) built with PAM, as Debian, Ubuntu,
// openSUSE and Fedora 42 ship it. stdin says whether this release has
// --stdin (shadow 4.14 and later). Failures exit 10, E_PAM_ERR.
func ShadowPasswd(stack LinuxPAM, stdin bool) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		usage := func(code int) int {
			p.Errorf("%s", shadowUsageText(stdin))
			return code
		}
		root := isRoot(p)
		opts, operands := splitOperands(p.Args[1:])
		var useStdin bool
		for _, o := range opts {
			switch {
			case o == "-h" || o == "--help":
				p.Printf("%s\n", shadowUsageText(stdin))
				return 0
			case stdin && (o == "-s" || o == "--stdin"):
				if !root {
					p.Errorf("passwd: only root can use --stdin/-s option")
					return usage(6)
				}
				useStdin = true
			case o == "--stdin" || o == "-s":
				if o == "-s" {
					p.Errorf("passwd: invalid option -- 's'")
				} else {
					p.Errorf("passwd: unrecognized option '--stdin'")
				}
				return usage(6)
			default:
			}
		}
		if len(operands) > 1 {
			return usage(2)
		}
		target := passwdTarget(p, operands)
		if !accountExists(p, target) {
			p.Errorf("passwd: user '%s' does not exist", target)
			return 1
		}
		if !root && target != p.Sh.FS.User {
			p.Errorf("passwd: You may not view or modify password information for %s.", target)
			return 1
		}
		if useStdin {
			// agetpass_stdin reads one line, and PAM answers every prompt
			// with it.
			r := NewPassReader(p, PAMConv)
			pw, ok := r.Read("")
			if !ok {
				return 3
			}
			if stack.Quality != nil {
				if msg := stack.Quality(pw, target); msg != "" {
					p.Errorf("BAD PASSWORD: %s", msg)
				}
			}
			p.Sh.FS.NotifyPasswordChange(target, pw)
			p.Printf("passwd: password updated successfully\n")
			return 0
		}
		pw, failure := stack.chauthtok(p, NewPassReader(p, PAMConv), target, root)
		if failure != "" {
			p.Errorf("passwd: %s", failure)
			p.Errorf("passwd: password unchanged")
			return 10
		}
		p.Sh.FS.NotifyPasswordChange(target, pw)
		p.Errorf("passwd: password updated successfully")
		return 0
	}
}

func shadowUsageText(stdin bool) string {
	if stdin {
		return shadowUsage + "  -s, --stdin                   read new token from stdin\n"
	}
	return shadowUsage
}

// LibuserPasswd is the libuser-based passwd(1) of RHEL and its relatives
// (AlmaLinux, openEuler, Red Star OS), which always offers --stdin.
func LibuserPasswd(stack LinuxPAM) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		root := isRoot(p)
		opts, operands := splitOperands(p.Args[1:])
		useStdin := slices.Contains(opts, "--stdin")
		if useStdin && !root {
			p.Errorf("Only root can do that.")
			return 1
		}
		if len(operands) > 1 {
			p.Errorf("passwd: Only one user name may be specified.")
			return 1
		}
		target := passwdTarget(p, operands)
		if !root && target != p.Sh.FS.User {
			p.Errorf("passwd: Only root can specify a user name.")
			return 1
		}
		if !accountExists(p, target) {
			p.Errorf("passwd: Unknown user name '%s'.", target)
			return 1
		}
		p.Printf("Changing password for user %s.\n", target)
		var pw, failure string
		if useStdin {
			r := NewPassReader(p, PAMConv)
			pw, _ = r.Read("") // end of input is an empty password
			if stack.Quality != nil {
				if msg := stack.Quality(pw, target); msg != "" {
					p.Errorf("BAD PASSWORD: %s", msg)
				}
			}
		} else {
			pw, failure = stack.chauthtok(p, NewPassReader(p, PAMConv), target, root)
		}
		if failure != "" {
			p.Errorf("passwd: %s", failure)
			return 1
		}
		p.Sh.FS.NotifyPasswordChange(target, pw)
		p.Printf("passwd: all authentication tokens updated successfully.\n")
		return 0
	}
}
