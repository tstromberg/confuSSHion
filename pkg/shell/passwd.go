package shell

import (
	"fmt"
	"io"
	"strings"
)

// RunPasswd simulates passwd(1) across interactive TTY sessions and piped/heredoc
// invocations (e.g. `printf "pw\npw\n" | passwd`, `echo pw | passwd --stdin root`),
// notifying the VFS overlay when a valid new password is set so subsequent SSH
// logins for that user enforce the new password.
func RunPasswd(proc *Proc, successFmt string) int {
	target := proc.Sh.FS.User
	readSingleStdin := false
	for _, arg := range proc.Args[1:] {
		switch {
		case arg == "--stdin":
			readSingleStdin = true
		case strings.HasPrefix(arg, "-"):
			// Ignore other flags (-l, -u, -d, -e, etc.) for target selection.
		default:
			if target == proc.Sh.FS.User {
				target = arg
			}
		}
	}
	if target == "" {
		target = "root"
	}
	if target != proc.Sh.FS.User && proc.Sh.FS.User != "root" {
		proc.Errorf("passwd: You may not view or modify password information for %s.", target)
		return 1
	}

	var newPass string
	switch {
	case proc.Sh.TTY != nil && proc.Stdin == proc.Sh.Stdin && !readSingleStdin:
		if proc.Sh.FS.User != "root" {
			if _, err := proc.Sh.TTY.ReadPassword("Current password: "); err != nil {
				return 1
			}
		}
		pw1, err := proc.Sh.TTY.ReadPassword("New password: ")
		if err != nil {
			return 1
		}
		pw2, err := proc.Sh.TTY.ReadPassword("Retype new password: ")
		if err != nil {
			return 1
		}
		if pw1 == "" || pw1 != pw2 {
			proc.Errorf("Sorry, passwords do not match.")
			return 1
		}
		newPass = pw1
	case proc.Stdin != nil:
		raw, err := io.ReadAll(io.LimitReader(proc.Stdin, 4<<10))
		if err != nil {
			proc.Errorf("passwd: password for %s is unchanged", target)
			return 1
		}
		var lines []string
		for line := range strings.SplitSeq(string(raw), "\n") {
			line = strings.TrimSuffix(line, "\r")
			if line != "" {
				lines = append(lines, line)
			}
		}
		switch {
		case readSingleStdin && len(lines) >= 1:
			newPass = lines[0]
		case len(lines) >= 2 && lines[len(lines)-1] == lines[len(lines)-2]:
			// Matches both root (`new\nnew`) and non-root (`old\nnew\nnew`).
			newPass = lines[len(lines)-1]
		default:
			proc.Errorf("passwd: password for %s is unchanged", target)
			return 1
		}
	default:
		proc.Errorf("passwd: password for %s is unchanged", target)
		return 1
	}

	proc.Sh.FS.NotifyPasswordChange(target, newPass)
	if successFmt != "" {
		if strings.Contains(successFmt, "%s") {
			proc.Errorf("%s", fmt.Sprintf(successFmt, target))
		} else {
			proc.Errorf("%s", successFmt)
		}
	}
	return 0
}

// RunShadowPasswd simulates Debian/Ubuntu shadow-utils passwd(1) (as shipped on
// Ubuntu 24.04 LTS): non-root invocations print "Changing password for <user>."
// to stdout (which a trailing `|bash` will attempt to execute), prompts and
// status lines go to stderr, non-root piped input requires current+new+retype
// passwords, and PAM/abort failures return exit code 10 with
// "passwd: Authentication token manipulation error" and "passwd: password unchanged".
func RunShadowPasswd(proc *Proc) int {
	target := proc.Sh.FS.User
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if target == proc.Sh.FS.User {
			target = arg
		}
	}
	if target == "" {
		target = "root"
	}
	isNonRoot := proc.Sh.FS.User != "root"
	if target != proc.Sh.FS.User && isNonRoot {
		proc.Errorf("passwd: You may not view or modify password information for %s.", target)
		return 1
	}

	if isNonRoot {
		proc.Printf("Changing password for %s.\n", target)
	}

	if proc.Sh.TTY != nil && proc.Stdin == proc.Sh.Stdin {
		return runShadowPasswdTTY(proc, target, isNonRoot)
	}
	return runShadowPasswdPiped(proc, target, isNonRoot)
}

func runShadowPasswdTTY(proc *Proc, target string, isNonRoot bool) int {
	if isNonRoot {
		if _, err := proc.Sh.TTY.ReadPassword("Current password: "); err != nil {
			proc.Errorf("passwd: password unchanged")
			return 10
		}
	}
	pw1, err := proc.Sh.TTY.ReadPassword("New password: ")
	if err != nil {
		proc.Errorf("passwd: password unchanged")
		return 10
	}
	pw2, err := proc.Sh.TTY.ReadPassword("Retype new password: ")
	if err != nil {
		proc.Errorf("passwd: password unchanged")
		return 10
	}
	if pw1 == "" || pw1 != pw2 {
		proc.Errorf("Sorry, passwords do not match.")
		proc.Errorf("passwd: password unchanged")
		return 10
	}
	proc.Sh.FS.NotifyPasswordChange(target, pw1)
	proc.Errorf("passwd: password updated successfully")
	return 0
}

func runShadowPasswdPiped(proc *Proc, target string, isNonRoot bool) int {
	if proc.Stdin == nil {
		if isNonRoot {
			printf(proc.Stderr, "Current password: ")
		} else {
			printf(proc.Stderr, "New password: Retype new password: Password change has been aborted.\n")
		}
		proc.Errorf("passwd: Authentication token manipulation error")
		proc.Errorf("passwd: password unchanged")
		return 10
	}

	raw, err := io.ReadAll(io.LimitReader(proc.Stdin, 4<<10))
	if err != nil {
		proc.Errorf("passwd: Authentication token manipulation error")
		proc.Errorf("passwd: password unchanged")
		return 10
	}
	var lines []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line != "" {
			lines = append(lines, line)
		}
	}

	if isNonRoot {
		switch {
		case len(lines) < 2:
			printf(proc.Stderr, "Current password: ")
			proc.Errorf("passwd: Authentication token manipulation error")
			proc.Errorf("passwd: password unchanged")
			return 10
		case len(lines) == 2:
			printf(proc.Stderr, "Current password: New password: Retype new password: ")
			proc.Errorf("Password change has been aborted.")
			proc.Errorf("passwd: Authentication token manipulation error")
			proc.Errorf("passwd: password unchanged")
			return 10
		case lines[1] != lines[2]:
			printf(proc.Stderr, "Current password: New password: Retype new password: ")
			proc.Errorf("Sorry, passwords do not match.")
			proc.Errorf("passwd: Authentication token manipulation error")
			proc.Errorf("passwd: password unchanged")
			return 10
		default:
			proc.Sh.FS.NotifyPasswordChange(target, lines[1])
			printf(proc.Stderr, "Current password: New password: Retype new password: ")
			proc.Errorf("passwd: password updated successfully")
			return 0
		}
	}

	switch {
	case len(lines) >= 2 && lines[len(lines)-1] == lines[len(lines)-2]:
		proc.Sh.FS.NotifyPasswordChange(target, lines[len(lines)-1])
		printf(proc.Stderr, "New password: Retype new password: ")
		proc.Errorf("passwd: password updated successfully")
		return 0
	case len(lines) >= 2:
		printf(proc.Stderr, "New password: Retype new password: ")
		proc.Errorf("Sorry, passwords do not match.")
		proc.Errorf("passwd: Authentication token manipulation error")
		proc.Errorf("passwd: password unchanged")
		return 10
	default:
		printf(proc.Stderr, "New password: Retype new password: ")
		proc.Errorf("Password change has been aborted.")
		proc.Errorf("passwd: Authentication token manipulation error")
		proc.Errorf("passwd: password unchanged")
		return 10
	}
}
