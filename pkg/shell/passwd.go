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
