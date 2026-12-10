package zos

import (
	"context"
	"maps"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// superuserID is the RACF user ID su runs a BPX.SUPERUSER holder as: UID 0
// and no password (PROTECTED), as IBM's setup instructions define it.
const superuserID = "BPXROOT"

// metaMVSUser, plus the z/OS UNIX user name, holds the MVS identity of a
// session that su switched to the superuser.
const metaMVSUser = "zos.mvsuser:"

// mvsUser returns the session's MVS identity: the RACF user that logged on,
// or that su switched to by name. su to the superuser changes only the
// UID, so the MVS identity, and with it data set access and the login
// name, stays.
func mvsUser(fsys *vfs.FS) string {
	if v, ok := fsys.Meta(metaMVSUser + fsys.User); ok && v != "" {
		return v
	}
	return strings.ToUpper(fsys.User)
}

// cmdSu is su(1) as z/OS runs it. Without a user ID it grants superuser
// authority to READ holders of FACILITY BPX.SUPERUSER, keeping the MVS
// identity; with one it needs that user's password, or READ access to the
// SURROGAT profile BPX.SRV.userid for -s, which no one here has. As on
// other systems, a caller with UID 0 needs no password.
func (e *Env) cmdSu(ctx context.Context, proc *shell.Proc) int {
	login, surrogate := false, false
	var target string
	var cmd []string
	for i, a := range proc.Args[1:] {
		switch {
		case a == "-":
			login = true
		case a == "-s":
			surrogate = true
		case strings.HasPrefix(a, "-"):
			proc.Errorf("su: Unknown option %s\nUsage: su [-] [-s] [userid [arg ...]]", a)
			return 3
		default:
			target, cmd = strings.ToUpper(a), proc.Args[i+2:]
		}
		if target != "" {
			break
		}
	}
	me := e.racfLookup(mvsUser(proc.Sh.FS))
	root := proc.Sh.FS.Superuser()
	child := *proc.Sh.FS
	mvs := ""
	if target == "" {
		if !root && !me.superusr {
			proc.Errorf("FSUM5011 su: User not authorized to obtain superuser authority")
			return 1
		}
		child.User, mvs = superuserID, me.name
	} else {
		if surrogate {
			proc.Errorf("%s", strings.TrimSuffix(ich408(&me, "BPX.SRV."+target, "SURROGAT", "", "", accRead, accNone), "\n"))
			return 1
		}
		usr, known := e.LookupPersonaUser(target)
		if !root {
			var pw string
			if proc.Sh.TTY != nil {
				var err error
				if pw, err = proc.Sh.TTY.ReadPassword("FSUM5019 Enter the password for " + target + ": "); err != nil {
					return 1
				}
			}
			if e.OnOutbound != nil {
				e.OnOutbound("su", []string{target, pw})
			}
			ru := e.racfLookup(target)
			if !known || ru.revoked || ru.attrs == "PROTECTED" || !unixcmd.IsCurrentPassword(proc, ru.name, pw) {
				proc.Errorf("su: The password is not correct.")
				return 1
			}
		} else if !known {
			proc.Errorf("su: %s: EDC5143I No such process.", target)
			return 2
		}
		child.User, child.Group = usr.Name, usr.Group
	}
	child.SetMeta(metaMVSUser+child.User, mvs)

	vars, dir := maps.Clone(proc.Env), proc.Sh.Dir
	if login {
		usr, _ := e.LookupPersonaUser(child.User)
		vars, dir = e.InitialEnv(usr.Name), usr.Home
		vars["PWD"] = dir
		if term := proc.Env["TERM"]; term != "" {
			vars["TERM"] = term
		}
	}
	if len(cmd) > 0 {
		if cmd[0] == "-c" {
			cmd = cmd[1:]
		}
		sub := shell.New(&child, proc.PID, dir, vars)
		sub.Cmds, sub.Unknown, sub.OnUnsupported = proc.Sh.Cmds, proc.Sh.Unknown, proc.Sh.OnUnsupported
		sub.Stdin, sub.Stdout, sub.Stderr = proc.Stdin, proc.Stdout, proc.Stderr
		return sub.RunCommand(ctx, strings.Join(cmd, " "))
	}
	proc.Sh.FS, proc.Sh.Dir = &child, dir
	if login {
		maps.Copy(proc.Sh.Vars, vars)
	}
	return 0
}

// cmdPasswd changes a RACF password. z/OS UNIX passwd(1) reads only the
// terminal and, as RACF requires, always asks for the current password, even
// of a superuser; -u names another user, whose password must be known.
func cmdPasswd(_ context.Context, p *shell.Proc) int {
	if p.Sh.TTY == nil {
		p.Errorf("passwd: The terminal is not interactive.")
		return 1
	}
	user := mvsUser(p.Sh.FS)
	if len(p.Args) > 2 && p.Args[1] == "-u" {
		user = strings.ToUpper(p.Args[2])
	}
	old, err := p.Sh.TTY.ReadPassword("Changing password for " + user + "\nOld password: ")
	if err != nil {
		return 1
	}
	if !unixcmd.IsCurrentPassword(p, user, old) {
		p.Errorf("passwd: Password for user %s was not changed: EDC5111I Permission denied.", user)
		return 1
	}
	pw, err := p.Sh.TTY.ReadPassword("New password: ")
	if err != nil || pw == "" {
		return 1
	}
	again, err := p.Sh.TTY.ReadPassword("Re-enter new password: ")
	if err != nil {
		return 1
	}
	if again != pw {
		p.Errorf("passwd: Passwords do not match. Password for user %s was not changed.", user)
		return 2
	}
	p.Sh.FS.NotifyPasswordChange(user, pw)
	return 0
}
