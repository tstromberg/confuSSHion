package posixcmd

import (
	"context"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// writeBytes writes raw bytes to stdout, matching shell utilities that ignore
// broken-pipe errors.
func writeBytes(w io.Writer, data []byte) {
	_, _ = w.Write(data) //nolint:errcheck // stdout writes ignore pipe errors
}

// cmdSleep validates its duration argument and returns immediately without
// blocking, per honeypot policy.
func cmdSleep(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("sleep: missing operand")
		return 1
	}
	arg := strings.TrimRight(p.Args[1], "smhd")
	if _, err := strconv.ParseFloat(arg, 64); err != nil {
		p.Errorf("sleep: invalid time interval '%s'", p.Args[1])
		return 1
	}
	return 0
}

func cmdNohup(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("nohup: missing operand")
		return 125
	}
	if p.Terminal() {
		p.Errorf("nohup: ignoring input and appending output to 'nohup.out'")
	}
	var quoted []string
	for _, a := range p.Args[1:] {
		quoted = append(quoted, shellQuote(a))
	}
	sub := shell.New(p.Sh.FS, p.PID, p.Sh.Dir, p.Env)
	sub.Cmds = p.Sh.Cmds
	sub.Unknown = p.Sh.Unknown
	sub.OnUnsupported = p.Sh.OnUnsupported
	sub.Stdin = strings.NewReader("")
	sub.Stdout = p.Stdout
	sub.Stderr = p.Stderr
	return sub.RunCommand(ctx, strings.Join(quoted, " "))
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func cmdPwd(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", p.Sh.Dir)
	return 0
}

func cmdEnv(ctx context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	env := maps.Clone(p.Env)
	if len(args) > 0 && (args[0] == "-i" || args[0] == "-") {
		env = make(map[string]string)
		args = args[1:]
	}
	for len(args) > 0 {
		if args[0] == "-u" && len(args) >= 2 {
			delete(env, args[1])
			args = args[2:]
			continue
		}
		if k, v, ok := strings.Cut(args[0], "="); ok {
			env[k] = v
			args = args[1:]
			continue
		}
		break
	}
	if len(args) == 0 {
		for _, k := range slices.Sorted(maps.Keys(env)) {
			p.Printf("%s=%s\n", k, env[k])
		}
		return 0
	}
	var quoted []string
	for _, a := range args {
		quoted = append(quoted, shellQuote(a))
	}
	sub := shell.New(p.Sh.FS, p.PID, p.Sh.Dir, env)
	sub.Cmds = p.Sh.Cmds
	sub.Unknown = p.Sh.Unknown
	sub.OnUnsupported = p.Sh.OnUnsupported
	sub.Stdin = p.Stdin
	sub.Stdout = p.Stdout
	sub.Stderr = p.Stderr
	return sub.RunCommand(ctx, strings.Join(quoted, " "))
}

func cmdWhich(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		return 1
	}
	pathEnv := p.Env["PATH"]
	if pathEnv == "" {
		pathEnv = "/usr/bin:/usr/sbin"
	}
	dirs := strings.Split(pathEnv, ":")
	status := 0
	for _, name := range p.Args[1:] {
		if strings.HasPrefix(name, "-") {
			continue
		}
		found := ""
		if strings.Contains(name, "/") {
			if n, err := p.Sh.FS.Stat(p.Abs(name)); err == nil && n.Mode.IsRegular() && n.Mode&0o111 != 0 {
				found = name
			}
		} else {
			for _, dir := range dirs {
				cand := path.Join(dir, name)
				if n, err := p.Sh.FS.Stat(cand); err == nil && n.Mode.IsRegular() && n.Mode&0o111 != 0 {
					found = cand
					break
				}
			}
		}
		if found != "" {
			p.Printf("%s\n", found)
		} else {
			p.Errorf("no %s in %s", name, strings.Join(dirs, " "))
			status = 1
		}
	}
	return status
}

func cmdBasename(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("basename: missing operand")
		return 1
	}
	base := path.Base(p.Args[1])
	if len(p.Args) >= 3 && p.Args[2] != "" && base != p.Args[2] {
		base = strings.TrimSuffix(base, p.Args[2])
	}
	p.Printf("%s\n", base)
	return 0
}

func cmdDirname(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("dirname: missing operand")
		return 1
	}
	p.Printf("%s\n", path.Dir(p.Args[1]))
	return 0
}

// delegateUnknownFlags checks whether p.Args contains any short or long flag
// outside allowedShort / argFlags. When an unfamiliar flag is present and
// p.Sh.Unknown is configured, it delegates execution to p.Sh.Unknown (the LLM
// fallback) and returns (status, true).
func delegateUnknownFlags(ctx context.Context, p *shell.Proc, allowedShort, argFlags string) (int, bool) {
	if p.Sh == nil || p.Sh.Unknown == nil {
		return 0, false
	}
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if arg == "--" {
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			continue
		}
		if arg[1] == '-' {
			return p.Sh.Unknown(ctx, p), true
		}
		for j := 1; j < len(arg); j++ {
			ch := arg[j]
			if strings.IndexByte(argFlags, ch) >= 0 {
				if j == len(arg)-1 {
					i++ // consume separate flag argument
				}
				break
			}
			if strings.IndexByte(allowedShort, ch) < 0 {
				return p.Sh.Unknown(ctx, p), true
			}
		}
	}
	return 0, false
}

func cmdWhoami(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", p.Sh.FS.User)
	return 0
}

func cmdGroups(_ context.Context, p *shell.Proc) int {
	var users []string
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			users = append(users, arg)
		}
	}
	if len(users) == 0 {
		if grps, ok := shell.UserGroupsFromFS(p.Sh.FS, p.Sh.FS.User); ok && len(grps) > 0 {
			p.Printf("%s\n", strings.Join(grps, " "))
			return 0
		}
		grp := p.Sh.FS.Group
		if grp == "" {
			grp = p.Sh.FS.User
		}
		p.Printf("%s\n", grp)
		return 0
	}
	rc := 0
	for _, u := range users {
		grps, ok := shell.UserGroupsFromFS(p.Sh.FS, u)
		if !ok {
			p.Errorf("groups: '%s': no such user", u)
			rc = 1
			continue
		}
		p.Printf("%s : %s\n", u, strings.Join(grps, " "))
	}
	return rc
}

func cmdDate(_ context.Context, p *shell.Proc) int {
	now := time.Now().In(env.LocalZone(p))
	var format string
	for _, arg := range p.Args[1:] {
		if rest, ok := strings.CutPrefix(arg, "+"); ok {
			format = rest
		}
	}
	if format == "" {
		p.Printf("%s\n", now.Format("Mon Jan _2 15:04:05 MST 2006"))
		return 0
	}
	p.Printf("%s\n", FormatStrftime(format, now))
	return 0
}

// FormatStrftime expands the strftime(3) conversions date(1) +FORMAT uses.
func FormatStrftime(spec string, t time.Time) string {
	repl := strings.NewReplacer(
		"%%", "%",
		"%Y", t.Format("2006"),
		"%y", t.Format("06"),
		"%m", t.Format("01"),
		"%d", t.Format("02"),
		"%e", t.Format("_2"),
		"%H", t.Format("15"),
		"%I", t.Format("03"),
		"%M", t.Format("04"),
		"%S", t.Format("05"),
		"%Z", t.Format("MST"),
		"%z", t.Format("-0700"),
		"%a", t.Format("Mon"),
		"%A", t.Format("Monday"),
		"%b", t.Format("Jan"),
		"%h", t.Format("Jan"),
		"%B", t.Format("January"),
		"%F", t.Format("2006-01-02"),
		"%T", t.Format("15:04:05"),
		"%R", t.Format("15:04"),
		"%p", t.Format("PM"),
		"%s", strconv.FormatInt(t.Unix(), 10),
		"%c", t.Format("Mon Jan _2 15:04:05 2006"),
		"%n", "\n",
		"%t", "\t",
	)
	return repl.Replace(spec)
}

// detectCronDir returns the persona's authentic crontab spool directory by
// probing OS-specific locations in most-specific-first order.
func detectCronDir(fsys *vfs.FS) string {
	for _, dir := range []string{
		"/var/spool/cron/tabs",     // openSUSE / SLES
		"/var/spool/cron/crontabs", // Debian / Ubuntu / Solaris / AIX / UnixWare / IRIX
		"/usr/spool/cron/crontabs", // Pre-SVR4 (UNICOS)
		"/var/cron/tabs",           // FreeBSD / OpenBSD / NetBSD / DragonFly BSD
		"/usr/lib/cron/tabs",       // macOS (/private/var/at/tabs)
		"/etc/crontabs",            // OpenWrt
		"/var/spool/cron",          // RHEL / Fedora / AlmaLinux / openEuler / Arch / Red Star
	} {
		if node, err := fsys.Stat(dir); err == nil && node.Mode.IsDir() {
			return dir
		}
	}
	return "/var/spool/cron/crontabs"
}

func cmdCrontab(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	args := p.Args[1:]
	if len(args) >= 2 && args[0] == "-u" {
		user = args[1]
		args = args[2:]
	}
	cronDir := detectCronDir(p.Sh.FS)
	cronPath := cronDir + "/" + user
	if len(args) == 0 {
		// Piped `echo ... | crontab` installs from stdin when non-interactive.
		if p.Sh.TTY != nil && p.Stdin == p.Sh.Stdin {
			p.Errorf("crontab: usage: crontab [file | -e | -l | -r]")
			return 1
		}
		args = []string{"-"}
	}
	switch args[0] {
	case "-l":
		data, err := p.Sh.FS.ReadFile(cronPath)
		if err != nil {
			if _, devErr := p.Sh.FS.Stat("/devices/pseudo"); devErr == nil {
				p.Errorf("crontab: can't open your crontab file.")
			} else {
				p.Errorf("no crontab for %s", user)
			}
			return 1
		}
		writeBytes(p.Stdout, data)
		return 0
	case "-r":
		if err := p.Sh.FS.Remove(cronPath); err != nil {
			if _, devErr := p.Sh.FS.Stat("/devices/pseudo"); devErr == nil {
				p.Errorf("crontab: can't open your crontab file.")
			} else {
				p.Errorf("no crontab for %s", user)
			}
			return 1
		}
		return 0
	case "-e":
		p.Errorf("crontab: cannot invoke editor on non-interactive terminal")
		return 1
	default:
		data, err := readInput(p, args[0])
		if err != nil {
			p.Errorf("crontab: can't open %s: %s", args[0], vfsErrMsg(err))
			return 1
		}
		if err := mkdirAll(p.Sh.FS, cronDir, 0o755); err != nil {
			p.Errorf("crontab: %s: %s", cronDir, vfsErrMsg(err))
			return 1
		}
		if err := p.Sh.FS.WriteFile(cronPath, data, 0o600, false); err != nil {
			p.Errorf("crontab: %s: %s", cronPath, vfsErrMsg(err))
			return 1
		}
		return 0
	}
}
