package unixcmd

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// SuConfig is how a system's su(1) words its prompt and refusals.
type SuConfig struct {
	Denied  string // a wrong password
	Unknown string // no such account, formatted with its name
	Prompt  string
	Delay   time.Duration // pause after a wrong password, as pam_unix makes
}

// Su messages by lineage.
var (
	SuUtilLinux = SuConfig{
		Denied:  "su: Authentication failure",
		Unknown: "su: user %s does not exist or the user entry does not contain all the required fields",
		Prompt:  "Password: ", Delay: 2 * time.Second,
	}
	SuCoreutils = SuConfig{Denied: "su: incorrect password", Unknown: "su: user %s does not exist", Prompt: "Password: ", Delay: 2 * time.Second}
	SuBSD       = SuConfig{Denied: "su: Sorry", Unknown: "su: unknown login: %s", Prompt: "Password:"}
	SuOpenBSD   = SuConfig{Denied: "Sorry", Unknown: "su: unknown login %s", Prompt: "Password:"}
)

// suOptions is a parsed su command line.
type suOptions struct {
	user, command, shell string
	args                 []string // for the shell, after the user name
	login, preserve      bool
	hasCommand           bool
}

// parseSu reads args as util-linux su does, allowing options after the user
// name. It returns the first option it does not know.
func parseSu(args []string) (o suOptions, bad string) {
	var operands []string
	for i := 0; i < len(args); i++ { // options consume the argument after them
		arg := args[i]
		value := func(attached string, ok bool) string {
			if ok {
				return attached
			}
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		if arg == "--" {
			operands = append(operands, args[i+1:]...)
			break
		}
		if arg == "-" {
			o.login = true
			continue
		}
		if long, ok := strings.CutPrefix(arg, "--"); ok {
			name, val, hasVal := strings.Cut(long, "=")
			switch name {
			case "login":
				o.login = true
			case "preserve-environment":
				o.preserve = true
			case "command", "session-command":
				o.command, o.hasCommand = value(val, hasVal), true
			case "shell":
				o.shell = value(val, hasVal)
			case "group", "supp-group", "whitelist-environment":
				_ = value(val, hasVal)
			case "fast", "pty":
			default:
				return o, arg
			}
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			operands = append(operands, arg)
			continue
		}
		for k := 1; k < len(arg); k++ {
			rest := arg[k+1:]
			switch arg[k] {
			case 'l':
				o.login = true
				continue
			case 'm', 'p':
				o.preserve = true
				continue
			case 'f', 'P':
				continue
			case 'c':
				o.command, o.hasCommand = value(rest, rest != ""), true
			case 's':
				o.shell = value(rest, rest != "")
			case 'g', 'G', 'w':
				_ = value(rest, rest != "")
			default:
				return o, string(arg[k])
			}
			break // the option took the rest of the word
		}
	}
	o.user = "root"
	if len(operands) > 0 {
		o.user, o.args = operands[0], operands[1:]
	}
	return o, ""
}

// Su returns su(1). Root becomes anyone without being asked; others must
// give the target's password, which only matches one the session has seen.
func Su(cfg SuConfig) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		opt, bad := parseSu(p.Args[1:])
		if bad != "" {
			if strings.HasPrefix(bad, "--") {
				p.Errorf("su: unrecognized option '%s'\nTry 'su --help' for more information.", bad)
			} else {
				p.Errorf("su: invalid option -- '%s'\nTry 'su --help' for more information.", bad)
			}
			return 1
		}
		id, known := shell.ResolveIDFromFS(p.Sh.FS, opt.user)
		home, loginShell, listed := shell.PasswdHomeShell(p.Sh.FS, opt.user)
		if !known || !listed {
			p.Errorf(cfg.Unknown, opt.user)
			return 1
		}
		if !isRoot(p) && !suPassword(ctx, p, cfg, id.User) {
			p.Errorf("%s", cfg.Denied)
			return 1
		}
		loginShell = cmp.Or(loginShell, "/bin/sh")
		if opt.shell != "" {
			loginShell = opt.shell
		}

		vars, dir := maps.Clone(p.Env), p.Sh.Dir
		if vars == nil {
			vars = make(map[string]string)
		}
		if opt.login {
			vars = map[string]string{"PATH": p.Env["PATH"]}
			for _, keep := range []string{"TERM", "LANG", "COLORTERM"} {
				if v := p.Env[keep]; v != "" {
					vars[keep] = v
				}
			}
			dir = home
			if n, err := p.Sh.FS.Stat(home); err != nil || !n.Mode.IsDir() {
				p.Errorf("su: warning: cannot change directory to %s: No such file or directory", home)
				dir = "/"
			}
		}
		if opt.login || !opt.preserve {
			vars["HOME"], vars["SHELL"] = home, loginShell
			if opt.login || id.UID != 0 {
				vars["USER"], vars["LOGNAME"] = id.User, id.User
			}
			delete(vars, "PS1")
			delete(vars, "HISTFILE")
		}

		switch path.Base(loginShell) {
		case "nologin":
			p.Printf("This account is currently not available.\n")
			return 1
		case "false":
			return 1
		case "true", "sync":
			return 0
		default:
		}
		argv := []string{path.Base(loginShell)}
		if opt.login {
			argv[0] = "-" + argv[0]
		}
		if opt.hasCommand {
			argv = append(argv, "-c", opt.command)
		}
		child := p.As(shell.Identity{User: id.User, Group: id.Group, Dir: dir, Env: vars})
		return child.Exec(ctx, loginShell, append(argv, opt.args...))
	}
}

// HaikuSu models Haiku's switch to the target account and its shell.
func HaikuSu(ctx context.Context, p *shell.Proc) int {
	opts, operands, ok := getopt(p, "su", "c:l", "illegal")
	if !ok {
		p.Errorf("usage: su [-pl] [-c command] [username]")
		return 1
	}
	target := "user"
	if len(operands) > 0 {
		target = operands[0]
	}
	fsys := p.Sh.FS
	id, known := shell.ResolveIDFromFS(fsys, target)
	home, loginShell, listed := shell.PasswdHomeShell(fsys, target)
	if !known || !listed {
		p.Errorf("su: user %q does not exist", target)
		return 1
	}
	if !isRoot(p) && !haikuSuPassword(p, target) {
		return 1
	}

	loginShell = cmp.Or(loginShell, "/bin/sh")
	vars := maps.Clone(p.Env)
	if vars == nil {
		vars = make(map[string]string)
	}
	vars["USER"], vars["HOME"], vars["SHELL"] = target, home, loginShell
	child := p.As(shell.Identity{User: id.User, Group: id.Group, Dir: p.Sh.Dir, Env: vars})
	if !child.HasProgram(loginShell) {
		loginShell = "/bin/sh"
		if !child.HasProgram(loginShell) {
			p.Errorf("su: starting the shell failed: No such file or directory")
			return 1
		}
	}
	argv := []string{loginShell}
	if _, login := opts['l']; login {
		argv[0] = "-" + path.Base(loginShell)
	}
	if cmd, present := opts['c']; present {
		argv = append(argv, "-c", cmd)
	}
	return child.Exec(ctx, loginShell, argv)
}

func haikuSuPassword(p *shell.Proc, user string) bool {
	if match, known := p.Sh.FS.CheckPassword(user, ""); known && match {
		return true
	}
	if p.Sh.TTY == nil {
		p.Errorf("Error: Failed to open tty: Device not found")
		return false
	}
	for range 3 {
		pw, err := p.Sh.TTY.ReadPassword("password: ")
		if err != nil {
			return false
		}
		if match, known := p.Sh.FS.CheckPassword(user, pw); known && match {
			return true
		}
		p.Errorf("Incorrect password.")
	}
	return false
}

// suPassword asks for user's password, on the terminal or else from standard
// input as PAM does, and reports whether it is right.
func suPassword(ctx context.Context, p *shell.Proc, cfg SuConfig, user string) bool {
	var pw string
	if p.Sh.TTY != nil {
		var err error
		if pw, err = p.Sh.TTY.ReadPassword(cfg.Prompt); err != nil {
			return false
		}
	} else {
		fmt.Fprint(p.Stderr, cfg.Prompt) //nolint:errcheck // best-effort prompt
		pw, _ = ReadLine(p.Stdin)        //nolint:errcheck // no password is a wrong one
	}
	if match, onRecord := p.Sh.FS.CheckPassword(user, pw); onRecord && match {
		return true
	}
	if p.Sh.TTY != nil && cfg.Delay > 0 {
		select {
		case <-ctx.Done():
		case <-time.After(cfg.Delay):
		}
	}
	return false
}

// ReadLine reads up to a newline from r, a byte at a time so that nothing
// after it is lost to the next reader. It fails if r ends first with nothing
// read.
func ReadLine(r io.Reader) (string, error) {
	if r == nil {
		return "", io.EOF
	}
	var line []byte
	for b := make([]byte, 1); len(line) < 1024; {
		n, err := r.Read(b)
		if n == 1 && b[0] == '\n' {
			break
		}
		line = append(line, b[:n]...)
		if err != nil {
			if len(line) == 0 {
				return "", err
			}
			break
		}
	}
	return strings.TrimSuffix(string(line), "\r"), nil
}
