package shell

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"mvdan.cc/sh/v3/syntax"
)

// PrintfCmd exposes the POSIX printf builtin for standalone /usr/bin/printf invocations.
func PrintfCmd(ctx context.Context, p *Proc) int { return printfBuiltin(ctx, p) }

// KillCmd exposes the POSIX kill builtin for standalone /bin/kill invocations.
func KillCmd(ctx context.Context, p *Proc) int { return killBuiltin(ctx, p) }

// builtin returns the command that runs inside the shell under the given
// name, or nil. It is not a map because some builtins run commands, which
// looks builtins up again.
func builtin(name string, dialect Dialect) Command {
	if dialect == DialectCsh {
		if c := cshBuiltin(name); c != nil {
			return c
		}
		if cshNotBuiltin[name] {
			return nil
		}
	}
	switch name {
	case "wait":
		return waitBuiltin
	case "trap":
		return trapBuiltin
	case "bg", "fg":
		return foreground
	case "getopts":
		return getopts
	case "local":
		if dialect == DialectKsh {
			return nil
		}
		return export
	case "setvar", "chdir", "fc", "bind", "wordexp", "freebsd_wordexp":
		switch {
		case dialect != DialectAsh:
		case name == "setvar":
			return setvar
		case name == "chdir":
			return cd
		default: // which have nothing to say to a script
			return func(context.Context, *Proc) int { return 0 }
		}
		if dialect == DialectBash {
			return bashBuiltin(name)
		}
		return nil
	case "let":
		if dialect == DialectAsh {
			return ashLet
		}
		if dialect == DialectBash || dialect == DialectKsh || dialect == DialectBusyBox {
			return let
		}
		return nil
	case ":", "true":
		return func(context.Context, *Proc) int { return 0 }
	case "disown":
		if dialect == DialectBash {
			return func(_ context.Context, p *Proc) int {
				p.Sh.procs.jobs = nil
				return 0
			}
		}
		return nil
	case "false":
		return func(context.Context, *Proc) int { return 1 }
	case ".":
		return dot
	case "source":
		if dialect == DialectBash || dialect == DialectKsh || dialect == DialectBusyBox {
			return dot
		}
		return nil
	case "[", "test":
		return Test
	case "break", "continue":
		return loopControl
	case "builtin":
		return builtinCmd
	case "cd":
		return cd
	case "command":
		return commandBuiltin
	case "echo":
		return Echo
	case "enable":
		if dialect == DialectBash {
			return enableBuiltin
		}
		return nil
	case "eval":
		return eval
	case "exec":
		return execBuiltin
	case "exit":
		return exit
	case "export", "readonly":
		return export
	case "hash":
		return hash
	case "history":
		if dialect == DialectBash {
			return historyBuiltin
		}
		return nil
	case "jobs":
		return jobsBuiltin
	case "kill":
		return killBuiltin
	case "printf":
		return printfBuiltin
	case "pwd":
		return pwd
	case "read":
		return read
	case "return":
		return ret
	case "set":
		return set
	case "shift":
		return shift
	case "times":
		return times
	case "type":
		return typ
	case "ulimit":
		return ulimit
	case "umask":
		return umask
	case "unset":
		return unset
	default:
		if dialect == DialectBash {
			return bashBuiltin(name)
		}
		return nil
	}
}

func pwd(_ context.Context, p *Proc) int {
	if len(p.Args) > 1 && len(p.Args[1]) > 1 && p.Args[1][0] == '-' && strings.Trim(p.Args[1], "-LP") != "" {
		opt := p.Args[1][:2]
		if p.Sh.ksh93 {
			printf(p.Stderr, "pwd: %s: unknown option\nUsage: pwd [-LP]\n", opt)
			return 2
		}
		if p.Sh.Dialect == DialectBash || p.Sh.plainAsh() {
			return p.usage(opt, "pwd [-LP]")
		}
	}
	p.Printf("%s\n", p.Sh.Dir)
	return 0
}

func times(_ context.Context, p *Proc) int {
	// A little more with everything that ran.
	secs := func(base, steps int) float64 { return float64(base+p.Sh.steps/steps) / 1000 }
	user, sys := secs(1, 90), secs(2, 120)
	format := "0m%.3fs 0m%.3fs\n"
	switch {
	case p.Sh.ksh93:
		p.Printf("user\t0m%.2fs\nsys\t0m%.2fs\n", user, sys)
		return 0
	case p.Sh.Dialect == DialectDash:
		format = "0m%.6fs 0m%.6fs\n"
	case p.Sh.Dialect != DialectBash && p.Sh.Dialect != DialectAsh:
		format = "0m%.2fs 0m%.2fs\n"
	default:
	}
	p.Printf(format+format, user, sys, secs(0, 20), secs(0, 30))
	return 0
}

// Warnf reports an error the way the active shell dialect does.
func (p *Proc) Warnf(format string, args ...any) {
	if p.Sh.Dialect == DialectBusyBox && len(p.Args) > 0 {
		// ash names the builtin before the line: sh: cd: line 2: ...
		if rest, ok := strings.CutPrefix(format, p.Args[0]+": "); ok {
			printf(p.Stderr, p.Sh.ashPrefix(p.Args[0])+rest+"\n", args...)
			return
		}
	}
	printf(p.Stderr, p.Sh.prefix(true)+format+"\n", args...)
}

// number parses the optional count argument of break, exit, and the like.
func (p *Proc) number(def int) (int, bool) {
	if len(p.Args) < 2 {
		return def, true
	}
	n, err := strconv.Atoi(p.Args[1])
	if err != nil {
		switch p.Sh.Dialect {
		case DialectBash:
			p.Warnf("%s: %s: numeric argument required", p.Args[0], p.Args[1])
		case DialectDash, DialectAsh:
			if p.Sh.netbsd {
				p.Warnf("%s: Invalid number: '%s'", p.Args[0], p.Args[1])
				return 0, false
			}
			p.Warnf("%s: Illegal number: %s", p.Args[0], p.Args[1])
		default:
			p.Warnf("%s: bad number", p.Args[0])
		}
		return 0, false
	}
	return n, true
}

func cd(_ context.Context, proc *Proc) int {
	sh := proc.Sh
	args := proc.Args[1:]
	if len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && strings.Trim(args[0], "-LPe@") != "" {
		switch {
		case sh.almquist():
			return proc.usage(args[0][:2], "")
		case sh.Dialect == DialectBash:
			return proc.usage(args[0][:2], sh.cdUsage())
		case sh.ksh93:
			proc.Warnf("cd: %s: unknown option\nUsage: cd [-LP] [directory]\n   Or: cd [ options ] old new", args[0][:2])
			return 2
		default:
		}
	}
	for len(args) > 0 && (args[0] == "-L" || args[0] == "-P" || args[0] == "--") {
		if args[0] == "--" {
			args = args[1:]
			break
		}
		args = args[1:]
	}
	var dir string
	printDir := false
	switch {
	case len(args) == 0:
		dir = sh.Vars["HOME"]
		if dir == "" {
			if sh.Dialect == DialectBash {
				proc.Warnf("cd: HOME not set")
			} else {
				proc.Warnf("cd: bad directory")
			}
			return 1
		}
	case len(args) == 1 || sh.Dialect == DialectDash: // dash ignores extra operands
		dir = args[0]
		if dir == "-" {
			dir = sh.Vars["OLDPWD"]
			if dir == "" {
				switch {
				case sh.Dialect == DialectAsh:
				case sh.ksh93:
					proc.Warnf("cd: bad directory")
					return 1
				case sh.Dialect == DialectDash, sh.Dialect == DialectBusyBox: // as good as cd ""
					proc.Printf("%s\n", sh.Dir)
					return 0
				default:
				}
				proc.Warnf("cd: OLDPWD not set")
				return 1
			}
			printDir = sh.Dialect != DialectAsh || sh.interactive
		}
	default:
		switch sh.Dialect {
		case DialectBash:
			proc.Warnf("cd: too many arguments")
			if sh.Bash.atLeast(5, 3) {
				return 2
			}
			return 1
		case DialectAsh:
			proc.Warnf("cd: too many arguments")
			return 2
		case DialectKsh:
			proc.Warnf("cd: bad substitution")
			return 1
		default:
			proc.Warnf("cd: bad argument count")
			return 1
		}
	}

	if dir == "" {
		switch {
		case sh.Dialect == DialectAsh:
			proc.Warnf("cd: : No such file or directory")
			return 2
		case sh.Dialect == DialectBash && sh.Bash.atLeast(5, 3):
			proc.Warnf("cd: null directory")
			return 1
		case sh.Dialect == DialectKsh:
			proc.Warnf("cd: bad directory")
			return 1
		default:
		}
	}
	rp, err := sh.FS.Real(proc.Abs(dir))
	var node vfs.Node
	if err == nil {
		node, err = sh.FS.Stat(rp)
	}
	if err == nil && !node.Mode.IsDir() {
		err = vfs.ErrNotDir
	}
	if err == nil {
		err = sh.FS.Access(rp, 1)
	}
	if err != nil {
		switch {
		case sh.zos:
			proc.Warnf("cd: %s: %s", dir, zosErrText(err))
		case sh.Dialect == DialectBash:
			proc.Warnf("cd: %s: %s", dir, Strerror(err))
		case sh.Dialect == DialectDash:
			proc.Warnf("cd: can't cd to %s", dir)
			return 2
		case sh.Dialect == DialectAsh:
			proc.Warnf("cd: %s: %s", dir, Strerror(err))
			return 2
		case sh.Dialect == DialectBusyBox && sh.busyBoxBefore(1, 28):
			proc.Warnf("cd: can't cd to %s", dir)
			return 2
		case sh.Dialect == DialectBusyBox:
			proc.Warnf("cd: can't cd to %s: %s", dir, Strerror(err))
			return 2
		case sh.pdksh:
			proc.Warnf("cd: %s - %s", dir, Strerror(err))
		case sh.ksh93:
			proc.Warnf("cd: %s: [%s]", dir, Strerror(err))
		case errors.Is(err, vfs.ErrNotDir):
			proc.Warnf("cd: %s: not a directory", dir)
		case errors.Is(err, vfs.ErrPerm):
			proc.Warnf("cd: %s: permission denied", dir)
		default:
			proc.Warnf("cd: %s: [No such file or directory]", dir)
		}
		return 1
	}

	sh.Vars["OLDPWD"] = sh.Dir
	sh.Dir = rp
	sh.Vars["PWD"] = rp
	if printDir {
		proc.Printf("%s\n", rp)
	}
	return 0
}

// Echo writes its arguments to stdout, matching the shell's active dialect:
// bash/BusyBox (combined -neE flags + \xHH), ksh93 (escapes on by default,
// standalone -n), BSD/POSIX sh (standalone -n/-e, escapes off by default,
// no \xHH), dash (a leading -n only, escapes always on, no \xHH or \e), or
// Apple's bash as sh (no options, escapes always on).
func Echo(_ context.Context, p *Proc) int {
	args := p.Args[1:]
	switch p.Sh.Dialect {
	case DialectSVR4:
		p.Printf("%s", svr4Echo(args))
		return 0
	case DialectV7:
		if len(args) > 0 && args[0] == "-n" {
			p.Printf("%s", strings.Join(args[1:], " "))
		} else {
			p.Printf("%s\n", strings.Join(args, " "))
		}
		return 0
	default:
	}
	noNewline := false
	d := p.Sh.Dialect
	apple := p.Sh.posixMode() && p.Sh.Bash.apple()
	escapes := d == DialectKsh || d == DialectDash || apple
	style := echoStyle{
		hex:       d != DialectPOSIX && d != DialectDash && d != DialectAsh,
		esc:       d != DialectDash && (d != DialectBash || p.Sh.Bash.atLeast(4, 0)),
		bareOctal: d == DialectDash,
	}

	switch d {
	case DialectBash, DialectBusyBox:
		for !apple && len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
			flag := args[0][1:]
			valid := true
			for i := range len(flag) {
				if flag[i] != 'n' && flag[i] != 'e' && flag[i] != 'E' {
					valid = false
					break
				}
			}
			if !valid {
				break
			}
			for i := range len(flag) {
				switch flag[i] {
				case 'n':
					noNewline = true
				case 'e':
					escapes = true
				case 'E':
					escapes = false
				default:
				}
			}
			args = args[1:]
		}
	case DialectAsh: // which takes the one option
		if len(args) > 0 && (args[0] == "-n" || args[0] == "-e") {
			noNewline, escapes = args[0] == "-n", args[0] == "-e"
			args = args[1:]
		}
	case DialectPOSIX:
		for len(args) > 0 && (args[0] == "-n" || args[0] == "-e") {
			if args[0] == "-n" {
				noNewline = true
			} else {
				escapes = true
			}
			args = args[1:]
		}
	case DialectKsh, DialectDash, DialectCsh:
		if len(args) > 0 && args[0] == "-n" {
			noNewline = true
			args = args[1:]
		}
	default:
	}

	var b strings.Builder
	for i, arg := range args {
		if i > 0 {
			b.WriteByte(' ')
		}
		if !escapes {
			b.WriteString(arg)
			continue
		}
		if stop := writeEchoEscapes(&b, arg, style); stop {
			p.Printf("%s", b.String())
			return 0
		}
	}
	if noNewline {
		p.Printf("%s", b.String())
	} else {
		p.Printf("%s\n", b.String())
	}
	return 0
}

// echoStyle says which backslash escapes an echo understands beyond the
// common ones.
type echoStyle struct {
	hex       bool // \xHH
	esc       bool // \e and \E, for ESC
	bareOctal bool // \nnn without a leading 0, as in dash
}

// writeEchoEscapes writes arg to b with its backslash escapes interpreted in
// style. It reports whether \c ended the output.
func writeEchoEscapes(b *strings.Builder, arg string, style echoStyle) (stop bool) {
	for j := 0; j < len(arg); j++ {
		if arg[j] != '\\' || j+1 == len(arg) {
			b.WriteByte(arg[j])
			continue
		}
		j++
		switch c := arg[j]; c {
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'e', 'E':
			if !style.esc {
				b.WriteByte('\\')
				b.WriteByte(c)
				continue
			}
			b.WriteByte(0x1b)
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case 'c':
			return true
		case '\\':
			b.WriteByte('\\')
		case '0':
			k := j + 1
			for k < len(arg) && k < j+4 && arg[k] >= '0' && arg[k] <= '7' {
				k++
			}
			n, _ := strconv.ParseUint("0"+arg[j+1:k], 8, 8) //nolint:errcheck // digits checked above
			b.WriteByte(byte(n))
			j = k - 1
		case '1', '2', '3', '4', '5', '6', '7':
			if !style.bareOctal {
				b.WriteByte('\\')
				b.WriteByte(c)
				continue
			}
			k := j + 1
			for k < len(arg) && k < j+3 && arg[k] >= '0' && arg[k] <= '7' {
				k++
			}
			n, _ := strconv.ParseUint(arg[j:k], 8, 8) //nolint:errcheck // digits checked above
			b.WriteByte(byte(n))
			j = k - 1
		case 'x':
			if !style.hex {
				b.WriteString(`\x`)
				continue
			}
			k := j + 1
			for k < len(arg) && k < j+3 && isHex(arg[k]) {
				k++
			}
			if k > j+1 {
				n, _ := strconv.ParseUint(arg[j+1:k], 16, 8) //nolint:errcheck // hex digits checked above
				b.WriteByte(byte(n))
				j = k - 1
			} else {
				b.WriteString(`\x`)
			}
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	return false
}

func dot(ctx context.Context, p *Proc) int {
	s := p.Sh
	if len(p.Args) < 2 {
		p.Warnf("%s: filename argument required", p.Args[0])
		return 2
	}
	if s.depth >= maxDepth {
		p.Warnf("%s: maximum recursion depth exceeded", p.Args[0])
		return 1
	}
	name := p.Args[1]
	dirs := strings.Split(s.Vars["PATH"], ":")
	if strings.Contains(name, "/") {
		dirs = []string{""}
	}
	for _, dir := range dirs {
		if data, err := s.FS.ReadFile(s.abs(path.Join(dir, name))); err == nil {
			return s.source(ctx, p, name, string(data))
		}
	}
	status := 1
	switch s.Dialect {
	case DialectBash:
		s.errorf(p.Stderr, "%s: No such file or directory", name)
	case DialectDash:
		if strings.Contains(name, "/") {
			p.Warnf("%s: cannot open %s: No such file", p.Args[0], name)
		} else {
			p.Warnf("%s: %s: not found", p.Args[0], name)
		}
		status = 2
	case DialectAsh:
		p.Warnf("%s: cannot open %s: No such file or directory", p.Args[0], name)
		status = 127
	case DialectBusyBox:
		p.Warnf(".: can't open '%s': No such file or directory", name)
		status = 2
	case DialectKsh:
		p.Warnf("%s: %s: cannot open [No such file or directory]", p.Args[0], name)
	default:
		p.Warnf("%s: not found", name)
	}
	if s.strict() && p.Args[0] == "." && !p.command {
		s.abandon(status)
	}
	return status
}

// source runs src, the contents of the file name, with any arguments given.
func (s *Shell) source(ctx context.Context, p *Proc, name, src string) int {
	command, evaluating, cmdString, script := s.commandName, s.evaluating, s.cmdString, s.script
	params, base := s.Params, s.lineBase
	file := s.sourceFile
	frames := s.frames
	if s.ksh93 {
		s.frames = append(slices.Clone(s.frames), frame{".", s.lineno})
	}
	s.commandName, s.sourceFile, s.evaluating, s.cmdString, s.lineBase = name, name, false, cmdString && s.ksh93, 0
	if len(p.Args) > 2 && s.Dialect != DialectDash {
		s.Params = append([]string{s.Params[0]}, p.Args[2:]...)
	}
	s.depth++
	s.sourced++
	s.eval(ctx, src, fds{in: p.Stdin, out: p.Stdout, err: p.Stderr})
	s.sourced--
	s.depth--
	if len(p.Args) > 2 && s.Dialect != DialectDash {
		s.Params = params
	}
	s.sourceFile, s.frames = file, frames
	s.commandName, s.evaluating, s.cmdString, s.script, s.lineBase = command, evaluating, cmdString, script, base
	s.ret = false
	return s.Status
}

func eval(ctx context.Context, p *Proc) int {
	if p.Sh.depth >= maxDepth {
		p.Warnf("eval: maximum recursion depth exceeded")
		return 1
	}
	s := p.Sh
	name, evaluating, cmdString := s.commandName, s.evaluating, s.cmdString
	s.commandName, s.evaluating = "eval", true
	frames, base := s.frames, s.lineBase
	switch {
	case s.ksh93:
		s.frames, s.lineBase = append(slices.Clone(s.frames), frame{"eval", s.lineno}), 0
	case s.Dialect == DialectBash && s.Bash.atLeast(5, 1):
		s.lineBase = max(s.lineno, 1) - 1 // as its lines count on
	case s.Dialect == DialectBash:
		s.lineBase = max(s.lineno, 0)
	default:
	}
	s.depth++
	s.traceDepth++
	s.eval(ctx, strings.Join(p.Args[1:], " "), fds{in: p.Stdin, out: p.Stdout, err: p.Stderr})
	s.traceDepth--
	s.depth--
	s.frames, s.lineBase = frames, base
	s.commandName, s.evaluating, s.cmdString = name, evaluating, cmdString
	return s.Status
}

func execBuiltin(ctx context.Context, p *Proc) int {
	if len(p.Args) < 2 {
		return 0
	}
	if _, err := p.Sh.lookPath(p.Args[1]); err != nil && p.Sh.Dialect == DialectBash && !strings.Contains(p.Args[1], "/") {
		p.Warnf("exec: %s: not found", p.Args[1])
		p.Sh.Exited = !p.Sh.atPrompt
		return 127
	}
	if p.Sh.atPrompt { // where one that is not there leaves the shell
		if _, err := p.Sh.lookPath(p.Args[1]); err != nil {
			return p.Sh.exec(ctx, p.Args[1:], p.Env, fds{in: p.Stdin, out: p.Stdout, err: p.Stderr})
		}
	}
	command := p.Sh.commandName
	p.Sh.commandName = "exec"
	if strings.Contains(p.Args[1], "/") && p.Sh.Dialect == DialectBash {
		p.Sh.commandName = ""
	}
	defer func() { p.Sh.commandName = command }()
	p.Sh.traps = nil // the program takes the place of the shell that set them
	status := p.Sh.exec(ctx, p.Args[1:], p.Env, fds{in: p.Stdin, out: p.Stdout, err: p.Stderr})
	p.Sh.Exited = true
	return status
}

func exit(ctx context.Context, p *Proc) int {
	if p.Sh.ksh93 && len(p.Args) > 1 { // which takes any expression
		n, err := p.Sh.evaluate(ctx, p.Args[1])
		if err != nil {
			n = 0
		}
		p.Sh.Exited = true
		return int(n & 0xff)
	}
	if p.Sh.atPrompt && p.Sh.Dialect == DialectBash {
		printf(p.Stderr, "%s\n", p.Sh.exitWord())
	}
	n, ok := p.number(p.Sh.Status)
	if ok && len(p.Args) > 2 && p.Sh.Dialect == DialectBash {
		p.Warnf("exit: too many arguments")
		p.Sh.abandon(1)
		return 1
	}
	if ok && n < 0 && p.Sh.plainAsh() {
		p.Warnf("exit: Illegal number: %s", p.Args[1])
		ok = false
	}
	if !ok && p.Sh.Dialect == DialectBash && p.Sh.Bash.atLeast(5, 3) && !p.Sh.posixMode() {
		return 2 // and goes on
	}
	p.Sh.Exited = true
	if !ok {
		switch {
		case p.Sh.Dialect == DialectBash && !p.Sh.Bash.atLeast(4, 0):
			return 255
		case p.Sh.Dialect == DialectBash || p.Sh.plainAsh():
			return 2
		default:
			return 1
		}
	}
	return n & 0xff
}

func ret(_ context.Context, p *Proc) int {
	if p.Sh.Dialect == DialectBash && len(p.Sh.localScopes) == 0 && p.Sh.sourced == 0 {
		p.Warnf("return: can only `return' from a function or sourced script")
		if !p.Sh.Bash.atLeast(4, 4) {
			return 1
		}
		return 2
	}
	n, ok := p.number(p.Sh.Status)
	if !ok {
		if p.Sh.Dialect == DialectAsh {
			p.Sh.abandon(2)
		}
		return 2
	}
	p.Sh.ret = true
	return n & 0xff
}

// setvar is FreeBSD's other way to assign a variable.
func setvar(_ context.Context, p *Proc) int {
	s := p.Sh
	switch {
	case len(p.Args) < 2:
		return 0
	case len(p.Args) > 3:
		p.Warnf("setvar: too many arguments")
		return 2
	case !syntax.ValidName(p.Args[1]):
		return p.badName(p.Args[1], p.Args[1])
	case s.readonly[p.Args[1]]:
		return s.assignReadonly(p.Stderr, "setvar", p.Args[1], false)
	case len(p.Args) == 2:
		delete(s.Vars, p.Args[1])
	default:
		s.setVar(p.Args[1], p.Args[2])
	}
	return 0
}

// ashLet is FreeBSD's let, which makes one expression of its arguments and
// prints what it comes to.
func ashLet(ctx context.Context, p *Proc) int {
	expr := strings.Join(p.Args[1:], " ")
	n, err := p.Sh.expandArith(ctx, strings.ReplaceAll(expr, "$", `\$`))
	if err != nil {
		p.Warnf("let: %v", err)
		// It has evaluated what comes before the trouble.
		if i := strings.IndexByte(expr, ' '); strings.Contains(err.Error(), "expecting EOF") && i > 0 {
			_, _ = p.Sh.expandArith(ctx, expr[:i]) //nolint:errcheck // already reported
		}
		return 2
	}
	p.Printf("%d\n", n)
	if n == 0 {
		return 1
	}
	return 0
}

func loopControl(_ context.Context, p *Proc) int {
	s := p.Sh
	if s.Dialect == DialectAsh {
		if _, ok := p.number(1); !ok {
			s.abandon(2)
			return 2
		}
	}
	if s.loops == 0 {
		if s.Dialect == DialectBash && !s.posixMode() {
			p.Warnf("%s: only meaningful in a `for', `while', or `until' loop", p.Args[0])
		}
		return 0
	}
	n, ok := p.number(1)
	if !ok || n <= 0 {
		return 1
	}
	n = min(n, s.loops)
	if p.Args[0] == "break" {
		p.Sh.brk = n
	} else {
		p.Sh.cont = n
	}
	return 0
}

// badName reports name, in the argument arg, which cannot be a variable's,
// and returns the builtin's status.
func (p *Proc) badName(name, arg string) int {
	switch {
	case p.Sh.Dialect == DialectBash:
		p.Warnf("%s: `%s': not a valid identifier", p.Args[0], arg)
	case p.Sh.almquist():
		p.Warnf("%s: %s: bad variable name", p.Args[0], name)
		return 2
	case p.Args[0] == "unset":
		p.Warnf("unset: %s: invalid variable name", name)
	default:
		p.Warnf("%s: %s: is not an identifier", p.Args[0], arg)
	}
	return 1
}

func unset(ctx context.Context, p *Proc) int {
	funcsOnly := false
	varsOnly := false
	args := p.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-f":
			funcsOnly = true
		case "-v":
			varsOnly = true
		case "--":
			args = args[1:]
			goto doneFlags
		case "-n":
		default:
			if p.Sh.Dialect == DialectKsh {
				p.Warnf("unset: %s: unknown option", args[0][:2])
				printf(p.Stderr, "Usage: unset [-nfv] name...\n")
				return 2
			}
			return p.usage(args[0][:min(2, len(args[0]))], "unset [-f] [-v] [-n] [name ...]")
		}
		args = args[1:]
	}
doneFlags:
	sh := p.Sh
	for _, k := range args {
		if name, _, _ := strings.Cut(k, "["); !funcsOnly && !syntax.ValidName(name) && sh.Dialect != DialectBash && sh.Dialect != DialectAsh {
			return p.badName(k, k)
		}
		if name, index, ok := subscripted(k); ok && !funcsOnly {
			sh.unsetElem(ctx, name, index)
			continue
		}
		if !funcsOnly && sh.readonly[k] {
			switch sh.Dialect {
			case DialectKsh:
				p.Warnf("unset: warning: %s: is read only", k)
				return 1
			case DialectBash:
				p.Warnf("unset: %s: cannot unset: readonly variable", k)
				return 1
			case DialectAsh: // FreeBSD's sh fails silently
				return 1
			default:
				return sh.assignReadonly(p.Stderr, "unset", k, false)
			}
		}
		if !funcsOnly {
			delete(sh.Vars, k)
			delete(sh.arrays, k)
			delete(sh.attrs, k)
			delete(sh.Export, k)
		}
		if _, known := sh.funcs[k]; known && !varsOnly {
			delete(p.Sh.funcs, k)
		}
	}
	return 0
}

func shift(_ context.Context, p *Proc) int {
	n, ok := p.number(1)
	s := p.Sh
	switch {
	case !ok && s.Dialect == DialectBash && s.Bash.atLeast(5, 3), !ok && s.Dialect == DialectDash, !ok && s.Dialect == DialectAsh:
		return 2
	case ok && n < 0 && s.Dialect == DialectBash:
		p.Warnf("shift: %d: shift count out of range", n)
		return 1
	case ok && n < 0 && s.Dialect == DialectDash:
		p.Warnf("shift: Illegal number: %d", n)
		return 2
	case !ok || n < 0:
		return 1
	default:
	}
	if n > len(s.Params)-1 {
		switch s.Dialect {
		case DialectBash:
			if s.posixMode() {
				p.Warnf("shift: %s: shift count out of range", p.Args[min(1, len(p.Args)-1)])
			}
			return 1
		case DialectAsh:
			if s.netbsd {
				p.Warnf("shift: can't shift that many")
				return 2
			}
			return 1
		case DialectKsh:
			if len(p.Args) < 2 {
				p.Warnf("shift: (null): bad number")
				return 1
			}
			p.Warnf("shift: %d: bad number", n)
			return 1
		case DialectDash:
			p.Warnf("shift: can't shift that many")
			return 2
		default:
		}
		p.Warnf("cannot shift")
		return 1
	}
	s.Params = append([]string{s.Params[0]}, s.Params[1+n:]...)
	return 0
}

func typ(ctx context.Context, p *Proc) int {
	if p.Sh.Dialect == DialectBash {
		return bashType(p)
	}
	if p.Sh.korn {
		q := *p
		q.Args = append([]string{"whence", "-v"}, p.Args[1:]...)
		return whence(ctx, &q)
	}
	status := 0
	for _, name := range p.Args[1:] {
		if strings.HasPrefix(name, "-") && !p.Sh.almquist() {
			continue
		}
		value, aliased := p.Sh.Aliases[name]
		switch file, err := p.Sh.lookPath(name); {
		case aliased && p.Sh.Dialect == DialectBash:
			printf(p.Stdout, "%s is aliased to `%s'\n", name, value)
		case aliased:
			printf(p.Stdout, "%s is an alias for %s\n", name, value)
		case p.Sh.funcs[name] != nil:
			switch p.Sh.Dialect {
			case DialectBash:
				printf(p.Stdout, "%s is a function\n%s", name, p.Sh.functionText(name))
			case DialectDash, DialectAsh:
				printf(p.Stdout, "%s is a shell function\n", name)
			default:
				printf(p.Stdout, "%s is a function\n", name)
			}
		case p.Sh.builtin(name) != nil:
			if p.Sh.Dialect == DialectAsh && specialBuiltins[name] {
				printf(p.Stdout, "%s is a special shell builtin\n", name)
				continue
			}
			printf(p.Stdout, "%s is a shell builtin\n", name)
		case syntax.IsKeyword(name):
			if p.Sh.almquist() {
				printf(p.Stdout, "%s is a shell keyword\n", name)
			} else {
				printf(p.Stdout, "%s is a keyword\n", name)
			}
		case err == nil:
			if _, hashed := p.Sh.hashed[name]; hashed && p.Sh.almquist() {
				printf(p.Stdout, "%s is a tracked alias for %s\n", name, file)
			} else {
				printf(p.Stdout, "%s is %s\n", name, file)
			}
		default:
			switch p.Sh.Dialect {
			case DialectDash, DialectAsh:
				printf(p.Stdout, "%s: not found\n", name)
				status = 127
			default:
				printf(p.Stdout, "%s not found\n", name)
				status = 1
			}
		}
	}
	return status
}

// bashType is bash's type.
func bashType(p *Proc) int {
	all, word, files, noFuncs := false, false, false, false
	args := p.Args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		for _, c := range args[0][1:] {
			switch c {
			case 'a':
				all = true
			case 't':
				word = true
			case 'p':
				files = true
			case 'P':
				files, noFuncs = true, true
			case 'f':
				noFuncs = true
			default:
				return p.usage("-"+string(c), "type [-afptP] name [name ...]")
			}
		}
		args = args[1:]
	}
	status := 0
	for _, name := range args {
		if p.bashTypeOf(name, all, word, files, noFuncs) {
			continue
		}
		if !word && !files {
			p.Warnf("%s: %s: not found", p.Args[0], name)
		}
		status = 1
	}
	return status
}

// bashTypeOf prints what name is, as type's options ask for, and reports
// whether it is anything.
func (p *Proc) bashTypeOf(name string, all, word, files, noFuncs bool) (found bool) {
	s := p.Sh
	say := func(kind, text string) {
		if found && !all {
			return
		}
		found = true
		switch {
		case word:
			p.Printf("%s\n", kind)
		case !files:
			p.Printf("%s is %s", name, text)
		default:
		}
	}
	if files && noFuncs {
		all = true // as files are all that count
	} else {
		if value, ok := s.Aliases[name]; ok && s.shopt("expand_aliases") {
			say("alias", "aliased to `"+value+"'\n")
		}
		if syntax.IsKeyword(name) {
			say("keyword", "a shell keyword\n")
		}
		if s.funcs[name] != nil && !noFuncs {
			say("function", "a function\n"+s.functionText(name))
		}
		if s.builtin(name) != nil || slices.Contains(bashBuiltinNames, name) {
			say("builtin", "a shell builtin\n")
		}
	}
	for _, file := range s.allPaths(name) {
		if found && !all {
			break
		}
		found = true
		switch {
		case word:
			p.Printf("file\n")
		case files:
			p.Printf("%s\n", file)
		default:
			if _, hashed := s.hashed[name]; hashed && !all {
				file = "hashed (" + file + ")"
			}
			p.Printf("%s is %s\n", name, file)
		}
		if files && noFuncs {
			break
		}
	}
	return found
}

// allPaths returns every program PATH has for name.
func (s *Shell) allPaths(name string) []string {
	if strings.Contains(name, "/") {
		if file, err := s.lookPath(name); err == nil {
			return []string{file}
		}
		return nil
	}
	var out []string
	for dir := range strings.SplitSeq(s.Vars["PATH"], ":") {
		if orig, _, err := s.lookPathResolved(name, dir); err == nil {
			out = append(out, orig)
		}
	}
	return out
}

// cdUsage is bash's synopsis of cd.
func (s *Shell) cdUsage() string {
	switch {
	case s.Bash.atLeast(5, 3):
		return "cd [-L|[-P [-e]]] [-@] [dir]"
	case s.Bash.atLeast(4, 3):
		return "cd [-L|[-P [-e]] [-@]] [dir]"
	case s.Bash.atLeast(4, 2):
		return "cd [-L|[-P [-e]]] [dir]"
	default:
		return "cd [-L|-P] [dir]"
	}
}

func commandBuiltin(ctx context.Context, p *Proc) int {
	args := p.Args[1:]
	mode := ""
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-v":
			mode = "v"
		case "-V":
			mode = "V"
		case "--":
			args = args[1:]
			goto runCmd
		case "-p", "-x":
		default:
			opt := args[0][:min(2, len(args[0]))]
			if strings.Trim(args[0], "-pvV") == "" {
				mode = strings.Trim(args[0], "-p")[:1]
				break
			}
			if p.Sh.ksh93 {
				p.Warnf("command: %s: unknown option", opt)
				printf(p.Stderr, "Usage: command [-pvxV] [command [arg ...]]\n")
				return 2
			}
			if p.Sh.almquist() || p.Sh.Dialect == DialectBash {
				return p.usage(opt, "command [-pVv] command [arg ...]")
			}
		}
		args = args[1:]
	}
runCmd:
	if mode != "" && p.Sh.netbsd {
		return p.netbsdDescribe(args, mode == "v")
	}
	if mode != "" && len(args) != 1 && p.Sh.Dialect == DialectAsh {
		p.Warnf("command: wrong number of arguments")
		return 2
	}
	if len(args) == 0 {
		return 0
	}
	if mode == "V" && p.Sh.Dialect == DialectBash {
		q := *p
		q.Args = append([]string{"command"}, args...)
		return bashType(&q)
	}
	if mode == "v" || mode == "V" {
		if p.Sh.Dialect == DialectDash || p.Sh.Dialect == DialectBusyBox {
			args = args[:1] // the rest it ignores
		}
		status := 0
		for _, name := range args {
			file, err := p.Sh.lookPath(name)
			isBuiltin := p.Sh.builtin(name) != nil
			isFunc := p.Sh.funcs[name] != nil
			switch {
			case isFunc:
				if mode == "v" {
					printf(p.Stdout, "%s\n", name)
				} else {
					printf(p.Stdout, "%s is a function\n", name)
				}
			case isBuiltin:
				if mode == "v" {
					printf(p.Stdout, "%s\n", name)
				} else {
					printf(p.Stdout, "%s is a shell builtin\n", name)
				}
			case syntax.IsKeyword(name):
				if mode == "v" {
					printf(p.Stdout, "%s\n", name)
				} else {
					what := "shell keyword"
					if p.Sh.ksh93 {
						what = "keyword"
					}
					printf(p.Stdout, "%s is a %s\n", name, what)
				}
			case err == nil:
				if mode == "v" {
					printf(p.Stdout, "%s\n", file)
				} else {
					if _, hashed := p.Sh.hashed[name]; hashed && (p.Sh.almquist() && p.Sh.Dialect != DialectAsh || p.Sh.ksh93) {
						file = "a tracked alias for " + file
					}
					printf(p.Stdout, "%s is %s\n", name, file)
				}
			default:
				if mode == "V" && p.Sh.Dialect == DialectAsh {
					p.Printf("%s: not found\n", name)
				} else if mode == "V" {
					p.Warnf("command: %s: not found", name)
				}
				status = 1
				if p.Sh.plainAsh() {
					status = 127
				}
			}
		}
		return status
	}
	if b := p.Sh.builtin(args[0]); b != nil {
		sub := *p
		sub.Args, sub.command = args, true
		defer func(was bool) { p.Sh.viaCommand = was }(p.Sh.viaCommand)
		p.Sh.viaCommand = args[0] != "eval" && args[0] != "."
		return b(ctx, &sub)
	}
	return p.Sh.exec(ctx, args, p.Env, fds{in: p.Stdin, out: p.Stdout, err: p.Stderr})
}

func builtinCmd(ctx context.Context, p *Proc) int {
	if len(p.Args) < 2 {
		return 0
	}
	b := p.Sh.builtin(p.Args[1])
	if b == nil {
		if p.Sh.Dialect == DialectAsh {
			p.Warnf("%s: not found", p.Args[1])
			return 127
		}
		p.Warnf("builtin: %s: not a shell builtin", p.Args[1])
		return 1
	}
	sub := *p
	sub.Args = p.Args[1:]
	return b(ctx, &sub)
}

// builtin returns the shell's builtin command name, or nil. Korn shells
// (ksh, and the UNICOS and z/OS shells built on it) add whence and history.
func (s *Shell) builtin(name string) Command {
	if s.bourne() {
		return s.bourneCommand(name)
	}
	if s.netbsd {
		if b := netbsdBuiltin(name); b != nil {
			return b
		}
	}
	if (name == "alias" || name == "unalias") && s.Dialect != DialectCsh {
		if s.Aliases == nil {
			return nil
		}
		return aliasBuiltin
	}
	if s.korn {
		switch name {
		case "whence":
			return whence
		case "print":
			return kshPrint
		case "history", "hist":
			return kshHistory
		default:
		}
	}
	return builtin(name, s.Dialect)
}

// kshHistory is ksh's history alias, fc -l: the last 16 commands from
// the account's history file and this session, numbered.
func kshHistory(_ context.Context, p *Proc) int {
	lines := p.Sh.History
	if !p.Sh.interactive {
		lines = append(p.Sh.readHistoryFile(p.Sh.historyPath()), lines...)
	}
	for i := max(len(lines)-16, 0); i < len(lines); i++ {
		printf(p.Stdout, "%d\t%s\n", i+1, lines[i])
	}
	return 0
}

func killBuiltin(ctx context.Context, proc *Proc) int {
	args := proc.Args[1:]
	if len(args) == 0 {
		return proc.killUsage()
	}
	if args[0] == "-l" && len(args) > 1 {
		return proc.signalNamed(args[1:])
	}
	if args[0] == "-l" {
		proc.Printf("%s", proc.Sh.signalList())
		return 0
	}
	sig := "TERM"
	if strings.HasPrefix(args[0], "-") && args[0] != "--" {
		if (args[0] == "-s" || args[0] == "-n") && len(args) >= 2 {
			sig = normalizeKillSig(args[1])
			args = args[2:]
		} else {
			sig = normalizeKillSig(args[0][1:])
			args = args[1:]
		}
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if number, err := strconv.Atoi(sig); err == nil && number > 0 {
		names := proc.Sh.signalNames()
		if number < len(names) && names[number] != "" {
			sig = names[number]
		}
	}
	if proc.Sh.signalNumber(sig) < 0 && proc.Sh.trapName(sig) == "" {
		return proc.badSignal(sig)
	}
	if len(args) == 0 {
		return proc.killUsage()
	}
	status := 0
	for _, arg := range args {
		pid, err := strconv.Atoi(arg)
		if strings.HasPrefix(arg, "%") {
			j := proc.Sh.job(arg)
			if j == nil {
				if proc.Sh.Dialect == DialectBash {
					proc.Warnf("kill: %s: no such job", arg)
				} else {
					proc.Warnf("kill: No such job: %s", arg)
				}
				status = 1
				continue
			}
			pid, err = j.PID, nil
		}
		if err != nil {
			switch sh := proc.Sh; {
			case sh.Dialect == DialectBash && sh.Bash.atLeast(5, 3):
				proc.Warnf("kill: `%s': not a pid or valid job spec", arg)
			case sh.Dialect == DialectDash:
				proc.Warnf("kill: Illegal number: %s", arg)
				return 2
			case sh.Dialect == DialectAsh:
				proc.Warnf("kill: illegal process id: %s", arg)
				return 2
			case sh.Dialect == DialectBusyBox:
				proc.Warnf("kill: invalid number '%s'", arg)
			case sh.Dialect == DialectKsh:
				proc.Warnf("kill: %s: Arguments must be %%job, process ids, or job pool names", arg)
			default:
				proc.Warnf("kill: %s: arguments must be process or job IDs", arg)
			}
			status = 1
			continue
		}
		if why := proc.Sh.signal(ctx, pid, sig); why != "" {
			proc.Sh.killFailed(proc, pid, why)
			status = 1
		}
		if proc.Sh.Exited { // by the signal, or the trap it ran
			return proc.Sh.Status
		}
	}
	return status
}

// signal sends the signal sig to the process pid and returns why it could
// not, or "".
func (s *Shell) signal(ctx context.Context, pid int, sig string) string {
	if found, why := s.FS.Workload().Signal(pid, sig, s.FS.User, s.FS.Superuser()); found {
		return why
	}
	svc, _ := s.FS.Meta("session:service") // matches env.MetaService
	switch {
	case s.kill(pid, sig):
	case pid == s.PID && s.forked: // from a subshell
		if _, trapped := s.inherited[sig]; !trapped && killSigTerminatesShell(sig, s.TTY != nil) {
			if s.procs.ended == nil {
				s.procs.ended = make(map[int]int)
			}
			s.procs.ended[pid] = 128 + max(s.signalNumber(sig), 1)
		}
	case pid == s.PID || pid == s.forkPID && pid > 0:
		if cmd, trapped := s.traps[sig]; trapped && sig != "KILL" && sig != "STOP" {
			s.runTrap(ctx, cmd, fds{in: s.Stdin, out: s.Stdout, err: s.Stderr})
		} else if killSigTerminatesShell(sig, s.TTY != nil) {
			s.Exited, s.Status = true, 128+max(s.signalNumber(sig), 1)
			if sig == "KILL" || s.Dialect != DialectBash && s.Dialect != DialectKsh {
				delete(s.traps, "EXIT")
			}
		}
	case pid == s.PID-1 && svc == "ssh":
		if killSigTerminatesDaemon(sig) {
			s.Exited = true
		}
	case pid == 1 && s.FS.Superuser():
		// init exists everywhere and ignores signals it has no handler for.
	case pid == 1:
		return "Operation not permitted"
	default:
		return "No such process"
	}
	return ""
}

func normalizeKillSig(s string) string {
	s = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "SIG")
	switch s {
	case "", "15":
		return "TERM"
	case "1":
		return "HUP"
	case "2":
		return "INT"
	case "3":
		return "QUIT"
	case "6":
		return "ABRT"
	case "9":
		return "KILL"
	case "11":
		return "SEGV"
	case "13":
		return "PIPE"
	case "14":
		return "ALRM"
	default:
		return s
	}
}

func killSigTerminatesDaemon(sig string) bool {
	switch sig {
	case "TERM", "KILL", "HUP", "INT", "QUIT", "ABRT", "ALRM", "SEGV", "PIPE", "BUS", "SYS":
		return true
	default:
		return false
	}
}

func killSigTerminatesShell(sig string, interactive bool) bool {
	switch sig {
	case "KILL", "HUP", "ABRT", "ALRM", "SEGV", "BUS", "USR1", "USR2", "PIPE", "FPE", "ILL", "TRAP", "SYS", "XCPU", "XFSZ", "VTALRM", "PROF":
		return true
	case "TERM", "INT", "QUIT":
		return !interactive
	default:
		return false
	}
}

// killFailed reports why kill(2) failed for pid, worded as the shell does.
func (s *Shell) killFailed(p *Proc, pid int, why string) {
	switch s.Dialect {
	case DialectCsh:
		p.Errorf("%d: %s.", pid, why)
	case DialectBusyBox:
		p.Warnf("kill: can't kill pid %d: %s", pid, why)
	case DialectBash:
		p.Warnf("kill: (%d) - %s", pid, why)
	case DialectDash:
		p.Warnf("kill: %s\n", why) // blank line and all
	case DialectKsh:
		printf(p.Stderr, "kill: %d: %s\n", pid, strings.ToLower(why[:1])+why[1:])
	default:
		p.Warnf("kill: %d: %s", pid, why)
	}
}

// killUsage prints the synopsis of kill and returns its status.
func (p *Proc) killUsage() int {
	switch p.Sh.Dialect {
	case DialectBash:
		printf(p.Stderr, "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n")
	case DialectDash:
		p.Warnf("kill: Usage: kill [-s sigspec | -signum | -sigspec] [pid | job]... or\nkill -l [exitstatus]")
	case DialectBusyBox:
		p.Warnf("kill: you need to specify whom to kill")
		return 1
	case DialectAsh:
		printf(p.Stderr, "usage: kill [-s signal_name] pid ...\n       kill -l [exit_status]\n"+
			"       kill -signal_name pid ...\n       kill -signal_number pid ...\n")
	case DialectKsh:
		printf(p.Stderr, "Usage: kill [-lL] [-n signum] [-s signame] job ...\n   Or: kill [ options ] -l [arg ...]\n")
	default:
		p.Warnf("kill: usage: kill [ -s signame | -signum | -signame ] { job | pid | pgrp } ...\n\tkill -l [ exit_status ... ]")
		return 1
	}
	return 2
}

// badSignal reports the name of a signal there is none of and returns kill's
// status.
func (p *Proc) badSignal(sig string) int {
	switch p.Sh.Dialect {
	case DialectBash:
		p.Warnf("kill: %s: invalid signal specification", sig)
		return 1
	case DialectDash:
		p.Warnf("kill: Illegal option -%.1s", sig)
	case DialectAsh:
		p.Warnf("kill: unknown signal %s; valid signals:\n%s", sig, strings.TrimSuffix(p.Sh.signalList(), "\n"))
	case DialectBusyBox:
		p.Warnf("kill: bad signal name '%s'", sig)
		return 1
	case DialectKsh:
		for _, c := range sig {
			if !strings.ContainsRune("lLns", c) {
				p.Warnf("kill: -%c: unknown option", c)
			}
		}
		return p.killUsage()
	default:
		p.Warnf("kill: bad signal `%s'", sig)
		return 1
	}
	return 2
}

// signalNamed prints the names of signals given by number, or by the exit
// status they lead to, and the other way round.
func (p *Proc) signalNamed(args []string) int {
	names := p.Sh.signalNames()
	for _, arg := range args {
		n, err := strconv.Atoi(arg)
		if err == nil && n > 128 {
			n -= 128
		}
		switch {
		case err == nil && n > 0 && n < len(names):
			p.Printf("%s\n", names[n])
		case err != nil && p.Sh.signalNumber(normalizeKillSig(arg)) > 0:
			p.Printf("%d\n", p.Sh.signalNumber(normalizeKillSig(arg)))
		default:
			return p.badSignal(arg)
		}
	}
	return 0
}

// backslashed quotes s as bash's printf %q does.
func backslashed(s string) string {
	if s == "" {
		return "''"
	}
	plain := true
	for i := range len(s) {
		if s[i] < ' ' || s[i] >= 0x7f {
			plain = false
		}
	}
	var b strings.Builder
	if !plain {
		b.WriteString("$'")
		for i := range len(s) {
			c := s[i]
			if j := strings.IndexByte("\a\b\x1b\f\n\r\t\v'\\", c); j >= 0 {
				b.WriteString("\\" + `abEfnrtv'\`[j:j+1])
			} else if c < ' ' || c >= 0x7f {
				fmt.Fprintf(&b, "\\%03o", c)
			} else {
				b.WriteByte(c)
			}
		}
		return b.String() + "'"
	}
	for i := range len(s) {
		if strings.IndexByte(" \t'\"\\|&;()<>!{}*[]?^$`,", s[i]) >= 0 || (s[i] == '#' || s[i] == '~') && i == 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func enableBuiltin(_ context.Context, p *Proc) int {
	showDisabled := false
	names := make([]string, 0)
	stopFlags := false
	for _, arg := range p.Args[1:] {
		if !stopFlags && arg == "--" {
			stopFlags = true
			continue
		}
		if !stopFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'n':
					showDisabled = true
				case 'a', 'p', 's':
				default:
					p.Warnf("enable: -%c: invalid option", ch)
					return 2
				}
			}
			continue
		}
		names = append(names, arg)
	}
	if len(names) == 0 {
		if showDisabled {
			return 0
		}
		for _, name := range bashBuiltinNames {
			printf(p.Stdout, "enable %s\n", name)
		}
		return 0
	}
	status := 0
	for _, name := range names {
		if !slices.Contains(bashBuiltinNames, name) {
			p.Warnf("enable: %s: not a shell builtin", name)
			status = 1
		}
	}
	return status
}
