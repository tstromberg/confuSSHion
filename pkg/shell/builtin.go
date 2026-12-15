package shell

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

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
	case ":", "hash", "trap", "wait", "true":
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
		if dialect == DialectBash {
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
	case "shopt":
		if dialect == DialectBash {
			return func(context.Context, *Proc) int { return 0 }
		}
		return nil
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
		return nil
	}
}

func pwd(_ context.Context, p *Proc) int {
	p.Printf("%s\n", p.Sh.Dir)
	return 0
}

func times(_ context.Context, p *Proc) int {
	p.Printf("0m0.04s 0m0.07s\n0m0.12s 0m0.21s\n")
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
				proc.Warnf("cd: OLDPWD not set")
				return 1
			}
			printDir = true
		}
	default:
		switch sh.Dialect {
		case DialectBash:
			proc.Warnf("cd: too many arguments")
			return 1
		case DialectAsh:
			proc.Warnf("cd: too many arguments")
			return 2
		default:
			proc.Warnf("cd: bad argument count")
			return 1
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
	case DialectPOSIX, DialectAsh:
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
			s.depth++
			s.eval(ctx, string(data), fds{in: p.Stdin, out: p.Stdout, err: p.Stderr})
			s.depth--
			return s.Status
		}
	}
	switch s.Dialect {
	case DialectBash:
		p.Warnf("%s: %s: No such file or directory", p.Args[0], name)
	case DialectDash:
		p.Warnf("%s: cannot open %s: No such file", p.Args[0], name)
		return 2
	case DialectAsh:
		p.Warnf("%s: cannot open %s: No such file or directory", p.Args[0], name)
		return 127
	default:
		p.Warnf("%s: not found", name)
	}
	return 1
}

func eval(ctx context.Context, p *Proc) int {
	if p.Sh.depth >= maxDepth {
		p.Warnf("eval: maximum recursion depth exceeded")
		return 1
	}
	p.Sh.depth++
	p.Sh.eval(ctx, strings.Join(p.Args[1:], " "), fds{in: p.Stdin, out: p.Stdout, err: p.Stderr})
	p.Sh.depth--
	return p.Sh.Status
}

func execBuiltin(ctx context.Context, p *Proc) int {
	if len(p.Args) < 2 {
		return 0
	}
	status := p.Sh.exec(ctx, p.Args[1:], p.Env, fds{in: p.Stdin, out: p.Stdout, err: p.Stderr})
	p.Sh.Exited = true
	return status
}

func exit(_ context.Context, p *Proc) int {
	if p.Sh.atPrompt && p.Sh.Dialect == DialectBash {
		printf(p.Stderr, "%s\n", p.Sh.exitWord())
	}
	n, ok := p.number(p.Sh.Status)
	p.Sh.Exited = true
	if !ok {
		switch {
		case p.Sh.Dialect == DialectBash && !p.Sh.Bash.atLeast(4, 0):
			return 255
		case p.Sh.Dialect == DialectBash || p.Sh.Dialect == DialectDash || p.Sh.Dialect == DialectAsh:
			return 2
		default:
			return 1
		}
	}
	return n & 0xff
}

func ret(_ context.Context, p *Proc) int {
	n, ok := p.number(p.Sh.Status)
	if !ok {
		return 2
	}
	p.Sh.ret = true
	return n & 0xff
}

func loopControl(_ context.Context, p *Proc) int {
	n, ok := p.number(1)
	if !ok || n <= 0 {
		return 1
	}
	if p.Args[0] == "break" {
		p.Sh.brk = n
	} else {
		p.Sh.cont = n
	}
	return 0
}

// export handles export/readonly when invoked indirectly (e.g. via builtin).
func export(_ context.Context, p *Proc) int {
	s := p.Sh
	if len(p.Args) == 1 {
		s.printVars(p.Stdout, p.Args[0])
		return 0
	}
	status := 0
	for _, arg := range p.Args[1:] {
		if arg == "-p" {
			s.printVars(p.Stdout, p.Args[0])
			continue
		}
		name, val, hasEq := strings.Cut(arg, "=")
		if !syntax.ValidName(name) {
			p.Warnf("%s: `%s': not a valid identifier", p.Args[0], arg)
			status = 1
			continue
		}
		if hasEq && s.readonly[name] {
			return s.assignReadonly(p.Stderr, p.Args[0], name, false)
		}
		if hasEq {
			s.Vars[name] = val
		}
		if p.Args[0] == "export" {
			s.Export[name] = true
		} else {
			s.markReadonly(name)
		}
	}
	return status
}

func unset(_ context.Context, p *Proc) int {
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
		default:
		}
		args = args[1:]
	}
doneFlags:
	sh := p.Sh
	for _, k := range args {
		if !funcsOnly && sh.readonly[k] {
			switch sh.Dialect {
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
			delete(p.Sh.Vars, k)
			delete(p.Sh.Arrays, k)
			delete(p.Sh.Export, k)
		}
		if !varsOnly {
			delete(p.Sh.funcs, k)
		}
	}
	return 0
}

func set(_ context.Context, p *Proc) int {
	s := p.Sh
	args := p.Args[1:]
	if len(args) == 0 {
		for _, k := range slices.Sorted(maps.Keys(s.Vars)) {
			printf(p.Stdout, "%s=%s\n", k, s.Vars[k])
		}
		return 0
	}
	sawDashDash := false
	for len(args) > 0 && len(args[0]) > 1 && (args[0][0] == '-' || args[0][0] == '+') {
		if args[0] == "--" {
			sawDashDash = true
			args = args[1:]
			break
		}
		on := args[0][0] == '-'
		if args[0] == "-o" || args[0] == "+o" {
			if len(args) < 2 {
				s.printOptions(p.Stdout, on)
				return 0
			}
			s.setOption(args[1], on)
			args = args[2:]
			continue
		}
		for _, c := range []byte(args[0][1:]) {
			if name := optionLetters[c]; name != "" {
				s.setOption(name, on)
			}
		}
		args = args[1:]
	}
	if len(args) > 0 || sawDashDash {
		s.Params = append([]string{s.Params[0]}, args...)
	}
	return 0
}

func shift(_ context.Context, p *Proc) int {
	n, ok := p.number(1)
	if !ok || n < 0 {
		return 1
	}
	s := p.Sh
	if n > len(s.Params)-1 {
		switch s.Dialect {
		case DialectBash, DialectAsh:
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

func read(_ context.Context, p *Proc) int {
	args := p.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if args[0] == "-p" && len(args) >= 2 {
			args = args[2:]
			continue
		}
		if args[0] == "--" {
			args = args[1:]
			break
		}
		args = args[1:] // -r, -s, etc.
	}

	var line []byte
	var ch [1]byte
	var err error
	for { // one byte at a time, so as not to consume input past the line
		var n int
		n, err = p.Stdin.Read(ch[:])
		if n == 1 {
			if ch[0] == '\n' {
				break
			}
			line = append(line, ch[0])
		}
		if err != nil {
			break
		}
	}

	names := args
	if len(names) == 0 {
		names = []string{"REPLY"}
	}
	fields := strings.FieldsFunc(string(line), func(r rune) bool { return strings.ContainsRune(p.Sh.Vars["IFS"], r) })
	for i, k := range names {
		switch {
		case i == len(names)-1 && i < len(fields):
			p.Sh.Vars[k] = strings.Join(fields[i:], " ")
		case i < len(fields):
			p.Sh.Vars[k] = fields[i]
		default:
			p.Sh.Vars[k] = ""
		}
	}
	if err != nil && len(line) == 0 {
		return 1
	}
	return 0
}

func typ(_ context.Context, p *Proc) int {
	status := 0
	for _, name := range p.Args[1:] {
		if strings.HasPrefix(name, "-") {
			continue
		}
		value, aliased := p.Sh.Aliases[name]
		switch file, err := p.Sh.lookPath(name); {
		case aliased:
			printf(p.Stdout, "%s is aliased to `%s'\n", name, value)
		case p.Sh.funcs[name] != nil:
			printf(p.Stdout, "%s is a function\n", name)
		case p.Sh.builtin(name) != nil:
			printf(p.Stdout, "%s is a shell builtin\n", name)
		case syntax.IsKeyword(name):
			if p.Sh.Dialect == DialectBash {
				printf(p.Stdout, "%s is a shell keyword\n", name)
			} else {
				printf(p.Stdout, "%s is a keyword\n", name)
			}
		case err == nil:
			printf(p.Stdout, "%s is %s\n", name, file)
		default:
			switch p.Sh.Dialect {
			case DialectBash:
				p.Warnf("type: %s: not found", name)
				status = 1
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
		default: // -p and unknown flags
		}
		args = args[1:]
	}
runCmd:
	if len(args) == 0 {
		return 0
	}
	if mode == "v" || mode == "V" {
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
					printf(p.Stdout, "%s is a shell keyword\n", name)
				}
			case err == nil:
				if mode == "v" {
					printf(p.Stdout, "%s\n", file)
				} else {
					printf(p.Stdout, "%s is %s\n", name, file)
				}
			default:
				if mode == "V" {
					p.Warnf("command: %s: not found", name)
				}
				status = 1
				if p.Sh.Dialect == DialectDash || p.Sh.Dialect == DialectAsh {
					status = 127
				}
			}
		}
		return status
	}
	if b := p.Sh.builtin(args[0]); b != nil {
		sub := *p
		sub.Args = args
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
	if s.korn {
		switch name {
		case "whence":
			return whence
		case "history":
			return kshHistory
		default:
		}
	}
	return builtin(name, s.Dialect)
}

// whence is ksh's whence: with -v it answers as type does; otherwise it
// prints what the name runs, a path for programs, and nothing if unknown.
func whence(ctx context.Context, p *Proc) int {
	if slices.Contains(p.Args[1:], "-v") {
		return typ(ctx, p)
	}
	status := 0
	for _, name := range p.Args[1:] {
		if strings.HasPrefix(name, "-") {
			continue
		}
		value, aliased := p.Sh.Aliases[name]
		switch file, err := p.Sh.lookPath(name); {
		case aliased:
			printf(p.Stdout, "%s\n", value)
		case p.Sh.funcs[name] != nil || p.Sh.builtin(name) != nil || syntax.IsKeyword(name):
			printf(p.Stdout, "%s\n", name)
		case err == nil:
			printf(p.Stdout, "%s\n", file)
		default:
			status = 1
		}
	}
	return status
}

// kshHistory is ksh's history alias, fc -l: the last 16 commands from
// $HISTFILE (default ~/.sh_history) and this session, numbered.
func kshHistory(_ context.Context, p *Proc) int {
	file := p.Sh.Vars["HISTFILE"]
	if file == "" {
		file = path.Join(p.Sh.Vars["HOME"], ".sh_history")
	}
	var lines []string
	if data, err := p.Sh.FS.ReadFile(file); err == nil {
		lines = strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	}
	lines = append(lines, p.Sh.History...)
	for i := max(len(lines)-16, 0); i < len(lines); i++ {
		printf(p.Stdout, "%d\t%s\n", i+1, lines[i])
	}
	return 0
}

func historyBuiltin(_ context.Context, p *Proc) int {
	args := p.Args[1:]
	quietOp := false
	var rest []string
	for _, arg := range args {
		if len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'c':
					p.Sh.History = nil
					quietOp = true
				case 'a', 'n', 'r', 'w':
					quietOp = true
				default:
				}
			}
			continue
		}
		rest = append(rest, arg)
	}
	if quietOp {
		return 0
	}
	start := 0
	if len(rest) > 0 {
		if n, err := strconv.Atoi(rest[0]); err == nil && n >= 0 && n < len(p.Sh.History) {
			start = len(p.Sh.History) - n
		}
	}
	for i := start; i < len(p.Sh.History); i++ {
		printf(p.Stdout, "%5d  %s\n", i+1, p.Sh.History[i])
	}
	return 0
}

func jobsBuiltin(_ context.Context, p *Proc) int {
	jobs := p.Sh.Jobs()
	for i, job := range jobs {
		mark := " " // the current job is +, the one before it -
		switch i {
		case len(jobs) - 1:
			mark = "+"
		case len(jobs) - 2:
			mark = "-"
		default:
		}
		width := 24 // bash 5.3 widened the state column
		if p.Sh.Bash.atLeast(5, 3) {
			width = 27
		}
		printf(p.Stdout, "[%d]%s  %-*s%s &\n", i+1, mark, width, "Running", job.Cmd)
	}
	return 0
}

func killBuiltin(_ context.Context, p *Proc) int {
	args := p.Args[1:]
	if len(args) == 0 {
		p.Warnf("kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]")
		return 2
	}
	if args[0] == "-l" {
		p.Printf("%s", p.Sh.signalList())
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
	svc, _ := p.Sh.FS.Meta("session:service") // matches env.MetaService
	status := 0
	for _, arg := range args {
		pid, err := strconv.Atoi(strings.TrimPrefix(arg, "%"))
		if err != nil {
			p.Warnf("kill: %s: arguments must be process or job IDs", arg)
			status = 1
			continue
		}
		switch {
		case p.Sh.Kill(pid):
		case pid == p.Sh.PID:
			if killSigTerminatesShell(sig, p.Sh.TTY != nil) {
				p.Sh.Exited = true
			}
		case pid == p.Sh.PID-1 && svc == "ssh":
			if killSigTerminatesDaemon(sig) {
				p.Sh.Exited = true
			}
		case pid == 1 && p.Sh.FS.Superuser():
			// init exists everywhere and ignores signals it has no handler for.
		case pid == 1:
			p.Sh.killFailed(p, pid, "Operation not permitted")
			status = 1
		default:
			p.Sh.killFailed(p, pid, "No such process")
			status = 1
		}
	}
	return status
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
	case "KILL", "HUP", "ABRT", "ALRM", "SEGV", "BUS":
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
	default:
		p.Warnf("kill: (%d) - %s", pid, why)
	}
}

func printfBuiltin(_ context.Context, proc *Proc) int {
	args := proc.Args[1:]
	var targetVar string
	for len(args) > 0 {
		switch {
		case args[0] == "--":
			args = args[1:]
			goto parsedOpts
		case args[0] == "-v" && len(args) >= 2:
			targetVar = args[1]
			args = args[2:]
		default:
			goto parsedOpts
		}
	}
parsedOpts:
	if len(args) == 0 {
		return 0
	}
	format := args[0]
	vals := args[1:]
	valIdx := 0
	nextVal := func() string {
		if valIdx < len(vals) {
			v := vals[valIdx]
			valIdx++
			return v
		}
		return ""
	}
	var bad []string // arguments that are not the numbers their conversions need
	num := func() int64 {
		v := nextVal()
		n, ok := parsePrintfInt(v)
		if !ok {
			bad = append(bad, v)
		}
		return n
	}
	var out strings.Builder
	// POSIX printf repeats the format string until all arguments are consumed.
	for range 1024 {
		startIdx := valIdx
		stopped := runPrintfFormat(&out, format, nextVal, num)
		if stopped || valIdx >= len(vals) || valIdx == startIdx {
			break
		}
	}
	status := 0
	for _, v := range bad {
		if proc.Sh.Dialect == DialectBash {
			proc.Warnf("printf: %s: invalid number", v)
		} else {
			proc.Warnf("printf: %s: expected numeric value", v)
		}
		status = 1
	}
	if targetVar != "" {
		proc.Sh.Vars[targetVar] = out.String()
		return status
	}
	proc.Printf("%s", out.String())
	return status
}

// runPrintfFormat writes format once to out, taking string arguments from
// nextVal and numeric ones from num.
func runPrintfFormat(out *strings.Builder, format string, nextVal func() string, num func() int64) bool {
	for idx := 0; idx < len(format); idx++ {
		switch format[idx] {
		case '\\':
			var stopped bool
			idx, stopped = writePrintfEscape(out, format, idx)
			if stopped {
				return true
			}
		case '%':
			if idx+1 >= len(format) {
				out.WriteByte('%')
				continue
			}
			if format[idx+1] == '%' {
				out.WriteByte('%')
				idx++
				continue
			}
			var stopped bool
			idx, stopped = writePrintfSpec(out, format, idx, nextVal, num)
			if stopped {
				return true
			}
		default:
			out.WriteByte(format[idx])
		}
	}
	return false
}

func writePrintfEscape(out *strings.Builder, format string, idx int) (nextIdx int, stopped bool) {
	if idx+1 >= len(format) {
		out.WriteByte('\\')
		return idx, false
	}
	idx++
	switch format[idx] {
	case 'a':
		out.WriteByte('\a')
	case 'b':
		out.WriteByte('\b')
	case 'c':
		return idx, true
	case 'e', 'E':
		out.WriteByte(0x1b)
	case 'f':
		out.WriteByte('\f')
	case 'n':
		out.WriteByte('\n')
	case 'r':
		out.WriteByte('\r')
	case 't':
		out.WriteByte('\t')
	case 'v':
		out.WriteByte('\v')
	case '\\', '"', '\'':
		out.WriteByte(format[idx])
	case 'x':
		end := idx + 1
		for end < len(format) && end < idx+3 && isHex(format[end]) {
			end++
		}
		if end > idx+1 {
			if val, err := strconv.ParseUint(format[idx+1:end], 16, 8); err == nil {
				out.WriteByte(byte(val))
				return end - 1, false
			}
		}
		out.WriteString(`\x`)
	case '0', '1', '2', '3', '4', '5', '6', '7':
		end := idx + 1
		maxEnd := idx + 3
		if format[idx] == '0' {
			maxEnd = idx + 4
		}
		for end < len(format) && end < maxEnd && format[end] >= '0' && format[end] <= '7' {
			end++
		}
		if val, err := strconv.ParseUint(format[idx:end], 8, 8); err == nil {
			out.WriteByte(byte(val))
			return end - 1, false
		}
	default:
		out.WriteByte('\\')
		out.WriteByte(format[idx])
	}
	return idx, false
}

func writePrintfSpec(out *strings.Builder, format string, start int, nextVal func() string, num func() int64) (nextIdx int, stopped bool) {
	idx := start + 1
	var specBuf strings.Builder
	specBuf.WriteByte('%')
	for idx < len(format) && strings.ContainsRune("-+ #0123456789.*", rune(format[idx])) {
		if format[idx] == '*' {
			w := num()
			w = max(-4096, min(4096, w))
			specBuf.WriteString(strconv.FormatInt(w, 10))
		} else {
			specBuf.WriteByte(format[idx])
		}
		idx++
	}
	if idx >= len(format) {
		out.WriteString(format[start:])
		return idx, false
	}
	verb := format[idx]
	specBuf.WriteByte(verb)
	spec := sanitizePrintfSpec(specBuf.String())
	switch verb {
	case 's':
		fmt.Fprintf(out, spec, nextVal())
	case 'b':
		val := nextVal()
		var sub strings.Builder
		for j := 0; j < len(val); j++ {
			if val[j] == '\\' {
				var stop bool
				j, stop = writePrintfEscape(&sub, val, j)
				if stop {
					out.WriteString(sub.String())
					return idx, true
				}
			} else {
				sub.WriteByte(val[j])
			}
		}
		out.WriteString(sub.String())
	case 'q':
		out.WriteString(shellQuote(nextVal()))
	case 'd', 'i':
		goSpec := spec[:len(spec)-1] + "d"
		fmt.Fprintf(out, goSpec, num())
	case 'u':
		goSpec := spec[:len(spec)-1] + "d"
		fmt.Fprintf(out, goSpec, uint64(num())) //nolint:gosec // POSIX %u formats two's-complement unsigned
	case 'x', 'X', 'o':
		fmt.Fprintf(out, spec, uint64(num())) //nolint:gosec // POSIX hex/octal formats unsigned
	case 'f', 'F', 'e', 'E', 'g', 'G':
		f, _ := strconv.ParseFloat(strings.TrimSpace(nextVal()), 64) //nolint:errcheck // non-numeric formats as 0 in shell printf
		fmt.Fprintf(out, spec, f)
	case 'c':
		v := nextVal()
		if v != "" {
			out.WriteByte(v[0])
		}
	default:
		out.WriteString(spec)
	}
	return idx, false
}

// parsePrintfInt reads a printf numeric argument, reporting whether it was
// one. A missing argument counts as 0.
func parsePrintfInt(raw string) (int64, bool) {
	// POSIX printf: leading ' or " evaluates to the ASCII/Unicode code point of the following char.
	if len(raw) >= 2 && (raw[0] == '\'' || raw[0] == '"') {
		r, _ := utf8.DecodeRuneInString(raw[1:])
		return int64(r), true
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, true
	}
	if n, err := strconv.ParseInt(s, 0, 64); err == nil {
		return n, true
	}
	if u, err := strconv.ParseUint(s, 0, 64); err == nil {
		return int64(u), true //nolint:gosec // POSIX wraps large unsigned constants into 64-bit int
	}
	return 0, false
}

func isShellSafeRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("@%+=:,./-_", r)
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !isShellSafeRune(r) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// sanitizePrintfSpec rejects excessive field widths or precisions so an
// attacker cannot exhaust memory with e.g. printf '%999999999s' a.
func sanitizePrintfSpec(spec string) string {
	if len(spec) <= 2 {
		return spec
	}
	inner := spec[1 : len(spec)-1]
	for part := range strings.SplitSeq(inner, ".") {
		digits := strings.TrimLeft(part, "-+ #0")
		if len(digits) > 4 {
			return "%" + spec[len(spec)-1:]
		}
	}
	return spec
}

func umask(_ context.Context, p *Proc) int {
	if len(p.Args) == 1 {
		if p.Sh.Dialect == DialectBash || p.Sh.Dialect == DialectDash || p.Sh.Dialect == DialectAsh {
			printf(p.Stdout, "%04o\n", p.Sh.Umask)
		} else {
			printf(p.Stdout, "%03o\n", p.Sh.Umask)
		}
		return 0
	}
	val, err := strconv.ParseUint(p.Args[1], 8, 12)
	if err != nil {
		p.Warnf("umask: %s: octal number out of range", p.Args[1])
		return 1
	}
	p.Sh.Umask = int(val)
	return 0
}

var bashBuiltinNames = []string{
	".", ":", "[", "alias", "bg", "bind", "break", "builtin", "caller", "cd",
	"command", "compgen", "complete", "compopt", "continue", "declare", "dirs",
	"disown", "echo", "enable", "eval", "exec", "exit", "export", "false", "fc",
	"fg", "getopts", "hash", "help", "history", "jobs", "kill", "let", "local",
	"logout", "mapfile", "popd", "printf", "pushd", "pwd", "read", "readarray",
	"readonly", "return", "set", "shift", "shopt", "source", "suspend", "test",
	"times", "trap", "true", "type", "typeset", "ulimit", "umask", "unalias",
	"unset", "wait",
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
