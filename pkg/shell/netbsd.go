package shell

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// NetBSD's /bin/sh and FreeBSD's both descend from the Almquist shell of
// 4.4BSD. Here it is DialectAsh with s.netbsd set, and what follows are the
// builtins that have grown apart, as of NetBSD 10.

// netbsdOptions are its set -o options.
const netbsdOptions = `allexport cdprint emacs errexit fork ignoreeof interactive local_lineno login monitor noclobber
	noexec noglob nolog nopriv notify nounset pipefail posix promptcmds quietprofile stdin tabcomplete trackall verbose vi
	xlock xtrace`

// netbsdLimits are the resources ulimit knows, in the order it lists them,
// with the kernel's defaults on a VAX of 64 MB.
var netbsdLimits = []struct {
	name, units, value string
	flag               byte
}{
	{"time", "seconds", "unlimited", 't'},
	{"file", "blocks", "unlimited", 'f'},
	{"data", "kbytes", "131072", 'd'},
	{"stack", "kbytes", "512", 's'},
	{"coredump", "blocks", "unlimited", 'c'},
	{"memory", "kbytes", "56124", 'm'},
	{"locked memory", "kbytes", "18708", 'l'},
	{"thread", "threads", "2048", 'r'},
	{"process", "processes", "148", 'p'},
	{"nofiles", "descriptors", "128", 'n'},
	{"vmemory", "kbytes", "unlimited", 'v'},
	{"sbsize", "bytes", "unlimited", 'b'},
}

// netbsdBuiltin returns NetBSD's own version of the builtin name, if it
// differs from FreeBSD's.
func netbsdBuiltin(name string) Command {
	switch name {
	case "alias", "unalias":
		return netbsdAlias
	case "cd", "chdir":
		return netbsdCd
	case "trap":
		return netbsdTrap
	case "type":
		return netbsdType
	case "ulimit":
		return netbsdUlimit
	case "umask":
		return netbsdUmask
	default:
		return nil
	}
}

// netbsdQuote quotes v as print_quoted does.
func netbsdQuote(v string) string {
	switch {
	case v == "":
		return "''"
	case !strings.ContainsAny(v, "|&;<>()$`\\\"' \t\n*?[]#~=%"):
		return v
	default:
	}
	var b strings.Builder
	for i, part := range strings.Split(v, "'") {
		if i > 0 {
			b.WriteString(`\'`)
		}
		if part != "" {
			b.WriteString("'" + part + "'")
		}
	}
	return b.String()
}

// netbsdErrmsg words the failure of a system call as errmsg does.
func netbsdErrmsg(err error, missing string) string {
	switch {
	case errors.Is(err, vfs.ErrNotExist), errors.Is(err, vfs.ErrNotDir):
		return missing
	case errors.Is(err, vfs.ErrIsDir):
		return "is a directory"
	case errors.Is(err, vfs.ErrPerm):
		return "permission denied"
	case errors.Is(err, vfs.ErrExist):
		return "file exists"
	case errors.Is(err, vfs.ErrNoSpace):
		return "file system full"
	default:
		return Strerror(err)
	}
}

// unknownOption reports an option the builtin does not have.
func (p *Proc) unknownOption(c byte) int {
	p.Warnf("%s: Unknown option -%c", p.Args[0], c)
	return 2
}

// letters takes the options of a builtin, all of them in known, off args.
func (p *Proc) letters(known string) (given string, args []string, ok bool) {
	var found []byte
	args = p.Args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		opts := args[0][1:]
		args = args[1:]
		if opts == "-" {
			break
		}
		for _, c := range []byte(opts) {
			if strings.IndexByte(known, c) < 0 {
				p.unknownOption(c)
				return "", nil, false
			}
			found = append(found, c)
		}
	}
	return string(found), args, true
}

func netbsdAlias(_ context.Context, p *Proc) int {
	s := p.Sh
	show := func(name string) { p.Printf("alias %s=%s\n", name, netbsdQuote(s.Aliases[name])) }
	status := 0
	if p.Args[0] == "unalias" {
		given, args, ok := p.letters("a")
		if !ok {
			return 2
		}
		if given != "" {
			clear(s.Aliases)
			return 0
		}
		for _, name := range args {
			if _, known := s.Aliases[name]; !known {
				status = 1
			}
			delete(s.Aliases, name)
		}
		return status
	}
	if len(p.Args) == 1 {
		for _, name := range slices.Sorted(maps.Keys(s.Aliases)) {
			show(name)
		}
	}
	for _, arg := range p.Args[1:] {
		name, value, assign := strings.Cut(arg, "=")
		_, known := s.Aliases[arg]
		switch {
		case assign && name != "":
			s.Aliases[name] = value
		case known:
			show(arg)
		default:
			printf(p.Stderr, "alias: %s not found\n", arg)
			status = 1
		}
	}
	return status
}

func netbsdCd(_ context.Context, p *Proc) int {
	s := p.Sh
	_, args, ok := p.letters("Pe")
	if !ok {
		return 2
	}
	show := s.option("cdprint", false)
	var dir string
	switch {
	case len(args) == 0:
		home, set := s.Vars["HOME"]
		if !set {
			p.Warnf("cd: HOME not set")
			return 2
		}
		dir = home
	case len(args) > 1:
		if !strings.Contains(s.Dir, args[0]) {
			p.Warnf("cd: bad substitution")
			return 2
		}
		dir, show = strings.Replace(s.Dir, args[0], args[1], 1), true
	case args[0] == "-":
		dir, show = s.Vars["OLDPWD"], true
		if dir == "" {
			dir = s.Dir
		}
	default:
		dir = args[0]
	}
	if dir == "" {
		dir = "."
	}
	rp, err := s.FS.Real(p.Abs(dir))
	if err == nil {
		var node vfs.Node
		if node, err = s.FS.Stat(rp); err == nil && !node.Mode.IsDir() {
			err = vfs.ErrNotDir
		}
	}
	if err == nil {
		err = s.FS.Access(rp, 1)
	}
	if err != nil {
		p.Warnf("cd: can't cd to %s", dir)
		return 2
	}
	s.Vars["OLDPWD"], s.Vars["PWD"], s.Dir = s.Dir, rp, rp
	if show {
		p.Printf("%s\n", rp)
	}
	return 0
}

// netbsdTrap is trap, whose -p also lists the signals that are left alone.
func netbsdTrap(_ context.Context, proc *Proc) int {
	sh := proc.Sh
	args := proc.Args[1:]
	if len(args) == 1 && args[0] == "-l" {
		proc.Printf("%s", sh.netbsdSignals("EXIT"))
		return 0
	}
	if len(args) == 1 && args[0] == "-" {
		for sig := range maps.Clone(sh.traps) {
			sh.setTrap(sig, "", true)
		}
		return 0
	}
	all, one := false, false
	if len(args) > 0 && (args[0] == "-p" || args[0] == "-P") {
		all, one = args[0] == "-p", args[0] == "-P"
		args = args[1:]
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	traps := sh.traps
	if sh.inherited != nil {
		traps = sh.inherited
	}
	if len(args) == 0 && !one {
		lines := func(start string, match func(action string, set bool) bool) {
			var names []string
			for _, sig := range append([]string{"EXIT"}, sh.signalNames()[1:]...) {
				if action, set := traps[sig]; match(action, set) && sig != "" && sig != "KILL" && sig != "STOP" {
					names = append(names, sig)
				}
			}
			for line := range slices.Chunk(names, 13) {
				proc.Printf("%s %s\n", start, strings.Join(line, " "))
			}
		}
		if all {
			lines("trap -- -", func(_ string, set bool) bool { return !set })
		}
		lines("trap -- ''", func(action string, set bool) bool { return set && action == "" })
		for _, sig := range sh.sorted(traps) {
			if traps[sig] != "" {
				proc.Printf("trap -- %s %s\n", netbsdQuote(traps[sig]), sig)
			}
		}
		return 0
	}
	action, reset := "", true
	if len(args) > 0 && !all && !one && (args[0] == "" || strings.Trim(args[0], "0123456789") != "") {
		action, reset = args[0], args[0] == "-"
		args = args[1:]
	}
	if len(args) == 0 {
		printf(proc.Stderr, "Usage: trap [-l]\n       trap -p [condition ...]\n       trap -P  condition ...\n"+
			"       trap action condition ...\n       trap N condition ...\n")
		return 2
	}
	status := 0
	for _, arg := range args {
		sig := sh.trapName(arg)
		set, known := traps[sig]
		switch {
		case sig == "":
			printf(proc.Stderr, "trap: '%s' bad condition\n", arg)
			status = 1
		case one && known:
			proc.Printf("%s\n", set)
		case one:
		case all && known:
			proc.Printf("trap -- %s %s\n", netbsdQuote(set), sig)
		case all:
			proc.Printf("trap -- - %s\n", sig)
		case (sig == "KILL" || sig == "STOP") && !reset:
			what := "caught"
			if action == "" {
				what = "ignored"
			}
			named := ""
			if !isDigit(arg[0]) && !strings.EqualFold(arg[:min(3, len(arg))], "sig") {
				if named = "SIG"; arg[0] >= 'a' {
					named = "sig"
				}
			}
			printf(proc.Stderr, "trap: '%s%s' cannot be %s\n", named, arg, what)
			status = 1
		default:
			sh.setTrap(sig, action, reset)
		}
	}
	return status
}

// netbsdSignals lists the names of the signals after first in columns of
// eight, as kill -l and trap -l do on a screen of 80.
func (s *Shell) netbsdSignals(first string) string {
	var b strings.Builder
	b.WriteString(first)
	col := len(first)
	pad := (col | 7) + 1 - col
	for _, name := range s.signalNames()[1:] {
		if name == "" {
			continue
		}
		switch {
		case col > 0 && len(name)+col+pad >= 80:
			b.WriteByte('\n')
			col, pad = 0, 0
		case pad > 0 && col != 0:
			b.WriteString(strings.Repeat(" ", pad))
		default:
			pad = 0
		}
		col += len(name) + pad
		b.WriteString(name)
		pad = (col | 7) + 1 - col
	}
	return b.String() + "\n"
}

func netbsdType(_ context.Context, p *Proc) int {
	if len(p.Args) > 1 && len(p.Args[1]) > 1 && p.Args[1][0] == '-' && p.Args[1] != "--" {
		if c := p.Args[1][1]; strings.IndexByte("vVp", c) < 0 {
			return p.unknownOption(c)
		}
		p.Warnf("type: usage: type name...")
		return 2
	}
	names := p.Args[1:]
	if len(names) > 0 && names[0] == "--" {
		names = names[1:]
	}
	return p.netbsdDescribe(names, false)
}

// netbsdDescribe is type and, if terse is set, command -v.
func (p *Proc) netbsdDescribe(names []string, terse bool) int {
	s := p.Sh
	if len(names) == 0 {
		opts := ""
		if p.Args[0] == "command" {
			opts = " [-p] [-v|-V]"
		}
		p.Warnf("%s: usage: %[1]s%s name ...", p.Args[0], opts)
		return 2
	}
	status := 0
	for _, name := range names {
		say := func(what string) {
			if terse {
				what = ""
			}
			p.Printf("%s%s\n", name, what)
		}
		value, aliased := s.Aliases[name]
		file, err := s.lookPath(name)
		switch {
		case syntax.IsKeyword(name) && name != "function" && name != "select" && name != "time" && name != "[[" && name != "]]":
			say(" is a shell keyword")
		case aliased && terse:
			p.Printf("%s\n", value)
		case aliased && strings.Contains(value, "\n"):
			p.Printf("%s is an alias (multiline)...\n%s\n", name, value)
		case aliased:
			p.Printf("%s is an alias for: %s\n", name, value)
		case s.funcs[name] != nil:
			say(" is a shell function")
		case specialBuiltins[name]:
			say(" is a special shell builtin")
		case s.builtin(name) != nil:
			say(" is a shell builtin")
		case err == nil && terse:
			p.Printf("%s\n", file)
		case err == nil:
			what := "is"
			if _, hashed := s.hashed[name]; hashed && !strings.Contains(name, "/") {
				what = "is a tracked alias for"
			}
			p.Printf("%s %s %s\n", name, what, file)
		case strings.Contains(name, "/"):
			if terse {
				status = 126
				continue
			}
			p.Printf("%s: %s\n", name, Strerror(err))
		default:
			if !terse {
				p.Printf("%s: not found\n", name)
			}
			status = 127
		}
	}
	return status
}

func netbsdUlimit(_ context.Context, p *Proc) int {
	given, args, ok := p.letters("HSatfdscmlrpnvb")
	if !ok {
		return 2
	}
	wanted := strings.Trim(given, "HS")
	all := strings.Contains(wanted, "a")
	wanted = strings.ReplaceAll(wanted, "a", "")
	if wanted == "" {
		wanted = "f"
	}
	if len(args) > 0 && (all || len(args) > 1) {
		p.Warnf("ulimit: too many arguments")
		return 2
	}
	if len(args) > 0 {
		if strings.Trim(args[0], "0123456789") != "" && args[0] != "unlimited" {
			p.Warnf("ulimit: %s: bad number", args[0])
			return 2
		}
		return 0
	}
	for _, l := range netbsdLimits {
		switch {
		case all && l.value == "unlimited":
			p.Printf("%-13s (-%c %-11s)    unlimited\n", l.name, l.flag, l.units)
		case all:
			p.Printf("%-13s (-%c %-11s)    %9s\n", l.name, l.flag, l.units, l.value)
		case l.flag == wanted[len(wanted)-1]:
			p.Printf("%s\n", l.value)
		default:
		}
	}
	return 0
}

func netbsdUmask(ctx context.Context, p *Proc) int {
	arg := ""
	if len(p.Args) > 1 {
		arg = p.Args[1]
	}
	switch {
	case arg == "" || !isDigit(arg[0]):
		return umask(ctx, p)
	case strings.Trim(arg, "01234567") != "":
		p.Warnf("umask: Not a valid octal number: '%s'", arg)
		return 2
	default:
	}
	mask, err := strconv.ParseUint(arg, 8, 32)
	if err != nil || mask > 0o7777 {
		p.Warnf("umask: Mask constant '%s' out of range", arg)
		return 2
	}
	p.Sh.Umask = int(mask) & 0o777
	return 0
}

// netbsdNotFound reports that the command name could not be run.
func (s *Shell) netbsdNotFound(f fds, name string, err error) int {
	why := "not found"
	status := 127
	if errors.Is(err, vfs.ErrPerm) || errors.Is(err, vfs.ErrIsDir) {
		why, status = "no execute permission", 126
	}
	if strings.Contains(name, "/") { // found wanting only as it is run
		s.errorf(f.err, "%s: %s", name, why)
		return s.ExecFailureStatus(status)
	}
	printf(f.err, "%s: %s\n", name, why)
	return s.ExecFailureStatus(127)
}

// netbsdSettings is the output of set -o or, if changed is set, of set +o,
// which names only the options that are not as they were.
func (s *Shell) netbsdSettings(changed bool) string {
	var b strings.Builder
	if changed {
		b.WriteString("set -o default")
	} else {
		b.WriteString("Current option settings\n")
	}
	for name := range strings.FieldsSeq(netbsdOptions) {
		def := name == "local_lineno"
		on := s.option(name, def)
		if name == "emacs" && s.opts["emacs"] != on { // which only a startup file turns on
			on = false
		}
		switch {
		case !changed && on:
			fmt.Fprintf(&b, "%-19s on\n", name)
		case !changed:
			fmt.Fprintf(&b, "%-19s off\n", name)
		case on && !def:
			b.WriteString(" -o " + name)
		case def && !on:
			b.WriteString(" +o " + name)
		default:
		}
	}
	if changed {
		b.WriteByte('\n')
	}
	return b.String()
}
