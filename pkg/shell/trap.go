package shell

import (
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// trapBuiltin sets what the shell runs on a signal or as it ends.
func trapBuiltin(_ context.Context, proc *Proc) int {
	sh := proc.Sh
	args := proc.Args[1:]
	if len(args) > 0 && args[0] == "-l" && (sh.Dialect == DialectBash || sh.Dialect == DialectAsh) {
		proc.Printf("%s", sh.signalList())
		return 0
	}
	if len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && (args[0] != "-p" || sh.plainAsh()) && args[0] != "--" {
		switch sh.Dialect {
		case DialectBash:
			proc.Warnf("trap: %s: invalid option", args[0][:2])
			printf(proc.Stderr, "%s\n", sh.trapUsage())
		case DialectDash, DialectAsh, DialectBusyBox:
			proc.Warnf("trap: Illegal option %s", args[0][:2])
		default:
			proc.Warnf("trap: %s: unknown option", args[0][:2])
			printf(proc.Stderr, "Usage: trap [-p] [action condition ...]\n")
		}
		return 2
	}
	show := len(args) == 0
	if len(args) > 0 && args[0] == "-p" {
		show, args = true, args[1:]
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if show {
		traps := sh.traps
		if sh.inherited != nil {
			traps = sh.inherited
		}
		for _, sig := range sh.sorted(traps) {
			name := sig
			if n := sh.signalNumber(sig); n > 0 && sh.Dialect == DialectBash && !sh.posixMode() {
				name = "SIG" + sig
			}
			if len(args) == 0 || slices.Contains(args, sig) || slices.Contains(args, name) {
				if sh.ksh93 && len(args) > 0 {
					proc.Printf("%s\n", traps[sig])
					continue
				}
				proc.Printf("trap -- '%s' %s\n", strings.ReplaceAll(traps[sig], "'", `'\''`), name)
			}
		}
		return 0
	}

	// A first operand that is a number, or the only one, resets the rest.
	if _, err := strconv.Atoi(args[0]); err != nil && len(args) == 1 && (sh.Dialect == DialectBash || sh.Dialect == DialectKsh) {
		if sh.Dialect == DialectKsh {
			proc.Warnf("trap: condition(s) required")
			return 1
		}
		if sh.trapName(args[0]) == "" {
			printf(proc.Stderr, "%s\n", sh.trapUsage())
			return 2
		}
	}
	if len(args) == 1 && sh.Dialect == DialectAsh && sh.trapName(args[0]) == "" {
		return 0
	}
	cmd, reset := "", true
	if _, err := strconv.Atoi(args[0]); err != nil && len(args) > 1 {
		cmd, reset = args[0], args[0] == "-"
		args = args[1:]
	}
	status := 0
	for _, arg := range args {
		sig := sh.trapName(arg)
		switch {
		case sig == "" && sh.Dialect == DialectDash:
			printf(proc.Stderr, "trap: %s: bad trap\n", arg)
			return 1
		case sig == "" && sh.Dialect == DialectAsh:
			proc.Warnf("trap: bad signal %s", arg)
			status = 1
		case sig == "" && (sh.Dialect == DialectBash || sh.Dialect == DialectBusyBox):
			proc.Warnf("trap: %s: invalid signal specification", arg)
			status = 1
		case sig == "":
			proc.Warnf("trap: %s: bad trap", arg)
			status = 1
		default:
			sh.setTrap(sig, cmd, reset)
		}
	}
	return status
}

// trapUsage returns bash's synopsis of trap.
func (s *Shell) trapUsage() string {
	switch {
	case s.Bash.atLeast(5, 3):
		return "trap: usage: trap [-Plp] [[action] signal_spec ...]"
	case s.Bash.atLeast(4, 0):
		return "trap: usage: trap [-lp] [[arg] signal_spec ...]"
	default:
		return "trap: usage: trap [-lp] [arg signal_spec ...]"
	}
}

func bourneTrap(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	svr4 := s.Dialect == DialectSVR4
	args := p.Args[1:]
	if len(args) == 0 {
		for _, sig := range s.sorted(s.traps) {
			p.Printf("%d: %s\n", max(s.signalNumber(sig), 0), s.traps[sig])
		}
		return s.substStatus, nil
	}
	cmd, reset := args[0], isDigit((args[0] + "x")[0])
	if svr4 {
		reset = s.signalNumber(args[0]) >= 0
	}
	if !reset {
		args = args[1:]
	}
	status := s.substStatus
	for _, arg := range args {
		n := s.signalNumber(arg)
		if !svr4 {
			var err error
			if n, err = bourneNumber(arg); err != nil {
				return 0, err
			}
		}
		names := s.signalNames()
		switch {
		case n >= 0 && n < len(names) && (!svr4 || names[n] != "SEGV" && names[n] != "ALRM"):
			sig := names[n]
			if n == 0 {
				sig = "EXIT"
			}
			s.setTrap(sig, cmd, reset)
		case svr4:
			status, _ = p.objects("trap", "bad trap") //nolint:errcheck // which never fails
		default:
			return 0, failure(arg, "bad trap")
		}
	}
	return status, nil
}

func (s *Shell) setTrap(sig, cmd string, reset bool) {
	s.inherited = nil
	if reset {
		delete(s.traps, sig)
		return
	}
	if s.traps == nil {
		s.traps = make(map[string]string)
	}
	s.traps[sig] = cmd
}

// signalNumber returns the number of the signal name, which may be a number
// itself, or of EXIT, which is 0. It is -1 if there is no such signal.
func (s *Shell) signalNumber(name string) int {
	names := s.signalNames()
	if n, err := strconv.Atoi(name); err == nil {
		if n < 0 || n >= len(names) {
			return -1
		}
		return n
	}
	if name == "EXIT" {
		return 0
	}
	if name == "" {
		return -1
	}
	return slices.Index(names, name)
}

// trapName returns the name that trap files arg under, or "".
func (s *Shell) trapName(arg string) string {
	name := strings.ToUpper(arg)
	if (s.Dialect == DialectBash || s.Dialect == DialectKsh) && slices.Contains([]string{"ERR", "DEBUG", "RETURN"}, name) {
		return name
	}
	if s.Dialect != DialectDash {
		name = strings.TrimPrefix(name, "SIG")
	}
	switch n := s.signalNumber(name); {
	case n == 0:
		return "EXIT"
	case n > 0 && s.signalNames()[n] != "":
		return s.signalNames()[n]
	case slices.Contains([]string{"USR1", "USR2", "PIPE", "ALRM", "CHLD", "CONT", "TSTP", "WINCH", "BUS", "SEGV", "FPE"}, name):
		return name // on systems whose numbers are not known here
	default:
		return ""
	}
}

// sorted returns what traps are for, by number, or as ksh lists them from the
// highest down.
func (s *Shell) sorted(traps map[string]string) []string {
	sigs := slices.Collect(maps.Keys(traps))
	slices.SortFunc(sigs, func(a, b string) int {
		if d := s.signalNumber(a) - s.signalNumber(b); d != 0 {
			if s.Dialect == DialectKsh {
				return -d
			}
			return d
		}
		return strings.Compare(a, b)
	})
	return sigs
}

// runTrap runs cmd, which leaves $? as it was.
func (s *Shell) runTrap(ctx context.Context, cmd string, f fds) {
	status, depth := s.Status, s.depth
	if cmd == "" || depth >= maxDepth {
		return
	}
	s.depth++
	s.eval(ctx, cmd, f)
	s.depth = depth
	if !s.Exited {
		s.Status = status
	}
}

// end runs the command trapped for the end of the shell, which has come.
func (s *Shell) end(ctx context.Context, f fds) {
	cmd, trapped := s.traps["EXIT"]
	if !trapped || ctx.Err() != nil {
		return
	}
	delete(s.traps, "EXIT")
	s.Exited, s.ret, s.aborted, s.brk, s.cont = false, false, false, 0, 0
	s.runTrap(ctx, cmd, s.current(f))
	s.Exited = true
}

// tracef prints what the shell is about to run, if set -x asks it to. Bash
// shows how deep in command substitutions it is.
func (s *Shell) tracef(format string, args ...any) {
	if s.Dialect == DialectBash && s.option("xtrace", false) {
		s.printTracef(format, args...)
	}
}

func (s *Shell) printTracef(format string, args ...any) {
	prompt := "+ "
	if v, ok := s.Vars["PS4"]; ok {
		prompt = v
	}
	if s.Dialect == DialectBash && prompt != "" {
		prompt = strings.Repeat(prompt[:1], s.traceDepth) + prompt
	}
	printf(s.current(fds{err: s.Stderr}).err, "%s", prompt)
	printf(s.current(fds{err: s.Stderr}).err, format+"\n", args...)
}

// A tracedAssign is an assignment as a trace shows it.
type tracedAssign struct {
	name, op, val string
	verbatim      bool // val is the source of an array
}

// traceCall traces a simple command and the assignments before it.
func (s *Shell) traceCall(order []tracedAssign, args []string) {
	later := s.traceLater
	s.traceLater = nil
	if !s.option("xtrace", false) {
		return
	}
	defer func() {
		for _, line := range later {
			s.printTracef("%s", line)
		}
	}()
	words := make([]string, 0, len(order)+len(args))
	for _, a := range order {
		switch {
		case a.verbatim && s.Dialect == DialectKsh:
			words = append(words, a.name+a.op+"( "+strings.Trim(a.val, "()")+" )")
		case a.verbatim || a.val == "" && s.Dialect == DialectBash:
			words = append(words, a.name+a.op+a.val)
		default:
			words = append(words, a.name+a.op+s.traceWord(a.val))
		}
	}
	if s.Dialect == DialectBash || s.Dialect == DialectKsh {
		if s.Dialect == DialectKsh && len(args) > 0 { // which traces them last
			defer func(assignments []string) {
				for _, assignment := range assignments {
					s.printTracef("%s", assignment)
				}
			}(slices.Clone(words))
		} else {
			for _, assignment := range words {
				s.printTracef("%s", assignment)
			}
		}
		words = words[:0]
	}
	for _, arg := range args {
		words = append(words, s.traceWord(arg))
	}
	if len(words) > 0 {
		s.printTracef("%s", strings.Join(words, " "))
	}
}

// traceWord returns arg as a trace shows it: quoted where the shell would
// need it to be, except by dash.
func (s *Shell) traceWord(arg string) string {
	if s.Dialect == DialectAsh {
		switch {
		case arg != "" && !strings.ContainsAny(arg, "|&;<>()$`\\\"' \t\n*?[~#=\a\b\f\r\v\x1b") || arg == "[":
			return arg
		case !strings.ContainsAny(arg, "'\a\b\f\r\v\x1b"):
			return "'" + arg + "'"
		default:
			return "$'" + strings.NewReplacer(`\`, `\\`, "'", `\'`, "\n", `\n`, "\t", `\t`, "\a", `\a`, "\b", `\b`, "\f", `\f`, "\r", `\r`,
				"\v", `\v`, "\x1b", `\e`).Replace(arg) + "'"
		}
	}
	if s.Dialect == DialectKsh && strings.Contains(arg, "'") {
		return "$'" + strings.NewReplacer(`\`, `\\`, "'", `\'`, "\n", `\n`, "\t", `\t`).Replace(arg) + "'"
	}
	if s.Dialect == DialectKsh {
		switch name, val, assigns := strings.Cut(arg, "="); {
		case arg == "[" || arg == "]":
			return arg
		case arg == "=":
			return "'='"
		case assigns && syntax.ValidName(name):
			return name + "=" + s.traceWord(val)
		default:
		}
	}
	if s.ksh93 && strings.Contains(arg, "!") && !strings.ContainsAny(arg, " \t\n'\"\\|&;()<>{}*[]?^$`~") {
		return arg
	}
	if s.Dialect == DialectDash || arg != "" && !strings.ContainsAny(arg, " \t\n'\"\\|&;()<>!{}*[]?^$`~") {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}

// traceDecl traces a declaration such as export, the first of words. Bash
// shows the assignments of export and readonly again; ksh shows them first.
func (s *Shell) traceDecl(words []string) {
	if !s.option("xtrace", false) {
		return
	}
	quoted := make([]string, len(words))
	var assigned []string
	for i, w := range words {
		quoted[i] = s.traceWord(w)
		if name, val, ok := strings.Cut(w, "="); ok {
			assigned = append(assigned, name+"="+s.traceWord(val))
			if s.Dialect == DialectKsh {
				quoted[i] = name
			}
		}
	}
	if s.Dialect == DialectKsh {
		for _, a := range assigned {
			s.printTracef("%s", a)
		}
	}
	s.printTracef("%s", strings.Join(quoted, " "))
	if s.Dialect == DialectBash && (words[0] == "export" || words[0] == "readonly") {
		for _, a := range assigned {
			s.printTracef("%s", a)
		}
	}
}

// traceArith traces an arithmetic command, or a part of a for loop's.
func (s *Shell) traceArith(expr string) {
	if !s.option("xtrace", false) {
		return
	}
	if s.Dialect == DialectBash {
		s.printTracef("(( %s ))", expr)
	} else {
		s.printTracef("((%s))", expr)
	}
}
