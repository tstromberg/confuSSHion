package shell

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"mvdan.cc/sh/v3/syntax"
)

// Builtins that only bash has, for the most part, and the parts of the
// grammar that bash and ksh have beyond that of other shells.

// bashBuiltin returns the builtin name of bash's own, or nil.
func bashBuiltin(name string) Command {
	quiet := func(status int) Command { return func(context.Context, *Proc) int { return status } }
	switch name {
	case "caller":
		return quiet(1) // as outside of a function
	case "compgen", "complete", "compopt":
		return quiet(0)
	case "bind":
		return func(_ context.Context, p *Proc) int {
			if !p.Sh.interactive {
				p.Warnf("bind: warning: line editing not enabled")
			}
			return 0
		}
	case "declare", "typeset":
		return export
	case "dirs":
		return dirs
	case "logout":
		return func(ctx context.Context, p *Proc) int {
			if !strings.HasPrefix(p.Sh.Params[0], "-") {
				p.Warnf("logout: not login shell: use `exit'")
				return 1
			}
			return exit(ctx, p)
		}
	case "mapfile", "readarray":
		return mapfile
	case "popd":
		return popd
	case "pushd":
		return pushd
	case "shopt":
		return shopt
	case "suspend":
		return func(_ context.Context, p *Proc) int {
			if p.Sh.interactive && strings.HasPrefix(p.Sh.Params[0], "-") {
				p.Warnf("suspend: cannot suspend a login shell")
			} else {
				p.Warnf("suspend: cannot suspend: no job control")
			}
			return 1
		}
	default:
		return nil
	}
}

// timed prints how long a command took, as time does.
func (s *Shell) timed(w io.Writer, elapsed time.Duration, posix bool) {
	user, sys := splitTimeUsage(elapsed)
	format, set := s.Vars["TIMEFORMAT"]
	switch {
	case posix:
		printf(w, "real %.2f\nuser %.2f\nsys %.2f\n", elapsed.Seconds(), user.Seconds(), sys.Seconds())
	case !set && s.ksh93:
		short := func(d time.Duration) string {
			return fmt.Sprintf("%dm%.2fs", int(d.Minutes()), (d % time.Minute).Seconds())
		}
		if elapsed >= 0 { // not for time alone
			printf(w, "\nreal\t%s\n", short(elapsed))
		}
		printf(w, "user\t%s\nsys\t%s\n", short(max(user, 0)), short(max(sys, 0)))
	case !set || s.Dialect != DialectBash && !s.ksh93:
		printf(w, "\nreal\t%s\nuser\t%s\nsys\t%s\n", formatBashDuration(elapsed), formatBashDuration(user), formatBashDuration(sys))
	case format != "":
		printf(w, "%s\n", timeDirective.ReplaceAllStringFunc(format, func(d string) string {
			m := timeDirective.FindStringSubmatch(d)
			places := 3
			if m[1] != "" {
				places = min(int(m[1][0]-'0'), 6)
			}
			took := elapsed
			switch m[3] {
			case "%":
				return "%"
			case "P":
				return fmt.Sprintf("%.2f", 100*(user+sys).Seconds()/max(elapsed.Seconds(), 1e-6))
			case "U":
				took = user
			case "S":
				took = sys
			default:
			}
			if m[2] == "" {
				return fmt.Sprintf("%.*f", places, took.Seconds())
			}
			return fmt.Sprintf("%dm%.*fs", int(took.Minutes()), places, (took % time.Minute).Seconds())
		}))
	default:
	}
}

var timeDirective = regexp.MustCompile(`%(\d?)(l?)([RUSP%])`)

// coproc starts a command in the background. Its pipes have numbers, but
// nothing comes through them.
func (s *Shell) coproc(ctx context.Context, c *syntax.CoprocClause, f fds) int {
	name := "COPROC"
	if c.Name != nil {
		name = source(c.Name)
	}
	f.out = io.Discard
	s.stmt(ctx, &syntax.Stmt{Cmd: c.Stmt.Cmd, Redirs: c.Stmt.Redirs, Position: c.Coproc, Background: true}, f)
	if n := len(s.procs.jobs); n > 0 && s.procs.jobs[n-1].PID == s.LastBG {
		j := &s.procs.jobs[n-1]
		j.Cmd = strings.TrimSuffix(source(c), " &")
		j.text = j.Cmd
	}
	s.arrays[name] = newArray(false, "63", "60")
	s.Vars[name], s.Vars[name+"_PID"] = "63", strconv.Itoa(s.LastBG)
	return 0
}

// let evaluates its arguments as arithmetic.
func let(ctx context.Context, p *Proc) int {
	s := p.Sh
	if len(p.Args) < 2 {
		if s.Dialect == DialectBash {
			p.Warnf("let: expression expected")
			return 1
		}
		printf(p.Stderr, "Usage: let [ options ] [expr ...]\n")
		return 2
	}
	var val int64
	for _, arg := range p.Args[1:] {
		var err error
		if val, err = s.evaluate(ctx, arg); err != nil {
			p.Warnf("let: %v", err)
			return 1
		}
	}
	if val == 0 {
		return 1
	}
	return 0
}

// letClause is let as part of the grammar, which has parsed its arguments.
func (s *Shell) letClause(ctx context.Context, c *syntax.LetClause, f fds) int {
	p := &Proc{Sh: s, Args: []string{"let"}, Stdin: f.in, Stdout: f.out, Stderr: f.err, PID: s.PID}
	for _, x := range c.Exprs {
		arg := arithText(x)
		if w, ok := x.(*syntax.Word); ok {
			var err error
			if arg, err = s.literal(ctx, w); err != nil {
				return s.failed(f.err, err)
			}
		}
		p.Args = append(p.Args, arg)
	}
	s.traceCall(nil, p.Args)
	return let(ctx, p)
}

// showDirs prints the directory stack.
func (s *Shell) showDirs(w io.Writer) {
	shown := make([]string, 0, len(s.dirStack)+1)
	for _, d := range append([]string{s.Dir}, s.dirStack...) {
		shown = append(shown, s.tildeDir(d))
	}
	printf(w, "%s\n", strings.Join(shown, " "))
}

// tildeDir shortens the home directory in dir to ~.
func (s *Shell) tildeDir(dir string) string {
	home := strings.TrimSuffix(s.Vars["HOME"], "/")
	if rest, ok := strings.CutPrefix(dir, home); ok && home != "" && (rest == "" || rest[0] == '/') {
		return "~" + rest
	}
	return dir
}

// stackIndex reads a +N or -N for a stack of n directories.
func stackIndex(arg string, n int) (int, bool) {
	i, err := strconv.Atoi(strings.TrimLeft(arg, "+-"))
	if err != nil || len(arg) < 2 || arg[0] != '+' && arg[0] != '-' {
		return 0, false
	}
	if arg[0] == '-' {
		i = n - 1 - i
	}
	return i, true
}

func dirs(_ context.Context, p *Proc) int {
	s := p.Sh
	all := append([]string{s.Dir}, s.dirStack...)
	long, each, numbered := false, false, false
	for _, arg := range p.Args[1:] {
		switch i, ok := stackIndex(arg, len(all)); {
		case arg == "-c":
			s.dirStack = nil
			return 0
		case arg == "-l":
			long = true
		case arg == "-p":
			each = true
		case arg == "-v":
			each, numbered = true, true
		case ok && i >= 0 && i < len(all):
			p.Printf("%s\n", s.tildeDir(all[i]))
			return 0
		case ok:
			p.Warnf("dirs: %s: directory stack index out of range", strings.TrimLeft(arg, "+-"))
			return 1
		default:
			p.Warnf("dirs: %s: invalid option", arg)
			printf(p.Stderr, "dirs: usage: dirs [-clpv] [+N] [-N]\n")
			return 2
		}
	}
	if !each && !long {
		s.showDirs(p.Stdout)
		return 0
	}
	for i, d := range all {
		if !long {
			d = s.tildeDir(d)
		}
		switch {
		case numbered:
			p.Printf("%2d  %s\n", i, d)
		case each:
			p.Printf("%s\n", d)
		case i == len(all)-1:
			p.Printf("%s\n", d)
		default:
			p.Printf("%s ", d)
		}
	}
	return 0
}

// chdir changes to dir for the builtin p, which reports it if it cannot.
func (p *Proc) chdir(ctx context.Context, dir string) bool {
	q := *p
	q.Args = []string{"cd", dir}
	var errs strings.Builder
	q.Stderr = &errs
	if cd(ctx, &q) == 0 {
		return true
	}
	printf(p.Stderr, "%s", strings.Replace(errs.String(), "cd: ", p.Args[0]+": ", 1))
	return false
}

func pushd(ctx context.Context, p *Proc) int {
	s := p.Sh
	all := append([]string{s.Dir}, s.dirStack...)
	if len(p.Args) < 2 {
		if len(s.dirStack) == 0 {
			p.Warnf("pushd: no other directory")
			return 1
		}
		if !p.chdir(ctx, all[1]) {
			return 1
		}
		s.dirStack[0] = all[0]
		s.showDirs(p.Stdout)
		return 0
	}
	arg := p.Args[1]
	if i, ok := stackIndex(arg, len(all)); ok {
		switch {
		case len(s.dirStack) == 0:
			p.Warnf("pushd: directory stack empty")
			return 1
		case i < 0 || i >= len(all):
			p.Warnf("pushd: %s: directory stack index out of range", arg)
			return 1
		case !p.chdir(ctx, all[i]):
			return 1
		default:
		}
		s.dirStack = slices.Concat(all[i+1:], all[:i])
		s.showDirs(p.Stdout)
		return 0
	}
	if len(arg) > 1 && arg[0] == '-' {
		p.Warnf("pushd: %s: invalid number", arg)
		printf(p.Stderr, "pushd: usage: pushd [-n] [+N | -N | dir]\n")
		return 2
	}
	if !p.chdir(ctx, arg) {
		return 1
	}
	s.dirStack = all
	s.showDirs(p.Stdout)
	return 0
}

func popd(ctx context.Context, p *Proc) int {
	s := p.Sh
	all := append([]string{s.Dir}, s.dirStack...)
	i := 0
	if len(p.Args) > 1 {
		n, ok := stackIndex(p.Args[1], len(all))
		if !ok {
			p.Warnf("popd: %s: invalid argument", p.Args[1])
			printf(p.Stderr, "popd: usage: popd [-n] [+N | -N]\n")
			return 2
		}
		i = n
	}
	switch {
	case len(s.dirStack) == 0:
		p.Warnf("popd: directory stack empty")
		return 1
	case i < 0 || i >= len(all):
		p.Warnf("popd: %s: directory stack index out of range", p.Args[1])
		return 1
	case i > 0:
		s.dirStack = append(append([]string{}, all[1:i]...), all[i+1:]...)
	case !p.chdir(ctx, all[1]):
		return 1
	default:
		s.dirStack = all[2:]
	}
	s.showDirs(p.Stdout)
	return 0
}

// mapfile reads lines into an array.
func mapfile(_ context.Context, p *Proc) int {
	s := p.Sh
	name := p.Args[0]
	strip, delim, limit, skip, origin := false, byte('\n'), 0, 0, 0
	args := p.Args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		opt := args[0]
		args = args[1:]
		if opt == "--" {
			break
		}
		if opt == "-t" {
			strip = true
			continue
		}
		if strings.IndexByte("dnOsuCc", opt[1]) < 0 {
			return p.usage(opt[:2], name+" [-d delim] [-n count] [-O origin] [-s count] [-t] [-u fd] [-C callback] [-c quantum] [array]")
		}
		val := opt[2:]
		if val == "" && len(args) > 0 {
			val, args = args[0], args[1:]
		}
		n, _ := strconv.Atoi(val) //nolint:errcheck // 0 then
		switch opt[1] {
		case 'd':
			delim = (val + "\x00")[0]
		case 'n':
			limit = n
		case 'O':
			origin = max(n, 0)
		case 's':
			skip = n
		default:
		}
	}
	target := "MAPFILE"
	if len(args) > 0 {
		target = args[0]
	}
	if !syntax.ValidName(target) {
		p.Warnf("%s: `%s': not a valid identifier", name, target)
		return 1
	}
	if s.readonly[target] {
		return s.assignReadonly(p.Stderr, name, target, false)
	}
	arr := newArray(false)
	delete(s.Vars, target)
	in := bufio.NewReader(io.LimitReader(p.Stdin, vfs.MaxBytes))
	for i := 0; i-skip < maxArrayElems && (limit == 0 || i-skip < limit); i++ {
		line, err := in.ReadString(delim)
		if line == "" && err != nil {
			break
		}
		if strip {
			line = strings.TrimSuffix(line, string(rune(delim)))
		}
		if i >= skip {
			s.put(target, arr, strconv.Itoa(origin+i-skip), line)
		}
		if err != nil {
			break
		}
	}
	s.arrays[target] = arr
	return 0
}

// shopts are the options of shopt. Those without a version have been there
// since before 4.0; on is their state in a shell that is not interactive.
var shopts = []struct {
	name         string
	on           bool
	major, minor int
}{
	{"array_expand_once", false, 5, 3},
	{"assoc_expand_once", false, 5, 0},
	{"autocd", false, 4, 0},
	{"bash_source_fullpath", false, 5, 3},
	{"cdable_vars", false, 0, 0},
	{"cdspell", false, 0, 0},
	{"checkhash", false, 0, 0},
	{"checkjobs", false, 4, 0},
	{"checkwinsize", true, 0, 0},
	{"cmdhist", true, 0, 0},
	{"compat31", false, 0, 0},
	{"compat32", false, 4, 0},
	{"compat40", false, 4, 1},
	{"compat41", false, 4, 2},
	{"compat42", false, 4, 3},
	{"compat43", false, 4, 4},
	{"compat44", false, 5, 0},
	{"complete_fullquote", true, 4, 3},
	{"direxpand", false, 4, 3},
	{"dirspell", false, 4, 0},
	{"dotglob", false, 0, 0},
	{"execfail", false, 0, 0},
	{"expand_aliases", false, 0, 0},
	{"extdebug", false, 0, 0},
	{"extglob", false, 0, 0},
	{"extquote", true, 0, 0},
	{"failglob", false, 0, 0},
	{"force_fignore", true, 0, 0},
	{"globasciiranges", true, 4, 3},
	{"globskipdots", true, 5, 2},
	{"globstar", false, 4, 0},
	{"gnu_errfmt", false, 0, 0},
	{"histappend", false, 0, 0},
	{"histreedit", false, 0, 0},
	{"histverify", false, 0, 0},
	{"hostcomplete", true, 0, 0},
	{"huponexit", false, 0, 0},
	{"inherit_errexit", false, 4, 4},
	{"interactive_comments", true, 0, 0},
	{"lastpipe", false, 4, 2},
	{"lithist", false, 0, 0},
	{"localvar_inherit", false, 5, 0},
	{"localvar_unset", false, 5, 0},
	{"login_shell", false, 0, 0},
	{"mailwarn", false, 0, 0},
	{"no_empty_cmd_completion", false, 0, 0},
	{"nocaseglob", false, 0, 0},
	{"nocasematch", false, 0, 0},
	{"noexpand_translation", false, 5, 2},
	{"nullglob", false, 0, 0},
	{"patsub_replacement", true, 5, 2},
	{"progcomp", true, 0, 0},
	{"progcomp_alias", false, 5, 0},
	{"promptvars", true, 0, 0},
	{"restricted_shell", false, 0, 0},
	{"shift_verbose", false, 0, 0},
	{"sourcepath", true, 0, 0},
	{"varredir_close", false, 5, 2},
	{"xpg_echo", false, 0, 0},
}

// shopt reports whether the option name of shopt is on.
func (s *Shell) shopt(name string) bool {
	if on, set := s.shopts[name]; set {
		return on
	}
	switch name {
	case "login_shell":
		return strings.HasPrefix(s.Params[0], "-")
	case "expand_aliases":
		return s.interactive || s.TTY != nil && !s.cmdString || s.posixMode()
	case "checkwinsize":
		return s.Bash.atLeast(5, 0)
	case "inherit_errexit", "shift_verbose":
		return s.posixMode()
	default:
	}
	for _, o := range shopts {
		if o.name == name {
			return o.on
		}
	}
	return false
}

// A shoptState is an option as shopt knows it.
type shoptState struct {
	name string
	on   bool
}

// shoptStates returns the options of shopt, or those of set.
func (s *Shell) shoptStates(ofSet bool) []shoptState {
	var known []shoptState
	if ofSet {
		for _, o := range bashOptions {
			known = append(known, shoptState{o.name, s.option(o.name, o.on)})
		}
		return known
	}
	for _, o := range shopts {
		if s.Bash.atLeast(o.major, o.minor) {
			known = append(known, shoptState{o.name, s.shopt(o.name)})
		}
	}
	return known
}

func shopt(_ context.Context, p *Proc) int {
	sh := p.Sh
	set, unset, quiet, reusable, options := false, false, false, false, false
	args := p.Args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		for _, c := range args[0][1:] {
			switch c {
			case 's':
				set = true
			case 'u':
				unset = true
			case 'q':
				quiet = true
			case 'p':
				reusable = true
			case 'o':
				options = true
			default:
				return p.usage("-"+string(c), "shopt [-pqsu] [-o] [optname ...]")
			}
		}
		args = args[1:]
	}
	if set && unset {
		p.Warnf("shopt: cannot set and unset shell options simultaneously")
		return 1
	}
	known := sh.shoptStates(options)
	show := func(o shoptState) {
		word := "-u"
		if o.on {
			word = "-s"
		}
		switch {
		case quiet:
		case reusable && options:
			sign := "+"
			if o.on {
				sign = "-"
			}
			p.Printf("set %so %s\n", sign, o.name)
		case reusable:
			p.Printf("shopt %s %s\n", word, o.name)
		default:
			onOff := "off"
			if o.on {
				onOff = "on"
			}
			width := 15
			if sh.Bash.atLeast(5, 0) && !options {
				width = 20
			}
			p.Printf("%-*s\t%s\n", width, o.name, onOff)
		}
	}
	if len(args) == 0 {
		for _, o := range known {
			if !set && !unset || o.on == set {
				show(o)
			}
		}
		return 0
	}
	status := 0
	for _, name := range args {
		i := slices.IndexFunc(known, func(o shoptState) bool { return o.name == name })
		switch {
		case i < 0 && options:
			p.Warnf("shopt: %s: invalid option name", name)
			status = 1
		case i < 0:
			p.Warnf("shopt: %s: invalid shell option name", name)
			status = 1
		case (set || unset) && options:
			sh.setOption(name, set)
		case set || unset:
			if sh.shopts == nil {
				sh.shopts = make(map[string]bool)
			}
			sh.shopts[name] = set
		default:
			show(known[i])
			if !known[i].on {
				status = 1
			}
		}
	}
	return status
}

// selectClause runs a select loop, which asks for one of items each time.
func (s *Shell) selectClause(ctx context.Context, c *syntax.ForClause, it *syntax.WordIter, items []string, f fds) int {
	if len(items) == 0 {
		return 0
	}
	s.tracef("select %s in %s", it.Name.Value, sources(it.Items))
	s.loops++
	defer func() { s.loops-- }()
	menu := true
	status := 0
	for !s.halted(ctx) {
		if menu {
			s.printMenu(f.err, items)
		}
		prompt, set := s.Vars["PS3"]
		if !set && s.Dialect == DialectBash {
			prompt = "#? "
		}
		printf(f.err, "%s", prompt)
		q := &Proc{Sh: s, Args: []string{"read"}, Stdin: f.in, Stdout: f.out, Stderr: f.err, PID: s.PID}
		if read(ctx, q) != 0 {
			if s.Dialect == DialectBash {
				printf(f.out, "\n")
			}
			return 1
		}
		reply := s.Vars["REPLY"]
		if menu = reply == ""; menu {
			s.steps++
			continue
		}
		val := ""
		if n, err := strconv.Atoi(strings.TrimSpace(reply)); err == nil && n >= 1 && n <= len(items) {
			val = items[n-1]
		}
		s.setVar(it.Name.Value, val)
		s.stmts(ctx, c.Do, f)
		status = s.Status
		if s.loopDone() {
			break
		}
		menu = s.Vars["REPLY"] == ""
	}
	return status
}

// printMenu lists items in as many columns as fit, numbered downwards.
func (s *Shell) printMenu(w io.Writer, items []string) {
	width := 0
	for _, item := range items {
		width = max(width, utf8.RuneCountInString(item))
	}
	digits := len(strconv.Itoa(len(items)))
	width += digits + 4 // the ), a blank and two more between columns
	screen := s.Cols
	if screen == 0 {
		screen = 80
	}
	up := func(a, b int) int { return (a + b - 1) / b }
	rows := up(len(items), max(screen/width, 1))
	cols := up(len(items), rows)
	if rows == 1 {
		rows, cols = cols, 1
	}
	for row := range rows {
		pos := 0
		for i := row; i < len(items); i += rows {
			pad := digits
			if pos == 0 {
				pad = len(strconv.Itoa(rows))
			}
			text := fmt.Sprintf("%*d) %s", pad, i+1, items[i])
			printf(w, "%s", text)
			if i+rows >= len(items) || cols == 1 {
				break
			}
			for from, to := pos+utf8.RuneCountInString(text), pos+width; from < to; {
				if to/8 > from/8 {
					printf(w, "\t")
					from += 8 - from%8
				} else {
					printf(w, " ")
					from++
				}
			}
			pos += width
		}
		printf(w, "\n")
	}
}

// substitute runs the commands of a process substitution and returns the
// name of the file that stands for it. What is written to >( ) is kept for
// when the command it belongs to has ended.
func (s *Shell) substitute(ctx context.Context, p *syntax.ProcSubst, errs io.Writer) (string, error) {
	if s.depth >= maxDepth || len(s.pipes) >= maxDepth {
		return "", errors.New("maximum recursion depth exceeded")
	}
	if p.Op != syntax.CmdIn {
		name := s.FS.Pipe(nil)
		s.pipes = append(s.pipes, pipe{name: name, reader: p.Stmts})
		return name, nil
	}
	sub := s.sub(false)
	sub.depth, sub.steps = s.depth+1, s.steps
	out := &limitedBuffer{max: vfs.MaxBytes}
	to := fds{in: strings.NewReader(""), out: out, err: errs}
	sub.stmts(ctx, p.Stmts, to)
	sub.end(ctx, to)
	s.steps = sub.steps
	name := s.FS.Pipe(out.Bytes())
	s.pipes = append(s.pipes, pipe{name: name})
	return name, nil
}

// A pipe is a process substitution of the command running.
type pipe struct {
	name   string
	reader []*syntax.Stmt // what reads from it, if the command does not
}

// closePipes ends the process substitutions past the first n.
func (s *Shell) closePipes(ctx context.Context, n int, f fds) {
	for _, p := range s.pipes[n:] {
		data := s.FS.ClosePipe(p.name)
		if p.reader == nil {
			continue
		}
		sub := s.sub(false)
		sub.depth, sub.steps = s.depth+1, s.steps
		f.in = strings.NewReader(string(data))
		sub.stmts(ctx, p.reader, f)
		sub.end(ctx, f)
		s.steps = sub.steps
	}
	s.pipes = s.pipes[:n]
}
