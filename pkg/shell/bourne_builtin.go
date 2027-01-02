package shell

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"mvdan.cc/sh/v3/syntax"
)

// A bourneBuiltin is a command of a Bourne shell's own. An error it returns
// ends the shell, as failed describes.
type bourneBuiltin func(ctx context.Context, p *Proc) (int, error)

// v7Builtins are the commands of the 4.3BSD shell, for which test, echo, pwd,
// and even true are programs.
var v7Builtins, svr4Builtins map[string]bourneBuiltin

func init() { //nolint:gochecknoinits // the builtins run commands, which look builtins up
	v7Builtins = map[string]bourneBuiltin{
		".": bourneDot, ":": bourneNull, "break": bourneBreak, "cd": bourneCd, "chdir": bourneCd,
		"continue": bourneContinue, "eval": bourneEval, "exec": bourneExec, "exit": bourneExit,
		"export": bourneMark, "login": bourneExec, "read": bourneRead, "readonly": bourneMark, "set": bourneSet,
		"shift": bourneShift, "times": bourneTimes, "trap": bourneTrap, "umask": bourneUmask, "wait": bourneWait,
	}
	svr4Builtins = maps.Clone(v7Builtins)
	delete(svr4Builtins, "login")
	maps.Copy(svr4Builtins, map[string]bourneBuiltin{
		"[": bourneTestBuiltin, "bg": bourneNoJobs, "echo": bourneEcho, "fg": bourneNoJobs, "getopts": bourneGetopts,
		"hash": bourneHash, "jobs": bourneNoJobs, "kill": bourneKill, "newgrp": bourneExec, "pwd": bournePwd,
		"return": bourneReturn, "stop": bourneStop, "test": bourneTestBuiltin, "type": bourneType,
		"ulimit": bourneUlimit, "unset": bourneUnset,
	})
}

// bourneCommand returns the builtin name, or nil.
func (s *Shell) bourneCommand(name string) Command {
	table := v7Builtins
	if s.Dialect == DialectSVR4 {
		table = svr4Builtins
	}
	b := table[name]
	if b == nil {
		return nil
	}
	return func(ctx context.Context, p *Proc) int {
		status, err := b(ctx, p)
		if err != nil {
			return p.Sh.failed(p.Stderr, err)
		}
		return status
	}
}

// objects reports an error that leaves the shell running, unless set -e ends
// it, and returns the builtin's status.
func (p *Proc) objects(name, msg string) (int, error) {
	p.Sh.complain(p.Stderr, failure(name, msg))
	if p.Sh.errexits() {
		p.Sh.Exited = true
	}
	return 1, nil
}

// bourneNull does nothing, and so leaves the status of any command that was
// substituted in its arguments. That goes for all builtins without one.
func bourneNull(_ context.Context, p *Proc) (int, error) { return p.Sh.substStatus, nil }

func bourneDot(ctx context.Context, p *Proc) (int, error) {
	s := p.Sh
	if len(p.Args) < 2 {
		return s.substStatus, nil
	}
	name := p.Args[1]
	dirs := strings.Split(s.Vars["PATH"], ":")
	if strings.Contains(name, "/") {
		dirs = []string{""}
	}
	for _, dir := range dirs {
		data, err := s.FS.ReadFile(s.abs(path.Join(dir, name)))
		if err != nil {
			continue
		}
		return bourneNested(ctx, p, trimBinaryPayload(data)), nil
	}
	return 0, failure(name, "not found")
}

func bourneEval(ctx context.Context, p *Proc) (int, error) {
	if len(p.Args) < 2 {
		return p.Sh.substStatus, nil
	}
	return bourneNested(ctx, p, strings.Join(p.Args[1:], " ")), nil
}

// bourneNested runs src in the shell itself.
func bourneNested(ctx context.Context, p *Proc, src string) int {
	s := p.Sh
	if s.depth >= maxDepth {
		return s.failed(p.Stderr, failure("", "no stack space"))
	}
	s.depth++
	s.Status = s.substStatus
	s.evalBourne(ctx, src, fds{in: p.Stdin, out: p.Stdout, err: p.Stderr}, true)
	s.depth--
	return s.Status
}

func bourneExec(ctx context.Context, p *Proc) (int, error) {
	args := p.Args
	if args[0] == "exec" {
		args = args[1:]
	}
	if len(args) == 0 {
		return p.Sh.substStatus, nil
	}
	return execBuiltin(ctx, &Proc{
		Sh: p.Sh, Args: append([]string{"exec"}, args...), Env: p.Env, Stdin: p.Stdin, Stdout: p.Stdout, Stderr: p.Stderr, PID: p.PID,
	}), nil
}

// bourneCount returns the number a builtin was given, or def without one.
func bourneCount(p *Proc, def int) (int, error) {
	if len(p.Args) < 2 {
		return def, nil
	}
	return bourneNumber(p.Args[1])
}

func bourneExit(_ context.Context, p *Proc) (int, error) {
	n, err := bourneCount(p, p.Sh.Status)
	if err != nil {
		return 0, err
	}
	p.Sh.Exited = true
	return n & 0xff, nil
}

func bourneReturn(_ context.Context, p *Proc) (int, error) {
	if len(p.Sh.localScopes) == 0 {
		return 0, failure("", "cannot return when not in function")
	}
	n, err := bourneCount(p, p.Sh.Status)
	if err != nil {
		return 0, err
	}
	p.Sh.ret = true
	return n & 0xff, nil
}

func bourneBreak(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	if s.loops == 0 {
		return s.substStatus, nil
	}
	n, err := bourneCount(p, 1)
	if err != nil {
		return 0, err
	}
	s.brk = min(n, s.loops)
	return s.substStatus, nil
}

func bourneContinue(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	if s.loops == 0 {
		return s.substStatus, nil
	}
	n := 1
	if s.Dialect == DialectSVR4 { // before which there was no count
		var err error
		if n, err = bourneCount(p, 1); err != nil {
			return 0, err
		}
	}
	s.cont = min(n, s.loops)
	return s.substStatus, nil
}

func bourneCd(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	svr4 := s.Dialect == DialectSVR4
	dir, given := s.Vars["HOME"], len(p.Args) > 1
	if given {
		dir = p.Args[1]
	}
	switch {
	case dir != "":
	case !svr4:
		return 0, failure("", ": bad directory")
	case given:
		return 0, failure("", "null directory")
	default:
		return 0, failure("", "no home directory")
	}
	prefixes := []string{""}
	if paths := s.Vars["CDPATH"]; svr4 && paths != "" && !path.IsAbs(dir) &&
		dir != "." && dir != ".." && !strings.HasPrefix(dir, "./") && !strings.HasPrefix(dir, "../") {
		prefixes = strings.Split(paths, ":")
	}
	var err error
	for _, prefix := range prefixes {
		var at string
		if at, err = s.directory(s.abs(path.Join(prefix, dir))); err == nil {
			s.Dir = at
			if prefix != "" && s.interactive {
				p.Printf("%s\n", at)
			}
			return s.substStatus, nil
		}
	}
	why := "bad directory"
	switch {
	case !svr4:
	case errors.Is(err, vfs.ErrNotDir):
		why = "not a directory"
	case errors.Is(err, vfs.ErrNotExist):
		why = "does not exist"
	case errors.Is(err, vfs.ErrPerm):
		why = "permission denied"
	default:
	}
	return 0, failure(dir, why)
}

// directory resolves name to a directory the user may enter.
func (s *Shell) directory(name string) (string, error) {
	resolved, err := s.FS.Real(name)
	if err != nil {
		return "", err
	}
	node, err := s.FS.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !node.Mode.IsDir() {
		return "", vfs.ErrNotDir
	}
	return resolved, s.FS.Access(resolved, 1)
}

func bourneShift(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	n := 1
	if s.Dialect == DialectSVR4 {
		var err error
		if n, err = bourneCount(p, 1); err != nil {
			return 0, err
		}
	}
	if n >= len(s.Params) {
		if s.Dialect == DialectSVR4 {
			s.Params = s.Params[:1:1]
		}
		return 0, failure("", "cannot shift")
	}
	s.Params = append([]string{s.Params[0]}, s.Params[1+n:]...)
	return s.substStatus, nil
}

// bourneMark is export and readonly, which take names and no values.
func bourneMark(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	for _, name := range p.Args[1:] {
		if !syntax.ValidName(name) {
			return 0, failure(name, "is not an identifier")
		}
		switch {
		case p.Args[0] == "readonly":
			s.markReadonly(name)
		case s.funcs[name] != nil:
			return 0, failure("", "cannot export functions")
		default:
			s.Export[name] = true
		}
	}
	if len(p.Args) > 1 {
		return 0, nil
	}
	if s.Dialect == DialectSVR4 {
		marked := s.Export
		if p.Args[0] == "readonly" {
			marked = s.readonly
		}
		for _, name := range slices.Sorted(maps.Keys(marked)) {
			p.Printf("%s %s\n", p.Args[0], name)
		}
		return 0, nil
	}
	marks := make(map[string]string)
	for name := range s.Export {
		marks[name] = "export "
	}
	for name := range s.readonly {
		marks[name] += "readonly "
	}
	for _, name := range slices.Sorted(maps.Keys(marks)) {
		p.Printf("%s%s\n", marks[name], name)
	}
	return 0, nil
}

func bourneUnset(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	for _, name := range p.Args[1:] {
		_, set := s.Vars[name]
		switch {
		case s.readonly[name]:
			return 0, failure(name, "is read only")
		case !set && s.funcs[name] == nil:
			continue
		case slices.Contains([]string{"PATH", "IFS", "PS1", "PS2", "MAILCHECK"}, name):
			return 0, failure(name, "cannot unset")
		default:
		}
		delete(s.Vars, name)
		delete(s.Export, name)
		delete(s.funcs, name)
	}
	return 0, nil
}

// bourneFlags are the options of set, by letter. System V added the last ones.
const bourneFlags = "xnvtsierkuhfamp"

func bourneSet(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	svr4 := s.Dialect == DialectSVR4
	args := p.Args[1:]
	if len(args) == 0 {
		for _, name := range s.bourneNames() {
			if s.funcs[name] != nil {
				p.Printf("%s", s.bourneFunc(name))
			} else {
				p.Printf("%s=%s\n", name, s.Vars[name])
			}
		}
		return s.substStatus, nil
	}
	known := bourneFlags
	if !svr4 {
		known = bourneFlags[:10]
	}
	switch opt := args[0]; {
	case svr4 && strings.HasPrefix(opt, "--"):
		args = args[1:]
	case strings.HasPrefix(opt, "-"):
		if opt == "-" || !svr4 {
			s.setOption("xtrace", false)
			s.setOption("verbose", false)
		}
		for _, c := range []byte(opt[1:]) {
			if strings.IndexByte(known, c) < 0 || svr4 && strings.IndexByte("sicrp", c) >= 0 {
				return 0, failure(opt, "bad option(s)")
			}
			s.setOption(bourneOption(c), true)
		}
		args = args[1:]
	case svr4 && strings.HasPrefix(opt, "+"):
		for _, c := range []byte(opt[1:]) {
			if strings.IndexByte(known, c) >= 0 && strings.IndexByte("sicrp", c) < 0 {
				s.setOption(bourneOption(c), false)
			}
		}
		args = args[1:]
	default:
	}
	if len(args) > 0 { // so that set -- keeps the old ones
		s.Params = append([]string{s.Params[0]}, args...)
	}
	return s.substStatus, nil
}

// bourneOption returns the name of the option that set knows by letter c.
func bourneOption(c byte) string {
	switch c {
	case 'k':
		return "keyword"
	case 't':
		return "onecmd"
	case 's':
		return "stdin"
	case 'i':
		return "interactive"
	case 'h':
		return "hashall"
	case 'p':
		return "privileged"
	case 'r':
		return "restricted"
	default:
		return optionLetters[c]
	}
}

// bourneMinus returns the value of $-.
func (s *Shell) bourneMinus() string {
	var b strings.Builder
	for _, c := range []byte(bourneFlags) {
		if s.option(bourneOption(c), false) && c != 'm' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func bourneTimes(_ context.Context, p *Proc) (int, error) {
	p.Printf("0m0s 0m0s\n")
	return p.Sh.substStatus, nil
}

func bourneUmask(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	switch {
	case len(p.Args) == 1:
		p.Printf("%04o\n", s.Umask)
		return s.substStatus, nil
	case s.Dialect == DialectSVR4 && p.Args[1] == "-S":
		p.Printf("%s\n", s.umaskText())
		return s.substStatus, nil
	case s.Dialect == DialectSVR4 && strings.Trim(p.Args[1], "01234567") != "":
		mode, ok := symbolicMode(p.Args[1], ^s.Umask&0o777)
		if !ok {
			return 0, failure("umask", "bad umask")
		}
		s.Umask = ^mode & 0o777
		return s.substStatus, nil
	default:
	}
	mask := 0
	for _, c := range []byte(p.Args[1]) {
		if c < '0' || c > '7' {
			break
		}
		mask = (mask<<3 | int(c-'0')) & 0o777
	}
	s.Umask = mask
	return s.substStatus, nil
}

// symbolicMode applies changes such as u=rwx,go-w to the permissions mode.
func symbolicMode(changes string, mode int) (int, bool) {
	for change := range strings.SplitSeq(changes, ",") {
		i := strings.IndexAny(change, "+-=")
		if i < 0 || strings.Trim(change[:i], "ugoa") != "" {
			return 0, false
		}
		who := 0
		for _, c := range change[:i] {
			who |= map[rune]int{'u': 0o700, 'g': 0o070, 'o': 0o007, 'a': 0o777}[c]
		}
		if who == 0 {
			who = 0o777
		}
		for i < len(change) {
			op := change[i]
			if strings.IndexByte("+-=", op) < 0 {
				return 0, false
			}
			bits := 0
			for i++; i < len(change) && strings.IndexByte("rwxXst", change[i]) >= 0; i++ {
				bits |= map[byte]int{'r': 0o444, 'w': 0o222, 'x': 0o111, 'X': 0o111 * (mode >> 6 & 1)}[change[i]]
			}
			switch op {
			case '+':
				mode |= bits & who
			case '-':
				mode &^= bits & who
			default:
				mode = mode&^who | bits&who
			}
		}
	}
	return mode, true
}

func bourneWait(ctx context.Context, p *Proc) (int, error) {
	q := *p
	if p.Sh.Dialect == DialectV7 {
		q.Args = p.Args[:1] // which waits for everything, whatever it is asked
	}
	return waitBuiltin(ctx, &q), nil
}

func bourneNoJobs(_ context.Context, p *Proc) (int, error) {
	return 0, failure(p.Args[0], "no job control") // as only jsh has it
}

func bourneStop(ctx context.Context, p *Proc) (int, error) {
	if len(p.Args) < 2 {
		return 0, failure("usage", "stop id ...")
	}
	q := *p
	q.Args = append([]string{"stop", "-STOP"}, p.Args[1:]...)
	return bourneKill(ctx, &q)
}

func bourneKill(ctx context.Context, p *Proc) (int, error) {
	const usage = "kill [ [ -sig ] id ... | -l ]"
	s := p.Sh
	sig, args := "TERM", p.Args[1:]
	if len(args) == 0 {
		return p.objects("usage", usage)
	}
	if opt := args[0]; strings.HasPrefix(opt, "-") {
		if len(args) == 1 {
			if opt != "-l" {
				return p.objects("usage", usage)
			}
			var b strings.Builder
			for i, name := range s.signalNames()[1:] {
				b.WriteString(name)
				if s.interactive && (i+1)%10 != 0 {
					b.WriteByte('\t')
				} else {
					b.WriteByte('\n')
				}
			}
			p.Printf("%s\n", strings.TrimRight(b.String(), "\t\n"))
			return s.substStatus, nil
		}
		n := s.signalNumber(opt[1:])
		if n < 0 {
			return p.objects(p.Args[0], "bad signal")
		}
		sig, args = s.signalNames()[n], args[1:]
	}
	status := s.substStatus
	for _, arg := range args {
		id, group := strings.CutPrefix(arg, "-")
		pid, err := strconv.Atoi(id)
		why := ""
		switch {
		case strings.HasPrefix(arg, "%"):
			return 0, failure(p.Args[0], "no such job")
		case err != nil || pid < 0:
			why = "invalid id"
		case pid == 0:
			continue
		default:
			switch s.signal(ctx, pid, sig) {
			case "":
			case "Operation not permitted":
				why = "permission denied"
			default:
				why = "no such process"
				if group {
					why = "no such process group"
				}
			}
		}
		if why != "" {
			status, _ = p.objects(p.Args[0], why) //nolint:errcheck // which never fails
		}
	}
	return status, nil
}

func bournePwd(_ context.Context, p *Proc) (int, error) {
	p.Printf("%s\n", p.Sh.Dir)
	return 0, nil
}

func bourneEcho(_ context.Context, p *Proc) (int, error) {
	p.Printf("%s", svr4Echo(p.Args[1:]))
	return 0, nil
}

// svr4Echo returns what System V's echo prints, which has escapes and no
// options.
func svr4Echo(args []string) string {
	var b strings.Builder
	text := strings.Join(args, " ")
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' || i+1 == len(text) {
			b.WriteByte(text[i])
			continue
		}
		i++
		switch c := text[i]; c {
		case 'b', 'f', 'n', 'r', 't', 'v', '\\':
			b.WriteByte("\b\f\n\r\t\v\\"[strings.IndexByte(`bfnrtv\`, c)])
		case 'c':
			return b.String()
		case '0':
			val := 0
			for n := 0; n < 3 && i+1 < len(text) && text[i+1] >= '0' && text[i+1] <= '7'; n++ {
				i++
				val = val<<3 | int(text[i]-'0')
			}
			b.WriteByte(byte(val))
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	return b.String() + "\n"
}

func bourneType(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	status := 0
	for _, name := range p.Args[1:] {
		file, err := s.bournePath(name)
		switch {
		case s.funcs[name] != nil:
			p.Printf("%s is a function\n%s", name, s.bourneFunc(name))
		case s.bourneCommand(name) != nil:
			p.Printf("%s is a shell builtin\n", name)
		case err != nil:
			p.Printf("%s not found\n", name)
			status = 1
		case s.hashed[name] > 0:
			p.Printf("%s is hashed (%s)\n", name, file)
		default:
			p.Printf("%s is %s\n", name, file)
		}
	}
	return status, nil
}

// bournePath returns where name is found, in the terms of PATH.
func (s *Shell) bournePath(name string) (string, error) {
	file, resolved, err := s.lookPathResolved(name, s.Vars["PATH"])
	if err != nil {
		return "", err
	}
	node, err := s.FS.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !s.canExecute(resolved, node.Mode) {
		return "", vfs.ErrPerm
	}
	if strings.Contains(name, "/") {
		file = name
	}
	return file, nil
}

func bourneHash(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	if len(p.Args) == 1 {
		p.Printf("hits\tcost\tcommand\n")
		for _, name := range slices.Sorted(maps.Keys(s.hashed)) {
			file, err := s.bournePath(name)
			if err != nil {
				continue
			}
			cost := 1 + slices.Index(strings.Split(s.Vars["PATH"], ":"), path.Dir(file))
			p.Printf("%d\t%d\t%s\n", s.hashed[name], cost, file)
		}
		return 0, nil
	}
	if opt := p.Args[1]; strings.HasPrefix(opt, "-") {
		if !strings.HasPrefix(opt, "-r") {
			return 0, failure("", "bad option(s)")
		}
		clear(s.hashed)
		return 0, nil
	}
	for _, name := range p.Args[1:] {
		if s.funcs[name] != nil || s.bourneCommand(name) != nil {
			continue
		}
		if _, err := s.bournePath(name); err != nil {
			return 0, failure(name, "not found")
		}
		s.hashed[name] += 0
	}
	return 0, nil
}

func bourneRead(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	svr4 := s.Dialect == DialectSVR4
	names, raw := p.Args[1:], false
	if svr4 && len(names) > 0 && names[0] == "-r" {
		names, raw = names[1:], true
	}
	if len(names) == 0 {
		return 0, failure("read", "missing arguments")
	}
	// Quoted characters, those after a backslash, separate nothing.
	var line []byte
	var quoted []bool
	status := 0
	var ch [1]byte
	get := func() bool {
		n, err := p.Stdin.Read(ch[:])
		for n == 0 && err == nil {
			n, err = p.Stdin.Read(ch[:])
		}
		if n == 0 {
			status = 1
		}
		return n == 1
	}
	for get() && ch[0] != '\n' {
		c, q := ch[0], false
		if c == '\\' && !raw {
			if !get() {
				break
			}
			if ch[0] == '\n' {
				continue
			}
			c, q = ch[0], true
		}
		if len(line) < maxVarBytes {
			line, quoted = append(line, c), append(quoted, q)
		}
	}
	ifs := s.Vars["IFS"]
	blank := func(i int) bool { return i < len(line) && !quoted[i] && strings.IndexByte(ifs, line[i]) >= 0 }
	i := 0
	skip := func() {
		for svr4 && blank(i) {
			i++
		}
	}
	skip()
	for n, name := range names {
		start := i
		if n < len(names)-1 {
			for i < len(line) && !blank(i) {
				i++
			}
		} else {
			i = len(line)
			for svr4 && i > start && blank(i-1) {
				i--
			}
		}
		if err := s.bourneAssign(name, string(line[start:i])); err != nil {
			return 0, err
		}
		if i < len(line) {
			i++ // the separator
		}
		skip()
	}
	return status, nil
}

func bourneGetopts(_ context.Context, p *Proc) (int, error) {
	s := p.Sh
	if len(p.Args) < 3 {
		return p.objects("getopts", "missing arguments")
	}
	optind, err := bourneNumber(s.Vars["OPTIND"])
	if err != nil {
		return 0, err
	}
	opts, name := p.Args[1], p.Args[2]
	args := s.Params[1:]
	if len(p.Args) > 3 {
		args = p.Args[3:]
	}
	if optind != s.optind { // a script that starts over
		s.optind, s.optoff = optind, 1
	}
	set := func(opt string, arg *string) (int, error) {
		s.Vars["OPTIND"] = strconv.Itoa(s.optind)
		if arg != nil {
			s.Vars["OPTARG"] = *arg
		} else {
			delete(s.Vars, "OPTARG")
		}
		return 0, s.bourneAssign(name, opt)
	}
	done := func() (int, error) {
		s.Vars["OPTIND"] = strconv.Itoa(s.optind)
		return 1, s.bourneAssign(name, "")
	}
	if s.optind < 1 || s.optind > len(args) {
		return done()
	}
	word := args[s.optind-1]
	if s.optoff <= 1 {
		if len(word) < 2 || word[0] != '-' {
			return done()
		}
		if word == "--" {
			s.optind++
			return done()
		}
		s.optoff = 1
	}
	c := word[s.optoff]
	s.optoff++
	last := s.optoff >= len(word)
	at := strings.IndexByte(opts, c)
	next := func() { s.optind, s.optoff = s.optind+1, 1 }
	if c == ':' || at < 0 {
		if last {
			next()
		}
		s.getoptObjects(p.Stderr, "illegal option", c)
		return set("?", nil)
	}
	if at+1 >= len(opts) || opts[at+1] != ':' {
		if last {
			next()
		}
		return set(string(rune(c)), nil)
	}
	arg := word[s.optoff:]
	if last {
		next()
		if s.optind > len(args) {
			s.getoptObjects(p.Stderr, "option requires an argument", c)
			return set("?", nil)
		}
		arg = args[s.optind-1]
	}
	next()
	return set(string(rune(c)), &arg)
}

// getoptObjects reports an option letter as getopt(3) does, which always
// names the shell.
func (s *Shell) getoptObjects(w io.Writer, why string, letter byte) {
	if s.uxLabels {
		s.complain(w, failure("", why+" -- "+string(rune(letter))))
		return
	}
	printf(w, "%s: %s -- %c\n", s.Params[0], why, letter)
}

// bourneUlimit is System V's ulimit. Nothing here is held to a limit, so one
// that is set is only remembered.
func bourneUlimit(_ context.Context, proc *Proc) (int, error) {
	sh := proc.Sh
	type limit struct {
		name   string
		letter byte
	}
	limits := []limit{
		{"coredump(blocks)", 'c'},
		{"data(kbytes)", 'd'},
		{"file(blocks)", 'f'},
		{"stack(kbytes)", 's'},
		{"time(seconds)", 't'},
		{"nofiles(descriptors)", 'n'},
		{"vmemory(kbytes)", 'v'},
	}
	var chosen []limit
	hard, soft := false, false
	args := proc.Args[1:]
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		opts := args[0][1:]
		args = args[1:]
		if opts == "-" {
			break
		}
		for _, c := range []byte(opts) {
			i := slices.IndexFunc(limits, func(l limit) bool { return l.letter == c })
			switch {
			case c == 'H':
				hard = true
			case c == 'S':
				soft = true
			case c == 'a' && len(chosen) == 0:
				chosen = append(chosen, limits...)
			case i >= 0 && len(chosen) < len(limits):
				chosen = append(chosen, limits[i])
			default:
				return proc.objects("ulimit", "bad ulimit")
			}
		}
	}
	if len(chosen) == 0 {
		chosen = limits[2:3]
	}
	value := func(c byte, hard bool) string {
		key := string(rune(c))
		if hard {
			key = "H" + key
		}
		switch v, set := sh.ulimits[key]; {
		case set:
			return v
		case c == 's':
			return "16384"
		case c == 'n' && hard:
			return "4096"
		case c == 'n':
			return "2048"
		default:
			return "unlimited"
		}
	}
	if len(args) == 0 {
		for _, l := range chosen {
			line := ""
			if len(chosen) > 1 {
				line = l.name + " "
			}
			if soft || !hard {
				line += value(l.letter, false)
			}
			if soft && hard {
				line += ":"
			}
			if hard {
				line += value(l.letter, true)
			}
			proc.Printf("%s\n", line)
		}
		return sh.substStatus, nil
	}
	n := args[0]
	if len(chosen) > 1 || len(args) > 1 || n != "unlimited" && (n == "" || strings.Trim(n, "0123456789") != "") {
		return proc.objects("ulimit", "bad ulimit")
	}
	if sh.ulimits == nil {
		sh.ulimits = make(map[string]string)
	}
	key := string(rune(chosen[0].letter))
	if soft || !hard {
		sh.ulimits[key] = n
	}
	if hard || !soft {
		sh.ulimits["H"+key] = n
	}
	return sh.substStatus, nil
}

func bourneTestBuiltin(_ context.Context, p *Proc) (int, error) {
	t := &bourneTest{p: p, args: p.Args[1:]}
	return t.run()
}

// v7Test is test(1) as 4.3BSD has it, a program.
func v7Test(p *Proc) int {
	t := &bourneTest{p: p, args: p.Args[1:]}
	status, err := t.run()
	if err != nil {
		p.Errorf("%v", err)
		return 255
	}
	return status
}

// A bourneTest evaluates the arguments of test from left to right, as test.c
// does, with no regard for how many there are.
type bourneTest struct {
	err  error
	p    *Proc
	args []string
	at   int
}

func (t *bourneTest) run() (int, error) {
	if path.Base(t.p.Args[0]) == "[" {
		if len(t.args) == 0 || t.args[len(t.args)-1] != "]" {
			return 0, failure("test", "] missing")
		}
		t.args = t.args[:len(t.args)-1]
	}
	if len(t.args) == 0 {
		return 1, nil
	}
	ok := t.either()
	if t.err != nil {
		return 0, t.err
	}
	if ok {
		return 0, nil
	}
	return 1, nil
}

func (t *bourneTest) fail(msg string) {
	if t.err == nil {
		t.err = failure("test", msg)
	}
	t.at = len(t.args) + 1
}

// peek returns the next argument, or "" and false if there is none.
func (t *bourneTest) peek() (string, bool) {
	if t.at >= len(t.args) {
		return "", false
	}
	return t.args[t.at], true
}

// need returns the next argument, which must be there.
func (t *bourneTest) need() string {
	arg, ok := t.peek()
	if !ok {
		t.fail("argument expected")
		return ""
	}
	t.at++
	return arg
}

func (t *bourneTest) either() bool {
	ok := t.both()
	for {
		if op, _ := t.peek(); op != "-o" || t.err != nil {
			return ok
		}
		t.at++
		right := t.both()
		ok = ok || right
	}
}

func (t *bourneTest) both() bool {
	ok := t.negated()
	for {
		if op, _ := t.peek(); op != "-a" || t.err != nil {
			return ok
		}
		t.at++
		right := t.negated()
		ok = ok && right
	}
}

func (t *bourneTest) negated() bool {
	if arg := t.need(); arg == "!" {
		return !t.primary()
	}
	t.at--
	return t.primary()
}

func (t *bourneTest) primary() bool {
	a := t.need()
	if t.err != nil {
		return false
	}
	if a == "(" {
		t.p.Sh.depth++
		defer func() { t.p.Sh.depth-- }()
		if t.p.Sh.depth >= maxDepth {
			t.fail("argument expected")
			return false
		}
		ok := t.either()
		if t.need() != ")" && t.err == nil {
			t.fail(") expected")
		}
		return ok
	}
	if op, _ := t.peek(); op != "=" && op != "!=" {
		if ok, known := t.unary(a); known {
			return ok
		}
	}
	op, more := t.peek()
	if !more || op == "-a" || op == "-o" {
		return a != ""
	}
	t.at++
	b := t.need()
	if t.err != nil {
		return false
	}
	x, y := looseNumber(a), looseNumber(b)
	switch op {
	case "=":
		return a == b
	case "!=":
		return a != b
	case "-eq":
		return x == y
	case "-ne":
		return x != y
	case "-gt":
		return x > y
	case "-lt":
		return x < y
	case "-ge":
		return x >= y
	case "-le":
		return x <= y
	default:
		t.fail("unknown operator " + op)
		return false
	}
}

// looseNumber returns the number s starts with, or 0.
func looseNumber(s string) int64 {
	s = strings.TrimLeft(s, " \t")
	end := 0
	if s != "" && (s[0] == '-' || s[0] == '+') {
		end++
	}
	for end < len(s) && isDigit(s[end]) {
		end++
	}
	n, _ := strconv.ParseInt(s[:end], 10, 64) //nolint:errcheck // 0 then
	return n
}

// unary evaluates the operator op of one argument, if it is one.
func (t *bourneTest) unary(op string) (ok, known bool) {
	if len(op) != 2 || op[0] != '-' {
		return false, false
	}
	s := t.p.Sh
	links := s.Dialect == DialectSVR4
	switch c := op[1]; c {
	case 'n':
		return t.need() != "", true
	case 'z':
		return t.need() == "" && t.err == nil, true
	case 't':
		fd := "1"
		if next, more := t.peek(); more && next != "-a" && next != "-o" {
			fd = next
			t.at++
		}
		return fd == "0" && s.TTY != nil && t.p.Stdin == s.Stdin || fd == "1" && t.p.StdoutIsTerminal() || fd == "2" && t.p.StderrIsTerminal(), true
	case 'r', 'w', 'x':
		mode := map[byte]fs.FileMode{'r': 4, 'w': 2, 'x': 1}[c]
		name := t.need()
		if _, err := s.FS.Stat(s.abs(name)); err != nil || name == "" {
			return false, true
		}
		return s.FS.Access(s.abs(name), mode) == nil, true
	case 'h', 'L':
		if !links {
			return false, false
		}
		node, err := s.FS.Lstat(s.abs(t.need()))
		return err == nil && node.Mode&fs.ModeSymlink != 0, true
	case 'f', 'd', 'c', 'b', 'p', 'u', 'g', 'k', 's':
		name := t.need()
		node, err := s.FS.Stat(s.abs(name))
		if err != nil || name == "" {
			return false, true
		}
		switch mode := node.Mode; c {
		case 'f':
			return mode.IsRegular() || !links && !mode.IsDir(), true
		case 'd':
			return mode.IsDir(), true
		case 'c':
			return mode&fs.ModeCharDevice != 0, true
		case 'b':
			return mode&(fs.ModeDevice|fs.ModeCharDevice) == fs.ModeDevice, true
		case 'p':
			return mode&fs.ModeNamedPipe != 0, true
		case 'u':
			return mode&fs.ModeSetuid != 0, true
		case 'g':
			return mode&fs.ModeSetgid != 0, true
		case 'k':
			return mode&fs.ModeSticky != 0, true
		default:
			return node.Size > 0 || mode.IsDir(), true
		}
	default:
		return false, false
	}
}
