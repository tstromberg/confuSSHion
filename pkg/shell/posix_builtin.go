package shell

import (
	"context"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// usage reports that a builtin was given the option opt, which it does not
// have, with bash's synopsis of it, and returns its status.
func (p *Proc) usage(opt, synopsis string) int {
	name := p.Args[0]
	switch {
	case p.Sh.Dialect == DialectBash:
		p.Warnf("%s: %s: invalid option", name, opt)
		printf(p.Stderr, "%s: usage: %s\n", name, synopsis)
	case p.Sh.Dialect == DialectBusyBox:
		p.Warnf("%s: illegal option %s", name, opt)
	case p.Sh.netbsd:
		p.Warnf("%s: Unknown option %s", name, opt)
	case p.Sh.almquist():
		p.Warnf("%s: Illegal option %s", name, opt)
	default:
		p.Warnf("%s: %s: unknown option", name, opt)
	}
	return 2
}

func set(_ context.Context, p *Proc) int {
	s := p.Sh
	args := p.Args[1:]
	if len(args) == 0 {
		s.printAssignments(p.Stdout)
		return 0
	}
	letters := "aefnuvxmbCh"
	switch s.Dialect {
	case DialectBash:
		letters += "kptBEHPT"
	case DialectDash, DialectAsh, DialectBusyBox:
		letters = "aefnuvxmbCIVEisq"
		if s.Dialect == DialectAsh {
			letters += "hpPT"
		}
	default:
		letters += "kprstBDGHlA"
	}
	replace := false
	for len(args) > 0 && len(args[0]) > 1 && (args[0][0] == '-' || args[0][0] == '+') {
		opt := args[0]
		args = args[1:]
		if opt == "--" {
			replace = true
			break
		}
		on := opt[0] == '-'
		for _, c := range []byte(opt[1:]) {
			switch {
			case c == 'o' && len(args) == 0:
				s.printOptions(p.Stdout, on)
				return 0
			case c == 'o':
				name := args[0]
				args = args[1:]
				if !s.optionExists(name) {
					return p.badSetOption(opt[:1]+"o", name)
				}
				s.setOption(name, on)
			case strings.IndexByte(letters, c) < 0:
				return p.badSetOption(opt[:1]+string(rune(c)), "")
			case c == 'A' && s.Dialect == DialectKsh && len(args) > 0:
				s.arrays[args[0]] = newArray(false, args[1:]...)
				delete(s.Vars, args[0])
				if len(args) > 1 {
					s.Vars[args[0]] = args[1]
				}
				return 0
			case optionLetters[c] != "":
				s.setOption(optionLetters[c], on)
			default:
				for _, f := range bashFlags {
					if f.letter == string(rune(c)) {
						s.setOption(f.name, on)
					}
				}
			}
		}
	}
	if len(args) > 0 && args[0] == "-" && !replace {
		s.setOption("xtrace", false)
		s.setOption("verbose", false)
		args = args[1:]
	}
	if len(args) > 0 || replace {
		s.Params = append([]string{s.Params[0]}, args...)
	}
	return 0
}

// optionExists reports whether set -o knows name.
func (s *Shell) optionExists(name string) bool {
	switch s.Dialect {
	case DialectDash:
		return slices.Contains(strings.Fields(dashOptions), name)
	case DialectAsh:
		if s.netbsd {
			return slices.Contains(strings.Fields(netbsdOptions), name)
		}
		return slices.Contains(strings.Fields(ashOptions), name)
	case DialectBusyBox:
		return name == "pipefail" || slices.Contains(strings.Fields(dashOptions), name)
	default:
	}
	for _, o := range bashOptions {
		if o.name == name {
			return true
		}
	}
	return s.Dialect != DialectBash && slices.Contains([]string{
		"bgnice", "gmacs", "globstar", "letoctal", "login_shell",
		"markdirs", "multiline", "rc", "restricted", "showme", "trackall", "viraw", "csh-history", "nohup", "sh", "bgnice",
	}, name)
}

// badSetOption reports an option that set does not have, or the name that -o
// was given, and returns its status.
func (p *Proc) badSetOption(opt, name string) int {
	s := p.Sh
	switch {
	case s.Dialect == DialectBash && name != "":
		p.Warnf("set: %s: invalid option name", name)
		if !s.Bash.atLeast(4, 0) {
			return 1
		}
		return 2
	case s.Dialect == DialectBash && !s.Bash.atLeast(4, 0):
		return p.usage(opt, "set [--abefhkmnptuvxBCHP] [-o option] [arg ...]")
	case s.Dialect == DialectBash:
		return p.usage(opt, "set [-abefhkmnptuvxBCEHPT] [-o option-name] [--] [-] [arg ...]")
	case s.Dialect == DialectBusyBox && name != "":
		p.usage(opt+" "+name, "")
		return 1 // which, unlike the others, goes on
	case s.almquist():
		if name != "" {
			opt += " " + name
		}
		return p.usage(opt, "")
	case name != "":
		p.Warnf("set: %s: bad option(s)", name)
	default:
		p.Warnf("set: %s: unknown option", opt)
	}
	printf(p.Stderr, "Usage: set [-sabefhkmnprtuvxBCGH] [-A name] [-o[option]] [arg ...]\n")
	return 2
}

// printAssignments lists the variables as set does.
func (s *Shell) printAssignments(w io.Writer) {
	for _, k := range s.bourneNames() {
		val, ok := s.Vars[k]
		switch {
		case !ok:
		case s.Dialect == DialectDash || s.Dialect == DialectBusyBox:
			printf(w, "%s='%s'\n", k, strings.ReplaceAll(val, "'", `'"'"'`))
		case s.Dialect == DialectAsh:
			printf(w, "%s=%s\n", k, s.ashQuote(val))
		case val == "" && s.Dialect == DialectBash:
			printf(w, "%s=\n", k)
		case s.Dialect == DialectBash && s.arrays[k] != nil:
			printf(w, "%s=%s\n", k, s.arrayValue(s.arrays[k], bashQuote))
		default:
			printf(w, "%s=%s\n", k, s.assignmentQuote(val))
		}
	}
}

func umask(_ context.Context, p *Proc) int {
	s := p.Sh
	args := p.Args[1:]
	symbolic := len(args) > 0 && args[0] == "-S"
	if symbolic {
		args = args[1:]
	}
	if len(args) == 0 {
		if symbolic {
			p.Printf("%s\n", s.umaskText())
		} else {
			p.Printf("%04o\n", s.Umask)
		}
		return 0
	}
	arg := args[0]
	if len(arg) > 1 && arg[0] == '-' && s.ksh93 {
		p.Warnf("umask: %s: unknown option", arg[:2])
		printf(p.Stderr, "Usage: umask [-S] [mask]\n")
		return 2
	}
	if len(arg) > 1 && arg[0] == '-' && (s.almquist() || s.Dialect == DialectBash) {
		return p.usage(arg[:2], "umask [-p] [-S] [mode]")
	}
	if arg != "" && isDigit(arg[0]) {
		val, err := strconv.ParseUint(arg, 8, 12)
		if err == nil && val <= 0o7777 {
			s.Umask = int(val) & 0o777
			return 0
		}
		switch {
		case s.Dialect == DialectBash:
			p.Warnf("umask: %s: octal number out of range", arg)
		case s.Dialect == DialectBusyBox:
			p.Warnf("umask: illegal mode: %s", arg)
			return 1
		case s.almquist():
			p.Warnf("umask: Illegal number: %s", arg)
			return 2
		default:
			p.Warnf("umask: %s: bad number", arg)
		}
		return 1
	}
	mode, ok := symbolicMode(arg, ^s.Umask&0o777)
	if !ok {
		switch {
		case s.Dialect == DialectBash:
			who := strings.TrimLeft(arg, "ugoa")
			if len(who) > 1 && strings.IndexByte("+-=", who[0]) >= 0 {
				p.Warnf("umask: `%s': invalid symbolic mode character", strings.TrimLeft(who[1:], "rwxXst")[:1])
				return 1
			}
			p.Warnf("umask: `%s': invalid symbolic mode operator", who[:min(1, len(who))])
		case s.Dialect == DialectBusyBox:
			p.Warnf("umask: illegal mode: %s", arg)
		case s.almquist():
			if s.Dialect == DialectAsh {
				p.Warnf("umask: Illegal number: %s", arg)
				return 2
			}
			p.Warnf("umask: Illegal mode: %s", arg)
			return 2
		default:
			if s.ksh93 { // which lets it be
				return 0
			}
			p.Warnf("umask: %s: bad format", arg)
		}
		return 1
	}
	s.Umask = ^mode & 0o777
	return 0
}

// umaskText returns what the umask leaves allowed, as umask -S prints it.
func (s *Shell) umaskText() string {
	var b strings.Builder
	for i, who := range []string{"u=", ",g=", ",o="} {
		b.WriteString(who)
		for j, c := range []byte("rwx") {
			if s.Umask>>(6-3*i)&(4>>j) == 0 {
				b.WriteByte(c)
			}
		}
	}
	return b.String()
}

// A readRequest is what the options of read ask for.
type readRequest struct {
	prompt  string
	array   string
	names   []string
	from    int // the descriptor to read
	count   int // read no more than this, if not negative
	timeout time.Duration
	coproc  bool // -p of ksh, which reads from a coprocess
	raw     bool
	delim   byte
	exact   bool
	timed   bool
}

const bashReadUsage = "read [-Eers] [-a array] [-d delim] [-i text] [-n nchars] [-N nchars] [-p prompt] [-t timeout] " +
	"[-u fd] [name ...]"

// readOptions reads the options of read. If they are wrong, it reports that
// and returns the status.
func (p *Proc) readOptions() (r readRequest, status int) {
	s := p.Sh
	r = readRequest{delim: '\n', count: -1}
	takes, flags := "adinNptu", "ersE"
	switch s.Dialect {
	case DialectDash:
		takes, flags = "p", "r"
	case DialectAsh:
		takes, flags = "ptu", "re"
	case DialectBusyBox:
		takes, flags = "pntud", "rs"
	case DialectBash:
	default:
		takes, flags = "dnNtu", "rspCSv"
	}
	args := p.Args[1:]
	if s.ksh93 && len(args) > 1 && args[0] == "-A" {
		r.array, args = args[1], args[2:]
	}
	for len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		opts := args[0][1:]
		args = args[1:]
		if opts == "-" {
			break
		}
		for i := range len(opts) {
			c := opts[i]
			if strings.IndexByte(flags, c) >= 0 {
				r.raw = r.raw || c == 'r'
				r.coproc = r.coproc || c == 'p'
				continue
			}
			if strings.IndexByte(takes, c) < 0 && s.ksh93 {
				p.Warnf("read: -%c: unknown option", c)
				printf(p.Stderr, "Usage: read [-ACprsSv] [-d delim] [-u fd] [-t timeout] [-n count] [-N count]\n"+
					"            [var?prompt] [var ...]\n")
				return r, 2
			}
			if strings.IndexByte(takes, c) < 0 {
				return r, p.usage("-"+string(rune(c)), bashReadUsage)
			}
			val := opts[i+1:]
			if val == "" {
				if len(args) == 0 {
					switch {
					case s.Dialect == DialectBash:
						p.Warnf("read: -%c: option requires an argument", c)
						printf(p.Stderr, "read: usage: %s\n", bashReadUsage)
					case s.almquist():
						p.Warnf("read: No arg for -%c option", c)
					default:
						p.Warnf("read: -%c: argument expected", c)
					}
					return r, 2
				}
				val, args = args[0], args[1:]
			}
			switch c {
			case 'a':
				r.array = val
			case 'd':
				r.delim = (val + "\x00")[0]
			case 'n', 'N':
				r.exact = c == 'N'
				r.count, _ = strconv.Atoi(val) //nolint:errcheck // 0 then
			case 'p':
				r.prompt = val
			case 'u':
				r.from, _ = strconv.Atoi(val) //nolint:errcheck // 0 then
			case 't':
				secs, _ := strconv.ParseFloat(val, 64) //nolint:errcheck // 0 then
				r.timeout, r.timed = time.Duration(min(secs, 1e6)*float64(time.Second)), true
			default:
			}
			break
		}
	}
	r.names = args
	return r, 0
}

// checkReadNames returns the status with which read refuses names, or 0.
func (p *Proc) checkReadNames(names []string) int {
	s := p.Sh
	for _, name := range names {
		if syntax.ValidName(name) {
			continue
		}
		switch {
		case s.Dialect == DialectBash:
			p.Warnf("read: `%s': not a valid identifier", name)
			return 1
		case s.almquist():
			p.Warnf("read: %s: bad variable name", name)
			return 2
		default:
			if s.ksh93 {
				p.Warnf("read: %s: invalid variable name", name)
				return 1
			}
			p.Warnf("read: %s: is not an identifier", name)
			return 1
		}
	}
	return 0
}

func read(ctx context.Context, proc *Proc) int {
	sh := proc.Sh
	req, status := proc.readOptions()
	if status != 0 {
		return status
	}
	if req.coproc {
		proc.Warnf("read: no query process")
		return 1
	}
	if status = proc.checkReadNames(req.names); status != 0 {
		return status
	}
	if len(req.names) == 0 && req.array == "" && sh.plainAsh() {
		proc.Warnf("read: arg count")
		return 2
	}
	if req.prompt != "" && proc.Terminal() {
		printf(proc.Stderr, "%s", req.prompt)
	}
	if req.timed && !proc.Terminal() && req.timeout == 0 {
		return 0 // input is there, or the end of it
	}

	stdin := proc.Stdin
	if req.from > 2 {
		d := sh.descs[req.from]
		if d == nil || d.in == nil {
			proc.Warnf("read: %d: invalid file descriptor: Bad file descriptor", req.from)
			return 1
		}
		stdin = d.in
	}

	// Characters after a backslash separate nothing.
	var line []byte
	var quoted []bool
	var ch [1]byte
	get := func() bool { // a byte at a time, so as not to take input past the line
		for ctx.Err() == nil {
			n, err := stdin.Read(ch[:])
			if n == 1 {
				return true
			}
			if err != nil {
				break
			}
		}
		status = 1
		return false
	}
	for req.count != 0 && len(line) < maxVarBytes {
		if !get() {
			break
		}
		c, q := ch[0], false
		if c == req.delim && !req.exact {
			break
		}
		if c == 0 {
			continue
		}
		if c == '\\' && !req.raw {
			if !get() {
				break
			}
			if ch[0] == '\n' {
				continue
			}
			c, q = ch[0], true
		}
		line, quoted = append(line, c), append(quoted, q)
		if req.count > 0 {
			req.count--
		}
	}

	if req.array != "" {
		vals := sh.readFields(line, quoted, -1)
		sh.arrays[req.array] = newArray(false, vals...)
		delete(sh.Vars, req.array)
		if len(vals) > 0 {
			sh.setVar(req.array, vals[0])
		}
		return status
	}
	names := req.names
	if len(names) == 0 {
		sh.setVar("REPLY", string(line)) // blanks and all
		if sh.ksh93 {
			return 0
		}
		return status
	}
	var fields []string
	if req.exact {
		fields = []string{string(line)}
	} else {
		fields = sh.readFields(line, quoted, len(names))
	}
	for i, name := range names {
		if sh.readonly[name] {
			return sh.assignReadonly(proc.Stderr, "read", name, false)
		}
		val := ""
		if i < len(fields) {
			val = fields[i]
		}
		sh.setVar(name, val)
	}
	return status
}

// readFields splits a line read at the separators in IFS that are not quoted,
// into no more than limit fields if that is not negative.
func (s *Shell) readFields(line []byte, quoted []bool, limit int) []string {
	ifs, set := s.Vars["IFS"]
	if !set {
		ifs = " \t\n"
	}
	separates := func(i int) bool { return i < len(line) && !quoted[i] && strings.IndexByte(ifs, line[i]) >= 0 }
	blank := func(i int) bool { return separates(i) && strings.IndexByte(" \t\n", line[i]) >= 0 }
	skip := func(i int) int {
		for blank(i) {
			i++
		}
		return i
	}
	var fields []string
	for i := skip(0); i < len(line); {
		start := i
		for i < len(line) && !separates(i) {
			i++
		}
		end := i
		i = skip(i)
		if i < len(line) && separates(i) && !blank(i) {
			i = skip(i + 1)
		}
		if len(fields) == limit-1 && i < len(line) {
			// What is left goes to the last field, separators and all but
			// for blanks at the end.
			end = len(line)
			for end > start && blank(end-1) {
				end--
			}
			return append(fields, string(line[start:end]))
		}
		fields = append(fields, string(line[start:end]))
	}
	return fields
}

func getopts(_ context.Context, proc *Proc) int {
	sh := proc.Sh
	if len(proc.Args) < 3 {
		switch {
		case sh.Dialect == DialectBash:
			printf(proc.Stderr, "getopts: usage: getopts optstring name [arg ...]\n")
		case sh.Dialect == DialectAsh:
			proc.Warnf("getopts: usage: getopts optstring var [arg]")
		case sh.almquist():
			proc.Warnf("getopts: Usage: getopts optstring var [arg...]")
		default:
			printf(proc.Stderr, "Usage: getopts [-a name] opstring name [args...]\n")
		}
		return 2
	}
	opts, name := proc.Args[1], proc.Args[2]
	args := sh.Params[1:]
	if len(proc.Args) > 3 {
		args = proc.Args[3:]
	}
	silent := strings.HasPrefix(opts, ":")
	opts = strings.TrimPrefix(opts, ":")
	index := 1
	if n, err := strconv.Atoi(sh.Vars["OPTIND"]); err == nil && n > 0 {
		index = n
	}
	if sh.almquist() && sh.Dialect != DialectAsh && index > len(args)+1 {
		index = 1
	}
	if index != sh.optind { // the script starts over
		sh.optind, sh.optoff = index, 1
	}
	set := func(status int, opt, arg string, hasArg bool) int {
		sh.Vars["OPTIND"] = strconv.Itoa(sh.optind)
		if hasArg {
			sh.Vars["OPTARG"] = arg
		} else {
			delete(sh.Vars, "OPTARG")
		}
		sh.Vars[name] = opt
		return status
	}
	if sh.optind > len(args) {
		return set(1, "?", "", false)
	}
	word := args[sh.optind-1]
	if sh.optoff <= 1 {
		if len(word) < 2 || word[0] != '-' {
			return set(1, "?", "", false)
		}
		if word == "--" {
			sh.optind++
			return set(1, "?", "", false)
		}
		sh.optoff = 1
	}
	c := word[min(sh.optoff, len(word)-1)]
	sh.optoff++
	last := sh.optoff >= len(word)
	next := func() { sh.optind, sh.optoff = sh.optind+1, 1 }
	letter := string(rune(c))
	at := strings.IndexByte(opts, c)
	if c == ':' || at < 0 {
		if last {
			next()
		}
		if silent {
			return set(0, "?", letter, true)
		}
		switch {
		case sh.Dialect == DialectBash:
			printf(proc.Stderr, "%s: illegal option -- %c\n", sh.Params[0], c)
		case sh.netbsd:
			printf(proc.Stderr, "Unknown option -%c\n", c)
		case sh.almquist():
			printf(proc.Stderr, "Illegal option -%c\n", c)
		default:
			proc.Warnf("getopts: %c: bad option(s)", c)
		}
		return set(0, "?", "", false)
	}
	if at+1 >= len(opts) || opts[at+1] != ':' {
		if last {
			next()
		}
		return set(0, letter, "", false)
	}
	arg := word[min(sh.optoff, len(word)):]
	if last {
		next()
		if sh.optind > len(args) {
			if silent {
				return set(0, ":", letter, true)
			}
			switch {
			case sh.Dialect == DialectBash:
				printf(proc.Stderr, "%s: option requires an argument -- %c\n", sh.Params[0], c)
			case sh.almquist():
				printf(proc.Stderr, "No arg for -%c option\n", c)
			default:
				proc.Warnf("getopts: %c: argument expected", c)
			}
			return set(0, "?", "", false)
		}
		arg = args[sh.optind-1]
	}
	next()
	return set(0, letter, arg, true)
}

// hash remembers where commands are, which makes no difference here, but it
// does say what is not there.
func hash(_ context.Context, p *Proc) int {
	s := p.Sh
	status := 0
	if len(p.Args) > 1 && strings.HasPrefix(p.Args[1], "-") && p.Args[1] != "-r" && p.Args[1] != "--" && (s.plainAsh() && p.Args[1] != "-v") {
		return p.usage(p.Args[1][:min(2, len(p.Args[1]))], "")
	}
	if len(p.Args) > 1 && p.Args[1] == "-r" {
		clear(s.hashed)
	}
	for _, name := range p.Args[1:] {
		if strings.HasPrefix(name, "-") || s.builtin(name) != nil || s.funcs[name] != nil {
			continue
		}
		if _, err := s.lookPath(name); err != nil {
			if s.Dialect == DialectAsh {
				p.Warnf("%s: not found", name)
			} else {
				p.Warnf("hash: %s: not found", name)
			}
			status = 1
			continue
		}
		s.hashed[name] += 0
	}
	if len(p.Args) > 1 {
		return status
	}
	names := slices.Sorted(maps.Keys(s.hashed))
	if s.Dialect == DialectBash {
		switch {
		case len(names) > 0:
			p.Printf("hits\tcommand\n")
		case !s.posixMode():
			p.Printf("hash: hash table empty\n")
		default:
		}
	}
	for _, name := range names {
		file, err := s.lookPath(name)
		switch {
		case err != nil:
		case s.Dialect == DialectBash:
			p.Printf("%4d\t%s\n", s.hashed[name], file)
		default:
			p.Printf("%s\n", file)
		}
	}
	return status
}

// foreground is fg and bg. Jobs run from when they start, so that bg has
// nothing to do and fg waits for one.
func foreground(ctx context.Context, p *Proc) int {
	s := p.Sh
	name := p.Args[0]
	if !s.interactive && !s.option("monitor", false) && !s.almquist() {
		if s.Dialect == DialectBash {
			p.Warnf("%s: no job control", name)
		}
		return 1
	}
	spec := "%+"
	if len(p.Args) > 1 {
		spec = p.Args[1]
		if s.Dialect == DialectBash && !strings.HasPrefix(spec, "%") {
			spec = "%" + spec
		}
	}
	j := s.job(spec)
	if j == nil {
		shown := "current"
		if len(p.Args) > 1 {
			shown = p.Args[1]
		}
		switch {
		case s.Dialect == DialectBash:
			p.Warnf("%s: %s: no such job", name, shown)
			return 1
		case s.almquist() && len(p.Args) > 1:
			p.Warnf("%s: No such job: %s", name, shown)
			return 2
		case s.almquist():
			p.Warnf("%s: No current job", name)
			return 2
		default:
			p.Warnf("%s: no such job", name)
			return 1
		}
	}
	if name == "bg" {
		if s.Dialect == DialectBash {
			p.Warnf("bg: job %d already in background", j.id)
			return 0
		}
		p.Printf("[%d] %s\n", j.id, j.Cmd)
		return 0
	}
	p.Printf("%s\n", j.Cmd)
	q := *p
	q.Args = []string{"wait", strconv.Itoa(j.PID)}
	return waitBuiltin(ctx, &q)
}
