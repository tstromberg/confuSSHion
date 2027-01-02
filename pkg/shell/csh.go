package shell

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// tcsh runs csh syntax only as far as sessions use it. Each command between
// semicolons is checked and rewritten the way tcsh reads it, then run by the
// Bourne machinery, which handles the pipelines and lists the two shells
// share. Messages follow tcsh 6.22 on FreeBSD 15.1.

// CshSh is tcsh, /bin/csh and /bin/tcsh on FreeBSD and DragonFly, as a
// program.
func CshSh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectCsh, "")
}

// cshNotBuiltin are Bourne words tcsh has no command for.
var cshNotBuiltin = map[string]bool{
	"export": true, "local": true, "declare": true, "typeset": true, "readonly": true,
	"function": true, "for": true, "until": true, "select": true, "then": true, "elif": true,
	"fi": true, "do": true, "done": true, "case": true, "esac": true, "[[": true, "{": true,
	"}": true, ".": true, "trap": true, "command": true, "shopt": true,
	"getopts": true, "let": true, "return": true,
}

// cshBuiltins are the tcsh builtins which(1) names.
var cshBuiltins = []string{
	"alias", "bg", "cd", "chdir", "echo", "eval", "exec", "exit", "fg", "foreach", "history",
	"if", "jobs", "kill", "limit", "logout", "set", "setenv", "shift", "source", "umask",
	"unalias", "unset", "unsetenv", "wait", "which", "while",
}

// cshVars sets the variables tcsh defines at startup, and enables aliases.
func (s *Shell) cshVars() {
	osName := ""
	switch {
	case strings.Contains(s.Bash.MachType, "-freebsd"):
		osName = "FreeBSD"
	case strings.Contains(s.Bash.MachType, "-dragonfly"):
		osName = "DragonFly"
	default:
	}
	id, _ := ResolveIDFromFS(s.FS, s.FS.User) // zero ids if the user is unknown
	defaults := map[string]string{
		"addsuffix": "", "anyerror": "", "argv": "", "cdtohome": "", "csubstnonl": "", "owd": "", "tty": "",
		"cwd": s.Dir, "dirstack": s.Dir, "echo_style": "bsd", "history": "100", "killring": "30",
		"home": s.Vars["HOME"], "user": s.Vars["USER"], "term": s.Vars["TERM"], "shell": "/bin/csh",
		"path": strings.ReplaceAll(s.Vars["PATH"], ":", " "), "shlvl": "1", "status": "0",
		"tcsh": "6.22.04", "uid": strconv.Itoa(id.UID), "euid": strconv.Itoa(id.UID),
		"euser": id.User, "gid": strconv.Itoa(id.GID), "group": id.Group,
	}
	if osName != "" {
		defaults["version"] = "tcsh 6.22.04 (Astron) 2021-04-26 (x86_64-amd-" + osName +
			") options wide,nls,dl,al,kan,sm,rh,color,filec"
	}
	for k, v := range defaults {
		if _, ok := s.Vars[k]; !ok {
			s.Vars[k] = v
		}
	}
	if s.Aliases == nil {
		s.Aliases = make(map[string]string)
	}
}

// evalCsh runs src as tcsh does, a line and then a command at a time.
func (s *Shell) evalCsh(ctx context.Context, src string, f fds) {
	if _, ok := s.Vars["status"]; !ok {
		s.cshVars() // here rather than in New, which runs before SetBash
	}
	for line := range strings.SplitSeq(src, "\n") {
		for _, cmd := range cshSplit(line, ';') {
			if s.halted(ctx) {
				return
			}
			if !s.cshCommand(ctx, strings.TrimSpace(cmd), f) {
				break // a substitution error abandons the rest of the line
			}
			s.Vars["status"] = strconv.Itoa(s.Status)
		}
		s.Vars["status"] = strconv.Itoa(s.Status)
	}
}

// cshCommand runs one command, reporting false if a substitution error
// abandons the rest of its line.
func (s *Shell) cshCommand(ctx context.Context, cmd string, f fds) bool {
	if cmd == "" {
		return true
	}
	if msg := s.cshSubstError(cmd); msg != "" {
		printf(f.err, "%s\n", msg)
		s.Status = 1
		return false
	}
	words := cshSplit(cmd, ' ')
	name := words[0]
	switch {
	case cshNotBuiltin[name] || isAssignment(name):
		printf(f.err, "%s: Command not found.\n", name)
		s.Status = 1
		return true
	case name == "if" || name == "while":
		if len(words) == 1 || !strings.HasPrefix(words[1], "(") {
			printf(f.err, "%s: Expression Syntax.\n", name)
			s.Status = 1
			return true
		}
		if name == "if" {
			return s.cshIf(ctx, cmd, f)
		}
		return true // loops read their bodies from later lines
	case name == "foreach" || name == "switch":
		return true
	case name == "set" && strings.Contains(cmd, "("):
		// A list, which Bourne syntax cannot carry.
		args := []string{name}
		for _, w := range words[1:] {
			args = append(args, s.cshWord(w))
		}
		s.Status = cshSet(ctx, &Proc{Sh: s, Args: args, Stdin: f.in, Stdout: f.out, Stderr: f.err, PID: s.PID})
		return true
	}
	rewritten, err := cshRedirects(cmd)
	if err != "" {
		printf(f.err, "%s\n", err)
		s.Status = 1
		return true
	}
	for _, w := range words[1:] {
		if w != "[" && hasMeta(w) && !strings.ContainsAny(w, `'"$`) && len(s.glob(s.abs(w))) == 0 {
			printf(f.err, "%s: No match.\n", name)
			s.Status = 1
			return true
		}
	}
	file, perr := s.parse(rewritten)
	if perr != nil {
		printf(f.err, "Invalid null command.\n")
		s.Status = 1
		return true
	}
	s.stmts(ctx, file.Stmts, f)
	return true
}

// isAssignment reports whether word is a Bourne assignment, name=value.
func isAssignment(word string) bool {
	name, _, ok := strings.Cut(word, "=")
	return ok && syntax.ValidName(name)
}

// cshSplit splits line at sep outside quotes, backquotes, and parentheses;
// splitting at a space also drops empty fields.
func cshSplit(line string, sep byte) []string {
	var out []string
	var quote byte
	depth, start := 0, 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\\':
			i++
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth = max(depth-1, 0)
		case c == sep && depth == 0 || sep == ' ' && c == '\t' && depth == 0:
			out = append(out, line[start:i])
			start = i + 1
		default:
		}
	}
	out = append(out, line[start:])
	if sep == ' ' {
		out = slices.DeleteFunc(out, func(w string) bool { return w == "" })
	}
	return out
}

// cshSubstError returns the error tcsh reports substituting cmd's
// variables, or "".
func (s *Shell) cshSubstError(cmd string) string {
	// Single quotes stop substitution and keep a backslash literal; inside
	// double quotes a single quote is an ordinary character.
	var quote byte
	for i := 0; i < len(cmd)-1; i++ {
		switch c := cmd[i]; {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
			continue
		case c == '\\':
			i++
			continue
		case c == '\'' && quote == 0:
			quote = c
			continue
		case c == '"':
			if quote == 0 {
				quote = c
			} else {
				quote = 0
			}
			continue
		case c != '$':
			continue
		default:
		}
		rest := cmd[i+1:]
		if rest[0] == '(' {
			return "Illegal variable name."
		}
		if rest[0] == '?' || rest[0] == '$' || rest[0] == '#' || rest[0] == '<' || rest[0] >= '0' && rest[0] <= '9' {
			continue
		}
		name := strings.TrimPrefix(rest, "{")
		end := strings.IndexFunc(name, func(r rune) bool {
			return r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
		})
		if end >= 0 {
			name = name[:end]
		}
		if name == "" {
			continue
		}
		if _, ok := s.Vars[name]; !ok {
			return name + ": Undefined variable."
		}
	}
	return ""
}

// cshWord removes w's quotes and substitutes its variables, for a builtin's
// arguments.
func (s *Shell) cshWord(w string) string {
	if strings.HasPrefix(w, "'") && strings.HasSuffix(w, "'") && len(w) > 1 {
		return w[1 : len(w)-1]
	}
	w = strings.Trim(w, `"`)
	return expandVars(w, func(name string) string { return s.Vars[name] })
}

// expandVars substitutes $name and ${name} in w using look.
func expandVars(w string, look func(string) string) string {
	var b strings.Builder
	for i := 0; i < len(w); i++ {
		if w[i] != '$' || i+1 == len(w) {
			b.WriteByte(w[i])
			continue
		}
		rest := w[i+1:]
		brace := rest[0] == '{'
		rest = strings.TrimPrefix(rest, "{")
		end := 0
		for end < len(rest) && (rest[end] == '_' || rest[end] >= 'a' && rest[end] <= 'z' ||
			rest[end] >= 'A' && rest[end] <= 'Z' || rest[end] >= '0' && rest[end] <= '9') {
			end++
		}
		if end == 0 {
			b.WriteByte('$')
			continue
		}
		b.WriteString(look(rest[:end]))
		i += end
		if brace {
			i += 2
		}
	}
	return b.String()
}

// cshRedirects rewrites cmd's redirections from csh to bash syntax. In csh
// a digit before > is an argument, and >& sends both outputs to a file.
func cshRedirects(cmd string) (bourne, errMsg string) {
	var b strings.Builder
	var quote byte
	outs := 0
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '|' && (i+1 == len(cmd) || cmd[i+1] != '|'):
			outs = 0
		case c >= '0' && c <= '9' && i+1 < len(cmd) && cmd[i+1] == '>' && (i == 0 || cmd[i-1] == ' '):
			b.WriteByte(c)
			b.WriteByte(' ')
			continue
		case c == '>':
			outs++
			if outs > 1 {
				return "", "Ambiguous output redirect."
			}
			op := ">"
			if i+1 < len(cmd) && cmd[i+1] == '>' {
				op, i = ">>", i+1
			}
			switch {
			case i+1 < len(cmd) && cmd[i+1] == '&':
				op, i = "&"+op, i+1
			case i+1 < len(cmd) && cmd[i+1] == '!':
				op, i = op+"|", i+1
			default:
			}
			b.WriteString(op)
			continue
		default:
		}
		b.WriteByte(c)
	}
	return b.String(), ""
}

// cshIf runs "if (expr) command".
func (s *Shell) cshIf(ctx context.Context, cmd string, f fds) bool {
	open := strings.Index(cmd, "(")
	depth, closing := 0, -1
	for i := open; i < len(cmd) && closing < 0; i++ {
		switch cmd[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				closing = i
			}
		default:
		}
	}
	if closing < 0 {
		printf(f.err, "Too many ('s.\n")
		s.Status = 1
		return true
	}
	ok, valid := s.cshExpr(strings.Fields(cmd[open+1 : closing]))
	if !valid {
		printf(f.err, "if: Expression Syntax.\n")
		s.Status = 1
		return true
	}
	rest := strings.TrimSpace(cmd[closing+1:])
	if !ok || rest == "" || rest == "then" {
		s.Status = 0
		return true
	}
	return s.cshCommand(ctx, rest, f)
}

// cshExpr evaluates the simple csh expressions sessions use: a number,
// a file test, or a string comparison. valid is false for others.
func (s *Shell) cshExpr(expr []string) (ok, valid bool) {
	for i, w := range expr {
		if after, found := strings.CutPrefix(w, "$?"); found {
			_, set := s.Vars[after]
			expr[i] = map[bool]string{true: "1", false: "0"}[set]
		} else {
			expr[i] = s.cshWord(w)
		}
	}
	switch {
	case len(expr) == 1:
		n, err := strconv.Atoi(expr[0])
		return n != 0, err == nil
	case len(expr) == 2 && len(expr[0]) == 2 && expr[0][0] == '-':
		node, err := s.FS.Stat(s.abs(expr[1]))
		switch expr[0][1] {
		case 'e':
			return err == nil, true
		case 'f':
			return err == nil && node.Mode.IsRegular(), true
		case 'd':
			return err == nil && node.Mode.IsDir(), true
		case 'x':
			return err == nil && node.Mode&0o111 != 0, true
		default:
			return false, false
		}
	case len(expr) == 3 && (expr[1] == "==" || expr[1] == "!="):
		return (expr[0] == expr[2]) == (expr[1] == "=="), true
	default:
		return false, false
	}
}

// cshBuiltin returns the tcsh builtin name whose syntax or messages
// differ from the Bourne shell's, or nil.
func cshBuiltin(name string) Command {
	switch name {
	case "setenv":
		return cshSetenv
	case "unsetenv":
		return func(_ context.Context, p *Proc) int {
			for _, k := range p.Args[1:] {
				delete(p.Sh.Vars, k)
				delete(p.Sh.Export, k)
			}
			return 0
		}
	case "set":
		return cshSet
	case "cd", "chdir":
		return cshCd
	case "exit":
		return cshExit
	case "umask":
		return cshUmask
	case "source":
		return cshSource
	case "which":
		return cshWhich
	case "limit":
		return cshLimit
	case "nice", "nohup":
		return cshRun
	case "alias":
		return cshAlias
	case "history":
		return func(_ context.Context, p *Proc) int {
			for i, h := range p.Sh.History {
				p.Printf("%6d\t%s\t%s\n", i+1, p.Sh.Login.Format("15:04"), h)
			}
			return 0
		}
	case "type", "ulimit":
		// FreeBSD's /usr/bin/type and /usr/bin/ulimit run sh's builtins.
		return func(ctx context.Context, p *Proc) int {
			p.Sh.Dialect = DialectAsh
			defer func() { p.Sh.Dialect = DialectCsh }()
			return builtin(name, DialectAsh)(ctx, p)
		}
	default:
		return nil
	}
}

// cshRun implements nice and nohup, which run the rest of their arguments.
func cshRun(ctx context.Context, p *Proc) int {
	args := p.Args[1:]
	if p.Args[0] == "nice" && len(args) > 0 && strings.ContainsRune("+-", rune(args[0][0])) {
		if _, err := strconv.Atoi(args[0]); err != nil {
			p.Errorf("nice: Badly formed number.")
			return 1
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return 0
	}
	return p.Sh.exec(ctx, args, p.Env, fds{in: p.Stdin, out: p.Stdout, err: p.Stderr})
}

func cshSetenv(_ context.Context, p *Proc) int {
	s, args := p.Sh, p.Args[1:]
	if len(args) == 0 {
		for _, k := range slices.Sorted(maps.Keys(s.Export)) {
			p.Printf("%s=%s\n", k, s.Vars[k])
		}
		return 0
	}
	val := ""
	if len(args) > 1 {
		val = args[1]
	}
	s.Vars[args[0]], s.Export[args[0]] = val, true
	return 0
}

func cshExit(_ context.Context, p *Proc) int {
	code := p.Sh.Status
	if len(p.Args) > 1 {
		n, err := strconv.Atoi(p.Args[1])
		if err != nil {
			p.Errorf("exit: Expression Syntax.")
			return 1
		}
		code = n
	}
	p.Sh.Exited = true
	return code
}

func cshUmask(_ context.Context, p *Proc) int {
	if len(p.Args) == 1 {
		p.Printf("%o\n", p.Sh.Umask)
		return 0
	}
	n, err := strconv.ParseUint(p.Args[1], 8, 32)
	if err != nil {
		p.Errorf("umask: Improper mask.")
		return 1
	}
	p.Sh.Umask = int(n)
	return 0
}

func cshSource(ctx context.Context, p *Proc) int {
	if len(p.Args) == 1 {
		p.Errorf("source: Too few arguments.")
		return 1
	}
	data, err := p.Sh.FS.ReadFile(p.Abs(p.Args[1]))
	if err != nil {
		p.Errorf("%s: %s.", p.Args[1], Strerror(err))
		return 1
	}
	p.Sh.evalCsh(ctx, string(data), fds{in: p.Stdin, out: p.Stdout, err: p.Stderr})
	return p.Sh.Status
}

func cshWhich(_ context.Context, p *Proc) int {
	status := 0
	for _, a := range p.Args[1:] {
		switch file, err := p.Sh.lookPath(a); {
		case p.Sh.Aliases[a] != "":
			p.Printf("%s: \t aliased to %s\n", a, p.Sh.Aliases[a])
		case slices.Contains(cshBuiltins, a):
			p.Printf("%s: shell built-in command.\n", a)
		case err == nil:
			p.Printf("%s\n", file)
		default:
			p.Printf("%s: Command not found.\n", a)
			status = 1
		}
	}
	return status
}

// cshAlias lists the aliases, shows one, or defines one; tcsh shows a
// definition of several words in parentheses.
func cshAlias(_ context.Context, p *Proc) int {
	aliases, args := p.Sh.Aliases, p.Args[1:]
	show := func(v string) string {
		if strings.Contains(v, " ") {
			return "(" + v + ")"
		}
		return v
	}
	switch len(args) {
	case 0:
		for _, k := range slices.Sorted(maps.Keys(aliases)) {
			p.Printf("%s\t%s\n", k, show(aliases[k]))
		}
	case 1:
		if v, ok := aliases[args[0]]; ok {
			p.Printf("%s\n", v)
		}
	default:
		aliases[args[0]] = strings.Join(args[1:], " ")
	}
	return 0
}

// cshSet runs set: with no arguments it lists the shell variables, whose
// names tcsh keeps lowercase, and otherwise assigns "name = value",
// "name=value", "name = (list)", or an empty name.
func cshSet(_ context.Context, p *Proc) int {
	s := p.Sh
	if len(p.Args) == 1 {
		for _, k := range slices.Sorted(maps.Keys(s.Vars)) {
			if s.Export[k] || k[0] < 'a' || k[0] > 'z' {
				continue
			}
			v := s.Vars[k]
			if k == "argv" || strings.Contains(v, " ") {
				v = "(" + v + ")"
			}
			p.Printf("%s\t%s\n", k, v)
		}
		return 0
	}
	joined := strings.Join(p.Args[1:], " ")
	for joined != "" {
		name, rest, hasEq := strings.Cut(joined, "=")
		name = strings.TrimSpace(name)
		if !hasEq {
			for n := range strings.FieldsSeq(name) {
				s.Vars[n] = ""
			}
			return 0
		}
		if !syntax.ValidName(name) {
			p.Errorf("set: Variable name must begin with a letter.")
			return 1
		}
		rest = strings.TrimSpace(rest)
		val, next, _ := strings.Cut(rest, " ")
		if strings.HasPrefix(rest, "(") {
			val, next, _ = strings.Cut(rest[1:], ")")
		}
		s.Vars[name] = val
		joined = strings.TrimSpace(next)
	}
	return 0
}

// cshCd runs cd, whose messages tcsh words as "dir: reason.".
func cshCd(_ context.Context, p *Proc) int {
	s := p.Sh
	dir := s.Vars["home"]
	switch len(p.Args) {
	case 1:
	case 2:
		dir = p.Args[1]
	default:
		p.Errorf("cd: Too many arguments.")
		return 1
	}
	rp, err := s.FS.Real(p.Abs(dir))
	var node vfs.Node
	if err == nil {
		node, err = s.FS.Stat(rp)
	}
	if err == nil && !node.Mode.IsDir() {
		err = vfs.ErrNotDir
	}
	if err == nil {
		err = s.FS.Access(rp, 1)
	}
	if err != nil {
		p.Errorf("%s: %s.", dir, Strerror(err))
		return 1
	}
	s.Vars["OLDPWD"], s.Dir = s.Dir, rp
	s.Vars["PWD"], s.Vars["cwd"] = rp, rp
	return 0
}

// A cshLimitName is a tcsh limit name and its FreeBSD shell ulimit flag.
type cshLimitName struct {
	name string
	flag byte
}

// cshLimits maps tcsh's limit names, in its order, to the FreeBSD shell's
// ulimit flags.
var cshLimits = []cshLimitName{
	{"cputime", 't'},
	{"filesize", 'f'},
	{"datasize", 'd'},
	{"stacksize", 's'},
	{"coredumpsize", 'c'},
	{"memoryuse", 'm'},
	{"vmemoryuse", 'v'},
	{"descriptors", 'n'},
	{"pseudoterminals", 'p'},
	{"kqueues", 'k'},
	{"memorylocked", 'l'},
	{"maxproc", 'u'},
	{"sbsize", 'b'},
	{"swapsize", 'w'},
}

// cshLimit runs limit with no arguments. tcsh cuts names to 13 columns, so
// pseudoterminals runs into its value.
func cshLimit(_ context.Context, p *Proc) int {
	limits := p.Sh.limits()
	if limits == nil {
		return 0
	}
	want := "" // a name or unique prefix of one, as limit accepts
	if len(p.Args) > 1 {
		want = p.Args[1]
		if !slices.ContainsFunc(cshLimits, func(cl cshLimitName) bool { return strings.HasPrefix(cl.name, want) }) {
			p.Errorf("limit: No such limit.")
			return 1
		}
	}
	for _, cl := range cshLimits {
		if !strings.HasPrefix(cl.name, want) {
			continue
		}
		for _, l := range limits {
			if l.dashFlag != cl.flag {
				continue
			}
			unit := ""
			switch {
			case l.value == "unlimited":
			case l.ashUnits == "kbytes" || l.ashUnits == "bytes":
				unit = " " + l.ashUnits
			default:
				unit = " "
			}
			p.Printf("%-13.13s%s%s\n", cl.name, l.value, unit)
		}
	}
	return 0
}

// cshExecError reports a command tcsh could not run.
func cshExecError(err error) string {
	if errors.Is(err, vfs.ErrIsDir) || errors.Is(err, vfs.ErrPerm) {
		return "Permission denied."
	}
	return "Command not found."
}
