package shell

import (
	"context"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"mvdan.cc/sh/v3/syntax"
)

// bourne reports whether s is a Bourne shell proper rather than one of the
// later shells that took its name.
func (s *Shell) bourne() bool { return s.Dialect == DialectV7 || s.Dialect == DialectSVR4 }

// bourneDialect returns the Bourne shell at shPath on the system fsys holds,
// if it is one: ULTRIX has the Seventh Edition's as sh and System V's as sh5,
// NeXTSTEP has the former, and UnixWare the latter.
func bourneDialect(fsys *vfs.FS, shPath string) (Dialect, bool) {
	dir, base := path.Split(shPath)
	switch {
	case base == "sh5" && hasFile(fsys, "/etc/sizer"):
		return DialectSVR4, true
	case base != "sh":
	case hasFile(fsys, "/etc/sizer"), hasFile(fsys, "/NextApps") && !hasFile(fsys, "/mach_kernel"):
		return DialectV7, true
	case hasFile(fsys, "/etc/conf/cf.d") && dir != "/u95/bin/":
		return DialectSVR4, true
	default:
	}
	return 0, false
}

// bourneDefaults sets the variables the shell gives a value of its own.
func (s *Shell) bourneDefaults() {
	defaults := map[string]string{"PS1": "$ ", "PS2": "> "}
	if s.FS != nil && s.FS.Superuser() {
		defaults["PS1"] = "# "
	}
	if !s.interactive { // which has no prompts
		clear(defaults)
	}
	if s.Dialect == DialectSVR4 {
		defaults["OPTIND"], defaults["MAILCHECK"] = "1", "600"
		s.optind, s.optoff = 1, 1
	}
	for name, val := range defaults {
		if s.Vars[name] == "" || name == "OPTIND" {
			s.Vars[name] = val
		}
	}
}

// complain reports err as the shell does.
func (s *Shell) complain(w io.Writer, err error) {
	f, ok := err.(*bourneError) //nolint:errorlint // never wrapped
	if !ok {
		s.errorf(w, "%v", err)
		return
	}
	msg := f.msg
	if s.uxLabels { // whose messages come from a catalogue of whole sentences
		msg = strings.ToUpper(msg[:1]) + msg[1:]
	}
	if f.name != "" {
		msg = s.visible(f.name) + ": " + msg
	}
	s.errorf(w, "%s", msg)
}

// visible returns name as messages show it, where System V's shell spells
// out control characters.
func (s *Shell) visible(name string) string {
	if s.Dialect != DialectSVR4 || strings.IndexFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f }) < 0 {
		return name
	}
	var b strings.Builder
	for _, c := range []byte(name) {
		if c < ' ' || c == 0x7f {
			b.WriteByte('^')
			c ^= 0x40
		}
		b.WriteByte(c)
	}
	return b.String()
}

// abandon ends the shell after an error or, if somebody types at it, only
// the line it is running.
func (s *Shell) abandon(status int) {
	s.Status = status
	if (s.atPrompt || s.prompted) && !s.option("errexit", false) {
		s.aborted = true
		return
	}
	s.Exited = true
}

// bourneSyntax reports a syntax error, which leaves the rest of the input
// unread.
func (s *Shell) bourneSyntax(w io.Writer, e *bourneSyntaxError) {
	name, at := s.Params[0]+": ", " at line "+strconv.Itoa(s.lineBase+e.line)
	if s.interactive {
		name, at = "", ""
	}
	printf(w, "%ssyntax error%s: `%s' unexpected\n", name, at, s.visible(e.token))
	s.badSyntax = true
	s.abandon(2)
}

// evalBourne runs src a line at a time, as the shell reads a script, or if
// whole is set all at once, as eval does.
func (s *Shell) evalBourne(ctx context.Context, src string, f fds, whole bool) {
	p := s.newBourneParser(src, s.interactive && !whole)
	base := s.lineBase
	if whole {
		s.lineBase = 0
		s.traceDepth++
		defer func() {
			s.lineBase = base
			s.traceDepth--
		}()
	}
	for p.off < len(p.src) && !s.halted(ctx) {
		p.keywords = s.option("keyword", false)
		stmts, err := p.command(whole)
		if err != nil {
			s.bourneSyntax(f.err, err)
			return
		}
		if !s.option("noexec", false) {
			s.stmts(ctx, stmts, f)
		}
	}
	s.badSyntax = false
}

// bourneIncomplete reports whether src ends partway through a command.
func (s *Shell) bourneIncomplete(src string) bool {
	p := s.newBourneParser(src, true)
	for p.off < len(p.src) {
		if _, err := p.command(false); err != nil {
			return err.eof
		}
	}
	return p.open
}

// bourneCall runs a simple command.
func (s *Shell) bourneCall(ctx context.Context, c *syntax.CallExpr, f fds) int {
	args, err := s.bourneFields(ctx, c.Args)
	if err != nil {
		return s.failed(f.err, err)
	}
	var fn *syntax.Stmt
	var run Command
	if len(args) > 0 {
		if fn = s.funcs[args[0]]; fn == nil {
			run = s.builtin(args[0])
		}
	}
	// Assignments are for the shell itself if it runs the command, or if
	// there is none. Ahead of a function they are forgotten.
	env := s.env()
	if fn == nil {
		for _, a := range slices.Backward(c.Assigns) {
			text, err := s.macro(ctx, a.Name.Value+"="+bourneText(a.Value))
			if err != nil {
				return s.failed(f.err, err)
			}
			name, val, _ := strings.Cut(trimmed(text), "=")
			if len(args) > 0 && run == nil {
				if s.readonly[name] {
					s.complain(f.err, failure(name, "is read only"))
					return 1 // in the process that was to run it
				}
				env[name] = val
			} else if err := s.bourneAssign(name, val); err != nil {
				return s.failed(f.err, err)
			}
			if s.option("xtrace", false) {
				printf(s.Stderr, "%s=%s\n", name, val)
			}
		}
	}
	if len(args) == 0 {
		return s.substStatus
	}
	if s.option("xtrace", false) {
		printf(s.Stderr, "+ %s \n", strings.Join(args, " "))
	}
	switch {
	case fn != nil:
		return s.callFunc(ctx, fn, args, f)
	case run != nil:
		status := run(ctx, &Proc{Sh: s, Args: args, Env: s.env(), Stdin: f.in, Stdout: f.out, Stderr: f.err, PID: s.PID})
		return s.wrote(f, args[0], true, status)
	default:
		if s.Dialect == DialectSVR4 && !strings.Contains(args[0], "/") {
			s.hashed[args[0]]++
		}
		return s.exec(ctx, args, env, f)
	}
}

// bourneBuiltinCall returns the name of the function or builtin that cmd
// calls, or "" if it is anything else.
func (s *Shell) bourneBuiltinCall(cmd syntax.Command) string {
	call, ok := cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return ""
	}
	name := trimmed(bourneText(call.Args[0]))
	if s.funcs[name] == nil && s.builtin(name) == nil {
		return ""
	}
	return name
}

// bourneRedirects returns the redirections of st that the shell makes. The
// Seventh Edition has none for its builtins: it ignores those of : and
// objects to the others once it has run the command.
func (s *Shell) bourneRedirects(st *syntax.Stmt) (redirs []*syntax.Redirect, illegal bool) {
	if s.Dialect != DialectV7 || len(st.Redirs) == 0 {
		return st.Redirs, false
	}
	switch s.bourneBuiltinCall(st.Cmd) {
	case "", "exec", "login":
		return st.Redirs, false
	case ":":
		return nil, false
	default:
		return nil, true
	}
}

// bourneNotOpened reports a redirection that failed with err. That matters to
// the shell itself only if it would have run the command.
func (s *Shell) bourneNotOpened(w io.Writer, cmd syntax.Command, err error) {
	if s.bourneBuiltinCall(cmd) != "" {
		s.failed(w, err)
		return
	}
	sub := *s
	sub.atPrompt, sub.prompted = false, false
	s.Status = sub.failed(w, err)
}

// bourneDefine defines a function, which takes the place of any variable of
// that name.
func (s *Shell) bourneDefine(name string, body *syntax.Stmt, f fds) int {
	if !syntax.ValidName(name) {
		return s.failed(f.err, failure(name, "is not an identifier"))
	}
	if s.readonly[name] {
		return s.failed(f.err, failure(name, "is read only"))
	}
	delete(s.Vars, name)
	delete(s.Export, name)
	s.funcs[name] = body
	return 0
}

// A bournePrinter writes commands out as print.c does, for set and type.
type bournePrinter struct{ out strings.Builder }

func (b *bournePrinter) list(stmts []*syntax.Stmt) {
	for i, st := range stmts {
		if i > 0 {
			b.out.WriteByte('\n')
		}
		b.stmt(st)
	}
}

func (b *bournePrinter) stmt(st *syntax.Stmt) {
	if sub, ok := st.Cmd.(*syntax.Subshell); ok && len(st.Redirs) > 0 && len(sub.Stmts) == 1 && sub.Lparen == st.Position {
		b.cmd(sub.Stmts[0].Cmd) // a fork of the shell's own, not one in ( )
	} else {
		b.cmd(st.Cmd)
	}
	for _, r := range st.Redirs {
		b.out.WriteByte(' ')
		if r.N != nil {
			b.out.WriteString(r.N.Value)
		}
		op := r.Op.String()
		if r.Op == syntax.DashHdoc {
			op = "<<"
		}
		b.out.WriteString(op + bourneText(r.Word))
	}
	if st.Background {
		b.out.WriteString(" &")
	}
}

func (b *bournePrinter) cmd(cmd syntax.Command) {
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		words := make([]string, 0, len(c.Assigns)+len(c.Args))
		for _, a := range slices.Backward(c.Assigns) {
			words = append(words, a.Name.Value+"="+bourneText(a.Value))
		}
		for _, a := range c.Args {
			words = append(words, bourneText(a))
		}
		b.out.WriteString(strings.Join(words, " "))
	case *syntax.BinaryCmd:
		b.stmt(c.X)
		b.out.WriteString(" " + c.Op.String() + " ")
		b.stmt(c.Y)
	case *syntax.Subshell:
		b.out.WriteByte('(')
		b.list(c.Stmts)
		b.out.WriteByte(')')
	case *syntax.Block:
		b.list(c.Stmts)
	case *syntax.WhileClause:
		if c.Until {
			b.out.WriteString("until ")
		} else {
			b.out.WriteString("while ")
		}
		b.list(c.Cond)
		b.loop(c.Do)
	case *syntax.ForClause:
		if it, ok := c.Loop.(*syntax.WordIter); ok {
			b.out.WriteString("for " + it.Name.Value)
			if it.InPos.IsValid() {
				b.out.WriteString(" in")
				for _, w := range it.Items {
					b.out.WriteString(" " + bourneText(w))
				}
			}
		}
		b.loop(c.Do)
	case *syntax.IfClause:
		b.out.WriteString("if ")
		b.list(c.Cond)
		b.out.WriteString("\nthen\n")
		b.list(c.Then)
		if c.Else != nil {
			b.out.WriteString("\nelse\n")
			b.list(c.Else.Then)
		}
		b.out.WriteString("\nfi")
	case *syntax.CaseClause:
		// The shell forgets the in, the esac, and all space between.
		b.out.WriteString("case " + bourneText(c.Word))
		for _, item := range c.Items {
			for i, w := range item.Patterns {
				if i > 0 {
					b.out.WriteString(" | ")
				}
				b.out.WriteString(bourneText(w))
			}
			b.out.WriteByte(')')
			b.list(item.Stmts)
			b.out.WriteString(";;")
		}
	case *syntax.FuncDecl:
		b.out.WriteString(c.Name.Value + "(){\n")
		b.stmt(c.Body)
		b.out.WriteString("\n}")
	default: // a bare redirection
	}
}

func (b *bournePrinter) loop(body []*syntax.Stmt) {
	b.out.WriteString("\ndo\n")
	b.list(body)
	b.out.WriteString("\ndone")
}

// bourneFunc returns the definition of the function name.
func (s *Shell) bourneFunc(name string) string {
	var b bournePrinter
	b.stmt(s.funcs[name])
	return name + "(){\n" + b.out.String() + "\n}\n"
}

// bourneNames returns the names of all variables and functions, sorted.
func (s *Shell) bourneNames() []string {
	names := slices.AppendSeq(slices.Collect(maps.Keys(s.Vars)), maps.Keys(s.funcs))
	slices.Sort(names)
	return names
}
