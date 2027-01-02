package shell

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"mvdan.cc/sh/v3/syntax"
)

// A declArg is an argument of export, declare and the like: an option or a
// name, perhaps with something to assign.
type declArg struct {
	index    syntax.ArithmExpr
	arr      *syntax.ArrayExpr
	word     string // as given, once expanded
	name     string
	val      string
	assigns  bool
	appended bool
}

// declaredWord makes an argument of word.
func declaredWord(word string) declArg {
	name, val, assigns := strings.Cut(word, "=")
	appended := false
	if assigns {
		name, appended = strings.CutSuffix(name, "+")
	}
	return declArg{word: word, name: name, val: val, assigns: assigns, appended: appended}
}

// declClause runs a declaration, such as export or local, as part of the
// grammar, where what is assigned is not split.
func (s *Shell) declClause(ctx context.Context, c *syntax.DeclClause, f fds) int {
	if c.Variant == nil {
		return 2
	}
	p := &Proc{Sh: s, Args: []string{c.Variant.Value}, Stdin: f.in, Stdout: f.out, Stderr: f.err, PID: s.PID}
	var args []declArg
	for _, a := range c.Args {
		if a.Name == nil {
			if a.Value == nil {
				continue
			}
			// It is no assignment yet, so it splits: export $(cat env).
			words, err := s.fields(ctx, []*syntax.Word{a.Value})
			if err != nil {
				return s.failed(f.err, err)
			}
			for _, w := range words {
				args = append(args, declaredWord(w))
				p.Args = append(p.Args, w)
			}
			continue
		}
		arg := declArg{name: a.Name.Value, index: a.Index, arr: a.Array, assigns: !a.Naked, appended: a.Append}
		if !a.Naked && a.Array == nil {
			var err error
			if arg.val, err = s.assigned(ctx, a.Value); err != nil {
				return s.failed(f.err, err)
			}
		}
		arg.word = arg.name
		if arg.assigns {
			arg.word += "=" + arg.val
		}
		args = append(args, arg)
		p.Args = append(p.Args, arg.word)
	}
	if s.Dialect != DialectBash && !slices.Contains(strings.Fields(s.declarations()), c.Variant.Value) {
		s.traceCall(nil, p.Args)
		return s.notFound(f, c.Variant.Value, vfs.ErrNotExist)
	}
	s.traceDecl(p.Args)
	status := s.declare(ctx, p, args)
	if s.strict() && s.endsShell(p.Args[0], status) {
		s.abandon(status)
	}
	return status
}

// declarations names the commands of a shell other than bash whose arguments
// are assignments.
func (s *Shell) declarations() string {
	switch {
	case s.almquist():
		return "export readonly local"
	case s.Dialect == DialectKsh:
		return "export readonly typeset nameref"
	default:
		return "export readonly typeset local"
	}
}

// export is export, readonly, declare and so on where they are not part of
// the grammar, as after command and builtin.
func export(ctx context.Context, p *Proc) int {
	args := make([]declArg, 0, len(p.Args)-1)
	for _, w := range p.Args[1:] {
		args = append(args, declaredWord(w))
	}
	return p.Sh.declare(ctx, p, args)
}

// A declaration is what the options of a declaring command come to.
type declaration struct {
	on, off       string // attributes given and taken
	width         string // the number after ksh's -L, -R, -Z or -i
	print         bool
	functions     bool
	functionNames bool // -F
	global        bool
}

// bash's synopses of the declaring commands.
const (
	declareUsage  = "declare [-aAfFgiIlnrtux] [name[=value] ...] or declare -p [-aAfFilnrtux] [name ...]"
	typesetUsage  = "typeset [-aAfFgiIlnrtux] name[=value] ... or typeset -p [-aAfFilnrtux] [name ...]"
	localUsage    = "local [option] name[=value] ..."
	exportUsage   = "export [-fn] [name[=value] ...] or export -p [-f]"
	readonlyUsage = "readonly [-aAf] [name[=value] ...] or readonly -p"
)

// declareOptions reads the options that start args, and returns the rest. If
// one is wrong, it reports that and returns the status.
func (p *Proc) declareOptions(args []declArg) (d declaration, rest []declArg, status int) {
	s := p.Sh
	letters, synopsis := "aAfFgiIlnrtuxp", declareUsage
	switch variant := p.Args[0]; {
	case s.almquist() && variant == "local":
		if s.Dialect == DialectAsh && len(args) > 0 && len(args[0].word) > 1 && args[0].word[0] == '-' && args[0].word != "--" {
			status = p.usage(args[0].word[:2], "")
			s.abandon(status)
		}
		return d, args, status
	case s.almquist(), s.Dialect != DialectBash && variant != "typeset":
		letters = "p"
	case s.Dialect != DialectBash:
		letters += "bCEHLmRsSTUXZ0123456789"
	case variant == "typeset":
		synopsis = typesetUsage
	case variant == "local":
		synopsis = localUsage
	case variant == "export":
		letters, synopsis = "fnp", exportUsage
	case variant == "readonly":
		letters, synopsis = "aAfp", readonlyUsage
	default:
	}
	for len(args) > 0 && len(args[0].word) > 1 && (args[0].word[0] == '-' || args[0].word[0] == '+') {
		word := args[0].word
		args = args[1:]
		if word == "--" {
			break
		}
		for _, c := range word[1:] {
			switch {
			case s.Dialect == DialectKsh && '0' <= c && c <= '9':
				d.width += string(c)
			case !strings.ContainsRune(letters, c):
				if s.Dialect == DialectKsh && p.Args[0] == "export" {
					p.Warnf("export: -%c: unknown option\nUsage: export [-p] [name[=value]...]", c)
					return d, nil, 2
				}
				return d, nil, p.usage(word[:1]+string(c), synopsis)
			case c == 'p':
				d.print = true
			case c == 'f':
				d.functions = true
			case c == 'F':
				d.functions, d.functionNames = true, true
			case c == 'g':
				d.global = true
			case c == 'n' && p.Args[0] == "export":
				d.off += "x"
			case word[0] == '-':
				d.on += string(c)
			default:
				d.off += string(c)
			}
		}
		if s.Dialect == DialectKsh && strings.ContainsAny(word[len(word)-1:], "LRZi") && len(args) > 0 &&
			strings.Trim(args[0].word, "0123456789") == "" {
			d.width, args = args[0].word, args[1:]
		}
	}
	return d, args, 0
}

// declare runs the declaring command p with args.
func (s *Shell) declare(ctx context.Context, p *Proc, args []declArg) int {
	variant := p.Args[0]
	if variant == "local" && len(s.localScopes) == 0 {
		return s.localOutsideFunction(p.Stderr)
	}
	d, args, status := p.declareOptions(args)
	if status != 0 {
		return status
	}
	switch variant {
	case "export":
		if d.off == "" {
			d.on += "x"
		}
	case "readonly":
		d.on += "r"
	default:
	}
	switch {
	case d.functions:
		return p.declareFunctions(d, args)
	case len(args) == 0:
		s.printDeclared(p.Stdout, variant, d)
		return 0
	case d.print && s.ksh93 && variant == "typeset":
		for _, a := range args {
			if text, ok := s.declared(a.word); ok {
				p.Printf("%s\n", text)
			}
		}
		return 0
	case d.print && s.Dialect == DialectBash && variant != "export" && variant != "readonly":
		for _, a := range args {
			if text, ok := s.declared(a.word); ok {
				p.Printf("%s\n", text)
			} else {
				p.Warnf("%s: %s: not found", variant, a.word)
				status = 1
			}
		}
		return status
	default:
	}
	isLocal := variant == "local" || len(s.localScopes) > 0 && !d.global && variant != "export" && variant != "readonly"
	for _, a := range args {
		name := a.name
		if base, index, ok := subscripted(name); ok && a.index == nil && s.Dialect == DialectBash {
			if x, err := syntax.NewParser().Arithmetic(strings.NewReader(index)); err == nil {
				name, a.index = base, x
			}
		}
		if !syntax.ValidName(name) {
			if a.word == "-" && variant == "local" { // which restores the options of set
				continue
			}
			if status = p.badName(name, a.word); s.Dialect != DialectBash {
				return status
			}
			continue
		}
		if s.readonly[name] && (a.assigns || isLocal) {
			status = s.assignReadonly(p.Stderr, variant, name, false)
			if s.Dialect != DialectBash {
				return status
			}
			continue
		}
		if isLocal {
			s.localize(name)
		}
		if err := s.apply(ctx, d, name, a); err != nil {
			return s.failed(p.Stderr, err)
		}
	}
	return status
}

// localize makes name a variable of the function running.
func (s *Shell) localize(name string) {
	scope := s.localScopes[len(s.localScopes)-1]
	if _, saved := scope[name]; saved {
		return
	}
	old, existed := s.Vars[name]
	scope[name] = savedVar{val: old, existed: existed, exported: s.Export[name], arr: s.arrays[name], attrs: s.attrs[name]}
	if s.Dialect == DialectBash { // where it starts out unset
		delete(s.Vars, name)
	}
	delete(s.arrays, name)
	delete(s.attrs, name)
}

// apply gives the variable name the attributes of d and what a assigns.
func (s *Shell) apply(ctx context.Context, d declaration, name string, a declArg) error {
	if s.attrs == nil {
		s.attrs = make(map[string]string)
	}
	for _, c := range d.off {
		s.attrs[name] = strings.ReplaceAll(s.attrs[name], string(c), "")
		if c == 'x' {
			delete(s.Export, name)
		}
	}
	for _, c := range d.on {
		switch c {
		case 'x':
			s.Export[name] = true
		case 'a', 'A':
			if s.arrays[name] == nil {
				arr := newArray(c == 'A')
				arr.tree = arr.assoc && s.ksh93
				if old, set := s.Vars[name]; set {
					arr.elems["0"] = old
				}
				s.arrays[name] = arr
			}
		case 'i', 'l', 'u', 'n', 't':
			if c == 'l' || c == 'u' {
				s.attrs[name] = strings.Trim(s.attrs[name], "lu")
			}
			if !strings.ContainsRune(s.attrs[name], c) {
				s.attrs[name] += string(c)
			}
		default:
		}
	}
	if s.Dialect == DialectKsh {
		at := strings.IndexAny(d.on, "ZLRi")
		switch {
		case at < 0:
		case d.on[at] != 'i':
			s.attrs[name] = strings.TrimRight(s.attrs[name], "LRZ0123456789") + d.on[at:at+1] + d.width
		case d.width != "":
			s.attrs[name] = strings.TrimRight(s.attrs[name], "#0123456789") + "#" + d.width
		default:
		}
	}
	if err := s.assign(ctx, name, a); err != nil {
		return err
	}
	if strings.Contains(d.on, "r") {
		s.markReadonly(name)
	}
	return nil
}

// assign performs the assignment a, if it is one, to the variable name.
func (s *Shell) assign(ctx context.Context, name string, a declArg) error {
	switch {
	case !a.assigns:
		return nil
	case a.arr != nil:
		return s.assignArray(ctx, name, a.arr, a.appended)
	case a.index != nil:
		return s.assignElem(ctx, name, a.index, a.val, a.appended)
	default:
		val, err := s.attributed(ctx, name, s.Vars[name], a.val, a.appended)
		if err != nil {
			return err
		}
		s.setVar(name, val)
		return nil
	}
}

// readonlyNames returns the readonly variables, those of bash's own included.
func (s *Shell) readonlyNames() []string {
	names := slices.Collect(maps.Keys(s.readonly))
	if s.Dialect == DialectBash {
		for _, name := range []string{"BASHOPTS", "BASH_VERSINFO", "EUID", "PPID", "SHELLOPTS", "UID"} {
			if _, known := s.dynamic(name); !s.readonly[name] && (known || s.arrays[name] != nil) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names
}

// printDeclared lists the variables with the attributes of d.
func (s *Shell) printDeclared(w io.Writer, variant string, d declaration) {
	switch {
	case s.Dialect == DialectAsh && !d.print && (variant == "export" || variant == "readonly"):
		set := s.Export
		if variant == "readonly" {
			set = s.readonly
		}
		for _, name := range slices.Sorted(maps.Keys(set)) {
			printf(w, "%s\n", name)
		}
		return
	case s.ksh93 && !d.print && (variant == "export" || variant == "readonly"):
		set := s.Export
		if variant == "readonly" {
			set = s.readonly
		}
		for _, name := range slices.Sorted(maps.Keys(set)) {
			printf(w, "%s=%s\n", name, s.traceWord(s.Vars[name]))
		}
		return
	case variant == "export" || d.on == "x":
		names := slices.Sorted(maps.Keys(s.Export))
		if _, set := s.Vars["OLDPWD"]; !set && s.Dialect == DialectBash && !s.Export["OLDPWD"] {
			names = append(names, "OLDPWD")
			slices.Sort(names)
		}
		s.printVars(w, "export", names)
		return
	case variant == "readonly" || d.on == "r" && s.Dialect != DialectBash:
		s.printVars(w, "readonly", s.readonlyNames())
		return
	case variant == "local":
		if n := len(s.localScopes); n > 0 {
			for _, name := range slices.Sorted(maps.Keys(s.localScopes[n-1])) {
				if val, set := s.Vars[name]; set {
					printf(w, "%s=%s\n", name, s.assignmentQuote(val))
				}
			}
		}
		return
	case d.on == "" && !d.print:
		s.printAssignments(w)
		if s.Dialect == DialectBash && !s.posixMode() {
			for _, name := range slices.Sorted(maps.Keys(s.funcs)) {
				printf(w, "%s", s.functionText(name))
			}
		}
		return
	case s.Dialect != DialectBash:
		return
	default:
	}
	names := slices.Collect(maps.Keys(s.Vars))
	for name := range s.arrays {
		if _, set := s.Vars[name]; !set {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		flags := s.attributes(name)
		if d.on == "" || strings.ContainsAny(flags, d.on) {
			if text, ok := s.declared(name); ok {
				printf(w, "%s\n", text)
			}
		}
	}
}

// attributes returns the letters of the variable's attributes, in the order
// of declare -p.
func (s *Shell) attributes(name string) string {
	flags := ""
	switch {
	case s.Dialect != DialectBash || s.arrays[name] == nil && s.readonly[name]:
	case name == "UID" || name == "EUID" || name == "PPID":
		return "ir"
	case name == "BASHOPTS" || name == "SHELLOPTS":
		return "r"
	case name == "BASH_VERSINFO":
		return "ar"
	default:
	}
	if a := s.array(name); a != nil {
		flags = "a"
		if a.assoc {
			flags = "A"
		}
	}
	has := func(c string) {
		if strings.Contains(s.attrs[name], c) {
			flags += c
		}
	}
	has("i")
	has("n")
	if s.readonly[name] {
		flags += "r"
	}
	has("t")
	if s.Export[name] {
		flags += "x"
	}
	has("l")
	has("u")
	return flags
}

// declared returns the declare command that would make the variable name, if
// there is one, as declare -p prints it.
func (s *Shell) declared(name string) (string, bool) {
	flags := s.attributes(name)
	val, set := s.Vars[name]
	if !set && s.Dialect == DialectBash {
		val, set = s.dynamic(name)
	}
	a := s.array(name)
	if !set && a == nil && flags == "" {
		if name == "OLDPWD" {
			return "declare -x OLDPWD", true
		}
		return "", false
	}
	if s.ksh93 {
		text := name
		if kind, width := shape(s.attrs[name]); kind != 0 {
			switch kind {
			case '#':
				flags = strings.Replace(flags, "i", "i "+strconv.Itoa(width), 1)
			case 'Z':
				flags = strings.TrimSpace(flags + fmt.Sprintf(" -Z %d -R %d", width, width))
			default:
				flags = strings.TrimSpace(flags + fmt.Sprintf(" -%c %d", kind, width))
			}
			flags = strings.TrimPrefix(flags, "-")
		}
		if flags != "" {
			text = "typeset -" + flags + " " + name
		}
		switch {
		case a != nil && a.assoc:
			keys := make([]string, 0, len(a.elems))
			for _, k := range a.keys() {
				keys = append(keys, "["+k+"]="+s.traceWord(a.elems[k]))
			}
			text += "=(" + strings.Join(keys, " ") + ")"
		case a != nil:
			vals := a.values()
			for i := range vals {
				vals[i] = s.traceWord(vals[i])
			}
			text += "=(" + strings.Join(vals, " ") + ")"
		case set:
			text += "=" + s.traceWord(val)
		default:
		}
		return text, true
	}
	text := "declare -" + flags + " " + name
	if flags == "" {
		text = "declare -- " + name
	}
	switch {
	case a != nil && (len(a.elems) > 0 || s.arrays[name] != nil):
		text += "=" + s.arrayValue(a, bashQuote)
	case set:
		text += "=" + bashQuote(val)
	default:
	}
	return text, true
}

// arrayValue returns a as an assignment of it has it.
func (*Shell) arrayValue(a *array, quote func(string) string) string {
	var b strings.Builder
	b.WriteByte('(')
	for i, key := range a.keys() {
		if i > 0 && !a.assoc {
			b.WriteByte(' ')
		}
		shown := key
		if a.assoc && shellQuote(key) != key {
			shown = bashQuote(key)
		}
		b.WriteString("[" + shown + "]=" + quote(a.elems[key]))
		if a.assoc {
			b.WriteByte(' ')
		}
	}
	b.WriteByte(')')
	return b.String()
}

// declareFunctions is declare -f and its like.
func (p *Proc) declareFunctions(d declaration, args []declArg) int {
	s := p.Sh
	if len(args) == 0 {
		for _, name := range slices.Sorted(maps.Keys(s.funcs)) {
			if d.functionNames {
				p.Printf("declare -f %s\n", name)
			} else {
				p.Printf("%s", s.functionText(name))
			}
		}
		return 0
	}
	status := 0
	for _, a := range args {
		switch {
		case s.funcs[a.word] == nil:
			if p.Args[0] == "export" || p.Args[0] == "readonly" {
				p.Warnf("%s: %s: not a function", p.Args[0], a.word)
			}
			status = 1
		case p.Args[0] == "export":
			if s.exportedFuncs == nil {
				s.exportedFuncs = make(map[string]bool)
			}
			s.exportedFuncs[a.word] = true
		case p.Args[0] == "readonly" || d.on != "":
		case d.functionNames:
			p.Printf("%s\n", a.word)
		default:
			p.Printf("%s", s.functionText(a.word))
		}
	}
	return status
}
