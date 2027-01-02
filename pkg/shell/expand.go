package shell

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

var errBadSubst = errors.New("bad substitution")

// fields expands words into fields: braces, parameters, command
// substitution, field splitting, then filename generation.
func (s *Shell) fields(ctx context.Context, words []*syntax.Word) ([]string, error) {
	if s.bourne() {
		return s.bourneFields(ctx, words)
	}
	noglob := s.option("noglob", false)
	braces := braces
	if s.almquist() || s.Dialect == DialectBash && !s.option("braceexpand", true) {
		braces = func(w *syntax.Word) ([]*syntax.Word, error) { return []*syntax.Word{w}, nil }
	}
	if s.ksh93 {
		braces = func(w *syntax.Word) ([]*syntax.Word, error) { return bracesOf(w, false) }
	}
	var out []string
	for _, word := range words {
		expanded, err := braces(word)
		if err != nil {
			return nil, err
		}
		for _, w := range expanded {
			exp := &expander{sh: s, split: true, cur: &field{}}
			exp.assigns = s.Dialect == DialectBash && !s.posixMode() && assignment.MatchString(firstLit(w))
			if err := exp.word(ctx, w.Parts, false, true); err != nil {
				return nil, err
			}
			exp.end()
			for _, fld := range exp.done {
				if !fld.glob || noglob {
					out = append(out, fld.text.String())
					continue
				}
				matches := s.glob(fld.pat.String())
				switch {
				case len(matches) > 0:
					out = append(out, matches...)
				case s.Dialect == DialectBash && s.shopt("failglob"):
					return nil, &fatalError{fmt.Errorf("no match: %s", fld.text.String()), false}
				case s.Dialect == DialectBash && s.shopt("nullglob"):
				default:
					out = append(out, fld.text.String())
				}
			}
		}
	}
	return out, nil
}

// braces performs bash brace expansion, so "{echo,aGk=}" yields "echo" and
// "aGk=". A word without braces is returned as is. Expansions too large to
// be plausible, like {1..99999}{1..99999}, are an error rather than an
// allocation bomb.
func braces(word *syntax.Word) ([]*syntax.Word, error) {
	return bracesOf(word, true)
}

func bracesOf(word *syntax.Word, rejoin bool) ([]*syntax.Word, error) {
	w := *word // SplitBraces replaces Parts; leave the parsed tree intact
	if !syntax.SplitBraces(&w) {
		return []*syntax.Word{word}, nil
	}
	for _, part := range w.Parts {
		if be, ok := part.(*syntax.BraceExp); ok && be.Sequence && !rejoin {
			for _, elem := range be.Elems { // which ksh does not pad
				if lit := elem.Lit(); len(lit) > 1 && lit[0] == '0' {
					elem.Parts = []syntax.WordPart{&syntax.Lit{Value: strings.TrimLeft(lit[:len(lit)-1], "0") + lit[len(lit)-1:]}}
				}
			}
		}
	}
	var out []*syntax.Word
	for bw, err := range expand.BracesSeq(nil, &w) {
		if err != nil {
			return nil, err
		}
		// $x{1,2} is $x1 and $x2, as the braces come first.
		for i := 0; rejoin && i+1 < len(bw.Parts); i++ {
			pe, ok := bw.Parts[i].(*syntax.ParamExp)
			lit, follows := bw.Parts[i+1].(*syntax.Lit)
			if !ok || !follows || !pe.Short || pe.Index != nil || !syntax.ValidName(pe.Param.Value) {
				continue
			}
			rest := strings.TrimLeft(lit.Value, nameChars)
			longer, after := *pe, *lit
			longer.Param = &syntax.Lit{
				ValuePos: pe.Param.ValuePos, ValueEnd: pe.Param.ValueEnd, Value: pe.Param.Value + lit.Value[:len(lit.Value)-len(rest)],
			}
			after.Value = rest
			bw.Parts = slices.Clone(bw.Parts)
			bw.Parts[i], bw.Parts[i+1] = &longer, &after
		}
		out = append(out, bw)
	}
	return out, nil
}

// assignment matches the start of a word that has the form of one.
var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

func firstLit(w *syntax.Word) string {
	if len(w.Parts) > 0 {
		if lit, ok := w.Parts[0].(*syntax.Lit); ok {
			return lit.Value
		}
	}
	return ""
}

// assigned expands word, the value of an assignment, in which ~ counts after
// each colon too.
func (s *Shell) assigned(ctx context.Context, word *syntax.Word) (string, error) {
	if s.bourne() || word == nil {
		return s.literal(ctx, word)
	}
	exp := &expander{sh: s, cur: &field{}, assigns: true}
	err := exp.word(ctx, word.Parts, false, true)
	return exp.cur.text.String(), err
}

// literal expands word to one string, without field splitting or filename
// generation.
func (s *Shell) literal(ctx context.Context, word *syntax.Word) (string, error) {
	if s.bourne() {
		return s.bourneLiteral(ctx, word)
	}
	exp := &expander{sh: s, cur: &field{}}
	if word == nil {
		return "", nil
	}
	err := exp.word(ctx, word.Parts, false, true)
	return exp.cur.text.String(), err
}

// pattern expands word to a pattern for match, in which quoted characters are
// escaped.
func (s *Shell) pattern(ctx context.Context, word *syntax.Word) (string, error) {
	exp := &expander{sh: s, cur: &field{}}
	if word == nil {
		return "", nil
	}
	err := exp.word(ctx, word.Parts, false, false)
	return exp.cur.pat.String(), err
}

// heredoc expands a here-document body. A quoted delimiter, as in <<'EOF',
// leaves the body as written.
func (s *Shell) heredoc(ctx context.Context, delim, body *syntax.Word) (string, error) {
	if s.bourne() {
		return s.bourneDocument(ctx, body)
	}
	if body == nil {
		return "", nil
	}
	if lit := delim.Lit(); lit == "" || strings.Contains(lit, `\`) {
		var b strings.Builder
		for _, part := range body.Parts {
			if litPart, ok := part.(*syntax.Lit); ok {
				b.WriteString(litPart.Value)
			}
		}
		return b.String(), nil
	}
	exp := &expander{sh: s, cur: &field{}}
	err := exp.word(ctx, []syntax.WordPart{&syntax.DblQuoted{Parts: body.Parts}}, false, false)
	return exp.cur.text.String(), err
}

// field is one word being built. pat is text with quoted pattern characters
// escaped.
type field struct {
	text, pat strings.Builder
	glob      bool // pat holds an unquoted pattern character
	set       bool // the field exists even if empty, as "" does
}

type expander struct {
	blanks  bool // blanks have ended the last field
	sh      *Shell
	cur     *field
	done    []*field
	split   bool // split unquoted expansions into fields
	assigns bool // the word is an assignment, or the value of one
}

// add appends text to the current field.
func (e *expander) add(text string, quoted bool) {
	e.cur.text.WriteString(text)
	e.cur.set = e.cur.set || quoted || text != ""
	if !quoted {
		e.cur.pat.WriteString(text)
		e.cur.glob = e.cur.glob || strings.ContainsAny(text, "*?[")
		return
	}
	for _, r := range text {
		if strings.ContainsRune(`*?[\`, r) {
			e.cur.pat.WriteByte('\\')
		}
		e.cur.pat.WriteRune(r)
	}
}

// end finishes the current field, if it exists.
func (e *expander) end() {
	if e.cur.set {
		e.done = append(e.done, e.cur)
	}
	e.cur = &field{}
}

// expanded appends the value of an expansion. Unquoted, it is split into
// fields on IFS.
func (e *expander) expanded(val string, quoted bool) {
	if quoted || !e.split {
		e.add(val, quoted)
		return
	}
	ifs, set := e.sh.Vars["IFS"]
	if !set {
		ifs = " \t\n"
	}
	// A run of blanks separates fields, as does any other character, along
	// with the blanks around it.
	for _, r := range val {
		content := e.cur.set
		switch {
		case !strings.ContainsRune(ifs, r):
			e.add(string(r), false)
			e.blanks = false
		case r == ' ' || r == '\t' || r == '\n':
			if content {
				e.end()
				e.blanks = true
			}
		case e.blanks && !content:
			e.blanks = false
		default:
			e.cur.set = true
			e.end()
		}
	}
}

func (e *expander) word(ctx context.Context, parts []syntax.WordPart, quoted, allowTilde bool) error {
	for i, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			val := p.Value
			if e.assigns && !quoted && strings.Contains(val, "~") {
				e.tildes(val, i == 0, i == len(parts)-1)
				continue
			}
			if i == 0 && !quoted && allowTilde && strings.HasPrefix(val, "~") && (strings.Contains(val, "/") || len(parts) == 1) {
				if prefix, rest, ok := e.expandTilde(val); ok {
					e.add(prefix, true)
					if rest != "" {
						e.lit(rest, false)
					}
					continue
				}
			}
			e.lit(val, quoted)
		case *syntax.SglQuoted:
			switch {
			case p.Dollar:
				e.add(decodeAnsiC(p.Value), true)
			case quoted: // as in "${x:-'y'}", where they are nothing special
				e.add("'"+p.Value+"'", true)
			default:
				e.add(p.Value, true)
			}
		case *syntax.DblQuoted:
			if !isBareAtDblQuote(p.Parts) || !e.split || len(e.sh.Params) > 1 {
				e.cur.set = true
			}
			if err := e.word(ctx, p.Parts, true, false); err != nil {
				return err
			}
		case *syntax.ParamExp:
			if err := e.param(ctx, p, quoted); err != nil {
				return err
			}
		case *syntax.CmdSubst:
			if len(p.Stmts) == 0 {
				e.expanded("", quoted)
				continue
			}
			if e.sh.depth >= maxDepth {
				return errors.New("maximum recursion depth exceeded")
			}
			sub := e.sh.sub(false)
			if e.sh.Dialect == DialectAsh {
				sub.inherited = e.sh.traps // for trap to list
			}
			sub.depth = e.sh.depth + 1
			sub.steps = e.sh.steps
			sub.traceDepth++
			if sub.Dialect == DialectBash && !sub.posixMode() {
				sub.setOption("errexit", false)
			}
			out := &limitedBuffer{max: vfs.MaxBytes}
			to := fds{in: strings.NewReader(""), out: out, err: e.sh.Stderr}
			sub.stmts(ctx, p.Stmts, to)
			sub.end(ctx, to)
			e.sh.Status = sub.Status
			e.sh.substStatus = sub.Status
			e.sh.steps = sub.steps
			e.expanded(strings.TrimRight(out.String(), "\n"), quoted)
		case *syntax.ArithmExp:
			if p.Bracket && e.sh.Dialect != DialectBash && e.sh.Dialect != DialectBusyBox { // $[ ] is nothing special
				e.add("$["+arithText(p.X)+"]", quoted)
				continue
			}
			var val int64
			var err error
			if e.sh.plainAsh() && (p.X == nil || almquistArith(p.X)) {
				raw, _ := e.sh.written(p.X, p.Left, p.Right, 3)
				val, err = e.sh.expandArith(ctx, raw)
			} else {
				val, err = e.sh.arithBetween(ctx, p.X, p.Left, p.Right, 3)
			}
			if _, fatal := errors.AsType[*fatalError](err); fatal {
				return err
			}
			if err != nil {
				return &fatalError{err, false}
			}
			e.expanded(strconv.FormatInt(val, 10), quoted)
		case *syntax.ProcSubst:
			name, err := e.sh.substitute(ctx, p, e.sh.Stderr)
			if err != nil {
				return err
			}
			e.add(name, true)
		case *syntax.ExtGlob:
			e.cur.text.WriteString(source(p))
			fmt.Fprintf(&e.cur.pat, "%c%s%s%c", extOpen, p.Op.String()[:1], p.Pattern.Value, extClose)
			e.cur.set, e.cur.glob = true, true
		default:
			e.sh.unsupported("word_part", fmt.Sprintf("%T", part))
			return errBadSubst
		}
	}
	return nil
}

// badCommand runs src, commands in backquotes that do not parse. Bash finds
// that out only now.
func (e *expander) badCommand(ctx context.Context, src string, quoted bool) {
	sub := e.sh.sub(false)
	sub.depth, sub.steps = e.sh.depth+1, e.sh.steps
	sub.substituting, sub.evaluating, sub.lineBase = true, false, 0
	out := &limitedBuffer{max: vfs.MaxBytes}
	to := fds{in: strings.NewReader(""), out: out, err: e.sh.Stderr}
	sub.eval(ctx, src, to)
	sub.end(ctx, to)
	e.sh.Status, e.sh.substStatus, e.sh.steps = sub.Status, sub.Status, sub.steps
	e.expanded(strings.TrimRight(out.String(), "\n"), quoted)
}

func isBareAtDblQuote(parts []syntax.WordPart) bool {
	if len(parts) != 1 {
		return false
	}
	pe, ok := parts[0].(*syntax.ParamExp)
	return ok && pe.Param != nil && pe.Param.Value == "@" &&
		pe.Exp == nil && pe.Slice == nil && pe.Repl == nil &&
		!pe.Length && !pe.Excl && !pe.Width && pe.Index == nil && pe.Names == 0
}

// tildes appends val, part of an assignment, with its home directories. It
// may start the word, or the word may go on after it.
func (e *expander) tildes(val string, first, last bool) {
	if name := assignment.FindString(val); name != "" && first && e.split {
		e.lit(name, false)
		val = val[len(name):]
	}
	segments := strings.Split(val, ":")
	for i, seg := range segments {
		if i > 0 {
			e.add(":", false)
		}
		whole := i < len(segments)-1 || last || strings.Contains(seg, "/")
		if prefix, rest, ok := e.expandTilde(seg); ok && whole && (i > 0 || first) {
			e.add(prefix, true)
			seg = rest
		}
		e.lit(seg, false)
	}
}

func (e *expander) expandTilde(val string) (prefix, rest string, ok bool) {
	home := e.sh.Vars["HOME"]
	if val == "~" {
		if home == "" {
			return "", "", false
		}
		return home, "", true
	}
	if after, hasSlash := strings.CutPrefix(val, "~/"); hasSlash {
		if home == "" {
			return "", "", false
		}
		return strings.TrimRight(home, "/"), "/" + after, true
	}
	if !strings.HasPrefix(val, "~") {
		return "", "", false
	}
	user, after, hasSlash := strings.Cut(val[1:], "/")
	if user == "" {
		return "", "", false
	}
	if (user == "+" || user == "-") && (e.sh.Dialect == DialectBash || e.sh.Dialect == DialectKsh) {
		dir, set := e.sh.Dir, true
		if user == "-" {
			dir, set = e.sh.Vars["OLDPWD"]
		}
		if hasSlash {
			after = "/" + after
		}
		return dir, after, set
	}
	userHome, found := e.sh.lookupUserHome(user)
	if !found {
		return "", "", false
	}
	if hasSlash {
		return strings.TrimRight(userHome, "/"), "/" + after, true
	}
	return userHome, "", true
}

func (s *Shell) lookupUserHome(user string) (string, bool) {
	if s.FS != nil {
		for _, passwdPath := range []string{"/etc/passwd", "/boot/system/settings/etc/passwd"} {
			raw, err := s.FS.ReadFile(passwdPath)
			if err != nil {
				continue
			}
			for line := range strings.Lines(string(raw)) {
				trimmed := strings.TrimSpace(line)
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					continue
				}
				fields := strings.Split(trimmed, ":")
				if len(fields) >= 6 && fields[0] == user && fields[5] != "" {
					return fields[5], true
				}
			}
		}
	}
	if home := s.Vars["HOME"]; home != "" && (user == s.Vars["USER"] || (s.FS != nil && user == s.FS.User)) {
		return home, true
	}
	return "", false
}

// decodeAnsiC interprets bash $'...' escape sequences.
func decodeAnsiC(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' || i+1 >= len(raw) {
			b.WriteByte(raw[i])
			continue
		}
		i++
		switch c := raw[i]; c {
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'e', 'E':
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
		case '\\', '\'', '"', '?':
			b.WriteByte(c)
		case 'x':
			end := i + 1
			for end < len(raw) && end < i+3 && isHex(raw[end]) {
				end++
			}
			if end > i+1 {
				if val, err := strconv.ParseUint(raw[i+1:end], 16, 8); err == nil {
					b.WriteByte(byte(val))
					i = end - 1
					continue
				}
			}
			b.WriteString(`\x`)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			end := i + 1
			for end < len(raw) && end < i+3 && raw[end] >= '0' && raw[end] <= '7' {
				end++
			}
			if val, err := strconv.ParseUint(raw[i:end], 8, 8); err == nil {
				b.WriteByte(byte(val))
				i = end - 1
			}
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isHex(ch byte) bool {
	return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
}

// lit appends literal text, removing the backslashes that quote characters.
// Within double quotes a backslash quotes only $ ` " and itself.
func (e *expander) lit(text string, quoted bool) {
	for {
		idx := strings.IndexByte(text, '\\')
		if idx < 0 || idx == len(text)-1 {
			e.add(text, quoted)
			return
		}
		e.add(text[:idx], quoted)
		next := text[idx+1]
		if quoted && !strings.ContainsRune("$`\"\\", rune(next)) {
			e.add(`\`, true)
		}
		e.add(string(next), true)
		text = text[idx+2:]
	}
}

func (e *expander) param(ctx context.Context, pe *syntax.ParamExp, quoted bool) error {
	if pe.Excl && pe.Param != nil && pe.Index != nil && pe.Names == 0 && !pe.Length {
		return e.arrayParam(ctx, pe.Param.Value, pe, quoted)
	}
	if pe.Names != 0 && pe.Param != nil && (e.sh.Dialect == DialectBash || e.sh.ksh93) {
		names := slices.DeleteFunc(e.sh.bourneNames(), func(n string) bool { return !strings.HasPrefix(n, pe.Param.Value) })
		return e.list(ctx, names, pe.Names.String(), &syntax.ParamExp{Param: pe.Param}, quoted)
	}
	if pe.Excl && pe.Param != nil && pe.Index == nil && pe.Names == 0 && !pe.Length && (e.sh.Dialect == DialectBash || e.sh.Dialect == DialectKsh) {
		return e.indirect(ctx, pe, quoted)
	}
	if pe.Excl || pe.Width || pe.Names != 0 || pe.Param == nil {
		e.sh.unsupported("param_exp", source(pe))
		return errBadSubst
	}
	name := pe.Param.Value
	if name == badSubst {
		text := ""
		if pe.Exp != nil {
			raw, _ := hex.DecodeString(pe.Exp.Word.Lit()) //nolint:errcheck // as parse encoded it
			text = string(raw)
		}
		if inner, ok := strings.CutPrefix(text, "`"); ok {
			e.badCommand(ctx, strings.TrimSuffix(inner, "`"), quoted)
			return nil
		}
		return e.sh.badExpansionError(text)
	}

	if pe.Index != nil {
		return e.arrayParam(ctx, name, pe, quoted)
	}

	if pe.Length {
		if name == "@" || name == "*" {
			e.expanded(strconv.Itoa(len(e.sh.Params)-1), quoted)
			return nil
		}
		val, set := e.sh.param(name)
		if err := e.sh.unbound(name); !set && err != nil {
			return err
		}
		e.expanded(strconv.Itoa(utf8.RuneCountInString(val)), quoted)
		return nil
	}

	if name == "@" || name == "*" {
		params := e.sh.Params[1:]
		if pe.Slice != nil { // which counts $0
			params = e.sh.Params
		}
		return e.list(ctx, params, name, pe, quoted)
	}

	val, set := e.sh.param(name)
	if !set && pe.Exp == nil {
		if err := e.sh.unbound(name); err != nil {
			return err
		}
	}

	return e.operated(ctx, name, val, set, pe, quoted)
}

// operated appends val, the value of the parameter name, after whatever else
// pe does to it.
func (e *expander) operated(ctx context.Context, name, val string, set bool, pe *syntax.ParamExp, quoted bool) error {
	if pe.Slice != nil {
		sliced, err := e.evalSlice(ctx, val, pe.Slice)
		if err != nil {
			return err
		}
		e.expanded(sliced, quoted)
		return nil
	}
	if pe.Repl != nil {
		replaced, err := e.evalReplace(ctx, val, pe.Repl)
		if err != nil {
			return err
		}
		e.expanded(replaced, quoted)
		return nil
	}
	if pe.Exp == nil {
		e.expanded(val, quoted)
		return nil
	}
	return e.paramOp(ctx, name, val, set, pe.Exp, quoted)
}

func (e *expander) paramOp(ctx context.Context, name, val string, set bool, exp *syntax.Expansion, quoted bool) error {
	null := !set || val == ""
	var parts []syntax.WordPart
	if exp.Word != nil {
		parts = exp.Word.Parts
	}
	switch exp.Op {
	case syntax.DefaultUnset, syntax.DefaultUnsetOrNull:
		if !set || (null && exp.Op == syntax.DefaultUnsetOrNull) {
			return e.word(ctx, parts, quoted, true)
		}
	case syntax.AlternateUnset, syntax.AlternateUnsetOrNull:
		if set && (!null || exp.Op == syntax.AlternateUnset) {
			return e.word(ctx, parts, quoted, true)
		}
		return nil
	case syntax.AssignUnset, syntax.AssignUnsetOrNull:
		if !set || (null && exp.Op == syntax.AssignUnsetOrNull) {
			v, err := e.sh.literal(ctx, exp.Word)
			if err != nil {
				return err
			}
			if !syntax.ValidName(name) {
				return fmt.Errorf("%s: cannot assign in this way", name)
			}
			e.sh.Vars[name] = v
			val = v
		}
	case syntax.ErrorUnset, syntax.ErrorUnsetOrNull:
		if !set || (null && exp.Op == syntax.ErrorUnsetOrNull) {
			msg, err := e.sh.literal(ctx, exp.Word)
			if err != nil {
				return err
			}
			if msg != "" && e.sh.Dialect == DialectAsh {
				return &fatalError{&bareError{msg}, true}
			}
			if msg == "" {
				msg = "parameter not set"
				switch {
				case exp.Op == syntax.ErrorUnset && (e.sh.Dialect != DialectBash || e.sh.Bash.atLeast(4, 0)):
				case e.sh.almquist() && e.sh.Dialect != DialectAsh: // dash and BusyBox
					msg = "parameter not set or null"
				case e.sh.Dialect != DialectKsh:
					msg = "parameter null or not set"
				default:
				}
			}
			return &fatalError{fmt.Errorf("%s: %s", name, msg), true}
		}
	case syntax.RemSmallPrefix, syntax.RemLargePrefix, syntax.RemSmallSuffix, syntax.RemLargeSuffix:
		pat, err := e.sh.pattern(ctx, exp.Word)
		if err != nil {
			return err
		}
		val = trimPattern(val, pat, exp.Op)
	case syntax.UpperAll, syntax.LowerAll, syntax.UpperFirst, syntax.LowerFirst:
		pat, err := e.sh.pattern(ctx, exp.Word)
		if err != nil {
			return err
		}
		val = changeCase(val, pat, exp.Op)
	case syntax.OtherParamOps:
		if val, set = e.sh.transformed(name, val, set, exp.Word.Lit()); !set {
			e.expanded("", quoted)
			return nil
		}
	default:
		e.sh.unsupported("param_op", exp.Op.String())
		return errBadSubst
	}
	e.expanded(val, quoted)
	return nil
}

// changeCase changes the case of the letters in val, or the first, that match
// pat, if there is one.
func changeCase(val, pat string, op syntax.ParExpOperator) string {
	change := unicode.ToUpper
	if op == syntax.LowerAll || op == syntax.LowerFirst {
		change = unicode.ToLower
	}
	runes := []rune(val)
	for i, r := range runes {
		if i > 0 && (op == syntax.UpperFirst || op == syntax.LowerFirst) {
			break
		}
		if pat == "" || match(pat, string(r)) {
			runes[i] = change(r)
		}
	}
	return string(runes)
}

// transformed returns what ${name@op} makes of val, and whether that is
// anything.
func (s *Shell) transformed(name, val string, set bool, op string) (string, bool) {
	switch op {
	case "a":
		return s.attributes(name), true
	case "A":
		if text := strings.TrimSuffix(s.attributes(name), "\n"); text != "" {
			return "declare -" + text + " " + name + "=" + singleQuoted(val), set
		}
		return name + "=" + singleQuoted(val), set
	case "Q", "K", "k":
		return singleQuoted(val), set
	case "E":
		return decodeAnsiC(val), set
	case "U":
		return strings.ToUpper(val), set
	case "L":
		return strings.ToLower(val), set
	case "u":
		return changeCase(val, "", syntax.UpperFirst), set
	default: // P, whose prompts are seldom asked for so
		return val, set
	}
}

// singleQuoted quotes val as ${val@Q} does.
func singleQuoted(val string) string {
	if strings.ContainsFunc(val, unicode.IsControl) {
		return ansiQuote(val)
	}
	return "'" + strings.ReplaceAll(val, "'", `'\''`) + "'"
}

// indirect expands ${!name}, the parameter that name names.
func (e *expander) indirect(ctx context.Context, pe *syntax.ParamExp, quoted bool) error {
	target, set := e.sh.param(pe.Param.Value)
	if e.sh.Dialect == DialectKsh { // where it stands for the name, unless of a reference
		e.expanded(pe.Param.Value, quoted)
		return nil
	}
	if !set || target == "" {
		if pe.Exp == nil || !set {
			return &fatalError{fmt.Errorf("%s: invalid indirect expansion", pe.Param.Value), false}
		}
	}
	direct := *pe
	direct.Excl = false
	direct.Param = &syntax.Lit{ValuePos: pe.Param.ValuePos, ValueEnd: pe.Param.ValueEnd, Value: target}
	if name, index, ok := strings.Cut(strings.TrimSuffix(target, "]"), "["); ok {
		direct.Param.Value = name
		direct.Index = &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: index}}}
	}
	return e.param(ctx, &direct, quoted)
}

func (e *expander) evalSlice(ctx context.Context, val string, sl *syntax.Slice) (string, error) {
	runes := []rune(val)
	off, err := e.sh.arith(ctx, sl.Offset)
	if err != nil {
		return "", err
	}
	if off < 0 {
		off = int64(len(runes)) + off
		if off < 0 {
			return "", nil
		}
	}
	if off >= int64(len(runes)) {
		return "", nil
	}
	rest := runes[off:]
	if sl.Length == nil {
		return string(rest), nil
	}
	length, err := e.sh.arith(ctx, sl.Length)
	if err != nil {
		return "", err
	}
	if length < 0 && e.sh.Dialect == DialectKsh {
		return "", nil
	}
	if length < 0 {
		end := int64(len(rest)) + length
		if end < 0 {
			return "", &fatalError{fmt.Errorf("%s: substring expression < 0", arithText(sl.Length)), false}
		}
		return string(rest[:end]), nil
	}
	if length > int64(len(rest)) {
		length = int64(len(rest))
	}
	return string(rest[:length]), nil
}

func (e *expander) evalReplace(ctx context.Context, val string, repl *syntax.Replace) (string, error) {
	pat, err := e.sh.pattern(ctx, repl.Orig)
	if err != nil {
		return "", err
	}
	with, err := e.sh.literal(ctx, repl.With)
	if err != nil {
		return "", err
	}
	if pat == "" {
		return val, nil
	}
	anchorPrefix := false
	anchorSuffix := false
	if strings.HasPrefix(pat, "#") {
		anchorPrefix = true
		pat = pat[1:]
	} else if strings.HasPrefix(pat, "%") {
		anchorSuffix = true
		pat = pat[1:]
	}
	reExpr := patternREBody(pat)
	switch {
	case anchorPrefix:
		reExpr = "^(?s:" + reExpr + ")"
	case anchorSuffix:
		reExpr = "(?s:" + reExpr + ")$"
	default:
		reExpr = "(?s:" + reExpr + ")"
	}
	re, err := regexp.Compile(reExpr)
	if err != nil {
		return val, nil //nolint:nilerr // invalid pattern leaves value unchanged
	}
	if repl.All && !anchorPrefix && !anchorSuffix {
		return re.ReplaceAllLiteralString(val, with), nil
	}
	loc := re.FindStringIndex(val)
	if loc == nil {
		return val, nil
	}
	return val[:loc[0]] + with + val[loc[1]:], nil
}

func trimPattern(val, pat string, op syntax.ParExpOperator) string {
	re, err := regexp.Compile(patternRE(pat))
	if err != nil {
		return val
	}
	runes := []rune(val)
	switch op {
	case syntax.RemSmallPrefix:
		for i := 0; i <= len(runes); i++ {
			if re.MatchString(string(runes[:i])) {
				return string(runes[i:])
			}
		}
	case syntax.RemLargePrefix:
		for i := len(runes); i >= 0; i-- {
			if re.MatchString(string(runes[:i])) {
				return string(runes[i:])
			}
		}
	case syntax.RemSmallSuffix:
		for i := len(runes); i >= 0; i-- {
			if re.MatchString(string(runes[i:])) {
				return string(runes[:i])
			}
		}
	case syntax.RemLargeSuffix:
		for i := 0; i <= len(runes); i++ {
			if re.MatchString(string(runes[i:])) {
				return string(runes[:i])
			}
		}
	default:
	}
	return val
}

// param returns the value of a parameter and whether it is set.
func (s *Shell) param(name string) (string, bool) {
	switch name {
	case "?":
		return strconv.Itoa(s.Status), true
	case "$":
		return strconv.Itoa(s.PID), true
	case "#":
		return strconv.Itoa(len(s.Params) - 1), true
	case "!":
		return strconv.Itoa(s.LastBG), s.LastBG != 0
	case "-":
		if s.bourne() {
			return s.bourneMinus(), true
		}
		return s.flags(), true
	case "*", "@":
		sep := " "
		if ifs, set := s.Vars["IFS"]; set && name == "*" {
			sep = ifs[:min(1, len(ifs))]
		}
		return strings.Join(s.Params[1:], sep), len(s.Params) > 1
	default:
	}
	if n, err := strconv.Atoi(name); err == nil && n >= 0 {
		if n < len(s.Params) {
			return s.Params[n], true
		}
		return "", false
	}
	val, ok := s.Vars[name]
	if !ok {
		if val, ok = s.dynamic(name); ok {
			return val, true
		}
	}
	if !ok && name == "PS1" && s.plainAsh() {
		if s.FS.User == "root" {
			return "# ", true
		}
		return "$ ", true
	}
	return val, ok
}

// glob returns the sorted paths matching pat, or nil.
func (s *Shell) glob(pat string) []string {
	matches := []string{""}
	if strings.HasPrefix(pat, "/") {
		matches = []string{"/"}
	}
	dotglob := s.Dialect == DialectBash && s.shopt("dotglob")
	for part := range strings.SplitSeq(strings.TrimPrefix(pat, "/"), "/") {
		if part == "" {
			continue
		}
		var next []string
		for _, m := range matches {
			if !hasMeta(part) {
				next = append(next, join(m, unescape(part)))
				continue
			}
			names, err := s.FS.ReadDir(s.abs(m))
			if err != nil {
				continue
			}
			if s.bourne() {
				names = append([]string{".", ".."}, names...)
			}
			for _, name := range names {
				if (name[0] != '.' || part[0] == '.' || dotglob) && match(part, name) {
					next = append(next, join(m, name))
				}
			}
		}
		matches = next
	}
	matches = slices.DeleteFunc(matches, func(m string) bool {
		_, err := s.FS.Lstat(s.abs(m))
		return m == "" || err != nil
	})
	slices.Sort(matches)
	return matches
}

// join appends name to the glob prefix dir, which may be "" or end in "/".
func join(dir, name string) string {
	if dir == "" || strings.HasSuffix(dir, "/") {
		return dir + name
	}
	return dir + "/" + name
}

// hasMeta reports whether pat has an unescaped pattern character.
func hasMeta(pat string) bool {
	for i := 0; i < len(pat); i++ {
		switch pat[i] {
		case '\\':
			i++
		case '*', '?', '[', extOpen:
			return true
		default: // an ordinary character
		}
	}
	return false
}

// unescape removes the backslashes from pat.
func unescape(pat string) string {
	var b strings.Builder
	for i := 0; i < len(pat); i++ {
		if pat[i] == '\\' && i+1 < len(pat) {
			i++
		}
		b.WriteByte(pat[i])
	}
	return b.String()
}

// match reports whether s matches the shell pattern pat. Unlike a filename
// pattern, * and ? also match "/".
func match(pat, text string) bool {
	re, err := regexp.Compile(patternRE(pat))
	return err == nil && re.MatchString(text)
}

// patternRE translates a shell pattern to an anchored regular expression.
func patternRE(pat string) string {
	return `^(?s:` + patternREBody(pat) + `)$`
}

// extOpen and extClose surround what follows the parenthesis in @(a|b) and
// its kin within a pattern; the operator comes first.
const (
	extOpen  = '\x01'
	extClose = '\x02'
)

func patternREBody(pat string) string {
	var b strings.Builder
	rs := []rune(pat)
	var open []string // how often what is in parentheses may come
	for i := 0; i < len(rs); i++ {
		switch r := rs[i]; r {
		case extOpen:
			if i+1 < len(rs) {
				i++
			}
			b.WriteString("(?:")
			open = append(open, strings.Trim(string(rs[i]), "@!"))
		case extClose:
			if n := len(open); n > 0 {
				b.WriteString(")" + open[n-1])
				open = open[:n-1]
			} else {
				b.WriteString(regexp.QuoteMeta(string(r)))
			}
		case '|':
			if len(open) > 0 {
				b.WriteByte('|')
			} else {
				b.WriteString(`\|`)
			}
		case '\\':
			if i+1 < len(rs) {
				i++
			}
			b.WriteString(regexp.QuoteMeta(string(rs[i])))
		case '*':
			b.WriteString(`.*`)
		case '?':
			b.WriteString(`.`)
		case '[':
			end := classEnd(rs, i)
			if end < 0 {
				b.WriteString(`\[`)
				continue
			}
			b.WriteByte('[')
			body := rs[i+1 : end]
			if len(body) > 0 && (body[0] == '!' || body[0] == '^') {
				b.WriteByte('^')
				body = body[1:]
			}
			for j := 0; j < len(body); j++ {
				quoted := body[j] == '\\' && j+1 < len(body)
				if quoted {
					j++
				}
				if strings.ContainsRune(`\[]^`, body[j]) || quoted && body[j] == '-' {
					b.WriteByte('\\')
				}
				b.WriteRune(body[j])
			}
			b.WriteByte(']')
			i = end
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	return b.String()
}

// classEnd returns the index of the "]" closing the class opened at rs[i],
// or -1. A "]" first in the class, after any "!" or "^", is part of it.
func classEnd(rs []rune, i int) int {
	j := i + 1
	if j < len(rs) && (rs[j] == '!' || rs[j] == '^') {
		j++
	}
	if j < len(rs) && rs[j] == ']' {
		j++
	}
	for ; j < len(rs); j++ {
		switch rs[j] {
		case ']':
			return j
		case '\\':
			j++
		default:
		}
	}
	return -1
}
