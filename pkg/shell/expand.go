package shell

import (
	"context"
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
	var out []string
	for _, word := range words {
		expanded, err := braces(word)
		if err != nil {
			return nil, err
		}
		for _, w := range expanded {
			exp := &expander{sh: s, split: true, cur: &field{}}
			if err := exp.word(ctx, w.Parts, false, true); err != nil {
				return nil, err
			}
			exp.end()
			for _, fld := range exp.done {
				if matches := s.glob(fld.pat.String()); fld.glob && len(matches) > 0 {
					out = append(out, matches...)
				} else {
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
	w := *word // SplitBraces replaces Parts; leave the parsed tree intact
	if !syntax.SplitBraces(&w) {
		return []*syntax.Word{word}, nil
	}
	var out []*syntax.Word
	for bw, err := range expand.BracesSeq(nil, &w) {
		if err != nil {
			return nil, err
		}
		out = append(out, bw)
	}
	return out, nil
}

// literal expands word to one string, without field splitting or filename
// generation.
func (s *Shell) literal(ctx context.Context, word *syntax.Word) (string, error) {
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
	sh    *Shell
	cur   *field
	done  []*field
	split bool // split unquoted expansions into fields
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
	ifs := e.sh.Vars["IFS"]
	for _, r := range val {
		if strings.ContainsRune(ifs, r) {
			e.end()
			continue
		}
		e.add(string(r), false)
	}
}

func (e *expander) word(ctx context.Context, parts []syntax.WordPart, quoted, allowTilde bool) error {
	for i, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			val := p.Value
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
			if p.Dollar {
				e.add(decodeAnsiC(p.Value), true)
			} else {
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
			sub.depth = e.sh.depth + 1
			sub.steps = e.sh.steps
			out := &limitedBuffer{max: vfs.MaxBytes}
			sub.stmts(ctx, p.Stmts, fds{in: strings.NewReader(""), out: out, err: e.sh.Stderr})
			e.sh.Status = sub.Status
			e.sh.substStatus = sub.Status
			e.sh.steps = sub.steps
			e.expanded(strings.TrimRight(out.String(), "\n"), quoted)
		case *syntax.ArithmExp:
			val, err := e.sh.arith(ctx, p.X)
			if err != nil && (e.sh.Dialect == DialectDash || e.sh.Dialect == DialectAsh) && errors.Is(err, errDivZero) {
				// The Almquist shells quote the expression and give up on
				// the script.
				what := "division error"
				if e.sh.Dialect == DialectAsh {
					what = "division by zero"
				}
				e.sh.Exited = !e.sh.interactive
				expr := source(&syntax.Word{Parts: []syntax.WordPart{p}})
				expr = strings.TrimSuffix(strings.TrimPrefix(expr, "$(("), "))")
				return fmt.Errorf("arithmetic expression: %s: \"%s\"", what, expr)
			}
			if err != nil {
				return err
			}
			e.expanded(strconv.FormatInt(val, 10), quoted)
		default:
			e.sh.unsupported("word_part", fmt.Sprintf("%T", part))
			return errBadSubst
		}
	}
	return nil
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
	if pe.Excl || pe.Width || pe.Names != 0 || pe.Param == nil {
		e.sh.unsupported("param_exp", source(pe))
		return errBadSubst
	}
	name := pe.Param.Value

	if pe.Index != nil {
		return e.arrayParam(ctx, name, pe, quoted)
	}

	if pe.Length {
		if name == "@" || name == "*" {
			e.expanded(strconv.Itoa(len(e.sh.Params)-1), quoted)
			return nil
		}
		val, _ := e.sh.param(name)
		e.expanded(strconv.Itoa(utf8.RuneCountInString(val)), quoted)
		return nil
	}

	// "$@" is one field per positional parameter.
	if name == "@" && quoted && e.split && pe.Exp == nil && pe.Slice == nil && pe.Repl == nil {
		for i, v := range e.sh.Params[1:] {
			if i > 0 {
				e.end()
			}
			e.add(v, true)
		}
		return nil
	}

	val, set := e.sh.param(name)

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
			if msg == "" {
				msg = "parameter null or not set"
				if exp.Op == syntax.ErrorUnset {
					msg = "parameter not set"
				}
			}
			return fmt.Errorf("%s: %s", name, msg)
		}
	case syntax.RemSmallPrefix, syntax.RemLargePrefix, syntax.RemSmallSuffix, syntax.RemLargeSuffix:
		pat, err := e.sh.pattern(ctx, exp.Word)
		if err != nil {
			return err
		}
		val = trimPattern(val, pat, exp.Op)
	case syntax.UpperAll:
		val = strings.ToUpper(val)
	case syntax.LowerAll:
		val = strings.ToLower(val)
	case syntax.UpperFirst:
		if r, sz := utf8.DecodeRuneInString(val); sz > 0 {
			val = string(unicode.ToUpper(r)) + val[sz:]
		}
	case syntax.LowerFirst:
		if r, sz := utf8.DecodeRuneInString(val); sz > 0 {
			val = string(unicode.ToLower(r)) + val[sz:]
		}
	default:
		e.sh.unsupported("param_op", exp.Op.String())
		return errBadSubst
	}
	e.expanded(val, quoted)
	return nil
}

func (e *expander) arrayParam(ctx context.Context, name string, pe *syntax.ParamExp, quoted bool) error {
	elems, hasArr := e.sh.Arrays[name]
	if !hasArr {
		if v, ok := e.sh.Vars[name]; ok {
			elems = []string{v}
		}
	}
	if w, ok := pe.Index.(*syntax.Word); ok {
		if lit := w.Lit(); lit == "@" || lit == "*" {
			e.expandArrayAll(elems, lit, pe, quoted)
			return nil
		}
	}
	idx, err := e.sh.arith(ctx, pe.Index)
	if err != nil {
		return err
	}
	if idx < 0 {
		idx = int64(len(elems)) + idx
	}
	val := ""
	if idx >= 0 && idx < int64(len(elems)) {
		val = elems[idx]
	}
	if pe.Length {
		e.expanded(strconv.Itoa(utf8.RuneCountInString(val)), quoted)
		return nil
	}
	e.expanded(val, quoted)
	return nil
}

func (e *expander) expandArrayAll(elems []string, lit string, pe *syntax.ParamExp, quoted bool) {
	if pe.Length {
		e.expanded(strconv.Itoa(len(elems)), quoted)
		return
	}
	plain := e.split && pe.Exp == nil && pe.Slice == nil && pe.Repl == nil
	if lit == "@" && quoted && plain {
		for i, v := range elems {
			if i > 0 {
				e.end()
			}
			e.add(v, true)
		}
		return
	}
	if !quoted && plain {
		for i, v := range elems {
			if i > 0 {
				e.end()
			}
			e.expanded(v, false)
		}
		return
	}
	sep := " "
	if ifs := e.sh.Vars["IFS"]; ifs != "" {
		sep = ifs[:1]
	}
	e.expanded(strings.Join(elems, sep), quoted)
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
	if length < 0 {
		end := int64(len(rest)) + length
		if end <= 0 {
			return "", nil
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
		return s.flags(), true
	case "*", "@":
		return strings.Join(s.Params[1:], " "), true
	default:
	}
	if n, err := strconv.Atoi(name); err == nil && n >= 0 {
		if n < len(s.Params) {
			return s.Params[n], true
		}
		return "", false
	}
	val, ok := s.Vars[name]
	if !ok && name == "PS1" && (s.Dialect == DialectDash || s.Dialect == DialectAsh) {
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
			for _, name := range names {
				if (name[0] != '.' || part[0] == '.') && match(part, name) {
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
		case '*', '?', '[':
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

func patternREBody(pat string) string {
	var b strings.Builder
	rs := []rune(pat)
	for i := 0; i < len(rs); i++ {
		switch r := rs[i]; r {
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
			for _, ch := range body {
				if strings.ContainsRune(`\[]^`, ch) {
					b.WriteByte('\\')
				}
				b.WriteRune(ch)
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
		if rs[j] == ']' {
			return j
		}
	}
	return -1
}
