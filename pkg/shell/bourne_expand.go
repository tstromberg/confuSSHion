package shell

import (
	"context"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"mvdan.cc/sh/v3/syntax"
)

// A bourneError is an error the Bourne shell reports as NAME: MSG, or MSG
// alone if there is no name. It ends a shell that nobody types at, and takes
// one that somebody does back to its prompt. Without a message it only ends.
type bourneError struct {
	name, msg string
	status    int
}

func (e *bourneError) Error() string {
	if e.name == "" {
		return e.msg
	}
	return e.name + ": " + e.msg
}

func failure(name, msg string) error { return &bourneError{name, msg, 1} }

// A bourneMacro expands the parameters and commands in a word, as macro.c
// does. Its input and output are text in which a backslash quotes the
// character after it, and a quoted NUL stands for an empty string in quotes.
type bourneMacro struct {
	err      error
	sh       *Shell
	in       string
	out      []byte
	off      int
	quoted   int // how often quotes opened, less those that hold "$@"
	depth    int
	quote    bool // within double quotes
	at       bool // "$@" has been seen in these quotes
	document bool // the text of a here-document, where nothing splits
}

// macro returns word with its parameters and commands expanded.
func (s *Shell) macro(ctx context.Context, word string) (string, error) {
	m := &bourneMacro{sh: s, in: word}
	m.copyTo(ctx, 0)
	if m.quoted != 0 && len(m.out) == 0 {
		m.out = append(m.out, '\\', 0)
	}
	return string(m.out), m.err
}

// trimmed removes the quoting from the result of a macro.
func trimmed(text string) string {
	if !strings.Contains(text, `\`) {
		return text
	}
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) {
			i++
			if text[i] == 0 {
				continue
			}
		}
		b.WriteByte(text[i])
	}
	return b.String()
}

// bourneText returns the text of a word the Bourne parser made.
func bourneText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	return w.Lit()
}

// bourneLiteral expands a word that is not split or matched against files.
func (s *Shell) bourneLiteral(ctx context.Context, word *syntax.Word) (string, error) {
	out, err := s.macro(ctx, bourneText(word))
	return trimmed(out), err
}

// bourneDocument expands the body of a here-document.
func (s *Shell) bourneDocument(ctx context.Context, body *syntax.Word) (string, error) {
	if body == nil || len(body.Parts) == 0 {
		return "", nil
	}
	if q, ok := body.Parts[0].(*syntax.SglQuoted); ok {
		return q.Value, nil
	}
	m := &bourneMacro{sh: s, in: bourneText(body), document: true}
	for m.err == nil {
		c := m.getch(ctx, '"')
		if c == 0 {
			break
		}
		if c == '\\' {
			c = m.read()
			if s.Dialect == DialectSVR4 && (!bourneEscapes(c) || c == '"') {
				m.out = append(m.out, '\\')
			}
			if c == 0 {
				break
			}
		}
		m.out = append(m.out, c)
	}
	return string(m.out), m.err
}

// bourneFields expands words into arguments: parameters and commands, then
// blank interpretation, then file names.
func (s *Shell) bourneFields(ctx context.Context, words []*syntax.Word) ([]string, error) {
	var args []string
	ifs := s.Vars["IFS"]
	if s.uxLabels {
		ifs += " \t\n" // UnixWare's shell always splits at these too
	}
	for _, w := range words {
		text, err := s.macro(ctx, bourneText(w))
		if err != nil {
			return nil, err
		}
		for start, i := 0, 0; i <= len(text); i++ {
			if i < len(text) && text[i] == '\\' {
				i++
				continue
			}
			if i < len(text) && strings.IndexByte(ifs, text[i]) < 0 {
				continue
			}
			if arg := text[start:i]; arg != "" {
				args = append(args, s.bourneFiles(arg)...)
			}
			start = i + 1
		}
	}
	return args, nil
}

// bourneFiles returns the files that match arg, or what it says if none do.
func (s *Shell) bourneFiles(arg string) []string {
	if !s.option("noglob", false) && hasMeta(arg) {
		pat := strings.ReplaceAll(s.bourneGlob(arg), `\/`, "/")
		if matches := s.glob(pat); len(matches) > 0 {
			return matches
		}
	}
	return []string{trimmed(arg)}
}

// bourneGlob returns the pattern in the result of a macro in the terms of
// match, which knows more kinds of bracket than these shells.
func (s *Shell) bourneGlob(pat string) string {
	pat = strings.ReplaceAll(strings.ReplaceAll(pat, "\\\x00", ""), "[^", `[\^`)
	if s.Dialect == DialectV7 {
		pat = strings.ReplaceAll(pat, "[!", `[\!`)
	}
	return pat
}

// bourneMatches reports whether the pattern word of a case matches text.
func (s *Shell) bourneMatches(ctx context.Context, word *syntax.Word, text string) (bool, error) {
	pat, err := s.macro(ctx, bourneText(word))
	if err != nil {
		return false, err
	}
	return trimmed(pat) == text || match(s.bourneGlob(pat), text), nil
}

func (m *bourneMacro) fail(err error) {
	if m.err == nil {
		m.err = err
	}
	m.off = len(m.in)
}

// read returns the next character, or 0 at the end.
func (m *bourneMacro) read() byte {
	if m.off >= len(m.in) {
		return 0
	}
	c := m.in[m.off]
	m.off++
	return c
}

// unread puts back c, which read returned last.
func (m *bourneMacro) unread(c byte) {
	if c != 0 {
		m.off--
	}
}

// copyTo expands up to the unquoted character end.
func (m *bourneMacro) copyTo(ctx context.Context, end byte) {
	c := m.getch(ctx, end)
	for ; c != end && c != 0 && m.err == nil; c = m.getch(ctx, end) {
		if c == '\\' {
			d := m.read()
			if m.quote && m.sh.Dialect == DialectSVR4 && !bourneEscapes(d) {
				m.out = append(m.out, '\\', '\\')
			}
			m.out = append(m.out, '\\', d)
			continue
		}
		if m.quote {
			m.out = append(m.out, '\\')
		}
		m.out = append(m.out, c)
	}
	if c != end {
		m.fail(failure("", "bad substitution"))
	}
}

// skipTo passes over text that is not used, up to end.
func (m *bourneMacro) skipTo(end byte) {
	m.depth++
	defer func() { m.depth-- }()
	c := m.read()
	for ; c != end && c != 0 && m.depth < maxDepth; c = m.read() {
		switch c {
		case '`', '"':
			m.skipTo(c)
		case '$':
			if m.read() == '{' {
				m.skipTo('}')
			}
		case '\\':
			if m.sh.Dialect == DialectV7 {
				m.read()
			}
		default:
		}
	}
	if c != end {
		m.fail(failure("", "bad substitution"))
	}
}

// getch returns the next character after expanding whatever comes before it.
func (m *bourneMacro) getch(ctx context.Context, end byte) byte {
	for m.err == nil {
		c := m.read()
		switch {
		case c == '$':
			if d := m.read(); !isLetter(d) && !isDigit(d) && (d == 0 || strings.IndexByte("{*@$!#?-", d) < 0) {
				m.unread(d)
				return c
			} else { //nolint:revive // d is only needed here
				m.parameter(ctx, d)
			}
		case c == end:
			return c
		case c == '`':
			m.command(ctx)
		case c == '"' && (!m.document || m.sh.Dialect == DialectV7):
			if !m.quote {
				m.at = false
				m.quoted++
			}
			m.quote = !m.quote
		default:
			return c
		}
	}
	return 0
}

// push adds the value of an expansion.
func (m *bourneMacro) push(val string) {
	if val == "" && m.quote && m.sh.Dialect == DialectSVR4 {
		m.out = append(m.out, '\\', 0)
	}
	for i := range len(val) {
		if val[i] == 0 {
			break
		}
		if (m.quote || val[i] == '\\') && !m.document {
			m.out = append(m.out, '\\')
		}
		m.out = append(m.out, val[i])
	}
}

// lookup reads the name of the parameter that c starts and returns it with its
// values, of which there are none if it is not set.
func (m *bourneMacro) lookup(c byte) (name string, vals []string) {
	s := m.sh
	name = string(rune(c))
	switch {
	case isLetter(c):
		start := m.off - 1
		for isLetter(c) || isDigit(c) {
			c = m.read()
		}
		m.unread(c)
		name = m.in[start:m.off]
		if s.funcs[name] != nil {
			m.fail(failure("", "bad substitution"))
			return name, nil
		}
		if v, ok := s.Vars[name]; ok {
			vals = []string{v}
		}
	case c == '*' || c == '@':
		if c == '@' && !m.at && m.quote && s.Dialect == DialectSVR4 {
			m.quoted--
			m.at = true
		}
		vals = s.Params[1:]
	case isDigit(c):
		if n := int(c - '0'); n < len(s.Params) {
			vals = s.Params[n : n+1]
		}
	case c != 0 && strings.IndexByte("$!#?-", c) >= 0:
		if v, ok := s.param(name); ok {
			vals = []string{v}
		}
	default:
		m.fail(failure("", "bad substitution"))
	}
	return name, vals
}

// parameter expands the parameter that c, which follows a dollar, starts.
func (m *bourneMacro) parameter(ctx context.Context, c byte) {
	sh := m.sh
	svr4 := sh.Dialect == DialectSVR4
	braces := c == '{'
	if braces {
		c = m.read()
	}
	name, vals := m.lookup(c)
	if m.err != nil {
		return
	}

	op, colon := byte(0), false
	var word string
	if braces {
		op = m.read()
		if op == ':' && svr4 {
			colon = true
			op = m.read()
		}
		if op == 0 || strings.IndexByte("}=-+?", op) < 0 {
			m.fail(failure("", "bad substitution"))
			return
		}
	}
	set := len(vals) > 0 && (!colon || vals[0] != "")
	if op != 0 && op != '}' {
		if set == (op == '+') {
			m.depth++
			if m.depth > maxDepth {
				m.fail(failure("", "bad substitution"))
				return
			}
			start := len(m.out)
			m.copyTo(ctx, '}') // which is what the parameter stands for
			word = trimmed(string(m.out[start:]))
			m.depth--
		} else {
			m.skipTo('}')
		}
	}
	if m.err != nil {
		return
	}
	switch {
	case set && op != '+':
		for i, v := range vals {
			if i > 0 {
				if name == "*" && m.quote && !m.document {
					m.out = append(m.out, '\\')
				}
				m.out = append(m.out, ' ')
			}
			m.push(v)
		}
	case set:
	case op == '?':
		if word == "" {
			word = "parameter not set"
			if svr4 {
				word = "parameter null or not set"
			}
		}
		m.fail(failure(name, word))
	case op == '=' && (isLetter(name[0]) || !svr4):
		if !isLetter(name[0]) {
			m.fail(failure("", "bad substitution"))
			return
		}
		if err := sh.bourneAssign(name, word); err != nil {
			m.fail(err)
		}
	case op == '=':
		m.fail(failure("", "bad substitution"))
	case op == 0 || op == '}':
		if sh.option("nounset", false) {
			m.fail(failure(name, "parameter not set"))
		}
	default:
	}
}

// command runs the command up to the closing backquote and adds its output.
func (m *bourneMacro) command(ctx context.Context) {
	s := m.sh
	var src strings.Builder
	for c := m.read(); c != '`' && c != 0; c = m.read() {
		if c == '\\' {
			c = m.read()
			if s.Dialect == DialectSVR4 && (!bourneEscapes(c) || c == '"' && !m.quote) {
				src.WriteByte('\\')
			}
		}
		src.WriteByte(c)
	}
	if s.depth >= maxDepth {
		m.fail(failure("", "cannot fork: no swap space"))
		return
	}
	stmts, bad := s.newBourneParser(src.String(), false).command(true)
	if bad != nil {
		m.fail(bad)
		return
	}
	sub := s.sub(false)
	sub.depth = s.depth + 1
	sub.steps = s.steps
	out := &limitedBuffer{max: vfs.MaxBytes}
	sub.stmts(ctx, stmts, fds{in: strings.NewReader(""), out: out, err: s.Stderr})
	sub.end(ctx, fds{in: strings.NewReader(""), out: out, err: s.Stderr})
	s.steps = sub.steps
	s.Status, s.substStatus = sub.Status, sub.Status
	if text := strings.TrimRight(strings.ReplaceAll(out.String(), "\x00", ""), "\n"); text != "" {
		m.push(text)
	}
	if sub.Status != 0 && s.errexits() {
		m.fail(&bourneError{status: sub.Status})
	}
}

// bourneAssign gives the variable name a value.
func (s *Shell) bourneAssign(name, val string) error {
	switch {
	case !syntax.ValidName(name):
		return failure(name, "is not an identifier")
	case s.readonly[name]:
		return failure(name, "is read only")
	default:
	}
	delete(s.funcs, name) // as the two share one table
	if name == "PATH" {
		clear(s.hashed)
	}
	s.setVar(name, val)
	if s.option("allexport", false) {
		s.Export[name] = true
	}
	return nil
}

// bourneNumber reads the number an argument starts with.
func bourneNumber(arg string) (int, error) {
	end := 0
	for end < len(arg) && isDigit(arg[end]) {
		end++
	}
	n, err := strconv.ParseInt(arg[:end], 10, 32)
	if err != nil {
		return 0, failure(arg, "bad number")
	}
	return int(n), nil
}

// failed reports err, which expanding or opening something came to, and
// returns the resulting status.
func (s *Shell) failed(w io.Writer, err error) int {
	if !s.bourne() {
		if _, bare := errors.AsType[*bareError](err); bare {
			printf(w, "%v\n", err)
		} else {
			s.errorf(w, "%v", err)
		}
		if _, ok := errors.AsType[*fatalError](err); ok {
			return s.fatal(err)
		}
		return 1
	}
	if bad, ok := errors.AsType[*bourneSyntaxError](err); ok {
		s.bourneSyntax(w, bad)
		return s.Status
	}
	status := 1
	if f, ok := errors.AsType[*bourneError](err); ok {
		status = f.status
	}
	if err.Error() != "" {
		s.complain(w, err)
	}
	s.abandon(status)
	return status
}
