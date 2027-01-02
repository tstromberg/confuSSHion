package shell

import (
	"errors"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// syntaxError reports err in bash or ksh93 wording.
func (s *Shell) syntaxError(f fds, src string, err error) {
	var pos syntax.Pos
	if e, ok := errors.AsType[syntax.ParseError](err); ok {
		pos = e.Pos
	}
	if e, ok := errors.AsType[syntax.LangError](err); ok {
		pos = e.Pos
	}
	tok := "end of file"
	if !syntax.IsIncomplete(err) {
		off := int(pos.Offset())
		if strings.Contains(err.Error(), "must be followed by a word") {
			// The parser blames the redirection operator; bash blames
			// the token after it, where the file name should be.
			off = skipRedirect(src, off)
		}
		tok = token(src, off)
	}
	s.Status, s.badSyntax = 2, true
	if s.Dialect == DialectBash && !s.interactive {
		s.lineno = s.lineBase + int(pos.Line())
		name := s.Params[0]
		if s.cmdString {
			name += ": -c"
		}
		if syntax.IsIncomplete(err) {
			s.lineno = s.lineBase + strings.Count(src, "\n") + 2
			printf(f.err, "%s: line %d: syntax error: unexpected end of file\n", name, s.lineno)
			return
		}
		line := strings.Split(src, "\n")[max(pos.Line(), 1)-1]
		printf(f.err, "%s: line %d: syntax error near unexpected token `%s'\n", name, s.lineno, tok)
		printf(f.err, "%s: line %d: `%s'\n", name, s.lineno, line)
		return
	}
	if s.Dialect == DialectDash || s.Dialect == DialectAsh {
		s.lineno = s.lineBase + int(pos.Line())
		for _, msg := range almquistSyntax(s.Dialect, src, int(pos.Offset()), err) {
			printf(f.err, "%s%s\n", s.prefix(false), msg)
		}
		return
	}
	if s.Dialect == DialectBash {
		if syntax.IsIncomplete(err) {
			printf(f.err, "%s: syntax error: unexpected end of file\n", s.Params[0])
			return
		}
		printf(f.err, "%s: syntax error near unexpected token `%s'\n", s.Params[0], tok)
		return
	}
	if s.TTY != nil {
		printf(f.err, "syntax error: `%s' unexpected\n", tok)
		return
	}
	printf(f.err, "%s: syntax error at line %d: `%s' unexpected\n", s.Params[0], s.lineBase+max(int(pos.Line()), 1), tok)
}

// almquistSyntax returns the messages dash or the FreeBSD shell gives for
// the parse error err at offset off in src.
func almquistSyntax(d Dialect, src string, off int, err error) []string {
	msg := err.Error()
	expect := func(what string) []string {
		return []string{"Syntax error: end of file unexpected (expecting " + what + ")"}
	}
	substErr := func(first string) []string {
		if d == DialectAsh {
			return []string{first, "Syntax error: Error in command substitution"}
		}
		return []string{first}
	}
	if !syntax.IsIncomplete(err) {
		if strings.Contains(msg, "must be followed by an expression") {
			// Arithmetic is checked when it is expanded, so name the whole
			// expression as the shell sees it.
			expr := src[strings.LastIndex(src[:off], "$((")+3:]
			if end := strings.Index(expr, "))"); end >= 0 {
				expr = expr[:end]
			}
			return []string{`arithmetic expression: expecting primary: "` + expr + `"`}
		}
		if strings.Contains(msg, "must be followed by a statement list") {
			// The complaint is about the keyword after the empty list.
			rest := strings.TrimLeft(src[off:], "abcdefghijklmnopqrstuvwxyz{")
			off = len(src) - len(strings.TrimLeft(rest, " \t"))
		}
		tok := token(src, off)
		if tok != "newline" {
			tok = `"` + tok + `"`
		}
		return []string{"Syntax error: " + tok + " unexpected"}
	}
	switch {
	case strings.Contains(msg, "must be followed by `then`"):
		return expect(`"then"`)
	case strings.HasPrefix(msg[strings.Index(msg, " ")+1:], "`then`"), strings.Contains(msg, "`else`"):
		return expect(`"fi"`)
	case strings.Contains(msg, "must be followed by `do`") && !strings.Contains(msg, "`for"):
		return expect(`"do"`)
	case strings.Contains(msg, "`do` must be followed"):
		return expect(`"done"`)
	case strings.Contains(msg, "must end with `esac`"):
		if d == DialectAsh {
			return expect(`")"`)
		}
		return expect("word")
	case strings.Contains(msg, "`$(` with `)`"):
		return substErr(expect(`")"`)[0])
	case strings.Contains(msg, "`(` with `)`"):
		return expect(`")"`)
	case strings.Contains(msg, "`${` with `}`"):
		if d == DialectAsh {
			return []string{"Syntax error: Unexpected end of line in substitution"}
		}
		return []string{"Syntax error: Missing '}'"}
	case strings.Contains(msg, "`{`"):
		return expect(`"}"`)
	case strings.Contains(msg, "closing quote \"`\""):
		return substErr("Syntax error: EOF in backquote substitution")
	case strings.Contains(msg, "closing quote"):
		return []string{"Syntax error: Unterminated quoted string"}
	default:
		return []string{"Syntax error: end of file unexpected"}
	}
}

// skipRedirect returns the offset just past the redirection operator at off
// in src and the blanks that follow it.
func skipRedirect(src string, off int) int {
	for off < len(src) && strings.ContainsRune("0123456789<>&|", rune(src[off])) {
		off++
	}
	for off < len(src) && (src[off] == ' ' || src[off] == '\t') {
		off++
	}
	return off
}

// token returns the shell token starting at offset off in src.
func token(src string, off int) string {
	if off >= len(src) {
		return "newline"
	}
	rest := src[off:]
	for _, op := range []string{";;", "&&", "||", ">>", "<<"} {
		if strings.HasPrefix(rest, op) {
			return op
		}
	}
	if strings.ContainsRune("()|&;<>", rune(rest[0])) {
		return rest[:1]
	}
	if i := strings.IndexAny(rest, " \t\n()|&;<>"); i > 0 {
		return rest[:i]
	}
	if rest[0] == '\n' {
		return "newline"
	}
	return rest
}
