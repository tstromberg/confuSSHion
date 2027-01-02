package shell

import (
	"errors"
	"io"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// syntaxError reports err, which ends the script src, as the shell does.
// Where its own grammar finds nothing wrong, e is nil.
func (s *Shell) syntaxError(f fds, src string, err error, e *grammarError) {
	if e == nil {
		e = describe(src, err)
	}
	line := max(e.line, 1)
	before := s.Status
	s.Status, s.badSyntax = 2, true
	if before != 0 && e.quote != "" && e.quote != ")" && s.Dialect == DialectBash && s.Bash.atLeast(5, 3) {
		s.Status = before
	}
	switch {
	case s.Dialect == DialectBash:
		s.bashSyntax(f.err, src, e)
	case s.almquist():
		s.lineno = s.lineBase + line
		msg := "Syntax error: "
		switch {
		case e.message != "":
			msg += e.message
		case e.token == "":
			msg += "end of file unexpected"
		case e.token == "newline":
			msg += "newline unexpected"
		case e.redir:
			msg += "redirection unexpected"
		case e.word && s.netbsd && len(e.token) > 13:
			msg += `Word "` + e.token[:10] + `..." unexpected`
		case e.word && s.netbsd:
			msg += `Word "` + e.token + `" unexpected`
		case e.word:
			msg += "word unexpected"
		default:
			msg += `"` + e.token + `" unexpected`
		}
		if e.expecting != "" && e.message == "" {
			what := e.expecting
			msg += " (expecting " + what + ")"
		}
		if s.Dialect == DialectBusyBox {
			msg = strings.ToLower(msg[:1]) + msg[1:]
		}
		who := s.prefix(false)
		if s.Dialect == DialectAsh && (s.commandName != "" || s.script || s.netbsd) {
			who += strconv.Itoa(s.lineno) + ": "
		}
		printf(f.err, "%s%s\n", who, msg)
		if e.nested && s.Dialect == DialectAsh && !s.netbsd {
			printf(f.err, "%sSyntax error: Error in command substitution\n", who)
		}
	default:
		at := s.lineBase + line
		what := "`" + e.token + "' unexpected"
		if e.token == "" {
			what = "`end of file' unexpected"
			if s.Dialect == DialectKsh {
				s.Status = 3
				switch {
				case e.quote == ")":
					what = "`(' unmatched"
					at = s.lineBase + max(e.openedAt, 1)
				case e.quote != "":
					what = "`" + e.quote + "' unmatched"
				case e.opener == "for" || e.opener == "case" || e.opener == "select":
					what = "`" + e.opener + "' unmatched"
				case e.keyword != "":
					what = "`" + e.keyword + "' unmatched"
				default:
				}
			}
		} else if s.Dialect == DialectKsh {
			s.Status = 3
		}
		eval := ""
		if s.evaluating {
			eval = "eval: "
		}
		if s.TTY != nil {
			if s.ksh93 {
				eval = s.arg0() + ": " + eval
			}
			printf(f.err, "%ssyntax error: %s\n", eval, what)
			return
		}
		printf(f.err, "%s: %ssyntax error at line %d: %s\n", s.arg0(), eval, at, what)
	}
}

// bashSyntax reports e as bash does, with the line it is in.
func (s *Shell) bashSyntax(w io.Writer, src string, e *grammarError) {
	name := s.name()
	switch {
	case s.substituting:
		name += ": command substitution"
	case s.evaluating:
		name += ": eval"
	case s.cmdString && !s.interactive:
		name += ": -c"
	default:
	}
	prefix := func(line int) string {
		if s.interactive && !s.substituting {
			return name + ": "
		}
		if s.cmdString && !s.evaluating && !s.Bash.atLeast(4, 0) {
			line-- // which counted the lines of a string from 0
		}
		return name + ": line " + strconv.Itoa(s.lineBase+line) + ": "
	}
	last := strings.Count(strings.TrimSuffix(src, "\n"), "\n") + 2
	switch {
	case e.quote != "":
		printf(w, "%sunexpected EOF while looking for matching `%s'\n", prefix(max(e.at, 1)), e.quote)
		if s.Bash.atLeast(5, 3) {
			return
		}
		printf(w, "%ssyntax error: unexpected end of file\n", prefix(last))
	case e.token == "" && s.Bash.atLeast(5, 3) && e.opener != "":
		printf(w, "%ssyntax error: unexpected end of file from `%s' command on line %d\n", prefix(last), e.opener, s.lineBase+e.openedAt)
	case e.token == "":
		printf(w, "%ssyntax error: unexpected end of file\n", prefix(last))
	default:
		printf(w, "%ssyntax error near unexpected token `%s'\n", prefix(max(e.at, 1)), e.token)
		if s.interactive && !s.substituting {
			return
		}
		lines := strings.Split(src, "\n")
		printf(w, "%s`%s'\n", prefix(max(e.at, 1)), lines[min(max(e.at, 1), len(lines))-1])
	}
}

// describe makes what it can of an error that only the parser found.
func describe(src string, err error) *grammarError {
	var pos syntax.Pos
	if e, ok := errors.AsType[syntax.ParseError](err); ok {
		pos = e.Pos
	}
	if e, ok := errors.AsType[syntax.LangError](err); ok {
		pos = e.Pos
	}
	e := &grammarError{line: int(pos.Line()), at: int(pos.Line())}
	if !syntax.IsIncomplete(err) {
		off := int(pos.Offset())
		if strings.Contains(err.Error(), "must be followed by a word") {
			// The parser blames the redirection operator; the shells blame
			// the token after it, where the file name should be.
			off = skipRedirect(src, off)
		}
		e.token = token(src, off)
	}
	return e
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
