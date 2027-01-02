package shell

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// parseChecked parses src. If it has a syntax error, that comes back along
// with what comes before the command line it is in.
func (s *Shell) parseChecked(src string) (file *syntax.File, bad *grammarError, err error) {
	var done int
	if s.almquist() || s.ksh93 {
		if bad, done = s.check(src); bad == nil {
			file, err = s.parse(edited(src, s.edits))
			return file, nil, err
		}
	} else {
		file, err = s.parse(src)
		if err == nil {
			return file, nil, nil
		}
		if bad, done = s.check(src); bad == nil {
			return nil, nil, err
		}
	}
	file, err = s.parse(src[:done])
	if err != nil {
		return nil, bad, err
	}
	return file, bad, nil
}

// edited returns src with edits made to it.
func edited(src string, edits []edit) string {
	edits = slices.Clone(edits)
	slices.SortStableFunc(edits, func(a, b edit) int { return b.at - a.at })
	for i := 0; i < len(edits); i++ {
		e := edits[i]
		for ; i+1 < len(edits) && edits[i+1].at == e.at; i++ { // in order
			e.add += edits[i+1].add
		}
		src = src[:e.at] + e.add + src[e.at+e.cut:]
	}
	return src
}

// parse parses src as a script for s. Like bash, it reads a "((" that does not
// form an arithmetic command, as in "((X=f; [ -f $X ]) || ((curl ...)))", as
// two subshells.
func (s *Shell) parse(src string) (*syntax.File, error) {
	variant := syntax.LangBash
	if s.plainAsh() {
		variant = syntax.LangPOSIX
	}
	read := func(src string) (*syntax.File, error) {
		return syntax.NewParser(syntax.Variant(variant)).Parse(strings.NewReader(src), "")
	}
	f, first := read(src)
	err := first
	for range 64 {
		if err == nil {
			if s.Dialect == DialectBash && !compoundBodies(f) {
				if bad, _ := s.check(src); bad != nil {
					return nil, errors.New("syntax error")
				}
			}
			s.text = src
			return f, nil
		}
		if fixed, ok := s.plainWords(src, err); ok {
			src = fixed
			f, err = read(src)
			continue
		}
		if i, j, inner := badBackquotes(src, err); i >= 0 && !s.almquist() && s.Dialect != DialectKsh {
			src = src[:i] + "${" + badSubst + "-" + hex.EncodeToString([]byte("`"+inner+"`")) + "}" + src[j:]
			f, err = read(src)
			continue
		}
		if start, end := s.badArithCommand(src, err); start >= 0 {
			src = src[:start] + badArith + hex.EncodeToString([]byte(src[start:end])) + src[end:]
			f, err = read(src)
			continue
		}
		switch i, j := nestedSubshell(src, err), badExpansion(src, err); {
		case j >= 0:
			// Expansions are checked when they are made, if ever.
			end := expansionEnd(src, j)
			if expr, ok := strings.CutPrefix(src[j:end], "$(("); ok {
				src = src[:j+3] + badArith + hex.EncodeToString([]byte(strings.TrimSuffix(expr, "))"))) + src[end-2:]
			} else {
				src = src[:j] + "${" + badSubst + "-" + hex.EncodeToString([]byte(src[j:end])) + "}" + src[end:]
			}
		case i >= 0:
			src = src[:i+1] + " " + src[i+1:]
		case variant == syntax.LangPOSIX:
			variant = syntax.LangBash
		default:
			return nil, first
		}
		f, err = read(src)
	}
	return nil, first
}

// badArith starts the name of a variable that stands for an expression that
// does not parse, which follows in hexadecimal.
const badArith = "__bad_arithmetic__"

// badArithCommand returns where the expression in (( )) that err is about
// starts and ends, or -1. Between semicolons, a for loop has three.
func (s *Shell) badArithCommand(src string, err error) (start, end int) {
	e, ok := errors.AsType[syntax.ParseError](err)
	if !ok || !s.syntaxFeatures().brackets {
		return -1, 0
	}
	at := min(int(e.Pos.Offset())+2, len(src))
	i := strings.LastIndex(src[:at], "((")
	if i < 0 || i > 0 && src[i-1] == '$' {
		return -1, 0
	}
	c := &checker{src: src, off: i - 1, line: 1}
	if !c.arithmetic() || c.off < at-2 {
		return -1, 0
	}
	start, end = i+2, c.off-2
	if strings.HasSuffix(strings.TrimRight(src[:i], " \t"), "for") {
		at = min(max(at-2, start), end)
		start += strings.LastIndexByte(src[start:at], ';') + 1
		if j := strings.IndexByte(src[at:end], ';'); j >= 0 {
			end = at + j
		}
	}
	if strings.Contains(src[start:end], badArith) {
		return -1, 0
	}
	return start, end
}

// compoundBodies reports whether every function in f has a compound command
// for a body, as bash wants it.
func compoundBodies(f *syntax.File) bool {
	good := true
	syntax.Walk(f, func(n syntax.Node) bool {
		if fn, ok := n.(*syntax.FuncDecl); ok && fn.Body != nil {
			switch fn.Body.Cmd.(type) {
			case *syntax.CallExpr, *syntax.DeclClause, *syntax.LetClause, *syntax.TimeClause:
				good = false
			default:
			}
		}
		return good
	})
	return good
}

// badSubst is a variable that stands for an expansion the shell cannot make.
const badSubst = "__bad_substitution__"

// badExpansion returns the offset of the ${ }, or arithmetic in $(( )), that
// err is about, or -1.
func badExpansion(src string, err error) int {
	var pos syntax.Pos
	if e, ok := errors.AsType[syntax.LangError](err); ok {
		pos = e.Pos
	} else if e, ok := errors.AsType[syntax.ParseError](err); ok && !e.Incomplete {
		pos = e.Pos
	} else {
		return -1
	}
	off := min(int(pos.Offset())+3, len(src))
	i := strings.LastIndex(src[:off], "${")
	if j := strings.LastIndex(src[:off], "$(("); j > i {
		i = j
	}
	if i < 0 || i > 0 && src[i-1] == '\\' || strings.HasPrefix(src[i:], "${"+badSubst) || strings.HasPrefix(src[i:], "$(("+badArith) {
		return -1
	}
	if end := expansionEnd(src, i); end < 0 || end < off-3 {
		return -1
	}
	return i
}

// expansionEnd returns the offset after the ${ } or $(( )) at offset i, or -1.
func expansionEnd(src string, i int) int {
	c := &checker{src: src, off: i + 2, line: 1}
	if src[i+1] == '(' {
		c.off = i
		if !c.arithmetic() {
			return -1
		}
		return c.off
	}
	c.braces()
	if c.err != nil {
		return -1
	}
	return c.off
}

// badBackquotes returns where the command in backquotes that err is about
// starts and ends, if it is about one, and the command.
func badBackquotes(src string, err error) (start, end int, inner string) {
	e, ok := errors.AsType[syntax.ParseError](err)
	if !ok {
		return -1, 0, ""
	}
	at := int(e.Pos.Offset())
	single := false
	start = -1
	var b strings.Builder
	for i := 0; i < len(src); i++ {
		switch c := src[i]; {
		case single:
			single = c != '\''
		case c == '\\' && i+1 < len(src):
			i++
			if start >= 0 {
				if strings.IndexByte("$`\\", src[i]) < 0 {
					b.WriteByte('\\')
				}
				b.WriteByte(src[i])
			}
			continue
		case c == '\'' && start < 0 && strings.Count(src[:i], `"`)%2 == 0:
			single = true
		case c == '`' && start < 0:
			start = i
			b.Reset()
			continue
		case c == '`':
			if at >= start && at <= i {
				return start, i + 1, b.String()
			}
			start = -1
		default:
		}
		if start >= 0 {
			b.WriteByte(src[i])
		}
	}
	return -1, 0, ""
}

// plainWords undoes the special meaning of what err complains of that only
// bash and its like know: [[, function and select are commands like any other,
// and &> is & and >.
func (s *Shell) plainWords(src string, err error) (string, bool) {
	if e, ok := errors.AsType[syntax.ParseError](err); ok {
		return s.plainDeclaration(src, e)
	}
	e, ok := errors.AsType[syntax.LangError](err)
	if !ok {
		return "", false
	}
	off := int(e.Pos.Offset())
	rest := src[min(off, len(src)):]
	for _, word := range []string{"[[", "function", "select", "coproc", "time", "let", "declare", "typeset"} {
		if strings.HasPrefix(rest, word) {
			return src[:off] + `\` + rest, true
		}
	}
	if strings.HasPrefix(rest, "&>") {
		return src[:off+1] + " " + rest[1:], true
	}
	return "", false
}

var (
	blankKey  = regexp.MustCompile("(^|[\\s;&|(])([A-Za-z_]\\w*\\[)([^\\]\"'$`\\n]*\\s[^\\]\"'$`\\n]*)(\\]\\+?=)")
	declaring = regexp.MustCompile(`(^|[\s;&|({])(let|export|readonly|declare|typeset|local)\b`)
	loneBang  = regexp.MustCompile(`(^|[\s;&|({])![ \t]*(;|\n|$)`)
)

// plainDeclaration mends what the parser takes for errors and bash does not:
// keys with blanks, as in m[a b]=c, a ! on its own, and arguments to let,
// export and the like that only those commands object to.
func (s *Shell) plainDeclaration(src string, e syntax.ParseError) (string, bool) {
	at := min(int(e.Pos.Offset())+1, len(src))
	if s.Dialect == DialectBash || s.Dialect == DialectKsh {
		if m := blankKey.FindStringSubmatchIndex(src); m != nil {
			return src[:m[6]] + `"` + src[m[6]:m[7]] + `"` + src[m[7]:], true
		}
	}
	if m := loneBang.FindStringSubmatchIndex(src); m != nil && !s.almquist() {
		return src[:m[3]] + "! :" + src[m[4]:], true
	}
	last := strings.LastIndexByte(src[:at], '\n') + 1
	word := -1
	for _, m := range declaring.FindAllStringSubmatchIndex(src[last:], -1) {
		if last+m[4] <= at {
			word = last + m[4]
		}
	}
	if word < 0 {
		return "", false
	}
	return src[:word] + `\` + src[word:], true
}

// badExpansionError returns the error for text, a ${ } or $(( )) that the
// shell cannot make sense of.
func (s *Shell) badExpansionError(text string) error {
	fail := func(format string, args ...any) error { return &fatalError{fmt.Errorf(format, args...), false} }
	switch {
	case s.Dialect == DialectBash:
		return fail("%s: bad substitution", text)
	case s.Dialect == DialectBusyBox:
		return fail("syntax error: bad substitution")
	case s.netbsd:
		return fail("%d: Syntax error: Bad substitution", max(s.lineno, 1))
	case s.Dialect == DialectAsh:
		// It gives up at the first character that makes no sense after a name.
		at := 2 + len(text[2:]) - len(strings.TrimLeft(text[2:], nameChars))
		if at == 2 {
			at = min(3, len(text)-1)
		}
		if text[at] == ':' {
			at++
		}
		rest := ""
		if at = min(at+1, len(text)-1); text[at] != '}' {
			rest = "..."
		}
		return fail("%s%s}: Bad substitution", text[:at], rest)
	case s.almquist():
		return fail("Bad substitution")
	default:
		return fail("%s: bad substitution", text)
	}
}

// nestedSubshell returns the offset of the "((" a parse error falls in or
// after, if it opens a command and not a $(( )) expansion, or -1.
func nestedSubshell(src string, err error) int {
	end := len(src)
	if e, ok := errors.AsType[syntax.ParseError](err); ok && !e.Incomplete {
		end = min(int(e.Pos.Offset())+2, len(src))
	}
	for i := strings.LastIndex(src[:end], "(("); i >= 0; i = strings.LastIndex(src[:i], "((") {
		if i == 0 || src[i-1] != '$' {
			return i
		}
	}
	return -1
}
