package pgsql

import (
	"strings"
	"unicode"
)

// Token kinds.
const (
	tokWord   = 'w' // keyword or identifier, lower-cased
	tokIdent  = 'i' // "quoted identifier", as written
	tokString = 's' // string literal, unescaped
	tokNumber = 'n'
	tokPunct  = 'p'
)

type token struct {
	text string
	pos  int // 1-based character position in the statement, for error positions
	kind byte
}

// splitStatements splits a query string on semicolons outside quotes,
// dollar quotes, and comments, dropping empty statements.
func splitStatements(q string) []string {
	var out []string
	start := 0
	for i := 0; i < len(q); {
		switch c := q[i]; {
		case c == '\'' || c == '"':
			i = skipQuoted(q, i, c)
		case c == '$':
			i = skipDollar(q, i)
		case c == '-' && strings.HasPrefix(q[i:], "--"):
			for i < len(q) && q[i] != '\n' {
				i++
			}
		case c == '/' && strings.HasPrefix(q[i:], "/*"):
			if end := strings.Index(q[i+2:], "*/"); end >= 0 {
				i += end + 4
			} else {
				i = len(q)
			}
		case c == ';':
			if s := strings.TrimSpace(q[start:i]); s != "" {
				out = append(out, s)
			}
			i++
			start = i
		default:
			i++
		}
	}
	if s := strings.TrimSpace(q[start:]); s != "" {
		out = append(out, s)
	}
	return out
}

// skipQuoted returns the index just past the quoted text starting at q[i],
// where a doubled quote stands for itself.
func skipQuoted(q string, i int, quote byte) int {
	for i++; i < len(q); i++ {
		if q[i] == quote {
			if i+1 < len(q) && q[i+1] == quote {
				i++
				continue
			}
			return i + 1
		}
	}
	return len(q)
}

// dollarTag returns the $tag$ starting at q[i], or "".
func dollarTag(q string, i int) string {
	j := i + 1
	for j < len(q) && (q[j] == '_' || unicode.IsLetter(rune(q[j])) || (j > i+1 && unicode.IsDigit(rune(q[j])))) {
		j++
	}
	if j < len(q) && q[j] == '$' {
		return q[i : j+1]
	}
	return ""
}

// skipDollar returns the index past a dollar-quoted string at q[i], or past
// the $ if it starts none (as in a $1 parameter).
func skipDollar(q string, i int) int {
	tag := dollarTag(q, i)
	if tag == "" {
		return i + 1
	}
	if end := strings.Index(q[i+len(tag):], tag); end >= 0 {
		return i + len(tag) + end + len(tag)
	}
	return len(q)
}

// lex tokenizes one statement.
func lex(s string) []token {
	var toks []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case strings.HasPrefix(s[i:], "--"):
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case strings.HasPrefix(s[i:], "/*"):
			if end := strings.Index(s[i+2:], "*/"); end >= 0 {
				i += end + 4
			} else {
				i = len(s)
			}
		case c == '\'':
			end := skipQuoted(s, i, '\'')
			toks = append(toks, token{kind: tokString, text: unquote(s[i:end], '\''), pos: i + 1})
			i = end
		case (c == 'e' || c == 'E') && i+1 < len(s) && s[i+1] == '\'':
			end := skipEscaped(s, i+1)
			toks = append(toks, token{kind: tokString, text: unescapeE(s[i+2 : max(end-1, i+2)]), pos: i + 1})
			i = end
		case c == '"':
			end := skipQuoted(s, i, '"')
			toks = append(toks, token{kind: tokIdent, text: unquote(s[i:end], '"'), pos: i + 1})
			i = end
		case c == '$' && dollarTag(s, i) != "":
			tag := dollarTag(s, i)
			end := skipDollar(s, i)
			body := s[i+len(tag) : max(end-len(tag), i+len(tag))]
			toks = append(toks, token{kind: tokString, text: body, pos: i + 1})
			i = end
		case c == '_' || unicode.IsLetter(rune(c)):
			j := i
			for j < len(s) && (s[j] == '_' || s[j] == '$' || unicode.IsLetter(rune(s[j])) || unicode.IsDigit(rune(s[j]))) {
				j++
			}
			toks = append(toks, token{kind: tokWord, text: strings.ToLower(s[i:j]), pos: i + 1})
			i = j
		case unicode.IsDigit(rune(c)) || (c == '.' && i+1 < len(s) && unicode.IsDigit(rune(s[i+1]))):
			j := i
			for j < len(s) && (unicode.IsDigit(rune(s[j])) || s[j] == '.') {
				j++
			}
			toks = append(toks, token{kind: tokNumber, text: s[i:j], pos: i + 1})
			i = j
		default:
			n := 1
			if strings.HasPrefix(s[i:], "!~*") {
				n = 3
			} else {
				for _, op := range []string{"::", "||", "<=", ">=", "<>", "!=", "!~", "~*"} {
					if strings.HasPrefix(s[i:], op) {
						n = 2
						break
					}
				}
			}
			toks = append(toks, token{kind: tokPunct, text: s[i : i+n], pos: i + 1})
			i += n
		}
	}
	return toks
}

// matching returns the index of the parenthesis closing the one at
// toks[k], or len(toks) if it is not closed.
func matching(toks []token, k int) int {
	depth := 0
	for ; k < len(toks); k++ {
		switch toks[k].text {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				return k
			}
		default:
		}
	}
	return k
}

// unquote strips the quotes around s and undoubles inner ones.
func unquote(s string, quote byte) string {
	q := string(quote)
	s = strings.TrimPrefix(s, q)
	s = strings.TrimSuffix(s, q)
	return strings.ReplaceAll(s, q+q, q)
}

// skipEscaped returns the index past an E'...' string whose quote is at
// s[i], where backslash escapes the next character.
func skipEscaped(s string, i int) int {
	for i++; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == '\'' && i+1 < len(s) && s[i+1] == '\'':
			i++
		case s[i] == '\'':
			return i + 1
		default:
		}
	}
	return len(s)
}

// unescapeE decodes the body of an E'...' string.
func unescapeE(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' && i+1 < len(s) && s[i+1] == '\'' {
			b.WriteByte('\'')
			i++
			continue
		}
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'x':
			v, n := 0, 0
			for n < 2 && i+1 < len(s) && strings.IndexByte("0123456789abcdefABCDEF", s[i+1]) >= 0 {
				i++
				v = v*16 + hexVal(s[i])
				n++
			}
			b.WriteByte(byte(v))
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	default:
		return int(c-'A') + 10
	}
}
