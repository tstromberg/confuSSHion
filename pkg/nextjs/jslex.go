package nextjs

import "strings"

type jsTokKind uint8

const (
	tokIdent jsTokKind = iota
	tokNumber
	tokString
	tokRegex
	tokPunct
)

type jsTok struct {
	start int
	end   int
	kind  jsTokKind
}

// jsSpan records a half-open byte range [start, end) that is non-code
// (string literal text, comment, or regex literal).
type jsSpan struct {
	start int
	end   int
}

type jsLexer struct {
	src      string
	toks     []jsTok
	nonCode  []jsSpan
	tplStack []int
	pos      int
}

// lexJS tokenizes JavaScript source into tokens while skipping comments,
// string literals, template literal text (still lexing ${...} expressions),
// and regular expression literals. It also returns sorted non-code byte spans.
func lexJS(src string) ([]jsTok, []jsSpan) {
	lx := &jsLexer{src: src}
	lx.run()
	return lx.toks, lx.nonCode
}

func (lx *jsLexer) run() {
	src := lx.src
	length := len(src)
	for lx.pos < length {
		ch := src[lx.pos]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
			lx.pos++
		case ch == '/' && lx.scanComment():
		case ch == '\'' || ch == '"':
			lx.scanQuoted()
		case ch == '`':
			lx.scanTemplateStart()
		case ch == '/' && regexAllowed(src, lx.toks):
			lx.scanRegexOrSlash()
		case isIdentStart(ch):
			lx.scanIdent()
		case ch >= '0' && ch <= '9':
			lx.scanNumber()
		case ch == '{':
			if len(lx.tplStack) > 0 {
				lx.tplStack[len(lx.tplStack)-1]++
			}
			lx.toks = append(lx.toks, jsTok{start: lx.pos, end: lx.pos + 1, kind: tokPunct})
			lx.pos++
		case ch == '}':
			lx.scanCloseBrace()
		default:
			start := lx.pos
			lx.pos = scanPunct(src, lx.pos)
			lx.toks = append(lx.toks, jsTok{start: start, end: lx.pos, kind: tokPunct})
		}
	}
}

func (lx *jsLexer) scanComment() bool {
	src := lx.src
	if lx.pos+1 >= len(src) {
		return false
	}
	start := lx.pos
	switch src[lx.pos+1] {
	case '/':
		lx.pos += 2
		for lx.pos < len(src) && src[lx.pos] != '\n' {
			lx.pos++
		}
		lx.nonCode = append(lx.nonCode, jsSpan{start: start, end: lx.pos})
		return true
	case '*':
		if end := strings.Index(src[lx.pos+2:], "*/"); end >= 0 {
			lx.pos = lx.pos + 2 + end + 2
		} else {
			lx.pos = len(src)
		}
		lx.nonCode = append(lx.nonCode, jsSpan{start: start, end: lx.pos})
		return true
	default:
		return false
	}
}

func (lx *jsLexer) scanQuoted() {
	start := lx.pos
	end := stringEnd(lx.src, lx.pos)
	if end < len(lx.src) {
		lx.pos = end + 1
	} else {
		lx.pos = len(lx.src)
	}
	lx.toks = append(lx.toks, jsTok{start: start, end: lx.pos, kind: tokString})
	lx.nonCode = append(lx.nonCode, jsSpan{start: start, end: lx.pos})
}

func (lx *jsLexer) scanTemplateStart() {
	start := lx.pos
	lx.pos++
	tokIdx := len(lx.toks)
	spanIdx := len(lx.nonCode)
	lx.scanTemplateText()
	if len(lx.toks) > tokIdx {
		lx.toks[tokIdx].start = start
	}
	if len(lx.nonCode) > spanIdx {
		lx.nonCode[spanIdx].start = start
	}
}

func (lx *jsLexer) scanTemplateText() {
	src := lx.src
	start := lx.pos
	for lx.pos < len(src) {
		ch := src[lx.pos]
		if ch == '\\' {
			lx.pos += 2
			continue
		}
		if ch == '`' {
			lx.toks = append(lx.toks, jsTok{start: start, end: lx.pos + 1, kind: tokString})
			lx.nonCode = append(lx.nonCode, jsSpan{start: start, end: lx.pos + 1})
			lx.pos++
			return
		}
		if ch == '$' && lx.pos+1 < len(src) && src[lx.pos+1] == '{' {
			lx.toks = append(lx.toks, jsTok{start: start, end: lx.pos, kind: tokString})
			lx.nonCode = append(lx.nonCode, jsSpan{start: start, end: lx.pos + 2})
			lx.tplStack = append(lx.tplStack, 0)
			lx.toks = append(lx.toks, jsTok{start: lx.pos, end: lx.pos + 2, kind: tokPunct})
			lx.pos += 2
			return
		}
		lx.pos++
	}
	lx.toks = append(lx.toks, jsTok{start: start, end: len(src), kind: tokString})
	lx.nonCode = append(lx.nonCode, jsSpan{start: start, end: len(src)})
}

func (lx *jsLexer) scanRegexOrSlash() {
	if end, ok := scanRegexLiteral(lx.src, lx.pos); ok {
		lx.toks = append(lx.toks, jsTok{start: lx.pos, end: end, kind: tokRegex})
		lx.nonCode = append(lx.nonCode, jsSpan{start: lx.pos, end: end})
		lx.pos = end
		return
	}
	lx.toks = append(lx.toks, jsTok{start: lx.pos, end: lx.pos + 1, kind: tokPunct})
	lx.pos++
}

func (lx *jsLexer) scanIdent() {
	start := lx.pos
	lx.pos++
	for lx.pos < len(lx.src) && isIdent(lx.src[lx.pos]) {
		lx.pos++
	}
	lx.toks = append(lx.toks, jsTok{start: start, end: lx.pos, kind: tokIdent})
}

func (lx *jsLexer) scanNumber() {
	start := lx.pos
	lx.pos++
	for lx.pos < len(lx.src) && (isIdent(lx.src[lx.pos]) || lx.src[lx.pos] == '.') {
		lx.pos++
	}
	lx.toks = append(lx.toks, jsTok{start: start, end: lx.pos, kind: tokNumber})
}

func (lx *jsLexer) scanCloseBrace() {
	if len(lx.tplStack) > 0 {
		if lx.tplStack[len(lx.tplStack)-1] == 0 {
			lx.tplStack = lx.tplStack[:len(lx.tplStack)-1]
			lx.toks = append(lx.toks, jsTok{start: lx.pos, end: lx.pos + 1, kind: tokPunct})
			lx.pos++
			lx.scanTemplateText()
			return
		}
		lx.tplStack[len(lx.tplStack)-1]--
	}
	lx.toks = append(lx.toks, jsTok{start: lx.pos, end: lx.pos + 1, kind: tokPunct})
	lx.pos++
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

func scanPunct(src string, p int) int {
	rest := src[p:]
	for _, op := range []string{"===", "!==", ">>>", "??=", "&&=", "||=", "**=", "<<=", ">>="} {
		if strings.HasPrefix(rest, op) {
			return p + len(op)
		}
	}
	for _, op := range []string{"==", "!=", "<=", ">=", "=>", "++", "--", "&&", "||", "??", "?.", "+=", "-=", "*=", "/=", "%=", "<<", ">>", "**"} {
		if strings.HasPrefix(rest, op) {
			return p + len(op)
		}
	}
	return p + 1
}

// regexAllowed reports whether a '/' following toks starts a regular
// expression literal rather than division.
func regexAllowed(src string, toks []jsTok) bool {
	if len(toks) == 0 {
		return true
	}
	prev := toks[len(toks)-1]
	switch prev.kind {
	case tokIdent:
		switch src[prev.start:prev.end] {
		case "return", "throw", "case", "in", "of", "instanceof",
			"typeof", "void", "delete", "new", "else", "do", "yield", "await":
			return true
		default:
			return false
		}
	case tokPunct:
		switch src[prev.start:prev.end] {
		case ")", "]", "++", "--":
			return false
		default:
			return true
		}
	default:
		return false
	}
}

// scanRegexLiteral scans a JS regex literal starting at p (where src[p] == '/').
// Returns the byte offset just past its flags, or (0, false) if unclosed or
// broken by a newline.
func scanRegexLiteral(src string, p int) (int, bool) {
	inClass := false
	for i := p + 1; i < len(src); i++ {
		c := src[i]
		if c == '\n' || c == '\r' {
			return 0, false
		}
		if c == '\\' {
			i++
			if i >= len(src) || src[i] == '\n' || src[i] == '\r' {
				return 0, false
			}
			continue
		}
		if inClass {
			if c == ']' {
				inClass = false
			}
			continue
		}
		switch c {
		case '[':
			inClass = true
		case '/':
			end := i + 1
			for end < len(src) && (src[end] >= 'a' && src[end] <= 'z' || src[end] >= 'A' && src[end] <= 'Z') {
				end++
			}
			return end, true
		default:
		}
	}
	return 0, false
}

// spanContains reports whether pos falls inside any sorted non-code span.
func spanContains(spans []jsSpan, pos int) bool {
	lo, hi := 0, len(spans)
	for lo < hi {
		mid := lo + (hi-lo)/2
		if spans[mid].end <= pos {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(spans) && spans[lo].start <= pos && pos < spans[lo].end
}
