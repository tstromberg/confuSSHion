package inferno

import (
	"errors"
	"strings"
)

// The parser follows the grammar of Inferno's sh (appl/cmd/sh/sh.y): words
// are joined by explicit or free carets, '=' and ':=' are tokens, and '"'
// and '`' are operators on a braced block, not quotes. As in sh.y, a && b
// and a || b become the commands "and {a} {b}" and "or {a} {b}", which only
// work once std is loaded.

// globMark precedes each unquoted *, ? and [ in a word, as sh.y's GLOB does,
// so that only those characters are expanded.
const globMark = '\x01'

type tokKind uint8

const (
	tEnd tokKind = iota
	tNewline
	tWord
	tOp // $ $# $" " `
	tCaret
	tLBrace
	tRBrace
	tLParen
	tRParen
	tSemi
	tAmp
	tAndAnd
	tOrOr
	tPipe
	tAssign
	tLocal
	tRedir
	tDup
)

type opKind uint8

const (
	opVar    opKind = iota // $x
	opCount                // $#x
	opJoin                 // $"x
	opSubst                // `{cmd}
	opSubst1               // "{cmd}
)

type token struct {
	word  string
	redir redirect
	kind  tokKind
	op    opKind
}

// errIncomplete reports input that ended inside a block, list, or quote,
// which an interactive shell continues on the next line.
var errIncomplete = errors.New("incomplete")

// parseError is a syntax error, worded as sh.y's yacc parser reports it.
type parseError string

func (e parseError) Error() string { return string(e) }

type lexer struct {
	src       string
	err       string // the last lexical error
	errPos    int    // where the lexer was then
	pos       int
	atEndWord bool
	wasDollar bool
}

func (l *lexer) getc() int {
	if l.pos >= len(l.src) {
		l.pos++
		return -1
	}
	c := l.src[l.pos]
	l.pos++
	return int(c)
}

func (l *lexer) ungetc() { l.pos-- }

// fail notes the lexical error msg, found at pos.
func (l *lexer) fail(msg string, pos int) error {
	l.err, l.errPos = msg, pos
	return parseError(msg)
}

func isWordByte(c int, dollar bool) bool {
	if c < 0 {
		return false
	}
	if dollar {
		return c == '*' || c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
	}
	return !strings.ContainsRune("\n \t\r|$'#<>;^(){}`&=\"", rune(c)) //nolint:gosec // a byte: getc's -1 is handled above
}

// next returns the next token, inserting the free carets sh.y allows
// between a word and an adjacent $, quote, or word.
func (l *lexer) next() (token, error) {
	dollar := l.wasDollar
	l.wasDollar = false
	for {
		ch := l.getc()
		endWord := false
		var tok token
		switch {
		case ch < 0:
			l.atEndWord = false
			return token{kind: tEnd}, nil
		case ch == '\n':
			tok.kind = tNewline
		case ch == ' ' || ch == '\t' || ch == '\r':
			l.atEndWord = false
			continue
		case ch == '#':
			for ch != '\n' && ch >= 0 {
				ch = l.getc()
			}
			l.ungetc()
			l.atEndWord = false
			continue
		case ch == ';':
			tok.kind = tSemi
		case ch == '&':
			tok.kind = tAmp
			if l.getc() == '&' {
				tok.kind = tAndAnd
			} else {
				l.ungetc()
			}
		case ch == '^':
			tok.kind = tCaret
		case ch == '{':
			tok.kind = tLBrace
		case ch == '}':
			tok.kind = tRBrace
		case ch == '(':
			tok.kind = tLParen
		case ch == ')':
			tok.kind = tRParen
		case ch == '=':
			tok.kind = tAssign
		case ch == '$', ch == '"', ch == '`', ch == '\'':
			if l.atEndWord {
				l.ungetc()
				l.atEndWord = false
				return token{kind: tCaret}, nil
			}
			if ch == '\'' {
				s, err := l.quoted()
				if err != nil {
					return tok, err
				}
				tok = token{kind: tWord, word: s}
				endWord = true
				break
			}
			tok.kind = tOp
			switch ch {
			case '"':
				tok.op = opSubst1
			case '`':
				tok.op = opSubst
			default:
				switch l.getc() {
				case '#':
					tok.op = opCount
				case '"':
					tok.op = opJoin
				default:
					l.ungetc()
					tok.op = opVar
				}
				l.wasDollar = true
			}
		case ch == '>' || ch == '<':
			var err error
			if tok, err = l.redirect(ch); err != nil {
				return tok, err
			}
		case ch == '|':
			tok.kind = tPipe
			switch l.getc() {
			case '[':
				if _, err := l.fdAssign(); err != nil {
					return tok, l.fail("syntax error in pipe redirection", l.pos)
				}
			case '|':
				tok.kind = tOrOr
			default:
				l.ungetc()
			}
		default:
			if ch == ':' {
				if l.getc() == '=' {
					tok.kind = tLocal
					break
				}
				l.ungetc()
			}
			if l.atEndWord {
				l.ungetc()
				l.atEndWord = false
				return token{kind: tCaret}, nil
			}
			tok = token{kind: tWord, word: l.word(ch, dollar)}
			endWord = true
		}
		l.atEndWord = endWord
		return tok, nil
	}
}

// word reads an unquoted word that starts with c, marking glob characters.
func (l *lexer) word(c int, dollar bool) string {
	var b strings.Builder
	for {
		switch c {
		case '*', '?', '[':
			b.WriteByte(globMark)
		case ':':
			if l.getc() == '=' {
				l.ungetc()
				l.ungetc()
				return b.String()
			}
			l.ungetc()
		default:
		}
		b.WriteByte(byte(c)) //nolint:gosec // a byte: getc's -1 ends the word above
		if c = l.getc(); !isWordByte(c, dollar) {
			l.ungetc()
			return b.String()
		}
	}
}

// quoted reads a quoted word after its opening quote, where two quotes
// stand for one.
func (l *lexer) quoted() (string, error) {
	var b strings.Builder
	start := l.pos
	for {
		c := l.getc()
		if c < 0 {
			_ = l.fail("unterminated string literal", start) //nolint:errcheck // an interactive shell may yet continue it
			return "", errIncomplete
		}
		if c != '\'' {
			b.WriteByte(byte(c)) //nolint:gosec // a byte: getc's -1 is handled above
			continue
		}
		if l.getc() != '\'' {
			l.ungetc()
			return b.String(), nil
		}
		b.WriteByte('\'')
	}
}

// redirect reads a redirection operator that starts with c.
func (l *lexer) redirect(c int) (token, error) {
	r := redirect{mode: "<", fd: 0}
	nc := l.getc()
	switch {
	case nc == '>' && c == '>':
		r.mode, r.fd = ">>", 1
		nc = l.getc()
	case nc == '>':
		r.mode = "<>"
		nc = l.getc()
	case c == '>':
		r.mode, r.fd = ">", 1
	default:
	}
	tok := token{kind: tRedir}
	if nc != '[' {
		l.ungetc()
		tok.redir = r
		return tok, nil
	}
	fds, err := l.fdAssign()
	if err != nil {
		return tok, l.fail("syntax error in redirection", l.pos)
	}
	r.fd = fds[0]
	if len(fds) > 1 {
		tok.kind = tDup
		r.dup = fds[1]
	}
	tok.redir = r
	return tok, nil
}

// fdAssign reads [n] or [n=m] after its opening bracket; m may be empty to
// close n, given as -1.
func (l *lexer) fdAssign() ([]int, error) {
	num := func() (int, bool) {
		n, ok := 0, false
		for c := l.getc(); c >= '0' && c <= '9'; c = l.getc() {
			n, ok = min(n*10+c-'0', 1<<16), true
		}
		l.ungetc()
		return n, ok
	}
	a, ok := num()
	if !ok {
		return nil, errIncomplete
	}
	switch l.getc() {
	case ']':
		return []int{a}, nil
	case '=':
		b, ok := num()
		if !ok {
			b = -1
		}
		if l.getc() != ']' {
			return nil, errIncomplete
		}
		return []int{a, b}, nil
	default:
		return nil, errIncomplete
	}
}

type wordKind uint8

const (
	wLit wordKind = iota
	wList
	wBlock
	wConcat
	wOp
)

// word is a word of a command: a literal, (list), {block}, a^b, or an
// operator applied to a word.
type word struct {
	lit  string
	kids []*word // list elements; concat operands; an operator's operand
	body []*stmt // block
	kind wordKind
	op   opKind
}

// redirect is a redirection: mode is <, >, >>, or <>; dup is set for >[a=b].
type redirect struct {
	target *word
	mode   string
	fd     int
	dup    int
}

// command is an assignment, or a simple command's words and redirections.
type command struct {
	assign *assignment
	words  []*word
	redirs []redirect
}

type assignment struct {
	name  *word
	next  *assignment // a=b=c
	value []*word
	local bool
}

// stmt is a pipeline, run in the background if bg is set.
type stmt struct {
	pipe []*command
	bg   bool
}

type parser struct {
	lex lexer
	tok token
}

// parse parses src as a block body: newlines separate commands.
func parse(src string) ([]*stmt, error) {
	return newParser(src).parse()
}

func newParser(src string) *parser {
	return &parser{lex: lexer{src: strings.ReplaceAll(src, string(globMark), "")}}
}

// diagnose returns what sh reports after parse has failed, and the line.
// sh.y recovers from an error by reading tokens up to the end of the line,
// and a lexical error it meets there replaces the first.
func (p *parser) diagnose() (msg string, line int) {
	if p.lex.err == "" {
		_ = p.lex.fail("syntax error", p.lex.pos) //nolint:errcheck // noted in p.lex
	}
	for p.tok.kind != tNewline && p.tok.kind != tEnd {
		_ = p.advance() //nolint:errcheck // noted in p.lex
	}
	return p.lex.err, 1 + strings.Count(p.lex.src[:min(p.lex.errPos, len(p.lex.src))], "\n")
}

// parseArg parses text, the argument of sh -c, which sh puts in braces; a
// comment at its end hides the closing one. It returns what sh reports if
// that fails.
func parseArg(text string) (body []*stmt, msg string) {
	p := newParser("{" + text + "}")
	body, err := p.parse()
	if err != nil {
		msg, _ = p.diagnose()
		return nil, msg
	}
	if len(body) == 1 && !body[0].bg && len(body[0].pipe) == 1 {
		if c := body[0].pipe[0]; c.assign == nil && len(c.redirs) == 0 && len(c.words) == 1 && c.words[0].kind == wBlock {
			return c.words[0].body, ""
		}
	}
	return body, ""
}

func (p *parser) parse() ([]*stmt, error) {
	if err := p.advance(); err != nil {
		return nil, err
	}
	body, err := p.body(false)
	if err != nil {
		return nil, err
	}
	if p.tok.kind != tEnd {
		return nil, parseError("syntax error")
	}
	return body, nil
}

func (p *parser) advance() error {
	t, err := p.lex.next()
	p.tok = t
	return err
}

func (p *parser) skipNewlines() error {
	for p.tok.kind == tNewline {
		if err := p.advance(); err != nil {
			return err
		}
	}
	return nil
}

// body parses commands up to a closing brace (if inBlock) or the end.
func (p *parser) body(inBlock bool) ([]*stmt, error) {
	var out []*stmt
	for {
		if err := p.skipNewlines(); err != nil {
			return nil, err
		}
		switch p.tok.kind {
		case tEnd:
			if inBlock {
				return nil, errIncomplete
			}
			return out, nil
		case tRBrace:
			if inBlock {
				return out, nil
			}
			return nil, parseError("syntax error")
		default:
		}
		pipe, err := p.orList()
		if err != nil {
			return nil, err
		}
		st := &stmt{pipe: pipe}
		switch p.tok.kind {
		case tAmp:
			st.bg = true
			fallthrough
		case tSemi, tNewline:
			if err := p.advance(); err != nil {
				return nil, err
			}
		case tEnd, tRBrace:
		default:
			return nil, parseError("syntax error")
		}
		if len(pipe) > 0 {
			out = append(out, st)
		}
	}
}

// orList parses a || b, which sh.y turns into or {a} {b}.
func (p *parser) orList() ([]*command, error) {
	left, err := p.andList()
	if err != nil {
		return nil, err
	}
	for p.tok.kind == tOrOr {
		if err := p.advance(); err != nil {
			return nil, err
		}
		right, err := p.andList()
		if err != nil {
			return nil, err
		}
		left = []*command{{words: []*word{{kind: wLit, lit: "or"}, blockOf(left), blockOf(right)}}}
	}
	return left, nil
}

func (p *parser) andList() ([]*command, error) {
	left, err := p.pipeline()
	if err != nil {
		return nil, err
	}
	for p.tok.kind == tAndAnd {
		if err := p.advance(); err != nil {
			return nil, err
		}
		right, err := p.pipeline()
		if err != nil {
			return nil, err
		}
		left = []*command{{words: []*word{{kind: wLit, lit: "and"}, blockOf(left), blockOf(right)}}}
	}
	return left, nil
}

func blockOf(pipe []*command) *word {
	if len(pipe) == 0 {
		return &word{kind: wBlock}
	}
	return &word{kind: wBlock, body: []*stmt{{pipe: pipe}}}
}

func (p *parser) startsCommand() bool {
	switch p.tok.kind {
	case tWord, tOp, tLBrace, tLParen, tRedir, tDup:
		return true
	default:
		return false
	}
}

func (p *parser) pipeline() ([]*command, error) {
	var out []*command
	if p.startsCommand() {
		c, err := p.command()
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	for p.tok.kind == tPipe {
		if err := p.advance(); err != nil {
			return nil, err
		}
		if err := p.skipNewlines(); err != nil {
			return nil, err
		}
		if p.tok.kind == tEnd {
			return nil, errIncomplete
		}
		if !p.startsCommand() {
			return nil, parseError("syntax error")
		}
		c, err := p.command()
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (p *parser) command() (*command, error) {
	c := &command{}
	for {
		switch p.tok.kind {
		case tRedir:
			r := p.tok.redir
			if err := p.advance(); err != nil {
				return nil, err
			}
			if !p.startsWord() {
				return nil, parseError("syntax error")
			}
			w, err := p.word()
			if err != nil {
				return nil, err
			}
			r.target = w
			c.redirs = append(c.redirs, r)
		case tDup:
			c.redirs = append(c.redirs, p.tok.redir)
			if err := p.advance(); err != nil {
				return nil, err
			}
		case tWord, tOp, tLBrace, tLParen:
			w, err := p.word()
			if err != nil {
				return nil, err
			}
			if len(c.words) == 0 && len(c.redirs) == 0 && (p.tok.kind == tAssign || p.tok.kind == tLocal) {
				a, err := p.assignment(w)
				if err != nil {
					return nil, err
				}
				c.assign = a
				return c, nil
			}
			c.words = append(c.words, w)
		case tAssign, tLocal:
			return nil, parseError("syntax error")
		default:
			return c, nil
		}
	}
}

// assignment parses the rest of name = value or name := value.
func (p *parser) assignment(name *word) (*assignment, error) {
	a := &assignment{name: name, local: p.tok.kind == tLocal}
	if err := p.advance(); err != nil {
		return nil, err
	}
	for p.startsWord() || p.tok.kind == tRedir || p.tok.kind == tDup {
		if p.tok.kind == tRedir || p.tok.kind == tDup {
			return nil, parseError("syntax error")
		}
		w, err := p.word()
		if err != nil {
			return nil, err
		}
		if len(a.value) == 0 && (p.tok.kind == tAssign || p.tok.kind == tLocal) {
			next, err := p.assignment(w)
			if err != nil {
				return nil, err
			}
			a.next = next
			return a, nil
		}
		a.value = append(a.value, w)
	}
	return a, nil
}

func (p *parser) startsWord() bool {
	switch p.tok.kind {
	case tWord, tOp, tLBrace, tLParen:
		return true
	default:
		return false
	}
}

func (p *parser) unexpected() error {
	if p.tok.kind == tEnd {
		return errIncomplete
	}
	return parseError("syntax error")
}

func (p *parser) word() (*word, error) {
	w, err := p.comword()
	if err != nil {
		return nil, err
	}
	for p.tok.kind == tCaret {
		if err := p.advance(); err != nil {
			return nil, err
		}
		if err := p.skipNewlines(); err != nil {
			return nil, err
		}
		r, err := p.comword()
		if err != nil {
			return nil, err
		}
		w = &word{kind: wConcat, kids: []*word{w, r}}
	}
	return w, nil
}

func (p *parser) comword() (*word, error) {
	t := p.tok
	switch t.kind {
	case tWord:
		if err := p.advance(); err != nil {
			return nil, err
		}
		return &word{kind: wLit, lit: t.word}, nil
	case tOp:
		if err := p.advance(); err != nil {
			return nil, err
		}
		if !p.startsWord() {
			return nil, parseError("syntax error")
		}
		operand, err := p.comword()
		if err != nil {
			return nil, err
		}
		return &word{kind: wOp, op: t.op, kids: []*word{operand}}, nil
	case tLParen:
		if err := p.advance(); err != nil {
			return nil, err
		}
		w := &word{kind: wList}
		for {
			if err := p.skipNewlines(); err != nil {
				return nil, err
			}
			if p.tok.kind == tRParen {
				return w, p.advance()
			}
			if !p.startsWord() {
				return nil, p.unexpected()
			}
			k, err := p.word()
			if err != nil {
				return nil, err
			}
			w.kids = append(w.kids, k)
		}
	case tLBrace:
		if err := p.advance(); err != nil {
			return nil, err
		}
		body, err := p.body(true)
		if err != nil {
			return nil, err
		}
		if err := p.advance(); err != nil { // the closing brace
			return nil, err
		}
		return &word{kind: wBlock, body: body}, nil
	default:
		return nil, p.unexpected()
	}
}

// The canonical text of a block, as sh.y's cmd2string prints it: a block
// passed as an argument, or kept in a variable, is that text.

func blockText(body []*stmt) string {
	var b strings.Builder
	b.WriteByte('{')
	for i, st := range body {
		if i > 0 {
			b.WriteByte(';')
		}
		for j, c := range st.pipe {
			if j > 0 {
				b.WriteByte('|')
			}
			writeCommand(&b, c)
		}
		if st.bg {
			b.WriteByte('&')
		}
	}
	b.WriteByte('}')
	return b.String()
}

func writeCommand(b *strings.Builder, c *command) {
	if a := c.assign; a != nil {
		for ; a != nil; a = a.next {
			writeWord(b, a.name)
			if a.local {
				b.WriteString(":=")
			} else {
				b.WriteByte('=')
			}
			for i, w := range a.value {
				if i > 0 {
					b.WriteByte(' ')
				}
				writeWord(b, w)
			}
		}
		return
	}
	for i, w := range c.words {
		if i > 0 {
			b.WriteByte(' ')
		}
		writeWord(b, w)
	}
	for _, r := range c.redirs {
		b.WriteByte(' ')
		b.WriteString(r.mode)
		if r.target == nil {
			b.WriteString("[" + itoa(r.fd) + "=" + itoa(r.dup) + "]")
			continue
		}
		writeWord(b, r.target)
	}
}

func writeWord(b *strings.Builder, w *word) {
	switch w.kind {
	case wLit:
		b.WriteString(quote(strings.ReplaceAll(w.lit, string(globMark), "")))
	case wList:
		b.WriteByte('(')
		for i, k := range w.kids {
			if i > 0 {
				b.WriteByte(' ')
			}
			writeWord(b, k)
		}
		b.WriteByte(')')
	case wBlock:
		b.WriteString(blockText(w.body))
	case wConcat:
		writeWord(b, w.kids[0])
		b.WriteByte('^')
		writeWord(b, w.kids[1])
	case wOp:
		b.WriteString([...]string{"$", "$#", `$"`, "`", `"`}[w.op])
		writeWord(b, w.kids[0])
	default:
	}
}

// quote quotes s as sh's quote does, when it holds characters the lexer
// would not read back as one word.
func quote(s string) string {
	if s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x80 && !isWordByte(int(r), false) }) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}
