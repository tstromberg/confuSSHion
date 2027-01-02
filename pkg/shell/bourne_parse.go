package shell

import (
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// The grammar here is that of the Bourne shell itself, in the two forms the
// personas run: the Seventh Edition's, as 4.3BSD shipped it, and System V
// Release 4's. It follows their cmd.c and word.c step by step, because where
// those part from later shells is what tells them apart: ^ is a pipe, $( is
// not a substitution, reading stops at the first bad token, and a line runs
// before the next one is looked at.
//
// The words of the resulting syntax tree hold text still to be expanded, in
// which a backslash quotes the character after it. See bourneMacro.

// Tokens other than words, which are tokWord, and the operators that are one
// character or that character doubled.
const (
	tokWord = -1 - iota
	tokEOF
	tokCase
	tokDo
	tokDone
	tokElif
	tokElse
	tokEsac
	tokFi
	tokFor
	tokIf
	tokIn
	tokThen
	tokUntil
	tokWhile
	tokOpen  // {
	tokClose // }
)

// doubled marks an operator written twice, such as ;;.
const doubled = 0x100

var bourneReserved = map[string]int{
	"case": tokCase, "do": tokDo, "done": tokDone, "elif": tokElif, "else": tokElse, "esac": tokEsac, "fi": tokFi,
	"for": tokFor, "if": tokIf, "in": tokIn, "then": tokThen, "until": tokUntil, "while": tokWhile, "{": tokOpen, "}": tokClose,
}

// maxBourneNesting bounds how deeply commands nest, and how many commands one
// pipeline or && list joins, as running them nests in turn.
const maxBourneNesting = 2000

// bourneSyntaxError is a token the grammar does not allow.
type bourneSyntaxError struct {
	token string
	line  int
	eof   bool // the input ended too soon
}

func (e *bourneSyntaxError) Error() string { return "syntax error: `" + e.token + "' unexpected" }

type bourneParser struct {
	err      *bourneSyntaxError
	src      string
	word     string
	docs     []*syntax.Redirect // here-documents that start at the next newline
	fd       int                // the digit before a redirection, or 0
	off      int
	line     int
	nesting  int
	tok      int // the current token
	pos      syntax.Pos
	end      syntax.Pos
	prompted bool // input is typed at a prompt, where the Seventh Edition knows no comments
	strip    bool // the here-document is <<-
	reserved bool // the next word may be a reserved one
	assign   bool // the word has the form of an assignment
	again    bool // the next character has been read before, so its line is counted
	keywords bool // set -k: assignments count wherever they stand
	open     bool // the input ended within a quote or here-document
	svr4     bool
}

func (s *Shell) newBourneParser(src string, prompted bool) *bourneParser {
	return &bourneParser{
		src: strings.ReplaceAll(src, "\x00", ""), line: 1, svr4: s.Dialect == DialectSVR4,
		prompted: prompted, keywords: s.option("keyword", false),
	}
}

func (p *bourneParser) here() syntax.Pos { return p.posAt(p.off) }

func (p *bourneParser) posAt(off int) syntax.Pos {
	return syntax.NewPos(uint(max(off, 0)), uint(p.line), 1)
}

// next returns the next character, or 0 at the end of the input.
func (p *bourneParser) next() byte {
	if p.off >= len(p.src) {
		p.off = len(p.src) + 1
		return 0
	}
	c := p.src[p.off]
	p.off++
	if c == '\n' && !p.again {
		p.line++
	}
	p.again = false
	return c
}

// back puts the last character read back. The line count stays, so that an
// error in the last word of a line names the next, as the real shells do.
func (p *bourneParser) back() {
	p.off--
	p.again = true
}

// joined is next, but for a backslash before a newline, which disappears.
func (p *bourneParser) joined() byte {
	for {
		c := p.next()
		if c != '\\' || p.off >= len(p.src) || p.src[p.off] != '\n' {
			return c
		}
		p.next()
		if p.off >= len(p.src) {
			p.open = true
		}
	}
}

// bourneMeta reports whether c, unquoted, ends a word.
func bourneMeta(c byte) bool { return c == 0 || strings.IndexByte(" \t\n;&()|^<>", c) >= 0 }

func isLetter(c byte) bool { return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// advance reads the next token.
func (p *bourneParser) advance() {
	if p.err != nil {
		p.tok = tokEOF
		return
	}
	p.fd, p.assign, p.strip = 0, false, false
	c := p.joined()
	for c == ' ' || c == '\t' || c == '#' && (p.svr4 || !p.prompted) {
		if c == '#' {
			for c != '\n' && c != 0 {
				c = p.next()
			}
			break
		}
		c = p.joined()
	}
	line := p.line
	if c == '\n' {
		line--
	}
	p.pos = syntax.NewPos(uint(max(p.off-1, 0)), uint(line), 1)
	reserved := p.reserved
	p.reserved = false
	switch {
	case c == 0:
		p.tok = tokEOF
		p.documents()
	case c == '\n':
		p.tok = '\n'
		p.documents()
	case strings.IndexByte(";&|<>", c) >= 0:
		p.tok = int(c)
		if d := p.joined(); d != c {
			p.back()
			break
		}
		p.tok |= doubled
		if c == '<' && p.svr4 {
			if p.joined() == '-' {
				p.strip = true
			} else {
				p.back()
			}
		}
	case bourneMeta(c):
		p.tok = int(c)
	default:
		c = p.readWord(c)
		if len(p.word) == 1 && isDigit(p.word[0]) && (c == '<' || c == '>') {
			fd := int(p.word[0] - '0')
			p.advance()
			p.fd = fd
			return
		}
		p.tok = tokWord
		if t, ok := bourneReserved[p.word]; ok && reserved {
			p.tok = t
		}
	}
	p.end = p.here()
}

// readWord reads the word that starts with c and returns the character after
// it, which it leaves to be read.
func (p *bourneParser) readWord(c byte) byte {
	var w strings.Builder
	name := true // only letters and digits so far, quoted ones aside
	for ; !bourneMeta(c); c = p.joined() {
		switch {
		case c == '\'':
			p.single(&w)
			continue
		case c == '=' && name:
			p.assign = true
		default:
		}
		name = name && (isLetter(c) || isDigit(c))
		w.WriteByte(c)
		switch c {
		case '\\':
			if c = p.next(); c == 0 {
				p.open = true
				w.WriteByte('\\')
				continue
			}
			w.WriteByte(c)
		case '"', '`':
			p.quoted(&w, c)
		default:
		}
	}
	p.back()
	p.word = w.String()
	p.assign = p.assign && isLetter(p.word[0])
	return c
}

// single reads the rest of a word's part in single quotes. An unfinished one
// ends with the input.
func (p *bourneParser) single(w *strings.Builder) {
	before := w.Len()
	if !p.svr4 {
		w.WriteByte('"')
	}
	c := p.next()
	for ; c != 0 && c != '\''; c = p.next() {
		w.WriteByte('\\')
		w.WriteByte(c)
	}
	p.open = p.open || c == 0
	switch {
	case !p.svr4:
		w.WriteByte('"')
	case w.Len() == before:
		w.WriteString(`""`)
	default:
	}
}

// quoted copies the rest of a part in the quotes q, " or `.
func (p *bourneParser) quoted(w *strings.Builder, q byte) {
	for {
		c := p.joined()
		if c == 0 {
			p.open = true
			w.WriteByte(q) // which the end of the word stands for
			return
		}
		w.WriteByte(c)
		if c == q {
			return
		}
		if c != '\\' {
			continue
		}
		c = p.next()
		if c == 0 {
			p.open = true
			w.WriteByte('\\')
			continue
		}
		if !p.svr4 && c != q && !bourneEscapes(c) {
			w.WriteByte('\\') // a backslash that quotes nothing stands for itself
			p.back()
			continue
		}
		w.WriteByte(c)
	}
}

// bourneEscapes reports whether a backslash in double quotes quotes c.
func bourneEscapes(c byte) bool { return c != 0 && strings.IndexByte("$`\"\\", c) >= 0 }

// documents reads the here-documents that start here. One that the input
// ends in the middle of ends with it.
func (p *bourneParser) documents() {
	docs := p.docs
	p.docs = nil
	for _, doc := range docs {
		// Only what is quoted matters, so no expansion is done here. The
		// shells would do one, but on a word nobody writes.
		delim, literal := unescape(strings.ReplaceAll(doc.Word.Lit(), `"`, "")), strings.ContainsAny(doc.Word.Lit(), "\\\"")
		strip := doc.Op == syntax.DashHdoc
		if strip {
			delim = strings.TrimLeft(delim, "\t")
		}
		var body strings.Builder
		start := p.here()
		for {
			if p.off >= len(p.src) {
				p.open = true
				break
			}
			line := p.documentLine(literal, strip)
			if line == delim {
				break
			}
			body.WriteString(line)
			body.WriteByte('\n')
		}
		var part syntax.WordPart = &syntax.Lit{ValuePos: start, ValueEnd: p.here(), Value: body.String()}
		if literal {
			part = &syntax.SglQuoted{Left: start, Right: p.here(), Value: body.String()}
		}
		doc.Hdoc = &syntax.Word{Parts: []syntax.WordPart{part}}
	}
}

// documentLine reads one line of a here-document without its newline.
func (p *bourneParser) documentLine(literal, strip bool) string {
	read := p.joined
	if literal {
		read = p.next
	}
	var b strings.Builder
	c := read()
	for strip && c == '\t' {
		c = read()
	}
	for ; c != '\n' && c != 0; c = read() {
		b.WriteByte(c)
		if c != '\\' || literal {
			continue
		}
		d := p.next()
		switch {
		case d == 0:
			b.WriteByte('\\')
		case !p.svr4 && !bourneEscapes(d):
			b.WriteByte('\\')
			p.back()
		default:
			b.WriteByte(d)
		}
	}
	return b.String()
}

// bad records that the current token does not belong where it is.
func (p *bourneParser) bad() {
	if p.err != nil {
		return
	}
	e := &bourneSyntaxError{line: p.line, eof: p.tok == tokEOF}
	switch {
	case p.tok == tokWord || p.tok < tokEOF:
		e.token = p.word
	case p.tok == tokEOF:
		e.token = "end of file"
	case p.tok == '\n' && p.svr4:
		e.token = "newline or ;"
	case p.tok == '\n':
		e.token = "newline"
	case p.tok&doubled != 0:
		e.token = strings.Repeat(string(rune(p.tok&^doubled)), 2) //nolint:gosec // a byte
	default:
		e.token = string(rune(p.tok)) //nolint:gosec // a byte
	}
	p.err = e
	p.tok = tokEOF
}

func (p *bourneParser) expect(toks ...int) {
	if slices.Contains(toks, p.tok) {
		return
	}
	p.bad()
}

// enter counts a level of nesting, and refuses too many.
func (p *bourneParser) enter() bool {
	p.nesting++
	if p.nesting > maxBourneNesting {
		p.bad()
	}
	return p.err == nil
}

// skipNewlines reads a token where newlines do not count.
func (p *bourneParser) skipNewlines() {
	for {
		p.reserved = true
		p.advance()
		if p.tok != '\n' {
			return
		}
	}
}

// command parses the next command line, or if whole is set, as for eval and
// command substitution, all of the input.
func (p *bourneParser) command(whole bool) ([]*syntax.Stmt, *bourneSyntaxError) {
	p.nesting = 0
	stmts := p.list(whole, true, '\n')
	return stmts, p.err
}

// list parses commands up to one of ends, where newlines separates them if
// newlines is set and otherwise end them. It may be empty if empty is set.
// Without ends, whoever calls looks at what comes next.
func (p *bourneParser) list(newlines, empty bool, ends ...int) []*syntax.Stmt {
	if !p.enter() {
		return nil
	}
	defer func() { p.nesting-- }()
	var stmts []*syntax.Stmt
	missing, late := false, false // an operand left out, and a command after it
	for first := true; ; first = false {
		st := p.andOr(newlines)
		separator := p.tok == ';' || p.tok == '&' || p.tok == '\n' && newlines
		if st == nil {
			if p.tok == '&' || !empty && first && p.tok != '\n' {
				p.bad()
			}
			missing = missing || separator
		} else {
			late = late || missing
			if p.tok == '&' {
				st = background(st)
			}
			stmts = append(stmts, st)
		}
		if p.err != nil {
			return nil
		}
		if !separator {
			break
		}
	}
	if len(ends) > 0 && (p.tok != tokEOF || ends[0] != '\n') {
		p.expect(ends...)
	}
	if missing && (late || p.svr4) {
		p.bad()
	}
	return stmts
}

// background returns st run in the background.
func background(st *syntax.Stmt) *syntax.Stmt {
	st.Background = true
	return st
}

func (p *bourneParser) andOr(newlines bool) *syntax.Stmt {
	left := p.pipeline(newlines)
	for n := 0; left != nil && (p.tok == '&'|doubled || p.tok == '|'|doubled); n++ {
		op, at := syntax.AndStmt, p.pos
		if p.tok == '|'|doubled {
			op = syntax.OrStmt
		}
		right := p.pipeline(true)
		if right == nil || n >= maxBourneNesting {
			p.bad()
			return nil
		}
		left = &syntax.Stmt{Position: left.Position, Cmd: &syntax.BinaryCmd{OpPos: at, Op: op, X: left, Y: right}}
	}
	return left
}

func (p *bourneParser) pipeline(newlines bool) *syntax.Stmt {
	p.reserved = true
	if newlines {
		p.skipNewlines()
	} else {
		p.advance()
	}
	left := p.item(true)
	if left == nil || p.tok != '|' && p.tok != '^' {
		return left
	}
	if !p.enter() {
		return nil
	}
	at := p.pos
	right := p.pipeline(true)
	p.nesting--
	if right == nil {
		p.bad()
		return nil
	}
	return &syntax.Stmt{Position: left.Position, Cmd: &syntax.BinaryCmd{OpPos: at, Op: syntax.Pipe, X: left, Y: right}}
}

// item parses a simple or compound command, or returns nil if none starts
// here. Without redirs a simple one may have no redirections.
func (p *bourneParser) item(redirs bool) *syntax.Stmt {
	if !p.enter() {
		return nil
	}
	defer func() { p.nesting-- }()
	st := &syntax.Stmt{Position: p.pos}
	if redirs {
		st.Redirs = p.redirects(nil)
	}
	at := p.pos
	switch p.tok {
	case tokCase:
		st.Cmd = p.caseClause(at)
	case tokIf:
		clause, elif := p.ifClause(at)
		st.Cmd = clause
		if elif { // which has read on, and has any redirections to itself
			st.Redirs = nil
			return st
		}
	case tokFor:
		st.Cmd = p.forClause(at)
	case tokWhile, tokUntil:
		loop := &syntax.WhileClause{WhilePos: at, Until: p.tok == tokUntil}
		loop.Cond = p.list(true, false, tokDo)
		loop.DoPos = p.pos
		loop.Do = p.list(true, false, tokDone)
		loop.DonePos = p.pos
		st.Cmd = loop
	case tokOpen:
		block := &syntax.Block{Lbrace: at}
		block.Stmts = p.list(true, false, tokClose)
		block.Rbrace = p.pos
		st.Cmd = block
	case '(':
		sub := &syntax.Subshell{Lparen: at}
		sub.Stmts = p.list(true, false, ')')
		sub.Rparen = p.pos
		st.Cmd = sub
	case tokWord:
		return p.simple(st, redirs)
	default:
		if len(st.Redirs) == 0 || p.err != nil {
			return nil
		}
		return st
	}
	p.reserved = true
	p.advance()
	st.Redirs = p.redirects(st.Redirs)
	if p.err != nil {
		return nil
	}
	return p.forked(st)
}

// forked runs a compound command with redirections in a process of its own,
// as these shells do, so that a loop that reads a file sets no variables.
func (*bourneParser) forked(st *syntax.Stmt) *syntax.Stmt {
	if _, sub := st.Cmd.(*syntax.Subshell); len(st.Redirs) == 0 || sub {
		return st
	}
	inner := &syntax.Stmt{Position: st.Position, Cmd: st.Cmd}
	return &syntax.Stmt{
		Position: st.Position, Redirs: st.Redirs,
		Cmd: &syntax.Subshell{Lparen: st.Position, Rparen: st.Cmd.End(), Stmts: []*syntax.Stmt{inner}},
	}
}

// simple parses a simple command or a function definition.
func (p *bourneParser) simple(st *syntax.Stmt, redirs bool) *syntax.Stmt {
	if p.svr4 {
		if c := p.skipBlanks(); c == '(' {
			name := p.lit()
			p.next()
			if p.skipBlanks() != ')' {
				p.tok = tokWord
				p.bad()
				return nil
			}
			p.next()
			p.skipNewlines()
			body := p.item(false)
			if p.err != nil {
				return nil
			}
			if body == nil {
				body = &syntax.Stmt{Position: p.pos}
			}
			st.Cmd = &syntax.FuncDecl{Position: st.Position, Parens: true, Name: name, Body: body}
			st.Redirs = nil // given before the name, they are lost
			return st
		}
	}
	call := &syntax.CallExpr{}
	assigns := true
	for p.tok == tokWord {
		if p.assign && assigns {
			name, value, _ := strings.Cut(p.word, "=")
			call.Assigns = append(call.Assigns, &syntax.Assign{
				Name:  &syntax.Lit{ValuePos: p.pos, ValueEnd: p.end, Value: name},
				Value: bourneWord(p.pos, p.end, value),
			})
		} else {
			call.Args = append(call.Args, bourneWord(p.pos, p.end, p.word))
			assigns = p.keywords
		}
		p.advance()
		if redirs {
			st.Redirs = p.redirects(st.Redirs)
		}
	}
	if p.err != nil {
		return nil
	}
	st.Cmd = call
	return st
}

// skipBlanks returns the next character that is not a blank, unread.
func (p *bourneParser) skipBlanks() byte {
	c := p.joined()
	for c == ' ' || c == '\t' {
		c = p.joined()
	}
	p.back()
	return c
}

// lit returns the current word as a name.
func (p *bourneParser) lit() *syntax.Lit {
	return &syntax.Lit{ValuePos: p.pos, ValueEnd: p.end, Value: p.word}
}

func bourneWord(pos, end syntax.Pos, text string) *syntax.Word {
	return &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{ValuePos: pos, ValueEnd: end, Value: text}}}
}

// needWord reads a token that must be a word.
func (p *bourneParser) needWord() {
	p.advance()
	p.expect(tokWord)
}

// redirects parses any redirections that start here and joins them to last.
// The Seventh Edition opens those after an argument before those ahead of it.
func (p *bourneParser) redirects(last []*syntax.Redirect) []*syntax.Redirect {
	var found []*syntax.Redirect
	for p.tok == '<' || p.tok == '>' || p.tok == '<'|doubled || p.tok == '>'|doubled {
		r := &syntax.Redirect{OpPos: p.pos, N: &syntax.Lit{ValuePos: p.pos, ValueEnd: p.pos, Value: strconv.Itoa(p.fd)}}
		switch p.tok {
		case '<' | doubled:
			r.Op = syntax.Hdoc
			if p.strip {
				r.Op = syntax.DashHdoc
			}
			p.docs = append(p.docs, r)
		case '>' | doubled:
			r.Op = syntax.AppOut
		default:
			r.Op = syntax.RdrIn
			if p.tok == '>' {
				r.Op = syntax.RdrOut
			}
			switch p.joined() {
			case '&':
				if r.Op == syntax.RdrIn {
					r.Op = syntax.DplIn
				} else {
					r.Op = syntax.DplOut
				}
			case '>':
				r.Op = syntax.RdrInOut
			default:
				p.back()
			}
		}
		if p.fd == 0 && p.tok&^doubled == '>' {
			r.N.Value = "1"
		}
		p.needWord()
		if p.err != nil {
			return nil
		}
		r.Word = bourneWord(p.pos, p.end, p.word)
		found = append(found, r)
		p.advance()
	}
	if p.svr4 {
		return append(last, found...)
	}
	return append(found, last...)
}

// ifClause parses an if, whose keyword is at the position at. An elif is an
// if of its own in the else part; after one, which ifClause reports, the token
// after fi is already current.
func (p *bourneParser) ifClause(at syntax.Pos) (clause *syntax.IfClause, elif bool) {
	c := &syntax.IfClause{Position: at}
	c.Cond = p.list(true, false, tokThen)
	c.ThenPos = p.pos
	c.Then = p.list(true, false, tokElse, tokFi, tokElif)
	c.FiPos = p.pos
	switch p.tok {
	case tokElse:
		c.Else = &syntax.IfClause{Position: p.pos, ThenPos: p.pos}
		c.Else.Then = p.list(true, false, tokFi)
		c.FiPos, c.Else.FiPos = p.pos, p.pos
	case tokElif:
		c.Else = &syntax.IfClause{Position: p.pos, ThenPos: p.pos, FiPos: p.pos}
		p.tok = tokIf
		if st := p.item(false); st != nil {
			c.Else.Then = []*syntax.Stmt{st}
		}
		return c, true
	default:
	}
	return c, false
}

func (p *bourneParser) forClause(at syntax.Pos) *syntax.ForClause {
	p.needWord()
	iter := &syntax.WordIter{Name: p.lit()}
	loop := &syntax.ForClause{ForPos: at, Loop: iter}
	p.skipNewlines()
	if p.tok == tokIn {
		iter.InPos = p.pos
		p.needWord()
		for p.tok == tokWord {
			iter.Items = append(iter.Items, bourneWord(p.pos, p.end, p.word))
			p.advance()
		}
		p.expect('\n', ';')
		p.skipNewlines()
	}
	p.expect(tokDo, tokOpen)
	loop.DoPos = p.pos
	end := tokDone
	if p.tok == tokOpen {
		end = tokClose
	}
	loop.Do = p.list(true, false, end)
	loop.DonePos = p.pos
	return loop
}

func (p *bourneParser) caseClause(at syntax.Pos) *syntax.CaseClause {
	p.needWord()
	c := &syntax.CaseClause{Case: at, Word: bourneWord(p.pos, p.end, p.word)}
	p.skipNewlines()
	p.expect(tokIn, tokOpen)
	c.In = p.pos
	end := tokEsac
	if p.tok == tokOpen {
		end = tokClose
	}
	for p.err == nil {
		p.skipNewlines()
		if p.tok == end {
			break
		}
		item := &syntax.CaseItem{Op: syntax.Break}
		for {
			if p.tok == tokIn && p.svr4 {
				p.tok = tokWord // where in is no reserved word
			}
			p.expect(tokWord)
			item.Patterns = append(item.Patterns, bourneWord(p.pos, p.end, p.word))
			p.advance()
			if p.tok != '|' {
				break
			}
			p.advance()
		}
		p.expect(')')
		item.Stmts = p.list(true, true)
		item.OpPos = p.pos
		c.Items = append(c.Items, item)
		if p.tok != ';'|doubled {
			p.expect(end)
			break
		}
	}
	c.Esac = p.pos
	return c
}
