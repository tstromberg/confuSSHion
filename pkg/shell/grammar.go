package shell

import (
	"slices"
	"strings"

	"mvdan.cc/sh/v3/expand"
)

// The parser of mvdan.cc/sh knows one grammar, close to bash's, and words its
// complaints for people who fix scripts. A checker goes over the same text as
// the shells' own parsers do, to find the token each would stop at, what it
// expected there, and how far it had got.

// syntaxFeatures are what shells have beyond the grammar of POSIX.
type syntaxFeatures struct {
	arrays     bool // a=(b c)
	brackets   bool // [[ ]] and (( ))
	functions  bool // function f { }, and with select
	hereString bool // <<<
	process    bool // <( ) and >( )
	ampRedir   bool // &> and |&
	dollar     bool // $'...'
	fallsThru  bool // ;&
}

func (s *Shell) syntaxFeatures() syntaxFeatures {
	switch s.Dialect {
	case DialectBash, DialectKsh:
		return syntaxFeatures{
			arrays: true, brackets: true, functions: true, hereString: true, process: true, dollar: true, fallsThru: true,
			ampRedir: s.Dialect == DialectBash,
		}
	case DialectBusyBox:
		return syntaxFeatures{functions: true, dollar: true}
	case DialectAsh:
		return syntaxFeatures{dollar: true, fallsThru: true}
	case DialectDash:
		return syntaxFeatures{}
	default: // the other Korn shells
		return syntaxFeatures{brackets: true, functions: true}
	}
}

// A grammarError is the first thing in a script its shell cannot parse.
type grammarError struct {
	token     string // as written, newline, or "" at the end of the input
	expecting string // what should have been there, if only one thing could
	quote     string // the quote or bracket that is never closed
	message   string // what the Almquist shells say instead
	opener    string // the innermost command that is not finished
	keyword   string // the last of its keywords
	line      int    // where the parser was
	at        int    // the line the token is on
	openedAt  int    // the line it starts on
	word      bool   // the token is a word, and
	redir     bool   // a redirection, which the Almquist shells do not quote
	nested    bool   // in a command substitution, of which FreeBSD's shell complains too
}

func (e *grammarError) Error() string { return "syntax error near " + e.token }

// eof reports whether more input could mend the error.
func (e *grammarError) eof() bool { return e.token == "" }

const (
	kindEOF = iota
	kindNewline
	kindOp
	kindRedir
	kindWord
)

type opening struct {
	command, keyword string
	line             int
}

type checker struct { //nolint:govet // the features come first, as embedded fields do
	syntaxFeatures

	err   *grammarError
	src   string
	text  string
	docs  []checkedDoc
	edits []edit
	opens []opening
	off   int
	at    int // the line of the token
	depth int
	line  int
	kind  int
	done  int // how much of src is whole command lines
	start int // where the token starts

	fresh     bool
	assign    bool // the word has the form name=
	ksh       bool // ksh93's
	freebsd   bool // the BSDs' version of it, where a body can be empty
	netbsd    bool // and NetBSD's, where a condition can be too
	almquist  bool // the Almquist grammar, which reads f() and for more strictly
	lenient   bool // the input ends any quote that is open, as in a string given to ksh
	bash      bool
	plain     bool // assignments are words like any other here
	openArith bool // the last $(( looked at has no end
}

// An edit is a change to the source that makes the parser read it as the
// shell does.
type edit struct {
	add string
	at  int
	cut int
}

type checkedDoc struct {
	delim string
	strip bool
}

// check returns the first syntax error in src, or nil, and the length of the
// command lines before it.
func (s *Shell) check(src string) (bad *grammarError, before int) {
	c := &checker{
		syntaxFeatures: s.syntaxFeatures(), almquist: s.almquist(), freebsd: s.Dialect == DialectAsh, netbsd: s.netbsd,
		bash: s.Dialect == DialectBash, ksh: s.ksh93, lenient: s.ksh93 && (s.cmdString || s.evaluating), src: src, line: 1,
	}
	defer func() { s.edits = c.edits }()
	for c.err == nil {
		c.next()
		switch {
		case c.err != nil:
		case c.kind == kindEOF:
			return nil, len(src)
		case c.kind == kindNewline:
			c.done = c.off
		default:
			c.list(true, false)
			if c.err == nil && c.kind != kindEOF && c.kind != kindNewline {
				c.unexpected("")
			}
			if c.err != nil {
				break
			}
			c.done = min(c.off, len(src))
			if c.kind == kindEOF {
				return nil, len(src)
			}
			continue
		}
		if c.err != nil {
			break
		}
	}
	return c.err, c.done
}

func (c *checker) fail(e grammarError) {
	if c.err != nil {
		return
	}
	e.line = c.line
	if e.at == 0 {
		e.at = c.at
	}
	if n := len(c.opens); n > 0 && (!c.ksh || e.openedAt == 0) {
		e.opener, e.keyword, e.openedAt = c.opens[n-1].command, c.opens[n-1].keyword, c.opens[n-1].line
	}
	c.err = &e
	c.kind, c.text, c.off = kindEOF, "", len(c.src)
}

// unexpected reports the current token, where expecting should have been.
func (c *checker) unexpected(expecting string) {
	text := c.text
	switch c.kind {
	case kindNewline:
		text = "newline"
	case kindEOF:
		text = ""
	default:
	}
	c.fail(grammarError{
		token: text, expecting: expecting, redir: c.kind == kindRedir,
		word: c.kind == kindWord && (!c.fresh || !c.reserved()),
	})
}

func (c *checker) peek(text string) bool {
	return strings.HasPrefix(c.src[min(c.off, len(c.src)):], text)
}

// next reads a token.
func (c *checker) next() {
	if c.err != nil {
		return
	}
	c.assign, c.fresh = false, false
	for c.off < len(c.src) {
		switch {
		case c.src[c.off] == ' ' || c.src[c.off] == '\t':
			c.off++
			continue
		case c.peek("\\\n"):
			c.off += 2
			c.line++
			continue
		case c.src[c.off] == '#':
			if end := strings.IndexByte(c.src[c.off:], '\n'); end >= 0 {
				c.off += end
			} else {
				c.off = len(c.src)
			}
			continue
		default:
		}
		break
	}
	c.at, c.start = c.line, c.off
	if c.off >= len(c.src) {
		c.kind, c.text = kindEOF, ""
		return
	}
	start := c.off
	if c.src[c.off] == '\n' {
		c.off++
		c.line++
		c.kind, c.text = kindNewline, "\n"
		c.documents()
		return
	}
	for end := start; end < len(c.src); end++ { // a descriptor before a redirection
		if !isDigit(c.src[end]) {
			if end > start && (c.src[end] == '<' || c.src[end] == '>') && (end == start+1 || !c.almquist) {
				c.off = end
			}
			break
		}
	}
	if c.process && (c.peek("<(") || c.peek(">(")) {
		c.word()
		return
	}
	ops := []string{
		"<<<", "&>>", ";;&", "<<-", "<<", "<&", "<>", "<", ">>", ">&", ">|", ">", "&>", "&&", "&", "||", "|&", "|", ";;", ";&", ";", "(", ")",
	}
	if c.ksh && c.peek("&>") {
		c.edits = append(c.edits, edit{at: c.off + 1, add: " "})
	}
	if c.ksh && c.peek("|&") { // a coprocess, whose output nobody asks for
		c.edits = append(c.edits, edit{at: c.off, cut: 2, add: " >/dev/null & "})
		c.off += 2
		c.kind, c.text = kindOp, "&"
		return
	}
	for _, op := range ops {
		if !c.peek(op) || !c.hereString && op == "<<<" || !c.ampRedir && (op == "&>" || op == "&>>" || op == "|&") ||
			!c.fallsThru && (op == ";&" || op == ";;&") {
			continue
		}
		c.off += len(op)
		c.text, c.kind = op, kindOp
		if strings.ContainsAny(op, "<>") {
			c.kind = kindRedir
		}
		return
	}
	c.word()
}

// word reads a word, along with any commands in it.
func (c *checker) word() {
	start := c.off
	name := true
	for c.off < len(c.src) && c.err == nil {
		ch := c.src[c.off]
		switch {
		case ch == '\\':
			if c.peek("\\\n") {
				c.line++
			}
			c.off = min(c.off+2, len(c.src))
			name = false
			continue
		case ch == '\'':
			c.single(false)
		case ch == '"':
			c.double()
		case ch == '`':
			c.backquote()
		case ch == '$':
			c.dollarSign(false)
		case (ch == '<' || ch == '>') && c.process && c.off+1 < len(c.src) && c.src[c.off+1] == '(':
			c.off += 2
			c.substituted()
		case ch == '(' && c.arrays && c.assign && !c.plain && c.off > 0 && c.src[c.off-1] == '=':
			c.array()
		case strings.IndexByte(" \t\n;&()|<>", ch) >= 0:
			c.kind, c.text = kindWord, c.src[start:c.off]
			return
		default:
			if ch == '=' && name && c.off > start {
				c.assign = true
			}
			name = name && (isLetter(ch) || isDigit(ch) && c.off > start || ch == '[' || ch == ']' || ch == '+')
			c.off++
			continue
		}
		name = false
	}
	if c.err == nil {
		c.kind, c.text = kindWord, c.src[start:min(c.off, len(c.src))]
	}
}

// array passes over the elements of an array, which the parenthesis opens.
func (c *checker) array() {
	c.off++
	for c.err == nil {
		c.next()
		switch {
		case c.kind == kindOp && c.text == ")":
			c.assign = true
			return
		case c.kind == kindWord || c.kind == kindNewline:
		case c.kind == kindEOF:
			c.unclosed(")", "")
		default:
			c.unexpected("")
		}
	}
}

// unclosed reports that the input ends within a quote, for which the Almquist
// shells have the message given.
func (c *checker) unclosed(quote, message string) {
	if c.lenient && quote != ")" && quote != "}" {
		c.off = len(c.src)
		c.edits = append(c.edits, edit{at: c.off, add: quote})
		return
	}
	from := c.at
	c.fail(grammarError{quote: quote, message: message, at: from})
}

func (c *checker) single(escapes bool) {
	c.off++
	for c.off < len(c.src) {
		switch c.src[c.off] {
		case '\'':
			c.off++
			return
		case '\n':
			c.line++
		case '\\':
			if escapes {
				c.off++
			}
		default:
		}
		c.off++
	}
	c.unclosed("'", "Unterminated quoted string")
}

func (c *checker) double() {
	from := c.line
	c.off++
	for c.off < len(c.src) && c.err == nil {
		switch c.src[c.off] {
		case '"':
			c.off++
			return
		case '\n':
			c.line++
		case '\\':
			if c.peek("\\\n") {
				c.line++
			}
			c.off++
		case '`':
			c.backquote()
			continue
		case '$':
			c.dollarSign(true)
			continue
		default:
		}
		c.off++
	}
	c.at = from
	c.unclosed(`"`, "Unterminated quoted string")
}

// backquote reads a command in backquotes. The Almquist shells parse it along
// with what it is in; bash does as it runs it.
func (c *checker) backquote() {
	c.off++
	start := c.off
	var inner strings.Builder
	for c.off < len(c.src) {
		switch ch := c.src[c.off]; ch {
		case '`':
			c.off++
			if (c.almquist || c.ksh) && c.depth < maxDepth {
				sub := &checker{
					syntaxFeatures: c.syntaxFeatures, almquist: c.almquist, freebsd: c.freebsd, netbsd: c.netbsd, ksh: c.ksh, lenient: c.ksh,
					src: inner.String(), depth: c.depth + 1,
				}
				sub.line = c.line - strings.Count(c.src[start:c.off], "\n")
				sub.next()
				sub.newlines()
				if sub.kind != kindEOF {
					sub.list(false, false)
				}
				if sub.err == nil && sub.kind != kindEOF {
					sub.unexpected("")
				}
				if sub.err != nil {
					sub.err.openedAt, sub.err.nested = max(sub.err.openedAt, 1), true
					c.fail(*sub.err)
				}
				for _, e := range sub.edits {
					if e.at == len(sub.src) { // a quote closed for it
						c.edits = append(c.edits, edit{at: c.off - 1, add: e.add})
					}
				}
			}
			return
		case '\n':
			c.line++
		case '\\':
			if c.off+1 < len(c.src) && strings.IndexByte("$`\\\"", c.src[c.off+1]) >= 0 {
				c.off++
			}
		default:
		}
		if c.off < len(c.src) {
			inner.WriteByte(c.src[c.off])
		}
		c.off++
	}
	c.unclosed("`", "EOF in backquote substitution")
	if c.err != nil {
		c.err.nested = true
	}
}

func (c *checker) dollarSign(quoted bool) {
	switch {
	case c.peek("$((") && c.arithmetic():
	case c.peek("$((") && c.openArith:
		c.off = len(c.src)
		c.unclosed(")", "Missing '))'")
	case c.peek("$("):
		c.off += 2
		c.substituted()
	case c.peek("${"):
		c.off += 2
		c.braces()
	case !quoted && c.dollar && c.peek("$'"):
		start := c.off
		c.off++
		c.single(true)
		if c.freebsd && c.err == nil { // which the parser does not know from POSIX's shells
			quoted := strings.NewReplacer("%", "%%", `\"`, `"`, `\'`, "'").Replace(c.src[start+2 : c.off-1])
			text, _, _ := expand.Format(nil, quoted, nil) //nolint:errcheck // what it can make of it
			c.edits = append(c.edits, edit{at: start, cut: c.off - start, add: "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"})
		}
	default:
		c.off++
	}
}

// arithmetic passes over $(( )), and reports whether it is one.
func (c *checker) arithmetic() bool {
	depth := 0
	c.openArith = false
	for i := c.off + 1; i < len(c.src); i++ {
		switch c.src[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 1 && (i+1 >= len(c.src) || c.src[i+1] != ')') {
				c.openArith = c.almquist || i+1 >= len(c.src)
				return false
			}
			if depth == 0 {
				c.line += strings.Count(c.src[c.off:i], "\n")
				c.off = i + 1
				return true
			}
		default:
		}
	}
	c.openArith = true
	return false
}

// braces passes over the rest of ${ }.
func (c *checker) braces() {
	from := c.line
	if c.ksh {
		if c.off < len(c.src) && (c.src[c.off] == '!' || c.src[c.off] == '#') {
			c.off++ // the names or the length of what follows
		}
		n := len(c.src) - c.off - len(strings.TrimLeft(c.src[c.off:], nameChars))
		c.off += n
		if c.off < len(c.src) && n > 0 && strings.IndexByte("!^", c.src[c.off]) >= 0 {
			c.fail(grammarError{token: c.src[c.off : c.off+1]})
			return
		}
	}
	if c.freebsd {
		n := len(c.src) - c.off - len(strings.TrimLeft(c.src[c.off:], nameChars))
		if c.off += n; c.off >= len(c.src) || c.src[c.off] == '\n' {
			message := "Unexpected end of line in substitution"
			if c.netbsd {
				message = "Missing '}'"
			}
			c.fail(grammarError{quote: "}", message: message})
			return
		}
	}
	for c.off < len(c.src) && c.err == nil {
		switch c.src[c.off] {
		case '}':
			c.off++
			return
		case '\n':
			c.line++
		case '\\':
			c.off++
		case '"':
			c.double()
			continue
		case '`':
			c.backquote()
			continue
		case '$':
			c.dollarSign(true)
			continue
		default:
		}
		c.off++
	}
	c.at = from
	c.unclosed("}", "Missing '}'")
}

// substituted parses the commands of $( ), which has been opened.
func (c *checker) substituted() {
	c.depth++
	if c.depth > maxDepth {
		c.unexpected("")
		return
	}
	saved, docs, line := *c, c.docs, c.line
	c.opens, c.docs = nil, nil
	c.next()
	c.newlines()
	if c.kind != kindOp || c.text != ")" {
		if c.kind != kindEOF {
			c.list(false, false)
		}
		if c.err == nil && c.kind == kindEOF && !c.almquist {
			if !c.ksh {
				c.line++ // the newline that the end of the input stands for
			}
			c.at = c.line
			c.fail(grammarError{quote: ")", openedAt: line})
		}
		c.expectClose()
	}
	c.depth--
	if c.err != nil {
		c.err.nested = true
	}
	if c.err == nil {
		c.kind, c.text, c.at, c.assign, c.opens, c.docs = saved.kind, saved.text, saved.at, saved.assign, saved.opens, docs
	}
}

func (c *checker) documents() {
	for _, d := range c.docs {
		for c.off < len(c.src) {
			line, _, _ := strings.Cut(c.src[c.off:], "\n")
			c.off = min(c.off+len(line)+1, len(c.src))
			c.line++
			if d.strip {
				line = strings.TrimLeft(line, "\t")
			}
			if line == d.delim {
				break
			}
		}
	}
	c.docs = nil
}

func (c *checker) newlines() {
	for c.kind == kindNewline && c.err == nil {
		c.next()
	}
	c.fresh = true
}

var checkedReserved = []string{"!", "case", "do", "done", "elif", "else", "esac", "fi", "for", "if", "then", "until", "while", "{", "}"}

// reserved reports whether the current word is a reserved one where a command
// can start.
func (c *checker) reserved() bool {
	if c.kind != kindWord {
		return false
	}
	return slices.Contains(checkedReserved, c.text) || c.functions && (c.text == "function" || c.text == "select") ||
		c.brackets && (c.text == "[[" || c.text == "time")
}

// ends reports whether the current token closes a list.
func (c *checker) ends() bool {
	switch c.kind {
	case kindEOF:
		return true
	case kindOp:
		return c.text == ")" || strings.HasPrefix(c.text, ";;") || c.text == ";&"
	case kindWord:
		return slices.Contains([]string{"do", "done", "elif", "else", "esac", "fi", "then", "}"}, c.text)
	default:
		return false
	}
}

// list parses commands, of which there must be one unless body is set for
// FreeBSD's shell, up to a token that closes them or, if line is set, to the
// end of the line.
func (c *checker) list(line, body bool) {
	c.depth++
	if c.depth > maxBourneNesting {
		c.unexpected("")
	}
	defer func() { c.depth-- }()
	if c.freebsd && !body && !line && c.kind == kindEOF {
		c.unexpected("")
	}
	if c.freebsd && (body || c.netbsd && !line && c.text != ")") && c.ends() {
		c.fresh = true
		if c.kind != kindEOF {
			c.edits = append(c.edits, edit{at: c.start, add: ":;"})
		}
		return
	}
	if c.kind == kindEOF {
		return // where whatever should end the list is what is missed
	}
	for c.err == nil {
		c.andOr()
		switch {
		case c.err != nil:
			return
		case c.kind == kindOp && (c.text == ";" || c.text == "&"):
			c.next()
			if line {
				c.fresh = true
				if c.kind == kindNewline || c.kind == kindEOF {
					return
				}
				continue
			}
		case c.kind == kindNewline && !line:
		default:
			c.fresh = true
			return
		}
		c.newlines()
		if c.ends() {
			return
		}
	}
}

func (c *checker) andOr() {
	c.pipeline()
	for c.err == nil && c.kind == kindOp && (c.text == "&&" || c.text == "||") {
		c.next()
		c.newlines()
		c.pipeline()
	}
}

func (c *checker) pipeline() {
	c.fresh = true
	for c.kind == kindWord && (c.text == "!" || c.text == "time" && c.brackets) && c.err == nil {
		bang := c.text == "!"
		c.next()
		c.fresh = true
		if (c.kind == kindEOF || c.kind == kindNewline || c.kind == kindOp && c.text == ";") && (!bang || !c.almquist) {
			return
		}
	}
	c.command()
	for c.err == nil && c.kind == kindOp && (c.text == "|" || c.text == "|&") {
		c.next()
		c.newlines()
		c.command()
	}
}

func (c *checker) expectWord(text string) {
	if c.err != nil {
		return
	}
	if c.kind != kindWord || c.text != text {
		c.fresh = true
		c.unexpected(`"` + text + `"`)
		return
	}
	if n := len(c.opens); n > 0 {
		c.opens[n-1].keyword = text
	}
	c.next()
}

// expectClose wants a closing parenthesis.
func (c *checker) expectClose() {
	if c.err == nil && (c.kind != kindOp || c.text != ")") {
		c.unexpected(`")"`)
	}
}

func (c *checker) open() {
	c.opens = append(c.opens, opening{c.text, c.text, c.at})
	c.next()
	c.newlines()
}

// condition parses a list, which cannot be empty, and the keyword that ends it.
func (c *checker) condition(end string) {
	c.newlines()
	if c.ksh && c.kind == kindOp && c.text == ";" {
		c.unexpected("")
	}
	c.list(false, false)
	c.expectWord(end)
}

// block parses the body of a command and the keyword that ends it.
func (c *checker) block(end string) {
	c.newlines()
	c.list(false, true)
	c.expectWord(end)
}

func (c *checker) command() {
	if c.err != nil {
		return
	}
	redirected := false
	for c.kind == kindRedir && c.err == nil {
		c.redirect()
		redirected = true
	}
	compound := true
	switch {
	case c.err != nil:
		return
	case redirected && !c.almquist:
		compound = false // after which bash takes reserved words for plain ones
	case c.kind == kindOp && c.text == "(":
		if c.brackets && c.peek("(") && c.arithmeticCommand() {
			break
		}
		c.open()
		c.list(false, true)
		c.expectClose()
		c.next()
	case c.kind != kindWord:
		compound = false
	case c.text == "{":
		c.open()
		c.block("}")
	case c.text == "if":
		c.ifCommand()
	case c.text == "while" || c.text == "until":
		c.open()
		c.condition("do")
		c.block("done")
	case c.text == "for" || c.text == "select" && c.functions:
		c.forCommand()
	case c.text == "case":
		c.caseCommand()
	case c.text == "[[" && c.brackets:
		c.testCommand()
	case c.text == "function" && c.functions:
		c.next()
		if c.kind != kindWord {
			c.unexpected("")
		}
		c.next()
		if c.ksh && c.kind == kindOp {
			c.unexpected("")
		}
		if c.kind == kindOp && c.text == "(" {
			c.next()
			c.expectClose()
			c.next()
		}
		c.newlines()
		c.command()
		return
	case c.ends():
		c.unexpected("")
		return
	default:
		compound = false
	}
	if !compound {
		c.simple(redirected)
		return
	}
	if len(c.opens) > 0 {
		c.opens = c.opens[:len(c.opens)-1]
	}
	for c.kind == kindRedir && c.err == nil {
		c.redirect()
	}
}

// arithmeticCommand passes over (( )), and reports whether it is one.
func (c *checker) arithmeticCommand() bool {
	c.off -= 2 // to where the parentheses of $(( would start
	if !c.arithmetic() {
		c.off += 2
		return false
	}
	c.opens = append(c.opens, opening{})
	c.next()
	return true
}

func (c *checker) ifCommand() {
	c.open()
	c.condition("then")
	for c.err == nil {
		c.newlines()
		c.list(false, true)
		if c.kind != kindWord || c.text != "elif" {
			break
		}
		c.opens[len(c.opens)-1].keyword = "elif"
		c.next()
		c.condition("then")
	}
	if c.kind == kindWord && c.text == "else" {
		c.opens[len(c.opens)-1].keyword = "else"
		c.next()
		c.newlines()
		c.list(false, true)
	}
	c.expectWord("fi")
}

func (c *checker) forCommand() {
	c.opens = append(c.opens, opening{c.text, c.text, c.at})
	c.next()
	switch {
	case c.kind == kindOp && c.text == "(" && c.brackets && c.peek("("):
		c.off -= 2
		if !c.arithmetic() {
			c.off += 2
			c.unexpected("")
		}
		c.next()
		if c.kind == kindOp && c.text == ";" {
			c.next()
		}
	case c.almquist && (c.kind != kindWord || !isLetter(c.text[0]) || strings.Trim(c.text, nameChars) != ""):
		c.fail(grammarError{token: c.text, message: "Bad for loop variable"})
	case c.kind != kindWord:
		c.unexpected("")
	default:
		c.next()
		newline := c.kind == kindNewline
		c.newlines()
		if c.kind == kindWord && c.text == "in" {
			c.next()
			for c.kind == kindWord {
				c.next()
			}
			if c.kind != kindNewline && (c.kind != kindOp || c.text != ";") {
				c.unexpected("")
			}
			c.next()
		} else if !newline && c.kind == kindOp && c.text == ";" {
			c.next()
		}
	}
	c.newlines()
	end := "done"
	if c.kind == kindWord && c.text == "{" && !c.almquist {
		end = "}"
		c.expectWord("{")
	} else {
		c.expectWord("do")
		if c.err != nil && c.freebsd {
			c.err.expecting = ""
		}
	}
	c.block(end)
}

// nameChars are what a variable's name is made of.
const nameChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"

func (c *checker) caseCommand() {
	c.opens = append(c.opens, opening{c.text, c.text, c.at})
	c.next()
	if c.kind != kindWord {
		c.unexpected("word")
	}
	c.next()
	c.newlines()
	before := c.err
	c.expectWord("in")
	if c.err != nil && before == nil && c.freebsd && !c.netbsd {
		c.err.message = `expecting "in"`
	}
	c.newlines()
	for c.err == nil && (c.kind != kindWord || c.text != "esac") {
		if c.kind == kindOp && c.text == "(" {
			c.next()
		}
		for c.err == nil {
			if c.kind != kindWord && !c.almquist {
				c.fresh = false
				c.unexpected("")
			}
			if c.kind != kindOp || c.text != ")" {
				c.next()
			}
			if c.kind != kindOp || c.text != "|" {
				break
			}
			c.next()
		}
		c.expectClose()
		c.next()
		c.newlines()
		if c.ksh && c.kind == kindOp && c.text == ";&" {
			c.text = ";"
			c.unexpected("")
		}
		if !c.ends() || c.kind == kindWord && c.text != "esac" {
			c.list(false, true)
		}
		if c.kind == kindWord && c.text == "esac" {
			break
		}
		if c.freebsd && c.text == ";;&" { // ;; and, for a pattern, &
			c.off--
		}
		if c.kind != kindOp || !strings.HasPrefix(c.text, ";;") && c.text != ";&" {
			c.unexpected(`";;"`)
		}
		c.next()
		c.newlines()
	}
	c.expectWord("esac")
}

func (c *checker) testCommand() {
	c.opens = append(c.opens, opening{c.text, c.text, c.at})
	for c.err == nil {
		c.next()
		switch {
		case c.kind == kindWord && c.text == "]]":
			c.next()
			return
		case c.kind == kindWord && c.text == "=~":
			// The expression may hold what are operators elsewhere.
			for c.off < len(c.src) && (c.src[c.off] == ' ' || c.src[c.off] == '\t') {
				c.off++
			}
			for depth := 0; c.off < len(c.src) && c.src[c.off] != '\n' && (depth > 0 || c.src[c.off] != ' '); c.off++ {
				switch c.src[c.off] {
				case '(':
					depth++
				case ')':
					depth--
				case '\\':
					c.off++
				default:
				}
			}
			c.off = min(c.off, len(c.src))
		case c.kind == kindEOF, c.kind == kindOp && (c.text[0] == ';' || c.text == "&"):
			c.unexpected(`"]]"`)
		default:
		}
	}
}

func (c *checker) redirect() {
	op := c.text
	c.next()
	if c.kind != kindWord {
		c.fresh = true
		if c.kind == kindEOF && c.bash { // which reads a newline there
			c.kind = kindNewline
		}
		if c.freebsd {
			c.unexpected("word")
		}
		c.unexpected("")
		return
	}
	if (op == ">&" || op == "<&") && c.almquist && c.text != "-" && strings.Trim(c.text, "0123456789") != "" &&
		!strings.ContainsAny(c.text, "$`'\"\\") {
		c.fail(grammarError{token: c.text, message: "Bad fd number"})
	}
	if op == "<<" || op == "<<-" {
		delim := unescape(strings.NewReplacer(`"`, "", "'", "").Replace(c.text))
		c.docs = append(c.docs, checkedDoc{delim, op == "<<-"})
	}
	c.next()
}

// declares are the commands whose arguments can be arrays.
var declares = []string{"alias", "declare", "eval", "export", "float", "integer", "let", "local", "nameref", "readonly", "typeset"}

func (c *checker) simple(redirected bool) {
	words := 0
	defer func() { c.plain = false }()
	if c.ksh && !redirected && c.kind == kindOp && c.text == ";" { // a command of no words
		c.edits = append(c.edits, edit{at: c.off - 1, add: ":"})
		return
	}
	for c.err == nil {
		c.fresh = false
		switch {
		case c.kind == kindRedir:
			c.redirect()
			redirected = true
			continue
		case c.kind == kindWord:
			if !c.assign || words > 0 {
				if words == 0 {
					known := declares
					if c.ksh {
						known = []string{"export", "float", "integer", "nameref", "readonly", "typeset"}
					}
					c.plain = !slices.Contains(known, c.text)
				}
				words++
			} else {
				redirected = true // which is command enough
			}
			named := words == 0 // and so an assignment
			c.next()
			if c.freebsd && named && c.kind == kindOp && c.text == "(" {
				c.next()
				c.expectClose()
				c.fail(grammarError{token: ")", message: "Bad function name"})
			}
			continue
		case c.kind == kindOp && c.text == "(" && words == 1 && !redirected:
			c.plain = false
			if c.ksh && !strings.HasPrefix(strings.TrimLeft(c.src[c.off:], " \t"), ")") {
				c.unexpected("")
				return
			}
			c.next()
			c.expectClose()
			c.next()
			c.newlines()
			if c.bash && c.kind == kindWord && !c.reserved() {
				c.unexpected("")
			}
			c.command()
			return
		default:
		}
		break
	}
	if words == 0 && !redirected {
		c.fresh = true
		c.unexpected("")
	}
}
