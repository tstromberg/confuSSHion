package posixcmd

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// regexSyntax says how a POSIX regular expression is written.
type regexSyntax struct {
	extended bool // as for grep -E, rather than basic
	plain    bool // without GNU's extensions, such as \+, \| and \w
	bsd      bool // the BSDs' libc reads it, which forgives little
	sed      bool // \n and \t are characters, and operators need an operand
}

// regexFault is what is wrong with a regular expression.
type regexFault int

const (
	regexOK          regexFault = iota
	regexUnsupported            // it may be right, but package regexp can't match it
	regexParen
	regexCloseParen
	regexBracket
	regexClass
	regexRange
	regexBrace
	regexCount
	regexBig
	regexBackslash
	regexRepeat
	regexBackref
	regexEmpty
)

// regexFaults is what glibc and the BSDs' libc say of each.
var regexFaults = [...]struct{ gnu, bsd string }{
	regexOK:          {"Success", "no error"},
	regexUnsupported: {"Memory exhausted", "out of memory"},
	regexParen:       {`Unmatched ( or \(`, "parentheses not balanced"},
	regexCloseParen:  {`Unmatched ) or \)`, "parentheses not balanced"},
	regexBracket:     {"Unmatched [, [^, [:, [., or [=", "brackets ([ ]) not balanced"},
	regexClass:       {"Invalid character class name", "invalid character class"},
	regexRange:       {"Invalid range end", "invalid character range"},
	regexBrace:       {`Unmatched \{`, "braces not balanced"},
	regexCount:       {`Invalid content of \{\}`, "invalid repetition count(s)"},
	regexBig:         {"Regular expression too big", "invalid repetition count(s)"},
	regexBackslash:   {"Trailing backslash", `trailing backslash (\)`},
	regexRepeat:      {"Invalid preceding regular expression", "repetition-operator operand invalid"},
	regexBackref:     {"Invalid back reference", "invalid backreference number"},
	regexEmpty:       {"Invalid regular expression", "empty (sub)expression"},
}

func (f regexFault) gnu() string { return regexFaults[f].gnu }

func (f regexFault) bsd() string { return regexFaults[f].bsd }

// compile compiles pat to match as POSIX says, the longest of the leftmost
// matches. It reports what it has no way to match, such as back-references,
// as regexUnsupported.
func (s regexSyntax) compile(pat string, ignoreCase bool) (*regexp.Regexp, regexFault) {
	expr, fault := s.translate(pat)
	if fault != regexOK {
		return nil, fault
	}
	if ignoreCase {
		expr = "(?i:" + expr + ")"
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, regexUnsupported // it nests or repeats too much
	}
	re.Longest()
	return re, regexOK
}

// maxPattern is the longest regular expression that is translated, as the
// time it takes grows with the square of the length.
const maxPattern = 8 << 10

// controls are the characters GNU sed has escapes for.
var controls = map[rune]rune{'a': '\a', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t', 'v': '\v'}

// escapes are GNU's, as Go has them.
var escapes = map[rune]string{
	'w': `\w`, 'W': `\W`, 's': `\s`, 'S': `\S`, 'b': `\b`, 'B': `\B`, '<': `\b`, '>': `\b`, '`': `\A`, '\'': `\z`,
}

// A regexWriter writes an expression in the syntax of package regexp.
type regexWriter struct {
	out    []byte
	opened []int // where the groups that are open began in out
	groups int   // how many there have been
	atom   int   // where what a repetition applies to began in out, or -1
	first  bool  // nothing of this alternative has been read
	last   byte  // the repetition just written, { for an interval
}

// add writes an atom.
func (w *regexWriter) add(text string) {
	w.atom, w.first, w.last = len(w.out), false, 0
	w.out = append(w.out, text...)
}

// start writes what begins an alternative.
func (w *regexWriter) start(op byte) {
	w.out = append(w.out, op)
	w.atom, w.first, w.last = -1, true, 0
}

// end writes the end of a group.
func (w *regexWriter) end() {
	w.out = append(w.out, ')')
	w.atom, w.first, w.last = w.opened[len(w.opened)-1], false, 0
	w.opened = w.opened[:len(w.opened)-1]
}

// repeat applies op to the atom. Package regexp refuses a**.
func (w *regexWriter) repeat(op string) {
	if w.last != 0 && w.last != '{' && len(op) == 1 {
		if w.last != op[0] { // any two different ones allow any number
			w.last = '*'
		}
		w.out[len(w.out)-2] = w.last
		return
	}
	w.out = append(append(slices.Insert(w.out, w.atom, []byte("(?:")...), op...), ')')
	w.last = op[0]
}

// empty reports an alternative of nothing, as in a| or (|a).
func (w *regexWriter) empty() bool {
	return w.first && len(w.out) > 0 && w.out[len(w.out)-1] == '|'
}

// translate returns pat in the syntax of package regexp.
func (s regexSyntax) translate(pat string) (string, regexFault) {
	if len(pat) > maxPattern {
		return "", regexUnsupported
	}
	in := []rune(pat)
	w := regexWriter{atom: -1, first: true}
	for i := 0; i < len(in); {
		c, escaped := in[i], false
		i++
		if c == '\\' {
			if i == len(in) {
				return "", regexBackslash
			}
			c, escaped = in[i], true
			i++
		}
		// What is an operator in one syntax is a character in the other.
		special := escaped != s.extended
		extra := special && (s.extended || !s.plain)
		n, fault := 0, regexOK
		switch {
		case special && c == '(':
			w.opened = append(w.opened, len(w.out))
			w.groups++
			w.start('(')
		case special && c == ')' && len(w.opened) > 0:
			if s.bsd && w.empty() {
				return "", regexEmpty
			}
			w.end()
		case special && c == ')' && (!s.extended || s.sed && !s.bsd):
			return "", regexCloseParen
		case extra && c == '|':
			if s.bsd && w.first {
				return "", regexEmpty
			}
			w.start('|')
		case extra && (c == '+' || c == '?'), !escaped && c == '*':
			fault = s.repetition(&w, string(c))
		case special && c == '{':
			n, fault = s.braces(&w, in[i:])
		case escaped:
			fault = s.escape(&w, c)
		case c == '[':
			var class string
			class, n, fault = s.bracket(in[i:])
			w.add(class)
		case c == '.':
			w.add(".")
		case c == '^' && (s.extended || w.first):
			w.add("^")
			if !s.extended || s.strict() {
				w.atom = -1 // in a basic one, a * that follows is a character
			}
		case c == '$' && (s.extended || s.ends(in[i:])):
			w.add("$")
		default:
			w.add(regexp.QuoteMeta(string(c)))
		}
		if fault != regexOK {
			return "", fault
		}
		i += n
	}
	switch {
	case len(w.opened) > 0:
		return "", regexParen
	case s.bsd && w.empty():
		return "", regexEmpty
	default:
		return string(w.out), regexOK
	}
}

// strict reports whether operators without an operand are wrong, rather than
// characters or nothing at all.
func (s regexSyntax) strict() bool { return s.bsd || s.sed }

// repetition writes a *, + or ?.
func (s regexSyntax) repetition(w *regexWriter, op string) regexFault {
	switch {
	case s.bsd && w.last != 0, w.atom < 0 && s.extended && s.strict():
		return regexRepeat
	case w.atom >= 0:
		w.repeat(op)
	case !s.extended:
		w.add(regexp.QuoteMeta(op))
	default: // it is ignored
	}
	return regexOK
}

// braces writes a repetition such as {1,3}, of which in is what follows the
// {. It returns how much of in it read.
func (s regexSyntax) braces(w *regexWriter, in []rune) (n int, fault regexFault) {
	count := len(in) > 0 && (in[0] == ',' || in[0] >= '0' && in[0] <= '9')
	if s.strict() && w.atom < 0 || s.bsd && (w.last != 0 || s.extended && !count) {
		return 0, regexRepeat
	}
	op, n, fault := s.interval(in)
	switch {
	case fault != regexOK && n == 0 && s.extended && !s.strict(), w.atom < 0 && !s.extended:
		w.add(`\{`)
		return 0, regexOK
	case fault != regexOK:
		return 0, fault
	case w.atom >= 0:
		w.repeat(op)
	default: // it is ignored
	}
	return n, regexOK
}

// escape writes \c, where c is no operator.
func (s regexSyntax) escape(w *regexWriter, c rune) regexFault {
	switch {
	case c >= '1' && c <= '9':
		if int(c-'0') > w.groups {
			return regexBackref
		}
		return regexUnsupported
	case s.control(c) != 0:
		w.add(regexp.QuoteMeta(string(s.control(c))))
	case escapes[c] != "" && (!s.plain || c == '<' || c == '>'):
		w.add(escapes[c])
	case s.bsd && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'):
		return regexBackslash
	default:
		w.add(regexp.QuoteMeta(string(c)))
	}
	return regexOK
}

// control returns the character that sed has \c for, or 0. The oldest ones
// have \n alone.
func (s regexSyntax) control(c rune) rune {
	if !s.sed || s.plain && !s.bsd && c != 'n' {
		return 0
	}
	return controls[c]
}

// ends reports whether a $ before rest is at the end of an alternative of a
// basic expression.
func (s regexSyntax) ends(rest []rune) bool {
	return len(rest) == 0 || len(rest) > 1 && rest[0] == '\\' && (rest[1] == ')' || rest[1] == '|' && !s.plain)
}

// interval reads the rest of a repetition such as {1,3}, and returns it and
// its length, which is 0 for what does not look like one.
func (s regexSyntax) interval(in []rune) (op string, n int, fault regexFault) {
	end, limit := "}", 32767
	if !s.extended {
		end = `\}`
	}
	if s.bsd {
		limit = 255
	}
	text, _, found := strings.Cut(string(in), end)
	if !found {
		return "", 0, regexBrace
	}
	lo, hi, ranged := strings.Cut(text, ",")
	if strings.Trim(lo+hi, "0123456789") != "" || lo == "" && (!ranged || s.bsd) {
		return "", 0, regexCount
	}
	n = len(text) + len(end)
	least, most := 0, -1
	var err1, err2 error
	if lo != "" {
		least, err1 = strconv.Atoi(lo)
	}
	if hi != "" {
		most, err2 = strconv.Atoi(hi)
	}
	switch {
	case err1 != nil || err2 != nil || least > limit || most > limit:
		return "", n, regexBig
	case !ranged:
		return fmt.Sprintf("{%d}", least), n, regexOK
	case hi == "":
		return fmt.Sprintf("{%d,}", least), n, regexOK
	case most < least:
		return "", n, regexCount
	default:
		return fmt.Sprintf("{%d,%d}", least, most), n, regexOK
	}
}

var classNames = []string{"alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "xdigit"}

// bracket reads the rest of a bracket expression, in which a backslash is a
// character like others, and returns it and its length.
func (s regexSyntax) bracket(in []rune) (class string, n int, fault regexFault) {
	var out strings.Builder
	out.WriteByte('[')
	i := 0
	if i < len(in) && in[i] == '^' {
		out.WriteByte('^')
		i++
	}
	// char reads one character, which may be written as [.x.] or [=x=].
	char := func() rune {
		switch {
		case i+4 < len(in) && in[i] == '[' && (in[i+1] == '.' || in[i+1] == '=') && in[i+3] == in[i+1] && in[i+4] == ']':
			i += 5
			return in[i-3]
		case in[i] == '\\' && i+1 < len(in) && s.control(in[i+1]) != 0:
			i += 2
			return s.control(in[i-1])
		default:
			i++
			return in[i-1]
		}
	}
	for start := i; i < len(in); {
		if in[i] == ']' && i > start {
			out.WriteByte(']')
			return out.String(), i + 1, regexOK
		}
		if in[i] == '[' && i+1 < len(in) && in[i+1] == ':' {
			name, _, found := strings.Cut(string(in[i+2:]), ":]")
			if !found {
				return "", 0, regexBracket
			}
			if !slices.Contains(classNames, name) {
				return "", 0, regexClass
			}
			out.WriteString("[:" + name + ":]")
			i += len(name) + 4
			continue
		}
		lo := char()
		hi := lo
		ranged := func() bool { return i+1 < len(in) && in[i] == '-' && in[i+1] != ']' }
		if ranged() {
			i++
			hi = char()
		}
		if hi < lo || hi > lo && ranged() { // as in [b-a] and [a-c-e]
			return "", 0, regexRange
		}
		fmt.Fprintf(&out, `\x{%X}-\x{%X}`, lo, hi)
	}
	if s.bsd && len(in) > 1 && in[len(in)-1] == '-' {
		return "", 0, regexRange
	}
	return "", 0, regexBracket
}
