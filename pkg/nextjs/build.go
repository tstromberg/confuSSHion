package nextjs

import (
	"encoding/base64"
	"encoding/hex"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// This file reads the report a payload assembles in a variable, as
// React2Shell reconnaissance does: a string grown with += or an array grown
// with push, from literals, command output, files, and what node knows of
// itself. Nothing is run: commands and file reads go to the persona's
// shell, and anything not understood is left out.

// maxBuildDepth bounds how deeply variables defined in terms of others are
// followed.
const maxBuildDepth = 4

// block is a { } block in the source and what introduces it.
type block struct {
	header      string // the text before the brace, such as "for(var f of [...])"
	open, close int
}

// blocks returns the source's brace blocks, outside strings, comments and
// regular expressions it can recognize.
func (ev *evaluation) blocks() []block {
	if ev.blks != nil {
		return ev.blks
	}
	if !ev.lexed {
		_, ev.nonCode = lexJS(ev.src)
		ev.lexed = true
	}
	src := ev.src
	var stack []int
	ev.blks = []block{}
	si := 0
	for p := 0; p < len(src); p++ {
		for si < len(ev.nonCode) && ev.nonCode[si].end <= p {
			si++
		}
		if si < len(ev.nonCode) && ev.nonCode[si].start <= p {
			p = ev.nonCode[si].end - 1
			continue
		}
		switch src[p] {
		case '{':
			stack = append(stack, len(ev.blks))
			start := strings.LastIndexAny(src[:p], ";{}") + 1
			ev.blks = append(ev.blks, block{open: p, close: len(src), header: strings.TrimSpace(src[start:p])})
		case '}':
			if n := len(stack); n > 0 {
				ev.blks[stack[n-1]].close = p
				stack = stack[:n-1]
			}
		default:
		}
	}
	return ev.blks
}

// stringEnd returns the index of the quote closing the literal at p.
func stringEnd(s string, p int) int {
	q := s[p]
	for i := p + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case q:
			return i
		default:
		}
	}
	return len(s)
}

// inString reports whether p falls inside a string literal, comment, or regex literal.
func (ev *evaluation) inString(p int) bool {
	if !ev.lexed {
		_, ev.nonCode = lexJS(ev.src)
		ev.lexed = true
	}
	return spanContains(ev.nonCode, p)
}

// bindings are the loop variables in scope.
type bindings map[string]string

func (b bindings) with(k, v string) bindings {
	c := make(bindings, len(b)+1)
	maps.Copy(c, b)
	c[k] = v
	return c
}

var (
	forOf      = regexp.MustCompile(`^for\s*\(\s*(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s+of\s*\[(.*)\]\s*\)$`)
	forEntries = regexp.MustCompile(`^for\s*\(\s*(?:var|let|const)\s*\[\s*([A-Za-z_$][\w$]*)\s*,\s*([A-Za-z_$][\w$]*)\s*\]` +
		`\s*of\s*Object\.entries\(.*env.*\)\s*\)`)
	ifHeader = regexp.MustCompile(`^(?:else\s+)?if\s*\((.*)\)$`)
)

// runs returns the loop variables of each time the statement at pos runs,
// or none when it does not run now: in a callback, a catch block, a branch
// not taken, or a loop over values it cannot know.
func (ev *evaluation) runs(pos int, outer bindings, depth int) []bindings {
	all := []bindings{outer}
	blks := ev.blocks()
	for i, b := range blks {
		if b.open >= pos || b.close <= pos {
			continue
		}
		h := b.header
		switch {
		case strings.HasSuffix(h, "=>") || strings.Contains(h, "function") || strings.HasPrefix(h, "catch"):
			return nil
		case strings.HasPrefix(h, "for"):
			all = ev.loop(h, all)
		case strings.HasPrefix(h, "else"):
			if prev := ev.previousIf(blks, i); prev != "" {
				all = filter(all, func(bd bindings) bool { v, known := ev.cond(prev, 0, bd, depth); return known && !v })
			}
			if m := ifHeader.FindStringSubmatch(h); m != nil {
				all = filter(all, func(bd bindings) bool { v, known := ev.cond(m[1], b.open-len(h), bd, depth); return v || !known })
			}
		case strings.HasPrefix(h, "if"):
			if m := ifHeader.FindStringSubmatch(h); m != nil {
				all = filter(all, func(bd bindings) bool { v, known := ev.cond(m[1], b.open-len(h), bd, depth); return v || !known })
			}
		default: // try, object literals, bare blocks
		}
	}
	return all
}

// previousIf returns the condition of the if whose block ends just before
// the else block i.
func (ev *evaluation) previousIf(blks []block, i int) string {
	for j := i - 1; j >= 0; j-- {
		b := blks[j]
		if b.close < blks[i].open && strings.TrimSpace(ev.src[b.close+1:blks[i].open]) == blks[i].header {
			if m := ifHeader.FindStringSubmatch(b.header); m != nil {
				return m[1]
			}
			return ""
		}
	}
	return ""
}

func filter(all []bindings, keep func(bindings) bool) []bindings {
	var out []bindings
	for _, b := range all {
		if keep(b) {
			out = append(out, b)
		}
	}
	return out
}

// loop expands each binding by the values a for...of header iterates.
func (ev *evaluation) loop(h string, all []bindings) []bindings {
	var out []bindings
	if m := forOf.FindStringSubmatch(h); m != nil {
		for _, item := range splitTop(m[2], ',') {
			v, _, ok := jsString(strings.TrimSpace(item))
			if !ok {
				return nil
			}
			for _, b := range all {
				out = append(out, b.with(m[1], jsUnescape(v)))
			}
		}
		return out
	}
	if m := forEntries.FindStringSubmatch(h); m != nil {
		for _, kv := range ev.env() {
			k, v, _ := strings.Cut(kv, "=")
			for _, b := range all {
				out = append(out, b.with(m[1], k).with(m[2], v))
			}
		}
		return out
	}
	return nil
}

var (
	regexTest  = regexp.MustCompile(`^/((?:[^/\\]|\\.)+)/([a-z]*)\.test\(\s*([A-Za-z_$][\w$]*)\s*\)$`)
	platformIs = regexp.MustCompile(`platform\s*(===?|!==?)\s*['"]([a-z0-9]+)['"]`)
)

// cond evaluates an if condition, reporting whether it could.
func (ev *evaluation) cond(c string, at int, b bindings, depth int) (val, known bool) {
	c = trimParens(strings.TrimSpace(c))
	if parts := splitOp(c, "&&"); len(parts) > 1 {
		for _, p := range parts {
			v, k := ev.cond(p, at, b, depth)
			if !k {
				return false, false
			}
			if !v {
				return false, true
			}
		}
		return true, true
	}
	if len(splitOp(c, "||")) > 1 {
		return false, false
	}
	if rest, ok := strings.CutPrefix(c, "!"); ok && !strings.HasPrefix(rest, "=") {
		v, k := ev.cond(rest, at, b, depth)
		return !v, k
	}
	if m := platformIs.FindStringSubmatch(c); m != nil {
		eq := ev.a.platform() == m[2]
		return eq == (m[1][0] == '='), true
	}
	if m := regexTest.FindStringSubmatch(c); m != nil {
		v, bound := b[m[3]]
		flags := ""
		if strings.Contains(m[2], "i") {
			flags = "(?i)"
		}
		re, err := regexp.Compile(flags + m[1])
		if !bound || err != nil {
			return false, false
		}
		return re.MatchString(v), true
	}
	if i := strings.Index(c, "existsSync("); i >= 0 {
		arg := c[i+len("existsSync(") : strings.LastIndexByte(c, ')')]
		return ev.read(ev.expr(arg, at, b, depth+1)) != "", true
	}
	if identifier.FindString(c) == c {
		if v, ok := b[c]; ok {
			return v != "", true
		}
		if def, pos, ok := ev.definition(c, len(ev.src)); ok {
			return ev.expr(def, pos, b, depth+1) != "", true
		}
	}
	return false, false
}

// built returns the value the variable name holds at off, read from the
// statements before off that assign, append, or push to it. An array is
// returned as its items.
func (ev *evaluation) built(name string, off int, b bindings, depth int) (val string, items []string, ok bool) {
	if depth > maxBuildDepth {
		return "", nil, false
	}
	re := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(name) + `\s*(\+=|\.push\(|=)`)
	array := false
	skipped := false
	for _, m := range re.FindAllStringSubmatchIndex(ev.src[:off], -1) {
		op, rhs := ev.src[m[2]:m[3]], m[3]
		if op == "=" && rhs < len(ev.src) && (ev.src[rhs] == '=' || ev.src[rhs] == '>') {
			continue // a comparison or an arrow function
		}
		if ev.inString(m[2]) {
			continue
		}
		at := strings.LastIndex(ev.src[:m[2]], name)
		start := stmtStart(ev.src, at)
		loops, guards := heads(ev.src[start:at])
		runs := ev.runs(m[2], b, depth)
		for _, h := range loops { // for(...)name.push(...), without braces
			runs = ev.loop(h, runs)
		}
		if len(runs) == 0 {
			skipped = true
			continue
		}
		for _, run := range runs {
			if !ev.allow(guards, start, run, depth) {
				continue
			}
			switch op {
			case ".push(":
				ok = true
				end := closing(ev.src, rhs)
				for _, arg := range splitTop(ev.src[rhs:end], ',') {
					items = append(items, ev.expr(arg, rhs, run, depth+1))
				}
				array = true
			case "+=":
				ok = true
				val += ev.expr(ev.src[rhs:exprEnd(ev.src, rhs)], rhs, run, depth+1)
			default:
				e := strings.TrimSpace(ev.src[rhs:exprEnd(ev.src, rhs)])
				if strings.HasPrefix(e, "[") {
					ok = true
					items, array = nil, true
					for _, it := range splitTop(e[1:len(e)-1], ',') {
						if strings.TrimSpace(it) != "" {
							items = append(items, ev.expr(it, rhs, run, depth+1))
						}
					}
					continue
				}
				v, evalOK := ev.evalExpr(e, rhs, run, depth+1)
				val, items, array = v, nil, false
				ok = evalOK
			}
		}
	}
	if skipped && val == "" && len(items) == 0 {
		return "", nil, false
	}
	if array {
		return strings.Join(items, ","), items, ok
	}
	return val, nil, ok
}

// stmtStart returns where the statement holding pos begins: after the
// last ; { or } before it outside parentheses and brackets.
func stmtStart(s string, pos int) int {
	depth := 0
	for p := pos - 1; p >= 0; p-- {
		switch s[p] {
		case ')', ']':
			depth++
		case '(', '[':
			depth--
		case ';', '{', '}':
			if depth <= 0 {
				return p + 1
			}
		default:
		}
	}
	return 0
}

// heads splits the brace-less for(...) and if(...) heads that introduce a
// statement, as in for(const[k,v]of entries)if(test)o.push(k).
func heads(prefix string) (loops, guards []string) {
	for p := strings.TrimSpace(prefix); p != ""; p = strings.TrimSpace(p) {
		kw := ""
		for _, k := range []string{"for", "if", "else"} {
			if strings.HasPrefix(p, k) && (len(p) == len(k) || !isIdent(p[len(k)])) {
				kw = k
			}
		}
		if kw == "else" {
			return nil, []string{"false"} // a brace-less else: not followed
		}
		rest := strings.TrimSpace(p[len(kw):])
		if kw == "" || !strings.HasPrefix(rest, "(") {
			return loops, guards
		}
		end := closing(rest, 1)
		if end >= len(rest) {
			return loops, guards
		}
		if kw == "for" {
			loops = append(loops, "for"+rest[:end+1])
		} else {
			guards = append(guards, rest[1:end])
		}
		p = rest[end+1:]
	}
	return loops, guards
}

// allow reports whether every guard of a statement holds, or cannot be
// told.
func (ev *evaluation) allow(guards []string, at int, b bindings, depth int) bool {
	for _, g := range guards {
		if g == "false" {
			return false
		}
		if v, known := ev.cond(g, at, b, depth); known && !v {
			return false
		}
	}
	return true
}

// definition returns the expression the variable name was last assigned
// before off, as in _nl=String.fromCharCode(10).
func (ev *evaluation) definition(name string, off int) (expr string, pos int, ok bool) {
	re := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(name) + `\s*=`)
	for _, m := range slices.Backward(re.FindAllStringIndex(ev.src[:off], -1)) {
		rhs := m[1]
		if rhs < len(ev.src) && (ev.src[rhs] == '=' || ev.src[rhs] == '>') || ev.inString(rhs) {
			continue
		}
		return ev.src[rhs:exprEnd(ev.src, rhs)], rhs, true
	}
	return "", 0, false
}

// exprEnd returns where the expression starting at p ends: at a ; or , or
// a closing bracket outside brackets, strings, and comments.
func exprEnd(s string, p int) int {
	depth := 0
	for ; p < len(s); p++ {
		switch c := s[p]; c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return p
			}
			depth--
		case ';', ',':
			if depth == 0 {
				return p
			}
		case '\'', '"', '`':
			p = stringEnd(s, p)
		case '/':
			if p+1 < len(s) && s[p+1] == '/' {
				nl := strings.IndexByte(s[p+2:], '\n')
				if nl < 0 {
					return len(s)
				}
				p = p + 2 + nl
			} else if p+1 < len(s) && s[p+1] == '*' {
				end := strings.Index(s[p+2:], "*/")
				if end < 0 {
					return len(s)
				}
				p = p + 2 + end + 1
			}
		default:
		}
	}
	return p
}

// closing returns the index of the bracket closing the one before p.
func closing(s string, p int) int {
	end := exprEnd(s, p)
	for end < len(s) && s[end] == ',' {
		end = exprEnd(s, end+1)
	}
	return end
}

// splitTop splits s at sep outside brackets and strings.
func splitTop(s string, sep byte) []string {
	var parts []string
	depth, last := 0, 0
	for p := 0; p < len(s); p++ {
		switch c := s[p]; {
		case c == '\'' || c == '"' || c == '`':
			p = stringEnd(s, p)
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case c == sep && depth == 0:
			parts = append(parts, s[last:p])
			last = p + 1
		default:
		}
	}
	return append(parts, s[last:])
}

// splitOp splits s at a two-character operator outside brackets and strings.
func splitOp(s, op string) []string {
	var parts []string
	depth, last := 0, 0
	for p := 0; p < len(s); p++ {
		switch c := s[p]; {
		case c == '\'' || c == '"' || c == '`':
			p = stringEnd(s, p)
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case depth == 0 && strings.HasPrefix(s[p:], op):
			parts = append(parts, s[last:p])
			p++
			last = p + 1
		default:
		}
	}
	return append(parts, s[last:])
}

// trimParens removes parentheses wrapping all of s.
func trimParens(s string) string {
	for len(s) > 1 && s[0] == '(' && closing(s, 1) == len(s)-1 {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

// jsUnescape decodes the escapes common in string literals.
func jsUnescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	return strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\r`, "\r", `\\`, `\`, `\'`, `'`, `\"`, `"`, "\\`", "`").Replace(s)
}

var (
	fromCharCode = regexp.MustCompile(`^String\.fromCharCode\(([\d\s,]+)\)$`)
	readFile     = regexp.MustCompile(`readFileSync\(\s*([^,)]+)`)
	sliceCall    = regexp.MustCompile(`\.slice\(\s*0\s*,\s*(\d+)\s*\)`)
	envName      = regexp.MustCompile(`(?:process|\bP)\.env\.([A-Za-z_]\w*)`)
	joinCall     = regexp.MustCompile(`^([A-Za-z_$][\w$]*)\.join\(\s*(.*?)\s*\)$`)
)

// expr evaluates a JavaScript expression in a report: terms joined by +,
// with || taking the first non-empty and ?: taking the first branch.
func (ev *evaluation) expr(e string, at int, b bindings, depth int) string {
	v, _ := ev.evalExpr(e, at, b, depth)
	return v
}

// evalExpr evaluates e and reports whether every term could be resolved
// statically without leaving out unknown expressions.
func (ev *evaluation) evalExpr(e string, at int, b bindings, depth int) (string, bool) {
	e = strings.TrimSpace(e)
	if depth > maxBuildDepth || e == "" {
		return "", false
	}
	if parts := splitTop(e, '+'); len(parts) > 1 {
		var s strings.Builder
		allOK := true
		for _, p := range parts {
			v, ok := ev.evalExpr(p, at, b, depth)
			if !ok {
				allOK = false
			}
			s.WriteString(v)
		}
		return s.String(), allOK
	}
	e = trimParens(e)
	if alts := splitOp(e, "||"); len(alts) > 1 {
		anyOK := false
		for _, alt := range alts {
			v, ok := ev.evalExpr(alt, at, b, depth)
			if ok {
				anyOK = true
			}
			if v != "" {
				return v, ok
			}
		}
		return "", anyOK
	}
	if q := splitTop(e, '?'); len(q) > 1 {
		if branches := splitTop(strings.Join(q[1:], "?"), ':'); len(branches) > 1 {
			return ev.evalExpr(branches[0], at, b, depth)
		}
	}
	return ev.evalTerm(e, at, b, depth)
}

// evalTerm evaluates one operand of a report expression, reporting whether it
// matched a construct the static evaluator understands.
func (ev *evaluation) evalTerm(text string, at int, b bindings, depth int) (string, bool) {
	if v, n, ok := jsString(text); ok && n == len(text) {
		if text[0] == '`' {
			return ev.template(v, strings.Index(ev.src, v)), true
		}
		return jsUnescape(v), true
	}
	if v, ok := b[text]; ok {
		return v, true
	}
	if m := fromCharCode.FindStringSubmatch(text); m != nil {
		var s strings.Builder
		for code := range strings.SplitSeq(m[1], ",") {
			if n, err := strconv.Atoi(strings.TrimSpace(code)); err == nil && n >= 0 && n < 0x110000 {
				s.WriteRune(rune(n))
			}
		}
		return s.String(), true
	}
	if m := joinCall.FindStringSubmatch(text); m != nil {
		if _, items, ok := ev.built(m[1], len(ev.src), b, depth+1); ok && items != nil {
			sep := ","
			if strings.TrimSpace(m[2]) != "" {
				var sepOK bool
				sep, sepOK = ev.evalExpr(m[2], at, b, depth+1)
				if !sepOK {
					return "", false
				}
			}
			return strings.Join(items, sep), true
		}
	}
	for _, enc := range []string{"base64url", "base64", "hex"} {
		if strings.HasSuffix(text, ".toString('"+enc+"')") || strings.HasSuffix(text, `.toString("`+enc+`")`) {
			inner, ok := ev.evalTerm(text[:strings.LastIndex(text, ".toString(")], at, b, depth)
			if !ok {
				return "", false
			}
			return encode(enc, inner), true
		}
	}
	for _, wrap := range []string{"globalThis.Buffer.from(", "Buffer.from(", "String("} {
		if strings.HasPrefix(text, wrap) && closing(text, len(wrap)) == len(text)-1 {
			return ev.evalExpr(text[len(wrap):len(text)-1], at, b, depth)
		}
	}
	if v, ok := ev.evalNodeBuiltin(text, at, b, depth); ok {
		return v, true
	}
	if identifier.FindString(text) == text {
		if v, items, ok := ev.built(text, len(ev.src), b, depth+1); ok {
			if items != nil {
				return strings.Join(items, ","), true
			}
			return v, true
		}
	}
	at = max(0, min(at, len(ev.src)))
	off := strings.Index(ev.src[at:], text)
	if off < 0 {
		return "", false
	}
	if v, ok := ev.known(text, at+off); ok {
		return v, true
	}
	return "", false
}

func (ev *evaluation) evalNodeBuiltin(text string, at int, b bindings, depth int) (string, bool) {
	if m := readFile.FindStringSubmatch(text); m != nil {
		p, ok := ev.evalExpr(m[1], at, b, depth+1)
		if !ok {
			return "", false
		}
		v := ev.read(p)
		if s := sliceCall.FindStringSubmatch(text); s != nil {
			if n, err := strconv.Atoi(s[1]); err == nil && n < len(v) {
				v = v[:n]
			}
		}
		return v, true
	}
	if strings.HasPrefix(text, "Object.entries(") && strings.Contains(text, "env") {
		sep := ","
		if i := strings.LastIndex(text, ".join("); i >= 0 {
			sep = ev.expr(text[i+len(".join("):closing(text, i+len(".join("))], at, b, depth+1)
		}
		return strings.Join(ev.env(), sep), true
	}
	if m := envName.FindStringSubmatch(text); m != nil && envName.FindString(text) == text {
		for _, kv := range ev.env() {
			if k, v, _ := strings.Cut(kv, "="); k == m[1] {
				return v, true
			}
		}
		return "", true
	}
	if !strings.ContainsAny(text, "{};\n") && !strings.Contains(text, "=>") {
		switch {
		case strings.Contains(text, "cpus()"):
			return strconv.Itoa(ev.cpus()), true
		case strings.Contains(text, "totalmem()") && strings.Contains(text, "1073741824"):
			return strconv.Itoa(int((ev.memBytes() + 1<<29) >> 30)), true
		case strings.Contains(text, "totalmem()"):
			return strconv.FormatInt(ev.memBytes(), 10), true
		case strings.HasSuffix(text, ".arch") || strings.HasSuffix(text, "arch()"):
			return ev.arch(), true
		default:
		}
	}
	return "", false
}

func encode(how, s string) string {
	switch how {
	case "base64url":
		return base64.RawURLEncoding.EncodeToString([]byte(s))
	case "hex":
		return hex.EncodeToString([]byte(s))
	default:
		return base64.StdEncoding.EncodeToString([]byte(s))
	}
}

// read returns the contents of the file node would read at p, relative to
// its working directory, or "" when there is none. On Unix external requests
// the shell reads it in the request's one command line; on Windows or local
// requests it reads directly from the simulated VFS.
func (ev *evaluation) read(p string) string {
	if p == "" || strings.ContainsAny(p, "\x00\n") {
		return ""
	}
	if ev.a.windows() {
		target := p
		if len(target) < 2 || target[1] != ':' {
			target = ev.a.join(target)
		}
		if data, err, ok := webapp.ReadFile(ev.r, ev.a.Account.Name, webapp.VFSPath(target)); ok && err == nil {
			return string(data)
		}
		return ""
	}
	if !path.IsAbs(p) {
		p = path.Join(ev.a.Dir, p)
	}
	cleaned := path.Clean(p)
	// To node, /proc/self is its own process, not the shell reading for it.
	if ev.a.PID > 0 && (cleaned == "/proc/self" || strings.HasPrefix(cleaned, "/proc/self/")) {
		cleaned = "/proc/" + strconv.Itoa(ev.a.PID) + strings.TrimPrefix(cleaned, "/proc/self")
	}
	data, cleaned, inside := ev.a.ownText(cleaned)
	if inside {
		return data
	}
	out := ev.need("cat -- " + shellQuote(cleaned) + " 2>/dev/null")
	if out == "" && !ev.dry {
		if data, err, ok := webapp.ReadFile(ev.r, ev.a.Account.Name, cleaned); ok && err == nil {
			return string(data)
		}
	}
	return out
}

// need returns the output of a command node's own work stands for, such
// as a file read, recording it when the evaluation is dry. A dry read
// answers as if the file exists, so what depends on it is listed too.
func (ev *evaluation) need(cmd string) string {
	if ev.dry {
		if _, ok := ev.needs[cmd]; !ok {
			ev.needs[cmd] = ""
			ev.order = append(ev.order, cmd)
		}
		return "?"
	}
	return ev.needs[cmd]
}

// cpus returns os.cpus().length.
func (ev *evaluation) cpus() int {
	if n, err := strconv.Atoi(strings.TrimSpace(ev.need("nproc 2>/dev/null"))); err == nil && n > 0 {
		return n
	}
	return 4
}

// memBytes returns os.totalmem().
func (ev *evaluation) memBytes() int64 {
	out := ev.need("awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null")
	if kb, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64); err == nil && kb > 0 {
		return kb << 10
	}
	return 8 << 30
}

// env returns process.env as KEY=VALUE, in the order node lists it: what
// the service manager set, then the EnvironmentFile, which next start
// loads again.
func (ev *evaluation) env() []string {
	a := ev.a
	var vars []string
	if a.platform() == "win32" {
		userProfile := `C:\Windows\System32\config\systemprofile`
		if !strings.EqualFold(a.Account.Name, "SYSTEM") {
			userProfile = `C:\Users\` + a.Account.Name
		}
		vars = []string{
			"COMPUTERNAME=" + strings.ToUpper(a.Hostname),
			`ComSpec=C:\Windows\system32\cmd.exe`,
			"OS=Windows_NT",
			`Path=C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Program Files\nodejs\`,
			`SystemRoot=C:\Windows`,
			"USERNAME=" + a.Account.Name,
			"USERPROFILE=" + userProfile,
		}
	} else {
		vars = []string{
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + a.Dir,
			"LOGNAME=" + a.Account.Name, "USER=" + a.Account.Name,
		}
		if a.platform() == "linux" {
			vars = append([]string{"LANG=C.UTF-8"}, vars...)
			vars = append(vars, "SHELL=/usr/sbin/nologin", "INVOCATION_ID="+a.hash("invocation")[:32],
				"SYSTEMD_EXEC_PID="+strconv.Itoa(a.PID))
		}
	}
	for line := range strings.SplitSeq(ev.read(a.join(".env.production")), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		if k, v, ok := strings.Cut(line, "="); ok && k != "" && !strings.HasPrefix(k, "#") {
			vars = append(vars, k+"="+strings.Trim(v, `"'`))
		}
	}
	return vars
}

// arch returns process.arch: node's name for the machine uname reports.
func (ev *evaluation) arch() string {
	switch m := strings.TrimSpace(ev.need("uname -m")); m {
	case "x86_64", "amd64", "?", "":
		return "x64"
	case "aarch64", "arm64":
		return "arm64"
	case "loongarch64":
		return "loong64"
	case "i386", "i486", "i586", "i686":
		return "ia32"
	default:
		if strings.HasPrefix(m, "arm") {
			return "arm"
		}
		return m
	}
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// returned returns what code run by Function would return, from its last
// return statement outside callbacks. ok is false when there is no return
// statement or its expression cannot be statically evaluated; sawReturn
// distinguishes an unevaluated return from a script with no top-level return.
func (ev *evaluation) returned() (val string, ok, sawReturn bool) {
	for off := len(ev.src); ; {
		i := strings.LastIndex(ev.src[:off], "return")
		if i < 0 {
			return "", false, false
		}
		off = i
		if i > 0 && isIdent(ev.src[i-1]) || i+6 < len(ev.src) && isIdent(ev.src[i+6]) || ev.inString(i) {
			continue
		}
		if runs := ev.runs(i, bindings{}, 0); len(runs) == 0 {
			continue
		}
		expr := strings.TrimSpace(ev.src[i+6 : exprEnd(ev.src, i+6)])
		if expr == "" {
			return "undefined", true, true
		}
		v, evaluated := ev.evalExpr(expr, i+6, bindings{}, 0)
		return v, evaluated, true
	}
}

func isIdent(c byte) bool {
	return c == '_' || c == '$' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}
