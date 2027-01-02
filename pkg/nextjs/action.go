package nextjs

import (
	"bytes"
	"cmp"
	"compress/flate"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// maxCommands bounds the commands run for one payload.
const maxCommands = 8

// unescapeJS undoes the JSON and JavaScript string escaping that wraps code
// in a Flight body, so quotes around a command can be found.
func unescapeJS(s string) string {
	return strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\'`, `'`, `'`, `'`, `"`, `"`, `\x27`, `'`).Replace(s)
}

// actionSource returns the JavaScript an action payload carries: the
// _prefix string of a React2Shell Flight body, decoded as JSON, or else the
// body with its escaping undone.
func actionSource(body []byte) string {
	if _, rest, ok := bytes.Cut(body, []byte(`"_prefix":`)); ok {
		var js string
		if err := json.NewDecoder(bytes.NewReader(rest)).Decode(&js); err == nil && js != "" {
			return js
		}
	}
	return unescapeJS(string(body))
}

// nodeCall is one command the JavaScript would start through child_process.
type nodeCall struct {
	cmd     string // as a shell command line
	v       string // the variable its result is assigned to, if any
	source  string // inert source evidence for a dynamic call
	pos     int    // where the call is in the source
	trim    bool   // whether its statement trims the result
	dynamic bool   // the argument is an expression, not a complete literal
}

// assignment matches an assignment, "var res=" or "_out+=", but not a
// comparison or an arrow function.
var assignment = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*\+?=($|[^=>])`)

// assignedVar returns the variable the statement holding the call at pos
// assigns to: its first assignment, as in _out+='User: '+execSync('id -un').
func assignedVar(src string, pos int) string {
	stmt := src[strings.LastIndexByte(src[:pos], ';')+1 : pos]
	for _, m := range assignment.FindAllStringSubmatchIndex(stmt, -1) {
		if m[2] == 0 || !strings.ContainsRune("!=<>", rune(stmt[m[2]-1])) {
			return stmt[m[2]:m[3]]
		}
	}
	return ""
}

// nodeCalls returns, in source order, the commands the JavaScript in src
// would start through child_process, up to maxCommands. Repeated calls are
// kept because they can have side effects or return different values.
func nodeCalls(src string) []nodeCall {
	toks, _ := lexJS(src)
	return nodeCallsFromTokens(src, toks)
}

var cpMethodNames = map[string]bool{
	"execSync":     true,
	"exec":         true,
	"spawnSync":    true,
	"spawn":        true,
	"execFileSync": true,
	"execFile":     true,
}

func isConventionalCPName(name string) bool {
	switch name {
	case "cp", "_cp", "child_process", "childProcess", "childProc":
		return true
	default:
		return false
	}
}

func isChildProcessModule(src string, tok jsTok) bool {
	if tok.kind != tokString {
		return false
	}
	v, _, ok := jsString(src[tok.start:tok.end])
	if !ok {
		return false
	}
	v = jsUnescape(v)
	return v == "child_process" || v == "node:child_process"
}

func matchingClose(src string, toks []jsTok, openIdx int, openStr, closeStr string) int {
	depth := 0
	for i := openIdx; i < len(toks); i++ {
		if toks[i].kind != tokPunct {
			continue
		}
		switch src[toks[i].start:toks[i].end] {
		case openStr:
			depth++
		case closeStr:
			depth--
			if depth == 0 {
				return i
			}
		default:
		}
	}
	return -1
}

func matchingOpen(src string, toks []jsTok, closeIdx int, openStr, closeStr string) int {
	depth := 0
	for i := closeIdx; i >= 0; i-- {
		if toks[i].kind != tokPunct {
			continue
		}
		switch src[toks[i].start:toks[i].end] {
		case closeStr:
			depth++
		case openStr:
			depth--
			if depth == 0 {
				return i
			}
		default:
		}
	}
	return -1
}

func callArgsContainCP(src string, toks []jsTok, openParenIdx int) bool {
	closeIdx := matchingClose(src, toks, openParenIdx, "(", ")")
	if closeIdx < 0 {
		return false
	}
	for i := openParenIdx + 1; i < closeIdx; i++ {
		if isChildProcessModule(src, toks[i]) {
			return true
		}
	}
	return false
}

func isDotPunct(src string, tok jsTok) bool {
	if tok.kind != tokPunct {
		return false
	}
	t := src[tok.start:tok.end]
	return t == "." || t == "?."
}

func parseDestructuredCP(src string, toks []jsTok, openBrace, closeBrace int, isImport bool, cpFuncs map[string]string) {
	sepKind := tokPunct
	sepText := ":"
	if isImport {
		sepKind = tokIdent
		sepText = "as"
	}
	for idx := openBrace + 1; idx < closeBrace; idx++ {
		if toks[idx].kind != tokIdent {
			continue
		}
		orig := src[toks[idx].start:toks[idx].end]
		alias := orig
		if idx+2 < closeBrace && toks[idx+1].kind == sepKind &&
			src[toks[idx+1].start:toks[idx+1].end] == sepText && toks[idx+2].kind == tokIdent {
			alias = src[toks[idx+2].start:toks[idx+2].end]
			idx += 2
		}
		if cpMethodNames[orig] {
			cpFuncs[alias] = orig
		}
	}
}

func collectImportCP(src string, toks []jsTok, idx int, cpModules map[string]bool, cpFuncs map[string]string) {
	for end := idx + 1; end < len(toks) && end < idx+32; end++ {
		if toks[end].kind != tokIdent || src[toks[end].start:toks[end].end] != "from" ||
			end+1 >= len(toks) || !isChildProcessModule(src, toks[end+1]) {
			continue
		}
		if idx+1 >= end {
			return
		}
		switch {
		case toks[idx+1].kind == tokIdent:
			cpModules[src[toks[idx+1].start:toks[idx+1].end]] = true
		case idx+3 < end && toks[idx+1].kind == tokPunct && src[toks[idx+1].start:toks[idx+1].end] == "*" &&
			toks[idx+2].kind == tokIdent && src[toks[idx+2].start:toks[idx+2].end] == "as" && toks[idx+3].kind == tokIdent:
			cpModules[src[toks[idx+3].start:toks[idx+3].end]] = true
		case toks[idx+1].kind == tokPunct && src[toks[idx+1].start:toks[idx+1].end] == "{":
			if closeB := matchingClose(src, toks, idx+1, "{", "}"); closeB > 0 && closeB < end {
				parseDestructuredCP(src, toks, idx+1, closeB, true, cpFuncs)
			}
		default:
		}
		return
	}
}

func walkBackCallee(src string, toks []jsTok, start int) int {
	pos := start
	for pos >= 0 {
		if toks[pos].kind == tokIdent {
			pos--
			continue
		}
		if toks[pos].kind != tokPunct {
			break
		}
		switch src[toks[pos].start:toks[pos].end] {
		case ".", "?.":
			pos--
		case "]":
			openB := matchingOpen(src, toks, pos, "[", "]")
			if openB < 0 {
				return pos
			}
			pos = openB - 1
		case ")":
			openP := matchingOpen(src, toks, pos, "(", ")")
			if openP < 0 {
				return pos
			}
			pos = openP - 1
		default:
			return pos
		}
	}
	return pos
}

func collectRequireCP(src string, toks []jsTok, openParen int, cpModules map[string]bool, cpFuncs map[string]string) {
	eqIdx := walkBackCallee(src, toks, openParen-1)
	if eqIdx <= 0 || toks[eqIdx].kind != tokPunct || src[toks[eqIdx].start:toks[eqIdx].end] != "=" {
		return
	}
	// Handle chained property assignment such as require('child_process').execSync.
	closeP := matchingClose(src, toks, openParen, "(", ")")
	if closeP > 0 && closeP+2 < len(toks) && isDotPunct(src, toks[closeP+1]) && toks[closeP+2].kind == tokIdent {
		method := src[toks[closeP+2].start:toks[closeP+2].end]
		notCalled := closeP+3 >= len(toks) || toks[closeP+3].kind != tokPunct || src[toks[closeP+3].start:toks[closeP+3].end] != "("
		if cpMethodNames[method] && toks[eqIdx-1].kind == tokIdent && notCalled {
			cpFuncs[src[toks[eqIdx-1].start:toks[eqIdx-1].end]] = method
			return
		}
	}
	lhs := toks[eqIdx-1]
	if lhs.kind == tokIdent {
		cpModules[src[lhs.start:lhs.end]] = true
	} else if lhs.kind == tokPunct && src[lhs.start:lhs.end] == "}" {
		if openB := matchingOpen(src, toks, eqIdx-1, "{", "}"); openB >= 0 {
			parseDestructuredCP(src, toks, openB, eqIdx-1, false, cpFuncs)
		}
	}
}

// collectCPBindings finds variables bound to the child_process module
// (cpModules) and functions destructured/aliased from it (cpFuncs).
func collectCPBindings(src string, toks []jsTok) (cpModules map[string]bool, cpFuncs map[string]string) {
	cpModules = map[string]bool{}
	cpFuncs = map[string]string{}

	for idx := range toks {
		if toks[idx].kind == tokIdent && src[toks[idx].start:toks[idx].end] == "import" {
			collectImportCP(src, toks, idx, cpModules, cpFuncs)
			continue
		}
		if toks[idx].kind == tokPunct && src[toks[idx].start:toks[idx].end] == "(" && callArgsContainCP(src, toks, idx) {
			collectRequireCP(src, toks, idx, cpModules, cpFuncs)
		}
	}

	// Second pass: destructuring or method aliasing from a known child_process binding.
	for idx := 1; idx+1 < len(toks); idx++ {
		if toks[idx].kind != tokPunct || src[toks[idx].start:toks[idx].end] != "=" || toks[idx+1].kind != tokIdent {
			continue
		}
		rname := src[toks[idx+1].start:toks[idx+1].end]
		if !cpModules[rname] && !isConventionalCPName(rname) {
			continue
		}
		if toks[idx-1].kind == tokPunct && src[toks[idx-1].start:toks[idx-1].end] == "}" {
			if openB := matchingOpen(src, toks, idx-1, "{", "}"); openB >= 0 {
				parseDestructuredCP(src, toks, openB, idx-1, false, cpFuncs)
			}
			continue
		}
		if toks[idx-1].kind == tokIdent && idx+3 < len(toks) && isDotPunct(src, toks[idx+2]) && toks[idx+3].kind == tokIdent {
			method := src[toks[idx+3].start:toks[idx+3].end]
			notCalled := idx+4 >= len(toks) || toks[idx+4].kind != tokPunct || src[toks[idx+4].start:toks[idx+4].end] != "("
			if cpMethodNames[method] && notCalled {
				cpFuncs[src[toks[idx-1].start:toks[idx-1].end]] = method
			}
		}
	}
	return cpModules, cpFuncs
}

func bracketContainsCP(src string, toks []jsTok, closeBracket int) bool {
	openB := matchingOpen(src, toks, closeBracket, "[", "]")
	if openB < 0 {
		return false
	}
	for k := openB + 1; k < closeBracket; k++ {
		if isChildProcessModule(src, toks[k]) {
			return true
		}
	}
	return false
}

func cpDotReceiverAccepted(src string, toks []jsTok, recvIdx int, method string, cpModules map[string]bool) bool {
	recv := toks[recvIdx]
	unambiguous := method != "exec" && method != "spawn"
	switch recv.kind {
	case tokPunct:
		switch src[recv.start:recv.end] {
		case ")":
			openP := matchingOpen(src, toks, recvIdx, "(", ")")
			return openP >= 0 && callArgsContainCP(src, toks, openP)
		case "]":
			return bracketContainsCP(src, toks, recvIdx) || unambiguous
		default:
			return false
		}
	case tokIdent:
		rname := src[recv.start:recv.end]
		return cpModules[rname] || isConventionalCPName(rname) || unambiguous
	default:
		return false
	}
}

func resolveCPCall(src string, toks []jsTok, idx int, cpModules map[string]bool, cpFuncs map[string]string) string {
	// Skip function declarations and method definitions.
	if idx > 0 && toks[idx-1].kind == tokIdent && src[toks[idx-1].start:toks[idx-1].end] == "function" {
		return ""
	}
	if closeP := matchingClose(src, toks, idx+1, "(", ")"); closeP > 0 && closeP+1 < len(toks) &&
		toks[closeP+1].kind == tokPunct && src[toks[closeP+1].start:toks[closeP+1].end] == "{" {
		return ""
	}
	name := src[toks[idx].start:toks[idx].end]
	if idx >= 2 && isDotPunct(src, toks[idx-1]) {
		if !cpMethodNames[name] || !cpDotReceiverAccepted(src, toks, idx-2, name, cpModules) {
			return ""
		}
		return name
	}
	if canon, ok := cpFuncs[name]; ok {
		return canon
	}
	if cpMethodNames[name] && name != "exec" {
		return name
	}
	return ""
}

func nodeCallsFromTokens(src string, toks []jsTok) []nodeCall {
	return nodeCallsFromTokensDepth(src, toks, 0)
}

func nodeCallsFromTokensDepth(src string, toks []jsTok, depth int) []nodeCall {
	cpModules, cpFuncs := collectCPBindings(src, toks)
	var calls []nodeCall
	for idx := 0; idx+1 < len(toks); idx++ {
		// Recurse into Function`...` tagged template literals (e.g. Vite glob
		// exploits) when they carry literal JavaScript code.
		if depth < 2 && toks[idx].kind == tokIdent && src[toks[idx].start:toks[idx].end] == "Function" && toks[idx+1].kind == tokString {
			raw := src[toks[idx+1].start:toks[idx+1].end]
			if len(raw) >= 2 && raw[0] == '`' && raw[len(raw)-1] == '`' {
				inner := jsUnescape(raw[1 : len(raw)-1])
				innerToks, _ := lexJS(inner)
				for _, c := range nodeCallsFromTokensDepth(inner, innerToks, depth+1) {
					c.pos += toks[idx+1].start + 1
					calls = append(calls, c)
				}
				continue
			}
		}
		if toks[idx].kind != tokIdent || toks[idx+1].kind != tokPunct || src[toks[idx+1].start:toks[idx+1].end] != "(" {
			continue
		}
		canon := resolveCPCall(src, toks, idx, cpModules, cpFuncs)
		if canon == "" {
			continue
		}

		pos, end := toks[idx].start, toks[idx+1].end
		argv, dynamic := jsArgs(src[end:])
		if dynamic {
			calls = append(calls, nodeCall{
				pos: pos, v: assignedVar(src, pos), dynamic: true,
				source: callEvidence(src[pos:min(len(src), pos+2048)], end-pos),
			})
			continue
		}
		if len(argv) == 0 {
			continue
		}
		call := nodeCall{cmd: argv[0], pos: pos} // exec and execSync run a shell
		if canon != "exec" && canon != "execSync" {
			call.cmd = argvCommand(argv)
		}
		call.v = assignedVar(src, pos)
		stmt := src[end:]
		if j := strings.IndexAny(stmt, ";\n"); j >= 0 {
			stmt = stmt[:j]
		}
		call.trim = strings.Contains(stmt, ".trim()")
		calls = append(calls, call)
		if len(calls) >= maxCommands {
			break
		}
	}
	slices.SortFunc(calls, func(a, b nodeCall) int { return cmp.Compare(a.pos, b.pos) })
	return calls[:min(len(calls), maxCommands)]
}

func callEvidence(src string, firstArg int) string {
	depth := 1
	var quote byte
	for i := firstArg; i < len(src); i++ {
		c := src[i]
		if quote != 0 {
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			default:
			}
			continue
		}
		switch c {
		case '\'', '"', 0x60:
			quote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return src[:i+1]
			}
		default:
		}
	}
	return src
}

// ChildProcessCommands returns, in source order, the shell commands the
// JavaScript in src would start through child_process with literal
// arguments, for other Node.js decoys. src is read, never run.
func ChildProcessCommands(src string) []string {
	var cmds []string
	for _, c := range nodeCalls(src) {
		if !c.dynamic {
			cmds = append(cmds, c.cmd)
		}
	}
	return cmds
}

// ActionCommands returns the shell commands a server action payload, such
// as a React2Shell Flight body, would start through child_process, for
// listeners that receive one without running Next.js. body is read, never run.
func ActionCommands(body []byte) []string { return ChildProcessCommands(actionSource(body)) }

// nodeCommand returns the first command the JavaScript in src would start,
// or "".
func nodeCommand(src string) string {
	for _, c := range nodeCalls(src) {
		if !c.dynamic {
			return c.cmd
		}
	}
	return ""
}

// jsArgs reads the leading string literals of a call's argument list: a
// first string, then optionally an array of strings, as in
// spawn("sh", ["-c", "id"]).
func jsArgs(s string) (argv []string, dynamic bool) {
	s = strings.TrimLeft(s, " \t\n")
	first, n, ok := constArg(s)
	if !ok {
		return nil, s != "" && s[0] != ')'
	}
	argv = []string{first}
	rest := strings.TrimLeft(s[n:], " \t\n")
	if strings.HasPrefix(rest, ")") {
		return argv, false
	}
	if rest, ok = strings.CutPrefix(rest, ","); !ok {
		return nil, true
	}
	rest = strings.TrimLeft(rest, " \t\n")
	if rest, ok = strings.CutPrefix(rest, "["); !ok {
		return argv, false
	}
	for {
		rest = strings.TrimLeft(rest, " \t\n,")
		if strings.HasPrefix(rest, "]") {
			return argv, false
		}
		arg, n, ok := constArg(rest)
		if !ok {
			return nil, true
		}
		argv = append(argv, arg)
		rest = strings.TrimLeft(rest[n:], " \t\n")
		if !strings.HasPrefix(rest, "]") && !strings.HasPrefix(rest, ",") {
			return nil, true
		}
	}
}

// constArg reads the static string value of the argument expression at the
// start of s: a string literal, a "+"-concatenation of static terms, or an
// atob()/Buffer.from() decode of one, as node would compute it before
// passing it to execSync. n is the bytes the expression spans in s. A term
// that is not statically known, such as a bare identifier, makes it fail, so
// the call stays dynamic.
func constArg(s string) (val string, n int, ok bool) {
	n = exprEnd(s, 0)
	if strings.TrimSpace(s[:n]) == "" {
		return "", 0, false
	}
	v, ok := evalConst(s[:n], 0)
	return v, n, ok
}

// evalConst computes the value of a "+"-concatenation of static terms.
func evalConst(expr string, depth int) (string, bool) {
	if depth > 8 {
		return "", false
	}
	var b strings.Builder
	for _, part := range splitTop(expr, '+') {
		v, ok := evalConstTerm(strings.TrimSpace(part), depth)
		if !ok {
			return "", false
		}
		b.WriteString(v)
	}
	return b.String(), true
}

// evalConstTerm computes one static term: a string literal, or a decode of
// one through atob() or Buffer.from(...).toString().
func evalConstTerm(t string, depth int) (string, bool) {
	if t == "" || depth > 8 {
		return "", false
	}
	if v, ln, ok := jsString(t); ok && strings.TrimSpace(t[ln:]) == "" {
		if t[0] == '`' && strings.Contains(v, "${") {
			return "", false
		}
		return jsUnescape(v), true
	}
	t = strings.TrimPrefix(t, "globalThis.")
	if args, rest, ok := callOf(t, "atob"); ok && strings.TrimSpace(rest) == "" {
		data, ok := evalConst(args, depth+1)
		if !ok {
			return "", false
		}
		return decode("base64", strings.TrimSpace(data))
	}
	if args, rest, ok := callOf(t, "Buffer.from"); ok {
		parts := splitTop(args, ',')
		data, ok := evalConst(parts[0], depth+1)
		if !ok {
			return "", false
		}
		srcEnc := "utf8"
		if len(parts) >= 2 {
			e, ok := evalConst(parts[1], depth+1)
			if !ok {
				return "", false
			}
			srcEnc = strings.ToLower(e)
		}
		raw, ok := decode(srcEnc, strings.TrimSpace(data))
		if !ok {
			return "", false
		}
		rest = strings.TrimSpace(rest)
		if rest == "" {
			return raw, true // coerced to a string where it is used
		}
		if dstArgs, after, ok := callOf(rest, ".toString"); ok && strings.TrimSpace(after) == "" {
			dst := "utf8"
			if s := strings.TrimSpace(dstArgs); s != "" {
				if e, ok := evalConst(s, depth+1); ok {
					dst = strings.ToLower(e)
				}
			}
			return recode(raw, dst), true
		}
	}
	return "", false
}

// callOf reports whether t is a call of name, returning the argument text
// between its parentheses and whatever follows the closing one.
func callOf(t, name string) (args, rest string, ok bool) {
	if !strings.HasPrefix(t, name) || len(t) <= len(name) || t[len(name)] != '(' {
		return "", "", false
	}
	shut := matchParen(t, len(name))
	if shut < 0 {
		return "", "", false
	}
	return t[len(name)+1 : shut], t[shut+1:], true
}

// matchParen returns the index of the bracket closing the one at open, aware
// of strings, or -1.
func matchParen(s string, open int) int {
	depth := 0
	for p := open; p < len(s); p++ {
		switch s[p] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return p
			}
		case '\'', '"', '`':
			p = stringEnd(s, p)
		default:
		}
	}
	return -1
}

// decode returns the bytes a buffer holds for data read in encoding enc, as
// Buffer.from and atob read them.
func decode(enc, data string) (string, bool) {
	switch enc {
	case "base64", "base64url":
		for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := e.DecodeString(data); err == nil {
				return string(b), true
			}
		}
		return "", false
	case "hex":
		b, err := hex.DecodeString(data)
		return string(b), err == nil
	case "utf8", "utf-8", "latin1", "binary", "ascii", "":
		return data, true
	default:
		return "", false
	}
}

// recode renders raw bytes as Buffer.toString(dst) does.
func recode(raw, dst string) string {
	switch dst {
	case "base64", "base64url", "hex":
		return encode(dst, raw)
	default:
		return raw
	}
}

// jsString decodes the quoted or template string literal at the start of s.
// A template literal is taken as written; its ${} expressions are not run.
func jsString(s string) (val string, n int, ok bool) {
	if s == "" || !strings.ContainsRune(`'"`+"`", rune(s[0])) {
		return "", 0, false
	}
	end := stringEnd(s, 0)
	if end >= len(s) {
		return "", 0, false
	}
	return s[1:end], end + 1, true
}

// argvCommand turns an argv into a command line, unwrapping "sh -c SCRIPT".
func argvCommand(argv []string) string {
	name := argv[0][strings.LastIndexByte(argv[0], '/')+1:]
	if len(argv) >= 3 && argv[1] == "-c" && slices.Contains([]string{"sh", "bash", "dash", "ash", "ksh", "zsh"}, name) {
		return argv[2]
	}
	quoted := make([]string, len(argv))
	for i, a := range argv {
		if a == "" || strings.ContainsAny(a, " \t\n'\"\\$`|&;<>(){}*?[]#~!") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		quoted[i] = a
	}
	return strings.Join(quoted, " ")
}

// script joins commands into one command line for the shell node's
// child_process uses, with marker echoed between them so that their
// outputs can be told apart.
func script(cmds []string, marker string, windows bool) string {
	sep := "\necho " + marker + "\n"
	if windows {
		sep = " & echo " + marker + " & "
	}
	return strings.Join(cmds, sep)
}

// splitOutput splits the output of script(cmds, marker) into n outputs.
func splitOutput(out, marker string, n int) []string {
	parts := strings.SplitN(out, marker, n)
	for i := 1; i < len(parts); i++ {
		parts[i] = strings.TrimPrefix(strings.TrimPrefix(parts[i], "\r"), "\n")
	}
	for len(parts) < n {
		parts = append(parts, "")
	}
	return parts
}

// evaluation is what an action's JavaScript would compute: the outputs of
// the commands it started, and the values node reports about itself.
type evaluation struct {
	a        *App
	r        *http.Request
	needs    map[string]string // node's own reads, as shell commands, and their output
	src      string
	stderr   string // stderr from the simulated command batch
	sid      string // session ID returned by the runner, if any
	calls    []nodeCall
	outs     []string
	blks     []block
	nonCode  []jsSpan // sorted non-code spans (strings, comments, regexes)
	order    []string // needs, in the order first asked for
	exitCode int      // exit code from the simulated command batch
	lexed    bool
	dry      bool // listing needs rather than answering them
}

// evaluate runs what the JavaScript in src would start, and what node
// would read for it, in one command line, then calls result to compute the
// answer. A first, dry, call of result learns what node would read.
func (a *App) evaluate(r *http.Request, run webapp.Runner, method, src, observation string, result func(*evaluation)) {
	toks, nonCode := lexJS(src)
	ev := &evaluation{
		a: a, r: r, src: src, calls: nodeCallsFromTokens(src, toks),
		nonCode: nonCode, lexed: true, needs: map[string]string{}, dry: true,
	}
	ev.outs = make([]string, len(ev.calls))
	result(ev)
	calls := slices.Clone(ev.calls)
	for _, cmd := range ev.order {
		calls = append(calls, nodeCall{cmd: cmd, pos: -1})
	}
	outs, res := a.runCallsResult(r, run, method, calls, observation)
	ev.outs = outs[:len(ev.calls)]
	ev.exitCode = res.ExitCode
	ev.stderr = res.Stderr
	ev.sid = res.SID
	for i, cmd := range ev.order {
		ev.needs[cmd] = outs[len(ev.calls)+i]
	}
	ev.dry = false
	result(ev)
}

// platform returns process.platform on the persona.
func (a *App) platform() string {
	switch a.Init {
	case webapp.FreeBSDRC:
		return "freebsd"
	case webapp.OpenBSDRC:
		return "openbsd"
	case webapp.NetBSDRC:
		return "netbsd"
	case webapp.SMF:
		return "sunos"
	case webapp.AIXInittab:
		return "aix"
	case webapp.HaikuLaunch:
		return "haiku"
	case webapp.WindowsService:
		return "win32"
	case webapp.DarwinLaunchAgent:
		return "darwin"
	default:
		return "linux"
	}
}

// jsGlobals are the global names an expression may use that are never a
// payload's own variable.
var jsGlobals = map[string]bool{
	"encodeURIComponent": true, "encodeURI": true, "Buffer": true, "String": true, "JSON": true,
	"globalThis": true, "process": true, "require": true, "btoa": true, "toString": true,
}

// identifier matches JavaScript identifiers.
var identifier = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

// Only reflect a digest derived from the simulated result of a known call.
var outputDigest = regexp.MustCompile(
	`\bthrow\s+Object\.assign\([^;{}]*,\s*\{\s*digest\s*:\s*Buffer\.from\(\s*String\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\)` +
		`\.toString\(\s*['"]base64['"]\s*\)\s*\}`,
)

func (ev *evaluation) outputDigest() (string, bool) {
	m := outputDigest.FindStringSubmatchIndex(ev.src)
	if m == nil {
		return "", false
	}
	name := ev.src[m[2]:m[3]]
	for i, c := range ev.calls {
		if !c.dynamic && c.pos < m[0] && c.v == name {
			out := ev.outs[i]
			if c.trim {
				out = strings.TrimSpace(out)
			}
			return base64.StdEncoding.EncodeToString([]byte(out)), true
		}
	}
	return "", false
}

// value returns what the JavaScript expression expr, found at off in the
// source, evaluates to, as far as it can be told without running it: the
// output of the commands it calls or reads the results of, or a property
// node reports. Anything else is all the commands' output, so that a probe
// echoing its result back always finds it.
func (ev *evaluation) value(expr string, off int) string {
	if input, ok := ev.compressedInput(strings.TrimSpace(expr), off); ok {
		return rawDeflateBase64URL(input)
	}
	if name := strings.TrimSpace(expr); identifier.FindString(name) == name {
		if v, items, ok := ev.built(name, off, bindings{}, 0); ok {
			if items != nil {
				return strings.Join(items, ",")
			}
			return v
		}
	}
	var parts []string
	out := func(i int) string {
		if ev.calls[i].trim {
			return strings.TrimSpace(ev.outs[i])
		}
		return ev.outs[i]
	}
	for i, c := range ev.calls {
		if c.pos >= off && c.pos < off+len(expr) {
			parts = append(parts, out(i))
		}
	}
	if len(parts) == 0 {
		// A report the payload built up, such as encodeURIComponent(_out).
		for _, id := range identifier.FindAllString(expr, -1) {
			if v, items, ok := ev.built(id, off, bindings{}, 0); ok && !jsGlobals[id] {
				if items != nil {
					v = strings.Join(items, ",")
				}
				parts = append(parts, v)
				break
			}
		}
	}
	if len(parts) == 0 {
		used := map[string]bool{}
		for _, id := range identifier.FindAllString(expr, -1) {
			used[id] = true
		}
		for i, c := range ev.calls {
			if c.v != "" && used[c.v] {
				parts = append(parts, out(i))
			}
		}
	}
	v := strings.Join(parts, "\n")
	if len(parts) == 0 {
		v = ev.property(expr)
	}
	if strings.Contains(expr, ".trim()") {
		v = strings.TrimSpace(v)
	}
	switch {
	case strings.Contains(expr, "encodeURIComponent(") || strings.Contains(expr, "encodeURI("):
		v = encodeURIComponent(v)
	case strings.Contains(expr, "'base64'") || strings.Contains(expr, `"base64"`) || strings.Contains(expr, "btoa("):
		v = base64.StdEncoding.EncodeToString([]byte(v))
	default:
	}
	return v
}

// Match a named, recognized output transform. Only bytes from simulated
// commands go into the encoder. The source expression itself is never run.
var compressedBinding = regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$]*\.deflateRawSync\(` +
	`\s*(?:globalThis\.)?Buffer\.from\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\)\.toString\(\s*['"]base64url['"]\s*\)`)

func (ev *evaluation) compressedInput(name string, off int) (string, bool) {
	for _, m := range compressedBinding.FindAllStringSubmatchIndex(ev.src[:off], -1) {
		if ev.src[m[2]:m[3]] != name {
			continue
		}
		if v, items, ok := ev.built(ev.src[m[4]:m[5]], m[0], bindings{}, 0); ok {
			if items != nil {
				return strings.Join(items, ","), true
			}
			return v, true
		}
		var out strings.Builder
		for i, c := range ev.calls {
			if !c.dynamic && c.pos < m[0] && c.v == ev.src[m[4]:m[5]] {
				v := ev.outs[i]
				if c.trim {
					v = strings.TrimSpace(v)
				}
				out.WriteString(v)
			}
		}
		return out.String(), true
	}
	return "", false
}

func rawDeflateBase64URL(s string) string {
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.DefaultCompression)
	if err != nil {
		return ""
	}
	if _, err := w.Write([]byte(s)); err != nil {
		return ""
	}
	if err := w.Close(); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b.Bytes())
}

// property returns the value of a property of process or os that expr
// reads, or, failing that, the commands' output.
func (ev *evaluation) property(expr string) string {
	if v, ok := ev.knownProperty(expr); ok {
		return v
	}
	return strings.TrimSpace(strings.Join(ev.outs, "\n"))
}

// knownProperty returns the value of a property of process or os that
// expr reads, if it is one node reports.
func (ev *evaluation) knownProperty(expr string) (string, bool) {
	if strings.ContainsAny(expr, "{};\n") || strings.Contains(expr, "=>") {
		return "", false
	}
	a := ev.a
	switch {
	case strings.Contains(expr, "hostname"):
		return a.Hostname, true
	case strings.Contains(expr, "platform"):
		return a.platform(), true
	case strings.Contains(expr, ".version"):
		return a.NodeVersion, true
	case strings.Contains(expr, "cwd("):
		return a.Dir, true
	case strings.Contains(expr, ".pid"):
		return strconv.Itoa(a.PID), true
	case strings.Contains(expr, "username") || strings.Contains(expr, "USER"):
		return a.Account.Name, true
	case strings.Contains(expr, ".uid") || strings.Contains(expr, "getuid("):
		if a.platform() == "win32" {
			return "-1", true
		}
		return strconv.Itoa(a.Account.UID), true
	default:
		return "", false
	}
}

// known returns what expr, found at off, evaluates to when that can be
// told: the output of the commands it calls, or a property node reports.
func (ev *evaluation) known(expr string, off int) (string, bool) {
	if strings.Contains(expr, "=>") || strings.Contains(expr, "function") {
		return "", false
	}
	var parts []string
	for i, c := range ev.calls {
		if !c.dynamic && c.pos >= off && c.pos < off+len(expr) && i < len(ev.outs) {
			parts = append(parts, ev.outs[i])
		}
	}
	if len(parts) > 0 {
		v := strings.Join(parts, "\n")
		if strings.Contains(expr, ".trim()") {
			v = strings.TrimSpace(v)
		}
		return v, true
	}
	return ev.knownProperty(expr)
}

// encodeURIComponent escapes s as JavaScript's encodeURIComponent does.
func encodeURIComponent(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteString("%" + strings.ToUpper(strconv.FormatUint(uint64(c)>>4, 16)+strconv.FormatUint(uint64(c)&15, 16)))
	}
	return b.String()
}

// redirectDigest returns the payload's NEXT_REDIRECT digest as node would
// build it: the string expression holding it, quoted literals and template
// literals joined by +, with each other operand and ${} expression
// evaluated.
func (ev *evaluation) redirectDigest() (string, bool) {
	src := ev.src
	before, _, ok := strings.Cut(src, "NEXT_REDIRECT;")
	if !ok {
		return "", false
	}
	start := strings.LastIndexAny(before, "'\"`")
	if start < 0 {
		return "", false
	}
	var b strings.Builder
	for p := start; p < len(src); {
		p = skipSpace(src, p)
		if p >= len(src) {
			break
		}
		if q := src[p]; q == '\'' || q == '"' || q == '`' {
			end := stringEnd(src, p)
			if end >= len(src) {
				break
			}
			lit := src[p+1 : end]
			if q == '`' {
				lit = ev.template(lit, p+1)
			}
			b.WriteString(lit)
			p = end + 1
		} else {
			end := operandEnd(src, p)
			b.WriteString(ev.value(src[p:end], p))
			p = end
		}
		p = skipSpace(src, p)
		if p >= len(src) || src[p] != '+' {
			break
		}
		p++
	}
	return b.String(), true
}

// template evaluates the ${} expressions in a template literal's text,
// found at off in the source.
func (ev *evaluation) template(lit string, off int) string {
	var b strings.Builder
	for p := 0; ; {
		i := strings.Index(lit[p:], "${")
		if i < 0 {
			b.WriteString(lit[p:])
			return b.String()
		}
		b.WriteString(lit[p : p+i])
		j := strings.IndexByte(lit[p+i:], '}')
		if j < 0 {
			return b.String()
		}
		b.WriteString(ev.value(lit[p+i+2:p+i+j], off+p+i+2))
		p += i + j + 1
	}
}

func skipSpace(s string, p int) int {
	for p < len(s) && strings.IndexByte(" \t\r\n", s[p]) >= 0 {
		p++
	}
	return p
}

// operandEnd returns where the JavaScript operand starting at p ends: at a
// + or a closing token outside brackets and strings.
func operandEnd(s string, p int) int {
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
		case '+', ',', ';':
			if depth == 0 {
				return p
			}
		case '\'', '"', '`':
			p = stringEnd(s, p)
		default:
		}
	}
	return p
}

// jsonString quotes s as a JSON string.
func jsonString(s string) string {
	raw, _ := json.Marshal(s) //nolint:errcheck,errchkjson // a string always marshals
	return string(raw)
}
