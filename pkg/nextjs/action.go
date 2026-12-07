package nextjs

import (
	"bytes"
	"cmp"
	"compress/flate"
	"encoding/base64"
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
	var calls []nodeCall
	for _, call := range []string{"execSync(", "exec(", "spawnSync(", "spawn(", "execFileSync(", "execFile("} {
		for off := 0; ; {
			i := strings.Index(src[off:], call)
			if i < 0 {
				break
			}
			pos, end := off+i, off+i+len(call)
			off = end
			argv, dynamic := jsArgs(src[end:])
			if dynamic {
				calls = append(calls, nodeCall{
					pos: pos, v: assignedVar(src, pos), dynamic: true,
					source: callEvidence(src[pos:min(len(src), pos+2048)], len(call)),
				})
				continue
			}
			if len(argv) == 0 {
				continue
			}
			c := nodeCall{cmd: argv[0], pos: pos} // exec and execSync run a shell
			if call != "exec(" && call != "execSync(" {
				c.cmd = argvCommand(argv)
			}
			c.v = assignedVar(src, pos)
			stmt := src[end:]
			if j := strings.IndexAny(stmt, ";\n"); j >= 0 {
				stmt = stmt[:j]
			}
			c.trim = strings.Contains(stmt, ".trim()")
			calls = append(calls, c)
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
	first, n, ok := jsString(s)
	if !ok {
		return nil, s != "" && s[0] != ')'
	}
	if s[0] == 0x60 && strings.Contains(first, "${") {
		return nil, true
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
		arg, n, ok := jsString(rest)
		if !ok || (rest[0] == 0x60 && strings.Contains(arg, "${")) {
			return nil, true
		}
		argv = append(argv, arg)
		rest = strings.TrimLeft(rest[n:], " \t\n")
		if !strings.HasPrefix(rest, "]") && !strings.HasPrefix(rest, ",") {
			return nil, true
		}
	}
}

// jsString decodes the quoted or template string literal at the start of s.
// A template literal is taken as written; its ${} expressions are not run.
func jsString(s string) (val string, n int, ok bool) {
	if s == "" || !strings.ContainsRune(`'"`+"`", rune(s[0])) {
		return "", 0, false
	}
	end := strings.IndexByte(s[1:], s[0])
	if end < 0 {
		return "", 0, false
	}
	return s[1 : end+1], end + 2, true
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
	a     *App
	src   string
	calls []nodeCall
	outs  []string
	blks  []block
	needs map[string]string // node's own reads, as shell commands, and their output
	order []string          // needs, in the order first asked for
	dry   bool              // listing needs rather than answering them
}

// evaluate runs what the JavaScript in src would start, and what node
// would read for it, in one command line, then calls result to compute the
// answer. A first, dry, call of result learns what node would read.
func (a *App) evaluate(r *http.Request, run webapp.Runner, method, src, observation string, result func(*evaluation)) {
	ev := &evaluation{a: a, src: src, calls: nodeCalls(src), needs: map[string]string{}, dry: true}
	ev.outs = make([]string, len(ev.calls))
	result(ev)
	calls := slices.Clone(ev.calls)
	for _, cmd := range ev.order {
		calls = append(calls, nodeCall{cmd: cmd, pos: -1})
	}
	outs := a.runCalls(r, run, method, calls, observation)
	ev.outs = outs[:len(ev.calls)]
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
		return strconv.Itoa(a.Account.UID), true
	default:
		return "", false
	}
}

// known returns what expr, found at off, evaluates to when that can be
// told: the output of the commands it calls, or a property node reports.
func (ev *evaluation) known(expr string, off int) (string, bool) {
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
			end := strings.IndexByte(src[p+1:], q)
			if end < 0 {
				break
			}
			lit := src[p+1 : p+1+end]
			if q == '`' {
				lit = ev.template(lit, p+1)
			}
			b.WriteString(lit)
			p += end + 2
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
			if end := strings.IndexByte(s[p+1:], c); end >= 0 {
				p += end + 1
			}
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
