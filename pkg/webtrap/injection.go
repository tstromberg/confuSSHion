package webtrap

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/iis"
	"github.com/tstromberg/confuSSHion/pkg/nextjs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"mvdan.cc/sh/v3/syntax"
)

// Exploits are sprayed at every listener, so many land on a persona whose
// application has no such route: an OpenWrt webapi call on a Metabase port,
// say. The application's answer stands, but the commands such a request
// plants are still worth recording, and running them in the persona's
// shell fetches the next stage the way the target device would. A web shell
// upload's commands wait, as the server would keep them, until the shell is
// requested.

const (
	maxInjected      = 4    // commands taken from one request
	maxInjectedBytes = 4096 // longest command taken
	maxScanBytes     = 1 << 16
	injectedUser     = "root" // the embedded devices these exploits target run their CGIs as root
	injectedDir      = "/tmp" // where such CGIs commonly run, and their payloads expect to be
	maxShells        = 256
	shellTTL         = 10 * time.Minute
)

// recordFunc records a command, or evidence of one, in a session.
type recordFunc func(method, user, cmd, submitted string, observed bool) webapp.Result

// injections records the commands r plants when its application took it for
// nothing it runs, running any web shell r requests that the same client
// uploaded.
func (s *Server) injections(r *http.Request, body []byte, record recordFunc) {
	ip := clientIP(r)
	if vb, ok := iis.NemesIISPayload(r); ok {
		// IIS 10 keeps it too; samples are deduplicated per request.
		webapp.RecordScript(r, "nemesiis.vb", []byte(vb))
	}
	for _, cmd := range s.shells.lookup(ip, path.Clean("/"+r.URL.Path)) {
		record("webshell-exec", "", cmd, "", false)
	}
	cmds := injectedCommands(r, body)
	if len(cmds) == 0 {
		if lookups := jndiLookups(r, body); len(lookups) > 0 {
			record("jndi-probe", "", "", strings.Join(lookups, "\n"), true)
		}
		return
	}
	if p, ok := shellPath(r, body); ok {
		s.shells.keep(ip, p, cmds)
		if shellBody := extractShellUploadBody(body); len(shellBody) >= webapp.MinScriptBytes {
			webapp.RecordScript(r, path.Base(p), shellBody)
		}
		record("webshell-upload", "", "", "web shell "+p+" runs:\n"+strings.Join(cmds, "\n"), false)
		return
	}
	for _, cmd := range cmds {
		record("unrouted-injection", injectedUser, cmd, "", false)
	}
}

// extractShellUploadBody returns the uploaded server page body, unwrapping
// URL-encoded form fields (such as Spring4Shell's testClass) when present.
func extractShellUploadBody(body []byte) []byte {
	if bytes.Contains(body, []byte("class.module.classLoader")) {
		for pair := range strings.SplitSeq(string(body[:min(len(body), maxScanBytes)]), "&") {
			k, v, _ := strings.Cut(pair, "=")
			if strings.HasSuffix(k, ".testClass") || strings.HasSuffix(k, ".pattern") {
				if u, err := url.QueryUnescape(v); err == nil {
					v = u
				}
				if len(strings.TrimSpace(v)) >= webapp.MinScriptBytes {
					return []byte(v)
				}
			}
		}
	}
	return body
}

// shellExt are the extensions of the server pages a PUT plants as a shell.
var shellExt = map[string]bool{".jsp": true, ".jspx": true, ".asp": true, ".aspx": true, ".php": true}

// shellPath returns the path at which the web shell r uploads would be
// served: the target of a PUT of a server page, as Tomcat's
// CVE-2017-12617 takes ("/x.jsp/" serves "/x.jsp"), or the page a
// Spring4Shell request writes, through a dirContext filter or the access
// log.
func shellPath(r *http.Request, body []byte) (string, bool) {
	p := path.Clean("/" + r.URL.Path)
	if r.Method == http.MethodPut && shellExt[strings.ToLower(path.Ext(p))] {
		return p, true
	}
	if r.Method != http.MethodPost || !bytes.Contains(body, []byte("class.module.classLoader")) {
		return "", false
	}
	var name, prefix, suffix string
	for pair := range strings.SplitSeq(string(body[:min(len(body), maxScanBytes)]), "&") {
		k, v, _ := strings.Cut(pair, "=")
		if u, err := url.QueryUnescape(v); err == nil {
			v = u
		}
		switch {
		case strings.HasSuffix(k, ".test.name"):
			name = v
		case strings.HasSuffix(k, "pipeline.first.prefix"):
			prefix = v
		case strings.HasSuffix(k, "pipeline.first.suffix"):
			suffix = v
		default:
		}
	}
	switch {
	case name != "":
		return path.Clean("/" + name + ".jsp"), true
	case prefix != "":
		return path.Clean("/" + prefix + suffix), true
	default:
		return "", false
	}
}

func clientIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

type shellKey struct{ ip, path string }

type shell struct {
	expires time.Time
	cmds    []string
}

// shells are the web shells clients uploaded, by client and path, for a
// while.
type shells struct {
	m  map[shellKey]shell
	mu sync.Mutex
}

func (s *shells) keep(ip, p string, cmds []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = make(map[shellKey]shell)
	}
	if len(s.m) >= maxShells {
		var oldest shellKey
		var first time.Time
		for k, sh := range s.m {
			if first.IsZero() || sh.expires.Before(first) {
				oldest, first = k, sh.expires
			}
		}
		delete(s.m, oldest)
	}
	s.m[shellKey{ip, p}] = shell{expires: time.Now().Add(shellTTL), cmds: cmds}
}

// lookup returns the commands of the shell ip uploaded to p, if it is
// still kept.
func (s *shells) lookup(ip, p string) []string {
	key := shellKey{ip, p}
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.m[key]
	if ok && time.Now().After(sh.expires) {
		delete(s.m, key)
		return nil
	}
	return sh.cmds
}

// commandWord is a word that starts the commands exploits plant.
const commandWord = `(?:cd|wget|curl|tftp|ftpget|busybox|sh|bash|echo|chmod|rm|nc|ncat|mkdir|perl|python3?)`

var (
	// dropper matches what an injected command does when it is an
	// intrusion and not a probe for one: fetch, decode, or run a payload.
	dropper = regexp.MustCompile(`\b(?:wget|curl|tftp|ftpget|busybox|nc|ncat|base64)\b|/dev/tcp/|\|\s*(?:ba)?sh\b|\bchmod\b`)

	// systemCall matches a system() call with a string literal, as awk and
	// Python's os module spell it.
	systemCall = regexp.MustCompile(`system\(\s*"((?:[^"\\]|\\.)*)"\s*\)`)

	// phpExecCall matches PHP/script command-execution calls with single- or
	// double-quoted literals, optionally wrapped in base64_decode(...).
	phpExecCall = regexp.MustCompile(
		`\b(?:shell_exec|passthru|system|exec|popen|proc_open)\s*\(\s*` +
			`(base64_decode\s*\(\s*)?(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")`,
	)

	// phpEvalBase64 matches eval(base64_decode(...)) wrappers carrying PHP code.
	phpEvalBase64 = regexp.MustCompile(`\beval\s*\(\s*base64_decode\s*\(\s*(?:'([A-Za-z0-9+/=\s]+)'|"([A-Za-z0-9+/=\s]+)")`)

	// phpUnquote decodes string escapes in single- and double-quoted literals.
	phpUnquote = strings.NewReplacer(`\"`, `"`, `\'`, `'`, `\\`, `\`)

	// shellArgs matches the argument array of a shell run with -c, as
	// Java's Runtime.exec, Python's subprocess, or a JSON Cmd spells it.
	shellArgs = regexp.MustCompile(`"(?:/bin/)?(?:ba)?sh"\s*,\s*"-c"\s*,\s*"((?:[^"\\]|\\.)*)"`)

	// winShellArgs matches Windows cmd /c invocations in JSP/ASPX/C# shells,
	// both two-argument Process.Start("cmd.exe", "/c ...") and three-argument
	// Runtime.exec(new String[]{"cmd", "/c", "..."}).
	winShellArgs = regexp.MustCompile(`(?i)"cmd(?:\.exe)?"\s*,\s*"(?:/c"\s*,\s*"|/c\s+)((?:[^"\\]|\\.)*)"`)

	// unquote decodes the escapes of the string literals above that matter
	// to a command.
	unquote = strings.NewReplacer(`\"`, `"`, `\\`, `\`)

	// commandLine matches a value that is a command line itself, as a cmd
	// parameter or an exec's argument is: a command word and its arguments.
	commandLine = regexp.MustCompile(`^[({\s]*` + commandWord + `\s+\S`)

	// separated matches a command spliced after a shell separator.
	separated = regexp.MustCompile(`(?:;|&&|\|\||\||\n)\s*(` + commandWord + `(?:\s.*|$))`)

	// shellshock matches a function definition in a header and what follows.
	shellshock = regexp.MustCompile(`^\(\)\s*\{[^}]*\};\s*(.+)`)

	// comment ends a spliced command at a shell comment: "# " or a trailing "#".
	comment = regexp.MustCompile(`\s#(?:\s.*)?$|;\s*#.*$`)

	// log4jDefault and log4jPrefix simplify inner Log4j lookup wrappers
	// such as ${::-j}, ${env:X:-j}, and ${lower:j} when checking for
	// obfuscated JNDI probes.
	log4jDefault = regexp.MustCompile(`\$\{[^{}]*:-([^{}]+)\}`)
	log4jPrefix  = regexp.MustCompile(`\$\{[^{}:]+:([^{}]+)\}`)
)

// injectedCommands returns the shell commands r plants in its target,
// query, headers, or body, if any of them fetches or runs a payload.
func injectedCommands(r *http.Request, body []byte) []string {
	// A React2Shell payload's commands sit in JavaScript, whose parse is
	// exact where scanning its text for commands is not.
	vals := [][]string{nil}
	if scan := body[:min(len(body), maxScanBytes)]; bytes.Contains(scan, []byte("child_process")) {
		vals[0] = nextjs.ActionCommands(scan)
	}
	if len(vals[0]) == 0 {
		vals = vals[:0]
		for _, v := range requestValues(r, body) {
			vals = append(vals, commandsIn(v))
		}
	}
	var cmds []string
	for _, found := range vals {
		for _, c := range found {
			if len(c) > maxInjectedBytes || overlaps(cmds, c) {
				continue
			}
			if cmds = append(cmds, c); len(cmds) == maxInjected {
				return cmds
			}
		}
	}
	return cmds
}

// overlaps reports whether c is already among cmds, or holds or is held by
// one of them, as the inner command of a substitution is.
func overlaps(cmds []string, c string) bool {
	for _, have := range cmds {
		if strings.Contains(have, c) || strings.Contains(c, have) {
			return true
		}
	}
	return false
}

// requestValues returns the strings of r an exploit could put a command in,
// decoded: path, query values, header values, and the body's form values,
// JSON strings, or text.
func requestValues(r *http.Request, body []byte) []string {
	vals := append([]string{r.URL.Path}, formValues(r.URL.RawQuery)...)
	for _, vs := range r.Header {
		vals = append(vals, vs...)
	}
	body = body[:min(len(body), maxScanBytes)]
	var doc any
	if json.Unmarshal(body, &doc) == nil {
		return jsonStrings(doc, vals)
	}
	s := string(body)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		vals = append(vals, formValues(s)...)
		if !looksLikeFormBody(s) {
			vals = append(vals, s)
		}
		return vals
	}
	if r.Header.Get("Content-Type") == "" && looksLikeFormBody(s) {
		vals = append(vals, formValues(s)...)
	}
	return append(vals, s)
}

// looksLikeFormBody reports whether a body sent without Content-Type looks
// like key=value&... form pairs (as Mozi's GPON exploit sends).
func looksLikeFormBody(s string) bool {
	if s == "" || strings.HasPrefix(strings.TrimSpace(s), "<") || strings.ContainsAny(s, "\r\n") {
		return false
	}
	k, v, ok := strings.Cut(s, "=")
	if !ok || k == "" || v == "" || len(k) > 64 {
		return false
	}
	for i := range len(k) {
		ch := k[i]
		isWord := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !isWord && ch != '_' && ch != '-' && ch != '.' && ch != '[' && ch != ']' {
			return false
		}
	}
	return true
}

// formValues returns the values of a query string or form body. Unlike
// url.ParseQuery, it keeps a pair holding a semicolon, as spliced commands
// often do.
func formValues(q string) []string {
	var vals []string
	for pair := range strings.SplitSeq(q, "&") {
		// A pair without "=" is all value: the Jaws botnet's
		// /shell?cd+/tmp;wget+... is a command line with no name.
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			v = k
		}
		if u, err := url.QueryUnescape(v); err == nil {
			v = u
		}
		if v != "" {
			vals = append(vals, v)
		}
	}
	return vals
}

// jsonStrings appends the string values in a decoded JSON document.
func jsonStrings(doc any, vals []string) []string {
	switch v := doc.(type) {
	case string:
		return append(vals, v)
	case []any:
		for _, e := range v {
			vals = jsonStrings(e, vals)
		}
	case map[string]any:
		for _, e := range v {
			vals = jsonStrings(e, vals)
		}
	default:
	}
	return vals
}

// commandsIn returns the payload commands v would run if spliced into a
// shell command line, an awk program, or a Python one, or uploaded in a web
// shell: system() calls, sh -c argument arrays, a shellshock function's
// trailer, and $( ) and backquote substitutions; or,
// as those mark where a command starts and ends, v whole when it is a
// command line, or else what follows a separator.
func commandsIn(v string) []string {
	var found []string
	for _, re := range []*regexp.Regexp{systemCall, shellArgs} {
		for _, m := range re.FindAllStringSubmatch(v, -1) {
			found = append(found, unquote.Replace(m[1]))
		}
	}
	found = append(found, phpCommandsIn(v)...)
	if m := shellshock.FindStringSubmatch(v); m != nil {
		found = append(found, m[1])
	}
	found = append(found, substitutions(v)...)
	var cmds []string
	for _, c := range found {
		if c = strings.TrimSpace(c); dropper.MatchString(c) {
			cmds = append(cmds, c)
		}
	}
	if len(cmds) > 0 {
		return cmds
	}
	for _, m := range winShellArgs.FindAllStringSubmatch(v, -1) {
		if c := strings.TrimSpace(unquote.Replace(m[1])); dropper.MatchString(c) {
			cmds = append(cmds, c)
		}
	}
	if len(cmds) > 0 {
		return cmds
	}
	if isShellScript(v) {
		return []string{strings.TrimSpace(v)}
	}
	c := v
	if !commandLine.MatchString(v) {
		m := separated.FindStringSubmatch(v)
		if m == nil {
			return nil
		}
		c = m[1]
	}
	c = strings.TrimRight(comment.ReplaceAllString(strings.TrimSpace(c), ""), `'"; `)
	if !dropper.MatchString(c) {
		return nil
	}
	return []string{c}
}

// isShellScript reports whether v is a complete shell script starting with a
// shell prologue (variable assignment, control-flow clause, declaration, or
// function definition) that parses cleanly and invokes a payload-fetching or
// staging command. Preserving the whole value keeps leading setup such as
// `A=$(uname -m); case "$A" in ... esac;` from being chopped off by separated.
func isShellScript(v string) bool {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" || !dropper.MatchString(trimmed) {
		return false
	}
	f, err := syntax.NewParser().Parse(strings.NewReader(trimmed), "")
	if err != nil || len(f.Stmts) == 0 {
		return false
	}
	if !startsWithShellPrologue(f.Stmts[0], len(f.Stmts)) {
		return false
	}
	return astInvokesDropper(f)
}

func startsWithShellPrologue(st *syntax.Stmt, stmtCount int) bool {
	if st == nil || st.Background {
		return false
	}
	chained := stmtCount > 1
	for {
		bin, ok := st.Cmd.(*syntax.BinaryCmd)
		if !ok || (bin.Op != syntax.AndStmt && bin.Op != syntax.OrStmt) {
			break
		}
		if bin.X == nil || bin.X.Background {
			return false
		}
		chained = true
		st = bin.X
	}
	switch c := st.Cmd.(type) {
	case *syntax.CaseClause, *syntax.IfClause, *syntax.ForClause, *syntax.WhileClause, *syntax.FuncDecl, *syntax.DeclClause:
		return true
	case *syntax.CallExpr:
		return len(c.Args) == 0 && len(c.Assigns) > 0 && chained
	default:
		return false
	}
}

var dropperCommands = map[string]bool{
	"wget": true, "curl": true, "tftp": true, "ftpget": true,
	"busybox": true, "nc": true, "ncat": true, "base64": true, "chmod": true,
}

func astInvokesDropper(f *syntax.File) bool {
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if found || n == nil {
			return false
		}
		switch node := n.(type) {
		case *syntax.CallExpr:
			if len(node.Args) > 0 {
				if name := path.Base(node.Args[0].Lit()); dropperCommands[name] {
					found = true
					return false
				}
			}
		case *syntax.BinaryCmd:
			if (node.Op == syntax.Pipe || node.Op == syntax.PipeAll) && node.Y != nil {
				if call, ok := node.Y.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
					if name := path.Base(call.Args[0].Lit()); name == "sh" || name == "bash" {
						found = true
						return false
					}
				}
			}
		case *syntax.Redirect:
			if node.Word != nil && strings.Contains(node.Word.Lit(), "/dev/tcp/") {
				found = true
				return false
			}
		default:
		}
		return true
	})
	return found
}

// substitutions returns the commands in v's $( ) and backquote
// substitutions.
func substitutions(v string) []string {
	var cmds []string
	for i := strings.Index(v, "$("); i >= 0; {
		depth, end := 0, -1
		for j := i + 1; j < len(v) && end < 0; j++ {
			switch v[j] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					end = j
				}
			default:
			}
		}
		if end < 0 {
			break
		}
		cmds = append(cmds, v[i+2:end])
		next := strings.Index(v[end:], "$(")
		if next < 0 {
			break
		}
		i = end + next
	}
	for rest := v; ; {
		_, after, ok := strings.Cut(rest, "`")
		inner, tail, closed := strings.Cut(after, "`")
		if !ok || !closed {
			break
		}
		cmds = append(cmds, inner)
		rest = tail
	}
	return cmds
}

// phpCommandsIn extracts command arguments from PHP exec wrappers (including
// base64_decode and eval(base64_decode(...)) payloads).
func phpCommandsIn(v string) []string {
	var out []string
	scan := func(src string) {
		for _, m := range phpExecCall.FindAllStringSubmatch(src, -1) {
			arg := phpUnquote.Replace(m[2] + m[3])
			if m[1] != "" {
				arg = decodeBase64Arg(arg)
			}
			if arg != "" {
				out = append(out, arg)
			}
		}
	}
	scan(v)
	for _, m := range phpEvalBase64.FindAllStringSubmatch(v, -1) {
		if decoded := decodeBase64Arg(m[1] + m[2]); decoded != "" {
			scan(decoded)
			out = append(out, substitutions(decoded)...)
		}
	}
	return out
}

func decodeBase64Arg(s string) string {
	clean := strings.Join(strings.Fields(s), "")
	if dec, err := base64.StdEncoding.DecodeString(clean); err == nil {
		return string(dec)
	}
	if dec, err := base64.RawStdEncoding.DecodeString(clean); err == nil {
		return string(dec)
	}
	return ""
}

const maxJNDIExprBytes = 512

// jndiLookups returns deduplicated Log4j/JNDI lookup expressions carried in
// request paths, queries, headers, or bodies. Lookups are never contacted.
func jndiLookups(r *http.Request, body []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range requestValues(r, body) {
		for _, expr := range dollarBraces(v) {
			if len(expr) > maxJNDIExprBytes || seen[expr] || !isJNDILookup(expr) {
				continue
			}
			seen[expr] = true
			out = append(out, expr)
			if len(out) == maxInjected {
				return out
			}
		}
	}
	return out
}

func dollarBraces(v string) []string {
	var exprs []string
	for i := 0; i < len(v); {
		idx := strings.Index(v[i:], "${")
		if idx < 0 {
			break
		}
		start := i + idx
		depth, end := 0, -1
		for j := start + 1; j < len(v) && j-start <= maxJNDIExprBytes; j++ {
			switch v[j] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end = j + 1
				}
			default:
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			i = start + 2
			continue
		}
		exprs = append(exprs, v[start:end])
		i = end
	}
	return exprs
}

func isJNDILookup(expr string) bool {
	s := expr
	for range 6 {
		if strings.Contains(strings.ToLower(s), "${jndi:") {
			return true
		}
		if next := log4jDefault.ReplaceAllString(s, "$1"); next != s {
			s = next
			continue
		}
		if next := log4jPrefix.ReplaceAllString(s, "$1"); next != s {
			s = next
			continue
		}
		break
	}
	return false
}
