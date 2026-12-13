package iis

import (
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	// nemesiisMethod is the session auth method suffix recorded for CVE-2026-142748.
	nemesiisMethod = "iis-nemesiis"

	maxNemesIISPayloadBytes = 32 << 10
	// MinNemesIISSampleBytes suppresses the short reconnaissance frames that
	// otherwise dominate sample tracking without carrying a useful payload.
	MinNemesIISSampleBytes = 400
	maxNemesIISHeaders     = 16
	maxNemesIISHeaderBytes = 16 << 10
)

var (
	reCookielessToken  = regexp.MustCompile(`(?i)/\([A-Za-z]\([^/)]*\)\)/`)
	reTripleDotSegment = regexp.MustCompile(`/\.{3}(?:/|$)`)
	reWinSxSTarget     = regexp.MustCompile(`(?i)winsxs|aspnet_webadmin|b03f5f7f11d50a3a`)
	reVBDirectives     = regexp.MustCompile(
		`(?i)#(?:if|const|endif|externalsource)\b|shared\s+sub\s+new\b|httpcontext\.current|` +
			`system\.diagnostics\.process|wscript\.shell|/:["\x{201c}\x{201d}],\s*1\)`,
	)
	reUnicodeBreakout = regexp.MustCompile(`[\x{201c}\x{201d}\x{201e}\x{201f}\x{2028}\x{2029}\x{ff02}]`)

	// Statement-level matchers over normalized VB.NET / C# source lines.
	reDimAssign     = regexp.MustCompile(`(?i)^(?:dim\s+)?([a-z_][a-z0-9_]*)(?:\s+as\s+[a-z0-9_.()\[\]]+)?\s*=\s*(.+)$`)
	reHeaderBracket = regexp.MustCompile(`(?i)(?:[a-z_][a-z0-9_.]*\.)?headers\s*\(\s*([^)]+?)\s*\)\s*=\s*(.+)$`)
	reHeaderCall    = regexp.MustCompile(
		`(?i)(?:[a-z_][a-z0-9_.]*\.)?(?:addheader|appendheader|headers\.add|headers\.set)\s*\(\s*([^,]+?)\s*,\s*(.+?)\s*\)\s*$`,
	)
	reResponseWrite  = regexp.MustCompile(`(?i)(?:[a-z_][a-z0-9_.]*\.)?(?:output\.)?write(?:line)?\s*\(\s*(.+?)\s*\)\s*$`)
	reProcessStart2  = regexp.MustCompile(`(?i)process\.start\s*\(\s*([^,]+?)\s*,\s*(.+?)\s*\)\s*$`)
	reProcessStart1  = regexp.MustCompile(`(?i)process\.start\s*\(\s*([^,]+?)\s*\)\s*$`)
	reNewPSI2        = regexp.MustCompile(`(?i)new\s+(?:system\.diagnostics\.)?processstartinfo\s*\(\s*([^,]+?)\s*,\s*(.+?)\s*\)`)
	rePSIFileName    = regexp.MustCompile(`(?i)\bfilename\s*=\s*(.+)$`)
	rePSIArguments   = regexp.MustCompile(`(?i)\barguments\s*=\s*(.+)$`)
	reWScriptExec    = regexp.MustCompile(`(?i)(?:wscript\.shell[^.\n]*\.(?:exec|run)|\.exec|\.run|\bshell)\s*\(\s*(.+?)\s*\)`)
	reFileWriteText  = regexp.MustCompile(`(?i)(?:system\.io\.)?file\.writealltext\s*\(\s*([^,]+?)\s*,\s*(.+?)\s*\)\s*$`)
	reFileWriteBytes = regexp.MustCompile(`(?i)(?:system\.io\.)?file\.writeallbytes\s*\(\s*([^,]+?)\s*,\s*(.+?)\s*\)\s*$`)
	reServerMapPath  = regexp.MustCompile(`(?i)(?:[a-z_][a-z0-9_.]*\.)?mappath\s*\(\s*(.+?)\s*\)`)
	reFromBase64     = regexp.MustCompile(`(?i)(?:system\.)?convert\.frombase64string\s*\(\s*(.+?)\s*\)`)
	reToBase64       = regexp.MustCompile(
		`(?i)(?:system\.)?convert\.tobase64string\s*\(\s*` +
			`(?:(?:system\.text\.)?encoding\.(?:utf8|ascii|unicode)\.getbytes\s*\(\s*)?(.+?)\s*\)+\s*$`,
	)
	reGetStringB64 = regexp.MustCompile(
		`(?i)encoding\.(?:utf8|ascii|unicode)\.getstring\s*\(\s*(?:system\.)?convert\.frombase64string\s*\(\s*(.+?)\s*\)\s*\)`,
	)
	reRequestLookup = regexp.MustCompile(`(?i)(?:httpcontext\.current\.)?request(?:\.(querystring|form|headers|item|params))?\s*\(\s*([^)]+?)\s*\)`)
	reArithExpr     = regexp.MustCompile(`^\s*(-?\d+)\s*([+\-*])\s*(-?\d+)\s*$`)
	reVBInteger     = regexp.MustCompile(`(?i)^(?:(\d+)|&h([0-9a-f]+)|&o([0-7]+))$`)
	reChr           = regexp.MustCompile(`(?i)^(?:microsoft\.visualbasic\.(?:strings\.)?)?chrw?\s*\(\s*(.+?)\s*\)$`)
	reGetEnv        = regexp.MustCompile(`(?i)^(?:system\.)?environment\.getenvironmentvariable\s*\(\s*(.+?)\s*\)$`)
	reReadAllText   = regexp.MustCompile(`(?i)^(?:system\.)?(?:io\.)?file\.readalltext\s*\(\s*(.+?)\s*\)$`)
	reLogicalDrives = regexp.MustCompile(`(?i)^(?:system\.)?(?:io\.directory|directory|environment)\.getlogicaldrives\s*\(\s*\)$`)
	reVBJoin        = regexp.MustCompile(`(?i)^(?:microsoft\.visualbasic\.(?:strings\.)?)?join\s*\((.+)\)$`)
	reStringJoin    = regexp.MustCompile(`(?i)^(?:system\.)?string\.join\s*\((.+)\)$`)
)

var unicodeReplacer = strings.NewReplacer(
	"\u201c", `"`,
	"\u201d", `"`,
	"\u201e", `"`,
	"\u201f", `"`,
	"\uff02", `"`,
	"\u2018", `'`,
	"\u2019", `'`,
	"\u2028", "\n",
	"\u2029", "\n",
	"\u0085", "\n",
)

// handleNemesIIS detects CVE-2026-142748 requests and safely simulates their
// VB.NET/C# payload effects without ever compiling or executing untrusted code.
func (a *App) handleNemesIIS(r *http.Request, body []byte, run webapp.Runner) (webapp.Response, bool) {
	normalized, ok := NemesIISPayload(r)
	if !ok {
		return webapp.Response{}, false
	}
	RecordNemesIISScript(r, normalized)

	sim := a.simulateNemesIIS(r, body, normalized, run)
	if sim.failure != "" {
		// An unhandled exception: ASP.NET discards what the page set and,
		// to a remote client, shows only that there was one.
		if run != nil {
			webapp.RecordSubmission(r, run, nemesiisMethod, a.User, "CVE-2026-142748: "+sim.failure)
		}
		return webapp.Response{
			Status: http.StatusInternalServerError,
			Body:   []byte(runtimeErrorPage),
			Header: a.baseHeaders("text/html; charset=utf-8", true),
		}, true
	}

	headers := a.baseHeaders("text/html; charset=utf-8", true)
	for k, v := range sim.headers {
		cleanKey := sanitizeHeaderName(k)
		if cleanKey == "" {
			continue
		}
		headers[cleanKey] = []string{sanitizeHeaderValue(v)}
	}

	if sim.ranCmd == "" && run != nil {
		evidence := sim.summary()
		webapp.RecordSubmission(r, run, nemesiisMethod, a.User, evidence)
	}

	respBody := sim.body.String()
	if respBody == "" && sim.hasWrite {
		respBody = sim.lastOutput
	}
	if sim.needLLM {
		// What the page writes depends on code the evaluator above cannot
		// compute, so the sensor's LLM writes the body; the static one stands
		// if it cannot.
		res := webapp.SimulateJS(r, &webapp.JSEvalRequest{
			Language: webapp.LanguageVB, Method: nemesiisMethod, RemoteAddr: r.RemoteAddr,
			User: a.User, Hostname: a.Hostname, Platform: "win32", Arch: "x64", Dir: a.DocRoot, Code: normalized,
		})
		if res.OK {
			respBody = res.Output
		}
	}
	return webapp.Response{
		Status: http.StatusOK,
		Body:   []byte(respBody),
		Header: headers,
	}, true
}

// RecordNemesIISScript keeps normalized as a malware-analysis artifact only
// when it is large enough to be useful. Detection and safe simulation still
// run for shorter probes; they simply do not create nemesiis.vb samples.
func RecordNemesIISScript(r *http.Request, normalized string) {
	data := []byte(normalized)
	if len(data) < MinNemesIISSampleBytes {
		return
	}
	webapp.RecordScript(r, "nemesiis.vb", data)
}

// runtimeErrorPage is the page ASP.NET 4.x sends a remote client for an
// unhandled exception when web.config sets no customErrors mode.
//
//go:embed pages/runtime_error.html
var runtimeErrorPage string

// NemesIISPayload returns the VB code a NemesIIS (CVE-2026-142748) request
// carries in its path, normalized, when r is one. Servers that cannot run
// it, such as IIS 4.0, still keep it as a sample.
func NemesIISPayload(r *http.Request) (string, bool) {
	rawTarget := rawRequestTarget(r)
	if len(rawTarget) > maxNemesIISPayloadBytes {
		rawTarget = rawTarget[:maxNemesIISPayloadBytes]
	}
	decoded := decodeTarget(rawTarget)
	if !isNemesIISRequest(rawTarget, decoded) {
		return "", false
	}
	return normalizeVBPayload(decoded), true
}

func rawRequestTarget(r *http.Request) string {
	if r.RequestURI != "" {
		return r.RequestURI
	}
	return r.URL.RequestURI()
}

func decodeTarget(raw string) string {
	pathPart, _, _ := strings.Cut(raw, "?")
	cur := pathPart
	for range 2 {
		next := percentDecodePermissive(cur)
		if next == cur {
			break
		}
		cur = next
	}
	return cur
}

// percentDecodePermissive decodes valid %XX sequences while preserving stray
// '%' bytes (such as Windows environment variables like %TEMP%).
func percentDecodePermissive(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHex(s[i+1])
			lo, ok2 := fromHex(s[i+2])
			if ok1 && ok2 {
				out.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func fromHex(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func isNemesIISRequest(rawTarget, decoded string) bool {
	hasWinSxS := reWinSxSTarget.MatchString(decoded) || reWinSxSTarget.MatchString(rawTarget)
	hasCookieless := reCookielessToken.MatchString(decoded) || reCookielessToken.MatchString(rawTarget)
	hasTripleDot := reTripleDotSegment.MatchString(decoded) || reTripleDotSegment.MatchString(rawTarget)
	hasVB := reVBDirectives.MatchString(decoded)
	hasUnicode := reUnicodeBreakout.MatchString(decoded)

	switch {
	case hasWinSxS:
		return true
	case hasCookieless && (hasVB || hasUnicode || hasTripleDot):
		return true
	case hasVB && (hasUnicode || hasTripleDot || strings.Contains(strings.ToLower(decoded), ".aspx")):
		return true
	default:
		return false
	}
}

// normalizeVBPayload extracts the injected code region from a NemesIIS URL
// path and normalizes Unicode quotes and line separators to standard ASCII.
func normalizeVBPayload(decoded string) string {
	s := unicodeReplacer.Replace(decoded)
	// Strip leading cookieless token if present so the first line is cleaner.
	if loc := reCookielessToken.FindStringIndex(s); len(loc) == 2 && loc[0] == 0 {
		s = s[loc[1]:]
	}
	// Strip trailing WinSxS / default.aspx traversal suffix introduced by a VB
	// comment quote (e.g. '/../../../../Windows/WinSxS/.../default.aspx...).
	if idx := strings.Index(s, "'/.."); idx >= 0 {
		s = s[:idx]
	} else if idx := strings.Index(s, "'/..."); idx >= 0 {
		s = s[:idx]
	}
	// Some scanners encode spaces as '+' in URI paths (matching IIS logging).
	// Convert '+' outside quoted strings when no real spaces are present on a line.
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if !strings.ContainsRune(line, ' ') && strings.ContainsRune(line, '+') {
			line = replacePlusOutsideQuotes(line)
		}
		lines[i] = line
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func replacePlusOutsideQuotes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inQuote := false
	for i := range len(s) {
		ch := s[i]
		if ch == '"' {
			inQuote = !inQuote
		}
		if ch == '+' && !inQuote {
			b.WriteByte(' ')
		} else {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

type nemesiisSim struct {
	headers    map[string]string
	vars       map[string]string
	unresolved map[string]bool // variables assigned a value evalExpr could not compute
	machine    string          // Environment.MachineName
	user       string          // Environment.UserName: the app pool identity
	failure    string          // the exception the page threw, which ends it
	docRoot    string          // HttpRuntime.AppDomainAppPath, without its trailing \
	body       strings.Builder
	psiFile    string
	psiArgs    string
	ranCmd     string
	lastOutput string
	writes     []string
	misses     int  // expressions evalExpr could not compute
	needLLM    bool // the response body depends on one of them
	nothing    bool // the last expression evaluated to Nothing
	hasWrite   bool
}

func (s *nemesiisSim) summary() string {
	var parts []string
	for k, v := range s.headers {
		parts = append(parts, "header "+k+"="+v)
	}
	for _, p := range s.writes {
		parts = append(parts, "write "+p)
	}
	if b := strings.TrimSpace(s.body.String()); b != "" {
		if len(b) > 120 {
			b = b[:120] + "..."
		}
		parts = append(parts, "response "+strconv.Quote(b))
	}
	if len(parts) == 0 {
		return "CVE-2026-142748 ASP.NET dynamic compilation probe"
	}
	return "CVE-2026-142748: " + strings.Join(parts, "; ")
}

func (a *App) simulateNemesIIS(r *http.Request, body []byte, src string, run webapp.Runner) *nemesiisSim {
	sim := &nemesiisSim{
		headers:    make(map[string]string),
		vars:       make(map[string]string),
		unresolved: make(map[string]bool),
		machine:    strings.ToUpper(a.Hostname),
		user:       a.User,
		docRoot:    a.DocRoot,
	}

	execCmd := func(cmd string) string {
		cmd = strings.TrimSpace(cmd)
		if cmd == "" {
			return ""
		}
		sim.ranCmd = cmd
		if run == nil {
			return ""
		}
		res := webapp.RunResult(r, run, nemesiisMethod, a.User, cmd)
		sim.lastOutput = res.Stdout + res.Stderr
		return sim.lastOutput
	}

	for rawLine := range strings.SplitSeq(src, "\n") {
		for _, stmt := range splitVBStatements(rawLine) {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" || strings.HasPrefix(stmt, "#") || strings.HasPrefix(stmt, "'") {
				continue
			}
			if sim.failure != "" {
				return sim
			}
			a.evalVBStatement(r, body, stmt, sim, execCmd)
		}
	}
	if sim.failure != "" {
		return sim
	}

	// Flush pending ProcessStartInfo if Start() was called without arguments.
	if sim.ranCmd == "" && (sim.psiFile != "" || sim.psiArgs != "") {
		cmd := combineWinCmd(sim.psiFile, sim.psiArgs)
		if cmd != "" {
			execCmd(cmd)
		}
	}
	return sim
}

func (a *App) evalVBStatement(r *http.Request, body []byte, stmt string, sim *nemesiisSim, execCmd func(string) string) {
	// 1. Response header assignment: r.Headers("X-Marker") = "hackedhacked"
	if m := reHeaderBracket.FindStringSubmatch(stmt); len(m) == 3 {
		sim.setHeader(r, body, m[1], m[2], execCmd)
		return
	}

	// 2. Response.AddHeader("K", "V") / AppendHeader / Headers.Add
	if m := reHeaderCall.FindStringSubmatch(stmt); len(m) == 3 {
		sim.setHeader(r, body, m[1], m[2], execCmd)
		return
	}

	// 3. Response.Write(...) / r.Write(...)
	if m := reResponseWrite.FindStringSubmatch(stmt); len(m) == 2 {
		sim.hasWrite = true
		defer sim.dependsOn(sim.misses)
		val := sim.evalExpr(r, body, m[1], execCmd)
		sim.body.WriteString(val)
		return
	}

	// 4. File.WriteAllText(path, content) / File.WriteAllBytes(path, bytes)
	if m := reFileWriteText.FindStringSubmatch(stmt); len(m) == 3 {
		dst := sim.evalPath(r, body, m[1], a.DocRoot, execCmd)
		content := sim.evalExpr(r, body, m[2], execCmd)
		if dst != "" {
			if err, _ := webapp.WriteFile(r, a.User, webapp.VFSPath(dst), []byte(content), 0o644); err == nil {
				sim.writes = append(sim.writes, dst)
			}
		}
		return
	}
	if m := reFileWriteBytes.FindStringSubmatch(stmt); len(m) == 3 {
		dst := sim.evalPath(r, body, m[1], a.DocRoot, execCmd)
		content := sim.evalExpr(r, body, m[2], execCmd)
		if dst != "" {
			if err, _ := webapp.WriteFile(r, a.User, webapp.VFSPath(dst), []byte(content), 0o644); err == nil {
				sim.writes = append(sim.writes, dst)
			}
		}
		return
	}

	// 5. ProcessStartInfo property assignments: psi.FileName = ..., psi.Arguments = ...
	if m := rePSIFileName.FindStringSubmatch(stmt); len(m) == 2 {
		sim.psiFile = sim.evalExpr(r, body, m[1], execCmd)
		return
	}
	if m := rePSIArguments.FindStringSubmatch(stmt); len(m) == 2 {
		sim.psiArgs = sim.evalExpr(r, body, m[1], execCmd)
		return
	}

	// 6. Direct Process.Start(...)
	if m := reProcessStart2.FindStringSubmatch(stmt); len(m) == 3 {
		file := sim.evalExpr(r, body, m[1], execCmd)
		args := sim.evalExpr(r, body, m[2], execCmd)
		execCmd(combineWinCmd(file, args))
		return
	}
	if m := reProcessStart1.FindStringSubmatch(stmt); len(m) == 2 {
		arg := strings.TrimSpace(m[1])
		if sim.psiFile != "" || sim.psiArgs != "" {
			execCmd(combineWinCmd(sim.psiFile, sim.psiArgs))
			return
		}
		if cmd := sim.evalExpr(r, body, arg, execCmd); cmd != "" && !strings.EqualFold(cmd, arg) {
			execCmd(cmd)
		}
		return
	}

	// 7. Variable assignment: Dim out = ... / out = ...
	if m := reDimAssign.FindStringSubmatch(stmt); len(m) == 3 {
		name := strings.ToLower(m[1])
		rhs := strings.TrimSpace(m[2])
		if psiM := reNewPSI2.FindStringSubmatch(rhs); len(psiM) == 3 {
			sim.psiFile = sim.evalExpr(r, body, psiM[1], execCmd)
			sim.psiArgs = sim.evalExpr(r, body, psiM[2], execCmd)
			return
		}
		before := sim.misses
		val := sim.evalExpr(r, body, rhs, execCmd)
		sim.vars[name] = val
		sim.unresolved[name] = sim.misses > before
		return
	}

	// 8. Standalone WScript.Shell / Shell(...) / p.Start()
	low := strings.ToLower(stmt)
	if strings.Contains(low, ".start()") && (sim.psiFile != "" || sim.psiArgs != "") {
		execCmd(combineWinCmd(sim.psiFile, sim.psiArgs))
		return
	}
	if m := reWScriptExec.FindStringSubmatch(stmt); len(m) == 2 {
		cmd := sim.evalExpr(r, body, m[1], execCmd)
		execCmd(cmd)
	}
}

// evalCall evaluates the framework calls recon payloads make, reporting
// whether expr was one of them.
func (s *nemesiisSim) evalCall(r *http.Request, body []byte, expr string, execCmd func(string) string) (string, bool) {
	// Chr(47) or ChrW(&H2F): one character.
	if m := reChr.FindStringSubmatch(expr); len(m) == 2 {
		if n, ok := vbInteger(s.evalExpr(r, body, m[1], execCmd)); ok && n <= 0x10ffff {
			return fmt.Sprintf("%c", n), true
		}
	}

	// Environment.GetEnvironmentVariable("X"): w3wp.exe's environment, where
	// a variable it lacks is Nothing.
	if m := reGetEnv.FindStringSubmatch(expr); len(m) == 2 {
		name := s.evalExpr(r, body, m[1], execCmd)
		for k, v := range w3wpEnvironment(s.machine, s.user) {
			if strings.EqualFold(k, name) {
				return v, true
			}
		}
		s.nothing = true
		return "", true
	}

	// File.ReadAllText(path) reads the persona's file as the app pool
	// identity; one it cannot read throws, which ends the page.
	if m := reReadAllText.FindStringSubmatch(expr); len(m) == 2 {
		file := strings.ReplaceAll(s.evalPath(r, body, m[1], s.docRoot, execCmd), "/", `\`)
		data, err, ok := webapp.ReadFile(r, s.user, webapp.VFSPath(file))
		switch {
		case !ok:
			s.misses++
			return "", true
		case err != nil:
			s.failure = fileException(file, err)
			return "", true
		default:
			return string(data), true
		}
	}

	// Join(array, sep) and String.Join(sep, array).
	if m := reVBJoin.FindStringSubmatch(expr); len(m) == 2 {
		if args := splitTopLevel(m[1], ','); len(args) == 2 {
			if items, ok := vbArray(args[0]); ok {
				return strings.Join(items, s.evalExpr(r, body, args[1], execCmd)), true
			}
		}
	}
	if m := reStringJoin.FindStringSubmatch(expr); len(m) == 2 {
		if args := splitTopLevel(m[1], ','); len(args) == 2 {
			if items, ok := vbArray(args[1]); ok {
				return strings.Join(items, s.evalExpr(r, body, args[0], execCmd)), true
			}
		}
	}
	if _, ok := vbArray(expr); ok {
		return "System.String[]", true
	}
	return "", false
}

// setHeader evaluates a header assignment. The LLM writes only the body, so a
// header it cannot compute is left as the evaluator found it; one set to
// Nothing is removed, as ASP.NET does.
func (s *nemesiisSim) setHeader(r *http.Request, body []byte, keyExpr, valExpr string, execCmd func(string) string) {
	if len(s.headers) >= maxNemesIISHeaders {
		return
	}
	k := s.evalExpr(r, body, keyExpr, execCmd)
	s.nothing = false
	v := s.evalExpr(r, body, valExpr, execCmd)
	switch {
	case k == "":
	case v == "" && s.nothing:
		delete(s.headers, k)
	default:
		s.headers[k] = v
	}
}

func (s *nemesiisSim) evalPath(r *http.Request, body []byte, expr, docRoot string, execCmd func(string) string) string {
	expr = strings.TrimSpace(expr)
	if m := reServerMapPath.FindStringSubmatch(expr); len(m) == 2 {
		rel := s.evalExpr(r, body, m[1], execCmd)
		rel = strings.TrimPrefix(rel, "~")
		rel = strings.TrimLeft(rel, `/\`)
		return docRoot + `\` + strings.ReplaceAll(rel, "/", `\`)
	}
	return s.evalExpr(r, body, expr, execCmd)
}

func (s *nemesiisSim) evalExpr(r *http.Request, body []byte, expr string, execCmd func(string) string) string {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return ""
	}
	// An integer literal, before & is taken for concatenation: &H2F is hex.
	if n, ok := vbInteger(expr); ok {
		return strconv.FormatInt(n, 10)
	}
	// Handle simple VB.NET string concatenation with '&' outside quotes/parens.
	if parts := splitTopLevel(expr, '&'); len(parts) > 1 {
		var b strings.Builder
		for _, p := range parts {
			b.WriteString(s.evalExpr(r, body, p, execCmd))
		}
		return b.String()
	}

	// Quoted string literal.
	if lit, ok := unquoteVBString(expr); ok {
		return lit
	}
	if len(expr) > len(".trim()") && strings.EqualFold(expr[len(expr)-len(".trim()"):], ".trim()") {
		return strings.TrimSpace(s.evalExpr(r, body, expr[:len(expr)-len(".trim()")], execCmd))
	}

	if v, ok := s.evalCall(r, body, expr, execCmd); ok {
		return v
	}

	// Convert.ToBase64String(Encoding.UTF8.GetBytes(...))
	if m := reToBase64.FindStringSubmatch(expr); len(m) == 2 {
		inner := s.evalExpr(r, body, m[1], execCmd)
		return base64.StdEncoding.EncodeToString([]byte(inner))
	}

	// Encoding.*.GetString(Convert.FromBase64String(...)) or Convert.FromBase64String(...)
	if m := reGetStringB64.FindStringSubmatch(expr); len(m) == 2 {
		inner := s.evalExpr(r, body, m[1], execCmd)
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(inner)); err == nil {
			return string(raw)
		}
	}
	if m := reFromBase64.FindStringSubmatch(expr); len(m) == 2 {
		inner := s.evalExpr(r, body, m[1], execCmd)
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(inner)); err == nil {
			return string(raw)
		}
	}

	// Request("key") / Request.Headers("key") / Request.QueryString("key") / Request.Form("key")
	if m := reRequestLookup.FindStringSubmatch(expr); len(m) == 3 {
		source := strings.ToLower(m[1])
		key := s.evalExpr(r, body, m[2], execCmd)
		return requestLookup(r, body, source, key)
	}

	// Embedded Process.Start(file, args) or WScript.Shell.Exec(...)
	if m := reProcessStart2.FindStringSubmatch(expr); len(m) == 3 {
		file := s.evalExpr(r, body, m[1], execCmd)
		args := s.evalExpr(r, body, m[2], execCmd)
		return execCmd(combineWinCmd(file, args))
	}
	if arg, ok := extractNamedCallArg(expr, ".exec", ".run", "shell"); ok {
		cmd := s.evalExpr(r, body, arg, execCmd)
		return execCmd(cmd)
	}
	if m := reWScriptExec.FindStringSubmatch(expr); len(m) == 2 {
		cmd := s.evalExpr(r, body, m[1], execCmd)
		return execCmd(cmd)
	}

	// Reading StandardOutput / StandardError after ProcessStartInfo or Process.Start.
	low := strings.ToLower(expr)
	if strings.Contains(low, "standardoutput") || strings.Contains(low, "stdout") ||
		strings.Contains(low, "readtoend") || strings.Contains(low, "readall") {
		if s.ranCmd == "" && (s.psiFile != "" || s.psiArgs != "") {
			return execCmd(combineWinCmd(s.psiFile, s.psiArgs))
		}
		return s.lastOutput
	}

	// Simple arithmetic probe such as 1337*2 or 41+1.
	if m := reArithExpr.FindStringSubmatch(expr); len(m) == 4 {
		a, err1 := strconv.ParseInt(m[1], 10, 64)
		b, err2 := strconv.ParseInt(m[3], 10, 64)
		if err1 == nil && err2 == nil {
			switch m[2] {
			case "+":
				return strconv.FormatInt(a+b, 10)
			case "-":
				return strconv.FormatInt(a-b, 10)
			case "*":
				return strconv.FormatInt(a*b, 10)
			default:
			}
		}
	}

	// Known local variable reference.
	if v, ok := s.vars[low]; ok {
		if s.unresolved[low] {
			s.misses++
		}
		return v
	}
	if v, ok := s.environment(low); ok {
		return v
	}
	// Objects such as HttpContext.Current.Response have no value to write.
	if !strings.HasPrefix(low, "httpcontext.") && !strings.HasPrefix(low, "createobject(") &&
		!strings.HasPrefix(low, "new ") && low != "response" && low != "request" && low != "server" {
		s.misses++
	}
	return ""
}

// dependsOn marks the response as needing the LLM when evaluating what it
// carries missed an expression since before.
func (s *nemesiisSim) dependsOn(before int) {
	if s.misses > before {
		s.needLLM = true
	}
}

// environment resolves the System.Environment properties recon payloads
// write, as w3wp.exe running as the app pool identity sees them.
func (s *nemesiisSim) environment(low string) (string, bool) {
	switch strings.TrimSuffix(strings.TrimPrefix(low, "system.web."), ".tostring()") {
	case "httpruntime.appdomainapppath", "httpcontext.current.request.physicalapplicationpath",
		"request.physicalapplicationpath", "appdomain.currentdomain.basedirectory", "system.appdomain.currentdomain.basedirectory":
		return s.docRoot + `\`, true
	case "httpruntime.appdomainappvirtualpath", "httpcontext.current.request.applicationpath", "request.applicationpath":
		return "/", true
	}
	prop, ok := strings.CutPrefix(strings.TrimPrefix(low, "system."), "environment.")
	if !ok {
		return "", false
	}
	switch strings.TrimSuffix(prop, ".tostring()") {
	case "machinename":
		return s.machine, true
	case "username":
		return s.user, true
	case "userdomainname":
		return "IIS APPPOOL", true
	case "currentdirectory":
		return `C:\Windows\system32\inetsrv`, true
	case "systemdirectory":
		return `C:\Windows\system32`, true
	case "is64bitprocess", "is64bitoperatingsystem":
		return "True", true
	default:
		return "", false
	}
}

// vbArray evaluates the string arrays recon payloads join.
func vbArray(expr string) ([]string, bool) {
	if reLogicalDrives.MatchString(strings.TrimSpace(expr)) {
		return []string{`C:\`}, true
	}
	return nil, false
}

// vbInteger parses a VB integer literal: 47, &H2F or &O57.
func vbInteger(s string) (int64, bool) {
	m := reVBInteger.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, false
	}
	var n int64
	var err error
	switch {
	case m[1] != "":
		n, err = strconv.ParseInt(m[1], 10, 64)
	case m[2] != "":
		n, err = strconv.ParseInt(m[2], 16, 64)
	default:
		n, err = strconv.ParseInt(m[3], 8, 64)
	}
	return n, err == nil
}

// w3wpEnvironment is the environment of w3wp.exe for app pool user, whose
// profile IIS does not load.
func w3wpEnvironment(machine, user string) map[string]string {
	return map[string]string{
		"ALLUSERSPROFILE":      `C:\ProgramData`,
		"APPDATA":              `C:\Windows\system32\config\systemprofile\AppData\Roaming`,
		"APP_POOL_CONFIG":      `C:\inetpub\temp\apppools\` + user + `\` + user + ".config",
		"APP_POOL_ID":          user,
		"CommonProgramFiles":   `C:\Program Files\Common Files`,
		"COMPUTERNAME":         machine,
		"ComSpec":              `C:\Windows\system32\cmd.exe`,
		"LOCALAPPDATA":         `C:\Windows\system32\config\systemprofile\AppData\Local`,
		"NUMBER_OF_PROCESSORS": "16",
		"OS":                   "Windows_NT",
		"Path": `C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;` +
			`C:\Windows\System32\WindowsPowerShell\v1.0\;C:\Windows\System32\OpenSSH\`,
		"PATHEXT":                ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
		"PROCESSOR_ARCHITECTURE": "AMD64",
		"ProgramData":            `C:\ProgramData`,
		"ProgramFiles":           `C:\Program Files`,
		"ProgramFiles(x86)":      `C:\Program Files (x86)`,
		"PUBLIC":                 `C:\Users\Public`,
		"SystemDrive":            "C:",
		"SystemRoot":             `C:\Windows`,
		"TEMP":                   `C:\Windows\TEMP`,
		"TMP":                    `C:\Windows\TEMP`,
		"USERDOMAIN":             "WORKGROUP",
		"USERNAME":               machine + "$",
		"USERPROFILE":            `C:\Windows\system32\config\systemprofile`,
		"windir":                 `C:\Windows`,
	}
}

// fileException is the message of the exception File.ReadAllText throws for
// file, as the page's error would carry it.
func fileException(file string, err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return "System.IO.FileNotFoundException: Could not find file '" + file + "'."
	}
	return "System.UnauthorizedAccessException: Access to the path '" + file + "' is denied."
}

func combineWinCmd(file, args string) string {
	file = strings.TrimSpace(file)
	args = strings.TrimSpace(args)
	if file == "" {
		return args
	}
	if args == "" {
		return file
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(file, `\`, "/")))
	if base == "cmd" || base == "cmd.exe" {
		// Strip leading /c or /k so the emulated cmd.exe receives the inner command cleanly,
		// while preserving full cmd.exe invocation for other flag combinations.
		lowArgs := strings.ToLower(args)
		if strings.HasPrefix(lowArgs, "/c ") {
			return strings.TrimSpace(args[3:])
		}
		if strings.HasPrefix(lowArgs, "/k ") {
			return strings.TrimSpace(args[3:])
		}
	}
	return file + " " + args
}

func requestLookup(r *http.Request, body []byte, source, key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}
	switch source {
	case "headers":
		return r.Header.Get(key)
	case "querystring":
		return queryValueCI(r.URL.RawQuery, key)
	case "form":
		return queryValueCI(string(body), key)
	default:
		return requestParamValue(r, body, key)
	}
}

func requestParamValue(r *http.Request, body []byte, key string) string {
	if v := queryValueCI(r.URL.RawQuery, key); v != "" {
		return v
	}
	if v := queryValueCI(string(body), key); v != "" {
		return v
	}
	return r.Header.Get(key)
}

func queryValueCI(rawQuery, key string) string {
	for pair := range strings.SplitSeq(rawQuery, "&") {
		k, v, hasEq := strings.Cut(pair, "=")
		if !hasEq {
			continue
		}
		if decK, err := url.QueryUnescape(k); err == nil {
			k = decK
		}
		if !strings.EqualFold(strings.TrimSpace(k), key) {
			continue
		}
		if decV, err := url.QueryUnescape(v); err == nil {
			return strings.TrimSpace(decV)
		}
		return strings.TrimSpace(v)
	}
	return ""
}

func unquoteVBString(s string) (string, bool) {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		// Ensure there are no unescaped interior quotes (VB escapes "" as ").
		for i := 0; i < len(inner); i++ {
			if inner[i] == '"' {
				if i+1 < len(inner) && inner[i+1] == '"' {
					i++
					continue
				}
				return "", false
			}
		}
		return strings.ReplaceAll(inner, `""`, `"`), true
	}
	return "", false
}

// extractNamedCallArg finds a call to one of names (such as ".exec" or "shell")
// and returns the balanced argument text inside its parentheses, respecting
// VB.NET double-quoted strings.
func extractNamedCallArg(expr string, names ...string) (string, bool) {
	low := strings.ToLower(expr)
	for _, name := range names {
		idx := strings.Index(low, name)
		for idx >= 0 {
			// For bare identifiers like "shell", require a word boundary before it.
			if name[0] != '.' && idx > 0 {
				prev := low[idx-1]
				if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') || prev == '_' || prev == '.' {
					rest := low[idx+len(name):]
					next := strings.Index(rest, name)
					if next < 0 {
						break
					}
					idx += len(name) + next
					continue
				}
			}
			open := idx + len(name)
			for open < len(expr) && (expr[open] == ' ' || expr[open] == '\t') {
				open++
			}
			if open < len(expr) && expr[open] == '(' {
				if arg, ok := balancedParenContent(expr[open:]); ok {
					return arg, true
				}
			}
			rest := low[idx+len(name):]
			next := strings.Index(rest, name)
			if next < 0 {
				break
			}
			idx += len(name) + next
		}
	}
	return "", false
}

func balancedParenContent(s string) (string, bool) {
	if s == "" || s[0] != '(' {
		return "", false
	}
	depth := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			if inQuote && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		switch ch {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return strings.TrimSpace(s[1:i]), true
			}
		default:
		}
	}
	return "", false
}

// splitVBStatements splits a VB.NET line on ':' statement separators outside
// quoted strings and parentheses.
func splitVBStatements(line string) []string {
	// Leading breakout prefix such as /:",1) or :",1) before actual code.
	if idx := strings.Index(line, `",1)`); idx >= 0 && idx < 16 {
		line = strings.TrimSpace(line[idx+4:])
	}
	return splitTopLevel(line, ':')
}

func splitTopLevel(s string, sep byte) []string {
	var out []string
	inQuote := false
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			if inQuote && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		switch ch {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case sep:
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		default:
		}
	}
	out = append(out, s[start:])
	return out
}

func sanitizeHeaderName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 64 {
		return ""
	}
	for i := range len(s) {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return ""
		}
	}
	return s
}

func sanitizeHeaderValue(s string) string {
	// ASP.NET's header checking (enableHeaderChecking, on by default)
	// percent-encodes control characters other than tab, so a multi-line
	// value arrives as one line with %0d%0a where its line breaks were.
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxNemesIISHeaderBytes; i++ {
		if c := s[i]; c < 0x20 && c != '\t' || c == 0x7f {
			fmt.Fprintf(&b, "%%%02x", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
