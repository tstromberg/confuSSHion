package windows11

import (
	"bytes"
	"context"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// psState is what one powershell.exe run keeps between statements.
type psState struct {
	vars   map[string]string // by lowercased name, without the $
	line   string            // the statement running, for error records
	exit   int               // the code exit set
	silent bool              // $ErrorActionPreference is SilentlyContinue or Ignore
	ok     bool              // $?
	exited bool              // exit ran
	threw  bool              // a terminating error since the enclosing try began
}

var (
	// rePSAssign matches an assignment to a variable.
	rePSAssign = regexp.MustCompile(`(?is)^\$([a-z_][\w:]*)\s*=(?:([^=].*))?$`)

	// rePSItemLength matches (Get-Item path).Length.
	rePSItemLength = regexp.MustCompile(`(?is)^\(\s*(?:get-item|gi)\s+(.+?)\s*\)\.length$`)

	// rePSVar matches a variable reference to expand in a command line.
	rePSVar = regexp.MustCompile(`(?i)\$(env:[a-z_]\w*|[a-z_]\w*)`)

	// rePSErrorAction matches a cmdlet's -ErrorAction parameter.
	rePSErrorAction = regexp.MustCompile(`(?i)\s+-(?:erroraction|ea)\s+(\w+)`)

	// rePSRedirect matches one redirection at the end of a statement.
	rePSRedirect = regexp.MustCompile(`(?i)\s+([*1-6]?)(>>?)(&[12]|\s*[^\s'"&|<>]+)$|\s+<\s*[^\s'"&|<>]+$`)

	// rePSCompare matches a binary comparison operator.
	rePSCompare = regexp.MustCompile(`(?i)\s-(lt|le|gt|ge|eq|ne|like|notlike|match|notmatch)\s`)

	// rePSOr and rePSAnd match the logical operators.
	rePSOr  = regexp.MustCompile(`(?i)\s-or\s`)
	rePSAnd = regexp.MustCompile(`(?i)\s-and\s`)

	// psScriptBlockStage matches a pipeline stage that runs a script block
	// per object.
	psScriptBlockStage = regexp.MustCompile(`(?i)^(?:where-object|where|\?|foreach-object|foreach|%)\s*\{`)
)

// psAutomatic are variables expandPSVars leaves for the statement itself.
var psAutomatic = map[string]bool{
	"_": true, "null": true, "true": true, "false": true, "psitem": true, "args": true, "input": true,
	"psversiontable": true, "profile": true, "host": true,
}

// psBuiltinVars are automatic variables evalPowerShellStmt answers.
var psBuiltinVars = map[string]bool{"psversiontable": true, "profile": true, "host": true}

// evalPowerShell runs script as powershell.exe -Command would and returns
// its exit code: what exit set, or else 0 when the last statement succeeded
// and 1 when it failed. A script run by Invoke-Expression (depth > 0)
// shares its caller's variables.
func (s *cmdSession) evalPowerShell(ctx context.Context, script string, stdout, stderr io.Writer, depth int) int {
	if depth > 3 {
		return 0
	}
	if depth == 0 {
		prev := s.ps
		s.ps = &psState{vars: map[string]string{}, ok: true}
		defer func() { s.ps = prev }()
	}
	s.psBlock(ctx, script, stdout, stderr, depth)
	switch {
	case s.ps.exited:
		return s.ps.exit
	case s.ps.ok:
		return 0
	default:
		return 1
	}
}

// psBlock runs the statements of a script or script block.
func (s *cmdSession) psBlock(ctx context.Context, script string, stdout, stderr io.Writer, depth int) {
	for _, stmt := range psStatements(script) {
		if s.ps.exited || s.interrupted || ctx.Err() != nil {
			return
		}
		s.ps.line = stmt
		s.psStatement(ctx, stmt, stdout, stderr, depth)
	}
}

// psStatement runs one statement.
func (s *cmdSession) psStatement(ctx context.Context, stmt string, stdout, stderr io.Writer, depth int) {
	low := strings.ToLower(stmt)
	switch {
	case psKeyword(low, "if"):
		s.psIf(ctx, stmt[2:], stdout, stderr, depth)
		return
	case psKeyword(low, "try"):
		s.psTry(ctx, stmt[3:], stdout, stderr, depth)
		return
	case low == "exit" || strings.HasPrefix(low, "exit "):
		code, _ := strconv.Atoi(strings.TrimSpace(s.psValue(ctx, stmt[4:], stderr, depth))) //nolint:errcheck // exit with no number is 0
		s.ps.exit, s.ps.exited = code, true
		return
	default:
	}
	if m := rePSAssign.FindStringSubmatch(stmt); m != nil {
		name, rhs := strings.ToLower(m[1]), strings.TrimSpace(m[2])
		val := s.psValue(ctx, rhs, stderr, depth)
		s.ps.vars[name] = val
		if name == "erroractionpreference" {
			v := strings.ToLower(val)
			s.ps.silent = v == "silentlycontinue" || v == "ignore"
		}
		return
	}
	if v, ok := s.psExpr(ctx, stmt, stderr, depth); ok {
		if v != "" {
			wprint(stdout, strings.ReplaceAll(v, "\n", "\r\n")+"\r\n")
		}
		s.ps.ok = true
		return
	}
	s.psCommand(ctx, stmt, stdout, stderr, depth)
}

// psKeyword reports whether the lowercased statement low begins with the
// keyword kw.
func psKeyword(low, kw string) bool {
	rest, ok := strings.CutPrefix(low, kw)
	return ok && rest != "" && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '(' || rest[0] == '{')
}

// psIf runs if (cond) { } elseif (cond) { } else { }, given what follows if.
func (s *cmdSession) psIf(ctx context.Context, rest string, stdout, stderr io.Writer, depth int) {
	for {
		cond, after, ok := psTake(rest, '(')
		if !ok {
			return
		}
		body, after, ok := psTake(after, '{')
		if !ok {
			return
		}
		if s.psTruth(ctx, cond, stderr, depth) {
			s.psBlock(ctx, body, stdout, stderr, depth)
			return
		}
		after = strings.TrimSpace(after)
		low := strings.ToLower(after)
		switch {
		case psKeyword(low, "elseif"):
			rest = after[len("elseif"):]
		case psKeyword(low, "else"):
			if body, _, ok := psTake(after[len("else"):], '{'); ok {
				s.psBlock(ctx, body, stdout, stderr, depth)
			}
			return
		default:
			return
		}
	}
}

// psTry runs try { } catch { } finally { }, given what follows try. The
// catch block runs when the try block raised a terminating error, whose
// message it then does not print.
func (s *cmdSession) psTry(ctx context.Context, rest string, stdout, stderr io.Writer, depth int) {
	body, after, ok := psTake(rest, '{')
	if !ok {
		return
	}
	outer := s.ps.threw
	s.ps.threw = false
	var errs bytes.Buffer
	s.psBlock(ctx, body, stdout, &errs, depth)
	threw := s.ps.threw
	s.ps.threw = outer
	after = strings.TrimSpace(after)
	if low := strings.ToLower(after); psKeyword(low, "catch") {
		after = strings.TrimSpace(after[len("catch"):])
		if strings.HasPrefix(after, "[") { // catch [System.Net.WebException]
			if end := strings.IndexByte(after, ']'); end > 0 {
				after = after[end+1:]
			}
		}
		catchBody, rest, ok := psTake(after, '{')
		if !ok {
			return
		}
		after = strings.TrimSpace(rest)
		if threw {
			s.ps.ok = true
			s.psBlock(ctx, catchBody, stdout, stderr, depth)
		} else {
			_, _ = errs.WriteTo(stderr) //nolint:errcheck // best-effort
		}
	} else {
		_, _ = errs.WriteTo(stderr) //nolint:errcheck // best-effort
	}
	if low := strings.ToLower(after); psKeyword(low, "finally") {
		if fin, _, ok := psTake(after[len("finally"):], '{'); ok {
			s.psBlock(ctx, fin, stdout, stderr, depth)
		}
	}
}

// psTruth evaluates a condition.
func (s *cmdSession) psTruth(ctx context.Context, cond string, stderr io.Writer, depth int) bool {
	cond = strings.TrimSpace(cond)
	if parts := psSplitWord(cond, rePSOr); len(parts) > 1 {
		for _, p := range parts {
			if s.psTruth(ctx, p, stderr, depth) {
				return true
			}
		}
		return false
	}
	if parts := psSplitWord(cond, rePSAnd); len(parts) > 1 {
		for _, p := range parts {
			if !s.psTruth(ctx, p, stderr, depth) {
				return false
			}
		}
		return true
	}
	low := strings.ToLower(cond)
	if rest, ok := strings.CutPrefix(low, "-not "); ok {
		return !s.psTruth(ctx, cond[len(cond)-len(rest):], stderr, depth)
	}
	if rest, ok := strings.CutPrefix(cond, "!"); ok {
		return !s.psTruth(ctx, rest, stderr, depth)
	}
	if loc := psTopIndex(cond, rePSCompare); loc != nil {
		left := s.psValue(ctx, cond[:loc[0]], stderr, depth)
		right := s.psValue(ctx, cond[loc[1]:], stderr, depth)
		return psCompare(strings.ToLower(cond[loc[2]:loc[3]]), left, right)
	}
	switch v := strings.TrimSpace(s.psValue(ctx, cond, stderr, depth)); strings.ToLower(v) {
	case "", "0", "false":
		return false
	default:
		return true
	}
}

// psCompare applies a comparison operator, numerically when both sides are
// integers and case-insensitively otherwise, as PowerShell does.
func psCompare(op, left, right string) bool {
	left, right = strings.TrimSpace(left), strings.TrimSpace(right)
	l, lerr := strconv.ParseInt(left, 10, 64)
	r, rerr := strconv.ParseInt(right, 10, 64)
	numeric := lerr == nil && rerr == nil
	cmp := strings.Compare(strings.ToLower(left), strings.ToLower(right))
	if numeric {
		cmp = 0
		if l < r {
			cmp = -1
		} else if l > r {
			cmp = 1
		}
	}
	switch op {
	case "lt":
		return cmp < 0
	case "le":
		return cmp <= 0
	case "gt":
		return cmp > 0
	case "ge":
		return cmp >= 0
	case "eq":
		return cmp == 0
	case "ne":
		return cmp != 0
	case "like", "notlike":
		ok, _ := path.Match(strings.ToLower(right), strings.ToLower(left)) //nolint:errcheck // a bad pattern matches nothing
		return ok == (op == "like")
	case "match", "notmatch":
		re, err := regexp.Compile("(?i)" + right)
		return err == nil && re.MatchString(left) == (op == "match")
	default:
		return false
	}
}

// psValue is the value of expr: an expression's, or else what running it as
// a command writes.
func (s *cmdSession) psValue(ctx context.Context, expr string, stderr io.Writer, depth int) string {
	if v, ok := s.psExpr(ctx, expr, stderr, depth); ok {
		return v
	}
	var out bytes.Buffer
	s.psCommand(ctx, expr, &out, stderr, depth)
	return strings.TrimRight(strings.ReplaceAll(out.String(), "\r\n", "\n"), "\n")
}

// psExpr evaluates expr when it is an expression rather than a command:
// literals, variables, arrays, concatenation, a parenthesized expression
// or command, and (Get-Item path).Length.
func (s *cmdSession) psExpr(ctx context.Context, expr string, stderr io.Writer, depth int) (string, bool) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return "", true
	}
	if !strings.ContainsRune(`'"($@0123456789`, rune(expr[0])) {
		return "", false // a command
	}
	if parts := psSplit(expr, func(c byte) bool { return c == ',' }); len(parts) > 1 {
		return s.psJoin(ctx, parts, stderr, depth), true
	}
	if parts := psSplit(expr, func(c byte) bool { return c == '+' }); len(parts) > 1 {
		return s.psSum(ctx, parts, stderr, depth), true
	}
	if lit, ok := psSingleQuoted(expr); ok {
		return lit, true
	}
	if inner, ok := psEnclosed(expr, '"', '"'); ok && !strings.Contains(inner, `"`) {
		return s.expandPSVars(inner, true), true
	}
	if _, err := strconv.ParseInt(expr, 10, 64); err == nil {
		return expr, true
	}
	if m := rePSItemLength.FindStringSubmatch(expr); m != nil {
		return s.psItemLength(ctx, m[1], stderr, depth), true
	}
	if inner, ok := psEnclosed(expr, '(', ')'); ok {
		return s.psValue(ctx, inner, stderr, depth), true
	}
	if strings.HasPrefix(expr, "@(") {
		if inner, ok := psEnclosed(expr[1:], '(', ')'); ok {
			return s.psValue(ctx, inner, stderr, depth), true
		}
	}
	if strings.HasPrefix(expr, "$") && rePSVar.FindString(expr) == expr && !psBuiltinVars[strings.ToLower(expr[1:])] {
		return s.psVar(expr[1:])
	}
	return "", false
}

// psJoin is an array's value: its elements, one per line, as PowerShell
// writes them.
func (s *cmdSession) psJoin(ctx context.Context, parts []string, stderr io.Writer, depth int) string {
	vals := make([]string, 0, len(parts))
	for _, p := range parts {
		vals = append(vals, s.psValue(ctx, p, stderr, depth))
	}
	return strings.Join(vals, "\n")
}

// psSum is a + chain's value: a sum when its first operand is a number,
// and a string otherwise.
func (s *cmdSession) psSum(ctx context.Context, parts []string, stderr io.Writer, depth int) string {
	var b strings.Builder
	var sum int64
	numeric := true
	for i, p := range parts {
		v := s.psValue(ctx, p, stderr, depth)
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if i == 0 && err != nil {
			numeric = false
		}
		if numeric && err == nil {
			sum += n
		} else {
			numeric = false
		}
		b.WriteString(v)
	}
	if numeric {
		return strconv.FormatInt(sum, 10)
	}
	return b.String()
}

// psItemLength is (Get-Item arg).Length: the file's size, or nothing, with
// Get-Item's error, when there is no such file.
func (s *cmdSession) psItemLength(ctx context.Context, arg string, stderr io.Writer, depth int) string {
	p := s.psValue(ctx, arg, stderr, depth)
	node, err := s.fsys.Stat(winToVFS(s.fsys, s.cwd, p))
	if err != nil {
		s.psError(stderr, "Get-Item", "Cannot find path '"+p+"' because it does not exist.", "ObjectNotFound", "PathNotFound")
		return ""
	}
	if node.Mode.IsDir() {
		return ""
	}
	return strconv.FormatInt(node.Size, 10)
}

// psVar is a variable's value.
func (s *cmdSession) psVar(name string) (string, bool) {
	low := strings.ToLower(name)
	switch low {
	case "null":
		return "", true
	case "true":
		return "True", true
	case "false":
		return "False", true
	case "?":
		if s.ps.ok {
			return "True", true
		}
		return "False", true
	default:
	}
	if env, ok := strings.CutPrefix(low, "env:"); ok {
		v, _ := s.lookupEnv(env)
		return v, true
	}
	return s.ps.vars[low], true
}

// expandPSVars substitutes variables in a command line, quoting each value
// unless the reference sits inside a double-quoted string (inQuotes).
// Single-quoted text is left as it is.
func (s *cmdSession) expandPSVars(line string, inQuotes bool) string {
	var b strings.Builder
	var quote byte
	if inQuotes {
		quote = '"'
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\'' && quote == 0:
			quote = c
		case c == '"' && !inQuotes:
			if quote == 0 {
				quote = c
			} else {
				quote = 0
			}
		case c == '$':
			loc := rePSVar.FindStringIndex(line[i:])
			if len(loc) < 2 || loc[0] != 0 || psAutomatic[strings.ToLower(line[i+1:i+loc[1]])] {
				break
			}
			v, _ := s.psVar(line[i+1 : i+loc[1]])
			if quote == '"' {
				b.WriteString(v)
			} else {
				b.WriteString("'" + strings.ReplaceAll(v, "'", "''") + "'")
			}
			i += loc[1] - 1
			continue
		default:
		}
		b.WriteByte(c)
	}
	return b.String()
}

// psCommand runs a statement that is a command or pipeline.
func (s *cmdSession) psCommand(ctx context.Context, stmt string, stdout, stderr io.Writer, depth int) {
	stmt, out, errOut := psRedirect(s, stmt, stdout, stderr)
	silent := s.ps.silent
	if m := rePSErrorAction.FindStringSubmatch(stmt); m != nil {
		v := strings.ToLower(m[1])
		silent = v == "silentlycontinue" || v == "ignore"
		stmt = rePSErrorAction.ReplaceAllString(stmt, "")
	}
	if silent {
		errOut = io.Discard
	}
	prevSilent := s.ps.silent
	s.ps.silent = silent
	defer func() { s.ps.silent = prevSilent }()

	stages := psSplit(stmt, func(c byte) bool { return c == '|' })
	for _, st := range stages[1:] {
		if psScriptBlockStage.MatchString(strings.TrimSpace(st)) {
			// Filtering or acting per object needs the objects, which these
			// commands do not produce; nothing passes, as on this host
			// nothing the intruders look for is running.
			s.ps.ok = true
			return
		}
	}
	line := s.expandPSVars(stmt, false)
	if rest, ok := strings.CutPrefix(line, "&"); ok {
		args := splitPSArgs(strings.TrimSpace(rest))
		if len(args) == 0 {
			return
		}
		code := s.dispatch(ctx, args, strings.TrimSpace(rest), s.stdin, out, errOut)
		s.ps.vars["lastexitcode"] = strconv.Itoa(code)
		s.ps.ok = code == 0
		return
	}
	args := splitPSArgs(line)
	if len(args) == 0 {
		return
	}
	if ok, handled := s.psFileCmdlet(strings.ToLower(args[0]), args[1:], out, errOut); handled {
		s.ps.ok = ok
		return
	}
	if strings.Contains(strings.ToLower(line), ").download") {
		errOut = stderr // a .NET exception is not an error record
	}
	code := s.evalPowerShellStmt(ctx, line, out, errOut, depth)
	if code != 0 && strings.Contains(strings.ToLower(line), ").download") {
		s.ps.threw = true
	}
	s.ps.ok = code == 0
}

// psRedirect removes a statement's trailing redirections and returns the
// writers its output and errors go to: discarded for $null or nul, a file
// otherwise, and errors joined to output for 2>&1.
func psRedirect(s *cmdSession, stmt string, stdout, stderr io.Writer) (rest string, out, errOut io.Writer) {
	out, errOut = stdout, stderr
	joinErr := false
	for {
		m := rePSRedirect.FindStringSubmatchIndex(stmt)
		if m == nil {
			break
		}
		if m[2] >= 0 {
			stream, op, target := stmt[m[2]:m[3]], stmt[m[4]:m[5]], strings.TrimSpace(stmt[m[6]:m[7]])
			w := io.Discard
			if low := strings.ToLower(target); low != "$null" && low != "nul" && !strings.HasPrefix(target, "&") {
				w = &psFileWriter{s: s, path: winToVFS(s.fsys, s.cwd, strings.Trim(target, `'"`)), app: op == ">>"}
			}
			switch {
			case target == "&1":
				joinErr = true
			case stream == "2":
				errOut = w
			case stream == "*":
				out, errOut = w, w
			case stream == "" || stream == "1":
				out = w
			default: // streams 3 to 6 carry nothing here
			}
		}
		stmt = stmt[:m[0]]
	}
	if joinErr {
		errOut = out
	}
	return stmt, out, errOut
}

// psFileWriter writes redirected output to a file.
type psFileWriter struct {
	s    *cmdSession
	path string
	app  bool
}

func (w *psFileWriter) Write(p []byte) (int, error) {
	err := w.s.fsys.WriteFile(w.path, p, 0o644, w.app)
	w.app = true
	return len(p), err
}

// psFileCmdlet runs the file cmdlets scripts test and stage payloads with,
// and reports whether it succeeded and whether cmd was one.
func (s *cmdSession) psFileCmdlet(cmd string, args []string, stdout, stderr io.Writer) (ok, handled bool) {
	var pos []string
	for i := 0; i < len(args); i++ {
		switch low := strings.ToLower(args[i]); {
		case low == "-pathtype" || low == "-itemtype" || low == "-filter" || low == "-include" || low == "-exclude":
			i++ // a value that is not a path
		case strings.HasPrefix(low, "-"): // -Path, -Destination, -Force and the like
		default:
			pos = append(pos, args[i])
		}
	}
	switch cmd {
	case "test-path":
		found := false
		if len(pos) > 0 {
			_, err := s.fsys.Stat(winToVFS(s.fsys, s.cwd, pos[0]))
			found = err == nil
		}
		wprint(stdout, map[bool]string{true: "True\r\n", false: "False\r\n"}[found])
		return true, true
	case "copy-item", "cpi", "copy", "cp", "move-item", "mi", "move", "mv":
		if len(pos) < 2 {
			return false, true
		}
		src, dst := winToVFS(s.fsys, s.cwd, pos[0]), winToVFS(s.fsys, s.cwd, pos[1])
		if node, err := s.fsys.Stat(dst); err == nil && node.Mode.IsDir() {
			dst = path.Join(dst, path.Base(src))
		}
		if _, err := s.fsys.Stat(src); err != nil {
			s.psError(stderr, psCmdletName(cmd), "Cannot find path '"+pos[0]+"' because it does not exist.", "ObjectNotFound", "PathNotFound")
			return false, true
		}
		var err error
		if strings.HasPrefix(cmd, "m") {
			err = s.fsys.Rename(src, dst)
		} else {
			err = s.copyFile(src, dst)
		}
		if err != nil {
			s.psError(stderr, psCmdletName(cmd), "Access to the path '"+pos[1]+"' is denied.", "PermissionDenied", "UnauthorizedAccess")
			return false, true
		}
		return true, true
	case "remove-item", "ri", "rm", "del", "erase", "rd", "rmdir":
		for _, p := range pos {
			if err := s.fsys.Remove(winToVFS(s.fsys, s.cwd, p)); err != nil {
				s.psError(stderr, "Remove-Item", "Cannot find path '"+p+"' because it does not exist.", "ObjectNotFound", "PathNotFound")
				return false, true
			}
		}
		return true, true
	case "out-null":
		return true, true
	default:
		return false, false
	}
}

// psCmdletName is the cmdlet an alias of Copy-Item or Move-Item stands for.
func psCmdletName(alias string) string {
	if strings.HasPrefix(alias, "m") {
		return "Move-Item"
	}
	return "Copy-Item"
}

// psError writes a non-terminating error record, unless errors are
// silenced, and fails the statement.
func (s *cmdSession) psError(stderr io.Writer, cmdlet, msg, category, id string) {
	s.ps.ok = false
	if s.ps.silent {
		return
	}
	wprintf(stderr, "%s : %s\r\nAt line:1 char:1\r\n+ %s\r\n+ %s\r\n    + CategoryInfo          : %s: (:) [%s], Exception\r\n"+
		"    + FullyQualifiedErrorId : %s,Microsoft.PowerShell.Commands.%sCommand\r\n \r\n",
		cmdlet, msg, s.ps.line, strings.Repeat("~", len(cmdlet)), category, cmdlet, id, strings.ReplaceAll(cmdlet, "-", ""))
}

// psNotFound writes PowerShell's error for a command that does not exist,
// unless errors are silenced, and fails the statement.
func (s *cmdSession) psNotFound(name string, stderr io.Writer) {
	s.ps.ok = false
	if s.ps.silent {
		return
	}
	wprintf(stderr, "%s : The term '%s' is not recognized as the name of a cmdlet, function, script file, or operable program. "+
		"Check the spelling of the name, or if a path was included, verify that the path is correct and try again.\r\n"+
		"At line:1 char:1\r\n+ %s\r\n+ %s\r\n"+
		"    + CategoryInfo          : ObjectNotFound: (%s:String) [], CommandNotFoundException\r\n"+
		"    + FullyQualifiedErrorId : CommandNotFoundException\r\n \r\n",
		name, name, s.ps.line, strings.Repeat("~", len(name)), name)
}

// psStartProcess is Start-Process: it starts FilePath with ArgumentList,
// and, for cmd /c, the program cmd runs.
func (s *cmdSession) psStartProcess(args []string) int {
	var file, argList string
	for i := 0; i < len(args); i++ {
		switch low := strings.ToLower(args[i]); low {
		case "-filepath":
			if i+1 < len(args) {
				file = args[i+1]
				i++
			}
		case "-argumentlist", "-args":
			if i+1 < len(args) {
				argList = strings.ReplaceAll(args[i+1], ",", " ")
				i++
			}
		case "-windowstyle", "-workingdirectory", "-verb", "-credential", "-redirectstandardoutput", "-redirectstandarderror":
			i++
		default:
			if !strings.HasPrefix(low, "-") && file == "" {
				file = args[i]
			}
		}
	}
	if file == "" {
		return 1
	}
	shell.RegisterProc(s.fsys, shell.VirtualProc{PPID: 5120, User: s.fsys.User, Cmd: psBase(file), Args: strings.TrimSpace(file + " " + argList)})
	if b := strings.ToLower(psBase(file)); b == "cmd" || b == "cmd.exe" {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(argList), "/c "); ok {
			if prog := strings.Fields(rest); len(prog) > 0 {
				if _, err := s.fsys.Stat(winToVFS(s.fsys, s.cwd, prog[0])); err == nil {
					shell.RegisterProc(s.fsys, shell.VirtualProc{PPID: 5121, User: s.fsys.User, Cmd: psBase(prog[0]), Args: prog[0]})
				}
			}
		}
	}
	return 0
}

// psBase is the file name of a Windows path.
func psBase(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// psStatements splits a script into statements at semicolons and line
// breaks outside quotes and brackets, keeping else, elseif, catch and
// finally with the statement they continue.
func psStatements(script string) []string {
	var out []string
	for _, st := range psSplit(script, func(c byte) bool { return c == ';' || c == '\n' || c == '\r' }) {
		st = strings.TrimSpace(st)
		if st == "" || strings.HasPrefix(st, "#") {
			continue
		}
		low := strings.ToLower(st)
		if len(out) > 0 && (psKeyword(low, "else") || psKeyword(low, "elseif") || psKeyword(low, "catch") || psKeyword(low, "finally")) {
			out[len(out)-1] += " " + st
			continue
		}
		out = append(out, st)
	}
	return out
}

// psSplit splits s where sep holds for a byte outside quotes and brackets.
// Single quotes escape themselves by doubling; a backtick escapes the next
// byte outside single quotes.
func psSplit(s string, sep func(byte) bool) []string {
	var parts []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					quote = 0
				}
			}
		case c == '`':
			i++
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(' || c == '{' || c == '[':
			depth++
		case c == ')' || c == '}' || c == ']':
			depth--
		case depth == 0 && sep(c):
			parts = append(parts, s[start:i])
			start = i + 1
		default:
		}
	}
	return append(parts, s[start:])
}

// psSplitWord splits s at each top-level match of the operator re.
func psSplitWord(s string, re *regexp.Regexp) []string {
	var parts []string
	for {
		loc := psTopIndex(s, re)
		if loc == nil {
			return append(parts, s)
		}
		parts = append(parts, s[:loc[0]])
		s = s[loc[1]:]
	}
}

// psTopIndex is re's first submatch index in s outside quotes and brackets.
func psTopIndex(s string, re *regexp.Regexp) []int {
	for _, loc := range re.FindAllStringSubmatchIndex(s, -1) {
		if psBalanced(s[:loc[0]]) {
			return loc
		}
	}
	return nil
}

// psBalanced reports whether prefix closes every quote and bracket it opens.
func psBalanced(prefix string) bool {
	depth := 0
	var quote byte
	for i := range len(prefix) {
		c := prefix[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(' || c == '{' || c == '[':
			depth++
		case c == ')' || c == '}' || c == ']':
			depth--
		default:
		}
	}
	return depth == 0 && quote == 0
}

// psTake expects rest, once trimmed, to open with open, and returns what
// is inside the bracket and what follows its match.
func psTake(rest string, open byte) (inner, after string, ok bool) {
	rest = strings.TrimSpace(rest)
	if rest == "" || rest[0] != open {
		return "", "", false
	}
	end := psMatch(rest)
	if end < 0 {
		return "", "", false
	}
	return rest[1:end], rest[end+1:], true
}

// psMatch is the index of the bracket closing the one s opens with, or -1.
func psMatch(s string) int {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '`':
			i++
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(' || c == '{' || c == '[':
			depth++
		case c == ')' || c == '}' || c == ']':
			depth--
			if depth == 0 {
				return i
			}
		default:
		}
	}
	return -1
}

// psEnclosed returns what is inside s when s is wholly one bracketed or
// quoted span from open to close.
func psEnclosed(s string, open, closer byte) (string, bool) {
	if len(s) < 2 || s[0] != open || s[len(s)-1] != closer {
		return "", false
	}
	if open == '(' && psMatch(s) != len(s)-1 {
		return "", false
	}
	return s[1 : len(s)-1], true
}

// psSingleQuoted returns the text of a single-quoted literal.
func psSingleQuoted(s string) (string, bool) {
	if len(s) < 2 || s[0] != '\'' || s[len(s)-1] != '\'' {
		return "", false
	}
	inner := s[1 : len(s)-1]
	if strings.Contains(strings.ReplaceAll(inner, "''", ""), "'") {
		return "", false
	}
	return strings.ReplaceAll(inner, "''", "'"), true
}
