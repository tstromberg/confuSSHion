package openvms

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

type dclSession struct {
	env      *Env
	fsys     *vfs.FS
	symbols  map[string]string
	logicals map[string]string
	cwd      string
	last     int
	depth    int
	exited   bool
	// ask prompts at a terminal for a parameter that a command lacks, and
	// reports false if the user cancels the command.
	ask func(prompt string) (reply string, ok bool)
}

// insufficientParams is what DCL says where it cannot prompt.
const insufficientParams = "%DCL-W-INSFPRM, missing command parameters - supply all required parameters\r\n"

// requiredParams are the prompts for what verbs cannot do without.
var requiredParams = []struct {
	verb    string
	prompts []string
}{
	{"APPEND", []string{"From", "To"}},
	{"COPY", []string{"From", "To"}},
	{"CREATE", []string{"File"}},
	{"DEFINE", []string{"Log name", "Equ name"}},
	{"DELETE", []string{"File"}},
	{"RENAME", []string{"From", "To"}},
	{"RUN", []string{"Program"}},
	{"SEARCH", []string{"File", "String"}},
	{"SET", []string{"What"}},
	{"SHOW", []string{"What"}},
	{"START", []string{"Queue"}},
	{"TYPE", []string{"File"}},
}

// complete appends to the tokens of a command the parameters it lacks, or
// reports false if the command is not to run.
func (s *dclSession) complete(verb, verbQual string, tokens []string) ([]string, bool) {
	if s.ask == nil || s.depth > 0 {
		return tokens, true
	}
	for _, r := range requiredParams {
		if !matchVerb(verb, r.verb) && (len(verb) < 2 || !strings.HasPrefix(r.verb, verb)) {
			continue
		}
		quals, given := splitQualArgs(verbQual, tokens[1:])
		if r.verb == "START" && len(quals) > 0 && !hasQual(quals, "QUEUE", 2) {
			return tokens, true // such as START/CPU
		}
		for _, prompt := range r.prompts[min(len(given), len(r.prompts)):] {
			reply := ""
			for reply == "" {
				line, ok := s.ask("_" + prompt + ": ")
				if !ok {
					return nil, false
				}
				reply = strings.TrimSpace(line)
			}
			tokens = append(tokens, strings.Fields(reply)...)
		}
		return tokens, true
	}
	return tokens, true
}

// formatVMSTime formats t as SYS$ASCTIM does, in 23 columns whatever the day.
func formatVMSTime(t time.Time) string {
	return strings.ToUpper(t.UTC().Format("_2-Jan-2006 15:04:05.00"))
}

func formatVMSTimeLong(t time.Time) string {
	return t.UTC().Format("Monday, ") + formatVMSTime(t)
}

func wprint(w io.Writer, s string) {
	_, _ = io.WriteString(w, s) //nolint:errcheck // best-effort terminal output
}

func wprintf(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...) //nolint:errcheck // best-effort terminal output
}

func (e *Env) newDCLSession(fsys *vfs.FS, home string) *dclSession {
	if home == "" || !strings.HasPrefix(home, "/") {
		home = "/SYS$SYSROOT/SYSMGR"
	}
	_ = mkdirAll(fsys, home) //nolint:errcheck // best-effort user dir
	return &dclSession{
		env:  e,
		fsys: fsys,
		cwd:  home,
		symbols: map[string]string{
			"$STATUS":   "%X00000001",
			"$SEVERITY": "1",
		},
		logicals: map[string]string{
			"SYS$MANAGER":    "/SYS$SYSROOT/SYSMGR",
			"SYS$STARTUP":    "/SYS$SYSROOT/SYS$STARTUP",
			"SYS$SYSTEM":     "/SYS$SYSROOT/SYSEXE",
			"SYS$COMMON":     "/SYS$COMMON",
			"SYS$LOGIN":      home,
			"SYS$SCRATCH":    home,
			"SYS$SYLOGIN":    "/SYS$SYSROOT/SYSMGR/SYLOGIN.COM",
			"SYS$ANNOUNCE":   "@SYS$MANAGER:WELCOME.TXT",
			"APACHE$ROOT":    "/SYS$COMMON/APACHE",
			"APACHE$COMMON":  "/SYS$COMMON/APACHE",
			"JAVA$JAVA_HOME": "/SYS$COMMON/OPENJDK$17",
		},
	}
}

// RunExec implements env.ShellRunner for single-command SSH exec sessions.
func (e *Env) RunExec(ctx context.Context, req env.ExecRequest) int {
	sess := e.newDCLSession(req.FS, req.Home)
	if req.OnStart != nil {
		req.OnStart(req.Cmd)
	}
	return sess.execLine(ctx, req.Cmd, req.Stdin, req.Stdout, req.Stderr)
}

// RunInteractive implements env.ShellRunner for interactive OpenVMS DCL sessions.
func (e *Env) RunInteractive(
	ctx context.Context, fsys *vfs.FS, home string,
	rw io.ReadWriter,
	onStart func(string), onCmd func(string, string, int),
	_ env.Fallback,
) int {
	sess := e.newDCLSession(fsys, home)
	reader := env.NewLineReader(rw)
	for !sess.exited {
		select {
		case <-ctx.Done():
			return sess.last
		default:
		}
		wprint(rw, "$ ")
		line, err := reader.ReadLine()
		if err != nil && line == "" {
			return sess.last
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if onStart != nil {
			onStart(line)
		}
		var capBuf bytes.Buffer
		// The capture comes first: it still has what a client that is gone misses.
		mw := io.MultiWriter(&capBuf, rw)
		sess.ask = func(prompt string) (string, bool) {
			wprint(mw, prompt)
			reply, err := reader.ReadLine()
			if err != nil {
				return "", false
			}
			wprintf(&capBuf, "%s\r\n", reply) // which the terminal echoes
			return reply, true
		}
		code := sess.execLine(ctx, line, strings.NewReader(""), mw, mw)
		sess.last = code
		if onCmd != nil {
			onCmd(line, capBuf.String(), code)
		}
		if err != nil {
			return sess.last
		}
	}
	return sess.last
}

func (s *dclSession) execLine(ctx context.Context, raw string, stdin io.Reader, stdout, stderr io.Writer) int {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "$"))
	if trimmed == "" || strings.HasPrefix(trimmed, "!") {
		return 0
	}
	rc := s.execLineInner(ctx, trimmed, stdin, stdout, stderr)
	if rc == 0 {
		s.symbols["$STATUS"] = "%X00000001"
		s.symbols["$SEVERITY"] = "1"
	} else {
		s.symbols["$STATUS"] = "%X10000002"
		s.symbols["$SEVERITY"] = "2"
	}
	return rc
}

func (s *dclSession) execLineInner(ctx context.Context, trimmed string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Execute DCL command procedure (@FILE.COM).
	if procSpec, ok := strings.CutPrefix(trimmed, "@"); ok {
		return s.execProcedure(ctx, strings.TrimSpace(procSpec), stdin, stdout, stderr)
	}
	// Handle real DCL symbol assignment: `SYM = expr` or `SYM == expr` or `SYM := text`
	// while rejecting Linux-style `HISTFILE=/dev/null; ...` with %DCL-W-IVCHAR!
	if handled, rc := s.trySymbolAssign(trimmed, stderr); handled {
		return rc
	}

	tokens := strings.Fields(trimmed)
	if len(tokens) == 0 {
		return 0
	}
	rawVerb := strings.ToUpper(tokens[0])
	verb := rawVerb
	var verbQual string
	if qIdx := strings.IndexByte(rawVerb, '/'); qIdx > 0 {
		verb = rawVerb[:qIdx]
		verbQual = rawVerb[qIdx:]
	}
	if strings.Contains(verb, "=") {
		wprintf(stderr, "%%DCL-W-IVCHAR, invalid syntax - check use of special characters\r\n \\%s\\\r\n", rawVerb)
		return 1
	}
	if dIdx := strings.IndexAny(verb, ";|&()<>,"); dIdx > 0 {
		verb = verb[:dIdx]
	}
	tokens, ok := s.complete(verb, verbQual, tokens)
	if !ok {
		return 1
	}
	s.env.ExecDelay(ctx, verb)

	switch {
	case matchVerb(verb, "LOGOUT") || matchVerb(verb, "EXIT") || verb == "LO":
		if s.depth > 0 {
			return 0
		}
		wprintf(stdout, "  %s       logged out at %s\r\n",
			strings.ToUpper(s.fsys.User), formatVMSTime(time.Now()))
		s.exited = true
		return 0
	case matchVerb(verb, "SHOW") || verb == "SH":
		return s.cmdShow(tokens[1:], stdout, stderr)
	case matchVerb(verb, "START"):
		quals, queues := splitQualArgs(verbQual, tokens[1:])
		switch {
		case len(quals) > 0 && !hasQual(quals, "QUEUE", 2):
			return 0 // as for a processor that runs already
		case len(queues) == 0:
			wprint(stderr, insufficientParams)
		default:
			wprint(stderr, "%JBC-E-NOSUCHQUE, no such queue\r\n")
		}
		return 1
	case matchVerb(verb, "ENABLE"), matchVerb(verb, "DISABLE"):
		return 0 // autostart queues, which the system has none of
	case matchVerb(verb, "STOP"):
		return s.cmdStop(verbQual, tokens[1:], stderr)
	case matchVerb(verb, "MONITOR"):
		return s.cmdMonitor(tokens[1:], stdout)
	case matchVerb(verb, "SET"):
		return s.cmdSet(tokens[1:], stderr)
	case matchVerb(verb, "DEFINE") || verb == "DEF":
		return s.cmdDefine(tokens[1:], stderr)
	case matchVerb(verb, "DEASSIGN") || verb == "DEA":
		if len(tokens) >= 2 {
			delete(s.logicals, strings.ToUpper(strings.TrimSuffix(tokens[1], ":")))
		}
		return 0
	case matchVerb(verb, "DIRECTORY") || verb == "DIR":
		return s.cmdDirectory(verbQual, tokens[1:], stdout, stderr)
	case matchVerb(verb, "TYPE") || verb == "TY":
		return s.cmdType(verbQual, tokens[1:], stdout, stderr)
	case matchVerb(verb, "SEARCH") || verb == "SEA":
		return s.cmdSearch(verbQual, tokens[1:], stdin, stdout, stderr)
	case matchVerb(verb, "CREATE") || verb == "CRE":
		return s.cmdCreate(verbQual, tokens[1:], stdin, stderr)
	case matchVerb(verb, "WRITE") || verb == "WR":
		return s.cmdWrite(trimmed, tokens[1:], stdout, stderr)
	case matchVerb(verb, "DELETE") || verb == "DEL":
		return s.cmdDelete(verbQual, tokens[1:], stdout, stderr)
	case matchVerb(verb, "COPY"):
		return s.cmdCopy(verbQual, tokens[1:], stdout, stderr)
	case matchVerb(verb, "RENAME") || verb == "REN":
		return s.cmdRename(verbQual, tokens[1:], stdout, stderr)
	case matchVerb(verb, "APPEND") || verb == "APP":
		return s.cmdAppend(verbQual, tokens[1:], stderr)
	case matchVerb(verb, "PURGE"):
		return 0
	case matchVerb(verb, "WAIT"):
		if len(tokens) > 1 {
			clock.Sleep(ctx, deltaTime(tokens[1]))
		}
		return 0
	case matchVerb(verb, "CONTINUE"):
		return 0
	case matchVerb(verb, "PRODUCT") || verb == "PROD":
		return s.cmdProduct(tokens[1:], stdout, stderr)
	case matchVerb(verb, "RUN"):
		return s.cmdRun(verbQual, tokens[1:], stdout, stderr)
	case matchVerb(verb, "TCPIP"):
		return s.cmdTCPIP(tokens[1:], stdout, stderr)
	case matchVerb(verb, "AUTHORIZE") || (verb == "MCR" && len(tokens) >= 2 && matchVerb(strings.ToUpper(tokens[1]), "AUTHORIZE")):
		subArgs := tokens[1:]
		if verb == "MCR" {
			subArgs = tokens[2:]
		}
		return s.cmdAuthorize(subArgs, stdout, stderr)
	case matchVerb(verb, "HELP"):
		return s.cmdHelp(tokens[1:], stdout)
	case matchVerb(verb, "PIPE"):
		return s.cmdPipe(ctx, strings.Join(tokens[1:], " "), stdin, stdout, stderr)
	case verb == "CURL":
		return s.cmdFetch(ctx, tokens[1:], stdout, stderr)
	case verb == "JAVA":
		return s.cmdJava(tokens[1:], stdout, stderr)
	case verb == "HTTPD":
		return s.cmdHTTPD(tokens[1:], stdout, stderr)
	default:
		wprintf(stderr, "%%DCL-W-IVVERB, unrecognized command verb - check validity and spelling\r\n \\%s\\\r\n", verb)
		return 1
	}
}

func (s *dclSession) cmdStop(verbQual string, args []string, stderr io.Writer) int {
	idVal := ""
	checkQual := func(q string) {
		for part := range strings.SplitSeq(strings.ToUpper(q), "/") {
			if k, v, ok := strings.Cut(part, "="); ok && matchKeyword(k, "IDENTIFICATION") && len(k) >= 2 {
				idVal = v
			}
		}
	}
	checkQual(verbQual)
	for _, a := range args {
		if strings.HasPrefix(a, "/") {
			checkQual(a)
		}
	}
	if idVal != "" {
		pid, err := strconv.ParseUint(idVal, 16, 32)
		if err == nil && pid >= 0x20200000 {
			if found, failure := s.fsys.Workload().Signal(int(pid-0x20200000), "TERM", s.fsys.User, s.fsys.Superuser()); found {
				if failure == "" {
					return 0
				}
				wprint(stderr, "%SYSTEM-F-NOPRIV, insufficient privilege or object protection violation\r\n")
				return 1
			}
		}
		wprint(stderr, "%SYSTEM-F-NONEXPR, nonexistent process\r\n")
		return 1
	}
	if len(args) == 0 && verbQual == "" {
		return 0
	}
	wprint(stderr, "%SYSTEM-F-NONEXPR, nonexistent process\r\n")
	return 1
}

func (s *dclSession) cmdWrite(trimmed string, args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		wprint(stderr, insufficientParams)
		return 1
	}
	target := strings.ToUpper(strings.TrimSuffix(args[0], ":"))
	var out io.Writer
	switch target {
	case "SYS$OUTPUT":
		out = stdout
	case "SYS$ERROR":
		out = stderr
	default:
		wprintf(stderr, "%%DCL-E-NOTOPEN, logical name %s is not open\r\n", target)
		return 1
	}
	idx := strings.Index(strings.ToUpper(trimmed), target)
	if idx < 0 {
		return 0
	}
	rest := strings.TrimSpace(strings.TrimPrefix(trimmed[idx+len(target):], ":"))
	if rest == "" {
		wprint(out, "\r\n")
		return 0
	}
	parts := splitDCLArgs(rest)
	var sb strings.Builder
	for _, p := range parts {
		sb.WriteString(s.evalExpr(p))
	}
	wprintf(out, "%s\r\n", sb.String())
	return 0
}

func (s *dclSession) trySymbolAssign(trimmed string, stderr io.Writer) (handled bool, rc int) {
	eqIdx := strings.IndexByte(trimmed, '=')
	if eqIdx <= 0 {
		return false, 0
	}
	lhs := strings.TrimSpace(strings.TrimSuffix(trimmed[:eqIdx], ":"))
	if !isDCLIdent(lhs) {
		return false, 0
	}
	rhs := strings.TrimSpace(strings.TrimPrefix(trimmed[eqIdx+1:], "="))
	// Reject Linux-style `HISTFILE=/dev/null; ...` (unquoted `/` or `;` in RHS).
	if !strings.HasPrefix(rhs, `"`) && (strings.Contains(rhs, "/") || strings.Contains(rhs, ";")) {
		tok := strings.ToUpper(strings.Fields(trimmed)[0])
		wprintf(stderr, "%%DCL-W-IVCHAR, invalid syntax - check use of special characters\r\n \\%s\\\r\n", tok)
		return true, 1
	}
	s.symbols[strings.ToUpper(lhs)] = s.evalExpr(rhs)
	return true, 0
}

func isDCLIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '$' {
			return false
		}
	}
	return true
}

// splitDCLArgs splits a comma-separated DCL argument list, respecting quotes and parentheses.
func splitDCLArgs(raw string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := false
	depth := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '"' {
			if inQuote && i+1 < len(raw) && raw[i+1] == '"' {
				cur.WriteByte('"')
				cur.WriteByte('"')
				i++
				continue
			}
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if !inQuote {
			switch c {
			case '(':
				depth++
			case ')':
				if depth > 0 {
					depth--
				}
			case ',':
				if depth == 0 {
					parts = append(parts, strings.TrimSpace(cur.String()))
					cur.Reset()
					continue
				}
			}
		}
		cur.WriteByte(c)
	}
	if s := strings.TrimSpace(cur.String()); s != "" || len(parts) > 0 {
		parts = append(parts, s)
	}
	return parts
}

func splitTopLevelOp(expr string, op byte) (string, string, bool) {
	inQuote := false
	depth := 0
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if c == '"' {
			if inQuote && i+1 < len(expr) && expr[i+1] == '"' {
				i++
				continue
			}
			inQuote = !inQuote
			continue
		}
		if !inQuote {
			if c == '(' {
				depth++
			} else if c == ')' && depth > 0 {
				depth--
			} else if c == op && depth == 0 && i > 0 {
				return strings.TrimSpace(expr[:i]), strings.TrimSpace(expr[i+1:]), true
			}
		}
	}
	return "", "", false
}

func (s *dclSession) evalExpr(raw string) string {
	expr := strings.TrimSpace(raw)
	if expr == "" {
		return ""
	}
	// Handle top-level + (string concatenation or integer addition).
	if lhs, rhs, ok := splitTopLevelOp(expr, '+'); ok {
		lv := s.evalExpr(lhs)
		rv := s.evalExpr(rhs)
		if li, lerr := strconv.Atoi(lv); lerr == nil {
			if ri, rerr := strconv.Atoi(rv); rerr == nil && !strings.HasPrefix(lhs, `"`) && !strings.HasPrefix(rhs, `"`) {
				return strconv.Itoa(li + ri)
			}
		}
		return lv + rv
	}
	// Handle top-level integer arithmetic (-, *, /).
	for _, op := range []byte{'-', '*', '/'} {
		if lhs, rhs, ok := splitTopLevelOp(expr, op); ok {
			lv := s.evalExpr(lhs)
			rv := s.evalExpr(rhs)
			li, lerr := strconv.Atoi(lv)
			ri, rerr := strconv.Atoi(rv)
			if lerr == nil && rerr == nil {
				switch op {
				case '-':
					return strconv.Itoa(li - ri)
				case '*':
					return strconv.Itoa(li * ri)
				case '/':
					if ri != 0 {
						return strconv.Itoa(li / ri)
					}
				}
			}
		}
	}
	if len(expr) >= 2 && expr[0] == '"' && expr[len(expr)-1] == '"' {
		return strings.ReplaceAll(expr[1:len(expr)-1], `""`, `"`)
	}
	upper := strings.ToUpper(expr)
	if strings.HasPrefix(upper, "F$") {
		return s.evalLexical(expr)
	}
	if val, ok := s.symbols[upper]; ok {
		return val
	}
	return expr
}

const (
	vmsDiskMaxBlocks  = 71132960
	vmsDiskFreeBlocks = 48124200
	vmsDiskCluster    = 16
	vmsDiskVolLabel   = "VMS923SYS"
)

type vmsDevice struct {
	name      string
	shortName string // name without allocation class prefix (e.g. DKA0: for $1$DKA0:)
	status    string
	volLabel  string
	freeBlks  int
	maxBlks   int
	transCnt  int
	mntCnt    int
	cluster   int
	isDisk    bool
	mounted   bool
}

func vmsDevices() []vmsDevice {
	return []vmsDevice{
		{
			name: "DSA0:", shortName: "DSA0:", status: "Mounted", volLabel: vmsDiskVolLabel,
			freeBlks: vmsDiskFreeBlocks, maxBlks: vmsDiskMaxBlocks, transCnt: 412, mntCnt: 1,
			cluster: vmsDiskCluster, isDisk: true, mounted: true,
		},
		{
			name: "$1$DKA0:", shortName: "DKA0:", status: "ShadowSetMember", volLabel: vmsDiskVolLabel,
			freeBlks: vmsDiskFreeBlocks, maxBlks: vmsDiskMaxBlocks, transCnt: 1, mntCnt: 1,
			cluster: vmsDiskCluster, isDisk: true, mounted: true,
		},
		{name: "OPA0:", shortName: "OPA0:", status: "Online"},
		{name: "EWA0:", shortName: "EWA0:", status: "Online"},
		{name: "TNA0:", shortName: "TNA0:", status: "Online"},
	}
}

func (s *dclSession) currentSysDisk() string {
	cleaned := strings.TrimPrefix(path.Clean(s.cwd), "/")
	if dev, _, ok := strings.Cut(cleaned, "/"); ok && dev != "" {
		return strings.ToUpper(dev) + ":"
	}
	return "DSA0:"
}

func (s *dclSession) lookupVMSDevice(raw string) (vmsDevice, bool) {
	dev := strings.ToUpper(strings.TrimSpace(raw))
	dev = strings.TrimPrefix(dev, "_")
	devNoColon := strings.TrimSuffix(dev, ":")
	switch devNoColon {
	case "SYS$SYSDEVICE", "SYS$SYSROOT":
		dev = "DSA0:"
	case "SYS$DISK":
		cur := strings.TrimSuffix(s.currentSysDisk(), ":")
		if cur == "SYS$SYSROOT" {
			dev = "DSA0:"
		} else {
			dev = cur + ":"
		}
	default:
		if devNoColon != "" {
			dev = devNoColon + ":"
		}
	}
	for _, d := range vmsDevices() {
		if d.name == dev || d.shortName == dev {
			return d, true
		}
	}
	return vmsDevice{}, false
}

func (s *dclSession) userUIC(name string) string {
	usr, _ := s.env.LookupPersonaUser(name)
	if strings.EqualFold(usr.Name, "SYSTEM") {
		return "[000001,000004]"
	}
	return fmt.Sprintf("[%06o,%06o]", usr.GID, usr.UID)
}

func (s *dclSession) isPrivileged() bool {
	u := strings.ToUpper(strings.TrimSpace(s.fsys.User))
	return u == "SYSTEM" || u == "ADMIN" || s.fsys.Superuser()
}

func (s *dclSession) formatUptime() string {
	dur := max(time.Since(s.env.BootTime), time.Minute)
	upDays := int(dur / (24 * time.Hour))
	upHours := int((dur % (24 * time.Hour)) / time.Hour)
	upMins := int((dur % time.Hour) / time.Minute)
	upSecs := int((dur % time.Minute) / time.Second)
	return fmt.Sprintf("%d %02d:%02d:%02d", upDays, upHours, upMins, upSecs)
}

func (s *dclSession) evalLexical(call string) string {
	openIdx := strings.IndexByte(call, '(')
	closeIdx := strings.LastIndexByte(call, ')')
	if openIdx < 0 || closeIdx <= openIdx {
		return call
	}
	fn := strings.ToUpper(call[:openIdx])
	rawInner := call[openIdx+1 : closeIdx]
	args := splitDCLArgs(rawInner)
	arg0 := ""
	if len(args) > 0 {
		arg0 = s.evalExpr(args[0])
	}
	arg0Upper := strings.ToUpper(arg0)
	node := strings.ToUpper(s.env.Config.Hostname)

	switch fn {
	case "F$GETSYI":
		switch arg0Upper {
		case "VERSION":
			return vmsVersion + "  "
		case "NODENAME":
			return node
		case "HW_NAME":
			return "HPE ProLiant DL380 Gen10"
		case "ARCH_NAME", "NODE_HWTYPE":
			return "x86_64"
		case "ARCH_TYPE", "SYSTYPE":
			return "4"
		case "NODE_SWVERS":
			return vmsVersion
		case "BOOTTIME":
			return formatVMSTime(s.env.BootTime)
		case "UPTIME":
			return s.formatUptime()
		case "AVAILCPU_CNT", "ACTIVECPU_CNT":
			return "2"
		case "MEMSIZE":
			return "2097152"
		case "PAGE_SIZE":
			return "8192"
		case "CLUSTER_MEMBER":
			return "TRUE"
		case "CLUSTER_NODES":
			return "1"
		case "CLUSTER_FSYSID":
			return "000000000401"
		default:
			return ""
		}
	case "F$GETJPI":
		if len(args) < 2 {
			return ""
		}
		item := strings.ToUpper(s.evalExpr(args[1]))
		user := strings.ToUpper(s.fsys.User)
		switch item {
		case "USERNAME":
			return fmt.Sprintf("%-12s", user)
		case "PRCNAM":
			return user
		case "PID":
			return "20200410"
		case "UIC":
			return s.userUIC(user)
		case "MODE":
			return "INTERACTIVE"
		case "TERMINAL":
			return "FTA1:"
		case "IMAGNAME":
			return "DSA0:[SYS0.SYSCOMMON.SYSEXE]DCL.EXE"
		case "CPUTIM":
			return "42"
		case "CURPRIV", "PROCPRIV":
			if s.isPrivileged() {
				return "CMKRNL,CMEXEC,SYSNAM,GRPNAM,ALLSPOOL,DETACH,DIAGNOSE,LOG_IO,GROUP,ACNT,PRMCEB,PRMMBX,PSWAPM,ALTPRI,SETPRV,TMPMBX,WORLD,MOUNT,OPER,EXQUOTA,NETMBX,VOLPRO,PHY_IO,BUGCHK,PRMGBL,SYSGBL,PFNMAP,SHMEM,SYSPRV,BYPASS,SYSLCK,SHARE,UPGRADE,DOWNGRADE,GRPPRV,READALL,SECURITY"
			}
			return "NETMBX,TMPMBX"
		default:
			return ""
		}
	case "F$PRIVILEGE":
		if s.isPrivileged() {
			return "TRUE"
		}
		for priv := range strings.SplitSeq(arg0Upper, ",") {
			p := strings.TrimSpace(priv)
			if p != "" && p != "NETMBX" && p != "TMPMBX" {
				return "FALSE"
			}
		}
		return "TRUE"
	case "F$GETDVI":
		if len(args) < 2 {
			return ""
		}
		devSpec := s.evalExpr(args[0])
		item := strings.ToUpper(s.evalExpr(args[1]))
		d, exists := s.lookupVMSDevice(devSpec)
		if item == "EXISTS" {
			if exists {
				return "TRUE"
			}
			return "FALSE"
		}
		if !exists {
			return ""
		}
		switch item {
		case "FREEBLOCKS":
			return strconv.Itoa(d.freeBlks)
		case "MAXBLOCK":
			return strconv.Itoa(d.maxBlks)
		case "VOLNAM":
			return d.volLabel
		case "MNT":
			if d.mounted {
				return "TRUE"
			}
			return "FALSE"
		case "DEVNAM":
			return "_" + d.name
		case "CLUSTER":
			return strconv.Itoa(d.cluster)
		case "SHDW_MASTER":
			if d.name == "DSA0:" {
				return "TRUE"
			}
			return "FALSE"
		case "SHDW_MEMBER":
			if d.name == "$1$DKA0:" {
				return "TRUE"
			}
			return "FALSE"
		default:
			return ""
		}
	case "F$USER":
		return s.userUIC(s.fsys.User)
	case "F$TIME":
		return formatVMSTime(time.Now())
	case "F$DIRECTORY":
		return vfsToVMSDir(s.cwd)
	case "F$MODE":
		return "INTERACTIVE"
	case "F$PROCESS":
		return strings.ToUpper(s.fsys.User)
	case "F$VERIFY":
		return "0"
	case "F$SEARCH":
		if arg0 == "" {
			return ""
		}
		p := vmsToVFS(s.cwd, arg0, s.logicals)
		if info, err := s.fsys.Stat(p); err == nil {
			if info.Mode.IsDir() {
				return vfsToVMS(path.Dir(p)) + strings.ToUpper(path.Base(p)) + ".DIR;1"
			}
			return vfsToVMS(path.Dir(p)) + strings.ToUpper(path.Base(p)) + ";1"
		}
		return ""
	case "F$LENGTH":
		return strconv.Itoa(len(arg0))
	case "F$EXTRACT":
		if len(args) < 3 {
			return ""
		}
		start, err1 := strconv.Atoi(s.evalExpr(args[0]))
		length, err2 := strconv.Atoi(s.evalExpr(args[1]))
		str := s.evalExpr(args[2])
		if err1 != nil || err2 != nil || start < 0 || length <= 0 || start >= len(str) {
			return ""
		}
		end := min(start+length, len(str))
		return str[start:end]
	case "F$LOCATE":
		if len(args) < 2 {
			return "0"
		}
		sub := s.evalExpr(args[0])
		str := s.evalExpr(args[1])
		if idx := strings.Index(str, sub); idx >= 0 {
			return strconv.Itoa(idx)
		}
		return strconv.Itoa(len(str))
	case "F$ELEMENT":
		if len(args) < 3 {
			return ""
		}
		idx, err := strconv.Atoi(s.evalExpr(args[0]))
		delim := s.evalExpr(args[1])
		str := s.evalExpr(args[2])
		if err != nil || idx < 0 || delim == "" {
			return delim
		}
		elems := strings.Split(str, delim)
		if idx >= len(elems) {
			return delim
		}
		return elems[idx]
	case "F$EDIT":
		if len(args) < 2 {
			return arg0
		}
		res := arg0
		for op := range strings.SplitSeq(strings.ToUpper(s.evalExpr(args[1])), ",") {
			switch strings.TrimSpace(op) {
			case "TRIM":
				res = strings.TrimSpace(res)
			case "UPCASE":
				res = strings.ToUpper(res)
			case "LOWERCASE":
				res = strings.ToLower(res)
			case "COLLAPSE":
				res = strings.ReplaceAll(strings.ReplaceAll(res, " ", ""), "\t", "")
			case "COMPRESS":
				res = strings.Join(strings.Fields(res), " ")
			}
		}
		return res
	case "F$INTEGER":
		if n, err := strconv.Atoi(strings.TrimSpace(arg0)); err == nil {
			return strconv.Itoa(n)
		}
		return "0"
	case "F$STRING":
		return arg0
	case "F$TYPE":
		val, ok := s.symbols[arg0Upper]
		if !ok {
			return ""
		}
		if _, err := strconv.Atoi(val); err == nil {
			return "INTEGER"
		}
		return "STRING"
	case "F$ENVIRONMENT":
		if arg0Upper == "DEFAULT" {
			return vfsToVMS(s.cwd)
		}
		return "INTERACTIVE"
	case "F$TRNLNM":
		switch arg0Upper {
		case "SYS$NODE":
			return node + "::"
		case "SYS$SYSDEVICE":
			return "DSA0:"
		case "SYS$SYSROOT":
			return "DSA0:[SYS0.]"
		case "SYS$DISK":
			return s.currentSysDisk()
		default:
		}
		if v, ok := s.logicals[arg0Upper]; ok {
			if strings.HasPrefix(v, "/") {
				return vfsToVMS(v)
			}
			return v
		}
		return ""
	default:
		return call
	}
}

func (s *dclSession) execProcedure(ctx context.Context, spec string, stdin io.Reader, stdout, stderr io.Writer) int {
	if s.depth >= 4 {
		return 0
	}
	if !strings.Contains(spec, ".") {
		spec += ".COM"
	}
	p := vmsToVFS(s.cwd, spec, s.logicals)
	data, err := s.fsys.ReadFile(p)
	if err != nil {
		wprintf(stderr, "%%DCL-E-OPENIN, error opening %s as input\r\n-RMS-E-FNF, file not found\r\n", strings.ToUpper(spec))
		return 1
	}
	s.depth++
	defer func() { s.depth-- }()
	code := 0
	var pending strings.Builder
	for rawLine := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if pending.Len() == 0 && (trimmed == "" || strings.HasPrefix(trimmed, "$!") || strings.HasPrefix(trimmed, "!")) {
			continue
		}
		if strings.HasSuffix(trimmed, "-") && !strings.HasPrefix(trimmed, "$!") {
			if pending.Len() > 0 {
				pending.WriteByte(' ')
			}
			pending.WriteString(strings.TrimSpace(strings.TrimSuffix(trimmed, "-")))
			continue
		}
		if pending.Len() > 0 {
			pending.WriteByte(' ')
			pending.WriteString(trimmed)
			line = pending.String()
			pending.Reset()
		}
		code = s.execLine(ctx, line, stdin, stdout, stderr)
	}
	if pending.Len() > 0 {
		code = s.execLine(ctx, pending.String(), stdin, stdout, stderr)
	}
	return code
}

func (s *dclSession) cmdPipe(ctx context.Context, rest string, stdin io.Reader, stdout, stderr io.Writer) int {
	code := 0
	for seg := range strings.SplitSeq(rest, ";") {
		stages := strings.Split(seg, "|")
		curIn := stdin
		for i, st := range stages {
			var buf bytes.Buffer
			outW := stdout
			if i < len(stages)-1 {
				outW = &buf
			}
			code = s.execLine(ctx, strings.TrimSpace(st), curIn, outW, stderr)
			if i < len(stages)-1 {
				curIn = bytes.NewReader(buf.Bytes())
			}
		}
	}
	return code
}

// deltaTime parses a time as WAIT takes it: hours, minutes and seconds
// between colons, each of which may be missing.
func deltaTime(s string) (d time.Duration) {
	units := []time.Duration{time.Hour, time.Minute, time.Second}
	for i, field := range strings.SplitN(s, ":", len(units)) {
		if n, err := strconv.ParseFloat(field, 64); err == nil && n > 0 {
			d += time.Duration(min(n, 9999) * float64(units[i]))
		}
	}
	return d
}
