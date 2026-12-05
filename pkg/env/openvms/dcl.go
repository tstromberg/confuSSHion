package openvms

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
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
}

func formatVMSTime(t time.Time) string {
	return strings.ToUpper(t.UTC().Format("2-Jan-2006 15:04:05.00"))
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
			"SYS$MANAGER": "/SYS$SYSROOT/SYSMGR",
			"SYS$STARTUP": "/SYS$SYSROOT/SYSMGR",
			"SYS$SYSTEM":  "/SYS$SYSROOT/SYSEXE",
			"SYS$LOGIN":   home,
			"SYS$SCRATCH": home,
			"SYS$SYLOGIN": "/SYS$SYSROOT/SYSMGR/SYLOGIN.COM",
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
) int {
	sess := e.newDCLSession(fsys, home)
	reader := bufio.NewReader(rw)
	for !sess.exited {
		select {
		case <-ctx.Done():
			return sess.last
		default:
		}
		wprint(rw, "$ ")
		line, err := reader.ReadString('\n')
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
		mw := io.MultiWriter(rw, &capBuf)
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
	if strings.Contains(rawVerb, "=") {
		wprintf(stderr, "%%DCL-W-IVCHAR, invalid syntax - check use of special characters\r\n \\%s\\\r\n", rawVerb)
		return 1
	}
	verb := rawVerb
	var verbQual string
	if qIdx := strings.IndexByte(rawVerb, '/'); qIdx > 0 {
		verb = rawVerb[:qIdx]
		verbQual = rawVerb[qIdx:]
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
		return s.cmdType(tokens[1:], stdout, stderr)
	case matchVerb(verb, "SEARCH") || verb == "SEA":
		return s.cmdSearch(tokens[1:], stdin, stdout, stderr)
	case matchVerb(verb, "CREATE") || verb == "CRE":
		return s.cmdCreate(verbQual, tokens[1:], stderr)
	case matchVerb(verb, "WRITE") || verb == "WR":
		if len(tokens) >= 3 && strings.EqualFold(tokens[1], "SYS$OUTPUT") {
			expr := strings.TrimSpace(trimmed[strings.Index(strings.ToUpper(trimmed), "SYS$OUTPUT")+len("SYS$OUTPUT"):])
			wprintf(stdout, "%s\r\n", s.evalExpr(expr))
		}
		return 0
	case matchVerb(verb, "DELETE") || verb == "DEL":
		return s.cmdDelete(tokens[1:], stderr)
	case matchVerb(verb, "COPY"):
		return s.cmdCopy(tokens[1:], stderr)
	case matchVerb(verb, "PURGE"):
		return 0
	case matchVerb(verb, "TCPIP"):
		return s.cmdTCPIP(tokens[1:], stdout)
	case matchVerb(verb, "HELP"):
		wprint(stdout, "\r\nInformation available:\r\n\r\n"+
			"  COPY       CREATE     DEASSIGN   DEFINE     DELETE     DIRECTORY\r\n"+
			"  EXIT       HELP       LOGOUT     PIPE       PURGE      SEARCH\r\n"+
			"  SET        SHOW       TCPIP      TYPE       WRITE\r\n\r\n")
		return 0
	case matchVerb(verb, "PIPE"):
		return s.cmdPipe(ctx, strings.Join(tokens[1:], " "), stdin, stdout, stderr)
	case verb == "CURL":
		return s.cmdFetch(ctx, tokens[1:], stdout, stderr)
	default:
		wprintf(stderr, "%%DCL-W-IVVERB, unrecognized command verb - check validity and spelling\r\n \\%s\\\r\n", verb)
		return 1
	}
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

func (s *dclSession) evalExpr(raw string) string {
	expr := strings.TrimSpace(raw)
	if len(expr) >= 2 && expr[0] == '"' && expr[len(expr)-1] == '"' {
		return expr[1 : len(expr)-1]
	}
	upper := strings.ToUpper(expr)
	if strings.HasPrefix(upper, "F$") {
		return s.evalLexical(upper)
	}
	if val, ok := s.symbols[upper]; ok {
		return val
	}
	return expr
}

func (s *dclSession) evalLexical(call string) string {
	openIdx := strings.IndexByte(call, '(')
	closeIdx := strings.LastIndexByte(call, ')')
	if openIdx < 0 || closeIdx <= openIdx {
		return call
	}
	fn := call[:openIdx]
	arg := strings.Trim(strings.TrimSpace(call[openIdx+1:closeIdx]), `"`)
	node := strings.ToUpper(s.env.Config.Hostname)

	switch fn {
	case "F$GETSYI":
		switch arg {
		case "VERSION":
			return vmsVersion + "  "
		case "NODENAME":
			return node
		case "HW_NAME":
			return "HPE ProLiant DL380 Gen10"
		case "ARCH_NAME":
			return "x86_64"
		case "BOOTTIME":
			return formatVMSTime(s.env.BootTime)
		default:
			return ""
		}
	case "F$USER":
		if strings.EqualFold(s.fsys.User, "SYSTEM") {
			return "[000001,000004]"
		}
		return "[000200,000200]"
	case "F$TIME":
		return formatVMSTime(time.Now())
	case "F$DIRECTORY":
		return vfsToVMS(s.cwd)
	case "F$ENVIRONMENT":
		if arg == "DEFAULT" {
			return vfsToVMS(s.cwd)
		}
		return "INTERACTIVE"
	case "F$TRNLNM":
		if arg == "SYS$NODE" {
			return node + "::"
		}
		if v, ok := s.logicals[arg]; ok {
			return vfsToVMS(v)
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
	for line := range strings.SplitSeq(string(data), "\n") {
		code = s.execLine(ctx, line, stdin, stdout, stderr)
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

func matchVerb(got, full string) bool {
	if len(got) < 3 || len(got) > len(full) {
		return false
	}
	return strings.HasPrefix(full, got)
}

func (s *dclSession) cmdMonitor(args []string, stdout io.Writer) int {
	topic := "SYSTEM"
	if len(args) > 0 {
		topic = strings.ToUpper(args[0])
	}
	now := formatVMSTime(time.Now())
	wprintf(stdout, "\r\n                                OpenVMS Monitor Utility\r\n")
	if matchVerb(topic, "PROCESSES") {
		wprintf(stdout, "                                 TOP CPU TIME PROCESSES\r\n")
		wprintf(stdout, "                                 on node %s  %s\r\n\r\n", s.env.Config.Hostname, now)
		wprintf(stdout, "  PID       Process Name    State  Pri      I/O       CPU       Page flts  Pages\r\n")
		wprintf(stdout, "  00000101  SWAPPER         HIB     16        0   0 00:00:01.14        0       0\r\n")
		wprintf(stdout, "  00000124  VSI$SSH_SSHD    HIB      6     1482   0 00:00:14.22      842    1240\r\n")
		wprintf(stdout, "  00000142  %-14s  CUR      4      184   0 00:00:00.42      312     860\r\n\r\n",
			strings.ToUpper(s.fsys.User))
		return 0
	}
	wprintf(stdout, "                                   SYSTEM STATISTICS\r\n")
	wprintf(stdout, "                                 on node %s  %s\r\n\r\n", s.env.Config.Hostname, now)
	wprintf(stdout, "                                       CUR        AVE        MIN        MAX\r\n")
	wprintf(stdout, "  CPU Busy (%%)                        2.40       1.80       0.20       6.10\r\n")
	wprintf(stdout, "  Free Memory (Pages)              1842100    1841920    1838400    1845200\r\n")
	wprintf(stdout, "  Direct I/O Rate                     4.20       3.80       0.00      18.40\r\n")
	wprintf(stdout, "  Buffered I/O Rate                  12.60      10.40       1.20      42.00\r\n")
	wprintf(stdout, "  Process Count                         14         14         14         15\r\n\r\n")
	return 0
}

func matchKeyword(got, full string) bool {
	return got != "" && strings.HasPrefix(full, got)
}

func (s *dclSession) cmdShow(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "%DCL-W-ABKEYW, ambiguous keyword\r\n")
		return 1
	}
	item := strings.ToUpper(args[0])
	if item == "S" || item == "C" || item == "L" {
		wprintf(stderr, "%%DCL-W-ABKEYW, ambiguous keyword - supply more characters\r\n \\%s\\\r\n", item)
		return 1
	}
	node := strings.ToUpper(s.env.Config.Hostname)
	nowStr := formatVMSTime(time.Now())
	dur := max(time.Since(s.env.BootTime), time.Minute)
	upDays := int(dur / (24 * time.Hour))

	switch {
	case matchKeyword(item, "SYSTEM") && len(item) >= 3:
		wprintf(stdout, "OpenVMS %s  on node %s   %s   Uptime  %d 11:14:22\r\n"+
			"  Pid    Process Name    State  Pri      I/O       CPU       Page flts  Pages\r\n"+
			"20200101 SWAPPER         HIB     16        0   0 00:00:04.12         0      4\r\n"+
			"20200109 CONFIGURE       HIB     10       42   0 00:00:00.18       140    212\r\n"+
			"20200112 JOB_CONTROL     HIB     10      842   0 00:00:02.41       420    618\r\n"+
			"2020011A TCPIP$INETACP   HIB     10    14280   0 00:01:12.04      1240   1420\r\n"+
			"20200122 VSI$SSH_SSHD    LEF      8     4120   0 00:00:18.42      1840   2120\r\n",
			vmsVersion, node, nowStr, upDays)
		for _, vp := range shell.ListProcs(s.fsys) {
			wprintf(stdout, "2020%04X %-15s LEF      4       12   0 00:00:00.10       120    512\r\n", vp.PID, strings.ToUpper(vp.Cmd))
		}
		wprintf(stdout, "20200410 %-15s CUR      4      184   0 00:00:00.42       312    640\r\n", strings.ToUpper(s.fsys.User))
		return 0
	case matchKeyword(item, "STATUS") && len(item) >= 2:
		wprintf(stdout, "Status: %s   CPU: 00:00:00.42   PF: 312   IO: 184   MEM: 640\r\n", nowStr)
		return 0
	case matchKeyword(item, "SYMBOL") && len(item) >= 3:
		return s.cmdShowSymbol(args[1:], stdout)
	case matchKeyword(item, "USERS"):
		wprintf(stdout, "      OpenVMS User Processes at %s\r\n    Total number of users = 1,  number of processes = 1\r\n\r\n"+
			" Username     Node     Interactive  Subprocess   Batch\r\n %-12s %-8s           1\r\n",
			nowStr, strings.ToUpper(s.fsys.User), node)
		return 0
	case matchKeyword(item, "CPU") && len(item) >= 2:
		wprintf(stdout, "\r\nSystem: %s, HPE ProLiant DL380 Gen10\r\n\r\n"+
			"CPU 00  State: RUN    CPUDB: FFFF8300.00000000  Handle: 00000000\r\n"+
			"CPU 01  State: RUN    CPUDB: FFFF8300.00010000  Handle: 00000001\r\n", node)
		return 0
	case matchKeyword(item, "CLUSTER") && len(item) >= 2:
		wprintf(stdout, "View of Cluster from system ID 1025  node: %s             %s\r\n"+
			"+-------------------+---------+\r\n|      SYSTEMS      | MEMBERS |\r\n"+
			"+--------+----------+---------+\r\n|  NODE  | SOFTWARE |  STATUS |\r\n"+
			"+--------+----------+---------+\r\n| %-6s | VMS %s| MEMBER  |\r\n+--------+----------+---------+\r\n",
			node, nowStr, node, vmsVersion)
		return 0
	case matchKeyword(item, "LICENSE") && len(item) >= 2:
		wprintf(stdout, "Active licenses on node %s:\r\n\r\n"+
			"------- Product ID --------    ---- Rating ----- -- Version --\r\n"+
			"Product            Producer    Units  Avails Activ Version Release    Termination\r\n"+
			"OPENVMS-X86-BOE    VSI            0  0     100   9.2  (none)       31-DEC-2027\r\n"+
			"TCPIP              VSI            0  0     100   6.0  (none)       31-DEC-2027\r\n"+
			"VSI-OPENSSH        VSI            0  0     100   8.9  (none)       31-DEC-2027\r\n", node)
		return 0
	case matchKeyword(item, "QUEUE"):
		wprintf(stdout, "Batch queue SYS$BATCH, idle, on %s::\r\n", node)
		return 0
	case matchKeyword(item, "MEMORY"):
		wprintf(stdout, "              System Memory Resources on %s\r\n\r\n"+
			"Physical Memory Usage (pages):     Total        Free      In Use    Modified\r\n"+
			"  Main Memory (16.00GB)          2097152     1642180      441200       13772\r\n", nowStr)
		return 0
	case matchKeyword(item, "DEVICE") && len(item) >= 3:
		wprintf(stdout, "\r\nDevice                  Device           Error    Volume         Free  Trans Mnt\r\n"+
			" Name                   Status           Count     Label        Blocks Count Cnt\r\n"+
			"DSA0:                   Mounted              0  VMS923SYS     48124200   412   1\r\n"+
			"EWA0:                   Online               0\r\n")
		return 0
	case matchKeyword(item, "DEFAULT") && len(item) >= 3:
		wprintf(stdout, "  %s\r\n", vfsToVMS(s.cwd))
		return 0
	case matchKeyword(item, "TIME"):
		wprintf(stdout, "  %s\r\n", nowStr)
		return 0
	case matchKeyword(item, "NETWORK"):
		wprintf(stdout, "Product:  TCP/IP        Node:  %s.%s       Address(es):  %s\r\n",
			node, s.env.Config.Domain, s.env.Config.IPv4)
		return 0
	case matchKeyword(item, "PROCESS"):
		wprintf(stdout, "%s   User: %s           Process ID:   20200410\r\n"+
			"                      Node: %s           Process name: %q\r\n",
			nowStr, strings.ToUpper(s.fsys.User), node, strings.ToUpper(s.fsys.User))
		return 0
	case matchKeyword(item, "LOGICAL") && len(item) >= 2:
		wprintf(stdout, "  \"SYS$NODE\" = \"%s::\" (LNM$SYSTEM_TABLE)\r\n", node)
		keys := make([]string, 0, len(s.logicals))
		for k := range s.logicals {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			wprintf(stdout, "  %q = %q (LNM$PROCESS_TABLE)\r\n", k, vfsToVMS(s.logicals[k]))
		}
		return 0
	default:
		wprintf(stderr, "%%DCL-W-IVKEYW, unrecognized keyword - check validity and spelling\r\n \\%s\\\r\n", item)
		return 1
	}
}

func (s *dclSession) cmdShowSymbol(args []string, stdout io.Writer) int {
	want := "*"
	if len(args) > 0 {
		want = strings.ToUpper(args[0])
	}
	keys := make([]string, 0, len(s.symbols))
	for k := range s.symbols {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if want == "*" || want == k {
			wprintf(stdout, "  %s = %q\r\n", k, s.symbols[k])
		}
	}
	return 0
}

func (s *dclSession) cmdDefine(args []string, stderr io.Writer) int {
	var pos []string
	for _, a := range args {
		if !strings.HasPrefix(a, "/") {
			pos = append(pos, a)
		}
	}
	if len(pos) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing logical name or equivalence string\r\n")
		return 1
	}
	name := strings.ToUpper(strings.TrimSuffix(pos[0], ":"))
	s.logicals[name] = vmsToVFS(s.cwd, pos[1], s.logicals)
	return 0
}

func (s *dclSession) cmdSet(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "%DCL-W-ABKEYW, ambiguous keyword\r\n")
		return 1
	}
	sub := strings.ToUpper(args[0])
	switch {
	case matchKeyword(sub, "DEFAULT") && len(sub) >= 3:
		if len(args) < 2 {
			wprint(stderr, "%DCL-W-MISSING, missing directory specification\r\n")
			return 1
		}
		target := vmsToVFS(s.cwd, args[1], s.logicals)
		info, err := s.fsys.Stat(target)
		if err != nil || !info.Mode.IsDir() {
			wprint(stderr, "%RMS-E-DNF, directory not found\r\n")
			return 1
		}
		s.cwd = target
		return 0
	case matchKeyword(sub, "NOON") || sub == "ON" || matchKeyword(sub, "VERIFY") ||
		matchKeyword(sub, "NOVERIFY") || matchKeyword(sub, "PROMPT") || matchKeyword(sub, "TERMINAL"):
		return 0
	default:
		wprintf(stderr, "%%DCL-W-IVKEYW, unrecognized keyword - check validity and spelling\r\n \\%s\\\r\n", sub)
		return 1
	}
}

func (s *dclSession) cmdCreate(verbQual string, args []string, stderr io.Writer) int {
	isDir := strings.HasPrefix(strings.ToUpper(verbQual), "/DIR")
	var target string
	for _, a := range args {
		if strings.HasPrefix(strings.ToUpper(a), "/DIR") {
			isDir = true
			continue
		}
		if !strings.HasPrefix(a, "/") && target == "" {
			target = a
		}
	}
	if target == "" {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	vfsPath := vmsToVFS(s.cwd, target, s.logicals)
	if isDir {
		if err := mkdirAll(s.fsys, vfsPath); err != nil {
			wprintf(stderr, "%%CREATE-E-DIRNOTCRE, %v\r\n", err)
			return 1
		}
		return 0
	}
	if err := s.fsys.WriteFile(vfsPath, nil, 0o644, false); err != nil {
		wprintf(stderr, "%%CREATE-E-OPENOUT, %v\r\n", err)
		return 1
	}
	return 0
}

func (s *dclSession) cmdDelete(args []string, stderr io.Writer) int {
	var targets []string
	for _, t := range args {
		if !strings.HasPrefix(t, "/") {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	code := 0
	for _, t := range targets {
		// Real OpenVMS DELETE requires an explicit version number (;1 or ;*).
		if !strings.Contains(t, ";") {
			wprintf(stderr, "%%DELETE-E-NOVER, version number required in %s\r\n", strings.ToUpper(t))
			code = 1
			continue
		}
		if err := s.fsys.Remove(vmsToVFS(s.cwd, t, s.logicals)); err != nil {
			wprintf(stderr, "%%DELETE-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", strings.ToUpper(t))
			code = 1
		}
	}
	return code
}

func (s *dclSession) cmdDirectory(verbQual string, args []string, stdout, stderr io.Writer) int {
	full := strings.HasPrefix(strings.ToUpper(verbQual), "/F")
	target := s.cwd
	for _, a := range args {
		if strings.HasPrefix(a, "/") {
			if strings.HasPrefix(strings.ToUpper(a), "/F") {
				full = true
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			wprintf(stderr, "%%DCL-W-PARMDEL, invalid parameter delimiter - check use of special characters\r\n \\%s\\\r\n", a)
			return 1
		}
		target = vmsToVFS(s.cwd, a, s.logicals)
		break
	}
	var names []string
	baseDir := target
	if info, statErr := s.fsys.Stat(target); statErr == nil && !info.Mode.IsDir() {
		baseDir = path.Dir(target)
		names = []string{path.Base(target)}
	} else {
		var err error
		names, err = s.fsys.ReadDir(target)
		if err != nil {
			wprint(stderr, "%DIRECT-W-NOFILES, no files found\r\n")
			return 1
		}
		slices.Sort(names)
	}
	wprintf(stdout, "\r\nDirectory %s\r\n\r\n", vfsToVMS(baseDir))
	for _, name := range names {
		ent, statErr := s.fsys.Stat(path.Join(baseDir, name))
		if statErr != nil {
			continue
		}
		disp := strings.ToUpper(name) + ";1"
		if ent.Mode.IsDir() {
			disp = strings.ToUpper(name) + ".DIR;1"
		}
		if full {
			blocks := max((ent.Size+511)/512, 1)
			wprintf(stdout, "%s                  File ID:  (412,1,0)\r\n"+
				"Size:           %d/%d         Owner:    [SYSTEM]\r\n"+
				"Created:    %s\r\n"+
				"File organization:  Sequential\r\n\r\n", disp, blocks, blocks, formatVMSTime(ent.MTime))
		} else {
			wprintf(stdout, "%s\r\n", disp)
		}
	}
	wprintf(stdout, "\r\nTotal of %d files.\r\n", len(names))
	return 0
}

func (s *dclSession) cmdType(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	p := vmsToVFS(s.cwd, args[0], s.logicals)
	data, err := s.fsys.ReadFile(p)
	if err != nil {
		wprintf(stderr, "%%TYPE-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", args[0])
		return 1
	}
	_, _ = stdout.Write(data) //nolint:errcheck // best-effort type
	return 0
}

func (s *dclSession) cmdSearch(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing search string\r\n")
		return 1
	}
	srcArg := args[0]
	pat := strings.ToUpper(strings.Trim(args[1], `"`))
	var data []byte
	if strings.EqualFold(srcArg, "SYS$INPUT") {
		if stdin != nil {
			data, _ = io.ReadAll(stdin) //nolint:errcheck // best-effort pipe read
		}
	} else {
		var err error
		data, err = s.fsys.ReadFile(vmsToVFS(s.cwd, srcArg, s.logicals))
		if err != nil {
			wprintf(stderr, "%%SEARCH-E-OPENIN, error opening %s as input\r\n", srcArg)
			return 1
		}
	}
	found := false
	for line := range strings.SplitSeq(string(data), "\n") {
		clean := strings.TrimRight(line, "\r")
		if strings.Contains(strings.ToUpper(clean), pat) {
			wprintf(stdout, "%s\r\n", clean)
			found = true
		}
	}
	if !found {
		wprint(stderr, "%SEARCH-I-NOMATCHES, no strings matched\r\n")
		return 1
	}
	return 0
}

func (s *dclSession) cmdCopy(args []string, stderr io.Writer) int {
	if len(args) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	src := vmsToVFS(s.cwd, args[0], s.logicals)
	dst := vmsToVFS(s.cwd, args[1], s.logicals)
	data, err := s.fsys.ReadFile(src)
	if err != nil {
		wprint(stderr, "%COPY-E-OPENIN, error opening input file\r\n")
		return 1
	}
	if err := s.fsys.WriteFile(dst, data, 0o644, false); err != nil {
		wprintf(stderr, "%%COPY-E-OPENOUT, %v\r\n", err)
		return 1
	}
	return 0
}

func (s *dclSession) cmdTCPIP(_ []string, stdout io.Writer) int {
	wprintf(stdout, "                                                           Packets\r\n"+
		"Interface   IP_Addr         Network mask          Receive          Send     MTU\r\n\r\n"+
		" LO0        127.0.0.1       255.0.0.0                 412           412   65535\r\n"+
		" WE0        %-15s 255.255.255.0          482190        312408    1500\r\n", s.env.Config.IPv4)
	return 0
}

func (s *dclSession) cmdFetch(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var rawURL, outFile string
	for i := 0; i < len(args); i++ {
		if (args[i] == "-o" || args[i] == "-O") && i+1 < len(args) {
			outFile = args[i+1]
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") && rawURL == "" {
			rawURL = args[i]
		}
	}
	if rawURL == "" || s.env.Fetcher == nil {
		wprint(stderr, "%TCPIP-E-CONNECT, network unreachable\r\n")
		return 1
	}
	resp, err := s.env.Fetcher.Get(ctx, rawURL, "curl/8.4.0 (OpenVMS)")
	if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
		wprintf(stderr, "%%TCPIP-E-CONNECT, %v\r\n", err)
		return 1
	}
	if resp == nil || resp.Code >= 400 {
		wprint(stderr, "%TCPIP-E-HTTP, remote server returned an error\r\n")
		return 1
	}
	if outFile != "" {
		dst := vmsToVFS(s.cwd, outFile, s.logicals)
		if err := s.fsys.WriteFile(dst, resp.Body, 0o644, false); err == nil {
			s.fsys.SetSourceURL(dst, rawURL)
		}
		return 0
	}
	_, _ = stdout.Write(resp.Body) //nolint:errcheck // best-effort fetch
	return 0
}

func mkdirAll(fsys *vfs.FS, target string) error {
	cleaned := path.Clean(target)
	if cleaned == "/" || cleaned == "." {
		return nil
	}
	if info, err := fsys.Stat(cleaned); err == nil {
		if info.Mode.IsDir() {
			return nil
		}
		return vfs.ErrExist
	}
	if err := mkdirAll(fsys, path.Dir(cleaned)); err != nil {
		return err
	}
	err := fsys.Mkdir(cleaned, 0o755)
	if errors.Is(err, vfs.ErrExist) {
		return nil
	}
	return err
}
