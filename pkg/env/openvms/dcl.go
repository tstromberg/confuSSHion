package openvms

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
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
	case matchVerb(verb, "WAIT") || matchVerb(verb, "CONTINUE"):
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
		wprint(stderr, "%DCL-W-MISSING, missing logical name\r\n")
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

func matchVerb(got, full string) bool {
	if len(got) < 3 || len(got) > len(full) {
		return false
	}
	return strings.HasPrefix(full, got)
}

func (s *dclSession) totalProcessCount() int {
	// 8 base system processes + web processes + workload procs + current interactive user process.
	return 8 + len(s.env.webProcesses()) + len(shell.ListProcs(s.fsys)) + 1
}

func (s *dclSession) cmdMonitor(args []string, stdout io.Writer) int {
	topic := "SYSTEM"
	if len(args) > 0 {
		topic = strings.ToUpper(args[0])
		if qIdx := strings.IndexByte(topic, '/'); qIdx > 0 {
			topic = topic[:qIdx]
		}
	}
	node := strings.ToUpper(s.env.Config.Hostname)
	now := formatVMSTime(time.Now())
	wprintf(stdout, "\r\n                                OpenVMS Monitor Utility\r\n")
	switch {
	case matchVerb(topic, "PROCESSES"):
		wprintf(stdout, "                                 TOP CPU TIME PROCESSES\r\n")
		wprintf(stdout, "                                 on node %s  %s\r\n\r\n", node, now)
		wprintf(stdout, "  PID       Process Name    State  Pri      I/O       CPU       Page flts  Pages\r\n")
		wprintf(stdout, "  20200101  SWAPPER         HIB     16        0   0 00:00:04.12        0       4\r\n")
		wprintf(stdout, "  2020011A  TCPIP$INETACP   HIB     10    14280   0 00:01:12.04     1240    1420\r\n")
		wprintf(stdout, "  20200122  VSI$SSH_SSHD    LEF      8     4120   0 00:00:18.42     1840    2120\r\n")
		wprintf(stdout, "  20200410  %-14.14s  CUR      4      184   0 00:00:00.42      312     640\r\n\r\n",
			strings.ToUpper(s.fsys.User))
		return 0
	case matchVerb(topic, "DISK"):
		wprintf(stdout, "                                   DISK I/O STATISTICS\r\n")
		wprintf(stdout, "                                 on node %s  %s\r\n\r\n", node, now)
		wprintf(stdout, "I/O Operation Rate                     CUR        AVE        MIN        MAX\r\n\r\n")
		wprintf(stdout, "DSA0:              %-12s       4.20       3.80       0.00      18.40\r\n", vmsDiskVolLabel)
		wprintf(stdout, "$1$DKA0:           %-12s       4.20       3.80       0.00      18.40\r\n\r\n", vmsDiskVolLabel)
		return 0
	case topic == "IO":
		wprintf(stdout, "                                  I/O SYSTEM STATISTICS\r\n")
		wprintf(stdout, "                                 on node %s  %s\r\n\r\n", node, now)
		wprintf(stdout, "                                       CUR        AVE        MIN        MAX\r\n\r\n")
		wprintf(stdout, "  Direct I/O Rate                     4.20       3.80       0.00      18.40\r\n")
		wprintf(stdout, "  Buffered I/O Rate                  12.60      10.40       1.20      42.00\r\n")
		wprintf(stdout, "  Mailbox Write Rate                  0.40       0.35       0.00       2.10\r\n")
		wprintf(stdout, "  Split Transfer Rate                 0.00       0.00       0.00       0.00\r\n")
		wprintf(stdout, "  Log Name Translation Rate          18.40      15.20       4.00      62.00\r\n")
		wprintf(stdout, "  File Open Rate                      1.20       0.95       0.00       8.40\r\n")
		wprintf(stdout, "  Page Fault Rate                     2.10       1.80       0.00      14.20\r\n\r\n")
		return 0
	default:
		pc := s.totalProcessCount()
		wprintf(stdout, "                                   SYSTEM STATISTICS\r\n")
		wprintf(stdout, "                                 on node %s  %s\r\n\r\n", node, now)
		wprintf(stdout, "                                       CUR        AVE        MIN        MAX\r\n")
		wprintf(stdout, "  CPU Busy (%%)                        2.40       1.80       0.20       6.10\r\n")
		wprintf(stdout, "  Free Memory (Pages)              1642180    1642010    1639840    1644120\r\n")
		wprintf(stdout, "  Direct I/O Rate                     4.20       3.80       0.00      18.40\r\n")
		wprintf(stdout, "  Buffered I/O Rate                  12.60      10.40       1.20      42.00\r\n")
		wprintf(stdout, "  Process Count                         %2d         %2d         %2d         %2d\r\n\r\n", pc, pc, pc, pc+1)
		return 0
	}
}

func matchKeyword(got, full string) bool {
	return got != "" && strings.HasPrefix(full, got)
}

func (s *dclSession) cmdShow(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "%DCL-W-ABKEYW, ambiguous keyword\r\n")
		return 1
	}
	rawItem := strings.ToUpper(args[0])
	item := rawItem
	var itemQuals string
	if qIdx := strings.IndexByte(rawItem, '/'); qIdx > 0 {
		item = rawItem[:qIdx]
		itemQuals = rawItem[qIdx:]
	}
	if item == "S" || item == "C" || item == "L" {
		wprintf(stderr, "%%DCL-W-ABKEYW, ambiguous keyword - supply more characters\r\n \\%s\\\r\n", item)
		return 1
	}
	node := strings.ToUpper(s.env.Config.Hostname)
	nowStr := formatVMSTime(time.Now())
	dur := max(time.Since(s.env.BootTime), time.Minute)
	upDays := int(dur / (24 * time.Hour))
	upHours := int((dur % (24 * time.Hour)) / time.Hour)
	upMins := int((dur % time.Hour) / time.Minute)
	upSecs := int((dur % time.Minute) / time.Second)

	switch {
	case matchKeyword(item, "SYSTEM") && len(item) >= 3:
		wprintf(stdout, "OpenVMS %s  on node %s   %s   Uptime  %d %02d:%02d:%02d\r\n"+
			"  Pid    Process Name    State  Pri      I/O       CPU       Page flts  Pages\r\n"+
			"20200101 SWAPPER         HIB     16        0   0 00:00:04.12         0      4\r\n"+
			"20200109 CONFIGURE       HIB     10       42   0 00:00:00.18       140    212\r\n"+
			"2020010C SHADOW_SERVER   HIB      6      318   0 00:00:01.05       240    380\r\n"+
			"20200110 AUDIT_SERVER    HIB     10      512   0 00:00:01.48       310    492\r\n"+
			"20200112 JOB_CONTROL     HIB     10      842   0 00:00:02.41       420    618\r\n"+
			"20200115 SECURITY_SERVER HIB     10      624   0 00:00:01.92       390    540\r\n"+
			"2020011A TCPIP$INETACP   HIB     10    14280   0 00:01:12.04      1240   1420\r\n"+
			"20200122 VSI$SSH_SSHD    LEF      8     4120   0 00:00:18.42      1840   2120\r\n",
			vmsVersion, node, nowStr, upDays, upHours, upMins, upSecs)
		procs := s.env.webProcesses()
		for i := range procs {
			p := &procs[i]
			cpu := p.d.CPU
			wprintf(stdout, "%08X %-15.15s LEF      6 %8d %3d %02d:%02d:%02d.%02d %9d %6d\r\n",
				p.d.PID, p.name, int(cpu/time.Millisecond)/37, int(cpu/(24*time.Hour)), int(cpu/time.Hour)%24,
				int(cpu/time.Minute)%60, int(cpu/time.Second)%60, int(cpu/(10*time.Millisecond))%100, p.d.RSSKB*3/4, min(p.d.RSSKB/4, 262144))
		}
		for _, vp := range shell.ListProcs(s.fsys) {
			if vp.State != "" {
				state := "HIB"
				if vp.State == "R" {
					state = "COM"
				}
				wprintf(stdout, "2020%04X %-15.15s %-3s      4       12   %d %02d:%02d:%02d.00       120 %6d\r\n",
					vp.PID, strings.ToUpper(vp.Cmd), state, int(vp.CPU/(24*time.Hour)), int(vp.CPU.Hours())%24,
					int(vp.CPU.Minutes())%60, int(vp.CPU.Seconds())%60, vp.RSSKB/8)
				continue
			}
			wprintf(stdout, "2020%04X %-15.15s LEF      4       12   0 00:00:00.10       120    512\r\n", vp.PID, strings.ToUpper(vp.Cmd))
		}
		wprintf(stdout, "20200410 %-15.15s CUR      4      184   0 00:00:00.42       312    640\r\n", strings.ToUpper(s.fsys.User))
		return 0
	case matchKeyword(item, "STATUS") && len(item) >= 2:
		wprintf(stdout, "Status: %s   CPU: 00:00:00.42   PF: 312   IO: 184   MEM: 640\r\n", nowStr)
		return 0
	case matchKeyword(item, "SYMBOL") && len(item) >= 3:
		return s.cmdShowSymbol(args[1:], stdout, stderr)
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
		nodeW := max(len(node), 6)
		nodeRule := strings.Repeat("-", nodeW+2)
		sysW := nodeW + 2 + 1 + 11
		sysPadL := (sysW - len("SYSTEMS")) / 2
		sysPadR := sysW - len("SYSTEMS") - sysPadL
		wprintf(stdout, "View of Cluster from system ID 1025  node: %s             %s\r\n"+
			"+%s+---------+\r\n|%sSYSTEMS%s| MEMBERS |\r\n"+
			"+%s+-----------+---------+\r\n| %-*s | SOFTWARE  |  STATUS |\r\n"+
			"+%s+-----------+---------+\r\n| %-*s | VMS %-5s | MEMBER  |\r\n+%s+-----------+---------+\r\n",
			node, nowStr,
			strings.Repeat("-", sysW),
			strings.Repeat(" ", sysPadL), strings.Repeat(" ", sysPadR),
			nodeRule, nodeW, "NODE",
			nodeRule, nodeW, node, vmsVersion,
			nodeRule)
		return 0
	case matchKeyword(item, "LICENSE") && len(item) >= 2:
		wprintf(stdout, "Active licenses on node %s:\r\n\r\n"+
			"------- Product ID --------    ---- Rating ----- -- Version --\r\n"+
			"Product            Producer    Units  Avails Activ Version Release    Termination\r\n"+
			"OPENVMS-X86-BOE    VSI            0  0     100   9.2  (none)       31-DEC-2027\r\n"+
			"TCPIP              VSI            0  0     100   6.0  (none)       31-DEC-2027\r\n"+
			"VSI-OPENSSH        VSI            0  0     100   8.9  (none)       31-DEC-2027\r\n", node)
		return 0
	case matchKeyword(item, "QUEUE") && len(item) >= 2:
		wprintf(stdout, "Batch queue SYS$BATCH, idle, on %s::\r\n", node)
		return 0
	case matchKeyword(item, "QUOTA") && len(item) >= 3:
		wprintf(stdout, "  User %s has 28416 blocks used, 1048576 available,\r\n"+
			"  of 1076992 authorized and permitted overdraft of 16384 blocks on DSA0:\r\n",
			s.userUIC(s.fsys.User))
		return 0
	case matchKeyword(item, "MEMORY"):
		wprintf(stdout, "              System Memory Resources on %s\r\n\r\n"+
			"Physical Memory Usage (pages):     Total        Free      In Use    Modified\r\n"+
			"  Main Memory (16.00GB)          2097152     1642180      441200       13772\r\n\r\n"+
			"Paging File Usage (blocks):                     Free  Reservable       Total\r\n"+
			"  DSA0:[SYS0.SYSEXE]SWAPFILE.SYS              131072      131072      131072\r\n"+
			"  DSA0:[SYS0.SYSEXE]PAGEFILE.SYS             1048576     1014208     1048576\r\n", nowStr)
		return 0
	case matchKeyword(item, "DEVICE") && len(item) >= 3:
		return s.cmdShowDevice(itemQuals, args[1:], stdout, stderr)
	case matchKeyword(item, "DEFAULT") && len(item) >= 3:
		wprintf(stdout, "  %s\r\n", vfsToVMS(s.cwd))
		return 0
	case matchKeyword(item, "TIME") && len(item) >= 2:
		wprintf(stdout, "  %s\r\n", nowStr)
		return 0
	case matchKeyword(item, "TERMINAL") && len(item) >= 2:
		wprintf(stdout, "Terminal: _FTA1:      Device_Type: VT200_Series  Owner: %s\r\n\r\n"+
			"   Input:    9600      LFfill:  0      Width:  80      Parity: None\r\n"+
			"   Output:   9600      CRfill:  0      Page:   24\r\n\r\n"+
			"Terminal Characteristics:\r\n"+
			"   Interactive        Echo               Type_ahead         No Escape\r\n"+
			"   Hostsync           TTsync             Lowercase          Tab\r\n"+
			"   Wrap               Scope              No Remote          Eightbit\r\n"+
			"   ANSI_CRT           DEC_CRT            DEC_CRT2           Edit_mode\r\n",
			strings.ToUpper(s.fsys.User))
		return 0
	case matchKeyword(item, "TRANSLATION") && len(item) >= 2:
		if len(args) < 2 {
			wprint(stderr, "%DCL-W-MISSING, missing logical name\r\n")
			return 1
		}
		return s.cmdShowLogical(args[1:], node, stdout, stderr)
	case matchKeyword(item, "NETWORK"):
		wprintf(stdout, "Product:  TCP/IP        Node:  %s.%s       Address(es):  %s\r\n",
			node, s.env.Config.Domain, s.env.Config.IPv4)
		return 0
	case matchKeyword(item, "PROCESS") && len(item) >= 4:
		user := strings.ToUpper(s.fsys.User)
		wprintf(stdout, "%s   User: %-16s Process ID:   20200410\r\n"+
			"                      Node: %-16s Process name: %q\r\n\r\n"+
			"Terminal:           FTA1:\r\n"+
			"User Identifier:    %s\r\n"+
			"Base priority:      4\r\n"+
			"Default file spec:  %s\r\n",
			nowStr, user, node, user, s.userUIC(user), vfsToVMS(s.cwd))
		return 0
	case matchKeyword(item, "PRIVILEGES") && len(item) >= 4:
		if s.isPrivileged() {
			wprint(stdout, "  CMKRNL      CMEXEC      SYSNAM      GRPNAM      ALLSPOOL    DETACH\r\n"+
				"  DIAGNOSE    LOG_IO      GROUP       ACNT        PRMCEB      PRMMBX\r\n"+
				"  PSWAPM      ALTPRI      SETPRV      TMPMBX      WORLD       MOUNT\r\n"+
				"  OPER        EXQUOTA     NETMBX      VOLPRO      PHY_IO      BUGCHK\r\n"+
				"  PRMGBL      SYSGBL      PFNMAP      SHMEM       SYSPRV      BYPASS\r\n"+
				"  SYSLCK      SHARE       UPGRADE     DOWNGRADE   GRPPRV      READALL\r\n"+
				"  SECURITY\r\n")
		} else {
			wprint(stdout, "  NETMBX      TMPMBX\r\n")
		}
		return 0
	case matchKeyword(item, "PROTECTION") && len(item) >= 4:
		wprint(stdout, "  SYSTEM=RWED, OWNER=RWED, GROUP=RE, WORLD\r\n")
		return 0
	case matchKeyword(item, "INTRUSION") && len(item) >= 3:
		wprint(stderr, "%SHOW-F-NOINTRUDERS, no intrusion records match specification\r\n")
		return 1
	case matchKeyword(item, "ENTRY") && len(item) >= 2:
		wprint(stderr, "%JBC-E-NOENTRIES, no entries found\r\n")
		return 1
	case matchKeyword(item, "ERROR") && len(item) >= 2:
		wprint(stdout, "%SHOW-S-NOERRORS, no device errors found\r\n")
		return 0
	case matchKeyword(item, "LOGICAL") && len(item) >= 2:
		return s.cmdShowLogical(args[1:], node, stdout, stderr)
	default:
		wprintf(stderr, "%%DCL-W-IVKEYW, unrecognized keyword - check validity and spelling\r\n \\%s\\\r\n", item)
		return 1
	}
}

func (s *dclSession) cmdShowDevice(itemQuals string, args []string, stdout, stderr io.Writer) int {
	full := false
	mountedOnly := false
	filter := ""

	applyQuals := func(q string) {
		for part := range strings.SplitSeq(strings.ToUpper(q), "/") {
			switch {
			case part == "":
			case matchKeyword(part, "FULL"):
				full = true
			case matchKeyword(part, "MOUNTED"):
				mountedOnly = true
			default:
			}
		}
	}
	applyQuals(itemQuals)

	for _, tok := range args {
		upper := strings.ToUpper(tok)
		if strings.HasPrefix(upper, "/") {
			applyQuals(upper)
			continue
		}
		if qIdx := strings.IndexByte(upper, '/'); qIdx > 0 {
			applyQuals(upper[qIdx:])
			upper = upper[:qIdx]
		}
		if filter == "" {
			filter = strings.TrimPrefix(upper, "_")
		}
	}

	var matched []vmsDevice
	if filter != "" {
		if d, ok := s.lookupVMSDevice(filter); ok {
			filter = d.name
		}
	}
	for _, dev := range vmsDevices() {
		if mountedOnly && !dev.mounted {
			continue
		}
		if filter != "" {
			if !strings.HasPrefix(dev.name, filter) && !strings.HasPrefix(dev.shortName, filter) {
				continue
			}
		}
		matched = append(matched, dev)
	}
	if len(matched) == 0 {
		wprint(stderr, "%SYSTEM-W-NOSUCHDEV, no such device available\r\n")
		return 1
	}

	node := strings.ToUpper(s.env.Config.Hostname)
	if full {
		for _, dev := range matched {
			s.printShowDeviceFull(dev, node, stdout)
		}
		return 0
	}

	wprint(stdout, "\r\nDevice                  Device           Error    Volume         Free  Trans Mnt\r\n"+
		" Name                   Status           Count     Label        Blocks Count Cnt\r\n")
	for _, dev := range matched {
		switch {
		case dev.name == "DSA0:":
			wprintf(stdout, "%-23s %-16s %5d  %-12s %9d %5d %3d\r\n",
				dev.name, dev.status, 0, dev.volLabel, dev.freeBlks, dev.transCnt, dev.mntCnt)
		case dev.isDisk:
			wprintf(stdout, "%-23s %-16s %5d  %s\r\n", dev.name, dev.status, 0, dev.volLabel)
		default:
			wprintf(stdout, "%-23s %-16s %5d\r\n", dev.name, dev.status, 0)
		}
	}
	return 0
}

func (*dclSession) printShowDeviceFull(dev vmsDevice, node string, stdout io.Writer) {
	switch dev.name {
	case "DSA0:":
		wprintf(stdout, "\r\nDisk DSA0:, device type Generic SCSI disk, is online, mounted, file-oriented\r\n"+
			"    device, shareable, available to cluster, error logging is enabled, device\r\n"+
			"    supports bitmaps (no bitmaps active).\r\n\r\n"+
			"    Error count                    0    Operations completed            412890\r\n"+
			"    Owner process                 \"\"    Owner UIC               [SYSTEM]\r\n"+
			"    Owner process ID        00000000    Dev Prot    S:RWPL,O:RWPL,G:R,W\r\n"+
			"    Reference count              412    Default buffer size                512\r\n"+
			"    Current preferred CPU Id       0    Fastpath                             1\r\n"+
			"    Total blocks            %8d    Sectors per track                   64\r\n"+
			"    Total cylinders            17366    Tracks per cylinder                 64\r\n"+
			"    Logical Volume Size     %8d    Expansion Size Limit          %8d\r\n\r\n"+
			"    Volume label         %-11q    Relative volume number               0\r\n"+
			"    Cluster size                  %2d    Transaction count                  %3d\r\n"+
			"    Free blocks             %8d    Maximum files allowed          4445810\r\n"+
			"    Extend quantity                5    Mount count                          %d\r\n"+
			"    Mount status              System    Cache name          \"_DSA0:XQPCACHE\"\r\n"+
			"    Volume owner UIC        [SYSTEM]    Vol Prot    S:RWCD,O:RWCD,G:RWCD,W:RWCD\r\n\r\n"+
			"  Volume Status:  ODS-5, subject to mount verification, file high-water marking,\r\n"+
			"      write-through caching enabled, access dates enabled.\r\n\r\n"+
			"  Members of this shadow set are:\r\n"+
			"    $1$DKA0:      (%s)   Master Member\r\n",
			dev.maxBlks, dev.maxBlks, dev.maxBlks, dev.volLabel,
			dev.cluster, dev.transCnt, dev.freeBlks, dev.mntCnt, node)
	case "$1$DKA0:":
		wprintf(stdout, "\r\nDisk $1$DKA0: (%s), device type HPE LOGICAL VOLUME, is online, member of\r\n"+
			"    shadow set DSA0:, file-oriented device, shareable, available to cluster,\r\n"+
			"    error logging is enabled.\r\n\r\n"+
			"    Error count                    0    Operations completed            412890\r\n"+
			"    Owner process                 \"\"    Owner UIC               [SYSTEM]\r\n"+
			"    Total blocks            %8d    Sectors per track                   64\r\n"+
			"    Total cylinders            17366    Tracks per cylinder                 64\r\n"+
			"    Volume label         %-11q    Cluster size                        %2d\r\n"+
			"    Free blocks             %8d    Volume Status                    ODS-5\r\n",
			node, dev.maxBlks, dev.volLabel, dev.cluster, dev.freeBlks)
	case "EWA0:":
		wprintf(stdout, "\r\nDevice EWA0:, device type Intel 82540EM Gigabit Ethernet, is online,\r\n"+
			"    network device, error logging is enabled.\r\n\r\n"+
			"    Error count                    0    Operations completed            794598\r\n"+
			"    Owner process                 \"\"    Owner UIC               [SYSTEM]\r\n")
	case "OPA0:":
		wprintf(stdout, "\r\nTerminal OPA0:, device type VT100, is online, interactive, record-oriented\r\n"+
			"    device, carriage control, device is system console.\r\n\r\n"+
			"    Error count                    0    Operations completed              1420\r\n")
	default:
		wprintf(stdout, "\r\nTerminal %s, device type unknown, is online, record-oriented device.\r\n\r\n"+
			"    Error count                    0    Operations completed               184\r\n", dev.name)
	}
}

func (s *dclSession) cmdShowLogical(args []string, node string, stdout, stderr io.Writer) int {
	filter := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "/") {
			filter = strings.ToUpper(strings.TrimSuffix(a, ":"))
			break
		}
	}
	sysLogicals := []struct {
		name, val, table string
	}{
		{"SYS$DISK", s.currentSysDisk(), "LNM$PROCESS_TABLE"},
		{"SYS$NODE", node + "::", "LNM$SYSTEM_TABLE"},
		{"SYS$SYSDEVICE", "DSA0:", "LNM$SYSTEM_TABLE"},
		{"SYS$SYSROOT", "DSA0:[SYS0.]", "LNM$SYSTEM_TABLE"},
	}
	found := false
	for _, sl := range sysLogicals {
		if filter == "" || filter == sl.name || filter == "*" {
			wprintf(stdout, "  %q = %q (%s)\r\n", sl.name, sl.val, sl.table)
			found = true
		}
	}
	keys := make([]string, 0, len(s.logicals))
	for k := range s.logicals {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if filter == "" || filter == k || filter == "*" {
			val := s.logicals[k]
			if strings.HasPrefix(val, "/") {
				val = vfsToVMS(val)
			}
			wprintf(stdout, "  %q = %q (LNM$PROCESS_TABLE)\r\n", k, val)
			found = true
		}
	}
	if !found && filter != "" && filter != "*" {
		wprintf(stderr, "%%SHOW-S-NOTRAN, no translation for logical name %s\r\n", filter)
		return 0
	}
	return 0
}

func (s *dclSession) cmdShowSymbol(args []string, stdout, stderr io.Writer) int {
	want := "*"
	for _, a := range args {
		if !strings.HasPrefix(a, "/") {
			want = strings.ToUpper(a)
			break
		}
	}
	keys := make([]string, 0, len(s.symbols))
	for k := range s.symbols {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	found := false
	for _, k := range keys {
		if want == "*" || want == k {
			val := s.symbols[k]
			if n, err := strconv.Atoi(val); err == nil {
				wprintf(stdout, "  %s = %d   Hex = %08X  Octal = %011o\r\n", k, n, uint32(n), uint32(n))
			} else {
				wprintf(stdout, "  %s = %q\r\n", k, val)
			}
			found = true
		}
	}
	if !found && want != "*" {
		wprint(stderr, "%DCL-W-UNDSYM, undefined symbol - check validity and spelling\r\n")
		return 1
	}
	return 0
}

func (s *dclSession) cmdDefine(args []string, stderr io.Writer) int {
	_, pos := splitQualArgs("", args)
	if len(pos) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing logical name or equivalence string\r\n")
		return 1
	}
	name := strings.ToUpper(strings.TrimSuffix(pos[0], ":"))
	rawVal := strings.Trim(pos[1], `"`)
	// Preserve non-path logical equivalence strings (e.g. "@SYS$MANAGER:WELCOME.TXT").
	if strings.HasPrefix(rawVal, "@") || (!strings.Contains(rawVal, ":") && !strings.Contains(rawVal, "[")) {
		s.logicals[name] = rawVal
		return 0
	}
	s.logicals[name] = vmsToVFS(s.cwd, rawVal, s.logicals)
	return 0
}

func (s *dclSession) cmdSet(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "%DCL-W-ABKEYW, ambiguous keyword\r\n")
		return 1
	}
	sub := strings.ToUpper(args[0])
	if idx := strings.IndexAny(sub, "/="); idx > 0 {
		sub = sub[:idx]
	}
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
		matchKeyword(sub, "NOVERIFY") || matchKeyword(sub, "PROMPT") || matchKeyword(sub, "TERMINAL") ||
		matchKeyword(sub, "PROCESS") || matchKeyword(sub, "PROTECTION") || matchKeyword(sub, "MESSAGE") ||
		matchKeyword(sub, "CONTROL") || matchKeyword(sub, "SYMBOL"):
		return 0
	default:
		wprintf(stderr, "%%DCL-W-IVKEYW, unrecognized keyword - check validity and spelling\r\n \\%s\\\r\n", sub)
		return 1
	}
}

// matchVMSWildcard matches a filename against an OpenVMS wildcard pattern
// where '*' matches zero or more characters and '%' matches any single character.
func matchVMSWildcard(name, pattern string) bool {
	s := strings.ToUpper(name)
	p := strings.ToUpper(pattern)
	si, pi, starIdx, matchIdx := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && (p[pi] == '%' || p[pi] == s[si]):
			si++
			pi++
		case pi < len(p) && p[pi] == '*':
			starIdx = pi
			matchIdx = si
			pi++
		case starIdx != -1:
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// splitQualArgs separates DCL qualifiers (both from verbQual and args, including
// trailing qualifiers attached to positional parameters like "WELCOME.TXT/FULL")
// from positional arguments.
func splitQualArgs(verbQual string, args []string) (quals []string, pos []string) {
	addQuals := func(q string) {
		for part := range strings.SplitSeq(strings.ToUpper(q), "/") {
			if part != "" {
				quals = append(quals, part)
			}
		}
	}
	addQuals(verbQual)
	for _, a := range args {
		if strings.HasPrefix(a, "/") {
			addQuals(a)
			continue
		}
		if qIdx := strings.IndexByte(a, '/'); qIdx > 0 && !strings.HasPrefix(a, `"`) && !strings.Contains(a, "://") {
			addQuals(a[qIdx:])
			pos = append(pos, a[:qIdx])
			continue
		}
		pos = append(pos, a)
	}
	return quals, pos
}

func hasQual(quals []string, full string, minLen int) bool {
	for _, q := range quals {
		k, _, _ := strings.Cut(q, "=")
		if len(k) >= minLen && matchKeyword(k, full) {
			return true
		}
	}
	return false
}

func qualValue(quals []string, full string, minLen int) (string, bool) {
	for _, q := range quals {
		k, v, ok := strings.Cut(q, "=")
		if len(k) >= minLen && matchKeyword(k, full) {
			if ok {
				return v, true
			}
			return "", true
		}
	}
	return "", false
}

func (s *dclSession) cmdCreate(verbQual string, args []string, stdin io.Reader, stderr io.Writer) int {
	quals, pos := splitQualArgs(verbQual, args)
	isDir := hasQual(quals, "DIRECTORY", 3)
	if len(pos) == 0 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	vfsPath := vmsToVFS(s.cwd, pos[0], s.logicals)
	if isDir {
		if err := mkdirAll(s.fsys, vfsPath); err != nil {
			wprintf(stderr, "%%CREATE-E-DIRNOTCRE, %v\r\n", err)
			return 1
		}
		return 0
	}
	var data []byte
	if stdin != nil {
		data, _ = io.ReadAll(stdin) //nolint:errcheck // best-effort stdin read
	}
	if err := s.fsys.WriteFile(vfsPath, data, 0o644, false); err != nil {
		wprintf(stderr, "%%CREATE-E-OPENOUT, %v\r\n", err)
		return 1
	}
	return 0
}

func (s *dclSession) cmdDelete(verbQual string, args []string, stdout, stderr io.Writer) int {
	quals, targets := splitQualArgs(verbQual, args)
	logDel := hasQual(quals, "LOG", 3)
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
		targetPath := vmsToVFS(s.cwd, t, s.logicals)
		base := path.Base(targetPath)
		if strings.ContainsAny(base, "*%") {
			dir := path.Dir(targetPath)
			entries, err := s.fsys.ReadDir(dir)
			if err != nil {
				wprintf(stderr, "%%DELETE-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", strings.ToUpper(t))
				code = 1
				continue
			}
			matched := false
			for _, name := range entries {
				if matchVMSWildcard(name, base) {
					full := path.Join(dir, name)
					if err := s.fsys.Remove(full); err == nil {
						matched = true
						if logDel {
							wprintf(stdout, "%%DELETE-I-FILDEL, %s%s;1 deleted\r\n", vfsToVMS(dir), strings.ToUpper(name))
						}
					}
				}
			}
			if !matched {
				wprintf(stderr, "%%DELETE-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", strings.ToUpper(t))
				code = 1
			}
			continue
		}
		if err := s.fsys.Remove(targetPath); err != nil {
			wprintf(stderr, "%%DELETE-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", strings.ToUpper(t))
			code = 1
		} else if logDel {
			wprintf(stdout, "%%DELETE-I-FILDEL, %s%s;1 deleted\r\n", vfsToVMS(path.Dir(targetPath)), strings.ToUpper(base))
		}
	}
	return code
}

func (s *dclSession) cmdDirectory(verbQual string, args []string, stdout, stderr io.Writer) int {
	quals, pos := splitQualArgs(verbQual, args)
	full := hasQual(quals, "FULL", 1)
	showSize := hasQual(quals, "SIZE", 2)
	showDate := hasQual(quals, "DATE", 2)
	showOwner := hasQual(quals, "OWNER", 2)
	target := s.cwd
	for _, a := range pos {
		if strings.HasPrefix(a, "-") {
			wprintf(stderr, "%%DCL-W-PARMDEL, invalid parameter delimiter - check use of special characters\r\n \\%s\\\r\n", a)
			return 1
		}
		target = vmsToVFS(s.cwd, a, s.logicals)
		break
	}
	var names []string
	baseDir := target
	baseName := path.Base(target)
	if strings.ContainsAny(baseName, "*%") {
		baseDir = path.Dir(target)
		allNames, err := s.fsys.ReadDir(baseDir)
		if err != nil {
			wprint(stderr, "%DIRECT-W-NOFILES, no files found\r\n")
			return 1
		}
		slices.Sort(allNames)
		for _, n := range allNames {
			ent, statErr := s.fsys.Stat(path.Join(baseDir, n))
			if statErr != nil {
				continue
			}
			cand := n
			if ent.Mode.IsDir() {
				cand = n + ".DIR"
			}
			if matchVMSWildcard(cand, baseName) || matchVMSWildcard(n, baseName) {
				names = append(names, n)
			}
		}
	} else if info, statErr := s.fsys.Stat(target); statErr == nil && !info.Mode.IsDir() {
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
	if len(names) == 0 {
		wprint(stderr, "%DIRECT-W-NOFILES, no files found\r\n")
		return 1
	}
	wprintf(stdout, "\r\nDirectory %s\r\n\r\n", vfsToVMS(baseDir))
	var totalBlocks int64
	for _, name := range names {
		fullPath := path.Join(baseDir, name)
		ent, statErr := s.fsys.Stat(fullPath)
		if statErr != nil {
			continue
		}
		disp := strings.ToUpper(name) + ";1"
		if ent.Mode.IsDir() {
			disp = strings.ToUpper(name) + ".DIR;1"
		}
		blocks := max((ent.Size+511)/512, 1)
		totalBlocks += blocks
		owner := strings.ToUpper(strings.TrimSpace(ent.Owner))
		if owner == "" {
			owner = "SYSTEM"
		}
		if full {
			fid := 100 + env.RealisticSize(fullPath)%8900
			wprintf(stdout, "%-28s  File ID:  (%d,1,0)\r\n"+
				"Size:           %d/%d         Owner:    [%s]\r\n"+
				"Created:    %s\r\n"+
				"Revised:    %s (1)\r\n"+
				"File organization:  Sequential\r\n"+
				"File protection:    System:RWED, Owner:RWED, Group:RE, World:\r\n\r\n",
				disp, fid, blocks, blocks, owner, formatVMSTime(ent.MTime), formatVMSTime(ent.MTime))
		} else if showSize || showDate || showOwner {
			var line strings.Builder
			fmt.Fprintf(&line, "%-24s", disp)
			if showSize {
				fmt.Fprintf(&line, " %6d", blocks)
			}
			if showDate {
				fmt.Fprintf(&line, "  %s", formatVMSTime(ent.MTime))
			}
			if showOwner {
				fmt.Fprintf(&line, "  [%s]", owner)
			}
			wprintf(stdout, "%s\r\n", line.String())
		} else {
			wprintf(stdout, "%s\r\n", disp)
		}
	}
	unit := "files"
	if len(names) == 1 {
		unit = "file"
	}
	if full || showSize {
		wprintf(stdout, "\r\nTotal of %d %s, %d/%d blocks.\r\n", len(names), unit, totalBlocks, totalBlocks)
	} else {
		wprintf(stdout, "\r\nTotal of %d %s.\r\n", len(names), unit)
	}
	return 0
}

func (s *dclSession) cmdType(verbQual string, args []string, stdout, stderr io.Writer) int {
	quals, pos := splitQualArgs(verbQual, args)
	if len(pos) == 0 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	tailVal, hasTail := qualValue(quals, "TAIL", 2)
	headVal, hasHead := qualValue(quals, "HEAD", 2)
	p := vmsToVFS(s.cwd, pos[0], s.logicals)
	data, err := s.fsys.ReadFile(p)
	if err != nil {
		wprintf(stderr, "%%TYPE-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", pos[0])
		return 1
	}
	if hasTail || hasHead {
		n := 22
		rawN := tailVal
		if hasHead {
			rawN = headVal
		}
		if parsed, err := strconv.Atoi(rawN); err == nil && parsed > 0 {
			n = parsed
		}
		lines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
		if hasHead {
			if n < len(lines) {
				lines = lines[:n]
			}
		} else if n < len(lines) {
			lines = lines[len(lines)-n:]
		}
		for _, l := range lines {
			wprintf(stdout, "%s\r\n", strings.TrimRight(l, "\r"))
		}
		return 0
	}
	_, _ = stdout.Write(data) //nolint:errcheck // best-effort type
	return 0
}

func (s *dclSession) cmdSearch(verbQual string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	quals, pos := splitQualArgs(verbQual, args)
	if len(pos) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing search string\r\n")
		return 1
	}
	exact := hasQual(quals, "EXACT", 2)
	numbers := hasQual(quals, "NUMBERS", 3)
	srcArg := pos[0]
	pat := strings.Trim(pos[1], `"`)
	if !exact {
		pat = strings.ToUpper(pat)
	}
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
	lineNo := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		lineNo++
		clean := strings.TrimRight(line, "\r")
		hay := clean
		if !exact {
			hay = strings.ToUpper(clean)
		}
		if strings.Contains(hay, pat) {
			if numbers {
				wprintf(stdout, "%6d  %s\r\n", lineNo, clean)
			} else {
				wprintf(stdout, "%s\r\n", clean)
			}
			found = true
		}
	}
	if !found {
		wprint(stderr, "%SEARCH-I-NOMATCHES, no strings matched\r\n")
		return 1
	}
	return 0
}

func (s *dclSession) cmdCopy(verbQual string, args []string, stdout, stderr io.Writer) int {
	quals, pos := splitQualArgs(verbQual, args)
	if len(pos) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	src := vmsToVFS(s.cwd, pos[0], s.logicals)
	dst := vmsToVFS(s.cwd, pos[1], s.logicals)
	data, err := s.fsys.ReadFile(src)
	if err != nil {
		wprint(stderr, "%COPY-E-OPENIN, error opening input file\r\n")
		return 1
	}
	if err := s.fsys.WriteFile(dst, data, 0o644, false); err != nil {
		wprintf(stderr, "%%COPY-E-OPENOUT, %v\r\n", err)
		return 1
	}
	if hasQual(quals, "LOG", 3) {
		wprintf(stdout, "%%COPY-S-COPIED, %s%s;1 copied to %s%s;1 (%d records)\r\n",
			vfsToVMS(path.Dir(src)), strings.ToUpper(path.Base(src)),
			vfsToVMS(path.Dir(dst)), strings.ToUpper(path.Base(dst)),
			max(strings.Count(string(data), "\n"), 1))
	}
	return 0
}

func (s *dclSession) cmdRename(verbQual string, args []string, stdout, stderr io.Writer) int {
	quals, pos := splitQualArgs(verbQual, args)
	if len(pos) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	src := vmsToVFS(s.cwd, pos[0], s.logicals)
	dst := vmsToVFS(s.cwd, pos[1], s.logicals)
	data, err := s.fsys.ReadFile(src)
	if err != nil {
		wprintf(stderr, "%%RENAME-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", strings.ToUpper(pos[0]))
		return 1
	}
	if err := s.fsys.WriteFile(dst, data, 0o644, false); err != nil {
		wprintf(stderr, "%%RENAME-E-RENERR, %v\r\n", err)
		return 1
	}
	_ = s.fsys.Remove(src) //nolint:errcheck // best-effort move
	if hasQual(quals, "LOG", 3) {
		wprintf(stdout, "%%RENAME-I-RENAMED, %s%s;1 renamed to %s%s;1\r\n",
			vfsToVMS(path.Dir(src)), strings.ToUpper(path.Base(src)),
			vfsToVMS(path.Dir(dst)), strings.ToUpper(path.Base(dst)))
	}
	return 0
}

func (s *dclSession) cmdAppend(verbQual string, args []string, stderr io.Writer) int {
	_, pos := splitQualArgs(verbQual, args)
	if len(pos) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	src := vmsToVFS(s.cwd, pos[0], s.logicals)
	dst := vmsToVFS(s.cwd, pos[1], s.logicals)
	srcData, err := s.fsys.ReadFile(src)
	if err != nil {
		wprint(stderr, "%APPEND-E-OPENIN, error opening input file\r\n")
		return 1
	}
	dstData, _ := s.fsys.ReadFile(dst)
	combined := append(append([]byte(nil), dstData...), srcData...)
	if err := s.fsys.WriteFile(dst, combined, 0o644, false); err != nil {
		wprintf(stderr, "%%APPEND-E-OPENOUT, %v\r\n", err)
		return 1
	}
	return 0
}

func (s *dclSession) cmdProduct(args []string, stdout, stderr io.Writer) int {
	if len(args) >= 2 && matchKeyword(strings.ToUpper(args[0]), "SHOW") && matchKeyword(strings.ToUpper(args[1]), "PRODUCT") {
		wprint(stdout, "------------------------------------ ----------- ---------\r\n"+
			"PRODUCT                              KIT TYPE    STATE\r\n"+
			"------------------------------------ ----------- ---------\r\n"+
			"VSI X86VMS CSWS V2.4-58              Full LP     Installed\r\n"+
			"VSI X86VMS OPENJDK17 V17.0-17        Full LP     Installed\r\n"+
			"VSI X86VMS OPENSSH V8.9-1H           Full LP     Installed\r\n"+
			"VSI X86VMS OPENVMS V9.2-3            Platform    Installed\r\n"+
			"VSI X86VMS PERL V5.38-2              Full LP     Installed\r\n"+
			"VSI X86VMS TCPIP V6.0-2              Full LP     Installed\r\n"+
			"VSI X86VMS VMS V9.2-3                Oper System Installed\r\n"+
			"------------------------------------ ----------- ---------\r\n\r\n"+
			"7 items found\r\n")
		return 0
	}
	wprint(stderr, "%PCSIUI-E-IVVERB, unrecognized PRODUCT command\r\n")
	return 1
}

func (s *dclSession) cmdRun(verbQual string, args []string, stdout, stderr io.Writer) int {
	_, pos := splitQualArgs(verbQual, args)
	if len(pos) == 0 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	spec := strings.ToUpper(pos[0])
	if !strings.Contains(spec, ".") {
		spec += ".EXE"
	}
	p := vmsToVFS(s.cwd, spec, s.logicals)
	if _, err := s.fsys.Stat(p); err != nil {
		wprintf(stderr, "%%DCL-E-ACTIMAGE, error activating image %s\r\n-CLI-E-IMAGEFNF, image file not found %s\r\n", spec, spec)
		return 1
	}
	base := strings.ToUpper(path.Base(p))
	switch base {
	case "AUTHORIZE.EXE":
		return s.cmdAuthorize(pos[1:], stdout, stderr)
	case "SHOW.EXE":
		return s.cmdShow(pos[1:], stdout, stderr)
	case "DIRECTORY.EXE":
		return s.cmdDirectory("", pos[1:], stdout, stderr)
	default:
		return 0
	}
}

func (*dclSession) cmdHelp(args []string, stdout io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "\r\nInformation available:\r\n\r\n"+
			"  APPEND     AUTHORIZE  COPY       CREATE     DEASSIGN   DEFINE\r\n"+
			"  DELETE     DIRECTORY  EXIT       HELP       LOGOUT     MONITOR\r\n"+
			"  PIPE       PRODUCT    PURGE      RENAME     RUN        SEARCH\r\n"+
			"  SET        SHOW       STOP       TCPIP      TYPE       WRITE\r\n\r\n")
		return 0
	}
	topic := strings.ToUpper(args[0])
	switch {
	case matchKeyword(topic, "DIRECTORY") && len(topic) >= 3:
		wprint(stdout, "\r\nDIRECTORY\r\n\r\n  Provides a list of files or information about a file or group of files.\r\n\r\n"+
			"  Format\r\n    DIRECTORY  [filespec[,...]]\r\n\r\n  Qualifiers: /FULL, /SIZE, /DATE, /OWNER\r\n\r\n")
	case matchKeyword(topic, "SHOW") && len(topic) >= 2:
		wprint(stdout, "\r\nSHOW\r\n\r\n  Displays information about the current status of the system, process, or devices.\r\n\r\n"+
			"  Topics: CLUSTER, CPU, DEFAULT, DEVICE, ENTRY, ERROR, INTRUSION, LICENSE,\r\n"+
			"          LOGICAL, MEMORY, NETWORK, PRIVILEGES, PROCESS, PROTECTION, QUEUE,\r\n"+
			"          QUOTA, STATUS, SYMBOL, SYSTEM, TERMINAL, TIME, TRANSLATION, USERS\r\n\r\n")
	case matchKeyword(topic, "SET") && len(topic) >= 3:
		wprint(stdout, "\r\nSET\r\n\r\n  Establishes or modifies system, process, or device characteristics.\r\n\r\n"+
			"  Topics: DEFAULT, NOON, ON, PROCESS, PROMPT, PROTECTION, TERMINAL, VERIFY\r\n\r\n")
	case matchKeyword(topic, "DELETE") && len(topic) >= 3:
		wprint(stdout, "\r\nDELETE\r\n\r\n  Deletes one or more files from a mass storage volume.\r\n  An explicit version number (for example, ;1 or ;*) is required.\r\n\r\n"+
			"  Format\r\n    DELETE  filespec[,...]\r\n\r\n")
	case matchKeyword(topic, "COPY") && len(topic) >= 3:
		wprint(stdout, "\r\nCOPY\r\n\r\n  Creates a new file from one or more existing files.\r\n\r\n"+
			"  Format\r\n    COPY  input-filespec  output-filespec\r\n\r\n")
	case matchKeyword(topic, "TYPE") && len(topic) >= 2:
		wprint(stdout, "\r\nTYPE\r\n\r\n  Displays the contents of a file or group of files on the current output device.\r\n\r\n"+
			"  Format\r\n    TYPE  filespec\r\n\r\n  Qualifiers: /HEAD[=n], /TAIL[=n], /PAGE\r\n\r\n")
	case matchKeyword(topic, "TCPIP") && len(topic) >= 3:
		wprint(stdout, "\r\nTCPIP\r\n\r\n  Invokes the TCP/IP Services for OpenVMS management utility.\r\n\r\n"+
			"  Commands: NETSTAT, SHOW DEVICE_SOCKET, SHOW HOST, SHOW INTERFACE,\r\n"+
			"            SHOW NAME_SERVICE, SHOW ROUTE, SHOW SERVICE, SHOW VERSION\r\n\r\n")
	default:
		wprintf(stdout, "\r\nSorry, no documentation on %s\r\n\r\n", topic)
	}
	return 0
}

func (s *dclSession) uafUsers() []string {
	users := make([]string, 0, len(s.env.Users)+4)
	for _, u := range s.env.Users {
		upper := strings.ToUpper(u.Name)
		if upper != "" && !slices.Contains(users, upper) {
			users = append(users, upper)
		}
	}
	privFS := &vfs.FS{Base: s.fsys.Base, Over: s.fsys.Over, User: "root", Group: "root"}
	if raw, err := privFS.ReadFile("/SYS$SYSROOT/SYSEXE/SYSUAF.DAT"); err == nil {
		for line := range strings.Lines(string(raw)) {
			trimmed := strings.TrimSpace(line)
			if u, ok := strings.CutPrefix(trimmed, "USER="); ok && u != "" && !slices.Contains(users, u) {
				users = append(users, u)
			}
		}
	}
	return users
}

func (s *dclSession) cmdAuthorize(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "UAF> \r\n")
		return 0
	}
	sub := strings.ToUpper(args[0])
	switch {
	case matchKeyword(sub, "ADD"):
		if len(args) < 2 {
			wprint(stderr, "%UAF-E-MISSING, missing username\r\n")
			return 1
		}
		user := strings.ToUpper(args[1])
		raw, readErr := s.fsys.ReadFile("/SYS$SYSROOT/SYSEXE/SYSUAF.DAT")
		if readErr != nil {
			raw = nil
		}
		text := string(raw)
		if slices.Contains(s.uafUsers(), user) {
			wprintf(stderr, "%%UAF-E-ADDERR, unable to add %s value\r\n-RMS-E-DUP, duplicate key detected\r\n", user)
			return 1
		}
		var sb strings.Builder
		sb.WriteString(text)
		if text != "" && !strings.HasSuffix(text, "\n") {
			sb.WriteString("\r\n")
		}
		fmt.Fprintf(&sb, "USER=%s\r\n", user)
		if err := s.fsys.WriteFile("/SYS$SYSROOT/SYSEXE/SYSUAF.DAT", []byte(sb.String()), 0o600, false); err != nil {
			wprintf(stderr, "%%UAF-E-WRITEERR, %v\r\n", err)
			return 1
		}
		home := "/DSA0/USERS/" + user
		_ = mkdirAll(s.fsys, home) //nolint:errcheck // best-effort home dir
		if err := s.fsys.WriteFile(home+"/LOGIN.COM", []byte("$ SET PROMPT=\"$ \"\r\n$ EXIT\r\n"), 0o644, false); err != nil {
			wprintf(stderr, "%%UAF-W-LOGINERR, %v\r\n", err)
		}
		wprintf(stdout, "%%UAF-I-ADDMSG, user record successfully added\r\n")
		return 0
	case matchKeyword(sub, "SHOW") || matchKeyword(sub, "LIST"):
		want := "*"
		if len(args) >= 2 && !strings.HasPrefix(args[1], "/") {
			want = strings.ToUpper(args[1])
		}
		users := s.uafUsers()
		found := false
		for _, u := range users {
			if want != "*" && want != u {
				continue
			}
			found = true
			usr, _ := s.env.LookupPersonaUser(u)
			wprintf(stdout, "Username: %-16s Owner: %-16s UIC: %-16s CLI: DCL  Default: %s\r\n",
				u, u, s.userUIC(u), vfsToVMS(usr.Home))
		}
		if !found {
			wprintf(stderr, "%%UAF-W-BADSPC, no user matches specification %s\r\n", want)
			return 1
		}
		return 0
	default:
		wprintf(stderr, "%%UAF-E-IVVERB, unrecognized AUTHORIZE command %s\r\n", sub)
		return 1
	}
}

func (s *dclSession) cmdTCPIP(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "TCPIP> \r\n")
		return 0
	}
	sub := strings.ToUpper(strings.Join(args, " "))
	node := strings.ToUpper(s.env.Config.Hostname)
	switch {
	case strings.HasPrefix(sub, "NETSTAT"):
		ports := []int{22}
		ls := webapp.Listeners(webapp.SelectDaemons(s.env.webDaemons(), s.fsys))
		for i := range ls {
			ports = append(ports, ls[i].Port)
		}
		slices.Sort(ports)
		wprintf(stdout, "Active Internet connections (including servers)\r\n"+
			"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\r\n"+
			"tcp4       0      0  %-22s 10.9.8.2.52814         ESTABLISHED\r\n", s.env.Config.IPv4+".22")
		for _, p := range slices.Backward(ports) {
			wprintf(stdout, "tcp4       0      0  %-22s *.*                    LISTEN\r\n", "*."+strconv.Itoa(p))
		}
		return 0
	case strings.HasPrefix(sub, "SHOW DEV"):
		wprint(stdout, "                                          Port         Remote\r\n"+
			"Device_socket  Type      Local  Remote  Service             Host\r\n\r\n"+
			"bg82           STREAM       22       0  SSHD22              0.0.0.0\r\n")
		ls := webapp.Listeners(webapp.SelectDaemons(s.env.webDaemons(), s.fsys))
		for i := range ls {
			wprintf(stdout, "%-14s STREAM %8d       0                      0.0.0.0\r\n", "bg"+strconv.Itoa(1214+i), ls[i].Port)
		}
		return 0
	case strings.HasPrefix(sub, "SHOW INT"):
		wprintf(stdout, "                                                           Packets\r\n"+
			"Interface   IP_Addr         Network mask          Receive          Send     MTU\r\n\r\n"+
			" LO0        127.0.0.1       255.0.0.0                 412           412   65535\r\n"+
			" WE0        %-15s 255.255.255.0          482190        312408    1500\r\n", s.env.Config.IPv4)
		return 0
	case strings.HasPrefix(sub, "SHOW VER"):
		wprintf(stdout, "  VSI TCP/IP Services for OpenVMS x86_64 Version V6.0 - ECO 2\r\n"+
			"  on a HPE ProLiant DL380 Gen10 running OpenVMS %s\r\n", vmsVersion)
		return 0
	case strings.HasPrefix(sub, "SHOW ROU"):
		wprintf(stdout, "                             DYNAMIC\r\n\r\n"+
			"Type           Destination                           Gateway\r\n\r\n"+
			"AN    0.0.0.0                               %s\r\n"+
			"AH    127.0.0.1                             127.0.0.1\r\n"+
			"AH    %-38s%s\r\n", s.env.Config.Gateway, s.env.Config.IPv4, s.env.Config.IPv4)
		return 0
	case strings.HasPrefix(sub, "SHOW HOS"):
		wprintf(stdout, "     LOCAL database\r\n\r\n"+
			"Host address    Host name\r\n\r\n"+
			"127.0.0.1       LOCALHOST, localhost\r\n"+
			"%-15s %s, %s.%s\r\n", s.env.Config.IPv4, node, strings.ToLower(node), s.env.Config.Domain)
		return 0
	case strings.HasPrefix(sub, "SHOW SER"):
		wprint(stdout, "Service             Port  Proto    Process          Address           State\r\n\r\n"+
			"SSH                   22  TCP      VSI$SSH_SSHD     0.0.0.0           Enabled\r\n")
		return 0
	case strings.HasPrefix(sub, "SHOW NAM"):
		wprintf(stdout, "BIND Resolver Parameters\r\n\r\n Local domain: %s\r\n\r\n"+
			" System\r\n\r\n  State:     Started, Enabled\r\n  Transport: UDP\r\n  Domain:    %s\r\n  Servers:   %s\r\n",
			s.env.Config.Domain, s.env.Config.Domain, s.env.Config.Gateway)
		return 0
	default:
		wprintf(stderr, "%%TCPIP-E-INVCMD, invalid command\r\n \\%s\\\r\n", sub)
		return 1
	}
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
	if rawURL == "" || s.env.offline(rawURL) {
		wprint(stderr, "%TCPIP-E-CONNECT, network unreachable\r\n")
		return 1
	}
	resp, err := s.env.download(ctx, s.fsys, rawURL, "curl/8.4.0 (OpenVMS)")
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
