package windows11

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/canary"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"golang.org/x/term"
	"io"
	"path"
	"strconv"
	"strings"
	"time"
)

type cmdSession struct {
	login   time.Time // when the session began, as quser reports the logon
	env     *Env
	fsys    *vfs.FS
	envVars map[string]string
	onStart func(string)
	ps      *psState      // the PowerShell run in progress, if any
	stdin   io.Reader     // of the programs PowerShell runs
	keys    *shell.RawMux // the terminal, or nil if there is none
	cwd     string
	last    int
	exited  bool
	// interrupted is whether Ctrl-C has ended the command line.
	interrupted bool
}

func wprint(w io.Writer, s string) {
	_, _ = io.WriteString(w, s) //nolint:errcheck // best-effort terminal output
}

func wprintf(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...) //nolint:errcheck // best-effort terminal output
}

func (e *Env) newCmdSession(fsys *vfs.FS, home string, onStart func(string)) *cmdSession {
	if home == "" || !strings.HasPrefix(home, "/C") {
		home = e.flavor.userHome("Administrator")
	}
	// Ensure profile directories exist for arbitrary attacker usernames.
	if !e.flavor.isDOS() {
		if err := mkdirParents(fsys, home); err == nil {
			_ = mkdirParents(fsys, home+"/"+e.flavor.tempVFSRel()) //nolint:errcheck // best-effort profile temp dir
		}
	}
	return &cmdSession{
		env:     e,
		fsys:    fsys,
		cwd:     home,
		envVars: e.InitialEnv(fsys.User),
		onStart: onStart,
		login:   time.Now().UTC(),
		stdin:   strings.NewReader(""),
	}
}

// RunExec implements env.ShellRunner for single-command SSH exec sessions.
func (e *Env) RunExec(ctx context.Context, req env.ExecRequest) int {
	sess := e.newCmdSession(req.FS, req.Home, req.OnStart)
	stdout, stderr := req.Stdout, req.Stderr
	if _, ok := req.Stdin.(*shell.TerminalReader); ok {
		sess.keys = shell.NewRawMux(struct {
			io.Reader
			io.Writer
		}{req.Stdin, req.Stdout})
		req.Stdin = &shell.TerminalReader{Reader: sess.keys}
		sess.stdin = &shell.TerminalReader{Reader: strings.NewReader("")}
		stdout, stderr = &shell.TerminalWriter{Writer: stdout}, &shell.TerminalWriter{Writer: stderr}
	}
	if req.OnStart != nil {
		req.OnStart(req.Cmd)
	}
	return sess.execLine(ctx, req.Cmd, req.Stdin, stdout, stderr)
}

// EchoesInput implements env.InputEchoer so Telnet negotiates server-side echo
// matching RunInteractive's term.Terminal line editor.
func (*Env) EchoesInput() {}

// lfWriter converts CRLF to LF before handing output to term.Terminal, which
// translates every LF into CRLF on the wire.
type lfWriter struct{ w io.Writer }

func (l lfWriter) Write(p []byte) (int, error) {
	if _, err := l.w.Write(bytes.ReplaceAll(p, []byte("\r\n"), []byte("\n"))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// RunInteractive implements env.ShellRunner for interactive Windows OpenSSH
// and Telnet cmd.exe sessions with VT100 line editing and input echo.
func (e *Env) RunInteractive(
	ctx context.Context, fsys *vfs.FS, home string,
	rw io.ReadWriter,
	onStart func(string), onCmd func(string, string, int),
	_ env.Fallback,
) int {
	sess := e.newCmdSession(fsys, home, onStart)
	keys := shell.NewRawMux(rw)
	tty := term.NewTerminal(keys, "")
	if _, piped := rw.(env.Piped); !piped {
		sess.keys = keys
		sess.stdin = &shell.TerminalReader{Reader: strings.NewReader("")}
	}
	out := lfWriter{tty}
	wprintf(out, "%s\n%s\n\n", e.flavor.VerBanner, e.flavor.Copyright)

	for !sess.exited {
		select {
		case <-ctx.Done():
			return sess.last
		default:
		}
		tty.SetPrompt(vfsToWin(sess.cwd) + ">")
		line, err := tty.ReadLine()
		if err != nil && line == "" {
			return sess.last
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(line) == "" {
			if err != nil {
				return sess.last
			}
			continue
		}
		if onStart != nil {
			onStart(line)
		}
		var capBuf bytes.Buffer
		// The capture comes first: it still has what a client that is gone misses.
		mw := &shell.TerminalWriter{Writer: io.MultiWriter(&capBuf, out)}
		sess.interrupted = false
		code := sess.execLine(ctx, line, sess.stdin, mw, mw)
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

type cmdChunk struct {
	text string
	op   string // "", "&", "&&", "||"
}

func (s *cmdSession) execLine(ctx context.Context, line string, stdin io.Reader, stdout, stderr io.Writer) int {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return 0
	}
	var chunks []cmdChunk
	if s.env.flavor.isDOS() {
		chunks = []cmdChunk{{text: trimmed}}
	} else {
		chunks = splitCmdOperators(trimmed)
	}
	status := 0
	for _, ch := range chunks {
		if s.exited || s.interrupted {
			break
		}
		if ch.op == "&&" && status != 0 {
			continue
		}
		if ch.op == "||" && status == 0 {
			continue
		}
		status = s.execPipeline(ctx, ch.text, stdin, stdout, stderr)
		s.last = status
	}
	return status
}

func (s *cmdSession) execPipeline(ctx context.Context, raw string, stdin io.Reader, stdout, stderr io.Writer) int {
	stages := splitPipe(raw)
	if len(stages) == 0 {
		return 0
	}
	curIn := stdin
	lastCode := 0
	for i, stage := range stages {
		var buf bytes.Buffer
		outW := stdout
		if i < len(stages)-1 {
			outW = &buf
		}
		lastCode = s.execSingle(ctx, stage, curIn, outW, stderr)
		if i < len(stages)-1 {
			curIn = bytes.NewReader(buf.Bytes())
		}
	}
	return lastCode
}

func (s *cmdSession) execSingle(ctx context.Context, raw string, stdin io.Reader, stdout, stderr io.Writer) int {
	expanded := s.expandEnvVars(strings.TrimSpace(raw))
	if expanded == "" {
		return 0
	}
	expanded = strings.TrimPrefix(expanded, "@")
	redir := parseRedirections(expanded, !s.env.flavor.isDOS())
	args := expandNoSpaceBuiltin(splitCmdArgs(redir.cmdText))
	if len(args) == 0 {
		return 0
	}

	if strings.HasPrefix(redir.in, "<") {
		s.say(stderr, "<< was unexpected at this time.", "File not found")
		return 1
	}
	if redir.in != "" {
		var data []byte
		if !strings.EqualFold(redir.in, "nul") {
			var err error
			if data, err = s.fsys.ReadFile(winToVFS(s.fsys, s.cwd, redir.in)); err != nil {
				s.say(stderr, "The system cannot find the file specified.", "File not found")
				return 1
			}
		}
		stdin = bytes.NewReader(data)
	}
	var fileBuf, errBuf bytes.Buffer
	outW := stdout
	errW := stderr
	var outTarget, errTarget string
	if redir.path != "" {
		if strings.EqualFold(redir.path, "nul") {
			outW = io.Discard
		} else {
			outTarget = winToVFS(s.fsys, s.cwd, redir.path)
			if err := s.checkRedirectTarget(outTarget); err != nil {
				s.say(stderr, redirectError(err), "File creation error")
				return 1
			}
			outW = &fileBuf
		}
	}
	switch {
	case redir.dropErr:
		errW = io.Discard
	case redir.errPath != "":
		if strings.EqualFold(redir.errPath, "nul") {
			errW = io.Discard
		} else {
			errTarget = winToVFS(s.fsys, s.cwd, redir.errPath)
			if err := s.checkRedirectTarget(errTarget); err != nil {
				s.say(stderr, redirectError(err), "File creation error")
				return 1
			}
			errW = &errBuf
		}
	case redir.mergeErr:
		errW = outW
	default:
	}

	code := s.dispatch(ctx, args, redir.cmdText, stdin, outW, errW)

	if outTarget != "" {
		if err := s.fsys.WriteFile(outTarget, fileBuf.Bytes(), 0o644, redir.append); err != nil {
			s.say(stderr, redirectError(err), "File creation error")
			return 1
		}
	}
	if errTarget != "" {
		if err := s.fsys.WriteFile(errTarget, errBuf.Bytes(), 0o644, redir.errAppend); err != nil {
			s.say(stderr, redirectError(err), "File creation error")
			return 1
		}
	}
	return code
}

func (s *cmdSession) checkRedirectTarget(vfsTarget string) error {
	parent := path.Dir(vfsTarget)
	node, err := s.fsys.Stat(parent)
	if err != nil {
		return err
	}
	if !node.Mode.IsDir() {
		return vfs.ErrNotExist
	}
	if existing, err := s.fsys.Stat(vfsTarget); err == nil && existing.Mode.IsDir() {
		return vfs.ErrIsDir
	}
	return nil
}

func redirectError(err error) string {
	switch {
	case errors.Is(err, vfs.ErrPerm), errors.Is(err, vfs.ErrIsDir):
		return "Access is denied."
	default:
		return "The system cannot find the path specified."
	}
}

// say prints what cmd.exe says, or what COMMAND.COM of DOS 6 and
// Windows 95 does if this is that.
func (s *cmdSession) say(w io.Writer, nt, dos string) {
	if s.env.flavor.isDOS() {
		nt = dos
	}
	wprintf(w, "%s\r\n", nt)
}

func (s *cmdSession) webDAV() (canary.WebDAVConfig, bool) {
	if !s.env.flavor.isModern() {
		return canary.WebDAVConfig{}, false
	}
	return canary.WebDAV()
}

func (s *cmdSession) dispatch(ctx context.Context, args []string, rawLine string, stdin io.Reader, stdout, stderr io.Writer) int {
	rawName := args[0]
	// Bare drive switch such as "C:" or "D:".
	if len(rawName) == 2 && rawName[1] == ':' && ((rawName[0] >= 'A' && rawName[0] <= 'Z') || (rawName[0] >= 'a' && rawName[0] <= 'z')) {
		if rawName[0] == 'C' || rawName[0] == 'c' {
			return 0
		}
		if (rawName[0] == 'Z' || rawName[0] == 'z') && func() bool { _, ok := s.webDAV(); return ok }() {
			return 0
		}
		s.say(stderr, "The system cannot find the drive specified.", "Invalid drive specification")
		return 1
	}
	// Strip leading drive/path for standard System32 binaries if invoked by full path.
	base := rawName
	if idx := strings.LastIndexAny(base, `\/`); idx >= 0 {
		base = base[idx+1:]
	}
	if origin := s.copiedFrom(rawName); origin != "" {
		base = path.Base(origin) // such as curl.exe copied to conhost.exe
	}
	lower := strings.ToLower(strings.TrimSuffix(base, ".exe"))
	lower = strings.TrimSuffix(lower, ".com")
	s.env.ExecDelay(ctx, lower)
	if s.vintageUnavailable(lower, rawName, stderr) {
		return 1
	}
	if code, handled := s.dispatchHardwareDiag(lower, args[1:], stdout, stderr); handled {
		return code
	}

	switch lower {
	case "rem":
		return 0
	case "for":
		// Linux-style `for f in ...` triggers a cmd.exe syntax error on the loop variable.
		if s.env.flavor.isDOS() {
			wprint(stderr, "Syntax error\r\n")
			return 1
		}
		if len(args) >= 2 && !strings.HasPrefix(args[1], "%") && !strings.HasPrefix(args[1], "/") {
			wprintf(stderr, "%s was unexpected at this time.\r\n", args[1])
			return 1
		}
		wprintf(stderr, "The syntax of the command is incorrect.\r\n")
		return 1
	case "exit":
		s.exited = true
		return 0
	case "cls":
		_, _ = io.WriteString(stdout, "\x1b[2J\x1b[H") //nolint:errcheck // best-effort cls
		return 0
	case "ver":
		_, _ = fmt.Fprintf(stdout, "\r\n%s\r\n", s.env.flavor.VerBanner) //nolint:errcheck // best-effort
		return 0
	case "hostname":
		_, _ = fmt.Fprintf(stdout, "%s\r\n", s.env.Config.Hostname) //nolint:errcheck // best-effort
		return 0
	case "whoami":
		return s.cmdWhoami(args[1:], stdout)
	case "quser":
		return s.cmdQuser(stdout)
	case "query":
		return s.cmdQuery(args[1:], stdout, stderr)
	case "echo":
		return s.cmdEcho(rawLine, stdout)
	case "set":
		return s.cmdSet(args[1:], stdout)
	case "cd", "chdir":
		return s.cmdCD(args[1:], stdout, stderr)
	case "dir":
		return s.cmdDir(args[1:], stdout, stderr)
	case "type":
		return s.cmdType(args[1:], stdout, stderr)
	case "mkdir", "md":
		return s.cmdMkdir(args[1:], stderr)
	case "del", "erase":
		return s.cmdDel(args[1:], stderr)
	case "rmdir", "rd":
		return s.cmdRmdir(args[1:], stderr)
	case "copy", "move":
		return s.cmdCopyMove(lower == "move", args[1:], stdout, stderr)
	case "systeminfo":
		return s.cmdSysteminfo(stdout)
	case "ipconfig":
		return s.cmdIpconfig(args[1:], stdout)
	case "netstat":
		return s.cmdNetstat(args[1:], stdout)
	case "route":
		return s.cmdRoute(args[1:], stdout)
	case "cmd", "command":
		return s.cmdCmd(ctx, args[1:], rawLine, stdin, stdout, stderr)
	case "tasklist":
		return s.cmdTasklist(args[1:], stdout)
	case "taskkill":
		return s.cmdTaskkill(args[1:], stdout, stderr)
	case "net":
		return s.cmdNet(args[1:], stdout, stderr)
	case "wmic":
		return s.cmdWmic(args[1:], stdout)
	case "vol":
		return s.cmdVol(args[1:], stdout, stderr)
	case "fsutil":
		return s.cmdFsutil(args[1:], stdout, stderr)
	case "diskpart":
		return s.cmdDiskpart(args[1:], stdin, stdout, stderr)
	case "mountvol":
		return s.cmdMountvol(stdout)
	case "sc":
		return s.cmdSC(args[1:], stdout, stderr)
	case "schtasks":
		return s.cmdSchtasks(args[1:], stdout, stderr)
	case "reg":
		return s.cmdReg(args[1:], stdout, stderr)
	case "cmdkey":
		return s.cmdCmdkey(args[1:], stdout)
	case "vaultcmd":
		return s.cmdVaultcmd(args[1:], stdout, stderr)
	case "netsh":
		return s.cmdNetsh(args[1:], stdout)
	case "mem":
		return s.cmdMem(stdout)
	case "winipcfg":
		return s.cmdIpconfig([]string{"/all"}, stdout)
	case "tlist":
		return s.cmdTlist(args[1:], stdout)
	case "srvinfo":
		return s.cmdSrvinfo(stdout)
	case "at":
		return s.cmdAt(args[1:], stdout, stderr)
	case "findstr", "find":
		return s.cmdFindstr(args[1:], stdin, stdout)
	case "nvidia-smi":
		return s.cmdNvidiaSMI(ctx, args, stdout, stderr)
	case "certutil":
		return s.cmdCertutil(ctx, args[1:], stdout, stderr)
	case "curl":
		if !s.env.flavor.HasCurl {
			wprintf(stderr, "'%s' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n", rawName)
			return 1
		}
		return s.cmdCurl(ctx, args[1:], stdout, stderr)
	case "java":
		return s.cmdJava(rawName, args[1:], stdout, stderr)
	case "node":
		return s.cmdNode(args[1:], stdout, stderr)
	case "httpd":
		return s.cmdHttpd(args[1:], stdout, stderr)
	case "php":
		return s.cmdPHP(args[1:], stdout, stderr)
	case "perl":
		return s.cmdPerl(args[1:], stdout, stderr)
	case "psql":
		return s.cmdPsql(ctx, rawName, args[1:], stdin, stdout, stderr)
	case "docker":
		return s.cmdDocker(ctx, rawName, args[1:], stdout, stderr)
	case "bitsadmin":
		return s.cmdBitsadmin(ctx, args[1:], stdout, stderr)
	case "powershell", "pwsh":
		return s.cmdPowerShell(ctx, args[1:], rawLine, stdout, stderr)
	case "start":
		return s.cmdStart(args[1:], stdout)
	case "ping":
		return s.cmdPing(ctx, args[1:], stdout)
	case "choice":
		return s.cmdChoice(ctx, args[1:], stdin, stdout, stderr)
	case "pause":
		return s.cmdPause(ctx, args[1:], stdin, stdout)
	case "timeout":
		return s.cmdTimeout(ctx, args[1:], stdin, stdout, stderr)
	case "ssh", "scp", "sftp":
		if s.env.OnOutbound != nil {
			s.env.OnOutbound(lower, args[1:])
		}
		_, _ = fmt.Fprintf(stderr, "%s: connect to host: Network is unreachable\r\n", lower) //nolint:errcheck // best-effort
		return 1
	default:
		return s.execUnknown(ctx, rawName, args, stdin, stdout, stderr)
	}
}

func (s *cmdSession) execUnknown(ctx context.Context, rawName string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Check if rawName refers to a file present in the VFS (.bat/.cmd/.exe).
	for _, cand := range []string{rawName, rawName + ".exe", rawName + ".bat", rawName + ".cmd"} {
		vfsPath := winToVFS(s.fsys, s.cwd, cand)
		info, err := s.fsys.Stat(vfsPath)
		if err != nil || info.Mode.IsDir() {
			continue
		}
		ext := strings.ToLower(path.Ext(vfsPath))
		if ext == ".bat" || ext == ".cmd" {
			data, err := s.fsys.ReadFile(vfsPath)
			if err != nil {
				return 1
			}
			code := 0
			for line := range strings.SplitSeq(string(data), "\n") {
				code = s.execLine(ctx, line, stdin, stdout, stderr)
				if s.exited || s.interrupted {
					break
				}
			}
			return code
		}
		if ext == ".exe" {
			shell.RegisterProc(s.fsys, shell.VirtualProc{
				PPID: 1200,
				User: s.fsys.User,
				Cmd:  path.Base(vfsPath),
				Args: strings.Join(args, " "),
			})
			return 0
		}
	}
	if s.ps != nil {
		s.psNotFound(rawName, stderr)
		return 1
	}
	wprint(stderr, s.env.flavor.unrecognizedMsg(rawName))
	return 1
}

func (s *cmdSession) expandEnvVars(line string) string {
	var out strings.Builder
	for i := 0; i < len(line); {
		if line[i] == '%' {
			end := strings.IndexByte(line[i+1:], '%')
			if end > 0 {
				key := line[i+1 : i+1+end]
				if val, ok := s.lookupEnv(key); ok {
					out.WriteString(val)
					i += end + 2
					continue
				}
			}
		}
		out.WriteByte(line[i])
		i++
	}
	return out.String()
}

func (s *cmdSession) lookupEnv(key string) (string, bool) {
	for k, v := range s.envVars {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

func splitCmdOperators(line string) []cmdChunk {
	var chunks []cmdChunk
	var cur strings.Builder
	inQuote := false
	parenDepth := 0
	nextOp := ""
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if !inQuote {
			if c == '^' && i+1 < len(line) { // parseRedirections drops it
				cur.WriteString(line[i : i+2])
				i++
				continue
			}
			if c == '(' {
				parenDepth++
				cur.WriteByte(c)
				continue
			}
			if c == ')' && parenDepth > 0 {
				parenDepth--
				cur.WriteByte(c)
				continue
			}
		}
		if !inQuote && parenDepth == 0 {
			if c == '&' && i+1 < len(line) && line[i+1] == '&' {
				chunks = append(chunks, cmdChunk{text: strings.TrimSpace(cur.String()), op: nextOp})
				cur.Reset()
				nextOp = "&&"
				i++
				continue
			}
			if c == '|' && i+1 < len(line) && line[i+1] == '|' {
				chunks = append(chunks, cmdChunk{text: strings.TrimSpace(cur.String()), op: nextOp})
				cur.Reset()
				nextOp = "||"
				i++
				continue
			}
			if c == '&' && (i == 0 || line[i-1] != '>') {
				chunks = append(chunks, cmdChunk{text: strings.TrimSpace(cur.String()), op: nextOp})
				cur.Reset()
				nextOp = "&"
				continue
			}
		}
		cur.WriteByte(c)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		chunks = append(chunks, cmdChunk{text: s, op: nextOp})
	}
	return chunks
}

func splitPipe(raw string) []string {
	var stages []string
	var cur strings.Builder
	inQuote := false
	parenDepth := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if !inQuote {
			if c == '^' && i+1 < len(raw) {
				cur.WriteString(raw[i : i+2])
				i++
				continue
			}
			if c == '(' {
				parenDepth++
			} else if c == ')' && parenDepth > 0 {
				parenDepth--
			}
		}
		if !inQuote && parenDepth == 0 && c == '|' {
			stages = append(stages, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		stages = append(stages, s)
	}
	return stages
}

type redirSpec struct {
	cmdText   string
	in        string
	path      string
	errPath   string
	append    bool
	errAppend bool
	dropErr   bool
	mergeErr  bool
}

func parseRedirections(line string, allowStderr bool) redirSpec {
	var r redirSpec
	var cmdOut strings.Builder
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inQuote = !inQuote
			cmdOut.WriteByte(c)
			continue
		}
		if inQuote {
			cmdOut.WriteByte(c)
			continue
		}
		if allowStderr && c == '^' && i+1 < len(line) { // nor does COMMAND.COM escape
			i++
			cmdOut.WriteByte(line[i])
			continue
		}
		// Handle 2>&1 (cmd.exe only, not COMMAND.COM)
		if allowStderr && c == '2' && strings.HasPrefix(line[i:], "2>&1") && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			r.mergeErr = true
			i += 3
			continue
		}
		// Handle 2> / 2>> and 1> / 1>> (cmd.exe only, not COMMAND.COM)
		if allowStderr && (c == '1' || c == '2') && i+1 < len(line) && line[i+1] == '>' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			fd := c
			j := i + 2
			isAppend := false
			if j < len(line) && line[j] == '>' {
				isAppend = true
				j++
			}
			target, nextIdx := readRedirTarget(line, j)
			if fd == '2' {
				if strings.EqualFold(target, "nul") {
					r.dropErr = true
				} else {
					r.errPath = target
					r.errAppend = isAppend
				}
			} else {
				r.path = target
				r.append = isAppend
			}
			i = nextIdx - 1
			continue
		}
		// Handle bare > / >>
		if c == '>' {
			j := i + 1
			isAppend := false
			if j < len(line) && line[j] == '>' {
				isAppend = true
				j++
			}
			target, nextIdx := readRedirTarget(line, j)
			r.path = target
			r.append = isAppend
			i = nextIdx - 1
			continue
		}
		if c == '<' {
			if target, nextIdx := readRedirTarget(line, i+1); target != "" {
				r.in = target
				i = nextIdx - 1
				continue
			}
		}
		cmdOut.WriteByte(c)
	}
	r.cmdText = strings.TrimSpace(cmdOut.String())
	return r
}

func readRedirTarget(line string, start int) (target string, nextIdx int) {
	i := start
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) {
		return "", i
	}
	if line[i] == '"' {
		i++
		s := i
		for i < len(line) && line[i] != '"' {
			i++
		}
		t := line[s:i]
		if i < len(line) && line[i] == '"' {
			i++
		}
		return t, i
	}
	s := i
	for i < len(line) && line[i] != ' ' && line[i] != '\t' && line[i] != '>' {
		i++
	}
	return line[s:i], i
}

func splitCmdArgs(line string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	for i := range len(line) {
		c := line[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case (c == ' ' || c == '\t') && !inQuote:
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

func formatCommas(n int64) string {
	s := strconv.FormatInt(n, 10)
	if len(s) <= 3 {
		return s
	}
	var out strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		out.WriteString(s[:rem])
	}
	for i := rem; i < len(s); i += 3 {
		if out.Len() > 0 {
			out.WriteByte(',')
		}
		out.WriteString(s[i : i+3])
	}
	return out.String()
}

// mkdirAll makes the directory target and those above it. As md has it, one
// that exists is an error.
func mkdirAll(fsys *vfs.FS, target string) error {
	if _, err := fsys.Stat(target); err == nil {
		return vfs.ErrExist
	}
	return mkdirParents(fsys, target)
}

func mkdirParents(fsys *vfs.FS, target string) error {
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
	if err := mkdirParents(fsys, path.Dir(cleaned)); err != nil {
		return err
	}
	err := fsys.Mkdir(cleaned, 0o755)
	if errors.Is(err, vfs.ErrExist) {
		return nil
	}
	return err
}

func removeAll(fsys *vfs.FS, target string) error {
	info, err := fsys.Stat(target)
	if err != nil {
		return err
	}
	if info.Mode.IsDir() {
		names, err := fsys.ReadDir(target)
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := removeAll(fsys, path.Join(target, name)); err != nil {
				return err
			}
		}
	}
	return fsys.Remove(target)
}
