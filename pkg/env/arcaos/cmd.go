package arcaos

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"golang.org/x/term"
	"k8s.io/klog/v2"
)

// Messages CMD.EXE takes from OSO001.MSG. SYS1041 is verified against OS/2
// transcripts; the others follow the OS/2 error codes they name.
const (
	msgNotFound   = "SYS0002: The system cannot find the file specified."
	msgNoPath     = "SYS0003: The system cannot find the path specified."
	msgDenied     = "SYS0005: Access is denied."
	msgNotEmpty   = "SYS0016: The directory cannot be removed."
	msgBadSyntax  = "SYS1003: The syntax of the command is incorrect."
	msgBadExe     = "SYS0191: The system has detected an unacceptable signature in the file, %s."
	msgNotCommand = "SYS1041: The name %s is not recognized as an internal or external command, operable program or batch file."
)

// maxBatchDepth bounds .CMD files that call themselves, and maxJumps the
// loops GOTO can make.
const (
	maxBatchDepth = 8
	maxJumps      = 64
)

// session is one CMD.EXE process.
type session struct {
	env          *Env
	fsys         *vfs.FS
	vars         map[string]string // by upper-case name, as SET stores them
	unix         *shell.Shell      // bash, for the RPM tools, made on first use
	tty          *term.Terminal    // the terminal, in an interactive session
	onStart      func(string)
	onCmd        func(string, string, int)
	flushCommand func()
	rw           io.ReadWriter
	cwd          string
	home         string
	order        []string // names in the order they were set
	depth        int
	last         int
	exited       bool
}

func wprint(w io.Writer, s string) {
	_, _ = io.WriteString(w, s) //nolint:errcheck // best-effort terminal output
}

func wprintf(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...) //nolint:errcheck // best-effort terminal output
}

func (e *Env) newSession(fsys *vfs.FS, home string) *session {
	if home == "" || home == "/tmp" {
		home = "/root"
		if fsys.User != "root" {
			home = "/home/" + fsys.User
		}
	}
	if st, err := fsys.Stat(home); err != nil || !st.Mode.IsDir() {
		if err := fsys.Mkdir(home, 0o750); err != nil {
			klog.V(2).Infof("arcaos: home %s for %q: %v", home, fsys.User, err)
			home = "/"
		}
	}
	s := &session{env: e, fsys: fsys, vars: make(map[string]string), cwd: home, home: home}
	for _, kv := range configEnv {
		s.setVar(kv[0], kv[1])
	}
	s.setVar("HOSTNAME", e.Config.Hostname)
	s.setVar("HOME", toOS2(home))
	s.setVar("USER", fsys.User)
	s.setVar("LOGNAME", fsys.User)
	return s
}

func (s *session) setVar(name, val string) {
	name = strings.ToUpper(name)
	if val == "" {
		delete(s.vars, name)
		s.order = slices.DeleteFunc(s.order, func(n string) bool { return n == name })
		return
	}
	if _, ok := s.vars[name]; !ok {
		s.order = append(s.order, name)
	}
	s.vars[name] = val
}

// RunExec implements env.ShellRunner for an SSH exec request.
func (e *Env) RunExec(ctx context.Context, req env.ExecRequest) int {
	s := e.newSession(req.FS, req.Home)
	s.onStart, s.onCmd = req.OnStart, req.OnCmd
	if _, terminal := req.Stdin.(*shell.TerminalReader); terminal {
		s.rw = shell.NewRawMux(struct {
			io.Reader
			io.Writer
		}{req.Stdin, req.Stdout})
		req.Stdin = &shell.TerminalReader{Reader: s.rw}
	}
	if req.OnStart != nil {
		req.OnStart(req.Cmd)
	}
	if usesBash(req.FS) {
		sh := s.shell()
		// bash reads ~/.bashrc when sshd runs it for a command.
		sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), req.Stdout, req.Stderr
		startup(ctx, sh, s.home+"/.bashrc")
		sh.Stdin = req.Stdin
		return sh.RunCommand(ctx, req.Cmd)
	}
	return s.execLine(ctx, req.Cmd, req.Stdin, req.Stdout, req.Stderr)
}

// EchoesInput implements env.InputEchoer.
func (*Env) EchoesInput() {}

// usesBash reports whether the account's login shell in %UNIXROOT%\etc\passwd
// is bash; sshd and telnetd start CMD.EXE for the others.
func usesBash(fsys *vfs.FS) bool {
	data, err := fsys.ReadFile("/etc/passwd")
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) >= 7 && f[0] == fsys.User {
			return path.Base(f[6]) == "bash" || path.Base(f[6]) == "sh"
		}
	}
	return false
}

// RunInteractive implements env.ShellRunner: the account's shell at a
// terminal.
func (e *Env) RunInteractive(
	ctx context.Context, fsys *vfs.FS, home string,
	rw io.ReadWriter,
	onStart func(string), onCmd func(string, string, int),
	_ env.Fallback,
) int {
	s := e.newSession(fsys, home)
	if _, piped := rw.(env.Piped); !piped {
		rw = shell.NewRawMux(rw) // for Ctrl-C
	}
	s.tty, s.rw, s.onStart, s.onCmd = term.NewTerminal(rw, ""), rw, onStart, onCmd
	if usesBash(fsys) {
		return s.bash(ctx, true)
	}
	out := lfWriter{s.tty}
	wprint(out, "\n")
	for !s.exited && ctx.Err() == nil {
		s.tty.SetPrompt(e.Prompt("", s.cwd))
		line, err := s.tty.ReadLine()
		if err != nil {
			break
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if onStart != nil {
			onStart(line)
		}
		var capture bytes.Buffer
		// The capture comes first: it still has what a client that is gone misses.
		w := io.MultiWriter(&capture, out)
		flushed := false
		s.flushCommand = func() {
			if !flushed && onCmd != nil {
				flushed = true
				onCmd(line, capture.String(), 0)
			}
		}
		code := s.execLine(ctx, line, strings.NewReader(""), w, w)
		s.flushCommand = nil
		wprint(out, "\n")
		if onCmd != nil && !flushed {
			onCmd(line, capture.String(), code)
		}
	}
	return s.last
}

// lfWriter hands CMD.EXE's CR LF line ends to a terminal that adds its own
// CR.
type lfWriter struct{ w io.Writer }

func (l lfWriter) Write(p []byte) (int, error) {
	if _, err := l.w.Write(bytes.ReplaceAll(p, []byte("\r\n"), []byte("\n"))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// chunk is one command of a line, with the operator before it.
type chunk struct {
	text string
	op   string // "", "&", "&&", "||" or "|"
}

// execLine runs a command line: commands joined by &, &&, || and |.
func (s *session) execLine(ctx context.Context, line string, stdin io.Reader, stdout, stderr io.Writer) int {
	chunks := splitLine(s.expand(strings.TrimSpace(line)))
	code := s.last
	for i := 0; i < len(chunks) && !s.exited; {
		j := i + 1
		for j < len(chunks) && chunks[j].op == "|" {
			j++
		}
		switch op := chunks[i].op; {
		case op == "&&" && code != 0, op == "||" && code == 0:
		default:
			code = s.execPipeline(ctx, chunks[i:j], stdin, stdout, stderr)
		}
		i = j
	}
	s.last = code
	return code
}

func (s *session) execPipeline(ctx context.Context, stages []chunk, stdin io.Reader, stdout, stderr io.Writer) int {
	in := stdin
	code := 0
	for i, st := range stages {
		if i == len(stages)-1 {
			return s.execSingle(ctx, st.text, in, stdout, stderr)
		}
		var buf bytes.Buffer
		code = s.execSingle(ctx, st.text, in, &buf, stderr)
		in = &buf
	}
	return code
}

// expand replaces %NAME% with the variable's value; an unset name is left as
// written.
func (s *session) expand(line string) string {
	var b strings.Builder
	for i := 0; i < len(line); i++ {
		if line[i] == '%' {
			if end := strings.IndexByte(line[i+1:], '%'); end > 0 {
				if v, ok := s.vars[strings.ToUpper(line[i+1:i+1+end])]; ok {
					b.WriteString(v)
					i += end + 1
					continue
				}
			}
		}
		b.WriteByte(line[i])
	}
	return b.String()
}

// execSingle runs one command with its redirections.
func (s *session) execSingle(ctx context.Context, text string, stdin io.Reader, stdout, stderr io.Writer) int {
	r := parseRedirections(text)
	args := splitArgs(r.cmd)
	if len(args) == 0 {
		return 0
	}
	if r.in != "" {
		if strings.Contains(r.in, "/") {
			wprint(stderr, msgNoPath+"\r\n")
			return 1
		}
		p, ok := fromOS2(s.fsys, s.cwd, r.in)
		data, err := s.fsys.ReadFile(p)
		if !ok || err != nil {
			wprint(stderr, msgNotFound+"\r\n")
			return 1
		}
		stdin = bytes.NewReader(data)
	}
	var outBuf, errBuf bytes.Buffer
	out, errw := stdout, stderr
	if r.out != "" {
		if strings.EqualFold(r.out, "nul") {
			out = io.Discard
		} else {
			if !s.canRedirect(r.out, stderr) {
				return 1
			}
			out = &outBuf
		}
	}
	switch {
	case r.mergeErr:
		errw = out
	case r.err != "":
		if strings.EqualFold(r.err, "nul") {
			errw = io.Discard
		} else {
			if !s.canRedirect(r.err, stderr) {
				return 1
			}
			errw = &errBuf
		}
	default:
	}
	code := s.dispatch(ctx, args, r.cmd, stdin, out, errw)
	if out == &outBuf {
		s.redirect(r.out, outBuf.Bytes(), r.appendOut, stderr)
	}
	if errw == &errBuf {
		s.redirect(r.err, errBuf.Bytes(), r.appendErr, stderr)
	}
	return code
}

// canRedirect validates that target is a legal OS/2 CMD.EXE redirection path
// whose parent directory exists (CMD.EXE treats '/' as a switch, not a path separator).
func (s *session) canRedirect(target string, stderr io.Writer) bool {
	if strings.Contains(target, "/") {
		wprint(stderr, msgNoPath+"\r\n")
		return false
	}
	p, ok := fromOS2(s.fsys, s.cwd, target)
	if !ok {
		wprint(stderr, badDrive+"\r\n")
		return false
	}
	if st, err := s.fsys.Stat(path.Dir(p)); err != nil || !st.Mode.IsDir() {
		wprint(stderr, msgNoPath+"\r\n")
		return false
	}
	return true
}

// redirect writes a command's redirected output to the file target names.
func (s *session) redirect(target string, data []byte, appendTo bool, stderr io.Writer) {
	p, ok := fromOS2(s.fsys, s.cwd, target)
	if !ok {
		wprint(stderr, badDrive+"\r\n")
		return
	}
	if st, err := s.fsys.Stat(path.Dir(p)); err != nil || !st.Mode.IsDir() {
		wprint(stderr, msgNoPath+"\r\n")
		return
	}
	if err := s.fsys.WriteFile(p, data, 0o644, appendTo); err != nil {
		wprint(stderr, msgDenied+"\r\n")
	}
}

// dispatch runs a built-in command or a program.
func (s *session) dispatch(ctx context.Context, args []string, raw string, stdin io.Reader, stdout, stderr io.Writer) int {
	name := strings.TrimPrefix(args[0], "@")
	raw = strings.TrimPrefix(strings.TrimLeft(raw, " \t"), "@")
	if name == "" {
		if len(args) == 1 {
			return 0
		}
		args, name = args[1:], args[1]
	}
	upper := strings.ToUpper(name)
	// CMD.EXE accepts CD\ and CD.. without a space.
	if len(upper) > 2 && strings.HasPrefix(upper, "CD") && (upper[2] == '\\' || upper[2] == '.') {
		args = append([]string{"CD", name[2:]}, args[1:]...)
		upper = "CD"
	}
	if strings.HasPrefix(upper, "ECHO.") {
		return cmdEcho(true, raw[len("ECHO."):], stdout)
	}
	if len(name) == 2 && name[1] == ':' {
		if upper == "C:" {
			return 0
		}
		wprint(stderr, badDrive+"\r\n")
		return 1
	}
	switch upper {
	case "CD", "CHDIR":
		return s.cmdCD(args[1:], stdout, stderr)
	case "DIR":
		return s.cmdDirTree(ctx, args[1:], stdout, stderr)
	case "TYPE":
		return s.cmdType(args[1:], stdout, stderr)
	case "SET":
		return s.cmdSet(rest(raw), stdout, stderr)
	case "PATH":
		if r := rest(raw); r != "" {
			s.setVar("PATH", strings.TrimPrefix(strings.TrimPrefix(r, "="), " "))
			return 0
		}
		wprintf(stdout, "PATH=%s\r\n", s.vars["PATH"])
		return 0
	case "PROMPT":
		s.setVar("PROMPT", rest(raw))
		return 0
	case "ECHO":
		return cmdEcho(false, rest(raw), stdout)
	case "VER":
		wprint(stdout, "\r\nThe Operating System/2 Version is 4.50\r\n")
		if len(args) > 1 && strings.EqualFold(args[1], "/r") {
			wprint(stdout, "Revision "+kernelRevision+"\r\n")
		}
		wprint(stdout, "\r\n")
		return 0
	case "VOL":
		wprint(stdout, volumeHeader)
		return 0
	case "MD", "MKDIR":
		return s.cmdMkdir(args[1:], stderr)
	case "RD", "RMDIR":
		return s.cmdRmdir(args[1:], stderr)
	case "DEL", "ERASE":
		return s.cmdDel(args[1:], stderr)
	case "COPY":
		return s.cmdCopy(args[1:], stdout, stderr)
	case "REN", "RENAME":
		return s.cmdRename(args[1:], stderr)
	case "MOVE":
		return s.cmdMove(args[1:], stdout, stderr)
	case "CLS":
		wprint(stdout, "\x1b[2J\x1b[H")
		return 0
	case "HELP":
		if len(args) == 1 {
			wprint(stdout, "\r\nFor help on a command, type HELP followed by the command name.\r\n"+
				"For help on a message, type HELP followed by the message number, e.g. HELP SYS1041.\r\n\r\n")
		}
		return 0
	case "REM", "GOTO": // only a batch file has labels to go to
		return 0
	case "PAUSE":
		wprint(stdout, "Press any key when ready . . . \r\n")
		return 0
	case "IF":
		return s.cmdIf(ctx, rest(raw), stdin, stdout, stderr)
	case "DATE":
		wprintf(stdout, "Current date is:  %s\r\n", time.Now().UTC().Format("Mon 1-02-2006"))
		return 0
	case "TIME":
		wprintf(stdout, "Current time is: %s\r\n", time.Now().UTC().Format("15:04:05.00"))
		return 0
	case "CALL":
		return s.execLine(ctx, rest(raw), stdin, stdout, stderr)
	case "START":
		return s.cmdStart(ctx, args[1:], stderr)
	case "DETACH":
		return s.cmdDetach(ctx, args[1:], stdout, stderr)
	case "EXIT":
		s.exited = true
		if len(args) > 1 {
			if n, err := strconv.Atoi(args[1]); err == nil {
				return n
			}
		}
		return s.last
	default:
		return s.external(ctx, args, raw, stdin, stdout, stderr)
	}
}

// rest returns a command line after its first word.
func rest(raw string) string {
	i := strings.IndexAny(raw, " \t")
	if i < 0 {
		return ""
	}
	return strings.TrimLeft(raw[i+1:], " \t")
}

const volumeHeader = "\r\n The volume label in drive C is ARCAOS.\r\n The Volume Serial Number is 6A2B:1C04\r\n"

// lookPath finds the program name runs: in the current directory, then
// each PATH directory, trying .COM, .EXE and .CMD when name has no
// extension. It returns false if there is none.
func (s *session) lookPath(name string) (string, bool) {
	runnable := []string{".com", ".exe", ".cmd", ".bat"}
	var tries []string
	if ext := strings.ToLower(path.Ext(strings.ReplaceAll(name, `\`, "/"))); ext != "" {
		if !slices.Contains(runnable, ext) {
			return "", false
		}
		tries = []string{name}
	} else {
		for _, ext := range runnable[:3] {
			tries = append(tries, name+ext)
		}
	}
	dirs := []string{toOS2(s.cwd)}
	if !strings.ContainsAny(name, `\/:`) {
		for d := range strings.SplitSeq(s.vars["PATH"], ";") {
			if d = strings.TrimSpace(d); d != "" {
				dirs = append(dirs, d)
			}
		}
	}
	for _, d := range dirs {
		dir, ok := fromOS2(s.fsys, "/", d)
		if !ok {
			continue
		}
		for _, t := range tries {
			p, ok := fromOS2(s.fsys, dir, t)
			if !ok {
				continue
			}
			if st, err := s.fsys.Stat(p); err == nil && !st.Mode.IsDir() {
				return p, true
			}
		}
	}
	return "", false
}

// external runs a program from disk. raw is the command as typed, which an
// RPM program parses for itself.
func (s *session) external(ctx context.Context, args []string, raw string, stdin io.Reader, stdout, stderr io.Writer) int {
	p, ok := s.lookPath(args[0])
	if !ok {
		wprintf(stderr, msgNotCommand+"\r\n", args[0])
		return 1
	}
	s.env.ExecDelay(ctx, p)
	if code, ok := s.native(ctx, p, args, stdin, stdout, stderr); ok {
		return code
	}
	switch {
	case strings.HasPrefix(p, "/usr/"):
		return s.runUnix(ctx, p, rest(raw), stdin, stdout, stderr)
	case strings.EqualFold(path.Ext(p), ".cmd"), strings.EqualFold(path.Ext(p), ".bat"):
		return s.runBatch(ctx, p, args, stdin, stdout, stderr)
	default:
		return s.runBinary(p, args, stderr)
	}
}

// runBinary starts an executable no command implements: an OS/2 program
// runs, silently, until it exits; anything else is refused by the loader.
func (s *session) runBinary(p string, args []string, stderr io.Writer) int {
	data, err := s.fsys.ReadFile(p)
	if err != nil {
		wprint(stderr, msgDenied+"\r\n")
		return 5
	}
	if !isOS2Exe(data) {
		wprintf(stderr, msgBadExe+"\r\n", toOS2(p))
		return 191
	}
	shell.RegisterProc(s.fsys, shell.VirtualProc{Cmd: toOS2(p), Args: strings.Join(args, " "), PPID: sessionPID})
	return 0
}

// runBatch runs a .CMD file: a REXX program if it begins with a comment,
// otherwise a batch file, line by line.
func (s *session) runBatch(ctx context.Context, p string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	data, err := s.fsys.ReadFile(p)
	if err != nil {
		wprint(stderr, msgDenied+"\r\n")
		return 5
	}
	if s.depth >= maxBatchDepth {
		wprint(stderr, "SYS0008: There is not enough memory available to process this command.\r\n")
		return 8
	}
	s.depth++
	defer func() { s.depth-- }()
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.HasPrefix(strings.TrimLeft(text, " \t\n"), "/*") {
		return s.runRexx(ctx, text, stdin, stdout, stderr)
	}
	code := 0
	lines := strings.Split(text, "\n")
	for i, jumps := 0, 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		upper := strings.ToUpper(line)
		if line == "" || strings.HasPrefix(line, ":") || strings.HasPrefix(upper, "REM") ||
			strings.HasPrefix(upper, "@ECHO OFF") || strings.HasPrefix(upper, "ECHO OFF") {
			continue
		}
		line = batchParams(line, args)
		if label, ok := s.gotoTarget(line); ok {
			j := slices.IndexFunc(lines, func(l string) bool { return strings.EqualFold(strings.TrimSpace(l), ":"+label) })
			jumps++
			if j < 0 || jumps > maxJumps {
				break
			}
			i = j
			continue
		}
		code = s.execLine(ctx, line, stdin, stdout, stderr)
		if s.exited || ctx.Err() != nil {
			break
		}
	}
	return code
}

// batchParams substitutes a batch file's parameters %0 through %9 in line,
// and %% for a single %.
func batchParams(line string, args []string) string {
	var b strings.Builder
	for i := 0; i < len(line); i++ {
		if line[i] != '%' || i+1 == len(line) {
			b.WriteByte(line[i])
			continue
		}
		switch c := line[i+1]; {
		case c == '%':
			b.WriteByte('%')
			i++
		case c >= '0' && c <= '9':
			if n := int(c - '0'); n < len(args) {
				b.WriteString(args[n])
			}
			i++
		default:
			b.WriteByte('%')
		}
	}
	return b.String()
}

// runRexx stands in for the REXX interpreter: it does not evaluate REXX, but
// performs what most attacker-written programs come down to. SAY prints its
// literal text, a quoted string alone on a line (or after ADDRESS CMD) is
// passed to CMD.EXE, and EXIT stops. Everything else, such as CALL
// RxFuncAdd or SysLoadFuncs, is accepted without effect.
func (s *session) runRexx(ctx context.Context, text string, stdin io.Reader, stdout, stderr io.Writer) int {
	text = stripRexxComments(text)
	vars := make(map[string]string)
	for stmt := range strings.FieldsFuncSeq(text, func(r rune) bool { return r == '\n' || r == ';' }) {
		stmt = strings.TrimSpace(stmt)
		word, arg, _ := strings.Cut(stmt, " ")
		switch strings.ToUpper(word) {
		case "":
		case "SAY":
			wprint(stdout, rexxValue(arg, vars)+"\r\n")
		case "EXIT", "RETURN":
			return 0
		case "ADDRESS":
			if _, cmd, ok := strings.Cut(strings.TrimSpace(arg), " "); ok {
				s.execLine(ctx, rexxValue(cmd, vars), stdin, stdout, stderr)
			}
		default:
			if stmt[0] == '\'' || stmt[0] == '"' {
				s.execLine(ctx, rexxValue(stmt, vars), stdin, stdout, stderr)
			} else if name, expr, ok := strings.Cut(stmt, "="); ok && !strings.ContainsAny(strings.TrimSpace(name), " ('\"") {
				vars[strings.ToUpper(strings.TrimSpace(name))] = rexxValue(strings.TrimSpace(expr), vars)
			}
		}
		if s.exited || ctx.Err() != nil {
			break
		}
	}
	return 0
}

// stripRexxComments removes /* ... */ comments.
func stripRexxComments(text string) string {
	var b strings.Builder
	for {
		start := strings.Index(text, "/*")
		if start < 0 {
			b.WriteString(text)
			return b.String()
		}
		b.WriteString(text[:start])
		end := strings.Index(text[start+2:], "*/")
		if end < 0 {
			return b.String()
		}
		text = text[start+2+end+2:]
	}
}

// rexxValue evaluates a REXX expression of strings, symbols and the DATE and
// TIME functions: strings lose their quotes, a symbol is its value or, if it
// has none, its name in upper case, and terms are joined by single spaces
// or, with ||, abutted.
func rexxValue(expr string, vars map[string]string) string {
	var b strings.Builder
	space := false
	for i := 0; i < len(expr); {
		switch c := expr[i]; {
		case c == '\'' || c == '"':
			end := strings.IndexByte(expr[i+1:], c)
			if end < 0 {
				end = len(expr) - i - 1
			}
			if space {
				b.WriteByte(' ')
			}
			b.WriteString(expr[i+1 : i+1+end])
			i += end + 2
			space = false
		case c == '|' && i+1 < len(expr) && expr[i+1] == '|':
			i += 2
			space = false
		case c == ' ' || c == '\t':
			i++
			space = b.Len() > 0
		default:
			j := i
			for j < len(expr) && !strings.ContainsRune(" \t'\"|", rune(expr[j])) {
				j++
			}
			if space {
				b.WriteByte(' ')
			}
			switch word := strings.ToUpper(expr[i:j]); word {
			case "DATE()":
				b.WriteString(time.Now().UTC().Format("2 Jan 2006"))
			case "TIME()":
				b.WriteString(time.Now().UTC().Format("15:04:05"))
			default:
				if v, ok := vars[word]; ok {
					word = v
				}
				b.WriteString(word)
			}
			i = j
			space = false
		}
	}
	return b.String()
}

// shell returns the session's bash, in the current directory.
func (s *session) shell() *shell.Shell {
	if s.unix == nil {
		sh := shell.New(s.fsys, sessionPID, s.cwd, s.env.unixVars(s.fsys.User, s.home))
		sh.Cmds = s.env.Commands()
		sh.Bash.Version = bashVersion
		sh.PathExt = []string{".exe"}
		sh.Aliases = make(map[string]string)
		sh.Unknown = s.env.unknownProgram
		sh.ExecDelay = s.env.ExecDelay
		if _, ok := s.rw.(*shell.RawMux); ok {
			sh.AttachTerminal(s.rw)
		}
		s.unix = sh
	}
	s.unix.Dir = s.cwd
	s.unix.Vars["PWD"] = s.cwd
	return s.unix
}

// runUnix runs an RPM program from %UNIXROOT%. CMD.EXE passes the argument
// string as typed, and kLIBC's startup code splits it into words, honouring
// both kinds of quotes; drive-letter paths are translated to the paths kLIBC
// opens.
func (s *session) runUnix(ctx context.Context, p, argText string, stdin io.Reader, stdout, stderr io.Writer) int {
	sh := s.shell()
	prog := strings.TrimSuffix(path.Base(p), ".exe")
	args := klibcArgs(argText)
	if (prog == "bash" || prog == "sh") && len(args) == 0 {
		if s.tty != nil && stdout != io.Discard {
			if s.flushCommand != nil {
				s.flushCommand()
			}
			return s.bash(ctx, false)
		}
		script, err := io.ReadAll(stdin)
		if err != nil || len(script) == 0 {
			return 0
		}
		sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), stdout, stderr
		return sh.RunCommand(ctx, string(script))
	}
	words := []string{prog}
	for _, a := range args {
		words = append(words, shellQuote(unixArg(a)))
	}
	sh.Stdin, sh.Stdout, sh.Stderr = stdin, stdout, stderr
	return sh.RunCommand(ctx, strings.Join(words, " "))
}

// bash runs an interactive bash at the terminal until it exits.
// startup runs those of the named bash startup files that exist.
func startup(ctx context.Context, sh *shell.Shell, files ...string) {
	for _, f := range files {
		if data, err := sh.FS.ReadFile(f); err == nil {
			sh.Run(ctx, string(data))
		}
	}
	sh.Status = 0
}

// bash runs interactive bash: a login shell for the session itself,
// otherwise one started from CMD.EXE.
func (s *session) bash(ctx context.Context, login bool) int {
	sh := s.shell()
	sh.TTY, sh.Stdout, sh.Stderr = s.tty, s.tty, s.tty
	sh.OnCommandStart, sh.OnCommand = s.onStart, s.onCmd
	defer func() {
		sh.TTY, sh.OnCommandStart, sh.OnCommand, sh.Exited = nil, nil, nil, false
	}()
	sign := "$"
	if s.fsys.User == "root" {
		sign = "#"
	}
	sh.Stdin = strings.NewReader("")
	if login {
		profile := s.home + "/.profile"
		for _, name := range []string{"/.bash_login", "/.bash_profile"} {
			if _, err := s.fsys.Stat(s.home + name); err == nil {
				profile = s.home + name
			}
		}
		startup(ctx, sh, "/etc/profile", profile)
	} else {
		startup(ctx, sh, s.home+"/.bashrc")
	}
	return sh.RunInteractive(ctx, s.rw, func(*shell.Shell) string { return "bash-" + bashVersion + sign + " " })
}

// unixArg translates a drive-letter path to the path kLIBC opens.
func unixArg(a string) string {
	if len(a) >= 3 && (a[0] == 'c' || a[0] == 'C') && a[1] == ':' && (a[2] == '\\' || a[2] == '/') {
		return strings.ReplaceAll(a[2:], `\`, "/")
	}
	if strings.HasPrefix(a, `\`) {
		return strings.ReplaceAll(a, `\`, "/")
	}
	return a
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// redirections is a command with its redirections taken out.
type redirections struct {
	cmd, in, out, err    string
	appendOut, appendErr bool
	mergeErr             bool
}

// parseRedirections takes <, >, >>, 1>, 2>, 2>> and 2>&1 out of a command.
func parseRedirections(line string) redirections {
	var r redirections
	var cmd []byte
	quoted := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			quoted = !quoted
		}
		if quoted || (c != '>' && c != '<') {
			cmd = append(cmd, c)
			continue
		}
		fd := byte('1')
		if n := len(cmd); c == '<' {
			fd = '0'
		} else if n > 0 && (cmd[n-1] == '1' || cmd[n-1] == '2') && (n == 1 || cmd[n-2] == ' ' || cmd[n-2] == '\t') {
			fd = cmd[n-1]
			cmd = cmd[:n-1]
		}
		appendTo := false
		if c == '>' && i+1 < len(line) && line[i+1] == '>' {
			appendTo = true
			i++
		}
		if fd == '2' && strings.HasPrefix(line[i+1:], "&1") {
			r.mergeErr = true
			i += 2
			continue
		}
		target, next := redirTarget(line, i+1)
		i = next - 1
		switch fd {
		case '0':
			r.in = target
		case '2':
			r.err, r.appendErr = target, appendTo
		default:
			r.out, r.appendOut = target, appendTo
		}
	}
	r.cmd = strings.TrimLeft(string(cmd), " \t")
	return r
}

func redirTarget(line string, i int) (target string, next int) {
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i < len(line) && line[i] == '"' {
		end := strings.IndexByte(line[i+1:], '"')
		if end < 0 {
			return line[i+1:], len(line)
		}
		return line[i+1 : i+1+end], i + end + 2
	}
	start := i
	for i < len(line) && !strings.ContainsRune(" \t<>", rune(line[i])) {
		i++
	}
	return line[start:i], i
}

// splitLine splits a command line at &, &&, || and |, outside quotes; ^
// escapes the character after it.
func splitLine(line string) []chunk {
	var chunks []chunk
	var cur strings.Builder
	op := ""
	quoted := false
	flush := func(next string) {
		chunks = append(chunks, chunk{text: strings.TrimLeft(cur.String(), " \t"), op: op})
		cur.Reset()
		op = next
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"':
			quoted = !quoted
			cur.WriteByte(c)
		case quoted:
			cur.WriteByte(c)
		case c == '^' && i+1 < len(line):
			i++
			cur.WriteByte(line[i])
		case (c == '&' || c == '|') && i+1 < len(line) && line[i+1] == c:
			flush(line[i : i+2])
			i++
		case c == '&' && (i == 0 || line[i-1] != '>'):
			flush("&")
		case c == '|':
			flush("|")
		default:
			cur.WriteByte(c)
		}
	}
	if strings.TrimSpace(cur.String()) != "" || op != "" {
		flush("")
	}
	return slices.DeleteFunc(chunks, func(c chunk) bool { return strings.TrimSpace(c.text) == "" })
}

// klibcArgs splits an argument string as kLIBC's startup code does: at
// blanks outside double or single quotes, which it removes. A backslash is
// an ordinary character, as it is in OS/2 paths.
func klibcArgs(text string) []string {
	var args []string
	var cur strings.Builder
	var quote byte
	inWord := false
	for i := range len(text) {
		switch c := text[i]; {
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
			cur.WriteByte(c)
		case c == '"' || c == '\'':
			quote, inWord = c, true
		case c == ' ' || c == '\t':
			if inWord {
				args = append(args, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		args = append(args, cur.String())
	}
	return args
}

// splitArgs splits a command into words at blanks outside quotes, removing
// the quotes.
func splitArgs(line string) []string {
	var args []string
	var cur strings.Builder
	quoted, inWord := false, false
	for i := range len(line) {
		switch c := line[i]; {
		case c == '"':
			quoted, inWord = !quoted, true
		case (c == ' ' || c == '\t') && !quoted:
			if inWord {
				args = append(args, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		args = append(args, cur.String())
	}
	return args
}
