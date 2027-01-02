package inferno

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Bounds on what one input line may make the shell do.
const (
	maxSteps      = 4000    // commands run per input line
	maxDepth      = 48      // nested blocks, functions, and scripts
	maxLoop       = 1000    // iterations of one while loop
	maxCapture    = 1 << 20 // bytes kept from a pipe or command substitution
	maxListLen    = 4096    // elements of one variable or argument list
	maxBlockCache = 256     // parsed blocks remembered
	maxContinued  = 64      // lines one interactive command may span
)

type stdio struct {
	in  io.Reader
	out io.Writer
	err io.Writer
}

// failure unwinds the command being run, as sh's ctxt.fail raises
// "fail:status" once it has printed its message.
type failure struct{ status string }

func (f failure) Error() string { return "fail:" + f.status }

// errExit unwinds the shell for the exit builtin.
var errExit = errors.New("exit")

// termState holds the shared interactive terminal I/O and logging hooks for a
// login shell and any interactive subshells spawned by sh(1).
type termState struct {
	reader  *env.LineReader
	rw      io.ReadWriter
	onStart func(string)
	onCmd   func(string, string, int)
}

// session is one Inferno sh process: its variables, functions, loaded
// builtin modules, and the namespace changes its commands made.
type session struct {
	login    time.Time // when the session began, as the host's utmp records it
	env      *Env
	fsys     *vfs.FS
	fns      map[string]string
	blocks   map[string][]*stmt
	term     *termState
	termIn   io.Reader
	flushCmd func()
	user     string
	cwd      string
	status   string
	vars     []map[string][]string // scopes, outermost first
	binds    []string              // ns lines added by bind and mount
	loaded   []string              // builtin modules loaded, as load names them
	pid      int
	nextPID  int
	steps    int
	depth    int
	exited   bool
	eof      bool
	std      bool // std's builtins are loaded
}

func (s *session) subSession() *session {
	vars := make([]map[string][]string, len(s.vars))
	for i, scope := range s.vars {
		c := make(map[string][]string, len(scope))
		for k, v := range scope {
			c[k] = slices.Clone(v)
		}
		vars[i] = c
	}
	fns := make(map[string]string, len(s.fns))
	for k, v := range s.fns {
		fns[k] = v
	}
	blocks := make(map[string][]*stmt, len(s.blocks))
	for k, v := range s.blocks {
		blocks[k] = v
	}
	s.nextPID++
	return &session{
		login:   s.login,
		env:     s.env,
		fsys:    s.fsys,
		fns:     fns,
		blocks:  blocks,
		term:    s.term,
		termIn:  s.termIn,
		user:    s.user,
		cwd:     s.cwd,
		vars:    vars,
		binds:   slices.Clone(s.binds),
		loaded:  slices.Clone(s.loaded),
		pid:     s.nextPID,
		nextPID: s.nextPID + 1,
		depth:   s.depth + 1,
		std:     s.std,
	}
}

func wprint(w io.Writer, s string) {
	_, _ = io.WriteString(w, s) //nolint:errcheck // best-effort terminal output
}

func wprintf(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...) //nolint:errcheck // best-effort terminal output
}

func itoa(n int) string { return strconv.Itoa(n) }

func (e *Env) newSession(fsys *vfs.FS, home string) *session {
	if home == "" {
		home = "/usr/" + fsys.User
	}
	if _, err := fsys.Stat(home); err != nil {
		_ = fsys.Mkdir(home, 0o775) //nolint:errcheck // best-effort home directory
	}
	global := make(map[string][]string)
	for k, v := range e.InitialEnv(fsys.User) {
		global[k] = []string{v}
	}
	return &session{
		login: time.Now().UTC(),
		env:   e, fsys: fsys, user: fsys.User, cwd: home,
		vars: []map[string][]string{global}, fns: make(map[string]string), blocks: make(map[string][]*stmt),
		pid: shellPID, nextPID: firstCommandPID,
	}
}

// RunExec implements env.ShellRunner for SSH exec, which sshd runs as the
// account's login shell: emu with sh -c.
func (e *Env) RunExec(ctx context.Context, req env.ExecRequest) int {
	s := e.newSession(req.FS, req.Home)
	if req.OnStart != nil {
		req.OnStart(req.Cmd)
	}
	sio := stdio{in: req.Stdin, out: req.Stdout, err: req.Stderr}
	if sio.in == nil {
		sio.in = strings.NewReader("")
	}
	status := s.runText(ctx, req.Cmd, "internal", sio)
	return exitCode(status)
}

// RunInteractive implements env.ShellRunner for an interactive login: the
// prompt is "; " and a command left open (in braces, a list, or a quote)
// continues on the next line.
func (e *Env) RunInteractive(
	ctx context.Context, fsys *vfs.FS, home string,
	rw io.ReadWriter,
	onStart func(string), onCmd func(string, string, int),
	_ env.Fallback,
) int {
	s := e.newSession(fsys, home)
	s.term = &termState{
		reader:  env.NewLineReader(rw),
		rw:      rw,
		onStart: onStart,
		onCmd:   onCmd,
	}
	s.termIn = strings.NewReader("")
	return exitCode(s.interactiveLoop(ctx))
}

func (s *session) interactiveLoop(ctx context.Context) string {
	for !s.exited && ctx.Err() == nil {
		wprint(s.term.rw, s.env.Prompt(s.fsys.User, s.cwd))
		text, err := readCommand(s.term.reader)
		if strings.TrimSpace(text) == "" {
			if err != nil {
				s.eof = true
				break
			}
			continue
		}
		if s.term.onStart != nil {
			s.term.onStart(text)
		}
		var capBuf bytes.Buffer
		// The capture comes first: it still has what a client that is gone misses.
		mw := io.MultiWriter(&capBuf, s.term.rw)
		flushed := false
		s.flushCmd = func() {
			if !flushed && s.term.onCmd != nil {
				flushed = true
				s.term.onCmd(text, capBuf.String(), 0)
			}
		}
		status := s.runText(ctx, text, "stdin", stdio{in: s.termIn, out: mw, err: mw})
		s.flushCmd = nil
		if !flushed && s.term.onCmd != nil {
			s.term.onCmd(text, capBuf.String(), exitCode(status))
		}
		if err != nil {
			s.eof = true
			break
		}
	}
	return s.status
}

// runSource runs the commands read from r, the file or standard input called
// name, one line at a time. As in a real script, a syntax error or a program
// that cannot be run ends it, but only once the commands before have run.
func (s *session) runSource(ctx context.Context, r io.Reader, name string, sio stdio) (status string, err error) {
	reader := env.NewLineReader(r)
	for line := 1; !s.exited && ctx.Err() == nil; {
		text, readErr := readCommand(reader)
		p := newParser(text)
		body, err := p.parse()
		if err != nil {
			msg, n := p.diagnose()
			return "parse error", fail(sio, "parse error", fmt.Sprintf("sh: %s:%d: %s", name, line+n-1, msg))
		}
		if status, err = s.runBody(ctx, body, sio); err != nil {
			return status, err
		}
		if readErr != nil {
			return status, nil //nolint:nilerr // the end of the commands
		}
		line += 1 + strings.Count(text, "\n")
	}
	return status, nil
}

// readCommand reads a line, and the lines continuing it while its braces,
// lists, or quotes are open.
func readCommand(r *env.LineReader) (string, error) {
	var text string
	for range maxContinued {
		line, err := r.ReadLine()
		text += strings.TrimRight(line, "\r\n")
		if err != nil {
			return text, err
		}
		if _, perr := parse(text); !errors.Is(perr, errIncomplete) {
			return text, nil
		}
		text += "\n"
	}
	return text, nil
}

func exitCode(status string) int {
	if status == "" {
		return 0
	}
	return 1
}

// runText parses and runs text, from the source named src ("internal" for
// sh -c, "stdin" for a terminal), reporting a parse error as sh does.
func (s *session) runText(ctx context.Context, text, src string, sio stdio) string {
	s.steps = 0
	var body []*stmt
	var msg string
	if src == "internal" {
		body, msg = parseArg(text)
	} else {
		p := newParser(text)
		var err error
		if body, err = p.parse(); err != nil {
			msg, _ = p.diagnose()
		}
	}
	if msg != "" {
		wprintf(sio.err, "sh: %s: parse error: %s\n", src, msg)
		s.status = "parse error"
		return s.status
	}
	status, err := s.runBody(ctx, body, sio)
	var f failure
	switch {
	case errors.Is(err, errExit):
		s.exited = true
	case errors.As(err, &f):
		status = f.status
	default:
	}
	s.setStatus(status)
	return status
}

func (s *session) setStatus(status string) {
	s.status = status
	s.vars[0]["status"] = []string{status}
}

// fail prints msg, as a verbose sh does, and unwinds with status.
func fail(sio stdio, status, msg string) error {
	wprint(sio.err, msg+"\n")
	return failure{status: status}
}

func (s *session) runBody(ctx context.Context, body []*stmt, sio stdio) (string, error) {
	status := ""
	for _, st := range body {
		if err := ctx.Err(); err != nil {
			return "interrupted", err
		}
		var err error
		status, err = s.runPipeline(ctx, st.pipe, sio)
		if err != nil {
			return status, err
		}
		if st.bg {
			s.vars[0]["apid"] = []string{itoa(s.nextPID - 1)}
			status = ""
		}
		s.setStatus(status)
	}
	return status, nil
}

func (s *session) runPipeline(ctx context.Context, pipe []*command, sio stdio) (string, error) {
	if len(pipe) == 1 {
		return s.runCommand(ctx, pipe[0], sio)
	}
	in := sio.in
	statuses := make([]string, len(pipe))
	failed := false
	for i, c := range pipe {
		stage := stdio{in: in, out: sio.out, err: sio.err}
		var buf *capWriter
		if i < len(pipe)-1 {
			buf = &capWriter{max: maxCapture}
			stage.out = buf
		}
		st, err := s.runCommand(ctx, c, stage)
		var f failure
		switch {
		case errors.Is(err, errExit):
			s.exited = false
		case errors.As(err, &f):
			if f.status == "killed" || f.status == "stack overflow" {
				return f.status, err
			}
			st = f.status
		case err != nil:
			return st, err
		default:
		}
		statuses[i] = st
		if st != "" {
			failed = true
		}
		if buf != nil {
			in = bytes.NewReader(buf.Bytes())
		}
	}
	if failed {
		return strings.Join(statuses, "|"), nil
	}
	return "", nil
}

// capWriter keeps the first max bytes written to it and discards the rest.
type capWriter struct {
	bytes.Buffer

	max int
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - w.Len(); room > 0 {
		w.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (s *session) runCommand(ctx context.Context, c *command, sio stdio) (string, error) {
	s.steps++
	if s.steps > maxSteps {
		return "", failure{status: "killed"}
	}
	if c.assign != nil {
		return "", s.assign(ctx, c.assign, sio)
	}
	args, err := s.glom(ctx, c.words, sio)
	if err != nil {
		return "", err
	}
	sio, files, err := s.redirect(ctx, c.redirs, sio)
	if err != nil {
		return "", err
	}
	status := ""
	if len(args) > 0 {
		status, err = s.dispatch(ctx, args, sio)
	}
	for _, f := range files {
		f.flush(s)
	}
	return status, err
}

func (s *session) assign(ctx context.Context, a *assignment, sio stdio) error {
	names, err := s.eval(ctx, a.name, sio)
	if err != nil {
		return err
	}
	if len(names) == 1 {
		names[0] = strings.ReplaceAll(names[0], string(globMark), "")
	}
	if len(names) != 1 || names[0] == "" {
		return fail(sio, "bad assign", "sh: bad variable name")
	}
	var val []string
	if a.next != nil {
		if err := s.assign(ctx, a.next, sio); err != nil {
			return err
		}
		if next, err := s.eval(ctx, a.next.name, sio); err == nil && len(next) == 1 {
			val = s.get(next[0])
		}
	} else if val, err = s.glom(ctx, a.value, sio); err != nil {
		return err
	}
	if a.local {
		s.setLocal(names[0], val)
	} else {
		s.set(names[0], val)
	}
	return nil
}

func (s *session) get(name string) []string {
	for _, scope := range slices.Backward(s.vars) {
		if v, ok := scope[name]; ok {
			return v
		}
	}
	return nil
}

// set assigns name in the innermost scope that defines it, else globally.
func (s *session) set(name string, val []string) {
	if len(val) > maxListLen {
		val = val[:maxListLen]
	}
	for i := len(s.vars) - 1; i > 0; i-- {
		if _, ok := s.vars[i][name]; ok {
			s.vars[i][name] = val
			return
		}
	}
	if val == nil {
		delete(s.vars[0], name)
		return
	}
	s.vars[0][name] = val
}

func (s *session) setLocal(name string, val []string) {
	if len(val) > maxListLen {
		val = val[:maxListLen]
	}
	s.vars[len(s.vars)-1][name] = val
}

func (s *session) push(vars map[string][]string) error {
	if s.depth >= maxDepth {
		return failure{status: "stack overflow"}
	}
	s.depth++
	s.vars = append(s.vars, vars)
	return nil
}

func (s *session) pop() {
	s.depth--
	s.vars = s.vars[:len(s.vars)-1]
}

// glom evaluates words to an argument list and expands its patterns.
func (s *session) glom(ctx context.Context, words []*word, sio stdio) ([]string, error) {
	var out []string
	for _, w := range words {
		vals, err := s.eval(ctx, w, sio)
		if err != nil {
			return nil, err
		}
		for _, v := range vals {
			if strings.ContainsRune(v, globMark) {
				out = append(out, s.glob(v)...)
			} else {
				out = append(out, v)
			}
		}
		if len(out) > maxListLen {
			return out[:maxListLen], nil
		}
	}
	return out, nil
}

func (s *session) eval(ctx context.Context, w *word, sio stdio) ([]string, error) {
	switch w.kind {
	case wLit:
		return []string{w.lit}, nil
	case wBlock:
		return []string{blockText(w.body)}, nil
	case wList:
		return s.glomNoExpand(ctx, w.kids, sio)
	case wConcat:
		return s.concat(ctx, w, sio)
	default:
		return s.evalOp(ctx, w, sio)
	}
}

func (s *session) glomNoExpand(ctx context.Context, words []*word, sio stdio) ([]string, error) {
	var out []string
	for _, k := range words {
		vals, err := s.eval(ctx, k, sio)
		if err != nil {
			return nil, err
		}
		out = append(out, vals...)
	}
	return out, nil
}

func (s *session) concat(ctx context.Context, w *word, sio stdio) ([]string, error) {
	l, err := s.eval(ctx, w.kids[0], sio)
	if err != nil {
		return nil, err
	}
	r, err := s.eval(ctx, w.kids[1], sio)
	if err != nil {
		return nil, err
	}
	switch {
	case len(l) == 0 || len(r) == 0:
		return nil, fail(sio, "bad concatenation", "sh: null list in concatenation")
	case len(l) == 1:
		out := make([]string, len(r))
		for i, x := range r {
			out[i] = l[0] + x
		}
		return out, nil
	case len(r) == 1:
		out := make([]string, len(l))
		for i, x := range l {
			out[i] = x + r[0]
		}
		return out, nil
	case len(l) == len(r):
		out := make([]string, len(l))
		for i := range l {
			out[i] = l[i] + r[i]
		}
		return out, nil
	default:
		return nil, fail(sio, "bad concatenation", "sh: lists of differing sizes can't be concatenated")
	}
}

func (s *session) evalOp(ctx context.Context, w *word, sio stdio) ([]string, error) {
	operand := w.kids[0]
	switch w.op {
	case opSubst, opSubst1:
		args, err := s.glom(ctx, []*word{operand}, sio)
		if err != nil {
			return nil, err
		}
		var buf capWriter
		buf.max = maxCapture
		if len(args) > 0 {
			if _, err := s.dispatch(ctx, args, stdio{in: sio.in, out: &buf, err: sio.err}); err != nil {
				return nil, err
			}
		}
		if w.op == opSubst1 {
			return []string{buf.String()}, nil
		}
		ifs := " \t\n\r"
		if v := s.get("ifs"); len(v) > 0 {
			ifs = strings.Join(v, "")
		}
		return strings.FieldsFunc(buf.String(), func(r rune) bool { return strings.ContainsRune(ifs, r) }), nil
	default:
	}
	if w.op == opVar && operand.kind == wBlock {
		return s.substBuiltin(ctx, operand, sio)
	}
	names, err := s.eval(ctx, operand, sio)
	if err != nil {
		return nil, err
	}
	var val []string
	for _, n := range names {
		n = strings.ReplaceAll(n, string(globMark), "")
		if n == "" {
			return nil, fail(sio, "bad $ arg", "sh: bad variable name")
		}
		val = append(val, s.get(n)...)
	}
	switch w.op {
	case opCount:
		return []string{itoa(len(val))}, nil
	case opJoin:
		return []string{strings.Join(val, " ")}, nil
	default:
		return val, nil
	}
}

// glob expands a pattern marked by the lexer against the namespace,
// leaving it as written, without its marks, if nothing matches.
func (s *session) glob(pat string) []string {
	literal := strings.ReplaceAll(pat, string(globMark), "")
	abs := strings.HasPrefix(literal, "/")
	paths := []string{""}
	if abs {
		paths = []string{"/"}
	}
	for elem := range strings.SplitSeq(strings.Trim(pat, "/"), "/") {
		var next []string
		if !strings.ContainsRune(elem, globMark) {
			name := strings.ReplaceAll(elem, string(globMark), "")
			for _, p := range paths {
				if q := path.Join(p, name); s.exists(q) {
					next = append(next, q)
				}
			}
		} else {
			m := matcher(elem)
			for _, p := range paths {
				names, err := s.fsys.ReadDir(s.abs(cmp.Or(p, ".")))
				if err != nil {
					continue
				}
				for _, n := range names {
					if ok, err := path.Match(m, n); err == nil && ok {
						next = append(next, path.Join(p, n))
					}
				}
			}
		}
		if paths = next; len(paths) == 0 || len(paths) > maxListLen {
			return []string{literal}
		}
	}
	slices.Sort(paths)
	return paths
}

// matcher turns a marked word into a path.Match pattern in which only the
// marked characters are special.
func matcher(elem string) string {
	var b strings.Builder
	marked := false
	for _, r := range elem {
		switch {
		case r == globMark:
			marked = true
			continue
		case !marked && strings.ContainsRune(`*?[\`, r):
			b.WriteByte('\\')
		default:
		}
		marked = false
		b.WriteRune(r)
	}
	return b.String()
}

func (s *session) abs(p string) string {
	if strings.HasPrefix(p, "/") {
		return path.Clean(p)
	}
	return path.Join(s.cwd, p)
}

func (s *session) exists(p string) bool {
	_, err := s.fsys.Stat(s.abs(p))
	return err == nil
}

// ioErr words a namespace error on name as emu does: a failed walk names,
// quoted, the path as far as its first missing element.
func (s *session) ioErr(name string, err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, vfs.ErrNotDir):
		for i := 1; i <= len(name); i++ {
			if i < len(name) && name[i] != '/' {
				continue
			}
			prefix := name[:i]
			n, serr := s.fsys.Stat(s.abs(prefix))
			if serr != nil {
				return qquote(prefix) + " file does not exist"
			}
			if !n.Mode.IsDir() && i < len(name) {
				return qquote(prefix) + " not a directory"
			}
		}
		return qquote(name) + " file does not exist"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, vfs.ErrIsDir):
		return "file is a directory"
	case errors.Is(err, fs.ErrExist):
		return "file already exists"
	case errors.Is(err, vfs.ErrNotEmpty):
		return "directory not empty"
	case errors.Is(err, vfs.ErrNoSpace):
		return "file system full"
	default:
		return err.Error()
	}
}

// qquote quotes s as emu's %#q does: always.
func qquote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// outFile is a file a redirection writes, stored once its command is done.
type outFile struct {
	path   string
	buf    capWriter
	append bool
}

func (f *outFile) flush(s *session) {
	if f.buf.Len() == 0 {
		return
	}
	_ = s.fsys.WriteFile(f.path, f.buf.Bytes(), 0o664, true) //nolint:errcheck // checked when the redirection opened it
}

func (s *session) redirect(ctx context.Context, redirs []redirect, sio stdio) (stdio, []*outFile, error) {
	var files []*outFile
	for _, r := range redirs {
		if r.target == nil { // >[a=b]
			src := map[int]io.Writer{1: sio.out, 2: sio.err}[r.dup]
			switch {
			case r.dup < 0:
				src = io.Discard
			case src == nil:
				return sio, nil, fail(sio, "bad redir", "sh: cannot dup: bad fd number")
			default:
			}
			switch r.fd {
			case 1:
				sio.out = src
			case 2:
				sio.err = src
			default:
			}
			continue
		}
		names, err := s.eval(ctx, r.target, sio)
		if err != nil {
			return sio, nil, err
		}
		if len(names) != 1 {
			return sio, nil, fail(sio, "bad redir", "sh: single redirection operand required")
		}
		name := strings.ReplaceAll(names[0], string(globMark), "")
		p := s.abs(name)
		if r.mode == "<" || r.mode == "<>" {
			data, err := s.readFile(p)
			if err != nil {
				return sio, nil, fail(sio, "bad redir", "sh: cannot open "+name+": "+s.ioErr(name, err))
			}
			if r.fd == 0 {
				sio.in = bytes.NewReader(data)
			}
			continue
		}
		var w io.Writer
		switch p {
		case "/dev/null":
			w = io.Discard
		case "/dev/cons":
			w = sio.out
		default:
			if err := s.fsys.WriteFile(p, nil, 0o664, r.mode == ">>"); err != nil {
				return sio, nil, fail(sio, "bad redir", "sh: cannot open "+name+": "+s.ioErr(name, err))
			}
			f := &outFile{path: p, append: r.mode == ">>"}
			f.buf.max = vfs.MaxBytes
			files = append(files, f)
			w = &f.buf
		}
		switch r.fd {
		case 1:
			sio.out = w
		case 2:
			sio.err = w
		default:
		}
	}
	return sio, files, nil
}

// readFile reads p, giving the namespace's synthesized files their
// current contents.
func (s *session) readFile(p string) ([]byte, error) {
	if data, ok := s.dynamic(p); ok {
		return data, nil
	}
	return s.fsys.ReadFile(p)
}

func (s *session) dispatch(ctx context.Context, args []string, sio stdio) (string, error) {
	name := args[0]
	if strings.HasPrefix(name, "{") {
		return s.runBlock(ctx, name, args[1:], sio)
	}
	if body, ok := s.fns[name]; ok && s.std {
		return s.runBlock(ctx, body, args[1:], sio)
	}
	if b := s.builtin(name); b != nil {
		return b(ctx, s, args, sio)
	}
	return s.runExternal(ctx, args, sio), nil
}

// runBlock runs the block text with $* set to args, in a new scope.
func (s *session) runBlock(ctx context.Context, text string, args []string, sio stdio) (string, error) {
	body, ok := s.blocks[text]
	if !ok {
		var err error
		if body, err = parse(strings.TrimSuffix(strings.TrimPrefix(text, "{"), "}")); err != nil {
			return "", fail(sio, "parse error", "sh: internal: parse error: syntax error")
		}
		if len(s.blocks) >= maxBlockCache {
			clear(s.blocks)
		}
		s.blocks[text] = body
	}
	if err := s.push(map[string][]string{"0": {text}, "*": args}); err != nil {
		return "", err
	}
	defer s.pop()
	return s.runBody(ctx, body, sio)
}

// runExternal runs a Dis module or shell script, looked up as sh does: an
// absolute name directly, any other along $path, or /dis then ".".
func (s *session) runExternal(ctx context.Context, args []string, sio stdio) string {
	name := args[0]
	dirs := []string{"/dis", "."}
	switch {
	case strings.HasPrefix(name, "/") || strings.HasPrefix(name, "#") ||
		strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../"):
		dirs = []string{""}
	case len(s.get("path")) > 0:
		dirs = s.get("path")
	default:
	}
	isDis := strings.HasSuffix(name, ".dis")
	lastErr := ""
	for _, dir := range dirs {
		p := name
		if dir != "" {
			p = dir + "/" + name
		}
		dis := p
		if !isDis {
			dis += ".dis"
		}
		if n, err := s.fsys.Stat(s.abs(dis)); err == nil && !n.Mode.IsDir() {
			s.nextPID++
			s.env.ExecDelay(ctx, dis)
			return s.runModule(ctx, s.abs(dis), args, sio)
		}
		lastErr = s.ioErr(dis, fs.ErrNotExist)
		if isDis {
			continue
		}
		n, err := s.fsys.Stat(s.abs(p))
		switch {
		case err != nil:
			lastErr = s.ioErr(p, err)
		case !n.Mode.IsDir() && n.Mode&0o111 != 0:
			s.nextPID++
			if s.abs(p) == "/dis/man" { // a script over man's formatter, which is built in
				return cmdMan(ctx, s, args, sio)
			}
			return s.runScript(ctx, p, args[1:], sio)
		default:
		}
	}
	wprintf(sio.err, "sh: %s: %s\n", name, lastErr)
	return lastErr
}

// runScript runs an executable file, whose first line must name its
// interpreter after #!.
func (s *session) runScript(ctx context.Context, p string, args []string, sio stdio) string {
	data, err := s.readFile(s.abs(p))
	if err != nil {
		wprintf(sio.err, "sh: %s: %s\n", p, s.ioErr(p, err))
		return "bad header"
	}
	line, _, found := strings.Cut(string(data[:min(len(data), 1024)]), "\n")
	if !found || len(line) < 3 || !strings.HasPrefix(line, "#!") {
		wprintf(sio.err, "sh: bad script header on %s\n", p)
		return "bad header"
	}
	interp := strings.Fields(line[2:])
	if len(interp) == 0 {
		wprintf(sio.err, "sh: bad script header on %s\n", p)
		return "bad header"
	}
	status, _ := s.dispatch(ctx, append(append(interp, p), args...), sio) //nolint:errcheck // a script's failures end with it
	return status
}

// runFile runs the shell script at p in a new scope, as sh file does.
func (s *session) runFile(ctx context.Context, p string, args []string, sio stdio) (string, error) {
	data, err := s.readFile(s.abs(p))
	if err != nil {
		return "", fail(sio, "bad script path", "sh: cannot open "+p+": "+s.ioErr(p, err))
	}
	if err := s.push(map[string][]string{"0": {p}, "*": args}); err != nil {
		return "", err
	}
	defer s.pop()
	return s.runSource(ctx, bytes.NewReader(data), p, sio)
}

type builtinFunc func(ctx context.Context, s *session, args []string, sio stdio) (string, error)

var coreBuiltins map[string]builtinFunc

var stdBuiltins map[string]builtinFunc

// match reports whether s matches the sh pattern pat; a malformed pattern
// matches nothing.
func match(pat, s string) bool {
	ok, err := path.Match(strings.ReplaceAll(pat, string(globMark), ""), s)
	return err == nil && ok
}

//nolint:gochecknoinits // the tables name builtins that run commands, which consult the tables
func init() {
	coreBuiltins = map[string]builtinFunc{
		"load": biLoad, "unload": biUnload, "loaded": biLoaded, "builtin": biBuiltin, "syncenv": biNop,
		"whatis": biWhatis, "run": biRun, "exit": biExit, "@": biSubshell,
	}
	stdBuiltins = map[string]builtinFunc{
		"if": biIf, "while": biWhile, "~": biMatch, "!": biNot, "apply": biApply, "for": biFor,
		"status": biStatus, "pctl": biNop, "fn": biFn, "subfn": biFn, "and": biAnd, "or": biOr,
		"raise": biRaise, "rescue": biRescue, "flag": biNop, "getlines": biGetlines, "no": biNo,
	}
}

func (s *session) builtin(name string) builtinFunc {
	if b, ok := coreBuiltins[name]; ok {
		return b
	}
	if s.std {
		return stdBuiltins[name]
	}
	return nil
}

func usage(sio stdio, u string) error { return fail(sio, "usage", "sh: usage: "+u) }

func biNop(context.Context, *session, []string, stdio) (string, error) { return "", nil }

// shModules are the builtin modules in /dis/sh that load accepts.
var shModules = []string{
	"alphabet", "arg", "csv", "echo", "expr", "file2chan", "mk", "mload", "mpexpr",
	"regex", "sexprs", "sh", "shmk", "std", "string", "test", "tk",
}

func biLoad(_ context.Context, s *session, args []string, sio stdio) (string, error) {
	if len(args) < 2 {
		return "", usage(sio, "load path...")
	}
	for _, name := range args[1:] {
		p := name
		if !strings.Contains(p, "/") {
			p = "/dis/sh/" + p
		}
		if !strings.HasSuffix(p, ".dis") {
			p += ".dis"
		}
		mod := strings.TrimSuffix(path.Base(p), ".dis")
		if _, err := s.fsys.Stat(s.abs(p)); err != nil || !slices.Contains(shModules, mod) {
			msg := "load: cannot load " + p + ": "
			if err != nil {
				msg += s.ioErr(p, err)
			} else {
				msg += "module not loaded" // a Dis file that is no shell builtin module
			}
			return "", fail(sio, "bad module", "sh: "+msg)
		}
		if !slices.Contains(s.loaded, name) {
			s.loaded = append(s.loaded, name)
		}
		if mod == "std" {
			s.std = true
		}
	}
	return "", nil
}

func biUnload(_ context.Context, s *session, args []string, sio stdio) (string, error) {
	if len(args) < 2 {
		return "", usage(sio, "unload path...")
	}
	for _, name := range args[1:] {
		s.loaded = slices.DeleteFunc(s.loaded, func(l string) bool { return l == name })
		if strings.TrimSuffix(path.Base(name), ".dis") == "std" {
			s.std = false
		}
	}
	return "", nil
}

func biLoaded(_ context.Context, s *session, _ []string, sio stdio) (string, error) {
	var names []string
	for n := range coreBuiltins {
		names = append(names, n+"\tbuiltin")
	}
	if s.std {
		for n := range stdBuiltins {
			names = append(names, n+"\tstd")
		}
	}
	slices.Sort(names)
	wprint(sio.out, strings.Join(names, "\n")+"\n")
	return "", nil
}

func biBuiltin(ctx context.Context, s *session, args []string, sio stdio) (string, error) {
	if len(args) < 2 {
		return "", usage(sio, "builtin command [args ...]")
	}
	if b := s.builtin(args[1]); b != nil {
		return b(ctx, s, args[1:], sio)
	}
	return "", fail(sio, "builtin not found", "sh: builtin "+args[1]+" not found")
}

func biWhatis(_ context.Context, s *session, args []string, sio stdio) (string, error) {
	if len(args) < 2 {
		return "", usage(sio, "whatis name ...")
	}
	status := ""
	for _, name := range args[1:] {
		switch {
		case s.get(name) != nil:
			v := s.get(name)
			q := make([]string, len(v))
			for i, x := range v {
				q[i] = quote(x)
			}
			if len(q) == 1 {
				wprintf(sio.out, "%s=%s\n", quote(name), q[0])
			} else {
				wprintf(sio.out, "%s=(%s)\n", quote(name), strings.Join(q, " "))
			}
		case s.fns[name] != "" && s.std:
			wprintf(sio.out, "fn %s %s\n", quote(name), s.fns[name])
		case s.builtin(name) != nil:
			wprintf(sio.out, "builtin %s\n", name)
		default:
			if p := "/dis/" + name + ".dis"; s.exists(p) {
				wprintf(sio.out, "%s\n", p)
				continue
			}
			wprintf(sio.err, "%s: not found\n", name)
			status = "not found"
		}
	}
	return status, nil
}

func biRun(ctx context.Context, s *session, args []string, sio stdio) (string, error) {
	if len(args) < 2 {
		return "", usage(sio, "run path")
	}
	return s.runFile(ctx, args[1], args[2:], sio)
}

func biExit(_ context.Context, s *session, _ []string, _ stdio) (string, error) {
	s.exited = true
	return s.status, errExit
}

// biSubshell runs a command in a copy of the shell's variables and dot.
func biSubshell(ctx context.Context, s *session, args []string, sio stdio) (string, error) {
	if len(args) < 2 {
		return "", nil
	}
	saved, cwd := s.vars, s.cwd
	s.vars = make([]map[string][]string, len(saved))
	for i, m := range saved {
		s.vars[i] = maps.Clone(m)
	}
	defer func() { s.vars, s.cwd = saved, cwd }()
	status, err := s.dispatch(ctx, args[1:], sio)
	if errors.Is(err, errExit) {
		s.exited = false
		err = nil
	}
	return status, err
}

func isBlock(a string) bool { return strings.HasPrefix(a, "{") }

func biIf(ctx context.Context, s *session, args []string, sio stdio) (string, error) {
	const u = "if {cond} {action} [{cond} {action}]... [{elseaction}]"
	args = args[1:]
	if len(args) < 2 || !slices.ContainsFunc(args, isBlock) {
		return "", usage(sio, u)
	}
	for _, a := range args {
		if !isBlock(a) {
			return "", usage(sio, u)
		}
	}
	for len(args) >= 2 {
		status, err := s.runBlock(ctx, args[0], nil, sio)
		if err != nil {
			return status, err
		}
		if status == "" {
			return s.runBlock(ctx, args[1], nil, sio)
		}
		args = args[2:]
	}
	if len(args) == 1 {
		return s.runBlock(ctx, args[0], nil, sio)
	}
	return "", nil
}

func biWhile(ctx context.Context, s *session, args []string, sio stdio) (string, error) {
	if len(args) != 3 || !isBlock(args[1]) || !isBlock(args[2]) {
		return "", usage(sio, "while {condition} {cmd}")
	}
	status := ""
	for range maxLoop {
		if cond, err := s.runBlock(ctx, args[1], nil, sio); err != nil || cond != "" {
			return status, err
		}
		var err error
		if status, err = s.runBlock(ctx, args[2], nil, sio); err != nil {
			return status, err
		}
	}
	return status, failure{status: "killed"} // an endless loop ends the line
}

func biFor(ctx context.Context, s *session, args []string, sio stdio) (string, error) {
	const u = "for var in [item...] {cmd}"
	if len(args) < 4 || args[2] != "in" || !isBlock(args[len(args)-1]) {
		return "", usage(sio, u)
	}
	if args[1] == "" {
		return "", fail(sio, "bad assign", "for: bad variable name")
	}
	cmd := args[len(args)-1]
	status := ""
	for _, item := range args[3 : len(args)-1] {
		s.setLocal(args[1], []string{item})
		var err error
		if status, err = s.runBlock(ctx, cmd, s.get("*"), sio); err != nil {
			return status, err
		}
		s.setStatus(status)
	}
	return status, nil
}

func biMatch(_ context.Context, _ *session, args []string, sio stdio) (string, error) {
	if len(args) < 2 {
		return "", usage(sio, "~ word [pattern...]")
	}
	for _, pat := range args[2:] {
		if match(pat, args[1]) {
			return "", nil
		}
	}
	return "no match", nil
}

func biNot(ctx context.Context, s *session, args []string, sio stdio) (string, error) {
	if len(args) < 2 {
		return "false", nil
	}
	status, err := s.dispatch(ctx, args[1:], sio)
	if err != nil {
		return status, err
	}
	if status == "" {
		return "false", nil
	}
	return "", nil
}

func biApply(ctx context.Context, s *session, args []string, sio stdio) (string, error) {
	if len(args) < 2 || !isBlock(args[1]) {
		return "", usage(sio, "apply {cmd} [val...]")
	}
	status := ""
	for _, a := range args[2:] {
		var err error
		if status, err = s.runBlock(ctx, args[1], []string{a}, sio); err != nil {
			return status, err
		}
	}
	return status, nil
}

func biStatus(_ context.Context, _ *session, args []string, _ stdio) (string, error) {
	return strings.Join(args[1:], " "), nil
}

func biFn(_ context.Context, s *session, args []string, sio stdio) (string, error) {
	title := args[0]
	args = args[1:]
	if len(args) == 0 {
		return "", usage(sio, title+" [name...] [{body}]")
	}
	body := ""
	if isBlock(args[len(args)-1]) {
		body, args = args[len(args)-1], args[:len(args)-1]
	}
	for _, name := range args {
		if body == "" {
			delete(s.fns, name)
		} else if len(s.fns) < maxBlockCache {
			s.fns[name] = body
		}
	}
	return "", nil
}

func biAnd(ctx context.Context, s *session, args []string, sio stdio) (string, error) {
	for _, a := range args[1:] {
		if !isBlock(a) {
			return "", usage(sio, "and [{cmd} ...]")
		}
		if status, err := s.runBlock(ctx, a, nil, sio); err != nil || status != "" {
			return status, err
		}
	}
	return "", nil
}

func biOr(ctx context.Context, s *session, args []string, sio stdio) (string, error) {
	status := ""
	for _, a := range args[1:] {
		if !isBlock(a) {
			return "", usage(sio, "or [{cmd} ...]")
		}
		var err error
		if status, err = s.runBlock(ctx, a, nil, sio); err != nil || status == "" {
			return status, err
		}
	}
	return status, nil
}

func biRaise(_ context.Context, s *session, args []string, sio stdio) (string, error) {
	name := s.status
	if len(args) > 1 {
		name = args[1]
	}
	if name == "" {
		return "", fail(sio, "bad raise context", "raise: no exception found")
	}
	return "", failure{status: name}
}

func biRescue(ctx context.Context, s *session, args []string, sio stdio) (string, error) {
	if len(args) != 4 || !isBlock(args[2]) || !isBlock(args[3]) {
		return "", usage(sio, "rescue pattern {rescuecmd} {cmd}")
	}
	status, err := s.runBlock(ctx, args[3], nil, sio)
	if f, ok := errors.AsType[failure](err); ok {
		if match(args[1], f.status) {
			return s.runBlock(ctx, args[2], nil, sio)
		}
	}
	return status, err
}

func biGetlines(ctx context.Context, s *session, args []string, sio stdio) (string, error) {
	if len(args) < 2 || !isBlock(args[len(args)-1]) {
		return "", usage(sio, "getlines [separators] {cmd}")
	}
	status := ""
	sc := bufio.NewScanner(sio.in)
	for n := 0; sc.Scan() && n < maxLoop; n++ {
		s.setLocal("line", []string{sc.Text() + "\n"})
		var err error
		if status, err = s.runBlock(ctx, args[len(args)-1], nil, sio); err != nil {
			return status, err
		}
	}
	return status, nil
}

func biNo(_ context.Context, _ *session, args []string, _ stdio) (string, error) {
	if len(args) > 1 {
		return "no", nil
	}
	return "", nil
}

// substBuiltin evaluates ${name arg...}.
func (s *session) substBuiltin(ctx context.Context, block *word, sio stdio) ([]string, error) {
	if len(block.body) != 1 || len(block.body[0].pipe) != 1 || block.body[0].bg || block.body[0].pipe[0].assign != nil {
		return nil, fail(sio, "bad $ arg", "sh: invalid argument to ${} operator")
	}
	c := block.body[0].pipe[0]
	if len(c.redirs) > 0 {
		return nil, fail(sio, "bad $ arg", "sh: redirection not allowed in substitution")
	}
	args, err := s.glom(ctx, c.words, sio)
	if err != nil {
		return nil, err
	}
	if len(args) == 0 || isBlock(args[0]) {
		return nil, fail(sio, "bad $ arg", "sh: bad builtin name")
	}
	name, rest := args[0], args[1:]
	switch name {
	case "quote":
		q := make([]string, len(rest))
		for i, a := range rest {
			q[i] = quote(a)
		}
		return []string{strings.Join(q, " ")}, nil
	case "bquote":
		return []string{strings.Join(rest, " ")}, nil
	case "unquote":
		if len(rest) != 1 {
			return nil, usage(sio, "unquote arg")
		}
		return unquote(rest[0]), nil
	case "loaded":
		return slices.Clone(s.loaded), nil
	default:
	}
	if s.std {
		if v, ok := s.stdSubst(name, rest); ok {
			return v, nil
		}
	}
	return nil, fail(sio, "builtin not found", "sh: builtin "+name+" not found")
}

func (s *session) stdSubst(name string, args []string) ([]string, bool) {
	switch name {
	case "hd":
		if len(args) == 0 {
			return nil, true
		}
		return args[:1], true
	case "tl":
		if len(args) == 0 {
			return nil, true
		}
		return args[1:], true
	case "index":
		if len(args) > 0 {
			if n, err := strconv.Atoi(args[0]); err == nil && n >= 1 && n < len(args) {
				return args[n : n+1], true
			}
		}
		return nil, true
	case "split":
		seps := " \t\n"
		if len(args) > 1 {
			seps, args = args[0], args[1:]
		}
		return strings.FieldsFunc(strings.Join(args, " "), func(r rune) bool { return strings.ContainsRune(seps, r) }), true
	case "join":
		if len(args) == 0 {
			return nil, true
		}
		return []string{strings.Join(args[1:], args[0])}, true
	case "pid":
		return []string{itoa(s.pid)}, true
	case "env":
		names := slices.Sorted(maps.Keys(s.vars[0]))
		return names, true
	case "parse":
		if len(args) == 1 {
			if body, err := parse(strings.TrimSuffix(strings.TrimPrefix(args[0], "{"), "}")); err == nil {
				return []string{blockText(body)}, true
			}
		}
		return nil, true
	default:
		return nil, false
	}
}

// unquote splits s into words as sh's lexer reads quoted text.
func unquote(s string) []string {
	var out []string
	var cur strings.Builder
	in, have := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'' && in && i+1 < len(s) && s[i+1] == '\'':
			cur.WriteByte('\'')
			i++
		case c == '\'':
			in, have = !in, true
		case !in && (c == ' ' || c == '\t' || c == '\n'):
			if have || cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteByte(c)
		}
	}
	if have || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
