package multics

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// session is one Multics process: a logged-in Person.Project with a
// working directory, run by the command processor.
type session struct {
	env         *Env
	fsys        *vfs.FS
	tty         *term.Terminal // nil for a single SSH exec command
	out, errw   io.Writer
	login       time.Time
	person      string
	project     string
	home        string // Multics pathname of the home directory
	wdir        string // Multics pathname of the working directory
	channel     string // terminal channel, e.g. a.h017
	termType    string
	termID      string
	searchRules []string
	absQueue    []absRequest
	refs        []string // reference names the process has initiated, in order
	vcpu        float64  // virtual CPU seconds used by the process
	pages       int      // page faults taken by the process
	lineCPU     float64  // CPU used by the current command line
	linePages   int
	depth       int // exec_com nesting
	abort       bool
	unknown     bool         // the line ran a real command the persona does not implement
	fallback    env.Fallback // improvises real commands the persona does not implement
	stdin       io.Reader    // what an SSH exec client sent; nil at a terminal
	readyOff    bool         // ready_off: no ready message after each line
	exited      bool
	brief       bool // login -brief
	noStartUp   bool // login -no_start_up
}

type absRequest struct {
	when  time.Time
	id    string
	path  string
	queue int
}

var defaultSearchRules = []string{
	"initiated_segments", "referencing_dir", "working_dir",
	">system_library_standard", ">system_library_unbundled", ">system_library_1",
	">system_library_tools", ">system_library_auth_maint",
}

func (e *Env) newSession(fsys *vfs.FS, home string) *session {
	person, project := fsys.User, fsys.Group
	if project == "" || project == "root" {
		u, _ := e.LookupPersonaUser(person)
		project = u.Group
	}
	if home == "" || home == "/tmp" || !strings.HasPrefix(home, "/user_dir_dir/") {
		home = homeOf(person, project)
	}
	mx := toMultics(home)
	return &session{
		env: e, fsys: fsys, login: time.Now(),
		person: person, project: project, home: mx, wdir: mx,
		channel: "a.h017", termType: "ASCII", termID: "none",
		searchRules: defaultSearchRules,
	}
}

// RunExec implements env.ShellRunner: one command line, as if typed after
// login, without the listener's ready message.
func (e *Env) RunExec(ctx context.Context, req env.ExecRequest) int {
	s := e.newSession(req.FS, req.Home)
	s.out, s.errw = req.Stdout, req.Stderr
	s.fallback, s.stdin = req.Fallback, req.Stdin
	if req.OnStart != nil {
		req.OnStart(req.Cmd)
	}
	s.execLine(ctx, req.Cmd)
	switch {
	case s.unknown:
		return unknownStatus
	case s.abort:
		return 1
	default:
		return 0
	}
}

// RunInteractive implements env.ShellRunner: the login messages, the
// Person's start_up.ec, and then the listener loop.
func (e *Env) RunInteractive(
	ctx context.Context, fsys *vfs.FS, home string,
	rw io.ReadWriter,
	onStart func(string), onCmd func(string, string, int),
	fallback env.Fallback,
) int {
	s := e.newSession(fsys, home)
	s.fallback = fallback
	s.tty = term.NewTerminal(rw, "")
	s.out, s.errw = s.tty, s.tty
	telnet := false
	if svc, ok := fsys.Meta(env.MetaService); ok && svc == "telnet" {
		telnet = true
	}
	if telnet {
		// The answering service greeted the channel and took the login.
		if so, ok := e.takeSignOn(s.person); ok {
			s.apply(so)
		}
	} else {
		wprintf(s.out, "%s\n", e.greeting(time.Now(), s.channel))
	}
	s.loginMessages()
	s.startUp(ctx)
	if !s.readyOff {
		s.ready()
	}
	for !s.exited && ctx.Err() == nil {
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
		s.out, s.errw = io.MultiWriter(&capture, s.tty), io.MultiWriter(&capture, s.tty)
		s.execLine(ctx, line)
		code := 0
		switch {
		case s.unknown:
			code = unknownStatus
		case s.abort:
			code = 1
		default:
		}
		if !s.exited && !s.readyOff {
			s.ready()
		}
		if onCmd != nil {
			onCmd(line, capture.String(), code)
		}
	}
	return 0
}

// apply takes over what the login request asked for, including a password
// changed with -change_password.
func (s *session) apply(so signOn) {
	s.channel, s.termType, s.termID = so.channel, so.termType, so.termID
	s.brief, s.noStartUp = so.brief, so.noStartUp
	if so.newPassword != "" {
		s.fsys.NotifyPasswordChange(s.person, so.newPassword)
	}
}

// startUp runs the Person's start_up.ec, or failing that the system one,
// as the process overseer does unless login -no_start_up was given.
func (s *session) startUp(ctx context.Context) {
	if s.noStartUp {
		return
	}
	startUp := joinPath(s.home, "start_up.ec")
	if n, err := s.fsys.Stat(toVFS(startUp)); err != nil || n.Mode.IsDir() {
		startUp = ">system_control_1>start_up.ec"
	}
	s.execCom(ctx, startUp, nil)
}

// loginMessages prints what the answering service says once the password
// is accepted (lg_ctl_ and load_ctl_ messages from as_error_table_).
func (s *session) loginMessages() {
	now := time.Now()
	wprintf(s.out, "\nYou are protected from preemption until %s.\n",
		now.Add(5*time.Minute).In(s.env.zone).Format("15:04"))
	key := "multics:last_login:" + s.person
	if !s.brief {
		wprintf(s.out, "%s.%s logged in %s from %s terminal \"%s\".\n",
			s.person, s.project, s.env.dateTime(now), s.termType, s.termID)
		// The previous login is kept as "RFC 3339 time|type|id".
		if prev, ok := s.fsys.Meta(key); ok {
			f := strings.SplitN(prev, "|", 3)
			if t, err := time.Parse(time.RFC3339, f[0]); err == nil && len(f) == 3 {
				wprintf(s.out, "Last login %s from %s terminal \"%s\".\n", s.env.dateTime(t), f[1], f[2])
			}
		} else if t, ok := seededLastLogin(s.person, now); ok {
			wprintf(s.out, "Last login %s from ASCII terminal \"none\".\n", s.env.dateTime(t))
		}
	}
	s.fsys.SetMeta(key, now.UTC().Format(time.RFC3339)+"|"+s.termType+"|"+s.termID)
	wprint(s.out, "\n")
}

// ready prints the standard ready message: the time, the virtual CPU
// seconds and the page faults used since the last one.
func (s *session) ready() {
	if s.lineCPU == 0 {
		s.charge(0.004, 0.02, 0, 3)
	}
	wprintf(s.out, "r %s %.3f %d\n\n", time.Now().In(s.env.zone).Format("15:04"), s.lineCPU, s.linePages)
	s.lineCPU, s.linePages = 0, 0
}

// charge accounts CPU time and page faults to the current command line.
func (s *session) charge(lo, hi float64, plo, phi int) {
	c := lo + rand.Float64()*(hi-lo)        //nolint:gosec // cosmetic metering
	p := plo + rand.IntN(max(1, phi-plo+1)) //nolint:gosec // cosmetic metering
	s.lineCPU += c
	s.vcpu += c
	s.linePages += p
	s.pages += p
}

// comErr prints a diagnostic in com_err_ format: "caller: message text".
func (s *session) comErr(caller, msg, text string) {
	switch {
	case msg == "":
		wprintf(s.errw, "%s: %s\n", caller, text)
	case text == "":
		wprintf(s.errw, "%s: %s\n", caller, msg)
	default:
		wprintf(s.errw, "%s: %s %s\n", caller, msg, text)
	}
}

// errReported marks a failure whose diagnostic has already been printed.
const errReported = "\x00"

// execLine runs one command line through the command processor.
func (s *session) execLine(ctx context.Context, line string) {
	s.abort, s.unknown = false, false
	if msg := balance(line); msg != "" {
		s.comErr("command_processor_", msg, "")
		s.abort = true
		return
	}
	for _, cmd := range splitCommands(line) {
		if s.abort || s.exited || ctx.Err() != nil {
			return
		}
		s.execCommand(ctx, cmd)
	}
}

// execCommand expands and runs one command of a line.
func (s *session) execCommand(ctx context.Context, text string) {
	invocations, msg := s.expand(text)
	if msg != "" {
		if msg != errReported {
			s.comErr("command_processor_", msg, "")
		}
		s.abort = true
		return
	}
	for _, words := range invocations {
		if len(words) == 0 || s.abort || s.exited {
			continue
		}
		s.env.ExecDelay(ctx, words[0])
		s.run(ctx, words[0], words[1:])
	}
}

// run invokes a command by name.
func (s *session) run(ctx context.Context, name string, args []string) {
	c, af := command(name), activeFunction(name)
	if (c != nil || af != nil) && !slices.Contains(s.refs, name) {
		s.refs = append(s.refs, name)
	}
	if c != nil {
		c(s, ctx, args)
		return
	}
	if af != nil {
		// Active functions that are also commands print their value.
		if v, msg := s.callAF(name, args); msg == "" {
			wprintf(s.out, "%s\n", v)
		} else if msg != errReported {
			s.comErr(name, msg, "")
		}
		return
	}
	if realCommands[name] && s.fallback != nil {
		s.improvise(ctx, name, args)
		return
	}
	s.findCommand(name)
}

// improvise hands a real MR12.8 command the persona does not implement to
// the host, as the program in its bound segment, or in the standard library
// when the persona has no bound segment for it.
func (s *session) improvise(ctx context.Context, name string, args []string) {
	mx, ok := boundPath(name)
	if !ok {
		mx = ">system_library_standard>" + name
	}
	file := toVFS(mx)
	stdin := s.stdin
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	s.charge(0.02, 0.1, 4, 12)
	if s.fallback(ctx, file, append([]string{name}, args...), stdin, s.out, s.errw) != 0 {
		s.abort = true
	}
}

// findCommand reproduces find_command_ for a name that is not a built-in
// command: the segment is looked for by pathname, or in the working
// directory and the libraries of the search rules, and the dynamic linker
// fails on anything that is not a Multics object segment.
func (s *session) findCommand(name string) {
	seg := name
	if i := strings.IndexByte(seg, '$'); i >= 0 {
		seg = seg[:i]
	}
	if seg == "" {
		s.comErr("command_processor_", "", "Blank command name.")
		s.abort = true
		return
	}
	var candidates []string
	if strings.ContainsAny(seg, "<>") {
		p, msg := absolutePath(s.wdir, seg)
		if msg != "" {
			s.comErr("command_processor_", msg, "")
			s.abort = true
			return
		}
		candidates = []string{p}
	} else {
		for _, r := range s.searchRules {
			switch {
			case r == "working_dir":
				candidates = append(candidates, joinPath(s.wdir, seg))
			case strings.HasPrefix(r, ">"):
				candidates = append(candidates, joinPath(r, seg))
			default:
			}
		}
	}
	for _, mx := range candidates {
		n, err := s.fsys.Stat(toVFS(mx))
		if err != nil || n.Mode.IsDir() {
			continue
		}
		_, entry := splitPath(mx)
		s.charge(0.01, 0.05, 2, 9)
		if n.Origin == "pl1" {
			// A program compiled here: it runs and returns.
			return
		}
		wprintf(s.errw, "%s\n", s.env.CheckELF(nil, entry))
		s.abort = true
		return
	}
	entry := seg
	if strings.ContainsAny(seg, "<>") {
		_, entry = splitPath(candidates[0])
	} else if realCommands[seg] {
		s.unimplemented()
		return
	}
	wprintf(s.errw, "Segment %s not found.\n", entry)
	s.abort = true
}

// balance checks quotes, then brackets and parentheses, as the command
// processor does before running anything on the line.
func balance(line string) string {
	quoted := false
	brackets, parens := 0, 0
	for i := range len(line) {
		c := line[i]
		if c == '"' {
			quoted = !quoted
			continue
		}
		if quoted {
			continue
		}
		switch c {
		case '[':
			brackets++
		case ']':
			brackets--
			if brackets < 0 {
				return "Brackets do not balance."
			}
		case '(':
			parens++
		case ')':
			parens--
			if parens < 0 {
				return "Parentheses do not balance."
			}
		default:
		}
	}
	switch {
	case quoted:
		return "Quotes do not balance."
	case brackets != 0:
		return "Brackets do not balance."
	case parens != 0:
		return "Parentheses do not balance."
	}
	return ""
}

// splitCommands splits a line at semicolons outside quotes and brackets.
func splitCommands(line string) []string {
	var out []string
	quoted, depth, start := false, 0, 0
	for i := range len(line) {
		switch c := line[i]; {
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '[':
			depth++
		case c == ']':
			depth--
		case c == ';' && depth == 0:
			out = append(out, line[start:i])
			start = i + 1
		default:
		}
	}
	return append(out, line[start:])
}

// piece is part of a word: literal text, or the alternatives of an
// iteration set.
type piece struct {
	text string
	alts []string
}

// expand evaluates active strings and iteration sets in one command,
// returning the word lists of each invocation.
func (s *session) expand(text string) (invs [][]string, msg string) {
	var words [][]piece
	var cur []piece
	inWord := false
	flush := func() {
		if inWord {
			words = append(words, cur)
		}
		cur, inWord = nil, false
	}
	add := func(t string) {
		cur = append(cur, piece{text: t})
		inWord = true
	}
	for pos := 0; pos < len(text); {
		c := text[pos]
		switch {
		case c == ' ' || c == '\t':
			flush()
			pos++
		case c == '"':
			q, next := quotedString(text, pos)
			add(q)
			pos = next
		case c == '[' || (c == '|' && strings.HasPrefix(text[pos:], "|[")) || strings.HasPrefix(text[pos:], "||["):
			bars := 0
			for text[pos] == '|' {
				bars++
				pos++
			}
			end := matching(text, pos, '[', ']')
			if end < 0 {
				return nil, "Brackets do not balance."
			}
			inner := strings.TrimSpace(text[pos+1 : end])
			if inner == "" {
				return nil, "Null bracket set encountered."
			}
			val, msg := s.evalActiveString(inner)
			if msg != "" {
				return nil, msg
			}
			pos = end + 1
			if bars > 0 {
				add(val)
				continue
			}
			// The value of a plain active string is rescanned.
			fields := strings.Fields(val)
			for k, f := range fields {
				if k > 0 {
					flush()
				}
				add(f)
			}
		case c == '(':
			end := matching(text, pos, '(', ')')
			if end < 0 {
				return nil, "Parentheses do not balance."
			}
			inner, msg := s.expand(text[pos+1 : end])
			if msg != "" {
				return nil, msg
			}
			var alts []string
			for _, inv := range inner {
				alts = append(alts, inv...)
			}
			cur = append(cur, piece{alts: alts})
			inWord = true
			pos = end + 1
		default:
			j := pos
			for j < len(text) && !strings.ContainsRune(" \t\"[(", rune(text[j])) && !strings.HasPrefix(text[j:], "|[") {
				j++
			}
			add(text[pos:j])
			pos = j
		}
	}
	flush()
	return iterate(words)
}

// quotedString reads the quoted string starting at text[i], where a
// doubled quote stands for one quote, and returns it and the index after
// the closing quote.
func quotedString(text string, i int) (q string, next int) {
	var b strings.Builder
	j := i + 1
	for j < len(text) {
		if text[j] == '"' {
			if j+1 < len(text) && text[j+1] == '"' {
				b.WriteByte('"')
				j += 2
				continue
			}
			break
		}
		b.WriteByte(text[j])
		j++
	}
	return b.String(), j + 1
}

// iterate expands the iteration sets of a command into one word list per
// invocation; all sets in a command must have the same number of elements.
func iterate(words [][]piece) (invs [][]string, msg string) {
	n := 1
	for _, w := range words {
		for _, p := range w {
			if p.alts == nil {
				continue
			}
			if n > 1 && len(p.alts) != n {
				return nil, "Mismatched iteration sets."
			}
			n = len(p.alts)
		}
	}
	out := make([][]string, n)
	for k := range n {
		for _, w := range words {
			var b strings.Builder
			for _, p := range w {
				if p.alts == nil {
					b.WriteString(p.text)
				} else if len(p.alts) > 0 {
					b.WriteString(p.alts[k])
				}
			}
			out[k] = append(out[k], b.String())
		}
	}
	return out, ""
}

// matching returns the index of the bracket closing the one at i.
func matching(text string, i int, open, closing byte) int {
	depth, quoted := 0, false
	for j := i; j < len(text); j++ {
		switch c := text[j]; {
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == open:
			depth++
		case c == closing:
			depth--
			if depth == 0 {
				return j
			}
		default:
		}
	}
	return -1
}

// evalActiveString evaluates the command line inside brackets as active
// functions, joining their values with spaces.
func (s *session) evalActiveString(inner string) (val, msg string) {
	var vals []string
	for _, part := range splitCommands(inner) {
		invs, msg := s.expand(part)
		if msg != "" {
			return "", msg
		}
		for _, words := range invs {
			if len(words) == 0 {
				continue
			}
			v, msg := s.callAF(words[0], words[1:])
			if msg != "" {
				return "", msg
			}
			vals = append(vals, v)
		}
	}
	return strings.Join(vals, " "), ""
}

// callAF calls an active function, returning its value or a message.
func (s *session) callAF(name string, args []string) (val, msg string) {
	af := activeFunction(name)
	if af == nil {
		if command(name) != nil {
			s.comErr(name, "This command cannot be invoked as an active function.", "")
			return "", errReported
		}
		if realCommands[name] {
			s.unimplemented()
			return "", errReported
		}
		wprintf(s.errw, "Segment %s not found.\n", name)
		return "", errReported
	}
	s.charge(0.001, 0.008, 0, 1)
	v, msg := af(s, args)
	if msg != "" && msg != errReported {
		s.comErr(name, msg, "")
		return "", errReported
	}
	return v, msg
}

func wprint(w io.Writer, s string) {
	_, _ = io.WriteString(w, s) //nolint:errcheck // terminal output is best effort
}

func wprintf(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...) //nolint:errcheck // terminal output is best effort
}

// dateTime formats t in the standard Multics date_time format,
// "12/10/26  0942.1 pst Thu".
func (e *Env) dateTime(t time.Time) string {
	l := t.In(e.zone)
	tenths := l.Second() / 6
	return fmt.Sprintf("%s  %s%02d.%d %s %s", l.Format("01/02/06"), l.Format("15"), l.Minute(), tenths,
		strings.ToLower(l.Format("MST")), l.Format("Mon"))
}
