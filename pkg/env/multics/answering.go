package multics

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/tstromberg/confuSSHion/pkg/env"
)

// The answering service (dialup_, parse_login_line_, lg_ctl_) owns a
// channel from dialup until a process is created for it: it greets the
// terminal, serves the preaccess requests, and runs the login dialog. The
// messages are those of as_error_table_ and error_table_ in MR12.8.

const (
	loginTries     = 6                 // installation_parms.login_tries
	loginTime      = 360 * time.Second // installation_parms.login_time
	maxPasswordLen = 8                 // passwords are char (8)
	maxLineLen     = 256
	loginLines     = 32 // FNP a: HSLA lines a.h000 - a.h031 take logins
	fnpMaxLines    = 96 // MAX_LINES in dps8_fnp2.c

	msgTryAgain   = `Please try to login again or type "help" for instructions.`
	msgBadPass    = "Incorrect password supplied."
	msgNotInPDT   = "You are not registered on the specified project."
	msgBadProject = "Specified project does not exist."
	msgLoginArgs  = "Personid Projectid and optional arguments:"
	msgQuit       = `Login stopped by "quit".`
)

var _ env.TelnetSignOn = (*Env)(nil)

// errLoginTime reports that nothing was typed within the login time.
var errLoginTime = errors.New("login time exceeded")

// dialTerm is the terminal the answering service talks to: a telnet
// connection, or the session's own terminal after "logout -hold".
type dialTerm interface {
	io.Writer
	ReadLine(maxBytes int, echo bool) (string, error)
}

// telnetTerm adapts an env.TelnetTerminal, which wants CRLF line ends.
type telnetTerm struct{ t env.TelnetTerminal }

func (c telnetTerm) Write(p []byte) (int, error) {
	if _, err := c.t.Write(bytes.ReplaceAll(p, []byte("\n"), []byte("\r\n"))); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c telnetTerm) ReadLine(n int, echo bool) (string, error) { return c.t.ReadLine(n, echo) }

// ttyTerm adapts the session terminal; output goes to w, which may also
// capture it for the session record.
type ttyTerm struct {
	t *term.Terminal
	w io.Writer
}

func (c ttyTerm) Write(p []byte) (int, error) { return c.w.Write(p) }

func (c ttyTerm) ReadLine(_ int, echo bool) (string, error) {
	if echo {
		return c.t.ReadLine()
	}
	return c.t.ReadPassword("")
}

// signOn is what a successful login request asked for, carried from the
// answering service into the process created for it.
type signOn struct {
	person, project  string
	channel          string
	termType, termID string
	newPassword      string // from -change_password or -generate_password
	brief, noStartUp bool
}

// outcome is where a preaccess request leaves the dialog.
type outcome int

const (
	reread   outcome = iota // read another request, quietly
	retry                   // count a failure and ask again (dialup_ try_again)
	greet                   // "logout -hold": greet the terminal again
	hangup                  // say "hangup" and drop the channel
	gone                    // the terminal went away or the login time ran out
	loggedIn                // the login request was accepted
)

// answering is one channel's answering-service dialog.
type answering struct {
	t        dialTerm
	e        *Env
	check    func(person, password string) bool
	bad      map[string][]time.Time
	channel  string
	termType string
	termID   string
	timeout  time.Duration
	failures int
	echo     bool
}

func (e *Env) newAnswering(t dialTerm, channel string, check func(string, string) bool) *answering {
	return &answering{
		e: e, t: t, check: check, timeout: loginTime, channel: channel,
		termType: "ASCII", termID: "none", echo: true, bad: map[string][]time.Time{},
	}
}

// TelnetSignOn implements env.TelnetSignOn: the answering service greets
// the channel and serves requests until a login succeeds or it hangs up.
func (e *Env) TelnetSignOn(ctx context.Context, t env.TelnetTerminal, check func(user, password string) bool) (user, password string, ok bool) {
	a := e.newAnswering(telnetTerm{t}, "", check)
	if !a.selectLine(ctx) {
		return "", "", false
	}
	so, pw, ok := a.dialog(ctx)
	if !ok {
		return "", "", false
	}
	e.mu.Lock()
	if e.signOns == nil {
		e.signOns = make(map[string]signOn)
	}
	e.signOns[so.person] = so
	e.mu.Unlock()
	return so.person, pw, true
}

// takeSignOn returns and forgets what the answering service recorded for
// a Person's telnet login.
func (e *Env) takeSignOn(person string) (signOn, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	so, ok := e.signOns[person]
	delete(e.signOns, person)
	return so, ok
}

func (a *answering) sayf(format string, args ...any) {
	_, _ = fmt.Fprintf(a.t, format, args...) //nolint:errcheck // a dead channel shows up on the next read
}

// selectLine is the DPS8M FNP's line selection, which runs before Multics
// hears of the connection (fnpConnectPrompt and the check that follows it
// in dps8_fnp2.c): it lists the free login lines and attaches the one asked
// for, or the first free one on a bare Enter.
func (a *answering) selectLine(ctx context.Context) bool {
	free := a.e.freeLines()
	for {
		a.sayf("HSLA Port (%s)? ", strings.Join(free, ","))
		line, err := a.read(ctx, true)
		if err != nil {
			return false
		}
		ch, msg := pickLine(strings.TrimSpace(line), free)
		if msg != "" {
			a.sayf("%s\n", msg)
			continue
		}
		a.channel = ch
		a.sayf("Attached to line %s\n", ch)
		return true
	}
}

// pickLine answers the FNP's line prompt as dps8_fnp2.c does: the reply is
// scanned as "%c.h%u", so trailing text is ignored and the line number may
// have any number of digits.
func pickLine(reply string, free []string) (channel, msg string) {
	if reply == "" {
		if len(free) == 0 {
			return "", "not available"
		}
		return free[0], ""
	}
	fnp, rest, ok := strings.Cut(reply, ".h")
	digits := len(rest) - len(strings.TrimLeft(rest, "0123456789"))
	if !ok || len(fnp) != 1 || fnp[0] < 'a' || fnp[0] > 'h' || digits == 0 {
		return "", "can't parse"
	}
	n, err := strconv.Atoi(rest[:digits])
	if err != nil || n >= fnpMaxLines {
		return "", "can't parse"
	}
	channel = fmt.Sprintf("%s.h%03d", fnp, n)
	if !slices.Contains(free, channel) {
		return "", "not available"
	}
	return channel, ""
}

// freeLines lists the login lines no seeded process holds, in FNP order.
func (e *Env) freeLines() []string {
	busy := map[string]bool{}
	for _, w := range e.whoTable(time.Now(), false) {
		busy[w.channel] = true
	}
	var free []string
	for i := range loginLines {
		if c := fmt.Sprintf("a.h%03d", i); !busy[c] {
			free = append(free, c)
		}
	}
	return free
}

// hello prints the dialup greeting, after the newline dialup_ forces.
func (a *answering) hello() {
	a.sayf("\n%s\n", a.e.greeting(time.Now(), a.channel))
}

// read reads one line, giving up after the login time.
func (a *answering) read(ctx context.Context, echo bool) (string, error) {
	type result struct {
		err  error
		line string
	}
	ch := make(chan result, 1)
	go func() {
		line, err := a.t.ReadLine(maxLineLen, echo)
		ch <- result{line: line, err: err}
	}()
	timer := time.NewTimer(a.timeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.line, r.err
	case <-timer.C:
		return "", errLoginTime
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// lost turns a read error into the dialog's outcome: an idle channel is
// hung up, a vanished one is just dropped.
func lost(err error) outcome {
	if errors.Is(err, errLoginTime) {
		return hangup
	}
	return gone
}

// dialog runs from the greeting to a successful login or a hangup.
func (a *answering) dialog(ctx context.Context) (so signOn, password string, ok bool) {
	a.hello()
	for {
		var out outcome
		line, err := a.read(ctx, a.echo)
		if err == nil {
			out, so, password = a.request(ctx, line)
		} else {
			out = lost(err)
		}
		switch out {
		case loggedIn:
			return so, password, true
		case retry:
			a.failures++
			if a.failures >= loginTries {
				a.sayf("hangup\n")
				return signOn{}, "", false
			}
			a.sayf("%s\n", msgTryAgain)
		case greet:
			a.failures = 0
			a.hello()
		case hangup:
			a.sayf("hangup\n")
			return signOn{}, "", false
		case gone:
			return signOn{}, "", false
		default:
		}
	}
}

// loginWords splits a line the way login_parse_ does: words are separated
// by blanks and tabs, and a quoted string, with "" for a quote, is one word.
func loginWords(line string) ([]string, bool) {
	var words []string
	var b strings.Builder
	inWord, quoted := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"' && quoted && i+1 < len(line) && line[i+1] == '"':
			b.WriteByte('"')
			i++
		case c == '"':
			quoted, inWord = !quoted, true
		case !quoted && (c == ' ' || c == '\t'):
			if inWord {
				words = append(words, b.String())
				b.Reset()
				inWord = false
			}
		default:
			b.WriteByte(c)
			inWord = true
		}
	}
	if quoted {
		return nil, false
	}
	if inWord {
		words = append(words, b.String())
	}
	return words, true
}

// request serves one line typed at the answering service.
func (a *answering) request(ctx context.Context, line string) (outcome, signOn, string) {
	words, ok := loginWords(line)
	if !ok {
		a.sayf("Quotes do not balance.\n")
		return retry, signOn{}, ""
	}
	if len(words) == 0 {
		return reread, signOn{}, ""
	}
	word, args := words[0], words[1:]
	switch word {
	case "l", "login", "e", "enter", "ep", "enterp":
		return a.login(ctx, word, args)
	case "help", "HELP":
		a.loginHelp()
		return retry, signOn{}, ""
	case "MAP":
		// Switches to the upper-case-only MAP terminal type.
		a.termType = "MAP"
	case "hello":
		a.sayf("%s\n", a.e.greeting(time.Now(), a.channel))
	case "echo":
		a.echo = true
	case "noecho":
		a.echo = false
	case "modes":
		if len(args) == 0 {
			a.sayf("Current modes: ^8bit,^ctl_char,^edited,erkl,esc,^hndlquit,ll79,pl23,^polite,red,^tabs,^vertsp\n")
		}
	case "terminal_type", "ttp":
		if len(args) == 0 {
			a.sayf("Current terminal type is \"%s\".\n", a.termType)
			break
		}
		a.termType = strings.ToUpper(args[0])
	case "terminal_id", "tid":
		switch {
		case len(args) == 0:
			a.sayf("Current terminal id is \"%s\".\n", a.termID)
		case len(args) > 1:
			a.sayf("Invalid attempt to set terminal id.\n")
		default:
			a.termID = args[0][:min(4, len(args[0]))]
		}
	case "access_class", "acc":
		if len(args) > 0 {
			a.sayf("Usage: access_class\n")
		} else {
			a.sayf("Channel access class: system_low.\n")
		}
	case "logout":
		return a.logout(args), signOn{}, ""
	case "hangup":
		return hangup, signOn{}, ""
	case "list", "create", "connect", "new_proc", "destroy":
		a.sayf("The %s request is only valid after a successful login.\n", word)
		return retry, signOn{}, ""
	case "d", "dial":
		if len(args) == 0 {
			if _, out := a.loginArgs(ctx); out != loggedIn {
				return out, signOn{}, ""
			}
		}
		a.sayf("Dial line not active.\n")
		return retry, signOn{}, ""
	case "slave":
		// The channel now waits for a process to attach it as a slave;
		// nothing more is said on it.
		for {
			if _, err := a.read(ctx, false); err != nil {
				return gone, signOn{}, ""
			}
		}
	default:
		a.sayf("Incorrect login word \"%s\".\n", word)
		return retry, signOn{}, ""
	}
	return reread, signOn{}, ""
}

// loginHelp prints >system_control_1>login_help and a blank line.
func (a *answering) loginHelp() {
	text := loginHelpText(a.e.Config.Installation)
	a.sayf("%s\n", strings.TrimRight(text, "\n")+"\n")
}

// logout serves "logout" typed before login.
func (a *answering) logout(args []string) outcome {
	hold := false
	for _, arg := range args {
		switch arg {
		case "-hd", "-hold":
			hold = true
		case "-no_hold", "-nhd":
			hold = false
		case "-bf", "-brief", "-long", "-lg":
		default:
			a.sayf("Unknown argument \"%s\".\n", arg)
			return retry
		}
	}
	if hold {
		return greet
	}
	return hangup
}

// loginArgs asks for the rest of a login request typed without arguments.
func (a *answering) loginArgs(ctx context.Context) ([]string, outcome) {
	for {
		a.sayf("%s\n", msgLoginArgs)
		line, err := a.read(ctx, a.echo)
		if err != nil {
			return nil, lost(err)
		}
		words, ok := loginWords(line)
		if !ok {
			a.sayf("Quotes do not balance.\n")
			return nil, retry
		}
		if len(words) > 0 {
			return words, loggedIn
		}
	}
}

// loginRequest is a parsed login line (parse_login_line_).
type loginRequest struct {
	person, project string
	termType        string
	termID          string
	privileged      string // as_error_table_ message for an argument needing an attribute
	saveSeen        string // "save" or "nosave"
	holdSeen        string // "-hold" or "-no_hold"
	cpw, gpw        bool
	cdp, cda, auth  bool
	brief           bool
	noStartUp       bool
	connSeen        bool
}

// loginArgTakesOperand lists the login control arguments that take an
// operand, by as_data_ login_args name.
var loginArgTakesOperand = map[string]bool{
	"-hd": true, "-home_dir": true, "-po": true, "-process_overseer": true,
	"-md": true, "-mode": true, "-modes": true, "-om": true, "-outer_module": true,
	"-auth": true, "-authorization": true, "-ttp": true, "-terminal_type": true,
	"-ss": true, "-subsystem": true, "-rg": true, "-ring": true,
	"-tid": true, "-terminal_id": true,
}

// loginFlags lists the login control arguments that take no operand.
var loginFlags = []string{
	"-bf", "-brief", "-npf", "-no_print_off", "-pf", "-print_off", "-nw", "-no_warning",
	"-np", "-no_preempt", "-force", "-ns", "-no_start_up", "-cpw", "-change_password",
	"-cdp", "-change_default_project", "-cda", "-change_default_auth", "-gpw", "-generate_password",
	"-save_on_disconnect", "-save", "-no_save_on_disconnect", "-nosave",
	"-list", "-create", "-connect", "-new_proc", "-destroy", "-no_hold", "-hold",
	"-im", "-immediate", "-ag", "-arguments", "-lg", "-long", "-warning",
}

// knownTerminalTypes are terminal types in the site's TTT.
var knownTerminalTypes = []string{
	"ASCII", "ASCII_CRT", "VT100", "VT100W", "VT102", "VT220", "ANSI", "VIP7800", "VIP7801",
	"TTY33", "TTY37", "IBM2741", "ARDS", "TEK4013", "ADM3A", "H19", "LA36", "TN300", "MAP",
}

func badLoginArg(a string) string { return "login: Invalid argument \"" + a + "\"." }

func missingLoginArg(a string) string {
	return "login: Expected argument missing, after \"" + a + "\"."
}

// parseLoginLine parses the arguments of a login request; a non-empty
// message rejects it.
func parseLoginLine(args []string) (r loginRequest, msg string) {
	r.person = args[0]
	if p, proj, ok := strings.Cut(r.person, "."); ok {
		if proj == "" {
			return r, badLoginArg(r.person)
		}
		r.person, r.project = p, proj
	}
	rest := args[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		if r.project != "" {
			return r, badLoginArg(rest[0])
		}
		r.project, rest = rest[0], rest[1:]
	}
	for pos := 0; pos < len(rest); pos++ {
		arg := rest[pos]
		switch {
		case loginArgTakesOperand[arg]:
			if pos+1 >= len(rest) {
				return r, missingLoginArg(arg)
			}
			pos++
			msg = r.operand(arg, rest[pos])
		case slices.Contains(loginFlags, arg):
			msg = r.flag(arg)
			switch {
			case arg == "-ag" || arg == "-arguments":
				pos = len(rest)
			case (arg == "-connect" || arg == "-new_proc" || arg == "-destroy") && pos+1 < len(rest):
				if _, err := strconv.Atoi(rest[pos+1]); err == nil {
					pos++ // the process number
				}
			default:
			}
		default:
			msg = badLoginArg(arg)
		}
		if msg != "" {
			return r, msg
		}
	}
	if r.cdp && r.project == "" {
		return r, `login: syntax is "login Person.NewDefaultProj -change_default_project."`
	}
	if r.cda && !r.auth {
		return r, "login: -change_default_auth requires that -authorization also be used."
	}
	return r, ""
}

// operand handles a control argument that takes an operand.
func (r *loginRequest) operand(arg, op string) string {
	switch arg {
	case "-hd", "-home_dir":
		if !strings.HasPrefix(op, ">") {
			return badLoginArg(op)
		}
		r.privileged = `You do not have permission to use the "-home_dir" argument.`
		return ""
	case "-rg", "-ring":
		n, err := strconv.Atoi(op)
		switch {
		case err != nil || n <= 0 || n > 7:
			return badLoginArg(op)
		case n < 4:
			r.privileged = "Initial ring is less than the lowest you may specify."
		case n > 5:
			r.privileged = "Initial ring is greater than the highest you may specify."
		default:
		}
		return ""
	case "-ttp", "-terminal_type":
		t := strings.ToUpper(op)
		if !slices.Contains(knownTerminalTypes, t) {
			return "login: Unrecognized terminal type \"" + op + "\"."
		}
		r.termType = t
		return ""
	default:
	}
	if strings.HasPrefix(op, "-") {
		return missingLoginArg(arg)
	}
	switch arg {
	case "-po", "-process_overseer":
		r.privileged = `You do not have permission to use the "-process_overseer" argument.`
	case "-ss", "-subsystem":
		r.privileged = `You do not have permission to use the "-subsystem" argument.`
	case "-om", "-outer_module":
		r.privileged = `You do not have permission to use the "-outer_module" argument.`
	case "-tid", "-terminal_id":
		r.termID = op[:min(4, len(op))]
	case "-auth", "-authorization":
		r.auth = true
	default:
	}
	return ""
}

// flag handles a control argument without an operand.
func (r *loginRequest) flag(arg string) string {
	switch arg {
	case "-bf", "-brief":
		r.brief = true
	case "-lg", "-long":
		r.brief = false
	case "-ns", "-no_start_up":
		r.noStartUp = true
	case "-cpw", "-change_password":
		r.cpw = true
	case "-gpw", "-generate_password":
		r.cpw, r.gpw = true, true
	case "-cdp", "-change_default_project":
		r.cdp = true
	case "-cda", "-change_default_auth":
		r.cda = true
	case "-save_on_disconnect", "-save", "-no_save_on_disconnect", "-nosave":
		kind := "save"
		if strings.Contains(arg, "no") {
			kind = "nosave"
		}
		if r.saveSeen != "" && r.saveSeen != kind {
			return "login: Only one of the arguments: -save_on_disconnect, -no_save_on_disconnect can be given."
		}
		r.saveSeen = kind
		if kind == "save" {
			r.privileged = `You do not have permission to use the "-save_on_disconnect" argument.`
		}
	case "-hold", "-no_hold":
		if r.holdSeen != "" && r.holdSeen != arg {
			return "login: Only one of the arguments: -hold, -no_hold can be given."
		}
		r.holdSeen = arg
	case "-list", "-create", "-connect", "-new_proc", "-destroy":
		if r.connSeen {
			return "login: Only one of the arguments: -list, -create, -connect, -new_proc, -destroy can be given."
		}
		r.connSeen = true
	default:
	}
	return ""
}

// password prompts for a password and reads it, answering "help" with
// helpMsg; a blank line is read again without a new prompt. It returns
// the word typed and whether anything followed it.
func (a *answering) password(ctx context.Context, prompt, helpMsg string) (pw string, extra bool, out outcome) {
	for {
		// The prompt has no newline of its own; dialup_ sends one after
		// turning the printer off.
		a.sayf("%s\n", prompt)
		line := ""
		for strings.TrimSpace(line) == "" {
			var err error
			if line, err = a.read(ctx, false); err != nil {
				return "", false, lost(err)
			}
		}
		line = strings.TrimLeft(line, " \t")
		pw = line
		if i := strings.IndexAny(line, " ;\t"); i >= 0 {
			pw = line[:i]
		}
		extra = strings.TrimRight(line[len(pw):], " \r\n") != ""
		switch pw {
		case "help", "HELP", "?":
			a.sayf("%s\n", helpMsg)
			continue
		case "quit", "QUIT":
			a.sayf("%s\n", msgQuit)
			return "", false, retry
		default:
		}
		return pw, extra, loggedIn
	}
}

// login serves the login, enter and enterp requests.
func (a *answering) login(ctx context.Context, word string, args []string) (outcome, signOn, string) {
	if len(args) == 0 {
		var out outcome
		if args, out = a.loginArgs(ctx); out != loggedIn {
			return out, signOn{}, ""
		}
	}
	req, msg := parseLoginLine(args)
	if msg != "" {
		a.sayf("%s\n", msg)
		return retry, signOn{}, ""
	}
	anonymous := word != "l" && word != "login"
	if anonymous {
		return a.anonymous(ctx, word, req), signOn{}, ""
	}
	pw, extra, out := a.password(ctx, "Password:", `You must enter your password, or "quit" to not log in.`)
	if out != loggedIn {
		return out, signOn{}, ""
	}
	if extra || len(pw) > maxPasswordLen {
		a.sayf("login: Some of the characters entered as a password were ignored.\n")
	}
	newPW := ""
	if req.cpw {
		if newPW, out = a.newPassword(ctx, req, pw); out != loggedIn {
			return out, signOn{}, ""
		}
	}
	if !a.check(req.person, pw) {
		a.bad[req.person] = append(a.bad[req.person], time.Now())
		a.sayf("%s\n", msgBadPass)
		return retry, signOn{}, ""
	}
	project, msg := a.e.loginProject(req.person, req.project)
	if msg == "" && req.privileged != "" && project != "SysAdmin" {
		msg = req.privileged
	}
	if msg != "" {
		a.sayf("%s\n", msg)
		return retry, signOn{}, ""
	}
	if bad := a.bad[req.person]; len(bad) == 1 {
		a.sayf("Your password was given incorrectly at %s from %s terminal \"%s\".\n",
			a.e.dateTime(bad[0]), a.termType, a.termID)
	} else if len(bad) > 1 {
		a.sayf("Your password was given incorrectly %d times recently.\nLast bad password %s from %s terminal \"%s\".\n",
			len(bad), a.e.dateTime(bad[len(bad)-1]), a.termType, a.termID)
	}
	if req.cdp {
		a.sayf("Default project changed.\n")
	}
	if newPW != "" && !req.brief {
		a.sayf("Password changed.\n")
	}
	termType := a.termType
	if req.termType != "" {
		termType = req.termType
	}
	termID := a.termID
	if req.termID != "" {
		termID = req.termID
	}
	return loggedIn, signOn{
		person: req.person, project: project, channel: a.channel,
		termType: termType, termID: termID, newPassword: newPW,
		brief: req.brief, noStartUp: req.noStartUp,
	}, pw
}

// newPassword runs the -change_password and -generate_password dialog
// that follows the old password.
func (a *answering) newPassword(ctx context.Context, req loginRequest, old string) (string, outcome) {
	if req.gpw {
		word, spoken := generateWord()
		if word == old {
			a.sayf("The new password is equivalent to the old password.\n")
			return "", retry
		}
		a.sayf("Your new password is \"%s\", pronounced \"%s\".\n", word, spoken)
		again, _, out := a.password(ctx, "New Password:",
			`Verify your generated password before changing it, or enter "quit" to not log in.`)
		if out != loggedIn {
			return "", out
		}
		if again != word {
			a.sayf("New password typed incorrectly.\n")
			return "", retry
		}
		return word, loggedIn
	}
	npw, extra, out := a.password(ctx, "New Password:", `Enter your new password, or enter "quit" to not log in.`)
	if out != loggedIn {
		return "", out
	}
	if extra || len(npw) > maxPasswordLen {
		a.sayf("login: Passwords must be 8 or less printing characters, without spaces or semi-colons\n")
		return "", retry
	}
	if npw == old {
		a.sayf("The new password is equivalent to the old password.\n")
		return "", retry
	}
	again, _, out := a.password(ctx, "New Password Again:",
		`Verify your new password before changing it, or enter "quit" to not log in.`)
	if out != loggedIn {
		return "", out
	}
	if again != npw {
		a.sayf("New password typed incorrectly second time.\n")
		return "", retry
	}
	return npw, loggedIn
}

// anonymous serves enter and enterp. No project on this system admits
// anonymous users, so lg_ctl_ refuses after the project lookup.
func (a *answering) anonymous(ctx context.Context, word string, req loginRequest) outcome {
	if word == "ep" || word == "enterp" {
		if _, _, out := a.password(ctx, "Password:", `You must enter your password, or "quit" to not log in.`); out != loggedIn {
			return out
		}
	}
	project := req.project
	if project == "" {
		project = req.person
	}
	if slices.Contains(projects, project) {
		a.sayf("%s\n", msgNotInPDT)
	} else {
		a.sayf("%s\n", msgBadProject)
	}
	return retry
}

// projects are the projects in the SAT.
var projects = []string{"SysAdmin", "SysDaemon", "Daemon", "CompSci", "Multics", "History", guestProject}

// loginProject validates the project a Person asked for and returns the
// one the process will run on. A Person not in the PNT is one the site
// registered on the Guest project.
func (*Env) loginProject(person, project string) (proj, msg string) {
	registered := guestProject
	for _, a := range accounts {
		if a.person == person {
			registered = a.project
			break
		}
	}
	switch {
	case project == "" || project == registered:
		return registered, ""
	case slices.Contains(projects, project):
		return "", msgNotInPDT
	default:
		return "", msgBadProject
	}
}

// generateWord makes a pronounceable password, as generate_word_ does,
// with its hyphenated pronunciation.
func generateWord() (word, spoken string) {
	const consonants, vowels = "bcdfghjklmnprstvwz", "aeiou"
	var parts []string
	for len(word) < maxPasswordLen-2 {
		syl := string(consonants[rand.IntN(len(consonants))]) + //nolint:gosec // cosmetic password suggestion
			string(vowels[rand.IntN(len(vowels))]) //nolint:gosec // cosmetic password suggestion
		if rand.IntN(2) == 0 { //nolint:gosec // cosmetic password suggestion
			syl += string(consonants[rand.IntN(len(consonants))]) //nolint:gosec // cosmetic password suggestion
		}
		parts = append(parts, syl)
		word += syl
	}
	return word[:min(len(word), maxPasswordLen)], strings.Join(parts, "-")
}

// loginHelpText is the site's >system_control_1>login_help.
func loginHelpText(installation string) string {
	return "Welcome to " + installation + ", running Multics " + sysid + " on the\n" +
		"DPS8M simulator.\n\n" +
		"To log in, type\n\n" +
		"     login Person_id {Project_id}\n\n" +
		"and give your password when asked for it.  To change your password,\n" +
		"add -change_password (-cpw) to the login line.\n\n" +
		"Accounts are given out by the system administrator, Hollis.SysAdmin.\n" +
		"Type \"hangup\" to disconnect.\n"
}
