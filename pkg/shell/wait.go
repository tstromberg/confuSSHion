package shell

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/klog/v2"
	"mvdan.cc/sh/v3/syntax"

	"github.com/tstromberg/confuSSHion/pkg/clock"
)

const (
	// restedSteps is how many commands a second of sleep makes up for, so
	// that a loop that sleeps may go on for as long as its client watches.
	restedSteps = 50
	// maxLateBytes bounds the output that background jobs have yet to print.
	maxLateBytes = 1 << 20
	// maxEndedJobs bounds the jobs kept for a wait that may never come.
	maxEndedJobs = 256
	// statusInterrupted is that of a command ended by SIGINT.
	statusInterrupted = 130
)

// Background jobs run at once, without sleeping, up to the end. What a job
// prints after a sleep, and its end, come when they would have.

// late is output of a background job that is not due yet.
type late struct {
	at   time.Time
	to   io.Writer
	data []byte
	pid  int
}

// A lateWriter is where a background job prints.
type lateWriter struct {
	now     io.Writer // for what is due at once
	to      io.Writer
	record  io.Writer // what keeps the command's output, or nil
	procs   *procs
	clock   *clock.Clock
	started time.Time
	pid     int
}

func (w *lateWriter) Write(p []byte) (int, error) {
	skipped := w.clock.Skipped()
	if skipped == 0 {
		return w.now.Write(p)
	}
	if w.record != nil {
		_, _ = w.record.Write(p) //nolint:errcheck // as much as it takes
	}
	if w.procs.lateBytes+len(p) <= maxLateBytes {
		w.procs.lateBytes += len(p)
		w.procs.late = append(w.procs.late, late{after(w.started, skipped), w.to, slices.Clone(p), w.pid})
	}
	return len(p), nil
}

// after returns t+d, or a time that never comes.
func after(t time.Time, d time.Duration) time.Time {
	if d == clock.Forever {
		return t.AddDate(1000, 0, 0)
	}
	return t.Add(d)
}

// flush prints what has become due, in order, and returns when more will.
func (ps *procs) flush(all bool) (next time.Time) {
	now := time.Now()
	slices.SortStableFunc(ps.late, func(a, b late) int { return a.at.Compare(b.at) })
	for len(ps.late) > 0 {
		l := ps.late[0]
		if !all && l.at.After(now) {
			return l.at
		}
		ps.late = ps.late[1:]
		ps.lateBytes -= len(l.data)
		_, _ = l.to.Write(l.data) //nolint:errcheck // as a job whose reader is gone
	}
	return time.Time{}
}

// finish notes how the job pid, started at start, ended after sleeping.
func (s *Shell) finish(pid int, start time.Time, slept time.Duration, status int, holds bool) {
	for i := range s.procs.jobs {
		if j := &s.procs.jobs[i]; j.PID == pid {
			j.End, j.Status, j.holds = after(start, slept), status, holds
			endProc(s.FS, pid, j.End)
		}
	}
	if n := len(s.procs.jobs); n > maxEndedJobs {
		s.procs.jobs = slices.DeleteFunc(s.procs.jobs, Job.ended)
	}
}

// kill ends the background job pid by the signal sig, reporting whether there
// was one.
func (s *Shell) kill(pid int, sig string) bool {
	i := slices.IndexFunc(s.procs.jobs, func(j Job) bool { return j.PID == pid && !j.ended() })
	if i < 0 {
		return false
	}
	j := &s.procs.jobs[i]
	j.End, j.Status, j.signal, j.fresh = time.Now(), 128+15, "Terminated", true
	switch sig {
	case "KILL":
		j.Status, j.signal = 128+9, "Killed"
	case "INT":
		j.Status, j.signal = statusInterrupted, "Interrupt"
	case "HUP":
		j.Status, j.signal = 128+1, "Hangup"
	default:
	}
	s.procs.late = slices.DeleteFunc(s.procs.late, func(l late) bool { return l.pid == pid })
	return true
}

// ended reports whether the job is known to have ended.
func (j Job) ended() bool { return !j.End.IsZero() && !j.End.After(time.Now()) }

// pause waits until end, printing what background jobs have to in the
// meantime. It returns early if ctx ends or the user interrupts it, which
// ends the whole command line.
func (s *Shell) pause(ctx context.Context, end time.Time) (interrupted bool) {
	ctx, unwatch := s.watchKeys(ctx, "^C\r\n")
	s.idle(ctx, end)
	if !unwatch() {
		return false
	}
	if s.interrupt != nil {
		s.interrupt()
	}
	return true
}

// idle waits until end or until ctx ends, printing what background jobs have
// to in the meantime.
func (s *Shell) idle(ctx context.Context, end time.Time) {
	start := time.Now()
	for ctx.Err() == nil {
		left := time.Until(end)
		if clock.Skips(ctx) {
			clock.Sleep(ctx, left)
			break
		}
		next := s.procs.flush(false)
		if left <= 0 {
			break
		}
		if !next.IsZero() {
			left = min(left, time.Until(next))
		}
		clock.Sleep(ctx, left)
	}
	s.procs.rested += int(time.Since(start).Seconds() * restedSteps)
}

// Sleep has the program wait for d, and returns its exit status: 0, or 130
// if the user interrupts it.
func (p *Proc) Sleep(ctx context.Context, d time.Duration) int {
	d = clock.Remaining(ctx, d)
	if clock.Skips(ctx) {
		clock.Sleep(ctx, d) // which may be forever
		return 0
	}
	if p.Sh.pause(ctx, after(time.Now(), d)) {
		return statusInterrupted
	}
	return 0
}

// Interruptible is for a program that handles SIGINT itself, so that the rest
// of the command line runs after it. It returns a context that ends when the
// user presses Ctrl-C, and a function to call at the end of the program, which
// reports whether they did.
func (p *Proc) Interruptible(ctx context.Context) (watched context.Context, stop func() bool) {
	return p.Sh.watchKeys(ctx, "^C")
}

// Wait has the program wait for d or until ctx ends.
func (p *Proc) Wait(ctx context.Context, d time.Duration) {
	d = clock.Remaining(ctx, d)
	if clock.Skips(ctx) {
		clock.Sleep(ctx, d)
		return
	}
	p.Sh.idle(ctx, after(time.Now(), d))
}

// watchKeys is RawMux.Watch, echoing what is typed, and interrupted for
// Ctrl-C, on the user's terminal.
func (s *Shell) watchKeys(ctx context.Context, interrupted string) (watched context.Context, stop func() bool) {
	if s.rawMux == nil || clock.Skips(ctx) {
		return ctx, func() bool { return false }
	}
	return s.rawMux.Watch(ctx, func(b byte) bool {
		var echo string
		switch {
		case b == 0x03:
			echo = interrupted
		case b == '\r' || b == '\n':
			echo = "\r\n"
		case b >= ' ' && b != 0x7f:
			echo = string([]byte{b})
		default:
			return false
		}
		_, _ = io.WriteString(s.rawMux.rw, echo) //nolint:errcheck // best-effort echo
		return false
	})
}

// A pipeEnd is what one side of a pipeline reads from the other. Reading it
// means waiting for the other.
type pipeEnd struct {
	buf *bytes.Buffer
	met func()
}

func (e pipeEnd) Read(p []byte) (int, error) {
	e.met()
	return e.buf.Read(p) //nolint:wrapcheck // io.EOF has to stay that
}

// Len returns how much is left to read, for programs that take input only if
// there is some.
func (e pipeEnd) Len() int { return e.buf.Len() }

// waitBuiltin implements wait. Jobs that are not known to end, as they are
// programs that only seem to run, are not waited for.
func waitBuiltin(ctx context.Context, p *Proc) (status int) {
	var wanted []Job
	known := true
	args := p.Args[1:]
	first := len(args) > 0 && args[0] == "-n"
	if first {
		args = args[1:]
	}
	for _, arg := range args {
		if j := p.Sh.job(arg); j != nil {
			wanted, known = append(wanted, *j), true
			continue
		}
		known = false
		if p.Sh.Dialect == DialectBash {
			switch _, err := strconv.Atoi(arg); {
			case strings.HasPrefix(arg, "%"):
				p.Warnf("wait: %s: no such job", arg)
			case err != nil:
				p.Warnf("wait: `%s': not a pid or valid job spec", arg)
			default:
				p.Warnf("wait: pid %s is not a child of this shell", arg)
			}
		}
	}
	p.Sh.settle()
	if !known { // the last of them
		defer func() { status = 127 }()
	}
	if len(args) == 0 {
		wanted = p.Sh.Jobs()
	} else if len(wanted) > 0 {
		status = wanted[len(wanted)-1].Status
	}
	wanted = slices.DeleteFunc(wanted, func(j Job) bool { return j.End.IsZero() })
	if len(wanted) == 0 {
		return status
	}
	byEnd := func(a, b Job) int { return a.End.Compare(b.End) }
	end := slices.MaxFunc(wanted, byEnd).End
	if first {
		j := slices.MinFunc(wanted, byEnd)
		end, status = j.End, j.Status
	}
	if p.Sh.pause(ctx, end) {
		return statusInterrupted
	}
	if p.Sh.atPrompt && p.Sh.Dialect == DialectBash {
		for i := range wanted {
			j := &wanted[i]
			if j.signal != "" {
				p.Sh.showJob(p.Stdout, j)
				p.Sh.forget(j.PID)
			}
		}
	}
	return status
}

// linger waits, once the shell has ended, for the jobs that still have its
// output open, as sshd and programs that read from a shell do.
func (s *Shell) linger(ctx context.Context) {
	if _, terminal := s.Stdout.(*TerminalWriter); terminal || s.procs.first != s {
		return // whose jobs are hung up on, or someone else waits for
	}
	var end time.Time
	for i := range s.procs.jobs {
		j := &s.procs.jobs[i]
		if j.holds && j.End.After(end) {
			end = j.End
		}
	}
	if left := time.Until(end); left > 0 {
		klog.V(2).Infof("shell: waiting %v for background jobs", left)
		s.pause(ctx, end)
	}
	s.procs.flush(true)
}

// lingers reports whether cmd ends with a program that stays, as far as
// anyone can tell, such as a miner.
func lingers(cmd syntax.Command) bool {
	switch c := cmd.(type) {
	case *syntax.Subshell:
		return len(c.Stmts) > 0 && lingers(c.Stmts[len(c.Stmts)-1].Cmd)
	case *syntax.Block:
		return len(c.Stmts) > 0 && lingers(c.Stmts[len(c.Stmts)-1].Cmd)
	case *syntax.BinaryCmd:
		return lingers(c.Y.Cmd)
	case *syntax.CallExpr:
		name := ExtractCmdName(source(c))
		return name != "sleep" && IsLingeringCommand(name)
	case nil, *syntax.WhileClause: // a loop that never ends sleeps forever
		return false
	default:
		return true
	}
}

// settle notes that the jobs that took no time have ended.
func (s *Shell) settle() {
	for i := range s.procs.jobs {
		if j := &s.procs.jobs[i]; j.quick {
			j.quick, j.End = false, time.Now()
		}
	}
}

// announceEnded tells the user of an interactive shell which jobs have ended
// since the last prompt, and forgets them.
func (s *Shell) announceEnded() {
	s.procs.flush(false)
	s.settle()
	var ended []Job
	for i := range s.procs.jobs {
		j := &s.procs.jobs[i]
		switch {
		case j.fresh:
			j.fresh = false // the shell learns of it after this prompt
		case j.ended():
			ended = append(ended, *j)
		default:
		}
	}
	for i := range ended {
		switch s.Dialect {
		case DialectBash, DialectDash, DialectAsh, DialectBusyBox:
			s.showJob(s.Stdout, &ended[i])
		default:
		}
	}
	for i := range ended {
		s.forget(ended[i].PID)
	}
}

// printWhileIdle prints what background jobs have to while the shell waits
// for the user, straight to the terminal as they would. The function it
// returns stops that.
func (s *Shell) printWhileIdle() (stop func()) {
	if s.rawMux == nil || len(s.procs.late) == 0 {
		return func() {}
	}
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for len(s.procs.late) > 0 {
			select {
			case <-quit:
				return
			case <-time.After(time.Until(s.procs.late[0].at)):
			}
			l := s.procs.late[0]
			s.procs.late = s.procs.late[1:]
			s.procs.lateBytes -= len(l.data)
			_, _ = s.rawMux.rw.Write(bytes.ReplaceAll(l.data, []byte("\n"), []byte("\r\n"))) //nolint:errcheck // as a job whose terminal is gone
		}
	}()
	return func() {
		close(quit)
		<-done
	}
}

// nextJob returns the number of the next job: bash counts on from the last,
// the others take the first that is free.
func (s *Shell) nextJob() int {
	jobs := s.procs.jobs
	if s.Dialect == DialectBash {
		if len(jobs) == 0 {
			return 1
		}
		return jobs[len(jobs)-1].id + 1
	}
	id := 1
	for slices.ContainsFunc(jobs, func(j Job) bool { return j.id == id }) {
		id++
	}
	return id
}

// job returns the job that arg, a process or job ID, stands for, or nil.
func (s *Shell) job(arg string) *Job {
	jobs := s.procs.jobs
	i := slices.IndexFunc(jobs, func(j Job) bool { return strconv.Itoa(j.PID) == arg || "%"+strconv.Itoa(j.id) == arg })
	switch arg {
	case "%", "%%", "%+":
		i = len(jobs) - 1
	case "%-":
		i = max(len(jobs)-2, min(len(jobs), 1)-1)
	default:
	}
	if i < 0 {
		return nil
	}
	return &jobs[i]
}

// showJob prints the state of j as the shell's jobs does.
func (s *Shell) showJob(w io.Writer, j *Job) {
	mark := " " // the current job is +, the one before it -
	for back, sign := range []string{"+", "-"} {
		if i := len(s.procs.jobs) - 1 - back; i >= 0 && s.procs.jobs[i].PID == j.PID {
			mark = sign
		}
	}
	bash := !slices.Contains([]Dialect{DialectDash, DialectAsh, DialectBusyBox}, s.Dialect)
	state := "Running"
	switch {
	case !j.ended():
	case j.signal != "":
		state = j.signal
	case j.Status != 0 && bash:
		state = "Exit " + strconv.Itoa(j.Status)
	case j.Status != 0:
		state = "Done(" + strconv.Itoa(j.Status) + ")"
	default:
		state = "Done"
	}
	format, width, text := "[%d]%s  %-*s%s\n", 24, j.text
	switch {
	case s.Dialect == DialectDash:
		format, width = "[%d] %s %-*s%s\n", 27
	case s.Dialect == DialectAsh:
		format = "[%d] %s %-*s%s\n"
	case s.Dialect == DialectBusyBox || s.Bash.atLeast(5, 3): // which widened the column
		width = 27
	default:
	}
	if bash && !j.ended() {
		text += " &"
	}
	printf(w, format, j.id, mark, width, state, text)
}

// jobsBuiltin implements jobs, which forgets the jobs it shows to have ended.
func jobsBuiltin(_ context.Context, p *Proc) int {
	s := p.Sh
	jobs := slices.Clone(s.procs.jobs)
	switch s.Dialect {
	case DialectDash, DialectBusyBox:
		slices.Reverse(jobs)
	case DialectAsh:
		slices.SortFunc(jobs, func(a, b Job) int { return a.id - b.id })
	default:
	}
	pids, status := slices.Contains(p.Args[1:], "-p"), 0
	if named := slices.DeleteFunc(slices.Clone(p.Args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") }); len(named) > 0 {
		jobs = jobs[:0]
		for _, name := range named {
			j := s.job(name)
			switch {
			case j != nil:
				jobs = append(jobs, *j)
				continue
			case s.Dialect == DialectBash:
				p.Warnf("jobs: %s: no such job", name)
				status = 1
			case s.almquist():
				p.Warnf("jobs: No such job: %s", name)
				return 2
			default:
				p.Warnf("jobs: no such job")
				status = 1
			}
		}
	}
	for i := range jobs {
		if pids {
			p.Printf("%d\n", jobs[i].PID)
		} else {
			s.showJob(p.Stdout, &jobs[i])
		}
	}
	for i := range jobs {
		if jobs[i].ended() && !pids {
			s.forget(jobs[i].PID)
		}
	}
	return status
}

// jobText renders the command of a job as the shell shows it. Bash writes
// some compound commands in a way of its own.
func (s *Shell) jobText(st *syntax.Stmt) string {
	shown := *st
	shown.Background = false
	render := func(node syntax.Node) string {
		var b strings.Builder
		if err := syntax.NewPrinter(syntax.SingleLine(true), syntax.SpaceRedirects(s.Dialect == DialectBash)).Print(&b, node); err != nil {
			return source(st.Cmd)
		}
		return strings.TrimSpace(b.String())
	}
	list := func(stmts []*syntax.Stmt) string {
		parts := make([]string, len(stmts))
		for i, st := range stmts {
			parts[i] = s.jobText(st)
		}
		return strings.Join(parts, "; ")
	}
	var text string
	bash := s.Dialect == DialectBash
	switch c := st.Cmd.(type) {
	case *syntax.Subshell:
		text = "(" + list(c.Stmts) + ")"
		if bash {
			text = "( " + list(c.Stmts) + " )"
		}
	case *syntax.Block:
		text = list(c.Stmts)
		if bash {
			text = "{ " + text + "; }"
		}
	case *syntax.WhileClause:
		word := "while "
		if c.Until {
			word = "until "
		}
		text = word + list(c.Cond) + "; do " + list(c.Do) + "; done"
		if bash {
			text = word + list(c.Cond) + "; do\n    " + list(c.Do) + ";\ndone"
		}
	default:
		if !bash {
			shown.Redirs = nil
		}
		return render(&shown)
	}
	if bash {
		parts := []string{text}
		for _, r := range st.Redirs {
			parts = append(parts, render(&syntax.Stmt{Redirs: []*syntax.Redirect{r}}))
		}
		text = strings.Join(parts, " ")
	}
	return text
}
