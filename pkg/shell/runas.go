package shell

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Identity is the account and surroundings a program such as su or sudo
// starts another program with.
type Identity struct {
	Env   map[string]string // its whole environment
	User  string
	Group string
	Dir   string
}

// Child returns the running program as a process able to start others, the
// way env(1), nohup(1), and xargs(1) do, in the environment env. It keeps the
// program's streams, which the caller may replace, and everything the
// session hooks into its shells, such as connections to /dev/tcp.
func (p *Proc) Child(env map[string]string) *Shell {
	c := p.Sh.sub(true)
	c.PID, c.Params = p.PID, p.Args
	c.Stdin, c.Stdout, c.Stderr = p.Stdin, p.Stdout, p.Stderr
	if p.Terminal() && p.Stdin == p.Sh.Stdin {
		c.TTY, c.flushCommand = p.Sh.TTY, p.Sh.flushCommand
	}
	c.ancestors = p.Sh.lineage()
	c.interactive, c.cmdString, c.script, c.execReplaced = false, false, false, false
	c.Vars = maps.Clone(env)
	if c.Vars == nil {
		c.Vars = make(map[string]string)
	}
	c.Export = make(map[string]bool, len(c.Vars))
	for k := range c.Vars {
		c.Export[k] = true
	}
	c.initialEnviron = procEnviron(c.Vars)
	if _, ok := c.Vars["PATH"]; !ok {
		c.Vars["PATH"] = "/bin:/usr/bin" // where execvp(3) then looks
	}
	return c
}

// Adopt makes s, a new shell of another machine such as a container, one that
// p started: it gets what the session hooks into its shells, and counts as
// nested in p's. It reports whether s may run, which one nested too deep,
// as by containers that start each other, may not.
func (p *Proc) Adopt(s *Shell) bool {
	from := p.Sh
	s.Unknown, s.OnUnsupported, s.ObserveExec, s.ExecDelay = from.Unknown, from.OnUnsupported, from.ObserveExec, from.ExecDelay
	s.Netcat, s.OpenTCP, s.Resolve = from.Netcat, from.OpenTCP, from.Resolve
	s.depth = from.depth + 1
	return s.depth < maxDepth
}

// SetPrompt gives the interactive bash shells started from s the prompt fn
// returns, in place of the one of the shell s comes from.
func (s *Shell) SetPrompt(fn func(*Shell) string) { s.promptFn = fn }

// As is Child for a program that starts others as id, as su(1) and sudo(8)
// do. With a terminal, an interactive shell started from it reads the user's
// keystrokes. The caller's own identity and directory do not change.
func (p *Proc) As(id Identity) *Shell {
	env := maps.Clone(id.Env)
	if env == nil {
		env = make(map[string]string)
	}
	env["PWD"] = id.Dir
	c := p.Child(env)
	fsys := *p.Sh.FS
	fsys.User, fsys.Group, fsys.ProcSelf, fsys.ShellPID = id.User, id.Group, nil, p.PID
	fsys.ShellEnviron = c.initialEnviron
	c.FS, c.Dir = &fsys, id.Dir
	c.owner = "root" // such programs are set-user-ID root
	return c
}

// Exec runs the program at name, which is looked up on PATH unless it holds
// a slash, with the argument vector args and returns its exit status. Unlike
// a command line, args[0] need not name the program: login(1) and su(1) pass
// "-bash".
func (s *Shell) Exec(ctx context.Context, name string, args []string) int {
	f := fds{in: s.Stdin, out: s.Stdout, err: s.Stderr}
	return s.wrote(f, name, false, s.execNamed(ctx, name, args, s.env(), f))
}

// CanRun reports why Exec could not run name: vfs.ErrNotExist, vfs.ErrPerm,
// or nil if it could.
func (s *Shell) CanRun(name string) error {
	_, program, err := s.lookPathResolved(name, s.Vars["PATH"])
	if err != nil {
		if errors.Is(err, vfs.ErrIsDir) || errors.Is(err, vfs.ErrPerm) {
			return vfs.ErrPerm
		}
		return vfs.ErrNotExist
	}
	if n, err := s.FS.Stat(program); err != nil || !s.canExecute(program, n.Mode) {
		return vfs.ErrPerm
	}
	return nil
}

// lineage returns the session's processes from its login shell to s itself.
func (s *Shell) lineage() []VirtualProc {
	user, ppid := s.FS.User, 0
	if s.owner != "" {
		user = s.owner
	}
	if n := len(s.ancestors); n > 0 {
		ppid = s.ancestors[n-1].PID
	}
	name := strings.TrimPrefix(s.Params[0], "-")
	return append(slices.Clip(s.ancestors), VirtualProc{
		PID: s.PID, PPID: ppid, User: user, Cmd: name[strings.LastIndexByte(name, '/')+1:], Args: strings.Join(s.Params, " "),
	})
}

// Lineage returns the processes that led to p, the session's login shell
// first and p's parent last. The login shell's PPID is 0.
func (p *Proc) Lineage() []VirtualProc { return p.Sh.lineage() }

// HasProgram reports whether name is a program on s's PATH.
func (s *Shell) HasProgram(name string) bool {
	_, err := s.lookPath(name)
	return err == nil
}
