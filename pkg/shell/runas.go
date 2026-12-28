package shell

import (
	"context"
	"maps"
	"slices"
	"strings"
)

// Identity is the account and surroundings a program such as su or sudo
// starts another program with.
type Identity struct {
	Env   map[string]string // its whole environment
	User  string
	Group string
	Dir   string
}

// As returns the running program as a process able to start others as id, the
// way su(1) and sudo(8) do. It keeps the program's streams and, if it has
// one, its terminal, so an interactive shell started from it reads the
// user's keystrokes. The caller's own identity and directory do not change.
func (p *Proc) As(id Identity) *Shell {
	c := p.Sh.sub(true)
	fsys := *p.Sh.FS
	fsys.User, fsys.Group, fsys.ProcSelf, fsys.ShellPID = id.User, id.Group, nil, p.PID
	c.FS = &fsys
	c.PID, c.Dir, c.Params = p.PID, id.Dir, p.Args
	c.owner = "root" // such programs are set-user-ID root
	c.Stdin, c.Stdout, c.Stderr = p.Stdin, p.Stdout, p.Stderr
	if p.Terminal() && p.Stdin == p.Sh.Stdin {
		c.TTY, c.flushCommand = p.Sh.TTY, p.Sh.flushCommand
	}
	c.ancestors = p.Sh.lineage()
	c.interactive, c.cmdString, c.script, c.execReplaced = false, false, false, false
	c.Vars = maps.Clone(id.Env)
	if c.Vars == nil {
		c.Vars = make(map[string]string)
	}
	c.Vars["PWD"] = id.Dir
	c.Export = make(map[string]bool, len(c.Vars))
	for k := range c.Vars {
		c.Export[k] = true
	}
	c.initialEnviron = procEnviron(c.Vars)
	fsys.ShellEnviron = c.initialEnviron
	return c
}

// Exec runs the program at name, which is looked up on PATH unless it holds
// a slash, with the argument vector args and returns its exit status. Unlike
// a command line, args[0] need not name the program: login(1) and su(1) pass
// "-bash".
func (s *Shell) Exec(ctx context.Context, name string, args []string) int {
	return s.execNamed(ctx, name, args, s.env(), fds{in: s.Stdin, out: s.Stdout, err: s.Stderr})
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
