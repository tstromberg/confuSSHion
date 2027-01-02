package shell

import (
	"context"
	"errors"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"io/fs"
	"maps"
	"mvdan.cc/sh/v3/syntax"
	"path"
	"slices"
	"strings"
	"time"
)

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
		return s.substStatus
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
		status := b(ctx, &Proc{Sh: s, Args: args, Env: s.env(), Stdin: f.in, Stdout: f.out, Stderr: f.err, PID: s.PID})
		return s.wrote(f, args[0], true, status)
	}
	env := s.env()
	maps.Copy(env, vars)
	return s.exec(ctx, args, env, f)
}

// exec runs the program named by args[0].
func (s *Shell) exec(ctx context.Context, args []string, env map[string]string, f fds) int {
	return s.wrote(f, args[0], false, s.execNamed(ctx, args[0], args, env, f))
}

// execNamed runs the program name with the argument vector args.
func (s *Shell) execNamed(ctx context.Context, name string, args []string, env map[string]string, f fds) int {
	searchPath := s.Vars["PATH"]
	if commandPath, ok := env["PATH"]; ok {
		searchPath = commandPath
	}
	origPath, progPath, err := s.lookPathResolved(name, searchPath)
	if err != nil {
		return s.notFound(f, name, err)
	}
	node, err := s.FS.Stat(progPath)
	if err != nil {
		s.errorf(f.err, "%s: No such file or directory", name)
		return s.ExecFailureStatus(127)
	}
	if !s.canExecute(progPath, node.Mode) {
		return s.notFound(f, name, vfs.ErrPerm)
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
	if err != nil {
		return s.notFound(f, name, vfs.ErrPerm)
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
		return s.ExecFailureStatus(127)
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
			Environ: procEnviron(proc.Env),
			Exe:     proc.Path,
		}
		defer func() { s.FS.ProcSelf = prev }()
	}
	if s.ObserveExec == nil {
		return fn(ctx, proc)
	}
	started := time.Now()
	status := fn(ctx, proc)
	s.ObserveExec(proc, started, status)
	return status
}

func procEnviron(env map[string]string) string {
	var environ strings.Builder
	for _, key := range slices.Sorted(maps.Keys(env)) {
		environ.WriteString(key)
		environ.WriteByte('=')
		value, _, _ := strings.Cut(env[key], "\x00")
		environ.WriteString(value)
		environ.WriteByte(0)
	}
	return environ.String()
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
		return s.ExecFailureStatus(126)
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
	_, realPath, err := s.lookPathResolved(name, s.Vars["PATH"])
	return realPath, err
}

func (s *Shell) lookPathResolved(name, searchPath string) (origPath, realPath string, err error) {
	if strings.Contains(name, "/") {
		return s.fileExt(s.abs(name))
	}
	var firstMatch, firstResolved string
	for dir := range strings.SplitSeq(searchPath, ":") {
		cand, resolved, err := s.fileExt(s.abs(path.Join(dir, name)))
		if err != nil {
			continue
		}
		node, err := s.FS.Stat(resolved)
		if err != nil {
			continue
		}
		if s.canExecute(resolved, node.Mode) {
			return cand, resolved, nil
		}
		if firstMatch == "" {
			firstMatch, firstResolved = cand, resolved
		}
	}
	// Preserve the first match for lookup builtins and for the execution
	// error when PATH contains files by this name but none can be run.
	if firstMatch != "" {
		return firstMatch, firstResolved, nil
	}
	return "", "", vfs.ErrNotExist
}

func (s *Shell) canExecute(program string, mode fs.FileMode) bool {
	// Root can ignore ownership, but a regular file needs at least one
	// execute bit even for root.
	return mode&0o111 != 0 && s.FS.Access(program, 1) == nil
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
	return runSubShell(ctx, p, DialectBash, "")
}

// Sh is /usr/bin/sh (ksh93 on Solaris 11.2) as a program.
func Sh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectKsh, "")
}

// POSIXSh is BSD /bin/sh (or OpenBSD /bin/ksh) as a program.
func POSIXSh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectPOSIX, "")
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
	s.cmdString, s.fromStdin = true, false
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
	if orig, _, err := s.lookPathResolved(name, s.Vars["PATH"]); err == nil {
		return orig
	}
	return name
}

// DashSh is the Debian Almquist shell, /bin/sh on Debian and Ubuntu, as a
// program.
func DashSh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectDash, "")
}

// AshSh is the FreeBSD Almquist shell, /bin/sh on FreeBSD and DragonFly, as
// a program.
func AshSh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectAsh, "")
}

// BusyBoxSh is BusyBox ash/sh as a program.
func BusyBoxSh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectBusyBox, "")
}

// BusyBoxShWithBanner starts ash from a build that announces interactive shells.
func BusyBoxShWithBanner(banner string) Command {
	return func(ctx context.Context, p *Proc) int {
		return runSubShell(ctx, p, DialectBusyBox, banner)
	}
}

func hasBusyBox(fsys *vfs.FS) bool {
	if fsys == nil {
		return false
	}
	_, err := fsys.Stat("/bin/busybox")
	return err == nil
}

// ExecFailureStatus adapts a shell-generated command lookup or execution
// failure to the shell's conventions.
func (s *Shell) ExecFailureStatus(status int) int {
	if s.Dialect == DialectCsh || (s.ultrix && s.Dialect == DialectPOSIX) {
		return 1
	}
	return status
}

// notFound reports that the program name could not be found or run, as the
// shell words it, and returns the resulting status.
func (s *Shell) notFound(f fds, name string, err error) int {
	switch {
	case s.Dialect == DialectCsh:
		printf(f.err, "%s: %s\n", name, cshExecError(err))
		return s.ExecFailureStatus(127)
	case errors.Is(err, vfs.ErrPerm):
		switch s.Dialect {
		case DialectBash, DialectDash, DialectAsh, DialectBusyBox:
			s.errorf(f.err, "%s: Permission denied", name)
		default:
			s.errorf(f.err, "%s: cannot execute", name)
		}
		return s.ExecFailureStatus(126)
	case strings.Contains(name, "/") && errors.Is(err, vfs.ErrIsDir):
		if s.Dialect == DialectDash || s.Dialect == DialectAsh || s.Dialect == DialectBusyBox {
			s.errorf(f.err, "%s: Permission denied", name)
		} else {
			s.errorf(f.err, "%s: %s", name, s.isDirText())
		}
		return s.ExecFailureStatus(126)
	case s.Dialect != DialectBash:
		s.errorf(f.err, "%s: %s", name, s.notFoundWords())
	case strings.Contains(name, "/"):
		s.errorf(f.err, "%s: No such file or directory", name)
	default:
		s.errorf(f.err, "%s: command not found", name)
	}
	return s.ExecFailureStatus(127)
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
