package shell

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"mvdan.cc/sh/v3/syntax"
)

func (s *Shell) call(ctx context.Context, c *syntax.CallExpr, f fds) int {
	s.steps++
	if s.bourne() {
		return s.bourneCall(ctx, c, f)
	}
	if s.aliasCall(ctx, c, f) {
		return s.Status
	}
	args, err := s.fields(ctx, c.Args)
	if err != nil {
		return s.failed(f.err, err)
	}
	vars := make(map[string]string, len(c.Assigns))
	before := make(map[string]savedVar, len(c.Assigns))
	var order []tracedAssign // as written
	if s.Dialect == DialectAsh && len(c.Assigns) > 1 {
		// Here one does not see what those before it assign.
		c = &syntax.CallExpr{Assigns: slices.Clone(c.Assigns), Args: c.Args}
		for i, assign := range c.Assigns {
			v, err := s.assigned(ctx, assign.Value)
			if err != nil {
				return s.failed(f.err, err)
			}
			settled := *assign
			settled.Value = &syntax.Word{Parts: []syntax.WordPart{&syntax.SglQuoted{Value: v}}}
			c.Assigns[i] = &settled
		}
	}
	for _, assign := range c.Assigns {
		if assign.Name == nil {
			s.unsupported("array_assign", source(assign))
			continue
		}
		name := assign.Name.Value
		var v string
		if assign.Array == nil {
			if v, err = s.assigned(ctx, assign.Value); err != nil {
				return s.failed(f.err, err)
			}
		}
		if s.readonly[name] {
			status := s.assignReadonly(f.err, "", name, len(args) > 0)
			if s.Dialect == DialectBash && len(args) > 0 && !s.posixMode() {
				continue // as it runs the command all the same
			}
			return status
		}
		traced := tracedAssign{name: name, val: v, op: "="}
		if assign.Append {
			traced.op = "+="
		}
		switch {
		case assign.Array != nil:
			traced.val, traced.verbatim = s.elements(assign.Array), true
		case assign.Index != nil:
			traced.name += "[" + arithText(assign.Index) + "]"
		default:
		}
		order = append(order, traced)
		if assign.Array != nil || assign.Index != nil {
			arg := declArg{name: name, val: v, index: assign.Index, arr: assign.Array, assigns: true, appended: assign.Append}
			if err := s.assign(ctx, name, arg); err != nil {
				s.traceCall(order[:len(order)-1], nil)
				return s.failed(f.err, &fatalError{err, false})
			}
			continue
		}
		if v, err = s.attributed(ctx, name, s.Vars[name], v, assign.Append); err != nil {
			return s.failed(f.err, err)
		}
		if _, again := vars[name]; !again {
			old, existed := s.Vars[name]
			before[name] = savedVar{val: old, existed: existed, exported: s.Export[name], arr: s.arrays[name], attrs: s.attrs[name]}
		}
		vars[name] = v
		s.setVar(name, v) // at once, as the next may refer to it
	}
	s.traceCall(order, args)
	if len(args) == 0 {
		if s.option("allexport", false) {
			for name := range vars {
				s.Export[name] = true
			}
		}
		return s.substStatus
	}

	// Otherwise the assignments are for the command alone, unless it is a
	// special builtin.
	if s.Dialect == DialectBash && strings.HasPrefix(args[0], "%") {
		args = append([]string{"fg"}, args...)
	}
	body := s.funcs[args[0]]
	b := s.builtin(args[0])
	if body == nil && b == nil {
		s.restore(before)
		env := s.env()
		maps.Copy(env, vars)
		return s.exec(ctx, args, env, f)
	}
	special := specialBuiltins[args[0]]
	outlast := special && s.strict()
	if body != nil {
		outlast = s.Dialect == DialectKsh && !s.scoped[args[0]]
	}
	if !outlast {
		for name := range vars {
			s.Export[name] = true
		}
		defer s.restore(before)
	}
	if body != nil {
		return s.callFunc(ctx, body, args, f)
	}
	status := b(ctx, &Proc{Sh: s, Args: args, Env: s.env(), Stdin: f.in, Stdout: f.out, Stderr: f.err, PID: s.PID})
	if special && s.strict() && s.endsShell(args[0], status) {
		s.abandon(status)
	}
	return s.wrote(f, args[0], true, status)
}

// elements returns the source of an array, as a trace has it.
func (s *Shell) elements(arr *syntax.ArrayExpr) string {
	words := make([]string, len(arr.Elems))
	for i, elem := range arr.Elems {
		if elem.Index != nil {
			words[i] = "[" + arithText(elem.Index) + "]="
		}
		if elem.Value != nil {
			word := source(elem.Value)
			if s.Dialect == DialectKsh && !strings.ContainsAny(word, "$`") {
				word = s.traceWord(strings.Trim(word, `"'`))
			}
			words[i] += word
		}
	}
	return "(" + strings.Join(words, " ") + ")"
}

// callFunc runs body, the function args[0], with the other args.
func (s *Shell) callFunc(ctx context.Context, body *syntax.Stmt, args []string, f fds) int {
	if s.depth >= maxDepth {
		s.errorf(f.err, "%s: maximum function nesting level exceeded", args[0])
		return 1
	}
	savedParams, loops := s.Params, s.loops
	frames, shellName := s.frames, s.shellName
	if !s.bourne() && s.Dialect != DialectAsh {
		s.loops = 0 // as break does not reach out of a function
	}
	s.Params = append([]string{s.Params[0]}, args[1:]...)
	if s.scoped[args[0]] {
		s.shellName = s.arg0()
		s.Params[0] = args[0]
		s.frames = append(slices.Clone(s.frames), frame{args[0], s.lineno})
	}
	scopes := s.localScopes
	if !s.ksh93 || s.scoped[args[0]] {
		s.localScopes = append(s.localScopes, make(map[string]savedVar))
	}
	funcLine := s.funcLine
	s.funcLine = s.lineBase + int(body.Pos().Line())
	s.calls = append(s.calls, args[0])
	s.depth++
	s.stmt(ctx, body, f)
	s.depth--
	s.calls = s.calls[:len(s.calls)-1]
	if len(s.localScopes) > len(scopes) {
		s.restore(s.localScopes[len(s.localScopes)-1])
		s.localScopes = scopes
	}
	s.frames, s.shellName = frames, shellName
	s.Params, s.ret, s.loops, s.funcLine = savedParams, false, loops, funcLine
	return s.Status
}

// restore gives variables back the values they had.
func (s *Shell) restore(vars map[string]savedVar) {
	for name, old := range vars {
		delete(s.arrays, name)
		if old.arr != nil {
			s.arrays[name] = old.arr
		}
		delete(s.attrs, name)
		if old.attrs != "" {
			s.attrs[name] = old.attrs
		}
		if old.existed {
			s.Vars[name] = old.val
		} else {
			delete(s.Vars, name)
		}
		if old.exported {
			s.Export[name] = true
		} else {
			delete(s.Export, name)
		}
	}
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
	if !strings.Contains(name, "/") && s.Dialect != DialectCsh {
		s.hashed[name]++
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

// V7Sh is 4.3BSD's /bin/sh, the Seventh Edition's Bourne shell, as a program.
func V7Sh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectV7, "")
}

// SVR4Sh is System V's Bourne shell as a program.
func SVR4Sh(ctx context.Context, p *Proc) int {
	return runSubShell(ctx, p, DialectSVR4, "")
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
	if s.Dialect == DialectCsh || s.bourne() {
		return 1
	}
	return status
}

// notFound reports that the program name could not be found or run, as the
// shell words it, and returns the resulting status.
func (s *Shell) notFound(f fds, name string, err error) int {
	switch {
	case s.bourne():
		why := "not found"
		switch {
		case errors.Is(err, vfs.ErrPerm) && s.Dialect == DialectSVR4:
			why = "execute permission denied"
		case errors.Is(err, vfs.ErrPerm), errors.Is(err, vfs.ErrIsDir):
			why = "cannot execute"
		default:
		}
		s.complain(f.err, failure(name, why))
		return 1
	case s.netbsd:
		return s.netbsdNotFound(f, name, err)
	case s.Dialect == DialectCsh:
		printf(f.err, "%s: %s\n", name, cshExecError(err))
		return s.ExecFailureStatus(127)
	case s.ksh93 && (errors.Is(err, vfs.ErrPerm) || errors.Is(err, vfs.ErrIsDir) && strings.Contains(name, "/")):
		why := "Permission denied"
		if errors.Is(err, vfs.ErrIsDir) {
			why = "Is a directory"
		}
		s.errorf(f.err, "%s: cannot execute [%s]", name, why)
		return 126
	case errors.Is(err, vfs.ErrPerm):
		switch s.Dialect {
		case DialectBash, DialectDash, DialectAsh, DialectBusyBox:
			s.errorf(f.err, "%s: Permission denied", name)
		default:
			s.errorf(f.err, "%s: cannot execute", name)
		}
		return s.ExecFailureStatus(126)
	case name == "" && s.Dialect == DialectAsh:
		s.errorf(f.err, ": Permission denied")
		return 126
	case strings.Contains(name, "/") && errors.Is(err, vfs.ErrIsDir):
		if s.almquist() {
			s.errorf(f.err, "%s: Permission denied", name)
		} else {
			s.errorf(f.err, "%s: %s", name, s.isDirText())
		}
		return s.ExecFailureStatus(126)
	case s.Dialect != DialectBash:
		s.errorf(f.err, "%s: %s", name, s.notFoundWords())
	case strings.Contains(name, "/") || s.Vars["PATH"] == "":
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
	if a := s.arrays[name]; a != nil {
		a.elems["0"] = val
	}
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
