package posixcmd

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"maps"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Exit statuses of a program that runs another, as POSIX has them for
// env(1), nice(1), nohup(1), and xargs(1).
const (
	exitCannotRun = 126
	exitNotFound  = 127
)

// wrapper is a system's variety of the programs that run another program.
type wrapper struct {
	nohup  string // what nohup prints on sending output to the file %
	flavor cmdFlavor
}

var (
	solarisWrapper = wrapper{"Sending output to %", cmdFlavorSolaris}
	gnuWrapper     = wrapper{"", cmdFlavorGNU} // which has more to say
	busyBoxWrapper = wrapper{"nohup: appending output to %", cmdFlavorBusyBox}
	bsdWrapper     = wrapper{"appending output to %", cmdFlavorBSD}
	netBSDWrapper  = wrapper{"sending output to %", cmdFlavorBSD}
)

// commands adds w's programs to portable.
func (w wrapper) commands(portable map[string]shell.Command) {
	maps.Copy(portable, map[string]shell.Command{
		"env": w.env, "ionice": w.ionice, "nice": w.nice, "nohup": w.runNohup, "screen": w.screen, "setsid": w.setsid,
		"stdbuf": w.stdbuf, "timeout": w.timeout, "tmux": w.tmux, "xargs": w.xargs,
	})
}

// CmdNetBSDNohup implements nohup(1) as NetBSD and OpenBSD word it.
func CmdNetBSDNohup(ctx context.Context, p *shell.Proc) int { return netBSDWrapper.runNohup(ctx, p) }

// start runs args as c, a child of p. If there is no such program, or it may
// not be run, start says so on errs as the system's own does.
func (w wrapper) start(ctx context.Context, p *shell.Proc, c *shell.Shell, args []string, errs io.Writer) int {
	err := c.CanRun(args[0])
	if err == nil {
		return c.Exec(ctx, args[0], args)
	}
	tool, name := path.Base(p.Args[0]), args[0]
	why, status := "No such file or directory", exitNotFound
	if errors.Is(err, vfs.ErrPerm) {
		why, status = "Permission denied", exitCannotRun
	}
	switch {
	case tool == "xargs":
	case w.flavor == cmdFlavorBusyBox:
		name = "can't execute '" + name + "'"
	case tool == "timeout" && w.flavor == cmdFlavorBSD:
		name = "exec(" + name + ")"
	case tool == "stdbuf" && w.flavor == cmdFlavorBSD:
		status = 2
	case tool == "setsid" || tool == "ionice": // util-linux
		name = "failed to execute " + name
	case tool == "nohup" && w.flavor == cmdFlavorGNU:
		name = "failed to run command '" + name + "'"
	case tool == "timeout" || tool == "stdbuf":
		name = "failed to run command " + quote(p, name)
	case w.flavor == cmdFlavorGNU: // env and nice
		name = quote(p, name)
	default:
	}
	_, _ = io.WriteString(errs, tool+": "+name+": "+why+"\n") //nolint:errcheck // nowhere to report it
	return status
}

// quote is GNU's quote, which uses the locale's quotation marks.
func quote(p *shell.Proc, s string) string {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := strings.ToUpper(p.Env[k]); v != "" {
			if strings.Contains(v, "UTF-8") || strings.Contains(v, "UTF8") {
				return "‘" + s + "’"
			}
			break
		}
	}
	return "'" + s + "'"
}

// operands returns the arguments after a wrapper's own options, of which
// those in valued take the next argument as their value.
func operands(args []string, valued ...string) []string {
	for i := 1; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "--":
			return args[i+1:]
		case slices.Contains(valued, arg):
			i++
		case !strings.HasPrefix(arg, "-") || arg == "-":
			return args[i:]
		default: // an option complete in itself
		}
	}
	return nil
}

// misused reports msg, if not empty, and GNU's pointer to the help.
func misused(p *shell.Proc, msg string, status int) int {
	if msg != "" {
		p.Errorf("%s: %s", p.Args[0], msg)
	}
	p.Errorf("Try '%s --help' for more information.", p.Args[0])
	return status
}

// runNohup implements nohup(1), which moves only the streams that lead to a
// terminal.
func (w wrapper) runNohup(ctx context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		switch w.flavor {
		case cmdFlavorGNU:
			return misused(p, "missing operand", 125)
		case cmdFlavorBSD:
			if w == netBSDWrapper {
				p.Errorf("usage: nohup utility [argument ...]")
			} else {
				p.Errorf("usage: nohup [--] utility [arguments]")
			}
			return exitNotFound
		case cmdFlavorBusyBox:
			p.Errorf("Usage: nohup PROG ARGS\n\nRun PROG immune to hangups, with output to a non-tty")
			return exitNotFound
		default:
			p.Errorf("usage: nohup command [argument ...]")
			return 1
		}
	}
	c := p.Child(p.Env)
	c.TTY = nil
	in, out, errs := p.StdinIsTerminal(), p.StdoutIsTerminal(), p.StderrIsTerminal()
	if in {
		c.Stdin = strings.NewReader("")
	}
	if !out {
		if w.flavor == cmdFlavorGNU {
			switch {
			case in && errs:
				p.Errorf("nohup: ignoring input and redirecting stderr to stdout")
			case in:
				p.Errorf("nohup: ignoring input")
			case errs:
				p.Errorf("nohup: redirecting stderr to stdout")
			default: // nothing to do
			}
		}
		if errs {
			c.Stderr = p.Stdout
		}
		return w.start(ctx, p, c, args, p.Stderr)
	}

	// Try the working directory, then the home directory.
	name := "nohup.out"
	err := p.Sh.FS.WriteFile(p.Abs(name), nil, 0o600, true)
	if home := p.Env["HOME"]; err != nil && home != "" {
		if w.flavor == cmdFlavorGNU {
			p.Errorf("nohup: failed to open 'nohup.out': %s", strerror(err))
		}
		name = path.Join(home, name)
		err = p.Sh.FS.WriteFile(name, nil, 0o600, true)
	}
	if err != nil {
		switch w.flavor {
		case cmdFlavorGNU:
			p.Errorf("nohup: failed to open '%s': %s", name, strerror(err))
			return 125
		case cmdFlavorBSD:
			p.Errorf("nohup: can't open a nohup.out file")
		case cmdFlavorBusyBox:
			p.Errorf("nohup: can't open '%s': %s", name, strerror(err))
		default:
			p.Errorf("nohup: cannot open/create nohup.out: %s", strerror(err))
			return exitCannotRun
		}
		return exitNotFound
	}
	switch {
	case w.flavor != cmdFlavorGNU:
		p.Errorf("%s", strings.Replace(w.nohup, "%", name, 1))
	case in:
		p.Errorf("nohup: ignoring input and appending output to '%s'", name)
	default:
		p.Errorf("nohup: appending output to '%s'", name)
	}
	var file bytes.Buffer
	c.Stdout = &file
	if errs {
		c.Stderr = &file
	}
	status := w.start(ctx, p, c, args, p.Stderr)
	if file.Len() > 0 {
		// A full disk fails the program's writes, which it alone could report.
		_ = p.Sh.FS.WriteFile(p.Abs(name), file.Bytes(), 0o600, true) //nolint:errcheck // as above
	}
	return status
}

// strerror words a failure to open a file.
func strerror(err error) string {
	switch {
	case errors.Is(err, vfs.ErrPerm):
		return "Permission denied"
	case errors.Is(err, vfs.ErrIsDir):
		return "Is a directory"
	case errors.Is(err, vfs.ErrNoSpace):
		return "No space left on device"
	case errors.Is(err, vfs.ErrReadOnly):
		return "Read-only file system"
	default:
		return "No such file or directory"
	}
}

// env implements env(1).
func (w wrapper) env(ctx context.Context, p *shell.Proc) int {
	env, dir, end := maps.Clone(p.Env), "", "\n"
	if env == nil {
		env = make(map[string]string)
	}
	args := slices.Clone(p.Args[1:])
	for len(args) > 0 {
		arg := args[0]
		name, value, long := strings.Cut(arg, "=")
		take := func() (string, bool) { // the option's value
			if len(args) < 2 {
				return "", false
			}
			value, args = args[1], args[1:]
			return value, true
		}
		missing := false
		switch {
		case arg == "-i" || arg == "-" || arg == "--ignore-environment":
			clear(env)
		case arg == "-0" || arg == "--null":
			end = "\x00"
		case arg == "-v" || arg == "--debug":
		case arg == "-u" || arg == "-C" || arg == "-S":
			v, ok := take()
			missing = !ok
			switch arg {
			case "-u":
				delete(env, v)
			case "-C":
				dir = v
			default:
				args = append(append(args[:1:1], strings.Fields(v)...), args[1:]...)
			}
		case long && name == "--unset":
			delete(env, value)
		case long && name == "--chdir":
			dir = value
		case long && name == "--split-string" || strings.HasPrefix(arg, "-S"):
			args = append(append(args[:1:1], strings.Fields(cmpOr(value, arg[2:]))...), args[1:]...)
		case strings.HasPrefix(arg, "-u"):
			delete(env, arg[2:])
		case arg == "--":
			args = args[1:]
			fallthrough
		default:
			if strings.HasPrefix(arg, "-") && arg != "--" && w.flavor == cmdFlavorGNU {
				if strings.HasPrefix(arg, "--") {
					return misused(p, "unrecognized option '"+arg+"'", 125)
				}
				return misused(p, "invalid option -- '"+arg[1:2]+"'", 125)
			}
			return w.envRun(ctx, p, env, args, dir, end)
		}
		if missing && w.flavor == cmdFlavorGNU {
			return misused(p, "option requires an argument -- '"+arg[1:]+"'", 125)
		}
		args = args[1:]
	}
	return w.envRun(ctx, p, env, nil, dir, end)
}

// cmpOr returns value, the part of an option after "=", or else joined, the
// part after its letter.
func cmpOr(value, joined string) string {
	if value != "" && !strings.Contains(joined, "=") {
		return value
	}
	return strings.TrimPrefix(joined, "-split-string=")
}

// envRun sets the variables that start args and runs the rest in them, or
// prints them, each followed by end.
func (w wrapper) envRun(ctx context.Context, p *shell.Proc, env map[string]string, args []string, dir, end string) int {
	for len(args) > 0 {
		k, v, ok := strings.Cut(args[0], "=")
		if !ok {
			break
		}
		env[k] = v
		args = args[1:]
	}
	if len(args) == 0 {
		for _, k := range slices.Sorted(maps.Keys(env)) {
			p.Printf("%s=%s%s", k, env[k], end)
		}
		return 0
	}
	c := p.Child(env)
	if dir != "" {
		n, err := p.Sh.FS.Stat(p.Abs(dir))
		if err == nil && !n.Mode.IsDir() {
			p.Errorf("env: cannot change directory to %s: Not a directory", quote(p, dir))
			return 125
		}
		if err != nil {
			p.Errorf("env: cannot change directory to %s: %s", quote(p, dir), strerror(err))
			return 125
		}
		c.Dir = p.Abs(dir)
	}
	return w.start(ctx, p, c, args, p.Stderr)
}

// detach lists args as a process that outlives the session's commands.
func detach(p *shell.Proc, args []string) {
	line := strings.Join(args, " ")
	if name := shell.ExtractCmdName(line); shell.IsLingeringCommand(name) {
		shell.RegisterProc(p.Sh.FS, shell.VirtualProc{PPID: 1, User: p.Sh.FS.User, Cmd: name, Args: line})
	}
}

func (w wrapper) setsid(ctx context.Context, p *shell.Proc) int {
	args := operands(p.Args)
	if len(args) == 0 {
		return misused(p, "no command specified", 1)
	}
	c := p.Child(p.Env)
	if c.CanRun(args[0]) == nil {
		detach(p, args)
	}
	return w.start(ctx, p, c, args, p.Stderr)
}

func (w wrapper) nice(ctx context.Context, p *shell.Proc) int {
	args := operands(p.Args, "-n", "--adjustment")
	if len(args) == 0 {
		if w.flavor == cmdFlavorBSD {
			p.Errorf("usage: nice [-n increment] utility [argument ...]")
			return 1
		}
		p.Printf("0\n")
		return 0
	}
	return w.start(ctx, p, p.Child(p.Env), args, p.Stderr)
}

func (w wrapper) ionice(ctx context.Context, p *shell.Proc) int {
	args := operands(p.Args, "-c", "-n", "-p", "-P", "-u")
	switch {
	case len(args) > 0:
		return w.start(ctx, p, p.Child(p.Env), args, p.Stderr)
	case len(p.Args) > 1 && !slices.ContainsFunc(p.Args, func(s string) bool { return strings.HasPrefix(s, "-p") }):
		return misused(p, "bad usage", 1)
	default:
		p.Printf("none: prio 4\n")
		return 0
	}
}

// stdbuf implements stdbuf(1). Simulated programs have no stream buffers to
// adjust.
func (w wrapper) stdbuf(ctx context.Context, p *shell.Proc) int {
	args := operands(p.Args, "-i", "-o", "-e", "--input", "--output", "--error")
	switch {
	case len(args) > 0 && len(args) == len(p.Args)-1 && w.flavor == cmdFlavorGNU:
		return misused(p, "you must specify a buffering mode option", 125)
	case len(args) > 0:
		return w.start(ctx, p, p.Child(p.Env), args, p.Stderr)
	case w.flavor == cmdFlavorBSD:
		return 0 // as FreeBSD's, given nothing to run
	default:
		return misused(p, "missing operand", 125)
	}
}

// timeout implements timeout(1).
func (w wrapper) timeout(ctx context.Context, p *shell.Proc) int {
	args := operands(p.Args, "-k", "-s", "--kill-after", "--signal")
	if len(args) < 2 {
		if w.flavor == cmdFlavorBSD {
			p.Errorf("Usage: timeout [-f | --foreground] [-k time | --kill-after time] [-p | --preserve-status] " +
				"[-s signal | --signal signal]  [-v | --verbose] <duration> <command> [arg ...]")
			return 1
		}
		return misused(p, "", 125)
	}
	limit, ok := interval(args[0])
	if !ok {
		switch w.flavor {
		case cmdFlavorBusyBox:
			p.Errorf("timeout: invalid number '%s'", args[0])
			return 1
		case cmdFlavorBSD:
			p.Errorf("timeout: duration is not a number")
			return 125
		default:
			return misused(p, "invalid time interval "+quote(p, args[0]), 125)
		}
	}
	args = args[1:]
	if limit == 0 { // no limit
		return w.start(ctx, p, p.Child(p.Env), args, p.Stderr)
	}
	// Simulated sleeps take no time, so see which would have ended first.
	if path.Base(args[0]) == "sleep" && len(args) == 2 {
		if d, ok := interval(args[1]); ok && d > limit {
			return 124
		}
	}
	sub, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	status := w.start(sub, p, p.Child(p.Env), args, p.Stderr)
	if ctx.Err() == nil && errors.Is(sub.Err(), context.DeadlineExceeded) {
		return 124
	}
	return status
}

// interval parses a duration such as "5", "1.5m", or "infinity", reporting a
// limitless one as 0.
func interval(s string) (time.Duration, bool) {
	unit := time.Second
	if s != "" {
		if u, ok := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[s[len(s)-1]]; ok {
			unit, s = u, s[:len(s)-1]
		}
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n < 0 || math.IsNaN(n) {
		return 0, false
	}
	if n *= float64(unit); n >= float64(1<<62) {
		return 0, true
	}
	return time.Duration(n), true
}

// background runs args in a terminal nobody is looking at.
func background(ctx context.Context, p *shell.Proc, args []string) int {
	c := p.Child(p.Env)
	c.TTY, c.Stdin, c.Stdout, c.Stderr = nil, strings.NewReader(""), io.Discard, io.Discard
	if c.CanRun(args[0]) == nil {
		detach(p, args)
		c.Exec(ctx, args[0], args)
	}
	return 0
}

func (w wrapper) screen(ctx context.Context, p *shell.Proc) int {
	var args []string
	list, detached := false, false
	for i := 1; i < len(p.Args) && args == nil; i++ {
		switch arg := p.Args[i]; {
		case arg == "-ls" || arg == "-list":
			list = true
		case strings.HasPrefix(arg, "-") && strings.HasSuffix(arg, "dmS") || arg == "-Sdm":
			detached = true
			i++
		case arg == "-S" || arg == "-X" || arg == "-c" || arg == "-t" || arg == "-T" || arg == "-e" || arg == "-h" || arg == "-p" || arg == "-s":
			i++
		case strings.HasPrefix(arg, "-"):
			detached = detached || strings.Contains(arg, "dm") || arg == "-d" || arg == "-m"
		default:
			args = p.Args[i:]
		}
	}
	switch {
	case list:
		jobs := p.Sh.Jobs()
		if len(jobs) == 0 {
			p.Printf("No Sockets found in /run/screen/S-%s.\n", p.Sh.FS.User)
			return 1
		}
		p.Printf("There are screens on:\n")
		for _, job := range jobs {
			p.Printf("\t%d.%s\t(Detached)\n", job.PID, path.Base(job.Cmd))
		}
		p.Printf("%d Sockets in /run/screen/S-%s.\n", len(jobs), p.Sh.FS.User)
		return 0
	case detached && args != nil:
		return background(ctx, p, args)
	case detached:
		return 0
	case !p.StdoutIsTerminal():
		p.Errorf("Must be connected to a terminal.")
		return 1
	case args != nil:
		return w.start(ctx, p, p.Child(p.Env), args, p.Stderr)
	default:
		return 0
	}
}

func (w wrapper) tmux(ctx context.Context, p *shell.Proc) int {
	command := ""
	if len(p.Args) > 1 {
		command = p.Args[1]
	}
	switch command {
	case "ls", "list-sessions":
		jobs := p.Sh.Jobs()
		if len(jobs) == 0 {
			p.Errorf("no server running on /tmp/tmux-0/default")
			return 1
		}
		for i, job := range jobs {
			p.Printf("%d: 1 windows (created %s) [%s]\n", i, time.Now().UTC().Format(time.ANSIC), path.Base(job.Cmd))
		}
		return 0
	case "", "new", "new-session":
		args := operands(p.Args[min(1, len(p.Args)-1):], "-s", "-n", "-c", "-t", "-x", "-y", "-e", "-F")
		detached := slices.ContainsFunc(p.Args, func(s string) bool {
			return strings.HasPrefix(s, "-") && !strings.HasPrefix(s, "--") && strings.Contains(s, "d")
		})
		if !detached && !p.StdoutIsTerminal() {
			p.Errorf("open terminal failed: not a terminal")
			return 1
		}
		if len(args) == 1 { // a command line for the shell, rather than its arguments
			args = []string{"sh", "-c", args[0]}
		}
		switch {
		case len(args) == 0 || command == "":
			return 0
		case detached:
			return background(ctx, p, args)
		default:
			return w.start(ctx, p, p.Child(p.Env), args, p.Stderr)
		}
	default:
		return 0
	}
}

// maxXargsRuns bounds the programs one xargs starts.
const maxXargsRuns = 1000

// xargsOptions are the options of xargs that matter to a simulated run.
type xargsOptions struct {
	command       []string
	replace       string // the text of command each item takes the place of
	perRun, lines int    // limits on one run's arguments; 0 is none
	delim         byte   // ends each item, if delimited
	delimited     bool
	skipEmpty     bool
	trace         bool
}

// xargsParse parses xargs's command line. It returns a status other than 0
// after reporting a mistake.
func (w wrapper) xargsParse(p *shell.Proc) (*xargsOptions, int) {
	opt := &xargsOptions{command: []string{"echo"}, skipEmpty: w.flavor == cmdFlavorBSD} // others run the program once even so
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if len(arg) < 2 || arg[0] != '-' {
			opt.command = p.Args[i:]
			break
		}
		if arg == "--" {
			if i+1 < len(p.Args) {
				opt.command = p.Args[i+1:]
			}
			break
		}
		name, value, long := strings.Cut(arg, "=")
		if !strings.HasPrefix(arg, "--") {
			name, value = arg[:2], arg[2:]
		}
		if value == "" && !long && len(name) == 2 && strings.ContainsAny(name[1:], "nLIPsdEaJR") {
			i++
			if i >= len(p.Args) {
				p.Errorf("xargs: option requires an argument -- '%s'", name[1:])
				return nil, 1
			}
			value = p.Args[i]
		}
		switch name {
		case "-0", "--null":
			opt.delimited, opt.delim = true, 0
		case "-r", "--no-run-if-empty":
			opt.skipEmpty = true
		case "-t", "--verbose":
			opt.trace = true
		case "-d", "--delimiter":
			opt.delimited, opt.delim = true, '\n'
			if value != "" && value != `\n` {
				opt.delim = value[0]
				if len(value) == 2 && value[0] == '\\' {
					opt.delim = map[byte]byte{'t': '\t', '0': 0, 'r': '\r'}[value[1]]
				}
			}
		case "-I", "-i", "--replace":
			opt.replace = cmp.Or(value, "{}")
		case "-n", "--max-args", "-L", "-l", "--max-lines":
			n, err := strconv.Atoi(cmp.Or(value, "1"))
			if err != nil || n < 1 {
				if w.flavor == cmdFlavorGNU {
					p.Errorf("xargs: invalid number \"%s\" for %s option", value, name)
					return nil, 1
				}
				n = 1
			}
			if name == "-n" || name == "--max-args" {
				opt.perRun = n
			} else {
				opt.lines = n
			}
		default: // has no effect on a simulated run
		}
	}
	return opt, 0
}

// items splits xargs's input. It returns the kind of a quote left open.
func (o *xargsOptions) items(input string) (items []string, unmatched string) {
	switch {
	case o.delimited && input == "":
		return nil, ""
	case o.delimited:
		sep := string([]byte{o.delim})
		return strings.Split(strings.TrimSuffix(input, sep), sep), ""
	case o.replace != "" || o.lines > 0:
		for line := range strings.Lines(input) {
			if line = strings.TrimSpace(line); line != "" {
				items = append(items, line)
			}
		}
		return items, ""
	default:
		return xargsWords(input)
	}
}

// runs returns the command lines to run for items.
func (o *xargsOptions) runs(items []string) [][]string {
	var runs [][]string
	switch {
	case o.replace != "":
		for _, item := range items {
			run := []string{o.command[0]}
			for _, arg := range o.command[1:] {
				run = append(run, strings.ReplaceAll(arg, o.replace, item))
			}
			runs = append(runs, run)
		}
		return runs
	case o.lines > 0:
		for chunk := range slices.Chunk(items, o.lines) {
			run := slices.Clip(o.command)
			for _, line := range chunk {
				words, _ := xargsWords(line)
				run = append(run, words...)
			}
			runs = append(runs, run)
		}
	default:
		for chunk := range slices.Chunk(items, cmp.Or(o.perRun, max(len(items), 1))) {
			runs = append(runs, append(slices.Clip(o.command), chunk...))
		}
	}
	if len(runs) == 0 && !o.skipEmpty {
		runs = [][]string{o.command}
	}
	return runs
}

// xargs implements xargs(1).
func (w wrapper) xargs(ctx context.Context, p *shell.Proc) int {
	opt, status := w.xargsParse(p)
	if status != 0 {
		return status
	}
	raw, err := io.ReadAll(io.LimitReader(p.Stdin, 1<<20))
	if err != nil {
		return 1
	}
	items, unmatched := opt.items(string(raw))
	if unmatched != "" {
		if w.flavor == cmdFlavorGNU {
			p.Errorf("xargs: unmatched %s quote; by default quotes are special to xargs unless you use the -0 option", unmatched)
		} else {
			p.Errorf("xargs: unterminated quote")
		}
		return 1
	}
	runs := opt.runs(items)
	for _, args := range runs[:min(len(runs), maxXargsRuns)] {
		if ctx.Err() != nil {
			break
		}
		if opt.trace {
			p.Errorf("%s", strings.Join(args, " "))
		}
		c := p.Child(p.Env)
		c.TTY, c.Stdin = nil, strings.NewReader("")
		if c.CanRun(args[0]) != nil {
			return w.start(ctx, p, c, args, p.Stderr)
		}
		switch code := w.start(ctx, p, c, args, p.Stderr); {
		case code == 255 && w.flavor != cmdFlavorBSD:
			p.Errorf("xargs: %s: exited with status 255; aborting", args[0])
			return 124
		case code != 0 && (w.flavor == cmdFlavorGNU || w.flavor == cmdFlavorBusyBox):
			status = 123
		case code != 0:
			status = 1
		default:
		}
	}
	return status
}

// xargsWords splits s at blanks outside its quotes, which may not span
// lines. It returns the kind of a quote left open.
func xargsWords(s string) (words []string, unmatched string) {
	var b strings.Builder
	var open byte
	started := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case open != 0 && c == '\n':
			i = len(s) // gives up here
		case open != 0 && c == open:
			open = 0
		case open != 0:
			b.WriteByte(c)
		case c == '\'' || c == '"':
			open, started = c, true
		case c == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
			started = true
		case c == ' ' || c == '\t' || c == '\n':
			if started {
				words = append(words, b.String())
				b.Reset()
				started = false
			}
		default:
			b.WriteByte(c)
			started = true
		}
	}
	switch {
	case open == '\'':
		return words, "single"
	case open != 0:
		return words, "double"
	case started:
		words = append(words, b.String())
	default:
	}
	return words, ""
}
