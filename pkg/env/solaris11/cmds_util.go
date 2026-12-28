package solaris11

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// cmdStat implements Solaris 11.2 /usr/bin/stat (GNU coreutils), supporting
// `-c <format>` / `--format` as well as default multi-line output.
func (e *Env) cmdStat(_ context.Context, proc *shell.Proc) int {
	deref := false
	format := ""
	var files []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-L" || arg == "--dereference":
			deref = true
		case (arg == "-c" || arg == "--format") && i+1 < len(proc.Args):
			i++
			format = proc.Args[i]
		case strings.HasPrefix(arg, "-c") && len(arg) > 2:
			format = arg[2:]
		case strings.HasPrefix(arg, "--format="):
			format = strings.TrimPrefix(arg, "--format=")
		case strings.HasPrefix(arg, "-"):
		default:
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		proc.Errorf("stat: missing operand")
		return 1
	}
	status := 0
	for _, name := range files {
		abs := proc.Abs(name)
		var node vfs.Node
		var err error
		if deref {
			node, err = proc.Sh.FS.Stat(abs)
		} else {
			node, err = proc.Sh.FS.Lstat(abs)
		}
		if err != nil {
			proc.Errorf("stat: cannot stat '%s': %s", name, vfsErrMsg(err))
			status = 1
			continue
		}
		if format != "" {
			proc.Printf("%s\n", e.formatStat(proc.Sh.FS, format, name, node))
			continue
		}
		uid, gid := e.nodeIDs(proc.Sh.FS, node)
		proc.Printf("  File: '%s'\n", name)
		proc.Printf("  Size: %-15d Blocks: %-10d IO Block: 8192   %s\n", node.Size, (node.Size+511)/512, statFileType(node.Mode))
		proc.Printf("Access: (%04o/%s)  Uid: (%5d/%8s)   Gid: (%5d/%8s)\n",
			unixcmd.Permissions(node.Mode), formatMode(node.Mode), uid, defaultRoot(node.Owner), gid, defaultRoot(node.Group))
		proc.Printf("Modify: %s\n", node.MTime.UTC().Format("2006-01-02 15:04:05.000000000 +0000"))
	}
	return status
}

func (e *Env) formatStat(fsys *vfs.FS, spec, name string, node vfs.Node) string {
	uid, gid := e.nodeIDs(fsys, node)
	owner := defaultRoot(node.Owner)
	group := defaultRoot(node.Group)
	var out strings.Builder
	for i := 0; i < len(spec); i++ {
		if spec[i] != '%' || i+1 >= len(spec) {
			out.WriteByte(spec[i])
			continue
		}
		i++
		switch spec[i] {
		case 'u':
			out.WriteString(strconv.Itoa(uid))
		case 'g':
			out.WriteString(strconv.Itoa(gid))
		case 'U':
			out.WriteString(owner)
		case 'G':
			out.WriteString(group)
		case 's':
			out.WriteString(strconv.FormatInt(node.Size, 10))
		case 'a':
			fmt.Fprintf(&out, "%o", unixcmd.Permissions(node.Mode))
		case 'A':
			out.WriteString(formatMode(node.Mode))
		case 'F':
			out.WriteString(statFileType(node.Mode))
		case 'n':
			out.WriteString(name)
		case 'N':
			fmt.Fprintf(&out, "'%s'", name)
		case 'Y':
			out.WriteString(strconv.FormatInt(node.MTime.UTC().Unix(), 10))
		case 'y':
			out.WriteString(node.MTime.UTC().Format("2006-01-02 15:04:05.000000000 +0000"))
		case 'h':
			out.WriteString("1")
		case '%':
			out.WriteByte('%')
		default:
			out.WriteByte('%')
			out.WriteByte(spec[i])
		}
	}
	return out.String()
}

func (e *Env) nodeIDs(fsys *vfs.FS, node vfs.Node) (uid, gid int) {
	owner := defaultRoot(node.Owner)
	if fsInfo, ok := shell.ResolveIDFromFS(fsys, owner); ok {
		uid = fsInfo.UID
		gid = fsInfo.GID
	} else if u, ok := e.LookupUser(owner); ok {
		uid = u.UID
		gid = u.GID
	}
	if node.Group != "" {
		if g, ok := resolveGroupIDFromFS(fsys, node.Group); ok {
			gid = g
		} else {
			for _, u := range e.Users {
				if u.Group == node.Group {
					gid = u.GID
					break
				}
			}
		}
	}
	return uid, gid
}

func resolveGroupIDFromFS(fsys *vfs.FS, group string) (int, bool) {
	if group == "" {
		return 0, false
	}
	if gid, err := strconv.Atoi(group); err == nil {
		return gid, true
	}
	if fsys == nil {
		return 0, false
	}
	raw, err := fsys.ReadFile("/etc/group")
	if err != nil {
		return 0, false
	}
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		f := strings.Split(trimmed, ":")
		if len(f) < 3 || f[0] != group {
			continue
		}
		if gid, convErr := strconv.Atoi(f[2]); convErr == nil {
			return gid, true
		}
	}
	return 0, false
}

func statFileType(mode fs.FileMode) string {
	switch {
	case mode.IsDir():
		return "directory"
	case mode&fs.ModeSymlink != 0:
		return "symbolic link"
	case mode&fs.ModeCharDevice != 0:
		return "character special file"
	case mode&fs.ModeDevice != 0:
		return "block special file"
	case mode&fs.ModeNamedPipe != 0:
		return "fifo"
	case mode&fs.ModeSocket != 0:
		return "socket"
	default:
		return "regular file"
	}
}

func defaultRoot(s string) string {
	if s == "" {
		return "root"
	}
	return s
}

// cmdReadlink implements Solaris 11.2 /usr/bin/readlink (GNU coreutils).
func cmdReadlink(_ context.Context, proc *shell.Proc) int {
	canonical := false
	noNewline := false
	var files []string
	for _, arg := range proc.Args[1:] {
		switch arg {
		case "-f", "-e", "-m", "--canonicalize", "--canonicalize-existing", "--canonicalize-missing":
			canonical = true
		case "-n", "--no-newline":
			noNewline = true
		default:
			if strings.HasPrefix(arg, "-") {
				continue
			}
			files = append(files, arg)
		}
	}
	if len(files) == 0 {
		proc.Errorf("readlink: missing operand")
		return 1
	}
	status := 0
	for _, name := range files {
		abs := proc.Abs(name)
		var resolved string
		if canonical {
			rp, err := proc.Sh.FS.Real(abs)
			if err != nil {
				status = 1
				continue
			}
			resolved = rp
		} else {
			node, err := proc.Sh.FS.Lstat(abs)
			if err != nil || node.Mode&fs.ModeSymlink == 0 {
				status = 1
				continue
			}
			resolved = node.Target
		}
		if noNewline {
			proc.Printf("%s", resolved)
		} else {
			proc.Printf("%s\n", resolved)
		}
	}
	return status
}

// ProcessInfo describes a persona process entry for pgrep/pkill/killall.
type ProcessInfo struct {
	Cmd  string
	Args string
	User string
	PID  int
	PPID int
}

type pgrepOpts struct {
	signal     string
	users      []string
	fullMatch  bool
	exact      bool
	listName   bool
	ignoreCase bool
}

func parsePgrepArgs(args []string, exactDefault bool) (opts pgrepOpts, patterns []string) {
	opts = pgrepOpts{exact: exactDefault, signal: "TERM"}
	endOpts := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "--") {
			i = parsePgrepLongOpt(arg, args, i, &opts)
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			if exactDefault && arg == "-s" && i+1 < len(args) {
				i++
				opts.signal = normalizeSignal(args[i])
				continue
			}
			if (arg == "-u" || arg == "-U") && i+1 < len(args) {
				i++
				opts.users = append(opts.users, strings.Split(args[i], ",")...)
				continue
			}
			if isPgrepValOpt(arg) && i+1 < len(args) {
				i++
				continue
			}
			if isSignalFlag(arg[1:]) {
				opts.signal = normalizeSignal(arg[1:])
			} else {
				parsePgrepShortCluster(arg[1:], &opts)
			}
			continue
		}
		patterns = append(patterns, arg)
	}
	return opts, patterns
}

func parsePgrepLongOpt(arg string, args []string, idx int, opts *pgrepOpts) int {
	if val, ok := strings.CutPrefix(arg, "--signal="); ok {
		opts.signal = normalizeSignal(val)
		return idx
	}
	switch arg {
	case "--full":
		opts.fullMatch = true
	case "--exact":
		opts.exact = true
	case "--list-name", "--list-full":
		opts.listName = true
	case "--ignore-case":
		opts.ignoreCase = true
	case "--signal":
		if idx+1 < len(args) {
			opts.signal = normalizeSignal(args[idx+1])
			return idx + 1
		}
	case "--uid", "--euid":
		if idx+1 < len(args) {
			opts.users = append(opts.users, strings.Split(args[idx+1], ",")...)
			return idx + 1
		}
	case "--parent":
		if idx+1 < len(args) {
			return idx + 1
		}
	default:
	}
	return idx
}

func parsePgrepShortCluster(flags string, opts *pgrepOpts) {
	for j := range len(flags) {
		switch flags[j] {
		case 'f':
			opts.fullMatch = true
		case 'x':
			opts.exact = true
		case 'l', 'a':
			opts.listName = true
		case 'i', 'I':
			opts.ignoreCase = true
		default:
		}
	}
}

// NewPgrepCommand returns pgrep, pkill, killall, and pidof over a Linux
// persona's process table.
func NewPgrepCommand(procs unixcmd.Procs) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		rows := procs(p)
		infos := make([]ProcessInfo, len(rows))
		for i := range rows {
			infos[i] = ProcessInfo{
				PID:  rows[i].PID,
				PPID: rows[i].PPID,
				User: rows[i].User,
				Cmd:  rows[i].Cmd,
				Args: rows[i].Args,
			}
		}
		return RunPgrepPkill(p, infos)
	}
}

// RunPgrepPkill implements loose POSIX/BSD/GNU pgrep, pkill, and killall
// semantics against shell background jobs and persona processes without
// requiring an LLM fallback.
func RunPgrepPkill(proc *shell.Proc, procs []ProcessInfo) int {
	cmdName := path.Base(proc.Args[0])
	if proc.Path != "" {
		cmdName = path.Base(proc.Path)
	}
	if cmdName == "pidof" {
		return runPidof(proc, procs)
	}
	isKill := cmdName == "pkill" || cmdName == "killall"
	isKillall := cmdName == "killall"
	opts, patterns := parsePgrepArgs(proc.Args[1:], isKillall)
	if len(patterns) == 0 {
		proc.Errorf("Usage: %s [-flnovx] pattern", cmdName)
		return 2
	}

	res, err := compilePgrepPatterns(patterns, isKillall, opts.ignoreCase)
	if err != nil {
		proc.Errorf("%s: invalid pattern: %v", cmdName, err)
		return 2
	}

	sess := newPgrepSession(proc, procs, isKill, opts.signal)

	matched := false
	killSession := false
	seenPID := map[int]bool{proc.PID: true} // pgrep never matches itself
	for _, vp := range shell.ListProcs(proc.Sh.FS) {
		seenPID[vp.PID] = true
		if len(opts.users) > 0 && vp.User != "" && !slices.Contains(opts.users, vp.User) {
			continue
		}
		if matchPgrepTarget(vp.Cmd, vp.Args, patterns, res, opts) {
			matched = true
			emitPgrepMatch(proc, vp.PID, vp.Args, isKill, opts.listName, false)
		}
	}
	if sess.fatalDaemon && matched {
		shell.KillProcs(proc.Sh.FS, func(vp shell.VirtualProc) bool {
			if len(opts.users) > 0 && vp.User != "" && !slices.Contains(opts.users, vp.User) {
				return false
			}
			return matchPgrepTarget(vp.Cmd, vp.Args, patterns, res, opts)
		})
	}
	for _, job := range proc.Sh.Jobs() {
		if seenPID[job.PID] {
			continue
		}
		seenPID[job.PID] = true
		if len(opts.users) > 0 && !slices.Contains(opts.users, proc.Sh.FS.User) {
			continue
		}
		if matchPgrepTarget(path.Base(job.Cmd), job.Cmd, patterns, res, opts) {
			matched = true
			emitPgrepMatch(proc, job.PID, job.Cmd, isKill, opts.listName, sess.fatalDaemon)
		}
	}
	for i := range procs {
		pr := &procs[i]
		if seenPID[pr.PID] {
			continue
		}
		if len(opts.users) > 0 && pr.User != "" && !slices.Contains(opts.users, pr.User) {
			continue
		}
		if matchPgrepTarget(pr.Cmd, pr.Args, patterns, res, opts) {
			matched = true
			emitPgrepMatch(proc, pr.PID, pr.Cmd, isKill, opts.listName, false)
			if isKill && sess.killsSession(proc, pr) {
				killSession = true
			}
		}
	}
	if killSession {
		proc.Sh.Exited = true
	}
	if matched {
		return 0
	}
	return 1
}

type pgrepSession struct {
	ancestors     map[int]bool
	hasSessionSSH bool
	isTelnet      bool
	fatalDaemon   bool
	fatalShell    bool
}

func newPgrepSession(proc *shell.Proc, procs []ProcessInfo, isKill bool, sig string) pgrepSession {
	ancestors, hasSessionSSH := findSessionAncestors(proc, procs)
	svc, _ := proc.Sh.FS.Meta(env.MetaService)
	return pgrepSession{
		ancestors:     ancestors,
		hasSessionSSH: hasSessionSSH,
		isTelnet:      svc == "telnet",
		fatalDaemon:   isKill && signalKillsDaemon(sig),
		fatalShell:    isKill && signalKillsShell(sig, proc.Sh.TTY != nil),
	}
}

// findSessionAncestors returns the PIDs of ancestor processes belonging to the
// current login session (such as the per-connection sshd / sshd-session child
// and its [priv] monitor), excluding PID 1 and top-level listener daemons
// (PPID <= 1). It also reports whether any session SSH daemon row is present.
func findSessionAncestors(proc *shell.Proc, procs []ProcessInfo) (ancestors map[int]bool, hasSessionSSH bool) {
	ancestors = make(map[int]bool)
	byPID := make(map[int]*ProcessInfo, len(procs))
	for i := range procs {
		byPID[procs[i].PID] = &procs[i]
	}
	if shRow := byPID[proc.Sh.PID]; shRow != nil {
		cur := shRow.PPID
		for range 8 {
			if cur <= 1 || ancestors[cur] {
				break
			}
			parent := byPID[cur]
			if parent == nil || parent.PPID <= 1 {
				break
			}
			ancestors[cur] = true
			if isSSHDaemonCmd(parent.Cmd) {
				hasSessionSSH = true
			}
			cur = parent.PPID
		}
	}
	// Some personas emit a session sshd at PID Sh.PID-1 without wiring PPID on the shell row.
	if sess := byPID[proc.Sh.PID-1]; sess != nil && sess.PPID > 1 && isSSHDaemonCmd(sess.Cmd) {
		ancestors[sess.PID] = true
		hasSessionSSH = true
	}
	return ancestors, hasSessionSSH
}

func isSSHDaemonCmd(cmd string) bool {
	base := path.Base(cmd)
	return base == "sshd" || base == "sshd-session" || base == "dropbear"
}

func (s pgrepSession) killsSession(proc *shell.Proc, pr *ProcessInfo) bool {
	canSignal := proc.Sh.FS.Superuser() || pr.User == "" || pr.User == proc.Sh.FS.User
	if pr.PID == proc.Sh.PID {
		return canSignal && s.fatalShell
	}
	if s.ancestors[pr.PID] {
		return canSignal && s.fatalDaemon
	}
	// Fallback for personas whose procList only lists the listener sshd/dropbear
	// (pre-9.8 OpenSSH shares the same "sshd" comm for both listener and session):
	// killing sshd in an SSH session also terminates the caller's own session child.
	if !s.hasSessionSSH && !s.isTelnet && s.fatalDaemon {
		base := path.Base(pr.Cmd)
		return base == "sshd" || base == "dropbear"
	}
	return false
}

func normalizeSignal(s string) string {
	s = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "SIG")
	switch s {
	case "":
		return "TERM"
	case "0":
		return "0"
	case "1":
		return "HUP"
	case "2":
		return "INT"
	case "3":
		return "QUIT"
	case "6":
		return "ABRT"
	case "9":
		return "KILL"
	case "11":
		return "SEGV"
	case "13":
		return "PIPE"
	case "14":
		return "ALRM"
	case "15":
		return "TERM"
	default:
		return s
	}
}

func signalKillsDaemon(sig string) bool {
	switch normalizeSignal(sig) {
	case "TERM", "KILL", "HUP", "INT", "QUIT", "ABRT", "ALRM", "SEGV", "PIPE", "BUS", "SYS":
		return true
	default:
		return false
	}
}

func signalKillsShell(sig string, interactive bool) bool {
	switch normalizeSignal(sig) {
	case "KILL", "HUP", "ABRT", "ALRM", "SEGV", "BUS":
		return true
	case "TERM", "INT", "QUIT":
		return !interactive
	default:
		return false
	}
}

func runPidof(proc *shell.Proc, procs []ProcessInfo) int {
	singleShot := false
	quiet := false
	sep := " "
	omit := make(map[int]bool)
	omit[proc.PID] = true
	var names []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-s":
			singleShot = true
		case arg == "-q":
			quiet = true
		case arg == "-o" && i+1 < len(proc.Args):
			i++
			for tok := range strings.SplitSeq(proc.Args[i], ",") {
				if tok == "%PPID" {
					omit[proc.Sh.PID] = true
				} else if n, err := strconv.Atoi(tok); err == nil {
					omit[n] = true
				}
			}
		case arg == "-d" && i+1 < len(proc.Args):
			i++
			sep = proc.Args[i]
		case strings.HasPrefix(arg, "-"):
			// Ignore -c, -x, -z, etc.
		default:
			names = append(names, path.Base(arg))
		}
	}
	if len(names) == 0 {
		return 1
	}

	matchName := func(cmd, args string) bool {
		baseCmd := path.Base(cmd)
		firstArg := ""
		if fields := strings.Fields(args); len(fields) > 0 {
			firstArg = path.Base(fields[0])
		}
		for _, want := range names {
			if baseCmd == want || (firstArg != "" && firstArg == want) {
				return true
			}
		}
		return false
	}

	var pids []string
	seen := make(map[int]bool)
	addPID := func(pid int) bool {
		if omit[pid] || seen[pid] {
			return false
		}
		seen[pid] = true
		pids = append(pids, strconv.Itoa(pid))
		return singleShot
	}

	for _, vp := range shell.ListProcs(proc.Sh.FS) {
		if matchName(vp.Cmd, vp.Args) && addPID(vp.PID) {
			break
		}
	}
	if !singleShot || len(pids) == 0 {
		for _, job := range proc.Sh.Jobs() {
			if matchName(path.Base(job.Cmd), job.Cmd) && addPID(job.PID) {
				break
			}
		}
	}
	if !singleShot || len(pids) == 0 {
		for i := range procs {
			pr := &procs[i]
			if matchName(pr.Cmd, pr.Args) && addPID(pr.PID) {
				break
			}
		}
	}
	if len(pids) == 0 {
		return 1
	}
	if !quiet {
		proc.Printf("%s\n", strings.Join(pids, sep))
	}
	return 0
}

func compilePgrepPatterns(patterns []string, literal, ignoreCase bool) ([]*regexp.Regexp, error) {
	res := make([]*regexp.Regexp, 0, len(patterns))
	for _, pat := range patterns {
		expr := pat
		if literal {
			expr = regexp.QuoteMeta(pat)
		}
		if ignoreCase {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, err
		}
		res = append(res, re)
	}
	return res, nil
}

func matchPgrepTarget(cmd, args string, patterns []string, res []*regexp.Regexp, opts pgrepOpts) bool {
	target := cmd
	if opts.fullMatch && args != "" {
		target = args
	}
	for idx, pat := range patterns {
		if opts.exact {
			if target == pat || (opts.ignoreCase && strings.EqualFold(target, pat)) {
				return true
			}
			continue
		}
		if res[idx].MatchString(target) {
			return true
		}
	}
	return false
}

func emitPgrepMatch(proc *shell.Proc, pid int, name string, isKill, listName, isJob bool) {
	if isKill {
		if isJob {
			proc.Sh.Kill(pid)
		}
		return
	}
	if listName {
		proc.Printf("%d %s\n", pid, name)
		return
	}
	proc.Printf("%d\n", pid)
}

func isPgrepValOpt(arg string) bool {
	switch arg {
	case "-u", "-U", "-G", "-P", "-g", "-s", "-t", "-z", "-F", "-d":
		return true
	default:
		return false
	}
}

func isSignalFlag(s string) bool {
	if s == "" {
		return false
	}
	if _, err := strconv.Atoi(s); err == nil {
		return true
	}
	switch strings.ToUpper(strings.TrimPrefix(strings.ToUpper(s), "SIG")) {
	case "HUP", "INT", "QUIT", "ABRT", "KILL", "SEGV", "PIPE", "ALRM", "TERM", "USR1", "USR2", "CONT", "STOP", "TSTP", "BUS":
		return true
	default:
		return false
	}
}

const doasUsage = "usage: doas [-Lns] [-C config] [-u user] command [args]"

// NewSudoCommand returns a shell.Command that invokes RunSudo with progName.
func NewSudoCommand(progName string) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		return RunSudo(ctx, p, progName)
	}
}

// RunSudo implements sudo/doas/pfexec command dispatch for root sessions and
// realistic auth denial for non-root sessions, preserving argument quoting.
func RunSudo(ctx context.Context, p *shell.Proc, progName string) int {
	if progName == "" {
		progName = path.Base(p.Args[0])
	}
	isRoot := p.Sh.FS.Superuser()
	var cmdArgs []string
	listPrivs, showVersion, login, runShell, noCommand := false, false, false, false, false
	noAsk, fromStdin := false, false
	runAs := ""
	if progName == "doas" {
		return runDoas(ctx, p)
	}
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if len(cmdArgs) > 0 {
			cmdArgs = append(cmdArgs, arg)
			continue
		}
		if arg == "--" {
			cmdArgs = append(cmdArgs, p.Args[i+1:]...)
			break
		}
		if arg == "-V" || arg == "--version" {
			showVersion = true
			continue
		}
		if arg == "-l" || arg == "--list" {
			listPrivs = true
			continue
		}
		if isSudoValOpt(arg) && i+1 < len(p.Args) {
			if arg == "-u" {
				runAs = p.Args[i+1]
			}
			i++
			continue
		}
		if user, ok := strings.CutPrefix(arg, "--user="); ok {
			runAs = user
			continue
		}
		if strings.HasPrefix(arg, "-") {
			switch {
			case arg == "--login" || arg[1] != '-' && strings.ContainsRune(arg, 'i'):
				login = true
			case arg == "--shell" || arg[1] != '-' && strings.ContainsRune(arg, 's'):
				runShell = true
			case strings.HasPrefix(arg, "-u") && len(arg) > 2:
				runAs = arg[2:]
			default: // -v, -k, and -K do their work without a command
				noCommand = noCommand || strings.ContainsAny(arg, "vkK")
				noAsk = noAsk || strings.Contains(arg, "n")
				fromStdin = fromStdin || strings.Contains(arg, "S")
			}
			continue
		}
		cmdArgs = append(cmdArgs, arg)
	}
	if showVersion {
		p.Printf("Sudo version 1.9.17p2\nSudoers policy plugin version 1.9.17p2\n")
		return 0
	}
	if !isRoot {
		if !sudoPassword(ctx, p, progName, noAsk, fromStdin) {
			return 1
		}
		runAs = cmp.Or(runAs, "root")
	}
	if listPrivs {
		p.Printf("User %s may run the following commands on this host:\n    (ALL : ALL) ALL\n", p.Sh.FS.User)
		return 0
	}
	if login || runShell {
		target := cmp.Or(runAs, "root")
		home, loginShell, ok := shell.PasswdHomeShell(p.Sh.FS, target)
		if !ok {
			p.Errorf("%s: unknown user %s", progName, target)
			return 1
		}
		id := shell.Identity{User: target, Group: target, Dir: p.Sh.Dir, Env: maps.Clone(p.Env)}
		if info, found := shell.ResolveIDFromFS(p.Sh.FS, target); found {
			id.User, id.Group = info.User, info.Group
		}
		if id.Env == nil {
			id.Env = make(map[string]string)
		}
		if !login {
			loginShell = cmp.Or(p.Env["SHELL"], loginShell)
		}
		maps.Copy(id.Env, map[string]string{
			"HOME": home, "SHELL": loginShell, "USER": target, "LOGNAME": target, "SUDO_USER": p.Sh.FS.User,
		})
		delete(id.Env, "HISTFILE")
		argv := []string{path.Base(loginShell)}
		if login {
			id.Dir, argv[0] = home, "-"+argv[0]
		}
		if len(cmdArgs) > 0 {
			argv = append(argv, "-c", strings.Join(cmdArgs, " "))
		}
		return p.As(id).Exec(ctx, loginShell, argv)
	}
	if len(cmdArgs) == 0 {
		if noCommand {
			return 0
		}
		p.Errorf("usage: %[1]s -h | -K | -k | -V\n"+
			"usage: %[1]s -v [-ABkNnS] [-g group] [-h host] [-p prompt] [-u user]\n"+
			"usage: %[1]s -l [-ABkNnS] [-g group] [-h host] [-p prompt] [-U user] [-u user] [command [arg ...]]\n"+
			"usage: %[1]s [-ABbEHkNnPS] [-r role] [-t type] [-C num] [-D directory] [-g group] [-h host] [-p prompt] "+
			"[-R directory] [-T timeout] [-u user] [VAR=value] [-i | -s] [command [arg ...]]\n"+
			"usage: %[1]s -e [-ABkNnS] [-r role] [-t type] [-C num] [-D directory] [-g group] [-h host] [-p prompt] "+
			"[-R directory] [-T timeout] [-u user] file ...", progName)
		return 1
	}
	return execAsUser(ctx, p, runAs, cmdArgs)
}

func runDoas(ctx context.Context, p *shell.Proc) int {
	var cmdArgs []string
	runAs := "root"
	nonInteractive := false
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if len(cmdArgs) > 0 {
			cmdArgs = append(cmdArgs, arg)
			continue
		}
		if arg == "--" {
			cmdArgs = append(cmdArgs, p.Args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			cmdArgs = append(cmdArgs, arg)
			continue
		}
		for j := 1; j < len(arg); j++ {
			switch arg[j] {
			case 'L':
				return 0
			case 'n':
				nonInteractive = true
			case 's':
				shPath := p.Env["SHELL"]
				if shPath == "" {
					shPath = "/bin/sh"
				}
				cmdArgs = append(cmdArgs, shPath)
			case 'C':
				if j+1 < len(arg) {
					j = len(arg)
				} else if i+1 < len(p.Args) {
					i++
				} else {
					p.Errorf("doas: option requires an argument -- 'C'\n%s", doasUsage)
					return 1
				}
			case 'u':
				if j+1 < len(arg) {
					runAs = arg[j+1:]
					j = len(arg)
				} else if i+1 < len(p.Args) {
					i++
					runAs = p.Args[i]
				} else {
					p.Errorf("doas: option requires an argument -- 'u'\n%s", doasUsage)
					return 1
				}
			default:
				p.Errorf("doas: invalid option -- '%c'\n%s", arg[j], doasUsage)
				return 1
			}
		}
	}
	if len(cmdArgs) == 0 {
		p.Errorf("%s", doasUsage)
		return 1
	}
	if !p.Sh.FS.Superuser() && !doasPermitted(p.Sh.FS, p.Sh.FS.User, runAs) {
		if nonInteractive {
			p.Errorf("doas: Authorization required")
		} else {
			p.Errorf("doas: Authentication failed")
		}
		return 1
	}
	return execAsUser(ctx, p, runAs, cmdArgs)
}

func doasPermitted(fsys *vfs.FS, caller, target string) bool {
	if fsys == nil {
		return false
	}
	rootFS := &vfs.FS{Base: fsys.Base, Over: fsys.Over, User: "root", Group: "root"}
	data, err := rootFS.ReadFile("/etc/doas.conf")
	if err != nil {
		return false
	}
	for raw := range strings.Lines(string(data)) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "permit" {
			continue
		}
		nopass := false
		idx := 1
		for idx < len(fields) && (fields[idx] == "nopass" || fields[idx] == "persist" || fields[idx] == "keepenv") {
			if fields[idx] == "nopass" {
				nopass = true
			}
			idx++
		}
		if !nopass || idx >= len(fields) {
			continue
		}
		who := fields[idx]
		asTarget := "root"
		if idx+2 < len(fields) && fields[idx+1] == "as" {
			asTarget = fields[idx+2]
		}
		if who == caller && asTarget == target {
			return true
		}
	}
	return false
}

// execAsUser runs cmdArgs as runAs (or the caller, if empty), keeping the
// terminal so that "sudo su" and "sudo bash" start a usable shell.
// sudoPassword asks a user for their own password, as sudo does, and reports
// whether they gave it and belong to a group that may become root.
func sudoPassword(ctx context.Context, p *shell.Proc, progName string, noAsk, fromStdin bool) bool {
	user := p.Sh.FS.User
	if noAsk || p.Sh.TTY == nil && !fromStdin {
		if !noAsk {
			p.Errorf("%s: a terminal is required to read the password; either use the -S option to read from standard input "+
				"or configure an askpass helper", progName)
		}
		p.Errorf("%s: a password is required", progName)
		return false
	}
	prompt := fmt.Sprintf("[sudo] password for %s: ", user)
	const tries = 3
	for try := 1; ; try++ {
		var pw string
		var err error
		if fromStdin {
			fmt.Fprint(p.Stderr, prompt) //nolint:errcheck // best-effort prompt
			pw, err = unixcmd.ReadLine(p.Stdin)
		} else {
			pw, err = p.Sh.TTY.ReadPassword(prompt)
		}
		if match, known := p.Sh.FS.CheckPassword(user, pw); err == nil && match && known {
			break
		}
		if err == nil && p.Sh.TTY != nil { // PAM waits after a wrong password
			select {
			case <-ctx.Done():
				return false
			case <-time.After(2 * time.Second):
			}
		}
		if err != nil && try == 1 {
			p.Errorf("\n%s: no password was provided\n%[1]s: a password is required", progName)
			return false
		}
		if err != nil || try == tries {
			p.Errorf("%s: %d incorrect password attempts", progName, try)
			return false
		}
		p.Errorf("Sorry, try again.")
	}
	id, _ := shell.ResolveIDFromFS(p.Sh.FS, user)
	for _, group := range append(strings.Fields(id.ExtraNames), id.Group) {
		if group == "sudo" || group == "wheel" || group == "admin" {
			return true
		}
	}
	p.Errorf("%s is not in the sudoers file.", user)
	return false
}

func execAsUser(ctx context.Context, p *shell.Proc, runAs string, cmdArgs []string) int {
	id := shell.Identity{User: p.Sh.FS.User, Group: p.Sh.FS.Group, Dir: p.Sh.Dir, Env: maps.Clone(p.Env)}
	if runAs != "" && runAs != id.User { // -u: run as that user and their group
		id.User, id.Group = runAs, runAs
		if info, ok := shell.ResolveIDFromFS(p.Sh.FS, runAs); ok {
			id.User, id.Group = info.User, info.Group
		}
	}
	sub := p.As(id)
	if sub.HasProgram(cmdArgs[0]) {
		return sub.Exec(ctx, cmdArgs[0], cmdArgs)
	}
	quoted := make([]string, 0, len(cmdArgs))
	for _, a := range cmdArgs {
		quoted = append(quoted, shellQuote(a))
	}
	return sub.RunCommand(ctx, strings.Join(quoted, " "))
}

func isSudoValOpt(arg string) bool {
	switch arg {
	case "-u", "-g", "-p", "-C", "-h", "-r", "-t", "-U", "-D", "-T", "-R":
		return true
	default:
		return false
	}
}

// cmdPgrepPkill implements Solaris 11.2 /usr/bin/pgrep and /usr/bin/pkill.
func (e *Env) cmdPgrepPkill(_ context.Context, proc *shell.Proc) int {
	procs := make([]ProcessInfo, len(e.Processes))
	for i := range e.Processes {
		procs[i] = ProcessInfo{
			PID:  e.Processes[i].PID,
			PPID: e.Processes[i].PPID,
			User: e.Processes[i].User,
			Cmd:  e.Processes[i].Cmd,
			Args: e.Processes[i].Args,
		}
	}
	return RunPgrepPkill(proc, procs)
}

func cmdSudo(ctx context.Context, p *shell.Proc) int {
	return RunSudo(ctx, p, path.Base(p.Args[0]))
}

// cmdSeq implements Solaris 11.2 /usr/bin/seq (GNU coreutils).
func cmdSeq(_ context.Context, proc *shell.Proc) int {
	sep := "\n"
	var nums []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-s" && i+1 < len(proc.Args):
			i++
			sep = proc.Args[i]
		case strings.HasPrefix(arg, "-s") && len(arg) > 2:
			sep = arg[2:]
		case arg == "-w" || arg == "--equal-width":
		default:
			nums = append(nums, arg)
		}
	}
	if len(nums) == 0 || len(nums) > 3 {
		proc.Errorf("seq: missing operand")
		return 1
	}
	first, incr, last := 1, 1, 0
	var err error
	switch len(nums) {
	case 1:
		last, err = strconv.Atoi(nums[0])
	case 2:
		first, err = strconv.Atoi(nums[0])
		if err == nil {
			last, err = strconv.Atoi(nums[1])
		}
	case 3:
		first, err = strconv.Atoi(nums[0])
		if err == nil {
			incr, err = strconv.Atoi(nums[1])
		}
		if err == nil {
			last, err = strconv.Atoi(nums[2])
		}
	default:
	}
	if err != nil || incr == 0 {
		proc.Errorf("seq: invalid argument")
		return 1
	}
	const maxSeqItems = 10000
	count := 0
	for cur := first; (incr > 0 && cur <= last) || (incr < 0 && cur >= last); cur += incr {
		if count > 0 {
			proc.Printf("%s", sep)
		}
		proc.Printf("%d", cur)
		count++
		if count >= maxSeqItems {
			break
		}
	}
	if count > 0 {
		proc.Printf("\n")
	}
	return 0
}

// cmdXargs implements Solaris 11.2 /usr/bin/xargs (including bare `xargs` used
// to collapse/trim whitespace from stdin).
func cmdXargs(ctx context.Context, proc *shell.Proc) int {
	nulDelim := false
	noRunEmpty := false
	var cmdArgs []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		if len(cmdArgs) > 0 {
			cmdArgs = append(cmdArgs, arg)
			continue
		}
		switch {
		case arg == "-0":
			nulDelim = true
		case arg == "-r":
			noRunEmpty = true
		case (arg == "-n" || arg == "-P" || arg == "-L" || arg == "-I") && i+1 < len(proc.Args):
			i++
		case strings.HasPrefix(arg, "-"):
		default:
			cmdArgs = append(cmdArgs, arg)
		}
	}
	raw, err := io.ReadAll(io.LimitReader(proc.Stdin, 1<<20))
	if err != nil {
		return 1
	}
	var items []string
	if nulDelim {
		for part := range bytes.SplitSeq(raw, []byte{0}) {
			if len(part) > 0 {
				items = append(items, string(part))
			}
		}
	} else {
		items = strings.Fields(string(raw))
	}
	if len(items) == 0 && noRunEmpty {
		return 0
	}
	if len(cmdArgs) == 0 {
		proc.Printf("%s\n", strings.Join(items, " "))
		return 0
	}
	cmdArgs = append(cmdArgs, items...)
	quoted := make([]string, len(cmdArgs))
	for i, a := range cmdArgs {
		quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	sub := shell.New(proc.Sh.FS, proc.PID, proc.Sh.Dir, proc.Env)
	sub.Cmds = proc.Sh.Cmds
	sub.Unknown = proc.Sh.Unknown
	sub.Stdin = strings.NewReader("")
	sub.Stdout = proc.Stdout
	sub.Stderr = proc.Stderr
	return sub.RunCommand(ctx, strings.Join(quoted, " "))
}

// cmdRenice implements Solaris 11.2 /usr/bin/renice.
func cmdRenice(_ context.Context, proc *shell.Proc) int {
	if len(proc.Args) < 3 {
		proc.Errorf("usage: renice priority [[-p] pids] [[-g] pgrps] [[-u] users]")
		return 1
	}
	return 0
}

// cmdStrip implements Solaris 11.2 /usr/bin/strip, which rejects GNU options
// like `--strip-all` natively and validates ELF targets.
func cmdStrip(_ context.Context, proc *shell.Proc) int {
	var files []string
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			if arg == "-x" || arg == "-l" || arg == "-V" {
				continue
			}
			opt := arg[1]
			proc.Errorf("strip: illegal option -- %c\nusage: strip [-l -V -x] file(s)...", opt)
			return 1
		}
		files = append(files, arg)
	}
	if len(files) == 0 {
		proc.Errorf("usage: strip [-l -V -x] file(s)...")
		return 1
	}
	status := 0
	for _, f := range files {
		data, err := proc.Sh.FS.ReadFile(proc.Abs(f))
		if err != nil {
			proc.Errorf("strip: %s: %s", f, vfsErrMsg(err))
			status = 1
			continue
		}
		if !bytes.HasPrefix(data, []byte("\x7fELF")) {
			proc.Errorf("strip: %s: invalid file type", f)
			status = 1
		}
	}
	return status
}

// cmdGetent implements getent(1), querying /etc databases directly from VFS so
// enumeration commands like `getent passwd` or `getent hosts` run natively
// without falling back to the LLM.
func cmdGetent(ctx context.Context, p *shell.Proc) int {
	var pos []string
	endOpts := false
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "-") {
			if (arg == "-s" || arg == "--service") && i+1 < len(p.Args) {
				i++
			}
			continue
		}
		pos = append(pos, arg)
	}
	if len(pos) == 0 {
		p.Errorf("Usage: getent [OPTION...] database [key ...]")
		return 1
	}

	db := pos[0]
	keys := pos[1:]
	switch db {
	case "passwd":
		return getentColonDB(p, "/etc/passwd", keys, []int{0, 2})
	case "group":
		return getentColonDB(p, "/etc/group", keys, []int{0, 2})
	case "shadow":
		return getentColonDB(p, "/etc/shadow", keys, []int{0})
	case "gshadow":
		return getentColonDB(p, "/etc/gshadow", keys, []int{0})
	case "hosts", "ahosts", "ahostsv4", "ahostsv6":
		return getentHosts(ctx, p, db, keys)
	case "services":
		return getentWhitespaceDB(p, "/etc/services", keys)
	case "protocols":
		return getentWhitespaceDB(p, "/etc/protocols", keys)
	case "networks":
		return getentWhitespaceDB(p, "/etc/networks", keys)
	case "shells":
		return getentLinesDB(p, "/etc/shells", keys)
	default:
		p.Errorf("Unknown database: %s", db)
		return 1
	}
}

func getentColonDB(p *shell.Proc, dbPath string, keys []string, matchCols []int) int {
	raw, err := p.Sh.FS.ReadFile(dbPath)
	if err != nil {
		if len(keys) > 0 {
			return 2
		}
		return 0
	}
	var lines []string
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, trimmed)
	}
	if len(keys) == 0 {
		for _, line := range lines {
			p.Printf("%s\n", line)
		}
		return 0
	}
	status := 0
	for _, key := range keys {
		matched := false
		for _, line := range lines {
			fields := strings.Split(line, ":")
			for _, col := range matchCols {
				if col < len(fields) && fields[col] == key {
					p.Printf("%s\n", line)
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			status = 2
		}
	}
	return status
}

// hostEntry is a line of /etc/hosts, or an address DNS gives a name.
type hostEntry struct {
	ip    string
	names []string
}

// HostsAddrs returns the addresses /etc/hosts gives name.
func HostsAddrs(p *shell.Proc, name string) []netip.Addr {
	var addrs []netip.Addr
	for _, e := range etcHosts(p) {
		a, err := netip.ParseAddr(e.ip)
		if err == nil && slices.ContainsFunc(e.names, func(n string) bool { return strings.EqualFold(n, name) }) {
			addrs = append(addrs, a)
		}
	}
	return addrs
}

// etcHosts returns the entries of /etc/hosts.
func etcHosts(p *shell.Proc) []hostEntry {
	raw, err := p.Sh.FS.ReadFile("/etc/hosts")
	if err != nil {
		return nil
	}
	var entries []hostEntry
	for line := range strings.Lines(string(raw)) {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		entries = append(entries, hostEntry{ip: fields[0], names: fields[1:]})
	}
	return entries
}

// getentHosts answers the hosts database, and glibc's ahosts databases as
// getaddrinfo(3) does, from /etc/hosts, then from DNS through p.Sh.Resolve.
func getentHosts(ctx context.Context, p *shell.Proc, db string, keys []string) int {
	entries := etcHosts(p)
	if len(keys) == 0 {
		// Enumerating, ahosts prints the hosts database as hosts does.
		for _, e := range entries {
			p.Printf("%-15s %s\n", e.ip, strings.Join(e.names, " "))
		}
		return 0
	}
	status := 0
	for _, key := range keys {
		found := hostsFor(ctx, p, entries, db, key)
		if db == "hosts" {
			for _, e := range found {
				p.Printf("%-15s %s\n", e.ip, strings.Join(e.names, " "))
			}
		} else {
			found = ahostsFamily(db, found)
			for i, e := range found {
				canon := "" // getaddrinfo(3) names only the first address
				if i == 0 {
					canon = e.names[0]
				}
				p.Printf("%-15s STREAM %s\n%-15s DGRAM  \n%-15s RAW    \n", e.ip, canon, e.ip, e.ip)
			}
		}
		if len(found) == 0 {
			status = 2
		}
	}
	return status
}

// hostsFor returns the entries for key, an address or name, that db finds
// in /etc/hosts, or failing those in DNS.
func hostsFor(ctx context.Context, p *shell.Proc, entries []hostEntry, db, key string) []hostEntry {
	var found []hostEntry
	for _, e := range entries {
		if e.ip == key || slices.ContainsFunc(e.names, func(n string) bool { return strings.EqualFold(n, key) }) {
			found = append(found, e)
		}
	}
	if len(found) > 0 {
		return found
	}
	return dnsHosts(ctx, p, db, key)
}

// dnsHosts returns the addresses DNS gives key, a name /etc/hosts lacks:
// for hosts, its IPv6 addresses if it has any and otherwise its IPv4 ones,
// as glibc's getent tries gethostbyname2(3); for ahosts, the IPv4 ones
// first, as getaddrinfo(3) sorts them on a host without an IPv6 route. In
// ahosts a numeric address stands for itself; reverse lookups are not made.
func dnsHosts(ctx context.Context, p *shell.Proc, db, key string) []hostEntry {
	if a, err := netip.ParseAddr(key); err == nil {
		if db == "hosts" {
			return nil
		}
		return []hostEntry{{ip: a.String(), names: []string{key}}}
	}
	if p.Sh.Resolve == nil {
		return nil
	}
	var v4, v6 []hostEntry
	for _, a := range p.Sh.Resolve(ctx, key) {
		e := hostEntry{ip: a.String(), names: []string{key}}
		if a.Is4() {
			v4 = append(v4, e)
		} else {
			v6 = append(v6, e)
		}
	}
	if db == "hosts" {
		if len(v6) > 0 {
			return v6
		}
		return v4
	}
	return append(v4, v6...)
}

// ahostsFamily keeps the addresses of found that db returns: ahostsv4 only
// IPv4 ones, and ahostsv6 IPv6 ones, or IPv4 ones mapped into IPv6 when
// there are none (AI_V4MAPPED).
func ahostsFamily(db string, found []hostEntry) []hostEntry {
	if db == "ahosts" {
		return found
	}
	var v4, v6 []hostEntry
	for _, e := range found {
		a, err := netip.ParseAddr(e.ip)
		switch {
		case err != nil:
		case a.Is4():
			v4 = append(v4, e)
		default:
			v6 = append(v6, e)
		}
	}
	if db == "ahostsv4" {
		return v4
	}
	if len(v6) > 0 {
		return v6
	}
	for i := range v4 {
		v4[i].ip = "::ffff:" + v4[i].ip
	}
	return v4
}

func getentWhitespaceDB(p *shell.Proc, dbPath string, keys []string) int {
	raw, err := p.Sh.FS.ReadFile(dbPath)
	if err != nil {
		if len(keys) > 0 {
			return 2
		}
		return 0
	}
	var lines []string
	for line := range strings.Lines(string(raw)) {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			lines = append(lines, trimmed)
		}
	}
	if len(keys) == 0 {
		for _, line := range lines {
			p.Printf("%s\n", line)
		}
		return 0
	}
	status := 0
	for _, key := range keys {
		matched := false
		for _, line := range lines {
			if slices.Contains(strings.Fields(line), key) {
				p.Printf("%s\n", line)
				matched = true
				break
			}
		}
		if !matched {
			status = 2
		}
	}
	return status
}

func getentLinesDB(p *shell.Proc, dbPath string, keys []string) int {
	raw, err := p.Sh.FS.ReadFile(dbPath)
	if err != nil {
		if len(keys) > 0 {
			return 2
		}
		return 0
	}
	var lines []string
	for line := range strings.Lines(string(raw)) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, trimmed)
	}
	if len(keys) == 0 {
		for _, line := range lines {
			p.Printf("%s\n", line)
		}
		return 0
	}
	status := 0
	for _, key := range keys {
		if slices.Contains(lines, key) {
			p.Printf("%s\n", key)
		} else {
			status = 2
		}
	}
	return status
}
