package unixcmd

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// FreeBSDDaemon handles detached invocations with optional working-directory
// and stream changes. The child runs once in the virtual shell, within the
// caller's deadline. The model has no persistent supervisor.
func FreeBSDDaemon(ctx context.Context, p *shell.Proc) int {
	opts, args, ok := getopt(p, "daemon", "cfo:m:", "illegal")
	if !ok || len(args) == 0 {
		p.Errorf("usage: daemon [-cf] [-m output_mask] [-o output_file] command [args ...]")
		return 1
	}
	mask := 3
	if maskArg, set := opts['m']; set {
		var err error
		mask, err = strconv.Atoi(maskArg)
		if err != nil || mask < 1 || mask > 3 {
			p.Errorf("daemon: invalid output mask: %s", maskArg)
			return 6
		}
	}
	child := bsdCommandShell(p)
	if _, set := opts['c']; set {
		child.Dir = "/"
	}
	if _, set := opts['f']; set {
		child.Stdin, child.Stdout, child.Stderr = strings.NewReader(""), io.Discard, io.Discard
	}
	if output, set := opts['o']; set {
		target := p.Abs(output)
		if output == "" {
			p.Errorf("daemon: empty output file name")
			return 7
		}
		fsys := p.Sh.FS
		if err := openBSDAppend(fsys, target); err != nil {
			p.Errorf("daemon: %s: %s", output, bsdProcessFileError(err))
			return 7
		}
		var log limitedBSDLog
		if mask&1 != 0 {
			child.Stdout = &log
		}
		if mask&2 != 0 {
			child.Stderr = &log
		}
		status := child.Exec(ctx, args[0], args)
		if log.data.Len() > 0 {
			if err := fsys.WriteFile(target, log.data.Bytes(), 0o600, true); err != nil {
				p.Errorf("daemon: %s: %s", output, bsdProcessFileError(err))
				return 7
			}
		}
		if log.truncated {
			p.Errorf("daemon: %s: output limit reached", output)
			return 7
		}
		return status
	}
	return child.Exec(ctx, args[0], args)
}

func bsdCommandShell(p *shell.Proc) *shell.Shell {
	child := p.Subshell(p.Stdin, p.Stdout, p.Stderr)
	child.Vars = maps.Clone(p.Env)
	child.Export = make(map[string]bool, len(p.Env))
	for name := range p.Env {
		child.Export[name] = true
	}
	return child
}

// Limit the daemon's extra log buffer independently of command capture.
type limitedBSDLog struct {
	data      bytes.Buffer
	truncated bool
}

func (b *limitedBSDLog) Write(data []byte) (int, error) {
	const maxLogBytes = 1 << 20
	n := min(maxLogBytes-b.data.Len(), len(data))
	_, _ = b.data.Write(data[:n])
	if n < len(data) {
		b.truncated = true
		return n, vfs.ErrNoSpace
	}
	return n, nil
}

func bsdProcessFileError(err error) string {
	switch err {
	case vfs.ErrReadOnly:
		return "Read-only file system"
	case vfs.ErrNotDir:
		return "Not a directory"
	case vfs.ErrNoSpace:
		return "No space left on device"
	default:
		return dumpErrText(err)
	}
}

func openBSDAppend(fsys *vfs.FS, target string) error {
	node, err := fsys.Stat(target)
	switch {
	case err == vfs.ErrNotExist:
		return fsys.WriteFile(target, nil, 0o600, true)
	case err != nil:
		return err
	case node.Mode.IsDir():
		return vfs.ErrIsDir
	default:
		return fsys.Access(target, 2)
	}
}

// FreeBSDProcstat reports the process details available in the virtual host.
func FreeBSDProcstat(procs Procs) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		opts, args, ok := getopt(p, "procstat", "ahbcf", "illegal")
		if !ok {
			return 1
		}
		mode := ""
		for _, flag := range []byte{'b', 'c', 'f'} {
			if _, set := opts[flag]; set {
				if mode != "" {
					p.Errorf("procstat: only one output mode may be specified")
					return 1
				}
				switch flag {
				case 'b':
					mode = "binary"
				case 'c':
					mode = "arguments"
				case 'f':
					mode = "files"
				}
			}
		}
		if mode == "" && len(args) > 0 && slices.Contains([]string{"basic", "binary", "arguments", "files"}, args[0]) {
			mode, args = args[0], args[1:]
		}
		_, all := opts['a']
		if all == (len(args) > 0) {
			p.Errorf("usage: procstat [-h] [-b | -c | -f] [-a | pid ...]")
			return 1
		}
		rows := procs(p)
		slices.SortFunc(rows, func(a, b Proc) int { return cmp.Compare(a.PID, b.PID) })
		_, hideHeader := opts['h']
		printRow := func(row Proc) {
			if !hideHeader {
				printProcstatHeader(p, mode)
				hideHeader = true
			}
			printProcstatRow(p, mode, row)
		}
		if all {
			for _, row := range rows {
				printRow(row)
			}
			return 0
		}
		status := 0
		for _, arg := range args {
			pid, err := strconv.Atoi(arg)
			if err != nil || pid < 0 {
				p.Errorf("procstat: %s: invalid PID", arg)
				status = 1
				continue
			}
			index := slices.IndexFunc(rows, func(row Proc) bool { return row.PID == pid })
			if index < 0 {
				p.Errorf("procstat: %s: No such process", arg)
				status = 1
				continue
			}
			printRow(rows[index])
		}
		return status
	}
}

func printProcstatHeader(p *shell.Proc, mode string) {
	switch mode {
	case "files":
		p.Printf("%5s %-16s %4s %1s %1s %-8s %3s %7s %-3s %s\n", "PID", "COMM", "FD", "T", "V", "FLAGS", "REF", "OFFSET", "PRO", "NAME")
	case "binary":
		p.Printf("%5s %-16s %7s %s\n", "PID", "COMM", "OSREL", "PATH")
	case "arguments":
		p.Printf("%5s %-16s %s\n", "PID", "COMM", "ARGS")
	default:
		p.Printf("%5s %5s %5s %5s %5s %-8s %-8s %s\n", "PID", "PPID", "PGID", "SID", "TSID", "THR", "LOGIN", "COMM")
	}
}

func printProcstatRow(p *shell.Proc, mode string, row Proc) {
	switch mode {
	case "files":
		if exe := procstatExecutable(p.Sh.FS, row); exe != "-" {
			p.Printf("%5d %-16s %4s v r r-------   -       - -   %s\n", row.PID, row.Cmd, "text", exe)
		}
		cwd := row.CWD
		if row.PID == p.Sh.PID {
			cwd = p.Sh.Dir
		}
		if cwd != "" {
			p.Printf("%5d %-16s %4s v d r-------   -       - -   %s\n", row.PID, row.Cmd, "cwd", cwd)
		}
	case "binary":
		p.Printf("%5d %-16s %7s %s\n", row.PID, row.Cmd, "-", procstatExecutable(p.Sh.FS, row))
	case "arguments":
		p.Printf("%5d %-16s %s\n", row.PID, row.Cmd, row.Args)
	default:
		p.Printf("%5d %5d %5s %5s %5s %-8s %-8s %s\n", row.PID, row.PPID, "-", "-", "-", "-", row.User, row.Cmd)
	}
}

func procstatExecutable(fsys *vfs.FS, row Proc) string {
	if row.Exe != "" {
		return row.Exe
	}
	for proc := fsys.ProcSelf; proc != nil; proc = proc.Parent {
		if proc.PID == row.PID && proc.Exe != "" {
			return proc.Exe
		}
	}
	arg, _, _ := strings.Cut(row.Args, " ")
	if path.IsAbs(arg) {
		if node, err := fsys.Stat(arg); err == nil && node.Mode.IsRegular() && node.Mode.Perm()&0o111 != 0 {
			return arg
		}
	}
	return "-"
}

type bsdTraceEvent struct {
	At      time.Time
	Process *shell.Proc
	Exit    bool
	Status  int
}

func bsdTraceCommand(ctx context.Context, p *shell.Proc, args []string, follow bool) ([]bsdTraceEvent, int) {
	child := bsdCommandShell(p)
	previous := child.ObserveExec
	var events []bsdTraceEvent
	child.ObserveExec = func(proc *shell.Proc, start time.Time, status int) {
		if previous != nil {
			previous(proc, start, status)
		}
		// Always keep the command directly launched by the tracer.
		if (follow && len(events) < 62) || proc.Sh == child {
			events = append(events, bsdTraceEvent{At: start, Process: proc})
			if ctx.Err() == nil {
				events = append(events, bsdTraceEvent{At: time.Now(), Process: proc, Exit: true, Status: status})
			}
		}
	}
	status := child.Exec(ctx, args[0], args)
	slices.SortStableFunc(events, func(a, b bsdTraceEvent) int { return a.At.Compare(b.At) })
	return events, status
}

// FreeBSDTruss traces the virtual launch and exit of a newly invoked command.
// There is no kernel syscall stream or live attach in the virtual shell.
func FreeBSDTruss(ctx context.Context, p *shell.Proc) int {
	opts, args, ok := getopt(p, "truss", "adefo:", "illegal")
	if !ok || len(args) == 0 {
		p.Errorf("usage: truss [-adef] [-o file] command [args ...]")
		return 1
	}
	// Open the trace file before running the command, as truss does.
	output, toFile := opts['o']
	if toFile && !prepareBSDTrace(p, "truss", output, false) {
		return 1
	}
	_, follow := opts['f']
	events, status := bsdTraceCommand(ctx, p, args, follow)
	if len(events) == 0 {
		return status
	}
	_, timestamps := opts['d']
	_, showArgs := opts['a']
	_, showEnv := opts['e']
	var trace bytes.Buffer
	for _, event := range events {
		if follow {
			fmt.Fprintf(&trace, "%5d: ", event.Process.PID)
		}
		if timestamps {
			elapsed := event.At.Sub(events[0].At)
			fmt.Fprintf(&trace, "%d.%09d ", elapsed/time.Second, elapsed%time.Second)
		}
		if event.Exit {
			fmt.Fprintf(&trace, "process exit, rval = %d\n", event.Status)
			continue
		}
		argv, env := "0x0", "0x0"
		if showArgs {
			argv = fmt.Sprintf("%q", event.Process.Args)
		}
		if showEnv {
			var vars []string
			for _, key := range slices.Sorted(maps.Keys(event.Process.Env)) {
				vars = append(vars, key+"="+event.Process.Env[key])
			}
			env = fmt.Sprintf("%q", vars)
		}
		fmt.Fprintf(&trace, "execve(%q,%s,%s)\n", event.Process.Path, argv, env)
	}
	if toFile {
		if !appendBSDTrace(p, "truss", output, trace.Bytes()) {
			return 1
		}
	} else if p.Stderr != nil {
		_, _ = p.Stderr.Write(trace.Bytes())
	}
	return status
}

// FreeBSDKtrace records virtual execution in the FreeBSD 64-bit ktrace
// format. It traces a newly invoked command and can append to an existing file.
func FreeBSDKtrace(ctx context.Context, p *shell.Proc) int {
	opts, args, ok := getopt(p, "ktrace", "adif:", "illegal")
	if !ok || len(args) == 0 {
		p.Errorf("usage: ktrace [-adi] [-f trfile] command [args ...]")
		return 1
	}
	file, named := opts['f']
	if !named {
		file = "ktrace.out"
	}
	_, appendMode := opts['a']
	if !prepareBSDTrace(p, "ktrace", file, appendMode) {
		return 1
	}
	_, inherit := opts['i']
	events, status := bsdTraceCommand(ctx, p, args, inherit)
	if len(events) == 0 {
		return status
	}
	var trace []byte
	for _, event := range events {
		proc := event.Process
		if event.Exit {
			var exitCall [16]byte
			binary.LittleEndian.PutUint16(exitCall[0:2], 1) // SYS_exit
			binary.LittleEndian.PutUint16(exitCall[2:4], 1) // one argument
			binary.LittleEndian.PutUint64(exitCall[8:], uint64(event.Status))
			trace = appendKtraceRecord(trace, 1, event, exitCall[:]) // KTR_SYSCALL
		} else {
			trace = appendKtraceRecord(trace, 3, event, []byte(proc.Path))                               // KTR_NAMEI
			trace = appendKtraceRecord(trace, 16, event, []byte(strings.Join(proc.Args, "\x00")+"\x00")) // KTR_ARGS
		}
	}
	if !appendBSDTrace(p, "ktrace", file, trace) {
		return 1
	}
	return status
}

// ktr_header version 1 has the same layout on FreeBSD arm64 and amd64.
func appendKtraceRecord(dst []byte, kind uint16, event bsdTraceEvent, data []byte) []byte {
	var header [64]byte
	pid, ts := event.Process.PID, event.At
	binary.LittleEndian.PutUint32(header[0:4], uint32(len(data)))
	binary.LittleEndian.PutUint16(header[4:6], kind|0x4000) // KTR_VERSIONED
	binary.LittleEndian.PutUint16(header[6:8], 1)
	binary.LittleEndian.PutUint32(header[8:12], uint32(pid))
	copy(header[12:31], path.Base(event.Process.Path))
	binary.LittleEndian.PutUint64(header[32:40], uint64(ts.Unix()))
	binary.LittleEndian.PutUint64(header[40:48], uint64(ts.Nanosecond()))
	binary.LittleEndian.PutUint64(header[48:56], uint64(pid))
	dst = append(dst, header[:]...)
	return append(dst, data...)
}

func prepareBSDTrace(p *shell.Proc, prog, file string, appendMode bool) bool {
	fsys := p.Sh.FS
	if file == "" {
		p.Errorf("%s: empty trace file name", prog)
		return false
	}
	target := p.Abs(file)
	if node, err := fsys.Stat(target); err == nil && !node.Mode.IsRegular() {
		p.Errorf("%s: %s: not a regular file", prog, file)
		return false
	}
	var err error
	if appendMode {
		err = openBSDAppend(fsys, target)
	} else {
		err = fsys.WriteFile(target, nil, 0o600, false)
	}
	if err != nil {
		p.Errorf("%s: %s: %s", prog, file, bsdProcessFileError(err))
		return false
	}
	return true
}

func appendBSDTrace(p *shell.Proc, prog, file string, data []byte) bool {
	if err := p.Sh.FS.WriteFile(p.Abs(file), data, 0o600, true); err != nil {
		p.Errorf("%s: %s: %s", prog, file, bsdProcessFileError(err))
		return false
	}
	return true
}
