package solaris11

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// cmdNproc implements Solaris 11.2 /usr/bin/nproc (GNU coreutils).
func (e *Env) cmdNproc(_ context.Context, p *shell.Proc) int {
	strands := e.Hardware.Strands
	if strands <= 0 {
		strands = 8
	}
	p.Printf("%d\n", strands)
	return 0
}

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
			proc.Printf("%s\n", e.formatStat(format, name, node))
			continue
		}
		uid, gid := e.nodeIDs(node)
		proc.Printf("  File: '%s'\n", name)
		proc.Printf("  Size: %-15d Blocks: %-10d IO Block: 8192   %s\n", node.Size, (node.Size+511)/512, statFileType(node.Mode))
		proc.Printf("Access: (%04o/%s)  Uid: (%5d/%8s)   Gid: (%5d/%8s)\n",
			node.Mode.Perm(), formatMode(node.Mode), uid, defaultRoot(node.Owner), gid, defaultRoot(node.Group))
		proc.Printf("Modify: %s\n", node.MTime.UTC().Format("2006-01-02 15:04:05.000000000 +0000"))
	}
	return status
}

func (e *Env) formatStat(spec, name string, node vfs.Node) string {
	uid, gid := e.nodeIDs(node)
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
			fmt.Fprintf(&out, "%o", node.Mode.Perm())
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

func (e *Env) nodeIDs(node vfs.Node) (uid, gid int) {
	if u, ok := e.LookupUser(node.Owner); ok {
		uid = u.UID
		gid = u.GID
	}
	if node.Group != "" {
		for _, u := range e.Users {
			if u.Group == node.Group {
				gid = u.GID
				break
			}
		}
	}
	return uid, gid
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

// cmdPgrepPkill implements Solaris 11.2 /usr/bin/pgrep and /usr/bin/pkill.
func (e *Env) cmdPgrepPkill(_ context.Context, proc *shell.Proc) int {
	isKill := path.Base(proc.Path) == "pkill"
	fullMatch := false
	exact := false
	listName := false
	var pattern string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-f":
			fullMatch = true
		case arg == "-x":
			exact = true
		case arg == "-l":
			listName = true
		case (arg == "-u" || arg == "-U" || arg == "-G" || arg == "-P" ||
			arg == "-g" || arg == "-s" || arg == "-t" || arg == "-z") && i+1 < len(proc.Args):
			i++
		case strings.HasPrefix(arg, "-"):
			// Accept signal flags like -9, -TERM, -HUP, -n, -o, -v.
		default:
			pattern = arg
		}
	}
	if pattern == "" {
		proc.Errorf("Usage: %s [-flnovx] [-u euidlist] pattern", path.Base(proc.Path))
		return 2
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		proc.Errorf("%s: invalid pattern: %v", path.Base(proc.Path), err)
		return 2
	}

	matched := false
	matchText := func(cmd, args string) bool {
		target := cmd
		if fullMatch && args != "" {
			target = args
		}
		if exact {
			return target == pattern
		}
		return re.MatchString(target)
	}

	for _, job := range proc.Sh.Jobs() {
		if matchText(path.Base(job.Cmd), job.Cmd) {
			matched = true
			switch {
			case isKill:
				proc.Sh.Kill(job.PID)
			case listName:
				proc.Printf("%d %s\n", job.PID, job.Cmd)
			default:
				proc.Printf("%d\n", job.PID)
			}
		}
	}
	for i := range e.Processes {
		pr := &e.Processes[i]
		if matchText(pr.Cmd, pr.Args) {
			matched = true
			if !isKill {
				if listName {
					proc.Printf("%d %s\n", pr.PID, pr.Cmd)
				} else {
					proc.Printf("%d\n", pr.PID)
				}
			}
		}
	}
	if matched {
		return 0
	}
	return 1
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
