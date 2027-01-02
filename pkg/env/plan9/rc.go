package plan9

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

type rcSession struct {
	env     *Env
	fsys    *vfs.FS
	envVars map[string]string
	cwd     string
	last    int
	exited  bool
}

func wprint(w io.Writer, s string) {
	_, _ = io.WriteString(w, s) //nolint:errcheck // best-effort terminal output
}

func wprintf(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...) //nolint:errcheck // best-effort terminal output
}

func (e *Env) newRCSession(fsys *vfs.FS, home string) *rcSession {
	if home == "" {
		home = "/usr/glenda"
	}
	_ = mkdirAll(fsys, home) //nolint:errcheck // best-effort user home
	return &rcSession{
		env:     e,
		fsys:    fsys,
		cwd:     home,
		envVars: e.InitialEnv(fsys.User),
	}
}

// RunExec implements env.ShellRunner for single-command SSH exec sessions.
func (e *Env) RunExec(ctx context.Context, req env.ExecRequest) int {
	sess := e.newRCSession(req.FS, req.Home)
	if req.OnStart != nil {
		req.OnStart(req.Cmd)
	}
	return sess.execLine(ctx, req.Cmd, req.Stdin, req.Stdout, req.Stderr)
}

// RunInteractive implements env.ShellRunner for interactive Plan 9 rc sessions.
func (e *Env) RunInteractive(
	ctx context.Context, fsys *vfs.FS, home string,
	rw io.ReadWriter,
	onStart func(string), onCmd func(string, string, int),
	_ env.Fallback,
) int {
	sess := e.newRCSession(fsys, home)
	reader := env.NewLineReader(rw)
	for !sess.exited {
		select {
		case <-ctx.Done():
			return sess.last
		default:
		}
		wprint(rw, e.Prompt(fsys.User, sess.cwd))
		line, err := reader.ReadLine()
		if err != nil && line == "" {
			return sess.last
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if onStart != nil {
			onStart(line)
		}
		var capBuf bytes.Buffer
		// The capture comes first: it still has what a client that is gone misses.
		mw := io.MultiWriter(&capBuf, rw)
		code := sess.execLine(ctx, line, strings.NewReader(""), mw, mw)
		sess.last = code
		if onCmd != nil {
			onCmd(line, capBuf.String(), code)
		}
		if err != nil {
			return sess.last
		}
	}
	return sess.last
}

func (s *rcSession) execLine(ctx context.Context, line string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Plan 9 rc does not support POSIX && or || operators; both are syntax errors.
	if hasUnquotedPOSIXOp(line) {
		wprint(stderr, "rc: syntax error\n")
		return 1
	}
	status := 0
	for _, part := range splitUnquoted(line, ';') {
		if s.exited {
			break
		}
		part = strings.TrimSpace(part)
		if part == "" || strings.HasPrefix(part, "#") {
			continue
		}
		status = s.execPipeline(ctx, part, stdin, stdout, stderr)
	}
	return status
}

func (s *rcSession) execPipeline(ctx context.Context, raw string, stdin io.Reader, stdout, stderr io.Writer) int {
	stages := splitUnquoted(raw, '|')
	curIn := stdin
	code := 0
	for i, st := range stages {
		var buf bytes.Buffer
		outW := stdout
		if i < len(stages)-1 {
			outW = &buf
		}
		// rc considers the status of every pipeline component.
		if stageCode := s.execSingle(ctx, strings.TrimSpace(st), curIn, outW, stderr); stageCode != 0 {
			code = stageCode
		}
		if i < len(stages)-1 {
			curIn = bytes.NewReader(buf.Bytes())
		}
	}
	return code
}

func (s *rcSession) execSingle(ctx context.Context, raw string, stdin io.Reader, stdout, stderr io.Writer) int {
	if raw == "" {
		return 0
	}
	// Handle Plan 9 stderr redirect >[2]/dev/null.
	errW := stderr
	if idx := strings.Index(raw, ">[2]"); idx >= 0 {
		rest := strings.TrimSpace(raw[idx+4:])
		if target, _, _ := strings.Cut(rest, " "); target == "/dev/null" {
			errW = io.Discard
			raw = strings.TrimSpace(raw[:idx])
		}
	}

	var redirPath string
	var redirAppend bool
	if before, after, ok := cutUnquoted(raw, ">>"); ok {
		raw = strings.TrimSpace(before)
		redirPath = strings.TrimSpace(after)
		redirAppend = true
	} else if before, after, ok := cutUnquoted(raw, ">"); ok {
		raw = strings.TrimSpace(before)
		redirPath = strings.TrimSpace(after)
	}
	args := splitRCArgs(raw, s.envVars)
	if len(args) == 0 {
		return 0
	}

	// Process leading rc variable assignments (e.g. HISTFILE=/dev/null cmd).
	for len(args) > 0 {
		if k, v, ok := strings.Cut(args[0], "="); ok && isIdent(k) {
			s.envVars[k] = v
			args = args[1:]
			continue
		}
		break
	}
	if len(args) == 0 {
		return 0
	}

	var fileBuf bytes.Buffer
	outW := stdout
	if redirPath != "" {
		if redirPath == "/dev/null" {
			outW = io.Discard
		} else {
			outW = &fileBuf
		}
	}
	code := s.dispatch(ctx, args, stdin, outW, errW)
	if redirPath != "" && redirPath != "/dev/null" {
		target := resolvePath(s.cwd, redirPath)
		if handled, failure := s.workloadControl(target, fileBuf.String()); handled {
			if failure != "" {
				wprintf(errW, "rc: can't write %s: %s\n", redirPath, failure)
				return 1
			}
			return code
		}
		if err := s.fsys.WriteFile(target, fileBuf.Bytes(), 0o644, redirAppend); err != nil {
			wprintf(errW, "rc: can't open %s: %v\n", redirPath, err)
		}
	}
	return code
}

func (s *rcSession) dispatch(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cmd := args[0]
	s.env.ExecDelay(ctx, cmd)
	switch cmd {
	case "exit":
		s.exited = true
		return 0
	case "echo":
		if len(args) > 1 && args[1] == "-n" {
			wprint(stdout, strings.Join(args[2:], " "))
		} else {
			wprintf(stdout, "%s\n", strings.Join(args[1:], " "))
		}
		return 0
	case "whatis":
		return s.cmdWhatis(args[1:], stdout, stderr)
	case "pwd":
		wprintf(stdout, "%s\n", s.cwd)
		return 0
	case "cd":
		target := s.envVars["home"]
		if len(args) > 1 {
			target = resolvePath(s.cwd, args[1])
		}
		info, err := s.fsys.Stat(target)
		if err != nil || !info.Mode.IsDir() {
			wprintf(stderr, "Can't cd %s: '%s' does not exist\n", target, target)
			return 1
		}
		s.cwd = target
		return 0
	case "ls", "lc":
		return s.cmdLS(cmd == "lc", args[1:], stdout, stderr)
	case "cat":
		return s.cmdCat(args[1:], stdin, stdout, stderr)
	case "mkdir":
		for _, a := range args[1:] {
			if !strings.HasPrefix(a, "-") {
				_ = mkdirAll(s.fsys, resolvePath(s.cwd, a)) //nolint:errcheck // best-effort mkdir
			}
		}
		return 0
	case "rm":
		for _, a := range args[1:] {
			if !strings.HasPrefix(a, "-") {
				_ = s.fsys.Remove(resolvePath(s.cwd, a)) //nolint:errcheck // best-effort rm
			}
		}
		return 0
	case "cp", "mv":
		return s.cmdCpMv(cmd == "mv", args[1:], stderr)
	case "grep":
		return s.cmdGrep(args[1:], stdin, stdout, stderr)
	case "sed":
		return s.cmdSed(args[1:], stdin, stdout, stderr)
	case "awk", "tr":
		return s.runPortableCommand(ctx, cmd, args, stdin, stdout, stderr)
	case "wc":
		return s.cmdWC(args[1:], stdin, stdout)
	case "tail":
		return s.cmdTail(args[1:], stdin, stdout)
	case "ns":
		wprint(stdout, "mount #s/cwfs /\nbind /amd64/bin /bin\nbind -a /rc/bin /bin\n"+
			"bind -c #e /env\nbind #c /dev\nbind -a #S /dev\nbind -a #$ /dev\n"+
			"bind #I /net\nbind -a #l /net\nbind #p /proc\nbind -c #s /srv\n")
		return 0
	case "bind", "mount":
		return 0
	case "ps":
		return s.cmdPS(stdout)
	case "slay", "kill":
		workers, _, _ := s.fsys.Workload().Snapshot()
		control := "ctl"
		if cmd == "kill" {
			control = "note"
		}
		for _, worker := range workers {
			if worker.User == s.fsys.User && slices.Contains(args[1:], worker.Cmd) {
				wprintf(stdout, "echo kill>/proc/%d/%s # %s\n", worker.PID, control, worker.Cmd)
			}
		}
		return 0
	case "sysinfo":
		wprintf(stdout, "sysname: %s\ncputype: amd64\nos: Plan 9 (9front)\n"+
			"kernel: /amd64/9pc64\nmemory: 4096M\nip: %s\n", s.env.Config.Hostname, s.env.Config.IPv4)
		return 0
	case "pci", "/bin/pci", "/rc/bin/pci":
		return s.cmdPCI(args[1:], stdout)
	case "disk/fdisk", "/bin/disk/fdisk", "/amd64/bin/disk/fdisk":
		return s.cmdDiskFdisk(args[1:], stdout, stderr)
	case "disk/prep", "/bin/disk/prep", "/amd64/bin/disk/prep":
		return s.cmdDiskPrep(args[1:], stdout, stderr)
	case "disk/parts", "/bin/disk/parts", "/rc/bin/disk/parts":
		return s.cmdDiskParts(args[1:], stdout, stderr)
	case "newuser":
		return s.cmdNewuser(args[1:], stdout, stderr)
	case "ip/ipconfig":
		wprintf(stdout, "ip=%s ipmask=255.255.255.0 ipgw=%s\n", s.env.Config.IPv4, s.env.Config.Gateway)
		return 0
	case "date":
		wprintf(stdout, "%s\n", time.Now().UTC().Format("Mon Jan _2 15:04:05 UTC 2006"))
		return 0
	case "uptime":
		dur := max(time.Since(s.env.BootTime), time.Minute)
		wprintf(stdout, "%s up %d days, %02d:%02d, load 0.02\n",
			s.env.Config.Hostname, int(dur/(24*time.Hour)), int((dur%(24*time.Hour))/time.Hour), int((dur%time.Hour)/time.Minute))
		return 0
	case "fortune":
		wprint(stdout, "Plan 9 from Bell Labs: everything is a file.\n")
		return 0
	case "hget":
		return s.cmdHget(ctx, args[1:], stdout, stderr)
	default:
		wprintf(stderr, "rc: %s: '%s' does not exist\n", cmd, cmd)
		return 1
	}
}

func (s *rcSession) cmdWhatis(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		keys := make([]string, 0, len(s.envVars))
		for k := range s.envVars {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			wprintf(stdout, "%s=%s\n", k, s.envVars[k])
		}
		return 0
	}
	code := 0
	for _, name := range args {
		if val, ok := s.envVars[name]; ok {
			wprintf(stdout, "%s=%s\n", name, val)
			continue
		}
		switch name {
		case "cd", "exit", "whatis":
			wprintf(stdout, "builtin %s\n", name)
		default:
			if _, err := s.fsys.Stat("/bin/" + name); err == nil {
				wprintf(stdout, "/bin/%s\n", name)
			} else {
				wprintf(stderr, "%s: not found\n", name)
				code = 1
			}
		}
	}
	return code
}

func plan9Mode(m fs.FileMode) string {
	var b [11]byte
	if m.IsDir() {
		b[0] = 'd'
	} else {
		b[0] = '-'
	}
	b[1] = '-'
	perm := m.Perm()
	const rwx = "rwxrwxrwx"
	for i := range 9 {
		if perm&(1<<uint(8-i)) != 0 {
			b[2+i] = rwx[i]
		} else {
			b[2+i] = '-'
		}
	}
	return string(b[:])
}

func (s *rcSession) cmdLS(columns bool, args []string, stdout, stderr io.Writer) int {
	long := false
	target := s.cwd
	for _, a := range args {
		if strings.HasPrefix(a, "-") && a != "-" {
			for _, ch := range a[1:] {
				switch ch {
				case 'l':
					long = true
				case 'a', 'd', 'F', 'n', 'p', 'q', 'r', 's', 't', 'u':
				default:
					wprint(stderr, "usage: ls [-ACDFHLMPQSTUacdfglmnopqrstux] [file ...]\n")
					return 1
				}
			}
			continue
		}
		target = resolvePath(s.cwd, a)
	}
	info, statErr := s.fsys.Stat(target)
	if statErr != nil {
		wprintf(stderr, "ls: %s: '%s' does not exist\n", target, target)
		return 1
	}
	if !info.Mode.IsDir() {
		if long {
			wprintf(stdout, "%s M 0 %-6s %-6s %7d %s %s\n",
				plan9Mode(info.Mode), info.Owner, info.Group, info.Size, info.MTime.Format("Jan _2 15:04"), target)
		} else {
			wprintf(stdout, "%s\n", target)
		}
		return 0
	}
	names, err := s.fsys.ReadDir(target)
	if err != nil {
		wprintf(stderr, "ls: %s: '%s' does not exist\n", target, target)
		return 1
	}
	slices.Sort(names)
	if columns && !long {
		wprintf(stdout, "%s\n", strings.Join(names, "  "))
		return 0
	}
	for _, name := range names {
		if long {
			ent, entErr := s.fsys.Stat(path.Join(target, name))
			if entErr != nil {
				continue
			}
			wprintf(stdout, "%s M 0 %-6s %-6s %7d %s %s\n",
				plan9Mode(ent.Mode), ent.Owner, ent.Group, ent.Size, ent.MTime.Format("Jan _2 15:04"), name)
		} else {
			wprintf(stdout, "%s\n", name)
		}
	}
	return 0
}

func (s *rcSession) cmdCat(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		if stdin != nil {
			_, _ = io.Copy(stdout, stdin) //nolint:errcheck // best-effort cat
		}
		return 0
	}
	code := 0
	for _, a := range args {
		p := resolvePath(s.cwd, a)
		if p == "/dev/user" {
			wprint(stdout, s.fsys.User)
			continue
		}
		if p == "/dev/time" {
			now := time.Now().UTC()
			ticks := max(int64(time.Since(s.env.BootTime)/time.Millisecond), 1)
			wprintf(stdout, "%11d %20d %20d %20d", now.Unix(), now.UnixNano(), ticks, 1000)
			continue
		}
		if envKey, ok := strings.CutPrefix(p, "/env/"); ok && !strings.Contains(envKey, "/") {
			if val, exists := s.envVars[envKey]; exists {
				wprint(stdout, val)
				continue
			}
		}
		data, err := s.fsys.ReadFile(p)
		if err != nil {
			wprintf(stderr, "cat: can't open %s: '%s' file does not exist\n", a, a)
			code = 1
			continue
		}
		_, _ = stdout.Write(data) //nolint:errcheck // best-effort cat
	}
	return code
}

func (s *rcSession) cmdCpMv(isMove bool, args []string, stderr io.Writer) int {
	if len(args) < 2 {
		wprint(stderr, "usage: cp from to\n")
		return 1
	}
	src := resolvePath(s.cwd, args[0])
	dst := resolvePath(s.cwd, args[1])
	data, err := s.fsys.ReadFile(src)
	if err != nil {
		wprintf(stderr, "cp: %s: does not exist\n", args[0])
		return 1
	}
	if err := s.fsys.WriteFile(dst, data, 0o644, false); err != nil {
		wprintf(stderr, "cp: %v\n", err)
		return 1
	}
	if isMove {
		_ = s.fsys.Remove(src) //nolint:errcheck // best-effort mv cleanup
	}
	return 0
}

func (s *rcSession) cmdGrep(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var invert, ignoreCase, countOnly, lineNum bool
	var pat string
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" && pat == "" {
			if a == "-e" && i+1 < len(args) {
				pat = args[i+1]
				i++
				continue
			}
			for _, ch := range a[1:] {
				switch ch {
				case 'i':
					ignoreCase = true
				case 'v':
					invert = true
				case 'c':
					countOnly = true
				case 'n':
					lineNum = true
				case 'l', 's', 'b', 'h', 'L':
				default:
					wprint(stderr, "usage: grep [-bchiLlnsv] [-e pattern | -f patternfile | pattern] [file ...]\n")
					return 1
				}
			}
			continue
		}
		if pat == "" {
			pat = a
		} else {
			files = append(files, a)
		}
	}
	if pat == "" {
		wprint(stderr, "usage: grep [-bchiLlnsv] [-e pattern | -f patternfile | pattern] [file ...]\n")
		return 1
	}
	var data []byte
	if len(files) == 0 && stdin != nil {
		data, _ = io.ReadAll(stdin) //nolint:errcheck // best-effort pipe read
	} else {
		for _, f := range files {
			if raw, err := s.fsys.ReadFile(resolvePath(s.cwd, f)); err == nil {
				data = append(data, raw...)
			}
		}
	}
	needle := pat
	if ignoreCase {
		needle = strings.ToLower(needle)
	}
	matches := 0
	for idx, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		hay := line
		if ignoreCase {
			hay = strings.ToLower(hay)
		}
		hit := strings.Contains(hay, needle)
		if invert {
			hit = !hit
		}
		if hit {
			matches++
			if !countOnly {
				if lineNum {
					wprintf(stdout, "%d:%s\n", idx+1, line)
				} else {
					wprintf(stdout, "%s\n", line)
				}
			}
		}
	}
	if countOnly {
		wprintf(stdout, "%d\n", matches)
	}
	if matches > 0 {
		return 0
	}
	return 1
}

func (s *rcSession) cmdSed(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "usage: sed [-n] script [file ...]\n")
		return 1
	}
	script := args[0]
	var data []byte
	if len(args) == 1 && stdin != nil {
		data, _ = io.ReadAll(stdin) //nolint:errcheck // best-effort pipe read
	} else if raw, err := s.fsys.ReadFile(resolvePath(s.cwd, args[1])); err == nil {
		data = raw
	}
	// Support classic Plan 9 `sed Nq` (Plan 9's idiom for `head -n N`).
	if numStr, ok := strings.CutSuffix(script, "q"); ok {
		if n, err := strconv.Atoi(numStr); err == nil && n > 0 {
			lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			for i := 0; i < len(lines) && i < n; i++ {
				wprintf(stdout, "%s\n", lines[i])
			}
			return 0
		}
	}
	_, _ = stdout.Write(data) //nolint:errcheck // best-effort sed passthrough
	return 0
}

func (s *rcSession) runPortableCommand(ctx context.Context, cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	sh := shell.New(s.fsys, 142, s.cwd, s.envVars)
	proc := &shell.Proc{
		Sh:     sh,
		PID:    143,
		Path:   "/amd64/bin/" + cmd,
		Args:   args,
		Stdin:  stdin,
		Stdout: stdout,
		Stderr: stderr,
	}
	return posixcmd.PortableCommands()[cmd](ctx, proc)
}

func (s *rcSession) cmdWC(args []string, stdin io.Reader, stdout io.Writer) int {
	var data []byte
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		if stdin != nil {
			data, _ = io.ReadAll(stdin) //nolint:errcheck // best-effort pipe read
		}
	} else if raw, err := s.fsys.ReadFile(resolvePath(s.cwd, args[0])); err == nil {
		data = raw
	}
	lines := strings.Count(string(data), "\n")
	words := len(strings.Fields(string(data)))
	if slices.Contains(args, "-l") {
		wprintf(stdout, "%7d\n", lines)
		return 0
	}
	wprintf(stdout, "%7d %7d %7d\n", lines, words, len(data))
	return 0
}

func (s *rcSession) cmdTail(args []string, stdin io.Reader, stdout io.Writer) int {
	limit := 10
	var file string
	for i := 0; i < len(args); i++ {
		if args[i] == "-n" && i+1 < len(args) {
			if v, err := strconv.Atoi(args[i+1]); err == nil && v > 0 {
				limit = v
			}
			i++
			continue
		}
		if strings.HasPrefix(args[i], "-") {
			if v, err := strconv.Atoi(args[i][1:]); err == nil && v > 0 {
				limit = v
			}
			continue
		}
		file = args[i]
	}
	var data []byte
	if file != "" {
		data, _ = s.fsys.ReadFile(resolvePath(s.cwd, file)) //nolint:errcheck // best-effort tail read
	} else if stdin != nil {
		data, _ = io.ReadAll(stdin) //nolint:errcheck // best-effort pipe read
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	start := max(len(lines)-limit, 0)
	for _, l := range lines[start:] {
		wprintf(stdout, "%s\n", l)
	}
	return 0
}

func (s *rcSession) cmdNewuser(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "" {
		wprint(stderr, "usage: newuser username\n")
		return 1
	}
	name := args[0]
	raw, readErr := s.fsys.ReadFile("/adm/users")
	if readErr != nil {
		raw = nil
	}
	text := string(raw)
	maxUID := 102
	for line := range strings.Lines(text) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 2 {
			continue
		}
		if f[1] == name {
			wprintf(stderr, "newuser: user %s already exists\n", name)
			return 1
		}
		if uid, err := strconv.Atoi(f[0]); err == nil && uid >= 100 && uid < 10000 && uid > maxUID {
			maxUID = uid
		}
	}
	var sb strings.Builder
	sb.WriteString(text)
	if text != "" && !strings.HasSuffix(text, "\n") {
		sb.WriteByte('\n')
	}
	fmt.Fprintf(&sb, "%d:%s:%s:\n", maxUID+1, name, name)
	if err := s.fsys.WriteFile("/adm/users", []byte(sb.String()), 0o644, false); err != nil {
		wprintf(stderr, "newuser: %v\n", err)
		return 1
	}
	_ = mkdirAll(s.fsys, "/usr/"+name) //nolint:errcheck // best-effort home dir
	wprintf(stdout, "added user %s (%d)\n", name, maxUID+1)
	return 0
}

func (s *rcSession) cmdPCI(args []string, stdout io.Writer) int {
	verbose := slices.Contains(args, "-v")
	if !verbose {
		if data, err := s.fsys.ReadFile("/dev/pci"); err == nil {
			_, _ = stdout.Write(data) //nolint:errcheck // best-effort pci read
			return 0
		}
	}
	wprint(stdout, "0.0.0:\tbrg  06.00.00 8086/1237   0\n")
	if verbose {
		wprint(stdout, "\tIntel Corporation 440FX - 82441FX PMC\n")
	}
	wprint(stdout, "0.1.0:\tbrg  06.01.00 8086/7000   0\n")
	if verbose {
		wprint(stdout, "\tIntel Corporation 82371SB PIIX3 ISA\n")
	}
	wprint(stdout, "0.1.3:\tbrg  06.80.00 8086/7113   9\n")
	if verbose {
		wprint(stdout, "\tIntel Corporation 82371AB/EB/MB PIIX4 ACPI\n")
	}
	wprint(stdout, "0.2.0:\tvid  03.00.00 1234/1111   0 0:e0000008 16777216\n")
	if verbose {
		wprint(stdout, "\tBochs/VGA compatible display adapter\n")
	}
	wprint(stdout, "0.3.0:\tnet  02.00.00 1af4/1000  11 0:0000c001 32 1:febc0000 4096\n")
	if verbose {
		wprint(stdout, "\tRed Hat, Inc. Virtio network device\n")
	}
	wprint(stdout, "0.4.0:\tdisk 01.06.01 8086/2922  10 4:0000c041 32 5:febc1000 4096\n")
	if verbose {
		wprint(stdout, "\tIntel Corporation 82801IR/IO/IH (ICH9R/DO/DH) 6 port SATA Controller [AHCI mode]\n")
	}
	wprint(stdout, "0.5.0:\tusb  0c.03.30 1b36/000d  10 0:febc4000 16384\n")
	if verbose {
		wprint(stdout, "\tRed Hat, Inc. XHCI Host Controller\n")
	}
	return 0
}

func (s *rcSession) cmdDiskFdisk(args []string, stdout, stderr io.Writer) int {
	printMode := false
	target := "/dev/sdE0/data"
	for _, a := range args {
		if a == "-p" {
			printMode = true
			continue
		}
		if !strings.HasPrefix(a, "-") {
			target = resolvePath(s.cwd, a)
		}
	}
	if _, err := s.fsys.Stat(target); err != nil {
		wprintf(stderr, "disk/fdisk: can't open %s: '%s' file does not exist\n", target, target)
		return 1
	}
	if printMode {
		wprint(stdout, "part plan9 2048 67108864\n")
		return 0
	}
	wprint(stdout, "plan9                    2048  67108864 (67106816 sectors, 31.99 GB)\n")
	return 0
}

func (s *rcSession) cmdDiskPrep(args []string, stdout, stderr io.Writer) int {
	printMode := false
	target := "/dev/sdE0/plan9"
	for _, a := range args {
		if a == "-p" {
			printMode = true
			continue
		}
		if !strings.HasPrefix(a, "-") {
			target = resolvePath(s.cwd, a)
		}
	}
	if _, err := s.fsys.Stat(target); err != nil {
		wprintf(stderr, "disk/prep: can't open %s: '%s' file does not exist\n", target, target)
		return 1
	}
	if printMode {
		wprint(stdout, "part 9fat 0 204800\n"+
			"part nvram 204800 204801\n"+
			"part fscache 204801 8593409\n"+
			"part fsworm 8593409 58925057\n"+
			"part other 58925057 67106816\n")
		return 0
	}
	wprint(stdout, "9fat                      0    204800 (204800 sectors, 100.00 MB)\n"+
		"nvram                204800    204801 (1 sectors, 512 B)\n"+
		"fscache              204801   8593409 (8388608 sectors, 4.00 GB)\n"+
		"fsworm              8593409  58925057 (50331648 sectors, 24.00 GB)\n"+
		"other              58925057  67106816 (8181759 sectors, 3.90 GB)\n")
	return 0
}

func (s *rcSession) cmdDiskParts(args []string, stdout, stderr io.Writer) int {
	target := "/dev/sdE0"
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			target = resolvePath(s.cwd, a)
			break
		}
	}
	if _, err := s.fsys.Stat(target); err != nil {
		wprintf(stderr, "disk/parts: can't open %s: '%s' file does not exist\n", target, target)
		return 1
	}
	wprintf(stdout, "%s/data 0 67108864\n"+
		"%s/plan9 2048 67108864\n"+
		"%s/9fat 2048 206848\n"+
		"%s/nvram 206848 206849\n"+
		"%s/fscache 206849 8595457\n"+
		"%s/fsworm 8595457 58927105\n"+
		"%s/other 58927105 67108864\n",
		target, target, target, target, target, target, target)
	return 0
}

func (s *rcSession) cmdPS(stdout io.Writer) int {
	wprintf(stdout, "%-10s %5d    0:01   0:00   0:00     4096K Await    init\n", "glenda", 1)
	wprintf(stdout, "%-10s %5d    0:04   0:01   0:00    18432K Sleep    cwfs64x\n", "glenda", 14)
	wprintf(stdout, "%-10s %5d    0:02   0:00   0:00     6144K Sleep    factotum\n", "glenda", 28)
	wprintf(stdout, "%-10s %5d    0:01   0:00   0:00     5120K Sleep    sshserve\n", "glenda", 84)
	for _, vp := range shell.ListProcs(s.fsys) {
		state := "Sleep"
		switch vp.State {
		case "R":
			state = "Running"
		case "T":
			state = "Stopped"
		}
		wprintf(stdout, "%-10s %5d %4d:%02d   0:00   0:00 %8dK %-8s %s\n", vp.User, vp.PID,
			int(vp.CPU.Minutes()), int(vp.CPU.Seconds())%60, max(vp.RSSKB, 4096), state, vp.Cmd)
	}
	wprintf(stdout, "%-10s %5d    0:00   0:00   0:00     2048K Running  rc\n", s.fsys.User, 142)
	return 0
}

func (s *rcSession) cmdHget(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var outFile, rawURL string
	for i := 0; i < len(args); i++ {
		if args[i] == "-o" && i+1 < len(args) {
			outFile = args[i+1]
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") && rawURL == "" {
			rawURL = args[i]
		}
	}
	if rawURL == "" {
		wprint(stderr, "usage: hget [-o file] url\n")
		return 1
	}
	if s.env.Fetcher == nil {
		wprint(stderr, "hget: dial failed\n")
		return 1
	}
	resp, err := s.env.Fetcher.Get(ctx, rawURL, "Plan9-hget/9front")
	if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
		wprintf(stderr, "hget: %v\n", err)
		return 1
	}
	if resp == nil || resp.Code >= 400 {
		wprint(stderr, "hget: http error\n")
		return 1
	}
	if outFile != "" {
		dst := resolvePath(s.cwd, outFile)
		if err := s.fsys.WriteDownload(dst, rawURL, resp.Body, err != nil); err != nil {
			wprintf(stderr, "hget: %v\n", err)
			return 1
		}
		return 0
	}
	_, _ = stdout.Write(resp.Body) //nolint:errcheck // best-effort hget
	return 0
}

func hasUnquotedPOSIXOp(line string) bool {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "(") {
		return true
	}
	inSingle := false
	parenDepth := 0
	for i := range len(line) {
		c := line[i]
		if c == '\'' {
			inSingle = !inSingle
			continue
		}
		if inSingle {
			continue
		}
		switch {
		case c == '(':
			parenDepth++
		case c == ')' && parenDepth > 0:
			parenDepth--
		case c == ';' && parenDepth > 0:
			// POSIX subshell `(cmd1; cmd2)` is a syntax error in Plan 9 rc.
			return true
		default:
		}
		if i+1 < len(line) {
			if (c == '&' && line[i+1] == '&') || (c == '|' && line[i+1] == '|') {
				return true
			}
		}
	}
	return false
}

func splitUnquoted(line string, sep byte) []string {
	var out []string
	var cur strings.Builder
	inSingle := false
	for i := range len(line) {
		c := line[i]
		if c == '\'' {
			inSingle = !inSingle
			cur.WriteByte(c)
			continue
		}
		if !inSingle && c == sep {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	out = append(out, cur.String())
	return out
}

func cutUnquoted(raw, sep string) (before, after string, ok bool) {
	inSingle := false
	for i := 0; i <= len(raw)-len(sep); i++ {
		if raw[i] == '\'' {
			inSingle = !inSingle
			continue
		}
		if !inSingle && raw[i:i+len(sep)] == sep {
			return raw[:i], raw[i+len(sep):], true
		}
	}
	return raw, "", false
}

func isIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func splitRCArgs(raw string, envVars map[string]string) []string {
	var args []string
	var cur strings.Builder
	inSingle := false
	wasQuoted := false
	hasToken := false
	flush := func() {
		if !hasToken {
			return
		}
		tok := cur.String()
		if !wasQuoted {
			tok = expandRCVar(tok, envVars)
		}
		args = append(args, tok)
		cur.Reset()
		wasQuoted = false
		hasToken = false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '\'' && inSingle && i+1 < len(raw) && raw[i+1] == '\'':
			// Real Plan 9 rc escapes a literal single quote as '' inside '...'.
			cur.WriteByte('\'')
			hasToken = true
			i++
		case c == '\'':
			inSingle = !inSingle
			wasQuoted = true
			hasToken = true
		case (c == ' ' || c == '\t') && !inSingle:
			flush()
		default:
			cur.WriteByte(c)
			hasToken = true
		}
	}
	flush()
	return args
}

func expandRCVar(tok string, envVars map[string]string) string {
	if name, ok := strings.CutPrefix(tok, "$"); ok {
		if val, exists := envVars[name]; exists {
			return val
		}
	}
	return tok
}

func mkdirAll(fsys *vfs.FS, target string) error {
	cleaned := path.Clean(target)
	if cleaned == "/" || cleaned == "." {
		return nil
	}
	if info, err := fsys.Stat(cleaned); err == nil {
		if info.Mode.IsDir() {
			return nil
		}
		return vfs.ErrExist
	}
	if err := mkdirAll(fsys, path.Dir(cleaned)); err != nil {
		return err
	}
	err := fsys.Mkdir(cleaned, 0o755)
	if errors.Is(err, vfs.ErrExist) {
		return nil
	}
	return err
}

// workloadControl handles writes to the resident job's process control files.
func (s *rcSession) workloadControl(target, data string) (bool, string) {
	proc, ok := strings.CutPrefix(target, "/proc/")
	pidText, file, _ := strings.Cut(proc, "/")
	if !ok || (file != "ctl" && file != "note") {
		return false, ""
	}
	pid, err := strconv.Atoi(pidText)
	if err != nil {
		return false, ""
	}
	var signal string
	switch strings.TrimSpace(data) {
	case "kill":
		signal = "KILL"
	case "stop":
		signal = "STOP"
	case "start":
		signal = "CONT"
	default:
		return false, ""
	}
	return s.fsys.Workload().Signal(pid, signal, s.fsys.User, s.fsys.Superuser())
}
