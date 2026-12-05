package plan9

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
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
) int {
	sess := e.newRCSession(fsys, home)
	reader := bufio.NewReader(rw)
	for !sess.exited {
		select {
		case <-ctx.Done():
			return sess.last
		default:
		}
		wprint(rw, e.Prompt(fsys.User, sess.cwd))
		line, err := reader.ReadString('\n')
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
		mw := io.MultiWriter(rw, &capBuf)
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
	status := 0
	for part := range strings.SplitSeq(line, ";") {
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
	stages := strings.Split(raw, "|")
	curIn := stdin
	code := 0
	for i, st := range stages {
		var buf bytes.Buffer
		outW := stdout
		if i < len(stages)-1 {
			outW = &buf
		}
		code = s.execSingle(ctx, strings.TrimSpace(st), curIn, outW, stderr)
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
	var redirPath string
	var redirAppend bool
	if before, after, ok := strings.Cut(raw, ">>"); ok {
		raw = strings.TrimSpace(before)
		redirPath = strings.TrimSpace(after)
		redirAppend = true
	} else if before, after, ok := strings.Cut(raw, ">"); ok {
		raw = strings.TrimSpace(before)
		redirPath = strings.TrimSpace(after)
	}
	args := splitRCArgs(raw, s.envVars)
	if len(args) == 0 {
		return 0
	}
	var fileBuf bytes.Buffer
	outW := stdout
	if redirPath != "" {
		outW = &fileBuf
	}
	code := s.dispatch(ctx, args, stdin, outW, stderr)
	if redirPath != "" {
		target := resolvePath(s.cwd, redirPath)
		if err := s.fsys.WriteFile(target, fileBuf.Bytes(), 0o644, redirAppend); err != nil {
			wprintf(stderr, "rc: can't open %s: %v\n", redirPath, err)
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
		wprintf(stdout, "%s\n", strings.Join(args[1:], " "))
		return 0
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
			wprintf(stderr, "cd: %s: directory does not exist\n", target)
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
		return s.cmdGrep(args[1:], stdin, stdout)
	case "wc":
		return s.cmdWC(args[1:], stdin, stdout)
	case "head":
		return s.cmdHead(args[1:], stdin, stdout)
	case "ns":
		wprint(stdout, "mount #s/cwfs /\nbind /amd64/bin /bin\nbind -a /rc/bin /bin\n"+
			"bind #c /dev\nbind #I /net\nbind #p /proc\nbind #s /srv\n")
		return 0
	case "bind", "mount":
		return 0
	case "ps":
		return s.cmdPS(stdout)
	case "sysinfo":
		wprintf(stdout, "sysname: %s\ncputype: amd64\nos: Plan 9 (9front)\n"+
			"kernel: /amd64/9pc64\nmemory: 4096M\nip: %s\n", s.env.Config.Hostname, s.env.Config.IPv4)
		return 0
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
		wprintf(stderr, "rc: %s: not found\n", cmd)
		return 1
	}
}

func (s *rcSession) cmdLS(columns bool, args []string, stdout, stderr io.Writer) int {
	long := false
	target := s.cwd
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "l") {
				long = true
			}
			continue
		}
		target = resolvePath(s.cwd, a)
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
			ent, statErr := s.fsys.Stat(path.Join(target, name))
			if statErr != nil {
				continue
			}
			wprintf(stdout, "%s M 0 %-6s %-6s %6d %s %s\n",
				ent.Mode.String(), ent.Owner, ent.Group, ent.Size, ent.MTime.Format("Jan _2 15:04"), name)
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

func (s *rcSession) cmdGrep(args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) == 0 {
		return 1
	}
	pat := args[0]
	var data []byte
	if len(args) == 1 && stdin != nil {
		data, _ = io.ReadAll(stdin) //nolint:errcheck // best-effort pipe read
	} else {
		for _, f := range args[1:] {
			if raw, err := s.fsys.ReadFile(resolvePath(s.cwd, f)); err == nil {
				data = append(data, raw...)
			}
		}
	}
	found := false
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.Contains(line, pat) {
			wprintf(stdout, "%s\n", line)
			found = true
		}
	}
	if found {
		return 0
	}
	return 1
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
	wprintf(stdout, "%7d %7d %7d\n", lines, words, len(data))
	return 0
}

func (*rcSession) cmdHead(_ []string, stdin io.Reader, stdout io.Writer) int {
	if stdin == nil {
		return 0
	}
	data, _ := io.ReadAll(stdin) //nolint:errcheck // best-effort pipe read
	lines := strings.Split(string(data), "\n")
	for i := 0; i < len(lines) && i < 10; i++ {
		wprintf(stdout, "%s\n", lines[i])
	}
	return 0
}

func (s *rcSession) cmdPS(stdout io.Writer) int {
	wprintf(stdout, "%-10s %5d    0:01   0:00    4096K Await    init\n", "glenda", 1)
	wprintf(stdout, "%-10s %5d    0:04   0:01   18432K Sleep    cwfs64x\n", "glenda", 14)
	wprintf(stdout, "%-10s %5d    0:02   0:00    6144K Sleep    factotum\n", "glenda", 28)
	wprintf(stdout, "%-10s %5d    0:01   0:00    5120K Sleep    sshd\n", "glenda", 84)
	for _, vp := range shell.ListProcs(s.fsys) {
		wprintf(stdout, "%-10s %5d    0:00   0:00    4096K Sleep    %s\n", vp.User, vp.PID, vp.Cmd)
	}
	wprintf(stdout, "%-10s %5d    0:00   0:00    2048K Running  rc\n", s.fsys.User, 142)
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
		if err := s.fsys.WriteFile(dst, resp.Body, 0o644, false); err != nil {
			wprintf(stderr, "hget: %v\n", err)
			return 1
		}
		s.fsys.SetSourceURL(dst, rawURL)
		return 0
	}
	_, _ = stdout.Write(resp.Body) //nolint:errcheck // best-effort hget
	return 0
}

func splitRCArgs(raw string, envVars map[string]string) []string {
	var args []string
	var cur strings.Builder
	inSingle := false
	for i := range len(raw) {
		c := raw[i]
		switch {
		case c == '\'':
			inSingle = !inSingle
		case (c == ' ' || c == '\t') && !inSingle:
			if cur.Len() > 0 {
				args = append(args, expandRCVar(cur.String(), envVars))
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		args = append(args, expandRCVar(cur.String(), envVars))
	}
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
