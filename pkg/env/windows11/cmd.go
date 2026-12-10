package windows11

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/canary"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/iis"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

type cmdSession struct {
	login   time.Time // when the session began, as quser reports the logon
	env     *Env
	fsys    *vfs.FS
	envVars map[string]string
	onStart func(string)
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

func (e *Env) newCmdSession(fsys *vfs.FS, home string, onStart func(string)) *cmdSession {
	if home == "" || !strings.HasPrefix(home, "/C") {
		home = e.flavor.userHome("Administrator")
	}
	// Ensure profile directories exist for arbitrary attacker usernames.
	if err := mkdirAll(fsys, home); err == nil {
		_ = mkdirAll(fsys, home+"/"+e.flavor.tempVFSRel()) //nolint:errcheck // best-effort profile temp dir
	}
	return &cmdSession{
		env:     e,
		fsys:    fsys,
		cwd:     home,
		envVars: e.InitialEnv(fsys.User),
		onStart: onStart,
		login:   time.Now().UTC(),
	}
}

// RunExec implements env.ShellRunner for single-command SSH exec sessions.
func (e *Env) RunExec(ctx context.Context, req env.ExecRequest) int {
	sess := e.newCmdSession(req.FS, req.Home, req.OnStart)
	if req.OnStart != nil {
		req.OnStart(req.Cmd)
	}
	return sess.execLine(ctx, req.Cmd, req.Stdin, req.Stdout, req.Stderr)
}

// RunInteractive implements env.ShellRunner for interactive Windows OpenSSH cmd.exe sessions.
func (e *Env) RunInteractive(
	ctx context.Context, fsys *vfs.FS, home string,
	rw io.ReadWriter,
	onStart func(string), onCmd func(string, string, int),
) int {
	sess := e.newCmdSession(fsys, home, onStart)
	wprintf(rw, "%s\r\n%s\r\n\r\n", e.flavor.VerBanner, e.flavor.Copyright)

	reader := env.NewLineReader(rw)
	for !sess.exited {
		select {
		case <-ctx.Done():
			return sess.last
		default:
		}
		_, _ = fmt.Fprintf(rw, "%s>", vfsToWin(sess.cwd)) //nolint:errcheck // best-effort prompt
		line, err := reader.ReadLine()
		if err != nil && line == "" {
			return sess.last
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(line) == "" {
			_, _ = io.WriteString(rw, "\r\n") //nolint:errcheck // best-effort newline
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

type cmdChunk struct {
	text string
	op   string // "", "&", "&&", "||"
}

func (s *cmdSession) execLine(ctx context.Context, line string, stdin io.Reader, stdout, stderr io.Writer) int {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return 0
	}
	chunks := splitCmdOperators(trimmed)
	status := 0
	for _, ch := range chunks {
		if s.exited {
			break
		}
		if ch.op == "&&" && status != 0 {
			continue
		}
		if ch.op == "||" && status == 0 {
			continue
		}
		status = s.execPipeline(ctx, ch.text, stdin, stdout, stderr)
		s.last = status
	}
	return status
}

func (s *cmdSession) execPipeline(ctx context.Context, raw string, stdin io.Reader, stdout, stderr io.Writer) int {
	stages := splitPipe(raw)
	if len(stages) == 0 {
		return 0
	}
	curIn := stdin
	lastCode := 0
	for i, stage := range stages {
		var buf bytes.Buffer
		outW := stdout
		if i < len(stages)-1 {
			outW = &buf
		}
		lastCode = s.execSingle(ctx, stage, curIn, outW, stderr)
		if i < len(stages)-1 {
			curIn = bytes.NewReader(buf.Bytes())
		}
	}
	return lastCode
}

func (s *cmdSession) execSingle(ctx context.Context, raw string, stdin io.Reader, stdout, stderr io.Writer) int {
	expanded := s.expandEnvVars(strings.TrimSpace(raw))
	if expanded == "" {
		return 0
	}
	expanded = strings.TrimPrefix(expanded, "@")
	redir := parseRedirections(expanded)
	args := splitCmdArgs(redir.cmdText)
	if len(args) == 0 {
		return 0
	}

	var fileBuf, errBuf bytes.Buffer
	outW := stdout
	errW := stderr
	var outTarget, errTarget string
	if redir.path != "" {
		if strings.EqualFold(redir.path, "nul") {
			outW = io.Discard
		} else {
			outTarget = winToVFS(s.fsys, s.cwd, redir.path)
			if err := s.checkRedirectTarget(outTarget); err != nil {
				wprintf(stderr, "%s\r\n", winRedirErrText(err))
				return 1
			}
			outW = &fileBuf
		}
	}
	switch {
	case redir.dropErr:
		errW = io.Discard
	case redir.errPath != "":
		if strings.EqualFold(redir.errPath, "nul") {
			errW = io.Discard
		} else {
			errTarget = winToVFS(s.fsys, s.cwd, redir.errPath)
			if err := s.checkRedirectTarget(errTarget); err != nil {
				wprintf(stderr, "%s\r\n", winRedirErrText(err))
				return 1
			}
			errW = &errBuf
		}
	case redir.mergeErr:
		errW = outW
	default:
	}

	code := s.dispatch(ctx, args, redir.cmdText, stdin, outW, errW)

	if outTarget != "" {
		if err := s.fsys.WriteFile(outTarget, fileBuf.Bytes(), 0o644, redir.append); err != nil {
			wprintf(stderr, "%s\r\n", winRedirErrText(err))
			return 1
		}
	}
	if errTarget != "" {
		if err := s.fsys.WriteFile(errTarget, errBuf.Bytes(), 0o644, redir.errAppend); err != nil {
			wprintf(stderr, "%s\r\n", winRedirErrText(err))
			return 1
		}
	}
	return code
}

func (s *cmdSession) checkRedirectTarget(vfsTarget string) error {
	parent := path.Dir(vfsTarget)
	node, err := s.fsys.Stat(parent)
	if err != nil {
		return err
	}
	if !node.Mode.IsDir() {
		return vfs.ErrNotExist
	}
	if existing, err := s.fsys.Stat(vfsTarget); err == nil && existing.Mode.IsDir() {
		return vfs.ErrIsDir
	}
	return nil
}

func winRedirErrText(err error) string {
	switch {
	case errors.Is(err, vfs.ErrPerm), errors.Is(err, vfs.ErrIsDir):
		return "Access is denied."
	default:
		return "The system cannot find the path specified."
	}
}

func (s *cmdSession) dispatch(ctx context.Context, args []string, rawLine string, stdin io.Reader, stdout, stderr io.Writer) int {
	rawName := args[0]
	// Strip leading drive/path for standard System32 binaries if invoked by full path.
	base := rawName
	if idx := strings.LastIndexAny(base, `\/`); idx >= 0 {
		base = base[idx+1:]
	}
	lower := strings.ToLower(strings.TrimSuffix(base, ".exe"))
	s.env.ExecDelay(ctx, lower)

	switch lower {
	case "rem":
		return 0
	case "for":
		// Linux-style `for f in ...` triggers a cmd.exe syntax error on the loop variable.
		if len(args) >= 2 && !strings.HasPrefix(args[1], "%") && !strings.HasPrefix(args[1], "/") {
			wprintf(stderr, "%s was unexpected at this time.\r\n", args[1])
			return 1
		}
		wprintf(stderr, "The syntax of the command is incorrect.\r\n")
		return 1
	case "exit":
		s.exited = true
		return 0
	case "cls":
		_, _ = io.WriteString(stdout, "\x1b[2J\x1b[H") //nolint:errcheck // best-effort cls
		return 0
	case "ver":
		_, _ = fmt.Fprintf(stdout, "\r\n%s\r\n", s.env.flavor.VerBanner) //nolint:errcheck // best-effort
		return 0
	case "hostname":
		_, _ = fmt.Fprintf(stdout, "%s\r\n", s.env.Config.Hostname) //nolint:errcheck // best-effort
		return 0
	case "whoami":
		return s.cmdWhoami(args[1:], stdout)
	case "quser":
		return s.cmdQuser(stdout)
	case "query":
		return s.cmdQuery(args[1:], stdout, stderr)
	case "echo":
		return s.cmdEcho(rawLine, stdout)
	case "set":
		return s.cmdSet(args[1:], stdout)
	case "cd", "chdir":
		return s.cmdCD(args[1:], stdout, stderr)
	case "dir":
		return s.cmdDir(args[1:], stdout, stderr)
	case "type":
		return s.cmdType(args[1:], stdout, stderr)
	case "mkdir", "md":
		return s.cmdMkdir(args[1:], stderr)
	case "del", "erase":
		return s.cmdDel(args[1:], stderr)
	case "rmdir", "rd":
		return s.cmdRmdir(args[1:], stderr)
	case "copy", "move":
		return s.cmdCopyMove(lower == "move", args[1:], stdout, stderr)
	case "systeminfo":
		return s.cmdSysteminfo(stdout)
	case "ipconfig":
		return s.cmdIpconfig(args[1:], stdout)
	case "netstat":
		return s.cmdNetstat(stdout)
	case "route":
		return s.cmdRoute(args[1:], stdout)
	case "cmd":
		return s.cmdCmd(ctx, args[1:], rawLine, stdin, stdout, stderr)
	case "tasklist":
		return s.cmdTasklist(args[1:], stdout)
	case "taskkill":
		return s.cmdTaskkill(args[1:], stdout, stderr)
	case "net":
		return s.cmdNet(args[1:], stdout, stderr)
	case "wmic":
		return s.cmdWmic(args[1:], stdout)
	case "vol":
		return s.cmdVol(args[1:], stdout, stderr)
	case "fsutil":
		return s.cmdFsutil(args[1:], stdout, stderr)
	case "diskpart":
		return s.cmdDiskpart(args[1:], stdin, stdout, stderr)
	case "mountvol":
		return s.cmdMountvol(stdout)
	case "sc":
		return s.cmdSC(args[1:], stdout, stderr)
	case "schtasks":
		return s.cmdSchtasks(args[1:], stdout)
	case "reg":
		return s.cmdReg(args[1:], stdout)
	case "cmdkey":
		return s.cmdCmdkey(args[1:], stdout)
	case "vaultcmd":
		return s.cmdVaultcmd(args[1:], stdout, stderr)
	case "netsh":
		return s.cmdNetsh(args[1:], stdout)
	case "findstr":
		return s.cmdFindstr(args[1:], stdin, stdout)
	case "nvidia-smi":
		return s.cmdNvidiaSMI(ctx, args, stdout, stderr)
	case "certutil":
		return s.cmdCertutil(ctx, args[1:], stdout, stderr)
	case "curl":
		if !s.env.flavor.HasCurl {
			wprintf(stderr, "'%s' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n", rawName)
			return 1
		}
		return s.cmdCurl(ctx, args[1:], stdout, stderr)
	case "java":
		return s.cmdJava(rawName, args[1:], stdout, stderr)
	case "node":
		return s.cmdNode(args[1:], stdout, stderr)
	case "httpd":
		return s.cmdHttpd(args[1:], stdout, stderr)
	case "php":
		return s.cmdPHP(args[1:], stdout, stderr)
	case "perl":
		return s.cmdPerl(args[1:], stdout, stderr)
	case "psql":
		return s.cmdPsql(ctx, rawName, args[1:], stdin, stdout, stderr)
	case "bitsadmin":
		return s.cmdBitsadmin(ctx, args[1:], stdout, stderr)
	case "powershell", "pwsh":
		return s.cmdPowerShell(ctx, args[1:], rawLine, stdout, stderr)
	case "start":
		return s.cmdStart(args[1:], stdout)
	case "ping":
		return s.cmdPing(args[1:], stdout)
	case "timeout":
		_, _ = io.WriteString(stdout, "\r\nWaiting for 0 seconds, press a key to continue ...\r\n") //nolint:errcheck // best-effort
		return 0
	case "ssh", "scp", "sftp":
		if s.env.OnOutbound != nil {
			s.env.OnOutbound(lower, args[1:])
		}
		_, _ = fmt.Fprintf(stderr, "%s: connect to host: Network is unreachable\r\n", lower) //nolint:errcheck // best-effort
		return 1
	default:
		return s.execUnknown(ctx, rawName, args, stdin, stdout, stderr)
	}
}

func (s *cmdSession) execUnknown(ctx context.Context, rawName string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Check if rawName refers to a file present in the VFS (.bat/.cmd/.exe).
	for _, cand := range []string{rawName, rawName + ".exe", rawName + ".bat", rawName + ".cmd"} {
		vfsPath := winToVFS(s.fsys, s.cwd, cand)
		info, err := s.fsys.Stat(vfsPath)
		if err != nil || info.Mode.IsDir() {
			continue
		}
		ext := strings.ToLower(path.Ext(vfsPath))
		if ext == ".bat" || ext == ".cmd" {
			data, err := s.fsys.ReadFile(vfsPath)
			if err != nil {
				return 1
			}
			code := 0
			for line := range strings.SplitSeq(string(data), "\n") {
				code = s.execLine(ctx, line, stdin, stdout, stderr)
				if s.exited {
					break
				}
			}
			return code
		}
		if ext == ".exe" {
			shell.RegisterProc(s.fsys, shell.VirtualProc{
				PPID: 1200,
				User: s.fsys.User,
				Cmd:  path.Base(vfsPath),
				Args: strings.Join(args, " "),
			})
			return 0
		}
	}
	wprintf(stderr, "'%s' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n", rawName)
	return 1
}

func (s *cmdSession) cmdWhoami(args []string, stdout io.Writer) int {
	user := strings.TrimSpace(s.fsys.User)
	if user == "" {
		user = "Administrator"
	}
	var hostUser string
	switch {
	case strings.EqualFold(user, "SYSTEM"):
		hostUser = `nt authority\system`
	case strings.EqualFold(user, pgAccount):
		hostUser = `nt authority\network service`
	case strings.EqualFold(user, iis.DefaultUser):
		hostUser = `iis apppool\defaultapppool`
	default:
		hostUser = strings.ToLower(s.env.Config.Hostname) + `\` + strings.ToLower(user)
	}
	sid, groups, isAdmin := s.currentUserToken()
	isService := strings.EqualFold(user, iis.DefaultUser) || strings.EqualFold(user, pgAccount)
	for _, arg := range args {
		switch strings.ToLower(arg) {
		case "/user":
			writeWhoamiUser(stdout, hostUser, sid)
			return 0
		case "/priv":
			writeWhoamiPrivs(stdout, isAdmin, isService)
			return 0
		case "/groups":
			writeWhoamiGroups(stdout, groups, isAdmin)
			return 0
		case "/all":
			writeWhoamiUser(stdout, hostUser, sid)
			writeWhoamiGroups(stdout, groups, isAdmin)
			writeWhoamiPrivs(stdout, isAdmin, isService)
			return 0
		default:
		}
	}
	wprintf(stdout, "%s\r\n", hostUser)
	return 0
}

func writeWhoamiUser(stdout io.Writer, hostUser, sid string) {
	wprintf(stdout, "\r\nUSER INFORMATION\r\n----------------\r\n\r\n"+
		"User Name                      SID\r\n"+
		"============================== =============================================\r\n"+
		"%-30s %s\r\n", hostUser, sid)
}

func writeWhoamiGroups(stdout io.Writer, groups []string, isAdmin bool) {
	wprint(stdout, "\r\nGROUP INFORMATION\r\n-----------------\r\n\r\n"+
		"Group Name                             Type             SID          Attributes\r\n"+
		"====================================== ================ ============ "+
		"==================================================\r\n"+
		"Everyone                               Well-known group S-1-1-0      "+
		"Mandatory group, Enabled by default, Enabled group\r\n")
	if isAdmin {
		wprint(stdout, "BUILTIN\\Administrators                 Alias            S-1-5-32-544 "+
			"Mandatory group, Enabled by default, Enabled group, Group owner\r\n")
	}
	wprint(stdout, "BUILTIN\\Users                          Alias            S-1-5-32-545 "+
		"Mandatory group, Enabled by default, Enabled group\r\n")
	if hasGroupCI(groups, "Remote Desktop Users") {
		wprint(stdout, "BUILTIN\\Remote Desktop Users           Alias            S-1-5-32-555 "+
			"Mandatory group, Enabled by default, Enabled group\r\n")
	}
	wprint(stdout, "NT AUTHORITY\\Authenticated Users       Well-known group S-1-5-11     "+
		"Mandatory group, Enabled by default, Enabled group\r\n")
	if isAdmin {
		wprint(stdout, "Mandatory Label\\High Mandatory Level   Label            S-1-16-12288 \r\n")
	} else {
		wprint(stdout, "Mandatory Label\\Medium Mandatory Level Label            S-1-16-8192  \r\n")
	}
}

func writeWhoamiPrivs(stdout io.Writer, isAdmin, isService bool) {
	wprint(stdout, "\r\nPRIVILEGES INFORMATION\r\n----------------------\r\n\r\n"+
		"Privilege Name                Description                          State\r\n"+
		"============================= ==================================== ========\r\n")
	if isAdmin {
		wprint(stdout,
			"SeDebugPrivilege              Debug programs                       Enabled\r\n"+
				"SeBackupPrivilege             Back up files and directories        Disabled\r\n"+
				"SeRestorePrivilege            Restore files and directories        Disabled\r\n"+
				"SeTakeOwnershipPrivilege      Take ownership of files or other obj Disabled\r\n"+
				"SeImpersonatePrivilege        Impersonate a client after auth      Enabled\r\n"+
				"SeShutdownPrivilege           Shut down the system                 Disabled\r\n"+
				"SeChangeNotifyPrivilege       Bypass traverse checking             Enabled\r\n")
		return
	}
	if isService {
		wprint(stdout,
			"SeAssignPrimaryTokenPrivilege Replace a process level token        Disabled\r\n"+
				"SeIncreaseQuotaPrivilege      Adjust memory quotas for a process   Disabled\r\n"+
				"SeAuditPrivilege              Generate security audits             Disabled\r\n"+
				"SeChangeNotifyPrivilege       Bypass traverse checking             Enabled\r\n"+
				"SeImpersonatePrivilege        Impersonate a client after auth      Enabled\r\n"+
				"SeCreateGlobalPrivilege       Create global objects                Enabled\r\n"+
				"SeIncreaseWorkingSetPrivilege Increase a process working set       Enabled\r\n")
		return
	}
	wprint(stdout,
		"SeShutdownPrivilege           Shut down the system                 Disabled\r\n"+
			"SeChangeNotifyPrivilege       Bypass traverse checking             Enabled\r\n"+
			"SeUndockPrivilege             Remove computer from docking station Disabled\r\n"+
			"SeIncreaseWorkingSetPrivilege Increase a process working set       Disabled\r\n"+
			"SeTimeZonePrivilege           Change the time zone                 Disabled\r\n")
}

func (s *cmdSession) cmdQuser(stdout io.Writer) int {
	user := strings.TrimSpace(s.fsys.User)
	if user == "" {
		user = "Administrator"
	}
	logon := s.login.Format("1/2/2006 3:04 PM")
	wprintf(stdout, " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\r\n"+
		">%-21s %-18s %2d  Active      none  %s\r\n", user, "console", 1, logon)
	return 0
}

func (s *cmdSession) cmdQuery(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "Invalid parameter(s)\r\nQUERY { PROCESS | SESSION | TERMSERVER | USER }\r\n")
		return 1
	}
	switch strings.ToLower(args[0]) {
	case "user":
		return s.cmdQuser(stdout)
	case "session":
		user := strings.TrimSpace(s.fsys.User)
		if user == "" {
			user = "Administrator"
		}
		wprintf(stdout, " SESSIONNAME       USERNAME                 ID  STATE   TYPE        DEVICE\r\n"+
			" services                                    0  Disc\r\n"+
			">console           %-24s  1  Active\r\n", user)
		return 0
	default:
		wprint(stderr, "Invalid parameter(s)\r\nQUERY { PROCESS | SESSION | TERMSERVER | USER }\r\n")
		return 1
	}
}

func (*cmdSession) cmdEcho(rawLine string, stdout io.Writer) int {
	trimmed := strings.TrimSpace(rawLine)
	rest := trimmed[4:] // after "echo"
	if rest == "" {
		_, _ = io.WriteString(stdout, "ECHO is on.\r\n") //nolint:errcheck // best-effort
		return 0
	}
	if strings.HasPrefix(rest, ".") {
		_, _ = fmt.Fprintf(stdout, "%s\r\n", rest[1:]) //nolint:errcheck // best-effort
		return 0
	}
	text := strings.TrimPrefix(rest, " ")
	if strings.EqualFold(strings.TrimSpace(text), "off") || strings.EqualFold(strings.TrimSpace(text), "on") {
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "%s\r\n", text) //nolint:errcheck // best-effort
	return 0
}

func (s *cmdSession) cmdSet(args []string, stdout io.Writer) int {
	if len(args) == 0 {
		keys := make([]string, 0, len(s.envVars))
		for k := range s.envVars {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			_, _ = fmt.Fprintf(stdout, "%s=%s\r\n", k, s.envVars[k]) //nolint:errcheck // best-effort
		}
		return 0
	}
	joined := strings.Join(args, " ")
	if k, v, ok := strings.Cut(joined, "="); ok {
		s.envVars[strings.TrimSpace(k)] = v
		return 0
	}
	prefix := strings.ToLower(args[0])
	for k, v := range s.envVars {
		if strings.HasPrefix(strings.ToLower(k), prefix) {
			_, _ = fmt.Fprintf(stdout, "%s=%s\r\n", k, v) //nolint:errcheck // best-effort
		}
	}
	return 0
}

func (s *cmdSession) cmdCD(args []string, stdout, stderr io.Writer) int {
	target := ""
	for _, a := range args {
		if strings.EqualFold(a, "/d") {
			continue
		}
		target = a
		break
	}
	if target == "" {
		_, _ = fmt.Fprintf(stdout, "%s\r\n", vfsToWin(s.cwd)) //nolint:errcheck // best-effort
		return 0
	}
	vfsTarget := winToVFS(s.fsys, s.cwd, target)
	info, err := s.fsys.Stat(vfsTarget)
	if err != nil || !info.Mode.IsDir() {
		_, _ = io.WriteString(stderr, "The system cannot find the path specified.\r\n") //nolint:errcheck // best-effort
		return 1
	}
	s.cwd = vfsTarget
	return 0
}

func (s *cmdSession) cmdDir(args []string, stdout, stderr io.Writer) int {
	bare := false
	target := s.cwd
	for _, a := range args {
		if strings.EqualFold(a, "/b") {
			bare = true
			continue
		}
		if strings.HasPrefix(a, "/") {
			continue
		}
		target = winToVFS(s.fsys, s.cwd, a)
	}
	entries, err := s.fsys.ReadDir(target)
	if err != nil {
		_, _ = io.WriteString(stderr, "File Not Found\r\n") //nolint:errcheck // best-effort
		return 1
	}
	if bare {
		for _, name := range entries {
			_, _ = fmt.Fprintf(stdout, "%s\r\n", name) //nolint:errcheck // best-effort
		}
		return 0
	}
	wprintf(stdout, " Volume in drive C has no label.\r\n Volume Serial Number is %s\r\n\r\n Directory of %s\r\n\r\n",
		s.env.flavor.VolSerial, vfsToWin(target))
	var files, dirs int
	var totalBytes int64
	for _, name := range entries {
		ent, statErr := s.fsys.Stat(path.Join(target, name))
		if statErr != nil {
			continue
		}
		ts := ent.MTime.Format("01/02/2006  03:04 PM")
		if ent.Mode.IsDir() {
			dirs++
			wprintf(stdout, "%s    <DIR>          %s\r\n", ts, name)
		} else {
			files++
			totalBytes += ent.Size
			wprintf(stdout, "%s    %14s %s\r\n", ts, formatCommas(ent.Size), name)
		}
	}
	wprintf(stdout, "%16d File(s) %14s bytes\r\n%16d Dir(s)  %s bytes free\r\n",
		files, formatCommas(totalBytes), dirs, formatCommas(s.env.flavor.CFreeBytes))
	return 0
}

func (s *cmdSession) cmdType(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, "The syntax of the command is incorrect.\r\n") //nolint:errcheck // best-effort
		return 1
	}
	code := 0
	for _, arg := range args {
		vfsTarget := winToVFS(s.fsys, s.cwd, arg)
		data, err := s.fsys.ReadFile(vfsTarget)
		if err != nil {
			_, _ = io.WriteString(stderr, "The system cannot find the file specified.\r\n") //nolint:errcheck // best-effort
			code = 1
			continue
		}
		_, _ = stdout.Write(data) //nolint:errcheck // best-effort
	}
	return code
}

func (s *cmdSession) cmdMkdir(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, "The syntax of the command is incorrect.\r\n") //nolint:errcheck // best-effort
		return 1
	}
	for _, a := range args {
		if err := mkdirAll(s.fsys, winToVFS(s.fsys, s.cwd, a)); err != nil {
			_, _ = fmt.Fprintf(stderr, "%v\r\n", err) //nolint:errcheck // best-effort
			return 1
		}
	}
	return 0
}

func (s *cmdSession) cmdDel(args []string, stderr io.Writer) int {
	for _, a := range args {
		if strings.HasPrefix(a, "/") {
			continue
		}
		if err := s.fsys.Remove(winToVFS(s.fsys, s.cwd, a)); err != nil {
			_, _ = fmt.Fprintf(stderr, "Could Not Find %s\r\n", a) //nolint:errcheck // best-effort
			return 1
		}
	}
	return 0
}

func (s *cmdSession) cmdRmdir(args []string, stderr io.Writer) int {
	recursive := false
	var targets []string
	for _, a := range args {
		if strings.EqualFold(a, "/s") {
			recursive = true
			continue
		}
		if strings.HasPrefix(a, "/") {
			continue
		}
		targets = append(targets, a)
	}
	for _, t := range targets {
		p := winToVFS(s.fsys, s.cwd, t)
		var err error
		if recursive {
			err = removeAll(s.fsys, p)
		} else {
			err = s.fsys.Remove(p)
		}
		if err != nil {
			_, _ = io.WriteString(stderr, "The system cannot find the file specified.\r\n") //nolint:errcheck // best-effort
			return 1
		}
	}
	return 0
}

func (s *cmdSession) cmdCopyMove(isMove bool, args []string, stdout, stderr io.Writer) int {
	var pos []string
	for _, a := range args {
		if !strings.HasPrefix(a, "/") {
			pos = append(pos, a)
		}
	}
	if len(pos) < 2 {
		_, _ = io.WriteString(stderr, "The syntax of the command is incorrect.\r\n") //nolint:errcheck // best-effort
		return 1
	}
	src := winToVFS(s.fsys, s.cwd, pos[0])
	dst := winToVFS(s.fsys, s.cwd, pos[1])
	data, err := s.fsys.ReadFile(src)
	if err != nil {
		_, _ = io.WriteString(stderr, "The system cannot find the file specified.\r\n") //nolint:errcheck // best-effort
		return 1
	}
	if info, statErr := s.fsys.Stat(dst); statErr == nil && info.Mode.IsDir() {
		dst = path.Join(dst, path.Base(src))
	}
	if err := s.fsys.WriteFile(dst, data, 0o644, false); err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\r\n", err) //nolint:errcheck // best-effort
		return 1
	}
	if isMove {
		if err := s.fsys.Remove(src); err != nil {
			wprintf(stderr, "%v\r\n", err)
			return 1
		}
		wprint(stdout, "        1 file(s) moved.\r\n")
		return 0
	}
	wprint(stdout, "        1 file(s) copied.\r\n")
	return 0
}

func (s *cmdSession) cmdSysteminfo(stdout io.Writer) int {
	fl := s.env.flavor
	boot := s.env.BootTime.Format("1/2/2006, 3:04:05 PM")
	wprintf(stdout,
		"\r\nHost Name:                 %s\r\n"+
			"OS Name:                   %s\r\n"+
			"OS Version:                %s.%s %s Build %s\r\n"+
			"OS Manufacturer:           Microsoft Corporation\r\n"+
			"OS Configuration:          %s\r\n"+
			"OS Build Type:             Multiprocessor Free\r\n"+
			"Registered Owner:          Administrator\r\n"+
			"Registered Organization:   N/A\r\n"+
			"Product ID:                %s\r\n"+
			"Original Install Date:     %s\r\n"+
			"System Boot Time:          %s\r\n"+
			"System Manufacturer:       %s\r\n"+
			"System Model:              %s\r\n"+
			"System Type:               %s\r\n"+
			"Processor(s):              1 Processor(s) Installed.\r\n"+
			"                           [01]: %s\r\n"+
			"BIOS Version:              %s\r\n"+
			"Windows Directory:         %s\r\n"+
			"System Directory:          %s\\system32\r\n"+
			"Boot Device:               \\Device\\HarddiskVolume1\r\n"+
			"System Locale:             en-us;English (United States)\r\n"+
			"Input Locale:              en-us;English (United States)\r\n"+
			"Time Zone:                 (UTC-08:00) Pacific Time (US & Canada)\r\n"+
			"Total Physical Memory:     %s\r\n"+
			"Available Physical Memory: %s\r\n"+
			"Domain:                    %s\r\n"+
			"Logon Server:              \\\\%s\r\n",
		s.env.Config.Hostname, fl.OSName, fl.VersionMajorMinor, fl.BuildNumber, fl.ServicePack, fl.BuildNumber,
		fl.OSConfig, fl.ProductID, fl.InstallDate, boot,
		fl.Manufacturer, fl.Model, fl.SystemType, fl.CPUDesc, fl.BIOSVersion,
		fl.WinDir, fl.WinDir, fl.TotalMemMB, fl.AvailMemMB, s.env.Config.Domain, s.env.Config.Hostname)
	return 0
}

func (s *cmdSession) cmdIpconfig(args []string, stdout io.Writer) int {
	fl := s.env.flavor
	all := slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "/all") })
	wprint(stdout, "\r\nWindows IP Configuration\r\n\r\n")
	if all {
		wprintf(stdout, "   Host Name . . . . . . . . . . . . : %s\r\n"+
			"   Primary Dns Suffix  . . . . . . . : \r\n"+
			"   Node Type . . . . . . . . . . . . : Hybrid\r\n"+
			"   IP Routing Enabled. . . . . . . . : No\r\n\r\n", s.env.Config.Hostname)
	}
	adapterName := "Ethernet"
	if fl.UseXPApache {
		adapterName = "Local Area Connection"
	}
	wprintf(stdout, "Ethernet adapter %s:\r\n\r\n", adapterName)
	wprint(stdout, "   Connection-specific DNS Suffix  . : lan\r\n")
	if all {
		wprintf(stdout, "   Description . . . . . . . . . . . : %s\r\n"+
			"   Physical Address. . . . . . . . . : %s\r\n"+
			"   DHCP Enabled. . . . . . . . . . . : Yes\r\n", fl.NICDesc, fl.MAC)
	}
	if fl.HasIPv6 {
		wprintf(stdout, "   Link-local IPv6 Address . . . . . : %s\r\n", linkLocalIPv6(fl.MAC))
	}
	ipLabel := "IPv4 Address"
	if fl.UseXPApache {
		ipLabel = "IP Address. "
	}
	wprintf(stdout,
		"   %s. . . . . . . . . . . : %s\r\n"+
			"   Subnet Mask . . . . . . . . . . . : %s\r\n"+
			"   Default Gateway . . . . . . . . . : %s\r\n",
		ipLabel, s.env.Config.IPv4, defaultNetmask, s.env.Config.Gateway)
	return 0
}

func (s *cmdSession) cmdNetstat(stdout io.Writer) int {
	type listener struct{ port, pid int }
	ls := []listener{{22, 2812}, {135, 1024}, {445, 4}, {3389, 1940}}
	web := webapp.Listeners(s.env.webDaemons())
	for i := range web {
		ls = append(ls, listener{web[i].Port, web[i].Daemon.PID})
	}
	slices.SortFunc(ls, func(a, b listener) int { return a.port - b.port })
	wprint(stdout, "\r\nActive Connections\r\n\r\n"+
		"  Proto  Local Address          Foreign Address        State           PID\r\n")
	for _, l := range ls {
		wprintf(stdout, "  TCP    %-22s 0.0.0.0:0              LISTENING       %d\r\n", "0.0.0.0:"+strconv.Itoa(l.port), l.pid)
	}
	wprintf(stdout, "  TCP    %-22s %-22s ESTABLISHED     2812\r\n",
		s.env.Config.IPv4+":22", subnetPrefix(s.env.Config.IPv4)+".2:52814")
	if s.env.flavor.HasIPv6 {
		netstatV6(stdout)
	}
	return 0
}

func (s *cmdSession) cmdRoute(args []string, stdout io.Writer) int {
	if len(args) > 0 && !strings.EqualFold(args[0], "print") {
		wprint(stdout, " OK!\r\n")
		return 0
	}
	macSpaces := strings.ReplaceAll(strings.ToLower(s.env.flavor.MAC), "-", " ")
	netPrefix := subnetPrefix(s.env.Config.IPv4)
	wprintf(stdout, "===========================================================================\r\n"+
		"Interface List\r\n"+
		" 12...%s ......%s\r\n"+
		"  1...........................Software Loopback Interface 1\r\n"+
		"===========================================================================\r\n\r\n"+
		"IPv4 Route Table\r\n"+
		"===========================================================================\r\n"+
		"Active Routes:\r\n"+
		"Network Destination        Netmask          Gateway       Interface  Metric\r\n"+
		"          0.0.0.0          0.0.0.0  %15s  %15s     25\r\n"+
		"        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\r\n"+
		"        127.0.0.1  255.255.255.255         On-link         127.0.0.1    331\r\n"+
		"  %15s    255.255.255.0         On-link  %15s    281\r\n"+
		"  %15s  255.255.255.255         On-link  %15s    281\r\n"+
		"        224.0.0.0        240.0.0.0         On-link         127.0.0.1    331\r\n"+
		"        224.0.0.0        240.0.0.0         On-link  %15s    281\r\n"+
		"  255.255.255.255  255.255.255.255         On-link         127.0.0.1    331\r\n"+
		"  255.255.255.255  255.255.255.255         On-link  %15s    281\r\n"+
		"===========================================================================\r\n"+
		"Persistent Routes:\r\n"+
		"  None\r\n",
		macSpaces, s.env.flavor.NICDesc, s.env.Config.Gateway, s.env.Config.IPv4,
		netPrefix+".0", s.env.Config.IPv4,
		s.env.Config.IPv4, s.env.Config.IPv4,
		s.env.Config.IPv4, s.env.Config.IPv4)
	return 0
}

func subnetPrefix(ipv4 string) string {
	if idx := strings.LastIndexByte(ipv4, '.'); idx > 0 {
		return ipv4[:idx]
	}
	return "10.9.8"
}

// cmdCmd handles nested cmd /c ... and cmd.exe /c ... invocations spawned by
// web exploits (such as IIS w3wp.exe) or scripts.
func (s *cmdSession) cmdCmd(ctx context.Context, args []string, rawLine string, stdin io.Reader, stdout, stderr io.Writer) int {
	if inner, ok := extractCmdExecString(rawLine, args); ok {
		return s.execLine(ctx, inner, stdin, stdout, stderr)
	}
	wprintf(stdout, "%s\r\n%s\r\n", s.env.flavor.VerBanner, s.env.flavor.Copyright)
	return 0
}

func extractCmdExecString(rawLine string, args []string) (string, bool) {
	// Prefer slicing directly from rawLine after /c or /k so quotes and operators survive.
	low := strings.ToLower(rawLine)
	for _, flag := range []string{" /c ", " /k ", "\t/c ", "\t/k "} {
		if idx := strings.Index(low, flag); idx >= 0 {
			inner := strings.TrimSpace(rawLine[idx+len(flag):])
			if len(inner) >= 2 && inner[0] == '"' && inner[len(inner)-1] == '"' &&
				!strings.ContainsRune(inner[1:len(inner)-1], '"') {
				inner = inner[1 : len(inner)-1]
			}
			return inner, true
		}
	}
	for i, a := range args {
		al := strings.ToLower(a)
		if (al == "/c" || al == "/k") && i+1 < len(args) {
			return strings.Join(args[i+1:], " "), true
		}
		if strings.HasPrefix(al, "/c") && len(a) > 2 {
			rest := strings.TrimSpace(a[2:])
			if i+1 < len(args) {
				rest += " " + strings.Join(args[i+1:], " ")
			}
			return rest, true
		}
	}
	return "", false
}

type winProc struct {
	name    string
	session string
	mem     string
	user    string
	pid     int
}

func (s *cmdSession) winProcs() []winProc {
	user := strings.TrimSpace(s.fsys.User)
	if user == "" {
		user = "Administrator"
	}
	host := strings.ToUpper(s.env.Config.Hostname)
	const sysUser = `NT AUTHORITY\SYSTEM`
	sessionUser := host + `\` + user
	rows := []winProc{
		{name: "System Idle Process", pid: 0, session: "Services", mem: "8 K", user: sysUser},
		{name: "System", pid: 4, session: "Services", mem: "144 K", user: sysUser},
		{name: "smss.exe", pid: 520, session: "Services", mem: "1,180 K", user: sysUser},
		{name: "csrss.exe", pid: 716, session: "Services", mem: "5,412 K", user: sysUser},
		{name: "services.exe", pid: 880, session: "Services", mem: "11,420 K", user: sysUser},
		{name: "lsass.exe", pid: 904, session: "Services", mem: "24,812 K", user: sysUser},
		{name: "svchost.exe", pid: 1024, session: "Services", mem: "34,120 K", user: sysUser},
	}
	if s.env.flavor.GPU != nil {
		rows = append(rows, winProc{name: "NVDisplay.Container.exe", pid: 1620, session: "Services", mem: "42,880 K", user: sysUser})
	}
	rows = append(rows, winProc{name: s.env.flavor.SSHProcName, pid: 2812, session: "Services", mem: "12,480 K", user: sysUser})
	for _, svc := range s.env.webServices() {
		if svc.wrapper != "" {
			rows = append(rows, winProc{name: svc.wrapper, pid: svc.wrapperPID, session: "Services", mem: "21,904 K", user: ntAccount(svc.user)})
		}
	}
	ds := s.env.webDaemons()
	for i := range ds {
		rows = append(rows, winProc{
			name: imageName(ds[i].Comm), pid: ds[i].PID, session: "Services", mem: memK(ds[i].RSSKB), user: ntAccount(ds[i].User),
		})
	}
	rows = append(rows,
		winProc{name: "explorer.exe", pid: 4108, session: "Console", mem: "98,420 K", user: sessionUser},
		winProc{name: "cmd.exe", pid: 5120, session: "Console", mem: "5,180 K", user: sessionUser},
	)
	for _, vp := range shell.ListProcs(s.fsys) {
		procUser := strings.TrimSpace(vp.User)
		if procUser == "" {
			procUser = user
		}
		rows = append(rows, winProc{
			name:    vp.Cmd,
			pid:     vp.PID,
			session: "Console",
			mem:     "18,432 K",
			user:    host + `\` + procUser,
		})
	}
	return rows
}

func (s *cmdSession) cmdTasklist(args []string, stdout io.Writer) int {
	verbose := false
	for _, arg := range args {
		if strings.EqualFold(arg, "/v") {
			verbose = true
		}
	}
	user := strings.TrimSpace(s.fsys.User)
	if user == "" {
		user = "Administrator"
	}
	procs := append(s.winProcs(), winProc{
		name:    "tasklist.exe",
		pid:     5340,
		session: "Console",
		mem:     "8,640 K",
		user:    strings.ToUpper(s.env.Config.Hostname) + `\` + user,
	})
	if verbose {
		wprint(stdout, "\r\nImage Name                     PID Session Name        Session#    Mem Usage "+
			"Status          User Name                                              CPU Time Window Title\r\n"+
			"========================= ======== ================ =========== ============ "+
			"=============== ================================================== ============ "+
			"========================================================================\r\n")
		for _, pr := range procs {
			sessNum := 0
			status := "Unknown"
			if pr.session == "Console" {
				sessNum = 1
				status = "Running"
			}
			wprintf(stdout, "%-25s %8d %-16s %11d %12s %-15s %-50s %12s %s\r\n",
				pr.name, pr.pid, pr.session, sessNum, pr.mem, status, pr.user, "0:00:01", "N/A")
		}
		return 0
	}
	wprint(stdout, "\r\nImage Name                     PID Session Name        Session#    Mem Usage\r\n"+
		"========================= ======== ================ =========== ============\r\n")
	for _, pr := range procs {
		sessNum := 0
		if pr.session == "Console" {
			sessNum = 1
		}
		wprintf(stdout, "%-25s %8d %-16s %11d %12s\r\n", pr.name, pr.pid, pr.session, sessNum, pr.mem)
	}
	return 0
}

func (s *cmdSession) cmdTaskkill(args []string, stdout, stderr io.Writer) int {
	var target string
	for i := range args {
		low := strings.ToLower(args[i])
		if (low == "/im" || low == "/pid") && i+1 < len(args) {
			target = args[i+1]
			break
		}
	}
	if target == "" {
		wprint(stderr, "ERROR: Invalid syntax.\r\n")
		return 1
	}
	killed := shell.KillProcs(s.fsys, func(vp shell.VirtualProc) bool {
		return strings.EqualFold(vp.Cmd, target) || strconv.Itoa(vp.PID) == target
	})
	if len(killed) == 0 {
		wprintf(stderr, "ERROR: The process %q not found.\r\n", target)
		return 128
	}
	wprintf(stdout, "SUCCESS: The process %q has been terminated.\r\n", target)
	return 0
}

func (s *cmdSession) cmdNet(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "The syntax of this command is:\r\n"+
			"NET [ ACCOUNTS | COMPUTER | CONFIG | LOCALGROUP | SHARE | START | STOP | USE | USER | VIEW ]\r\n")
		return 0
	}
	switch strings.ToLower(args[0]) {
	case "use":
		dav, hasDAV := canary.WebDAV()
		if len(args) == 1 {
			if !hasDAV {
				wprint(stdout, "New connections will be remembered.\r\n\r\nThere are no entries in the list.\r\n\r\n")
				return 0
			}
			wprintf(stdout, "New connections will be remembered.\r\n\r\n\r\n"+
				"Status       Local     Remote                    Network\r\n\r\n"+
				"-------------------------------------------------------------------------------\r\n"+
				"OK           Z:        %s\r\n"+
				"                                                 Web Client Network\r\n"+
				"The command completed successfully.\r\n\r\n", dav.WinUNC)
			return 0
		}
		if len(args) == 2 && strings.EqualFold(args[1], "z:") {
			if !hasDAV {
				wprint(stderr, "The network connection could not be found.\r\n")
				return 2
			}
			wprintf(stdout, "Local name        Z:\r\n"+
				"Remote name       %s\r\n"+
				"Resource type     Disk\r\n"+
				"Status            OK\r\n"+
				"# Opens           0\r\n"+
				"# Connections     1\r\n"+
				"The command completed successfully.\r\n", dav.WinUNC)
			return 0
		}
		wprint(stdout, "The command completed successfully.\r\n")
		return 0
	case "user":
		return s.cmdNetUser(args[1:], stdout, stderr)
	case "localgroup":
		return s.cmdNetLocalgroup(args[1:], stdout, stderr)
	case "share":
		wprintf(stdout, "\r\nShare name   Resource                        Remark\r\n"+
			"-------------------------------------------------------------------------------\r\n"+
			"C$           C:\\                             Default share\r\n"+
			"IPC$                                         Remote IPC\r\n"+
			"ADMIN$       %-31s Remote Admin\r\n"+
			"The command completed successfully.\r\n", s.env.flavor.WinDir)
		return 0
	default:
		wprint(stderr, "The command completed successfully.\r\n")
		return 0
	}
}

type wmicRow struct {
	fields map[string]string
}

func renderWmicTable(stdout io.Writer, defaultCols []string, requested []string, rows []wmicRow) {
	cols := defaultCols
	if len(requested) > 0 {
		cols = requested
	}
	headers := make([]string, len(cols))
	widths := make([]int, len(cols))
	vals := make([][]string, len(rows))
	for c, col := range cols {
		headers[c] = col
		widths[c] = len(col)
	}
	for r, row := range rows {
		vals[r] = make([]string, len(cols))
		for c, col := range cols {
			v := lookupWmicField(row.fields, col)
			vals[r][c] = v
			if len(v) > widths[c] {
				widths[c] = len(v)
			}
		}
	}
	for c, hdr := range headers {
		wprintf(stdout, "%-*s  ", widths[c], hdr)
	}
	wprint(stdout, "\r\n")
	for _, rowVals := range vals {
		for c, v := range rowVals {
			wprintf(stdout, "%-*s  ", widths[c], v)
		}
		wprint(stdout, "\r\n")
	}
}

func lookupWmicField(fields map[string]string, col string) string {
	for k, v := range fields {
		if strings.EqualFold(k, col) {
			return v
		}
	}
	return ""
}

func parseWmicGetCols(args []string) []string {
	for i := range args {
		if !strings.EqualFold(args[i], "get") {
			continue
		}
		var cols []string
		for _, tok := range args[i+1:] {
			if strings.HasPrefix(tok, "/") {
				continue
			}
			for part := range strings.SplitSeq(tok, ",") {
				p := strings.TrimSpace(part)
				if p != "" {
					cols = append(cols, p)
				}
			}
		}
		return cols
	}
	return nil
}

func (s *cmdSession) cmdWmic(args []string, stdout io.Writer) int {
	fl := s.env.flavor
	joined := strings.ToLower(strings.Join(args, " "))
	getCols := parseWmicGetCols(args)
	switch {
	case strings.Contains(joined, "videocontroller"):
		wprintf(stdout, "Name                     \r\n%s  \r\n", fl.VideoController)
	case strings.Contains(joined, "cpu") || strings.Contains(joined, "processor"):
		wprintf(stdout, "Name                                   NumberOfCores  \r\n"+
			"%-38s %-14d \r\n", fl.CPUName, fl.CPUCores)
	case strings.Contains(joined, "operatingsystem") || strings.Contains(joined, " os") || joined == "os":
		wprintf(stdout, "Caption                     Version         \r\n"+
			"%-27s %s  \r\n", fl.OSName, fl.VersionFull)
	case strings.Contains(joined, "netuse") || strings.Contains(joined, "mappedlogicaldisk"):
		if dav, ok := canary.WebDAV(); ok {
			wprintf(stdout, "LocalName  RemotePath                                  UserName  Status  \r\n"+
				"Z:         %s  %s      OK      \r\n", dav.WinUNC, dav.User)
		} else {
			wprint(stdout, "No Instance(s) Available.\r\n")
		}
	case strings.Contains(joined, "diskdrive"):
		partCount := "3"
		if fl.PartitionStyle == "MBR" {
			partCount = "1"
		}
		ifaceType := "SCSI"
		if fl.DiskType == "SATA" {
			ifaceType = "IDE"
		}
		rows := []wmicRow{
			{fields: map[string]string{
				"Caption":       fl.DiskModel,
				"DeviceID":      `\\.\PHYSICALDRIVE0`,
				"InterfaceType": ifaceType,
				"MediaType":     "Fixed hard disk media",
				"Model":         fl.DiskModel,
				"Name":          `\\.\PHYSICALDRIVE0`,
				"Partitions":    partCount,
				"SerialNumber":  fl.DiskSerial,
				"Size":          strconv.FormatInt(fl.DiskSizeBytes, 10),
				"Status":        "OK",
			}},
		}
		renderWmicTable(stdout,
			[]string{"DeviceID", "InterfaceType", "Model", "Partitions", "Size", "Status"},
			getCols, rows)
	case strings.Contains(joined, "partition"):
		recOff := cOffsetBytes + fl.CPartSizeBytes
		rows := []wmicRow{
			{fields: map[string]string{
				"BootPartition":  "TRUE",
				"Caption":        "Disk #0, Partition #0",
				"DeviceID":       "Disk #0, Partition #0",
				"DiskIndex":      "0",
				"Index":          "0",
				"Name":           "Disk #0, Partition #0",
				"Size":           strconv.FormatInt(efiPartBytes, 10),
				"StartingOffset": strconv.FormatInt(efiOffsetBytes, 10),
				"Type":           "GPT: System",
			}},
			{fields: map[string]string{
				"BootPartition":  "FALSE",
				"Caption":        "Disk #0, Partition #1",
				"DeviceID":       "Disk #0, Partition #1",
				"DiskIndex":      "0",
				"Index":          "1",
				"Name":           "Disk #0, Partition #1",
				"Size":           strconv.FormatInt(fl.CPartSizeBytes, 10),
				"StartingOffset": strconv.FormatInt(cOffsetBytes, 10),
				"Type":           "GPT: Basic Data",
			}},
			{fields: map[string]string{
				"BootPartition":  "FALSE",
				"Caption":        "Disk #0, Partition #2",
				"DeviceID":       "Disk #0, Partition #2",
				"DiskIndex":      "0",
				"Index":          "2",
				"Name":           "Disk #0, Partition #2",
				"Size":           strconv.FormatInt(recPartBytes, 10),
				"StartingOffset": strconv.FormatInt(recOff, 10),
				"Type":           "GPT: Unknown",
			}},
		}
		if fl.PartitionStyle == "MBR" {
			rows = []wmicRow{
				{fields: map[string]string{
					"BootPartition":  "TRUE",
					"Caption":        "Disk #0, Partition #0",
					"DeviceID":       "Disk #0, Partition #0",
					"DiskIndex":      "0",
					"Index":          "0",
					"Name":           "Disk #0, Partition #0",
					"Size":           strconv.FormatInt(fl.CPartSizeBytes, 10),
					"StartingOffset": "32256",
					"Type":           "Installable File System",
				}},
			}
		}
		renderWmicTable(stdout,
			[]string{"BootPartition", "DeviceID", "DiskIndex", "Index", "Size", "Type"},
			getCols, rows)
	case strings.Contains(joined, "volume"):
		rows := []wmicRow{
			{fields: map[string]string{
				"Capacity":    strconv.FormatInt(fl.CPartSizeBytes, 10),
				"Caption":     `C:\`,
				"DeviceID":    fl.CVolumeGUID,
				"DriveLetter": "C:",
				"DriveType":   "3",
				"FileSystem":  "NTFS",
				"FreeSpace":   strconv.FormatInt(fl.CFreeBytes, 10),
				"Label":       "",
				"Name":        `C:\`,
			}},
		}
		if fl.PartitionStyle == "GPT" {
			rows = append(rows,
				wmicRow{fields: map[string]string{
					"Capacity":    strconv.FormatInt(efiPartBytes, 10),
					"Caption":     efiVolumeGUID,
					"DeviceID":    efiVolumeGUID,
					"DriveLetter": "",
					"DriveType":   "3",
					"FileSystem":  "FAT32",
					"FreeSpace":   strconv.FormatInt(efiFreeBytes, 10),
					"Label":       "SYSTEM",
					"Name":        efiVolumeGUID,
				}},
				wmicRow{fields: map[string]string{
					"Capacity":    strconv.FormatInt(recPartBytes, 10),
					"Caption":     recVolumeGUID,
					"DeviceID":    recVolumeGUID,
					"DriveLetter": "",
					"DriveType":   "3",
					"FileSystem":  "NTFS",
					"FreeSpace":   strconv.FormatInt(recFreeBytes, 10),
					"Label":       "Recovery",
					"Name":        recVolumeGUID,
				}},
			)
		}
		renderWmicTable(stdout,
			[]string{"Capacity", "DriveLetter", "FileSystem", "FreeSpace", "Label", "DeviceID"},
			getCols, rows)
	case strings.Contains(joined, "logicaldisk"):
		rows := []wmicRow{
			{fields: map[string]string{
				"Caption":            "C:",
				"Description":        "Local Fixed Disk",
				"DeviceID":           "C:",
				"DriveType":          "3",
				"FileSystem":         "NTFS",
				"FreeSpace":          strconv.FormatInt(fl.CFreeBytes, 10),
				"Name":               "C:",
				"ProviderName":       "",
				"Size":               strconv.FormatInt(fl.CPartSizeBytes, 10),
				"VolumeName":         "",
				"VolumeSerialNumber": fl.VolSerialNoDash,
			}},
		}
		if dav, ok := canary.WebDAV(); ok {
			rows = append(rows, wmicRow{fields: map[string]string{
				"Caption":            "Z:",
				"Description":        "Network Connection",
				"DeviceID":           "Z:",
				"DriveType":          "4",
				"FileSystem":         "WebClient",
				"FreeSpace":          strconv.FormatInt(zFreeBytes, 10),
				"Name":               "Z:",
				"ProviderName":       dav.WinUNC,
				"Size":               strconv.FormatInt(zTotalBytes, 10),
				"VolumeName":         "DocVault Storage",
				"VolumeSerialNumber": "7A2E9F04",
			}})
		}
		renderWmicTable(stdout,
			[]string{"DeviceID", "DriveType", "FileSystem", "FreeSpace", "ProviderName", "Size", "VolumeName"},
			getCols, rows)
	default:
		wprintf(stdout, "Domain     Name            \r\n%s  %s  \r\n", s.env.Config.Domain, s.env.Config.Hostname)
	}
	return 0
}

func (s *cmdSession) cmdVol(args []string, stdout, stderr io.Writer) int {
	drive := "C:"
	if len(args) > 0 {
		drive = strings.ToUpper(strings.TrimRight(args[0], `\/`))
		if len(drive) == 1 {
			drive += ":"
		}
	}
	switch drive {
	case "C:":
		wprintf(stdout, " Volume in drive C has no label.\r\n Volume Serial Number is %s\r\n", s.env.flavor.VolSerial)
		return 0
	case "Z:":
		if _, ok := canary.WebDAV(); ok {
			wprint(stdout, " Volume in drive Z is DocVault Storage\r\n Volume Serial Number is 7A2E-9F04\r\n")
			return 0
		}
	default:
	}
	wprint(stderr, "The system cannot find the drive specified.\r\n")
	return 1
}

func (s *cmdSession) cmdFsutil(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		wprint(stdout, "---- Commands Supported ----\r\n\r\n"+
			"8dot3name       8dot3name management\r\n"+
			"behavior        Control file system behavior\r\n"+
			"dirty           Manage volume dirty bit\r\n"+
			"file            File specific commands\r\n"+
			"fsinfo          File system information\r\n"+
			"hardlink        Hardlink management\r\n"+
			"reparsepoint    Reparse point management\r\n"+
			"volume          Volume management\r\n")
		return 0
	}
	cat := strings.ToLower(args[0])
	sub := strings.ToLower(args[1])
	_, hasDAV := canary.WebDAV()

	switch cat {
	case "fsinfo":
		switch sub {
		case "drives":
			if hasDAV {
				wprint(stdout, "\r\nDrives: C:\\ Z:\\ \r\n")
			} else {
				wprint(stdout, "\r\nDrives: C:\\ \r\n")
			}
			return 0
		case "drivetype":
			if len(args) < 3 {
				wprint(stderr, "Usage : fsutil fsinfo drivetype <volume pathname>\r\n")
				return 1
			}
			raw := args[2]
			norm := strings.ToUpper(strings.TrimRight(raw, `\/`))
			switch {
			case norm == "C:":
				wprintf(stdout, "%s - Fixed Drive\r\n", raw)
			case norm == "Z:" && hasDAV:
				wprintf(stdout, "%s - Remote/Network Drive\r\n", raw)
			default:
				wprintf(stdout, "%s - No such Root Directory\r\n", raw)
			}
			return 0
		case "volumeinfo":
			if len(args) < 3 {
				wprint(stderr, "Usage : fsutil fsinfo volumeinfo <volume pathname>\r\n")
				return 1
			}
			norm := strings.ToUpper(strings.TrimRight(args[2], `\/`))
			switch {
			case norm == "C:":
				wprintf(stdout, "Volume Name : \r\n"+
					"Volume Serial Number : %s\r\n"+
					"Max Component Length : 255\r\n"+
					"File System Name : NTFS\r\n"+
					"Is ReadOnly : 0\r\n"+
					"Supports Case-sensitive filenames\r\n"+
					"Preserves Case of filenames\r\n"+
					"Supports Unicode in filenames\r\n"+
					"Preserves & Enforces ACL's\r\n"+
					"Supports file-based Compression\r\n"+
					"Supports Disk Quotas\r\n"+
					"Supports Sparse files\r\n"+
					"Supports Reparse Points\r\n"+
					"Supports Object Identifiers\r\n"+
					"Supports Encrypted File System\r\n"+
					"Supports Named Streams\r\n"+
					"Supports Transactions\r\n"+
					"Supports Hard Links\r\n"+
					"Supports Extended Attributes\r\n"+
					"Supports Open By FileID\r\n"+
					"Supports USN Journal\r\n", s.env.flavor.VolSerialHex)
				return 0
			case norm == "Z:" && hasDAV:
				wprint(stdout, "Volume Name : DocVault Storage\r\n"+
					"Volume Serial Number : 0x7a2e9f04\r\n"+
					"Max Component Length : 255\r\n"+
					"File System Name : WebClient\r\n")
				return 0
			default:
				wprint(stderr, "Error:  The system cannot find the path specified.\r\n")
				return 1
			}
		default:
			wprint(stderr, "The FSINFO utility requires a valid subcommand.\r\n")
			return 1
		}
	case "volume":
		if sub == "diskfree" {
			if len(args) < 3 {
				wprint(stderr, "Usage : fsutil volume diskfree <volume pathname>\r\n")
				return 1
			}
			norm := strings.ToUpper(strings.TrimRight(args[2], `\/`))
			switch {
			case norm == "C:":
				fl := s.env.flavor
				freeGB := float64(fl.CFreeBytes) / float64(1<<30)
				totalGB := float64(fl.CPartSizeBytes) / float64(1<<30)
				wprintf(stdout, "Total free bytes        : %s (%.1f GB)\r\n"+
					"Total bytes             : %s (%.1f GB)\r\n"+
					"Total quota free bytes  : %s (%.1f GB)\r\n",
					formatCommas(fl.CFreeBytes), freeGB,
					formatCommas(fl.CPartSizeBytes), totalGB,
					formatCommas(fl.CFreeBytes), freeGB)
				return 0
			case norm == "Z:" && hasDAV:
				freeGB := float64(zFreeBytes) / float64(1<<30)
				totalGB := float64(zTotalBytes) / float64(1<<30)
				wprintf(stdout, "Total free bytes        : %s (%.1f GB)\r\n"+
					"Total bytes             : %s (%.1f GB)\r\n"+
					"Total quota free bytes  : %s (%.1f GB)\r\n",
					formatCommas(zFreeBytes), freeGB,
					formatCommas(zTotalBytes), totalGB,
					formatCommas(zFreeBytes), freeGB)
				return 0
			default:
				wprint(stderr, "Error:  The system cannot find the path specified.\r\n")
				return 1
			}
		}
		wprint(stderr, "The VOLUME utility requires a valid subcommand.\r\n")
		return 1
	default:
		wprint(stderr, "Invalid parameters.\r\n")
		return 1
	}
}

func (s *cmdSession) cmdDiskpart(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var scriptBytes []byte
	for i := range args {
		if strings.EqualFold(args[i], "/s") && i+1 < len(args) {
			data, err := s.fsys.ReadFile(winToVFS(s.fsys, s.cwd, args[i+1]))
			if err != nil {
				wprintf(stderr, "DiskPart was unable to open or read the script file.\r\n")
				return 1
			}
			scriptBytes = data
			break
		}
	}
	if len(scriptBytes) == 0 && stdin != nil {
		scriptBytes, _ = io.ReadAll(stdin) //nolint:errcheck // best-effort stdin read
	}

	fl := s.env.flavor
	wprintf(stdout, "\r\nMicrosoft DiskPart version %s.%s.1\r\n\r\n"+
		"Copyright (C) Microsoft Corporation.\r\n"+
		"On computer: %s\r\n\r\n", fl.VersionMajorMinor, fl.BuildNumber, strings.ToUpper(s.env.Config.Hostname))

	script := strings.TrimSpace(string(scriptBytes))
	if script == "" {
		wprint(stdout, "DISKPART> \r\n")
		return 0
	}

	for raw := range strings.SplitSeq(script, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(strings.ToLower(line), "rem") {
			continue
		}
		wprint(stdout, "DISKPART> ")
		fields := strings.Fields(strings.ToLower(line))
		if len(fields) == 0 {
			continue
		}
		switch {
		case fields[0] == "exit":
			wprint(stdout, "\r\nLeaving DiskPart...\r\n")
			return 0
		case strings.HasPrefix(fields[0], "lis") && len(fields) >= 2 && strings.HasPrefix(fields[1], "dis"):
			gptMark := "*"
			if fl.PartitionStyle == "MBR" {
				gptMark = " "
			}
			wprintf(stdout, "\r\n  Disk ###  Status         Size     Free     Dyn  Gpt\r\n"+
				"  --------  -------------  -------  -------  ---  ---\r\n"+
				"  Disk 0    Online         %4d GB      0 B        %s\r\n\r\n", fl.DiskSizeBytes/(1<<30), gptMark)
		case strings.HasPrefix(fields[0], "lis") && len(fields) >= 2 && strings.HasPrefix(fields[1], "vol"):
			cGB := fl.CPartSizeBytes / (1 << 30)
			if fl.PartitionStyle == "MBR" {
				wprintf(stdout, "\r\n  Volume ###  Ltr  Label        Fs     Type        Size     Status     Info\r\n"+
					"  ----------  ---  -----------  -----  ----------  -------  ---------  --------\r\n"+
					"  Volume 0     C                NTFS   Partition   %4d GB  Healthy    System\r\n\r\n", cGB)
			} else {
				wprintf(stdout, "\r\n  Volume ###  Ltr  Label        Fs     Type        Size     Status     Info\r\n"+
					"  ----------  ---  -----------  -----  ----------  -------  ---------  --------\r\n"+
					"  Volume 0     C                NTFS   Partition   %4d GB  Healthy    Boot\r\n"+
					"  Volume 1         SYSTEM       FAT32  Partition    100 MB  Healthy    System\r\n"+
					"  Volume 2         Recovery     NTFS   Partition    695 MB  Healthy    Hidden\r\n\r\n", cGB)
			}
		case strings.HasPrefix(fields[0], "lis") && len(fields) >= 2 && strings.HasPrefix(fields[1], "par"):
			cGB := fl.CPartSizeBytes / (1 << 30)
			if fl.PartitionStyle == "MBR" {
				wprintf(stdout, "\r\n  Partition ###  Type              Size     Offset\r\n"+
					"  -------------  ----------------  -------  -------\r\n"+
					"  Partition 1    Primary           %4d GB    31 KB\r\n\r\n", cGB)
			} else {
				wprintf(stdout, "\r\n  Partition ###  Type              Size     Offset\r\n"+
					"  -------------  ----------------  -------  -------\r\n"+
					"  Partition 1    System             100 MB  1024 KB\r\n"+
					"  Partition 2    Primary           %4d GB   101 MB\r\n"+
					"  Partition 3    Recovery           695 MB  %4d GB\r\n\r\n", cGB, cGB)
			}
		case strings.HasPrefix(fields[0], "sel") && len(fields) >= 3 && strings.HasPrefix(fields[1], "dis"):
			wprintf(stdout, "\r\nDisk %s is now the selected disk.\r\n\r\n", fields[2])
		case strings.HasPrefix(fields[0], "det") && len(fields) >= 2 && strings.HasPrefix(fields[1], "dis"):
			cGB := fl.CPartSizeBytes / (1 << 30)
			volInfo := "Boot"
			if fl.PartitionStyle == "MBR" {
				volInfo = "System"
			}
			wprintf(stdout, "\r\n%s\r\n"+
				"Disk ID: %s\r\n"+
				"Type   : %s\r\n"+
				"Status : Online\r\n"+
				"Path   : 0\r\n"+
				"Target : 0\r\n"+
				"LUN ID : 0\r\n"+
				"Location Path : %s\r\n"+
				"Current Read-only State : No\r\n"+
				"Read-only  : No\r\n"+
				"Boot Disk  : Yes\r\n"+
				"Pagefile Disk  : Yes\r\n"+
				"Hibernation File Disk  : No\r\n"+
				"Crashdump Disk  : Yes\r\n"+
				"Clustered Disk  : No\r\n\r\n"+
				"  Volume ###  Ltr  Label        Fs     Type        Size     Status     Info\r\n"+
				"  ----------  ---  -----------  -----  ----------  -------  ---------  --------\r\n"+
				"  Volume 0     C                NTFS   Partition   %4d GB  Healthy    %s\r\n\r\n",
				fl.DiskModel, fl.DiskID, fl.DiskType, fl.DiskLocPath, cGB, volInfo)
		default:
			wprint(stdout, "\r\nMicrosoft DiskPart commands: LIST DISK, LIST VOLUME, LIST PARTITION, SELECT DISK, DETAIL DISK, EXIT.\r\n\r\n")
		}
	}
	wprint(stdout, "DISKPART> \r\nLeaving DiskPart...\r\n")
	return 0
}

func (s *cmdSession) cmdMountvol(stdout io.Writer) int {
	fl := s.env.flavor
	if fl.PartitionStyle == "MBR" {
		wprintf(stdout, "Creates, deletes, or lists a volume mount point.\r\n\r\n"+
			"Possible values for VolumeName along with current mount points are:\r\n\r\n"+
			"    %s\r\n"+
			"        C:\\\r\n\r\n", fl.CVolumeGUID)
		return 0
	}
	wprintf(stdout, "Creates, deletes, or lists a volume mount point.\r\n\r\n"+
		"Possible values for VolumeName along with current mount points are:\r\n\r\n"+
		"    %s\r\n"+
		"        C:\\\r\n\r\n"+
		"    %s\r\n"+
		"        *** NO MOUNT POINTS ***\r\n\r\n"+
		"    %s\r\n"+
		"        *** NO MOUNT POINTS ***\r\n\r\n",
		fl.CVolumeGUID, efiVolumeGUID, recVolumeGUID)
	return 0
}

func (s *cmdSession) cmdSC(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "DESCRIPTION: SC is a command line program used for communicating "+
			"with the Service Control Manager.\r\n")
		return 0
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "query":
		if len(args) >= 2 && strings.EqualFold(args[1], "webclient") {
			wprint(stdout, "\r\nSERVICE_NAME: WebClient\r\nDISPLAY_NAME: WebClient\r\n"+
				"        TYPE               : 30  WIN32\r\n"+
				"        STATE              : 4  RUNNING\r\n")
			return 0
		}
		var web strings.Builder
		for _, svc := range s.env.webServices() {
			entry := "\r\nSERVICE_NAME: " + svc.name + "\r\nDISPLAY_NAME: " + svc.display + "\r\n" +
				"        TYPE               : 10  WIN32_OWN_PROCESS\r\n" +
				"        STATE              : 4  RUNNING\r\n"
			if len(args) >= 2 && strings.EqualFold(args[1], svc.name) {
				wprint(stdout, entry)
				return 0
			}
			web.WriteString(entry)
		}
		wprintf(stdout, "%s\r\nSERVICE_NAME: %s\r\nDISPLAY_NAME: %s\r\n"+
			"        TYPE               : 10  WIN32_OWN_PROCESS\r\n"+
			"        STATE              : 4  RUNNING\r\n\r\n"+
			"SERVICE_NAME: WebClient\r\nDISPLAY_NAME: WebClient\r\n"+
			"        TYPE               : 30  WIN32\r\n"+
			"        STATE              : 4  RUNNING\r\n",
			web.String(), s.env.flavor.SSHServiceName, s.env.flavor.SSHServiceDisplay)
		for _, vp := range shell.ListProcs(s.fsys) {
			if vp.Unit != "" {
				wprintf(stdout, "\r\nSERVICE_NAME: %s\r\n        STATE              : 4  RUNNING\r\n", vp.Unit)
			}
		}
		return 0
	case "create":
		wprint(stdout, "[SC] CreateService SUCCESS\r\n")
		return 0
	case "start":
		if len(args) >= 2 {
			shell.RegisterProc(s.fsys, shell.VirtualProc{PPID: 880, User: "SYSTEM", Cmd: args[1] + ".exe", Args: args[1], Unit: args[1]})
			wprintf(stdout, "\r\nSERVICE_NAME: %s\r\n        STATE              : 4  RUNNING\r\n", args[1])
			return 0
		}
		wprint(stderr, "[SC] StartService FAILED 1060\r\n")
		return 1
	case "stop":
		if len(args) >= 2 {
			shell.StopUnitProc(s.fsys, args[1])
			wprintf(stdout, "\r\nSERVICE_NAME: %s\r\n        STATE              : 1  STOPPED\r\n", args[1])
			return 0
		}
		return 1
	default:
		wprint(stdout, "[SC] ChangeServiceConfig SUCCESS\r\n")
		return 0
	}
}

func (s *cmdSession) cmdSchtasks(args []string, stdout io.Writer) int {
	if slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "/create") }) {
		wprint(stdout, "SUCCESS: The scheduled task has successfully been created.\r\n")
		return 0
	}
	if slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "/delete") }) {
		wprint(stdout, "SUCCESS: The scheduled task was successfully deleted.\r\n")
		return 0
	}
	wprintf(stdout, "\r\nFolder: \\\r\n"+
		"TaskName                                 Next Run Time          Status\r\n"+
		"======================================== ====================== ===============\r\n"+
		"%-40s N/A                    Ready\r\n", s.env.flavor.SchedTask)
	return 0
}

func (s *cmdSession) cmdReg(args []string, stdout io.Writer) int {
	if len(args) > 0 && strings.EqualFold(args[0], "add") {
		wprint(stdout, "The operation completed successfully.\r\n")
		return 0
	}
	joined := strings.ToLower(strings.Join(args, " "))
	switch {
	case strings.Contains(joined, `network`):
		if dav, ok := canary.WebDAV(); ok {
			wprintf(stdout, "\r\nHKEY_CURRENT_USER\\Network\\Z\r\n"+
				"    RemotePath    REG_SZ    %s\r\n"+
				"    UserName    REG_SZ    %s\r\n"+
				"    ProviderName    REG_SZ    Web Client Network\r\n"+
				"    ProviderType    REG_DWORD    0x2e0000\r\n"+
				"    ConnectionType    REG_DWORD    0x1\r\n", dav.WinUNC, dav.User)
		}
		return 0
	case strings.Contains(joined, "mountpoints2"):
		if dav, ok := canary.WebDAV(); ok {
			wprintf(stdout, "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\##%s@SSL#DavWWWRoot\r\n"+
				"    _LabelFromReg    REG_SZ    DocVault Storage\r\n", dav.Host)
		}
		return 0
	case strings.Contains(joined, "webclient"):
		wprint(stdout, "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters\r\n"+
			"    BasicAuthLevel    REG_DWORD    0x2\r\n"+
			"    FileSizeLimitInBytes    REG_DWORD    0xffffffff\r\n")
		return 0
	default:
	}
	wprintf(stdout, "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\r\n"+
		"    ProductName    REG_SZ    %s\r\n"+
		"    CurrentBuild   REG_SZ    %s\r\n", s.env.flavor.OSName, s.env.flavor.BuildNumber)
	return 0
}

func (*cmdSession) cmdCmdkey(args []string, stdout io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "\r\nCreates, displays and deletes stored user names and passwords.\r\n\r\n"+
			"The syntax of this command is:\r\n\r\n"+
			"CMDKEY [{/add | /generic}:targetname {/smartcard | /user:username {/pass{:password}}}"+
			" | /delete{:targetname | /ras} | /list{:targetname}]\r\n")
		return 0
	}
	joined := strings.ToLower(strings.Join(args, " "))
	switch {
	case strings.Contains(joined, "/add") || strings.Contains(joined, "/generic"):
		wprint(stdout, "\r\nCMDKEY: Credential added successfully.\r\n")
		return 0
	case strings.Contains(joined, "/delete"):
		wprint(stdout, "\r\nCMDKEY: Credential deleted successfully.\r\n")
		return 0
	default:
		if dav, ok := canary.WebDAV(); ok {
			wprintf(stdout, "\r\nCurrently stored credentials:\r\n\r\n"+
				"    Target: Domain:target=%s\r\n"+
				"    Type: Generic\r\n"+
				"    User: %s\r\n\r\n"+
				"    Target: LegacyGeneric:target=%s/\r\n"+
				"    Type: Generic\r\n"+
				"    User: %s\r\n\r\n",
				dav.Host, dav.User, dav.URL, dav.User)
		} else {
			wprint(stdout, "\r\nCurrently stored credentials:\r\n\r\n* NONE *\r\n\r\n")
		}
		return 0
	}
}

func (s *cmdSession) cmdVaultcmd(args []string, stdout, stderr io.Writer) int {
	if s.env.flavor.UseXPApache {
		wprint(stderr, "'vaultcmd' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n")
		return 1
	}
	joined := strings.ToLower(strings.Join(args, " "))
	winHome := vfsToWin(s.cwd)
	if home, ok := s.lookupEnv("USERPROFILE"); ok && home != "" {
		winHome = home
	}
	switch {
	case strings.Contains(joined, "/listcreds"):
		dav, hasDAV := canary.WebDAV()
		if strings.Contains(joined, "windows") {
			if !hasDAV {
				wprint(stdout, "\r\nVault: Windows Credentials\r\n\r\n")
				return 0
			}
			wprintf(stdout, "\r\nVault: Windows Credentials\r\n\r\n"+
				"Credential:\r\n"+
				"  Type: Generic Credential\r\n"+
				"  Resource: %s\r\n"+
				"  Identity: %s\r\n"+
				"  PackageSid: (null)\r\n"+
				"  LastWritten: 11/21/2026 1:27:00 PM\r\n\r\n",
				dav.WinUNC, dav.User)
			return 0
		}
		if !hasDAV {
			wprint(stdout, "\r\nVault: Web Credentials\r\n\r\n")
			return 0
		}
		wprintf(stdout, "\r\nVault: Web Credentials\r\n\r\n"+
			"Credential:\r\n"+
			"  Type: Windows Web Password Credential\r\n"+
			"  Resource: %s/\r\n"+
			"  Identity: %s\r\n"+
			"  PackageSid: (null)\r\n"+
			"  LastWritten: 11/21/2026 1:27:00 PM\r\n\r\n",
			dav.URL, dav.User)
		return 0
	case strings.Contains(joined, "/listschema"):
		wprint(stdout, "\r\nVault schema:\r\n"+
			"  {3ccd5499-87a8-4b10-a215-608888dd3b55} Windows Web Password Credential\r\n"+
			"  {e69d7838-91b5-4fc9-89d5-230d4d4cc2bc} Windows Domain Password Credential\r\n\r\n")
		return 0
	default:
		credCount := 0
		if _, ok := canary.WebDAV(); ok {
			credCount = 1
		}
		wprintf(stdout, "\r\nCurrently available vaults:\r\n\r\n"+
			"Vault: Web Credentials (4bf4c442-9b8a-41a0-b380-dd4a704ddb28)\r\n"+
			"  Location: %s\\AppData\\Local\\Microsoft\\Vault\\4BF4C442-9B8A-41A0-B380-DD4A704DDB28\r\n"+
			"  Credentials: %d\r\n\r\n"+
			"Vault: Windows Credentials (df9d8cd0-1501-11d1-8c7a-00c04fc297eb)\r\n"+
			"  Location: %s\\AppData\\Roaming\\Microsoft\\Vault\\DF9D8CD0-1501-11D1-8C7A-00C04FC297EB\r\n"+
			"  Credentials: %d\r\n\r\n",
			winHome, credCount, winHome, credCount)
		return 0
	}
}

func (s *cmdSession) cmdNetsh(args []string, stdout io.Writer) int {
	if slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "set") || strings.EqualFold(a, "add") }) {
		wprint(stdout, "Ok.\r\n\r\n")
		return 0
	}
	if s.env.flavor.UseXPApache {
		wprint(stdout, "\r\nDomain profile configuration:\r\n"+
			"-------------------------------------------------------------------\r\n"+
			"Operational mode                  = Enable\r\n"+
			"Exception mode                    = Enable\r\n\r\n"+
			"Standard profile configuration (current):\r\n"+
			"-------------------------------------------------------------------\r\n"+
			"Operational mode                  = Enable\r\n"+
			"Exception mode                    = Enable\r\n")
		return 0
	}
	wprint(stdout, "\r\nDomain Profile Settings:\r\nState                                 ON\r\n\r\n"+
		"Private Profile Settings:\r\nState                                 ON\r\n\r\n"+
		"Public Profile Settings:\r\nState                                 ON\r\n")
	return 0
}

func (s *cmdSession) cmdFindstr(args []string, stdin io.Reader, stdout io.Writer) int {
	caseInsensitive := false
	pattern := ""
	var files []string
	for _, a := range args {
		if strings.EqualFold(a, "/i") {
			caseInsensitive = true
			continue
		}
		if strings.HasPrefix(strings.ToLower(a), "/c:") {
			pattern = strings.Trim(a[3:], `"`)
			continue
		}
		if strings.HasPrefix(a, "/") {
			continue
		}
		if pattern == "" {
			pattern = a
		} else {
			files = append(files, a)
		}
	}
	var src []byte
	if len(files) == 0 && stdin != nil {
		var readErr error
		src, readErr = io.ReadAll(stdin)
		if readErr != nil {
			return 1
		}
	} else {
		for _, f := range files {
			if data, err := s.fsys.ReadFile(winToVFS(s.fsys, s.cwd, f)); err == nil {
				src = append(src, data...)
			}
		}
	}
	matched := false
	needle := pattern
	if caseInsensitive {
		needle = strings.ToLower(needle)
	}
	for line := range strings.SplitSeq(string(src), "\n") {
		clean := strings.TrimRight(line, "\r")
		hay := clean
		if caseInsensitive {
			hay = strings.ToLower(hay)
		}
		if needle != "" && strings.Contains(hay, needle) {
			_, _ = fmt.Fprintf(stdout, "%s\r\n", clean) //nolint:errcheck // best-effort
			matched = true
		}
	}
	if matched {
		return 0
	}
	return 1
}

func (s *cmdSession) cmdNvidiaSMI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if s.env.flavor.GPU == nil {
		wprint(stderr, "'nvidia-smi' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n")
		return 1
	}
	fn := solaris11.NewNvidiaSMICommand(*s.env.flavor.GPU)
	sh := shell.New(s.fsys, 5120, s.cwd, s.envVars)
	proc := &shell.Proc{
		Sh:     sh,
		PID:    5124,
		Path:   "/C/Program Files/NVIDIA Corporation/NVSMI/nvidia-smi.exe",
		Args:   args,
		Stdout: stdout,
		Stderr: stderr,
	}
	return fn(ctx, proc)
}

func (s *cmdSession) downloadToVFS(ctx context.Context, rawURL, outPath, userAgent string) error {
	if s.env.offline(rawURL) {
		return errors.New("network unavailable")
	}
	resp, err := s.env.download(ctx, s.fsys, rawURL, userAgent)
	if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
		return err
	}
	if resp == nil || resp.Code >= 400 {
		code := 0
		if resp != nil {
			code = resp.Code
		}
		return fmt.Errorf("HTTP status %d", code)
	}
	vfsTarget := winToVFS(s.fsys, s.cwd, outPath)
	if err := s.fsys.WriteFile(vfsTarget, resp.Body, 0o644, false); err != nil {
		return err
	}
	s.fsys.SetSourceURL(vfsTarget, rawURL)
	return nil
}

func (s *cmdSession) cmdCertutil(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var rawURL, outFile string
	for _, a := range args {
		if strings.HasPrefix(a, "-") || strings.HasPrefix(a, "/") {
			continue
		}
		if rawURL == "" && (strings.HasPrefix(strings.ToLower(a), "http://") || strings.HasPrefix(strings.ToLower(a), "https://")) {
			rawURL = a
			continue
		}
		if rawURL != "" && outFile == "" {
			outFile = a
		}
	}
	if rawURL == "" {
		wprint(stdout, "CertUtil: -URLCache command completed successfully.\r\n")
		return 0
	}
	if outFile == "" {
		outFile = path.Base(rawURL)
	}
	if err := s.downloadToVFS(ctx, rawURL, outFile, "Microsoft-CryptoAPI/"+s.env.flavor.VersionMajorMinor); err != nil {
		wprintf(stderr, "CertUtil: -URLCache command FAILED: %v\r\n", err)
		return 1
	}
	wprint(stdout, "****  Online  ****\r\nCertUtil: -URLCache command completed successfully.\r\n")
	return 0
}

func (s *cmdSession) cmdCurl(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var rawURL, outFile string
	remoteName := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-o", "--output":
			if i+1 < len(args) {
				outFile = args[i+1]
				i++
			}
		case "-O", "--remote-name":
			remoteName = true
		default:
			if !strings.HasPrefix(args[i], "-") && rawURL == "" {
				rawURL = args[i]
			}
		}
	}
	if rawURL == "" {
		wprint(stderr, "curl: no URL specified!\r\n")
		return 2
	}
	if outFile == "" && remoteName {
		outFile = path.Base(rawURL)
	}
	if outFile != "" {
		if err := s.downloadToVFS(ctx, rawURL, outFile, "curl/8.9.1"); err != nil {
			wprintf(stderr, "curl: (7) Failed to connect: %v\r\n", err)
			return 7
		}
		return 0
	}
	if s.env.offline(rawURL) {
		wprint(stderr, "curl: (7) Failed to connect\r\n")
		return 7
	}
	resp, err := s.env.download(ctx, s.fsys, rawURL, "curl/8.9.1")
	if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
		wprintf(stderr, "curl: (7) %v\r\n", err)
		return 7
	}
	if resp != nil {
		_, _ = stdout.Write(resp.Body) //nolint:errcheck // best-effort
	}
	return 0
}

func (s *cmdSession) cmdBitsadmin(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var rawURL, outFile string
	for _, a := range args {
		if strings.HasPrefix(strings.ToLower(a), "http://") || strings.HasPrefix(strings.ToLower(a), "https://") {
			rawURL = a
			continue
		}
		if rawURL != "" && !strings.HasPrefix(a, "/") && outFile == "" {
			outFile = a
		}
	}
	bitsUA := "Microsoft BITS/7.8"
	bitsVer := "BITSADMIN version 3.0\r\n"
	if s.env.flavor.UseXPApache {
		bitsUA = "Microsoft BITS/6.6"
		bitsVer = "BITSADMIN version 2.0\r\n"
	}
	if rawURL != "" && outFile != "" {
		if err := s.downloadToVFS(ctx, rawURL, outFile, bitsUA); err != nil {
			wprintf(stderr, "BITSADMIN: Unable to complete transfer: %v\r\n", err)
			return 1
		}
		wprint(stdout, "Transfer complete.\r\n")
		return 0
	}
	wprint(stdout, bitsVer)
	return 0
}

func (s *cmdSession) cmdStart(args []string, _ io.Writer) int {
	var target []string
	for _, a := range args {
		if strings.HasPrefix(a, "/") {
			continue
		}
		target = append(target, a)
	}
	if len(target) > 0 {
		name := target[0]
		if idx := strings.LastIndexAny(name, `\/`); idx >= 0 {
			name = name[idx+1:]
		}
		shell.RegisterProc(s.fsys, shell.VirtualProc{
			PPID: 5120,
			User: s.fsys.User,
			Cmd:  name,
			Args: strings.Join(target, " "),
		})
	}
	return 0
}

func (s *cmdSession) cmdPing(args []string, stdout io.Writer) int {
	host := "127.0.0.1"
	for _, a := range args {
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "/") {
			host = a
			break
		}
	}
	if host == "127.0.0.1" || strings.EqualFold(host, "localhost") {
		wprintf(stdout, "\r\nPinging %s with 32 bytes of data:\r\n"+
			"Reply from 127.0.0.1: bytes=32 time<1ms TTL=128\r\n", host)
		return 0
	}
	if s.env.OnOutbound != nil {
		s.env.OnOutbound("ping", args)
	}
	wprintf(stdout, "\r\nPinging %s with 32 bytes of data:\r\nRequest timed out.\r\n", host)
	return 1
}

// Parsing helpers.

func (s *cmdSession) expandEnvVars(line string) string {
	var out strings.Builder
	for i := 0; i < len(line); {
		if line[i] == '%' {
			end := strings.IndexByte(line[i+1:], '%')
			if end > 0 {
				key := line[i+1 : i+1+end]
				if val, ok := s.lookupEnv(key); ok {
					out.WriteString(val)
					i += end + 2
					continue
				}
			}
		}
		out.WriteByte(line[i])
		i++
	}
	return out.String()
}

func (s *cmdSession) lookupEnv(key string) (string, bool) {
	for k, v := range s.envVars {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

func splitCmdOperators(line string) []cmdChunk {
	var chunks []cmdChunk
	var cur strings.Builder
	inQuote := false
	parenDepth := 0
	nextOp := ""
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if !inQuote {
			if c == '(' {
				parenDepth++
				cur.WriteByte(c)
				continue
			}
			if c == ')' && parenDepth > 0 {
				parenDepth--
				cur.WriteByte(c)
				continue
			}
		}
		if !inQuote && parenDepth == 0 {
			if c == '&' && i+1 < len(line) && line[i+1] == '&' {
				chunks = append(chunks, cmdChunk{text: strings.TrimSpace(cur.String()), op: nextOp})
				cur.Reset()
				nextOp = "&&"
				i++
				continue
			}
			if c == '|' && i+1 < len(line) && line[i+1] == '|' {
				chunks = append(chunks, cmdChunk{text: strings.TrimSpace(cur.String()), op: nextOp})
				cur.Reset()
				nextOp = "||"
				i++
				continue
			}
			if c == '&' && (i == 0 || line[i-1] != '>') {
				chunks = append(chunks, cmdChunk{text: strings.TrimSpace(cur.String()), op: nextOp})
				cur.Reset()
				nextOp = "&"
				continue
			}
		}
		cur.WriteByte(c)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		chunks = append(chunks, cmdChunk{text: s, op: nextOp})
	}
	return chunks
}

func splitPipe(raw string) []string {
	var stages []string
	var cur strings.Builder
	inQuote := false
	parenDepth := 0
	for i := range len(raw) {
		c := raw[i]
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if !inQuote {
			if c == '(' {
				parenDepth++
			} else if c == ')' && parenDepth > 0 {
				parenDepth--
			}
		}
		if !inQuote && parenDepth == 0 && c == '|' {
			stages = append(stages, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		stages = append(stages, s)
	}
	return stages
}

type redirSpec struct {
	cmdText   string
	path      string
	errPath   string
	append    bool
	errAppend bool
	dropErr   bool
	mergeErr  bool
}

func parseRedirections(line string) redirSpec {
	var r redirSpec
	var cmdOut strings.Builder
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inQuote = !inQuote
			cmdOut.WriteByte(c)
			continue
		}
		if inQuote {
			cmdOut.WriteByte(c)
			continue
		}
		// Handle 2>&1
		if c == '2' && strings.HasPrefix(line[i:], "2>&1") && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			r.mergeErr = true
			i += 3
			continue
		}
		// Handle 2> / 2>> and 1> / 1>>
		if (c == '1' || c == '2') && i+1 < len(line) && line[i+1] == '>' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			fd := c
			j := i + 2
			isAppend := false
			if j < len(line) && line[j] == '>' {
				isAppend = true
				j++
			}
			target, nextIdx := readRedirTarget(line, j)
			if fd == '2' {
				if strings.EqualFold(target, "nul") {
					r.dropErr = true
				} else {
					r.errPath = target
					r.errAppend = isAppend
				}
			} else {
				r.path = target
				r.append = isAppend
			}
			i = nextIdx - 1
			continue
		}
		// Handle bare > / >>
		if c == '>' {
			j := i + 1
			isAppend := false
			if j < len(line) && line[j] == '>' {
				isAppend = true
				j++
			}
			target, nextIdx := readRedirTarget(line, j)
			r.path = target
			r.append = isAppend
			i = nextIdx - 1
			continue
		}
		cmdOut.WriteByte(c)
	}
	r.cmdText = strings.TrimSpace(cmdOut.String())
	return r
}

func readRedirTarget(line string, start int) (target string, nextIdx int) {
	i := start
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) {
		return "", i
	}
	if line[i] == '"' {
		i++
		s := i
		for i < len(line) && line[i] != '"' {
			i++
		}
		t := line[s:i]
		if i < len(line) && line[i] == '"' {
			i++
		}
		return t, i
	}
	s := i
	for i < len(line) && line[i] != ' ' && line[i] != '\t' && line[i] != '>' {
		i++
	}
	return line[s:i], i
}

func splitCmdArgs(line string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	for i := range len(line) {
		c := line[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case (c == ' ' || c == '\t') && !inQuote:
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

func formatCommas(n int64) string {
	s := strconv.FormatInt(n, 10)
	if len(s) <= 3 {
		return s
	}
	var out strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		out.WriteString(s[:rem])
	}
	for i := rem; i < len(s); i += 3 {
		if out.Len() > 0 {
			out.WriteByte(',')
		}
		out.WriteString(s[i : i+3])
	}
	return out.String()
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

func removeAll(fsys *vfs.FS, target string) error {
	info, err := fsys.Stat(target)
	if err != nil {
		return err
	}
	if info.Mode.IsDir() {
		names, err := fsys.ReadDir(target)
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := removeAll(fsys, path.Join(target, name)); err != nil {
				return err
			}
		}
	}
	return fsys.Remove(target)
}
