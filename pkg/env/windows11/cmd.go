package windows11

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/canary"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

type cmdSession struct {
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
		home = "/C/Users/Administrator"
	}
	// Ensure profile directories exist for arbitrary attacker usernames.
	if err := mkdirAll(fsys, home); err == nil {
		_ = mkdirAll(fsys, home+"/AppData/Local/Temp") //nolint:errcheck // best-effort profile temp dir
	}
	return &cmdSession{
		env:     e,
		fsys:    fsys,
		cwd:     home,
		envVars: e.InitialEnv(fsys.User),
		onStart: onStart,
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
	wprintf(rw, "Microsoft Windows [Version %s]\r\n(c) Microsoft Corporation. All rights reserved.\r\n\r\n", winVersionFull)

	reader := bufio.NewReader(rw)
	for !sess.exited {
		select {
		case <-ctx.Done():
			return sess.last
		default:
		}
		_, _ = fmt.Fprintf(rw, "%s>", vfsToWin(sess.cwd)) //nolint:errcheck // best-effort prompt
		line, err := reader.ReadString('\n')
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

	var fileBuf bytes.Buffer
	outW := stdout
	errW := stderr
	if redir.path != "" {
		if strings.EqualFold(redir.path, "nul") {
			outW = io.Discard
		} else {
			outW = &fileBuf
		}
	}
	if redir.dropErr {
		errW = io.Discard
	} else if redir.mergeErr {
		errW = outW
	}

	code := s.dispatch(ctx, args, redir.cmdText, stdin, outW, errW)

	if redir.path != "" && !strings.EqualFold(redir.path, "nul") {
		vfsTarget := winToVFS(s.fsys, s.cwd, redir.path)
		if err := s.fsys.WriteFile(vfsTarget, fileBuf.Bytes(), 0o644, redir.append); err != nil {
			wprintf(stderr, "%v\r\n", err)
		}
	}
	return code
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
	case "exit":
		s.exited = true
		return 0
	case "cls":
		_, _ = io.WriteString(stdout, "\x1b[2J\x1b[H") //nolint:errcheck // best-effort cls
		return 0
	case "ver":
		_, _ = fmt.Fprintf(stdout, "\r\nMicrosoft Windows [Version %s]\r\n", winVersionFull) //nolint:errcheck // best-effort
		return 0
	case "hostname":
		_, _ = fmt.Fprintf(stdout, "%s\r\n", s.env.Config.Hostname) //nolint:errcheck // best-effort
		return 0
	case "whoami":
		return s.cmdWhoami(args[1:], stdout)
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
	case "tasklist":
		return s.cmdTasklist(stdout)
	case "taskkill":
		return s.cmdTaskkill(args[1:], stdout, stderr)
	case "net":
		return s.cmdNet(args[1:], stdout, stderr)
	case "wmic":
		return s.cmdWmic(args[1:], stdout)
	case "sc":
		return s.cmdSC(args[1:], stdout, stderr)
	case "schtasks":
		return s.cmdSchtasks(args[1:], stdout)
	case "reg":
		return s.cmdReg(args[1:], stdout)
	case "cmdkey":
		return s.cmdCmdkey(args[1:], stdout)
	case "vaultcmd":
		return s.cmdVaultcmd(args[1:], stdout)
	case "netsh":
		return s.cmdNetsh(args[1:], stdout)
	case "findstr":
		return s.cmdFindstr(args[1:], stdin, stdout)
	case "nvidia-smi":
		return s.cmdNvidiaSMI(ctx, args, stdout, stderr)
	case "certutil":
		return s.cmdCertutil(ctx, args[1:], stdout, stderr)
	case "curl":
		return s.cmdCurl(ctx, args[1:], stdout, stderr)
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
	hostUser := strings.ToLower(s.env.Config.Hostname) + `\` + strings.ToLower(s.fsys.User)
	for _, arg := range args {
		switch strings.ToLower(arg) {
		case "/priv":
			wprint(stdout, "\r\nPRIVILEGES INFORMATION\r\n----------------------\r\n\r\n"+
				"Privilege Name                Description                          State\r\n"+
				"============================= ==================================== ========\r\n"+
				"SeDebugPrivilege              Debug programs                       Enabled\r\n"+
				"SeImpersonatePrivilege        Impersonate a client after auth      Enabled\r\n"+
				"SeBackupPrivilege             Back up files and directories        Disabled\r\n"+
				"SeRestorePrivilege            Restore files and directories        Disabled\r\n")
			return 0
		case "/groups":
			wprint(stdout, "\r\nGROUP INFORMATION\r\n-----------------\r\n\r\n"+
				"Group Name                             Type             SID          Attributes\r\n"+
				"====================================== ================ ============ "+
				"==================================================\r\n"+
				"BUILTIN\\Administrators                 Alias            S-1-5-32-544 "+
				"Mandatory group, Enabled by default, Group owner\r\n"+
				"NT AUTHORITY\\Authenticated Users       Well-known group S-1-5-11     "+
				"Mandatory group, Enabled by default\r\n")
			return 0
		case "/all":
			wprintf(stdout, "\r\nUSER INFORMATION\r\n----------------\r\n\r\nUser Name      SID\r\n"+
				"============== =============================================\r\n"+
				"%s S-1-5-21-3623811015-3361044348-30300820-500\r\n", hostUser)
			return 0
		default:
		}
	}
	wprintf(stdout, "%s\r\n", hostUser)
	return 0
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
		volSerial, vfsToWin(target))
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
	wprintf(stdout, "%16d File(s) %14s bytes\r\n%16d Dir(s)  189,637,140,480 bytes free\r\n",
		files, formatCommas(totalBytes), dirs)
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
	boot := s.env.BootTime.Format("1/2/2006, 3:04:05 PM")
	wprintf(stdout,
		"\r\nHost Name:                 %s\r\n"+
			"OS Name:                   Microsoft Windows 11 Pro\r\n"+
			"OS Version:                10.0.%s N/A Build %s\r\n"+
			"OS Manufacturer:           Microsoft Corporation\r\n"+
			"OS Configuration:          Standalone Workstation\r\n"+
			"OS Build Type:             Multiprocessor Free\r\n"+
			"Registered Owner:          Administrator\r\n"+
			"Registered Organization:   N/A\r\n"+
			"Product ID:                00330-80000-00000-AA518\r\n"+
			"Original Install Date:     9/14/2025, 11:22:18 AM\r\n"+
			"System Boot Time:          %s\r\n"+
			"System Manufacturer:       Micro-Star International Co., Ltd.\r\n"+
			"System Model:              MS-7E49\r\n"+
			"System Type:               x64-based PC\r\n"+
			"Processor(s):              1 Processor(s) Installed.\r\n"+
			"                           [01]: Intel64 Family 6 Model 183 Stepping 1 GenuineIntel ~3200 Mhz\r\n"+
			"BIOS Version:              American Megatrends International, LLC. 1.A0, 11/12/2024\r\n"+
			"Windows Directory:         C:\\Windows\r\n"+
			"System Directory:          C:\\Windows\\system32\r\n"+
			"Boot Device:               \\Device\\HarddiskVolume1\r\n"+
			"System Locale:             en-us;English (United States)\r\n"+
			"Input Locale:              en-us;English (United States)\r\n"+
			"Time Zone:                 (UTC-08:00) Pacific Time (US & Canada)\r\n"+
			"Total Physical Memory:     32,592 MB\r\n"+
			"Available Physical Memory: 24,180 MB\r\n"+
			"Domain:                    %s\r\n"+
			"Logon Server:              \\\\%s\r\n",
		s.env.Config.Hostname, winBuildNumber, winBuildNumber, boot, s.env.Config.Domain, s.env.Config.Hostname)
	return 0
}

func (s *cmdSession) cmdIpconfig(args []string, stdout io.Writer) int {
	all := slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "/all") })
	wprint(stdout, "\r\nWindows IP Configuration\r\n\r\n")
	if all {
		wprintf(stdout, "   Host Name . . . . . . . . . . . . : %s\r\n"+
			"   Primary Dns Suffix  . . . . . . . : \r\n"+
			"   Node Type . . . . . . . . . . . . : Hybrid\r\n"+
			"   IP Routing Enabled. . . . . . . . : No\r\n\r\n", s.env.Config.Hostname)
	}
	wprint(stdout, "Ethernet adapter Ethernet:\r\n\r\n")
	wprint(stdout, "   Connection-specific DNS Suffix  . : lan\r\n")
	if all {
		wprintf(stdout, "   Description . . . . . . . . . . . : Realtek PCIe 2.5GbE Family Controller\r\n"+
			"   Physical Address. . . . . . . . . : %s\r\n"+
			"   DHCP Enabled. . . . . . . . . . . : Yes\r\n", defaultMAC)
	}
	wprintf(stdout,
		"   Link-local IPv6 Address . . . . . : fe80::67c:16ff:fe8b:4219%%8\r\n"+
			"   IPv4 Address. . . . . . . . . . . : %s\r\n"+
			"   Subnet Mask . . . . . . . . . . . : %s\r\n"+
			"   Default Gateway . . . . . . . . . : %s\r\n",
		s.env.Config.IPv4, defaultNetmask, s.env.Config.Gateway)
	return 0
}

func (s *cmdSession) cmdNetstat(stdout io.Writer) int {
	wprintf(stdout, "\r\nActive Connections\r\n\r\n"+
		"  Proto  Local Address          Foreign Address        State           PID\r\n"+
		"  TCP    0.0.0.0:22             0.0.0.0:0              LISTENING       2812\r\n"+
		"  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1024\r\n"+
		"  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4\r\n"+
		"  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1940\r\n"+
		"  TCP    %-22s 10.9.8.2:52814         ESTABLISHED     2812\r\n", s.env.Config.IPv4+":22")
	return 0
}

type winProc struct {
	name    string
	session string
	mem     string
	pid     int
}

func (s *cmdSession) winProcs() []winProc {
	rows := []winProc{
		{name: "System Idle Process", pid: 0, session: "Services", mem: "8 K"},
		{name: "System", pid: 4, session: "Services", mem: "144 K"},
		{name: "smss.exe", pid: 520, session: "Services", mem: "1,180 K"},
		{name: "csrss.exe", pid: 716, session: "Services", mem: "5,412 K"},
		{name: "services.exe", pid: 880, session: "Services", mem: "11,420 K"},
		{name: "lsass.exe", pid: 904, session: "Services", mem: "24,812 K"},
		{name: "svchost.exe", pid: 1024, session: "Services", mem: "34,120 K"},
		{name: "NVDisplay.Container.exe", pid: 1620, session: "Services", mem: "42,880 K"},
		{name: "sshd.exe", pid: 2812, session: "Services", mem: "12,480 K"},
		{name: "explorer.exe", pid: 4108, session: "Console", mem: "98,420 K"},
		{name: "cmd.exe", pid: 5120, session: "Console", mem: "5,180 K"},
	}
	for _, vp := range shell.ListProcs(s.fsys) {
		rows = append(rows, winProc{name: vp.Cmd, pid: vp.PID, session: "Console", mem: "18,432 K"})
	}
	return rows
}

func (s *cmdSession) cmdTasklist(stdout io.Writer) int {
	wprint(stdout, "\r\nImage Name                     PID Session Name        Session#    Mem Usage\r\n"+
		"========================= ======== ================ =========== ============\r\n")
	for _, pr := range s.winProcs() {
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
		if len(args) == 1 {
			wprintf(stdout, "New connections will be remembered.\r\n\r\n\r\n"+
				"Status       Local     Remote                    Network\r\n\r\n"+
				"-------------------------------------------------------------------------------\r\n"+
				"OK           Z:        %s\r\n"+
				"                                                 Web Client Network\r\n"+
				"The command completed successfully.\r\n\r\n", canary.WebDAVWinUNC)
			return 0
		}
		if len(args) == 2 && strings.EqualFold(args[1], "z:") {
			wprintf(stdout, "Local name        Z:\r\n"+
				"Remote name       %s\r\n"+
				"Resource type     Disk\r\n"+
				"Status            OK\r\n"+
				"# Opens           0\r\n"+
				"# Connections     1\r\n"+
				"The command completed successfully.\r\n", canary.WebDAVWinUNC)
			return 0
		}
		wprint(stdout, "The command completed successfully.\r\n")
		return 0
	case "user":
		if len(args) >= 3 {
			if !strings.HasPrefix(args[1], "/") && !strings.HasPrefix(args[2], "/") && args[2] != "*" {
				s.fsys.NotifyPasswordChange(args[1], args[2])
			}
			wprint(stdout, "The command completed successfully.\r\n")
			return 0
		}
		wprintf(stdout, "\r\nUser accounts for \\\\%s\r\n\r\n"+
			"-------------------------------------------------------------------------------\r\n"+
			"Administrator            DefaultAccount           Guest                    \r\n"+
			"ops                      WDAGUtilityAccount       \r\n"+
			"The command completed successfully.\r\n\r\n", s.env.Config.Hostname)
		return 0
	case "localgroup":
		wprintf(stdout, "\r\nAliases for \\\\%s\r\n\r\n"+
			"-------------------------------------------------------------------------------\r\n"+
			"*Administrators\r\n*Guests\r\n*Remote Desktop Users\r\n*Users\r\n"+
			"The command completed successfully.\r\n\r\n", s.env.Config.Hostname)
		return 0
	case "share":
		wprint(stdout, "\r\nShare name   Resource                        Remark\r\n"+
			"-------------------------------------------------------------------------------\r\n"+
			"C$           C:\\                             Default share\r\n"+
			"IPC$                                         Remote IPC\r\n"+
			"ADMIN$       C:\\Windows                      Remote Admin\r\n"+
			"The command completed successfully.\r\n")
		return 0
	default:
		wprint(stderr, "The command completed successfully.\r\n")
		return 0
	}
}

func (s *cmdSession) cmdWmic(args []string, stdout io.Writer) int {
	joined := strings.ToLower(strings.Join(args, " "))
	switch {
	case strings.Contains(joined, "videocontroller"):
		wprint(stdout, "Name                     \r\nNVIDIA GeForce RTX 4090  \r\n")
	case strings.Contains(joined, "cpu") || strings.Contains(joined, "processor"):
		wprint(stdout, "Name                                   NumberOfCores  \r\n"+
			"Intel(R) Core(TM) i9-14900K            24             \r\n")
	case strings.Contains(joined, "operatingsystem") || strings.Contains(joined, " os") || joined == "os":
		wprintf(stdout, "Caption                     Version         \r\n"+
			"Microsoft Windows 11 Pro    %s  \r\n", winVersionFull)
	case strings.Contains(joined, "netuse") || strings.Contains(joined, "mappedlogicaldisk"):
		wprintf(stdout, "LocalName  RemotePath                                  UserName  Status  \r\n"+
			"Z:         %s  %s      OK      \r\n", canary.WebDAVWinUNC, canary.WebDAVUser)
	case strings.Contains(joined, "logicaldisk"):
		wprintf(stdout, "DeviceID  DriveType  ProviderName                                \r\n"+
			"C:        3                                                      \r\n"+
			"Z:        4          %s  \r\n", canary.WebDAVWinUNC)
	default:
		wprintf(stdout, "Domain     Name            \r\n%s  %s  \r\n", s.env.Config.Domain, s.env.Config.Hostname)
	}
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
		wprint(stdout, "\r\nSERVICE_NAME: sshd\r\nDISPLAY_NAME: OpenSSH SSH Server\r\n"+
			"        TYPE               : 10  WIN32_OWN_PROCESS\r\n"+
			"        STATE              : 4  RUNNING\r\n\r\n"+
			"SERVICE_NAME: WebClient\r\nDISPLAY_NAME: WebClient\r\n"+
			"        TYPE               : 30  WIN32\r\n"+
			"        STATE              : 4  RUNNING\r\n")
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

func (*cmdSession) cmdSchtasks(args []string, stdout io.Writer) int {
	if slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "/create") }) {
		wprint(stdout, "SUCCESS: The scheduled task has successfully been created.\r\n")
		return 0
	}
	if slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "/delete") }) {
		wprint(stdout, "SUCCESS: The scheduled task was successfully deleted.\r\n")
		return 0
	}
	wprint(stdout, "\r\nFolder: \\\r\n"+
		"TaskName                                 Next Run Time          Status\r\n"+
		"======================================== ====================== ===============\r\n"+
		"OneDrive Reporting Task                  N/A                    Ready\r\n")
	return 0
}

func (*cmdSession) cmdReg(args []string, stdout io.Writer) int {
	if len(args) > 0 && strings.EqualFold(args[0], "add") {
		wprint(stdout, "The operation completed successfully.\r\n")
		return 0
	}
	joined := strings.ToLower(strings.Join(args, " "))
	switch {
	case strings.Contains(joined, `network`):
		wprintf(stdout, "\r\nHKEY_CURRENT_USER\\Network\\Z\r\n"+
			"    RemotePath    REG_SZ    %s\r\n"+
			"    UserName    REG_SZ    %s\r\n"+
			"    ProviderName    REG_SZ    Web Client Network\r\n"+
			"    ProviderType    REG_DWORD    0x2e0000\r\n"+
			"    ConnectionType    REG_DWORD    0x1\r\n", canary.WebDAVWinUNC, canary.WebDAVUser)
		return 0
	case strings.Contains(joined, "mountpoints2"):
		wprintf(stdout, "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\##%s@SSL#DavWWWRoot\r\n"+
			"    _LabelFromReg    REG_SZ    DocVault Storage\r\n", canary.WebDAVHost)
		return 0
	case strings.Contains(joined, "webclient"):
		wprint(stdout, "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters\r\n"+
			"    BasicAuthLevel    REG_DWORD    0x2\r\n"+
			"    FileSizeLimitInBytes    REG_DWORD    0xffffffff\r\n")
		return 0
	default:
	}
	wprintf(stdout, "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\r\n"+
		"    ProductName    REG_SZ    Microsoft Windows 11 Pro\r\n"+
		"    CurrentBuild   REG_SZ    %s\r\n", winBuildNumber)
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
		wprintf(stdout, "\r\nCurrently stored credentials:\r\n\r\n"+
			"    Target: Domain:target=%s\r\n"+
			"    Type: Generic\r\n"+
			"    User: %s\r\n\r\n"+
			"    Target: LegacyGeneric:target=%s/\r\n"+
			"    Type: Generic\r\n"+
			"    User: %s\r\n\r\n",
			canary.WebDAVHost, canary.WebDAVUser, canary.WebDAVURL, canary.WebDAVUser)
		return 0
	}
}

func (s *cmdSession) cmdVaultcmd(args []string, stdout io.Writer) int {
	joined := strings.ToLower(strings.Join(args, " "))
	winHome := vfsToWin(s.cwd)
	if home, ok := s.lookupEnv("USERPROFILE"); ok && home != "" {
		winHome = home
	}
	switch {
	case strings.Contains(joined, "/listcreds"):
		if strings.Contains(joined, "windows") {
			wprintf(stdout, "\r\nVault: Windows Credentials\r\n\r\n"+
				"Credential:\r\n"+
				"  Type: Generic Credential\r\n"+
				"  Resource: %s\r\n"+
				"  Identity: %s\r\n"+
				"  PackageSid: (null)\r\n"+
				"  LastWritten: 11/21/2026 1:27:00 PM\r\n\r\n",
				canary.WebDAVWinUNC, canary.WebDAVUser)
			return 0
		}
		wprintf(stdout, "\r\nVault: Web Credentials\r\n\r\n"+
			"Credential:\r\n"+
			"  Type: Windows Web Password Credential\r\n"+
			"  Resource: %s/\r\n"+
			"  Identity: %s\r\n"+
			"  PackageSid: (null)\r\n"+
			"  LastWritten: 11/21/2026 1:27:00 PM\r\n\r\n",
			canary.WebDAVURL, canary.WebDAVUser)
		return 0
	case strings.Contains(joined, "/listschema"):
		wprint(stdout, "\r\nVault schema:\r\n"+
			"  {3ccd5499-87a8-4b10-a215-608888dd3b55} Windows Web Password Credential\r\n"+
			"  {e69d7838-91b5-4fc9-89d5-230d4d4cc2bc} Windows Domain Password Credential\r\n\r\n")
		return 0
	default:
		wprintf(stdout, "\r\nCurrently available vaults:\r\n\r\n"+
			"Vault: Web Credentials (4bf4c442-9b8a-41a0-b380-dd4a704ddb28)\r\n"+
			"  Location: %s\\AppData\\Local\\Microsoft\\Vault\\4BF4C442-9B8A-41A0-B380-DD4A704DDB28\r\n"+
			"  Credentials: 1\r\n\r\n"+
			"Vault: Windows Credentials (df9d8cd0-1501-11d1-8c7a-00c04fc297eb)\r\n"+
			"  Location: %s\\AppData\\Roaming\\Microsoft\\Vault\\DF9D8CD0-1501-11D1-8C7A-00C04FC297EB\r\n"+
			"  Credentials: 1\r\n\r\n",
			winHome, winHome)
		return 0
	}
}

func (*cmdSession) cmdNetsh(args []string, stdout io.Writer) int {
	if slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "set") || strings.EqualFold(a, "add") }) {
		wprint(stdout, "Ok.\r\n\r\n")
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
	fn := solaris11.NewNvidiaSMICommand(solaris11.GPUConfig{
		Name:          "NVIDIA GeForce RTX 4090",
		PCIID:         "00000000:01:00.0",
		DriverVersion: "552.22",
		CUDAVersion:   "12.4",
		MemoryMiB:     24576,
		PowerCapW:     450,
	})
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
	if s.env.Fetcher == nil {
		return errors.New("network unavailable")
	}
	resp, err := s.env.Fetcher.Get(ctx, rawURL, userAgent)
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
	if err := s.downloadToVFS(ctx, rawURL, outFile, "Microsoft-CryptoAPI/10.0"); err != nil {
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
	if s.env.Fetcher == nil {
		wprint(stderr, "curl: (7) Failed to connect\r\n")
		return 7
	}
	resp, err := s.env.Fetcher.Get(ctx, rawURL, "curl/8.9.1")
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
	if rawURL != "" && outFile != "" {
		if err := s.downloadToVFS(ctx, rawURL, outFile, "Microsoft BITS/7.8"); err != nil {
			wprintf(stderr, "BITSADMIN: Unable to complete transfer: %v\r\n", err)
			return 1
		}
		wprint(stdout, "Transfer complete.\r\n")
		return 0
	}
	wprint(stdout, "BITSADMIN version 3.0\r\n")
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
	nextOp := ""
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if !inQuote {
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
	for i := range len(raw) {
		c := raw[i]
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if !inQuote && c == '|' {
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
	cmdText  string
	path     string
	append   bool
	dropErr  bool
	mergeErr bool
}

func parseRedirections(line string) redirSpec {
	var r redirSpec
	if strings.Contains(line, "2>&1") {
		r.mergeErr = true
		line = strings.ReplaceAll(line, "2>&1", "")
	}
	for _, tok := range []string{"2>nul", "2>NUL", "2> nul", "2> NUL"} {
		if strings.Contains(line, tok) {
			r.dropErr = true
			line = strings.ReplaceAll(line, tok, "")
		}
	}
	inQuote := false
	for i := range len(line) {
		if line[i] == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && line[i] == '>' {
			r.cmdText = strings.TrimSpace(line[:i])
			rest := line[i+1:]
			if strings.HasPrefix(rest, ">") {
				r.append = true
				rest = rest[1:]
			}
			r.path = strings.Trim(strings.TrimSpace(rest), `"`)
			return r
		}
	}
	r.cmdText = strings.TrimSpace(line)
	return r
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
