package openvms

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

type dclSession struct {
	env    *Env
	fsys   *vfs.FS
	cwd    string
	last   int
	exited bool
}

func wprint(w io.Writer, s string) {
	_, _ = io.WriteString(w, s) //nolint:errcheck // best-effort terminal output
}

func wprintf(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...) //nolint:errcheck // best-effort terminal output
}

func (e *Env) newDCLSession(fsys *vfs.FS, home string) *dclSession {
	if home == "" || !strings.HasPrefix(home, "/") {
		home = "/SYS$SYSROOT/SYSMGR"
	}
	_ = mkdirAll(fsys, home) //nolint:errcheck // best-effort user dir
	return &dclSession{env: e, fsys: fsys, cwd: home}
}

// RunExec implements env.ShellRunner for single-command SSH exec sessions.
func (e *Env) RunExec(ctx context.Context, req env.ExecRequest) int {
	sess := e.newDCLSession(req.FS, req.Home)
	if req.OnStart != nil {
		req.OnStart(req.Cmd)
	}
	return sess.execLine(ctx, req.Cmd, req.Stdout, req.Stderr)
}

// RunInteractive implements env.ShellRunner for interactive OpenVMS DCL sessions.
func (e *Env) RunInteractive(
	ctx context.Context, fsys *vfs.FS, home string,
	rw io.ReadWriter,
	onStart func(string), onCmd func(string, string, int),
) int {
	sess := e.newDCLSession(fsys, home)
	reader := bufio.NewReader(rw)
	for !sess.exited {
		select {
		case <-ctx.Done():
			return sess.last
		default:
		}
		wprint(rw, "$ ")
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
		code := sess.execLine(ctx, line, mw, mw)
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

func (s *dclSession) execLine(ctx context.Context, raw string, stdout, stderr io.Writer) int {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "$"))
	if trimmed == "" || strings.HasPrefix(trimmed, "!") {
		return 0
	}
	tokens := strings.Fields(trimmed)
	if len(tokens) == 0 {
		return 0
	}
	verb := strings.ToUpper(tokens[0])
	// Strip qualifier from verb like DIRECTORY/FULL -> DIRECTORY.
	if qIdx := strings.IndexByte(verb, '/'); qIdx > 0 {
		verb = verb[:qIdx]
	}
	s.env.ExecDelay(ctx, verb)

	switch {
	case matchVerb(verb, "LOGOUT") || matchVerb(verb, "EXIT") || verb == "LO":
		wprintf(stdout, "  %s       logged out at %s\r\n",
			strings.ToUpper(s.fsys.User), time.Now().UTC().Format("2-JAN-2006 15:04:05.00"))
		s.exited = true
		return 0
	case matchVerb(verb, "SHOW") || verb == "SH":
		return s.cmdShow(tokens[1:], stdout, stderr)
	case matchVerb(verb, "SET"):
		return s.cmdSet(tokens[1:], stderr)
	case matchVerb(verb, "DIRECTORY") || verb == "DIR":
		return s.cmdDirectory(tokens[1:], stdout, stderr)
	case matchVerb(verb, "TYPE") || verb == "TY":
		return s.cmdType(tokens[1:], stdout, stderr)
	case matchVerb(verb, "WRITE") || verb == "WR":
		if len(tokens) >= 3 && strings.EqualFold(tokens[1], "SYS$OUTPUT") {
			wprintf(stdout, "%s\r\n", strings.Trim(strings.Join(tokens[2:], " "), `"`))
		}
		return 0
	case matchVerb(verb, "DELETE") || verb == "DEL":
		for _, t := range tokens[1:] {
			if !strings.HasPrefix(t, "/") {
				_ = s.fsys.Remove(vmsToVFS(s.cwd, t)) //nolint:errcheck // best-effort delete
			}
		}
		return 0
	case matchVerb(verb, "COPY"):
		return s.cmdCopy(tokens[1:], stderr)
	case matchVerb(verb, "PURGE"):
		return 0
	case matchVerb(verb, "TCPIP"):
		return s.cmdTCPIP(tokens[1:], stdout)
	case matchVerb(verb, "HELP"):
		wprint(stdout, "\r\nInformation available:\r\n\r\n"+
			"  COPY       DELETE     DIRECTORY  EXIT       HELP       LOGOUT\r\n"+
			"  PIPE       PURGE      SET        SHOW       TCPIP      TYPE       WRITE\r\n\r\n")
		return 0
	case matchVerb(verb, "PIPE"):
		for seg := range strings.SplitSeq(strings.Join(tokens[1:], " "), ";") {
			if rc := s.execLine(ctx, seg, stdout, stderr); rc != 0 {
				return rc
			}
		}
		return 0
	case verb == "CURL" || verb == "WGET":
		return s.cmdFetch(ctx, tokens[1:], stdout, stderr)
	default:
		wprintf(stderr, "%%DCL-W-IVVERB, unrecognized command verb - check validity and spelling\r\n \\%s\\\r\n", verb)
		return 1
	}
}

func matchVerb(got, full string) bool {
	if len(got) < 3 || len(got) > len(full) {
		return false
	}
	return strings.HasPrefix(full, got)
}

func matchKeyword(got, full string) bool {
	return got != "" && strings.HasPrefix(full, got)
}

func (s *dclSession) cmdShow(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "%DCL-W-ABKEYW, ambiguous keyword\r\n")
		return 1
	}
	item := strings.ToUpper(args[0])
	node := strings.ToUpper(s.env.Config.Hostname)
	nowStr := time.Now().UTC().Format("2-JAN-2006 15:04:05.00")
	dur := max(time.Since(s.env.BootTime), time.Minute)
	upDays := int(dur / (24 * time.Hour))

	switch {
	case matchKeyword(item, "SYSTEM"):
		wprintf(stdout, "OpenVMS %s  on node %s   %s   Uptime  %d 11:14:22\r\n"+
			"  Pid    Process Name    State  Pri      I/O       CPU       Page flts  Pages\r\n"+
			"00000101 SWAPPER         HIB     16        0   0 00:00:04.12         0      4\r\n"+
			"00000109 CONFIGURE       HIB     10       42   0 00:00:00.18       140    212\r\n"+
			"00000112 JOB_CONTROL     HIB     10      842   0 00:00:02.41       420    618\r\n"+
			"0000011A TCPIP$INETACP   HIB     10    14280   0 00:01:12.04      1240   1420\r\n"+
			"00000122 SSH$SSHD        LEF      8     4120   0 00:00:18.42      1840   2120\r\n",
			vmsVersion, node, nowStr, upDays)
		for _, vp := range shell.ListProcs(s.fsys) {
			wprintf(stdout, "%08X %-15s LEF      4       12   0 00:00:00.10       120    512\r\n", vp.PID, strings.ToUpper(vp.Cmd))
		}
		wprintf(stdout, "00000410 %-15s CUR      4      184   0 00:00:00.42       312    640\r\n", strings.ToUpper(s.fsys.User))
		return 0
	case matchKeyword(item, "USERS"):
		wprintf(stdout, "      OpenVMS User Processes at %s\r\n    Total number of users = 1,  number of processes = 1\r\n\r\n"+
			" Username     Node     Interactive  Subprocess   Batch\r\n %-12s %-8s           1\r\n",
			nowStr, strings.ToUpper(s.fsys.User), node)
		return 0
	case matchKeyword(item, "CPU"):
		wprintf(stdout, "\r\nSystem: %s, HPE ProLiant DL380 Gen10\r\n\r\n"+
			"CPU 00  State: RUN    CPUDB: FFFF8300.00000000  Handle: 00000000\r\n"+
			"CPU 01  State: RUN    CPUDB: FFFF8300.00010000  Handle: 00000001\r\n", node)
		return 0
	case matchKeyword(item, "MEMORY"):
		wprintf(stdout, "              System Memory Resources on %s\r\n\r\n"+
			"Physical Memory Usage (pages):     Total        Free      In Use    Modified\r\n"+
			"  Main Memory (16.00GB)          2097152     1642180      441200       13772\r\n", nowStr)
		return 0
	case matchKeyword(item, "DEVICE"):
		wprintf(stdout, "\r\nDevice                  Device           Error    Volume         Free  Trans Mnt\r\n"+
			" Name                   Status           Count     Label        Blocks Count Cnt\r\n"+
			"DSA0:                   Mounted              0  VMS923SYS     48124200   412   1\r\n"+
			"EWA0:                   Online               0\r\n")
		return 0
	case matchKeyword(item, "DEFAULT"):
		wprintf(stdout, "  %s\r\n", vfsToVMS(s.cwd))
		return 0
	case matchKeyword(item, "TIME"):
		wprintf(stdout, "  %s\r\n", nowStr)
		return 0
	case matchKeyword(item, "NETWORK"):
		wprintf(stdout, "Product:  TCP/IP        Node:  %s.%s       Address(es):  %s\r\n",
			node, s.env.Config.Domain, s.env.Config.IPv4)
		return 0
	case matchKeyword(item, "PROCESS"):
		wprintf(stdout, "%s   User: %s           Process ID:   00000410\r\n"+
			"                      Node: %s           Process name: %q\r\n",
			nowStr, strings.ToUpper(s.fsys.User), node, strings.ToUpper(s.fsys.User))
		return 0
	default:
		wprintf(stderr, "%%DCL-W-IVKEYW, unrecognized keyword - check validity and spelling\r\n \\%s\\\r\n", item)
		return 1
	}
}

func (s *dclSession) cmdSet(args []string, stderr io.Writer) int {
	if len(args) >= 2 && matchKeyword(strings.ToUpper(args[0]), "DEFAULT") {
		target := vmsToVFS(s.cwd, args[1])
		info, err := s.fsys.Stat(target)
		if err != nil || !info.Mode.IsDir() {
			wprintf(stderr, "%%RMS-E-DNF, directory not found\r\n")
			return 1
		}
		s.cwd = target
		return 0
	}
	return 0
}

func (s *dclSession) cmdDirectory(args []string, stdout, stderr io.Writer) int {
	target := s.cwd
	for _, a := range args {
		if !strings.HasPrefix(a, "/") {
			target = vmsToVFS(s.cwd, a)
			break
		}
	}
	names, err := s.fsys.ReadDir(target)
	if err != nil {
		wprint(stderr, "%DIRECT-W-NOFILES, no files found\r\n")
		return 1
	}
	slices.Sort(names)
	wprintf(stdout, "\r\nDirectory %s\r\n\r\n", vfsToVMS(target))
	for _, name := range names {
		ent, statErr := s.fsys.Stat(path.Join(target, name))
		if statErr != nil {
			continue
		}
		if ent.Mode.IsDir() {
			wprintf(stdout, "%s.DIR;1\r\n", strings.ToUpper(name))
		} else {
			wprintf(stdout, "%s;1\r\n", strings.ToUpper(name))
		}
	}
	wprintf(stdout, "\r\nTotal of %d files.\r\n", len(names))
	return 0
}

func (s *dclSession) cmdType(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	p := vmsToVFS(s.cwd, args[0])
	data, err := s.fsys.ReadFile(p)
	if err != nil {
		wprintf(stderr, "%%TYPE-W-SEARCHFAIL, error searching for %s\r\n-RMS-E-FNF, file not found\r\n", args[0])
		return 1
	}
	_, _ = stdout.Write(data) //nolint:errcheck // best-effort type
	return 0
}

func (s *dclSession) cmdCopy(args []string, stderr io.Writer) int {
	if len(args) < 2 {
		wprint(stderr, "%DCL-W-MISSING, missing file specification\r\n")
		return 1
	}
	src := vmsToVFS(s.cwd, args[0])
	dst := vmsToVFS(s.cwd, args[1])
	data, err := s.fsys.ReadFile(src)
	if err != nil {
		wprint(stderr, "%COPY-E-OPENIN, error opening input file\r\n")
		return 1
	}
	if err := s.fsys.WriteFile(dst, data, 0o644, false); err != nil {
		wprintf(stderr, "%%COPY-E-OPENOUT, %v\r\n", err)
		return 1
	}
	return 0
}

func (s *dclSession) cmdTCPIP(_ []string, stdout io.Writer) int {
	wprintf(stdout, "                                                           Packets\r\n"+
		"Interface   IP_Addr         Network mask          Receive          Send     MTU\r\n\r\n"+
		" LO0        127.0.0.1       255.0.0.0                 412           412   65535\r\n"+
		" WE0        %-15s 255.255.255.0          482190        312408    1500\r\n", s.env.Config.IPv4)
	return 0
}

func (s *dclSession) cmdFetch(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var rawURL, outFile string
	for i := 0; i < len(args); i++ {
		if (args[i] == "-o" || args[i] == "-O") && i+1 < len(args) {
			outFile = args[i+1]
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") && rawURL == "" {
			rawURL = args[i]
		}
	}
	if rawURL == "" || s.env.Fetcher == nil {
		wprint(stderr, "%TCPIP-E-CONNECT, network unreachable\r\n")
		return 1
	}
	resp, err := s.env.Fetcher.Get(ctx, rawURL, "curl/8.4.0 (OpenVMS)")
	if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
		wprintf(stderr, "%%TCPIP-E-CONNECT, %v\r\n", err)
		return 1
	}
	if resp == nil || resp.Code >= 400 {
		wprint(stderr, "%TCPIP-E-HTTP, remote server returned an error\r\n")
		return 1
	}
	if outFile != "" {
		dst := vmsToVFS(s.cwd, outFile)
		if err := s.fsys.WriteFile(dst, resp.Body, 0o644, false); err == nil {
			s.fsys.SetSourceURL(dst, rawURL)
		}
		return 0
	}
	_, _ = stdout.Write(resp.Body) //nolint:errcheck // best-effort fetch
	return 0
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
