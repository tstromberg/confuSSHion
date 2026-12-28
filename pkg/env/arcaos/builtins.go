package arcaos

import (
	"context"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// resolve maps an OS/2 path argument to the filesystem, writing CMD.EXE's
// error for a bad drive.
func (s *session) resolve(arg string, stderr io.Writer) (string, bool) {
	p, ok := fromOS2(s.fsys, s.cwd, arg)
	if !ok {
		wprint(stderr, badDrive+"\r\n")
	}
	return p, ok
}

// operands returns args without /switches.
func operands(args []string) []string {
	return slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "/") })
}

func (s *session) cmdCD(args []string, stdout, stderr io.Writer) int {
	ops := operands(args)
	if len(ops) == 0 {
		wprint(stdout, toOS2(s.cwd)+"\r\n")
		return 0
	}
	p, ok := s.resolve(strings.Join(ops, " "), stderr)
	if !ok {
		return 1
	}
	if st, err := s.fsys.Stat(p); err != nil || !st.Mode.IsDir() {
		wprint(stderr, msgNoPath+"\r\n")
		return 1
	}
	s.cwd = p
	return 0
}

// dirEntry is a line of a directory listing.
type dirEntry struct {
	name string
	node vfs.Node
}

// cmdDirTree lists dir and, for DIR /S, every directory beneath it.
func (s *session) cmdDirTree(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if !slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "/s") }) {
		return s.cmdDir(args, stdout, stderr)
	}
	root := s.cwd
	var others []string
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "/"):
			if !strings.EqualFold(a, "/s") {
				others = append(others, a)
			}
		default:
			p, ok := s.resolve(a, stderr)
			if !ok {
				return 1
			}
			root = p
		}
	}
	queue := []string{root}
	for len(queue) > 0 && ctx.Err() == nil {
		d := queue[0]
		queue = queue[1:]
		s.cmdDir(append([]string{toOS2(d), "/s"}, others...), stdout, io.Discard)
		entries, _ := s.listDir(d, "")
		for i := range entries {
			if n := entries[i].name; n != "." && n != ".." && entries[i].node.Mode.IsDir() {
				queue = append(queue, path.Join(d, n))
			}
		}
	}
	return 0
}

// cmdDir lists a directory in the OS/2 format, which adds a column for the
// size of each file's extended attributes. The column widths are
// reconstructed from Warp 4 listings (unverified for ArcaOS).
func (s *session) cmdDir(args []string, stdout, stderr io.Writer) int {
	bare := slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "/b") })
	dir, pattern := s.cwd, ""
	if ops := operands(args); len(ops) > 0 {
		p, ok := s.resolve(ops[0], stderr)
		if !ok {
			return 1
		}
		if st, err := s.fsys.Stat(p); err == nil && st.Mode.IsDir() {
			dir = p
		} else {
			dir, pattern = path.Dir(p), path.Base(p)
		}
	}
	entries, ok := s.listDir(dir, pattern)
	if !bare {
		wprint(stdout, volumeHeader+" Directory of "+toOS2(dir)+"\r\n\r\n")
	}
	if !ok || len(entries) == 0 {
		wprint(stderr, msgNotFound+"\r\n")
		return 1
	}
	var used int64
	for i := range entries {
		ent := &entries[i]
		if bare {
			if ent.name != "." && ent.name != ".." {
				name := ent.name
				if slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "/s") }) {
					name = toOS2(path.Join(dir, name))
				}
				wprint(stdout, name+"\r\n")
			}
			continue
		}
		size := "<DIR>"
		if !ent.node.Mode.IsDir() {
			size = strconv.FormatInt(ent.node.Size, 10)
			used += ent.node.Size
		}
		t := ent.node.MTime.UTC()
		hour, ampm := t.Hour()%12, "a"
		if hour == 0 {
			hour = 12
		}
		if t.Hour() >= 12 {
			ampm = "p"
		}
		wprintf(stdout, "%2d-%02d-%02d  %2d:%02d%s %10s %10d  %s\r\n",
			t.Month(), t.Day(), t.Year()%100, hour, t.Minute(), ampm, size, 0, ent.name)
	}
	if !bare {
		wprintf(stdout, "%8d file(s)%11d bytes used\r\n%26d K bytes free\r\n", len(entries), used, freeKB)
	}
	return 0
}

// listDir returns dir's entries matching pattern (all, if empty), sorted as
// JFS returns them, with . and .. for a subdirectory listed whole.
func (s *session) listDir(dir, pattern string) ([]dirEntry, bool) {
	names, err := s.fsys.ReadDir(dir)
	if err != nil {
		return nil, false
	}
	var out []dirEntry
	if pattern == "" && dir != "/" {
		if st, err := s.fsys.Stat(dir); err == nil {
			out = append(out, dirEntry{".", st}, dirEntry{"..", st})
		}
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToUpper(a), strings.ToUpper(b)) })
	for _, name := range names {
		if pattern != "" && !wildMatch(pattern, name) {
			continue
		}
		if st, err := s.fsys.Lstat(path.Join(dir, name)); err == nil {
			out = append(out, dirEntry{name, st})
		}
	}
	return out, true
}

// wildMatch matches name against an OS/2 wildcard pattern, ignoring case.
// As in OS/2, *.* matches every name, with or without an extension.
func wildMatch(pattern, name string) bool {
	if pattern == "*.*" {
		return true
	}
	ok, err := path.Match(strings.ToUpper(pattern), strings.ToUpper(name))
	return err == nil && ok
}

// matches returns the files an argument, which may hold wildcards, names.
func (s *session) matches(arg string, stderr io.Writer) ([]string, bool) {
	p, ok := s.resolve(arg, stderr)
	if !ok {
		return nil, false
	}
	if !strings.ContainsAny(path.Base(p), "*?") {
		if _, err := s.fsys.Lstat(p); err != nil {
			return nil, true
		}
		return []string{p}, true
	}
	entries, _ := s.listDir(path.Dir(p), path.Base(p))
	var out []string
	for i := range entries {
		if !entries[i].node.Mode.IsDir() {
			out = append(out, path.Join(path.Dir(p), entries[i].name))
		}
	}
	return out, true
}

func (s *session) cmdType(args []string, stdout, stderr io.Writer) int {
	code := 0
	for _, arg := range operands(args) {
		files, ok := s.matches(arg, stderr)
		if !ok {
			code = 1
			continue
		}
		if len(files) == 0 {
			wprint(stderr, msgNotFound+"\r\n")
			code = 1
		}
		for _, p := range files {
			data, err := s.fsys.ReadFile(p)
			if err != nil {
				wprint(stderr, msgDenied+"\r\n")
				code = 1
				continue
			}
			_, _ = stdout.Write(data) //nolint:errcheck // best-effort terminal output
		}
	}
	return code
}

// cmdSet lists the environment, or sets NAME=value (an empty value removes
// the variable).
func (s *session) cmdSet(arg string, stdout, stderr io.Writer) int {
	if arg == "" {
		for _, name := range s.order {
			wprintf(stdout, "%s=%s\r\n", name, s.vars[name])
		}
		return 0
	}
	name, val, ok := strings.Cut(arg, "=")
	if !ok || strings.TrimSpace(name) == "" {
		wprint(stderr, msgBadSyntax+"\r\n")
		return 1
	}
	s.setVar(strings.TrimSpace(name), val)
	return 0
}

// cmdEcho prints text. ECHO alone reports the echo state; ECHO. prints its
// text, even none.
func cmdEcho(dot bool, text string, stdout io.Writer) int {
	switch {
	case dot:
	case text == "":
		text = "ECHO is on."
	case strings.EqualFold(text, "on"), strings.EqualFold(text, "off"):
		return 0
	default:
	}
	wprint(stdout, text+"\r\n")
	return 0
}

func (s *session) cmdMkdir(args []string, stderr io.Writer) int {
	ops := operands(args)
	if len(ops) == 0 {
		wprint(stderr, msgBadSyntax+"\r\n")
		return 1
	}
	for _, arg := range ops {
		p, ok := s.resolve(arg, stderr)
		if !ok {
			return 1
		}
		if st, err := s.fsys.Stat(path.Dir(p)); err != nil || !st.Mode.IsDir() {
			wprint(stderr, msgNoPath+"\r\n")
			return 1
		}
		if err := s.fsys.Mkdir(p, 0o755); err != nil {
			wprint(stderr, msgDenied+"\r\n")
			return 1
		}
	}
	return 0
}

func (s *session) cmdRmdir(args []string, stderr io.Writer) int {
	ops := operands(args)
	if len(ops) == 0 {
		wprint(stderr, msgBadSyntax+"\r\n")
		return 1
	}
	for _, arg := range ops {
		p, ok := s.resolve(arg, stderr)
		if !ok {
			return 1
		}
		st, err := s.fsys.Stat(p)
		if err != nil || !st.Mode.IsDir() {
			wprint(stderr, msgNoPath+"\r\n")
			return 1
		}
		if names, err := s.fsys.ReadDir(p); err != nil || len(names) > 0 || p == s.cwd || p == "/" {
			wprint(stderr, msgNotEmpty+"\r\n")
			return 1
		}
		if err := s.fsys.Remove(p); err != nil {
			wprint(stderr, msgDenied+"\r\n")
			return 1
		}
	}
	return 0
}

func (s *session) cmdDel(args []string, stderr io.Writer) int {
	ops := operands(args)
	if len(ops) == 0 {
		wprint(stderr, msgBadSyntax+"\r\n")
		return 1
	}
	for _, arg := range ops {
		files, ok := s.matches(arg, stderr)
		if !ok {
			return 1
		}
		if len(files) == 0 {
			wprint(stderr, msgNotFound+"\r\n")
			return 1
		}
		for _, p := range files {
			if st, err := s.fsys.Lstat(p); err != nil || st.Mode.IsDir() || s.fsys.Remove(p) != nil {
				wprint(stderr, msgDenied+"\r\n")
				return 1
			}
		}
	}
	return 0
}

// target returns where a copy or move of src to the argument dst lands.
func (s *session) target(src, dst string, stderr io.Writer) (string, bool) {
	p, ok := s.resolve(dst, stderr)
	if !ok {
		return "", false
	}
	if st, err := s.fsys.Stat(p); err == nil && st.Mode.IsDir() {
		p = path.Join(p, path.Base(src))
	}
	return p, true
}

func (s *session) cmdCopy(args []string, stdout, stderr io.Writer) int {
	ops := operands(args)
	if len(ops) == 0 {
		wprint(stderr, msgBadSyntax+"\r\n")
		return 1
	}
	dst := toOS2(s.cwd)
	if len(ops) > 1 {
		dst = ops[len(ops)-1]
	}
	files, ok := s.matches(ops[0], stderr)
	if !ok {
		return 1
	}
	copied := 0
	for _, src := range files {
		to, ok := s.target(src, dst, stderr)
		if !ok {
			break
		}
		if to == src {
			wprint(stderr, "SYS0032: The file cannot be copied onto itself.\r\n")
			continue
		}
		data, err := s.fsys.ReadFile(src)
		if err == nil {
			err = s.fsys.WriteFile(to, data, 0o644, false)
		}
		if err != nil {
			wprint(stderr, msgDenied+"\r\n")
			continue
		}
		copied++
	}
	if len(files) == 0 {
		wprint(stderr, msgNotFound+"\r\n")
	}
	wprintf(stdout, "%9d file(s) copied.\r\n", copied)
	if copied == 0 {
		return 1
	}
	return 0
}

func (s *session) cmdRename(args []string, stderr io.Writer) int {
	ops := operands(args)
	if len(ops) != 2 || strings.ContainsAny(ops[1], `\/:`) {
		wprint(stderr, msgBadSyntax+"\r\n")
		return 1
	}
	src, ok := s.resolve(ops[0], stderr)
	if !ok {
		return 1
	}
	if _, err := s.fsys.Lstat(src); err != nil {
		wprint(stderr, msgNotFound+"\r\n")
		return 1
	}
	if err := s.fsys.Rename(src, path.Join(path.Dir(src), ops[1])); err != nil {
		wprint(stderr, msgDenied+"\r\n")
		return 1
	}
	return 0
}

// cmdMove moves files, naming each as it goes; the "=>" form follows OS/2
// MOVE.EXE (unverified for ArcaOS).
func (s *session) cmdMove(args []string, stdout, stderr io.Writer) int {
	ops := operands(args)
	if len(ops) != 2 {
		wprint(stderr, msgBadSyntax+"\r\n")
		return 1
	}
	files, ok := s.matches(ops[0], stderr)
	if !ok {
		return 1
	}
	if len(files) == 0 {
		wprint(stderr, msgNotFound+"\r\n")
		return 1
	}
	for _, src := range files {
		to, ok := s.target(src, ops[1], stderr)
		if !ok {
			return 1
		}
		if err := s.fsys.Rename(src, to); err != nil {
			wprint(stderr, msgDenied+"\r\n")
			return 1
		}
		wprintf(stdout, "%s => %s\r\n", toOS2(src), toOS2(to))
	}
	return 0
}

// cmdStart runs a program in a new session, which the remote user does not
// see.
func (s *session) cmdStart(ctx context.Context, args []string, stderr io.Writer) int {
	ops := operands(args)
	if len(ops) > 0 && strings.HasPrefix(ops[0], `"`) {
		ops = ops[1:] // the session title
	}
	if len(ops) == 0 {
		return 0
	}
	if _, ok := s.lookPath(ops[0]); !ok {
		wprintf(stderr, msgNotCommand+"\r\n", ops[0])
		return 1041
	}
	s.background(ctx, ops)
	return 0
}

// cmdDetach runs a program detached and reports its process ID.
func (s *session) cmdDetach(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stderr, msgBadSyntax+"\r\n")
		return 1
	}
	if _, ok := s.lookPath(args[0]); !ok {
		wprintf(stderr, msgNotCommand+"\r\n", args[0])
		return 1041
	}
	wprintf(stdout, "The Process Identification Number is %d.\r\n", s.background(ctx, args))
	return 0
}

// background runs a program with no terminal, so that what it does (a
// download, say) still happens, and lists it among the processes.
func (s *session) background(ctx context.Context, args []string) int {
	p, _ := s.lookPath(args[0])
	if data, err := s.fsys.ReadFile(p); err == nil && isOS2Exe(data) && !strings.HasPrefix(p, "/usr/") {
		if _, native := s.native(ctx, p, nil, nil, nil, nil); !native {
			vp := shell.RegisterProc(s.fsys, shell.VirtualProc{Cmd: toOS2(p), Args: strings.Join(args, " "), PPID: sessionPID})
			return vp.PID
		}
	}
	s.external(ctx, args, strings.Join(args, " "), strings.NewReader(""), io.Discard, io.Discard)
	vp := shell.RegisterProc(s.fsys, shell.VirtualProc{Cmd: toOS2(p), Args: strings.Join(args, " "), PPID: sessionPID})
	return vp.PID
}

// native runs the OS/2 programs this package implements, reporting false
// for any other. With nil args it only reports whether p is one.
func (s *session) native(ctx context.Context, p string, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, bool) {
	var run func() int
	switch p {
	case "/OS2/CMD.EXE":
		run = func() int { return s.cmdCmd(ctx, args, stdin, stdout, stderr) }
	case "/OS2/SYSLEVEL.EXE":
		run = func() int { return cmdSyslevel(stdout) }
	case "/OS2/PSTAT.EXE":
		run = func() int { return s.cmdPstat(stdout) }
	case "/OS2/FIND.EXE":
		run = func() int { return s.cmdFind(args, stdin, stdout, stderr) }
	case "/OS2/MORE.COM":
		run = func() int { return s.cmdFilter(false, args, stdin, stdout, stderr) }
	case "/OS2/SORT.EXE":
		run = func() int { return s.cmdFilter(true, args, stdin, stdout, stderr) }
	case "/OS2/ATTRIB.EXE":
		run = func() int { return s.cmdAttrib(args, stdout, stderr) }
	case "/OS2/CHKDSK.COM":
		run = func() int { return cmdChkdsk(stdout) }
	case "/OS2/XCOPY.EXE":
		run = func() int { return s.cmdCopy(args[1:], stdout, stderr) }
	case "/MPTN/BIN/IFCONFIG.EXE":
		run = func() int { return s.cmdIfconfig(args, stdout, stderr) }
	case "/MPTN/BIN/NETSTAT.EXE":
		run = func() int { return s.cmdNetstat(args, stdout) }
	case "/MPTN/BIN/ROUTE.EXE":
		run = func() int { return cmdRoute(args, stdout, stderr) }
	case "/MPTN/BIN/ARP.EXE":
		run = func() int { return s.cmdArp(args, stdout, stderr) }
	case "/MPTN/BIN/PING.EXE":
		run = func() int { return s.cmdPing(ctx, args, stdin, stdout, stderr) }
	case "/MPTN/BIN/HOSTNAME.EXE":
		run = func() int { wprint(stdout, s.env.Config.Hostname+"\r\n"); return 0 }
	case "/TCPIP/BIN/HOST.EXE", "/TCPIP/BIN/NSLOOKUP.EXE":
		run = func() int { return s.cmdLookup(strings.EqualFold(path.Base(p), "HOST.EXE"), args, stdout, stderr) }
	case "/TCPIP/BIN/FTP.EXE", "/TCPIP/BIN/TELNET.EXE":
		run = func() int {
			return s.cmdClient(ctx, strings.ToLower(strings.TrimSuffix(path.Base(p), ".EXE")), args, stderr)
		}
	default:
		return 0, false
	}
	if args == nil {
		return 0, true
	}
	return run(), true
}

// cmdCmd is a nested CMD.EXE: /C runs a command and returns, /K runs it
// and stays, which over a remote session amounts to the same.
func (s *session) cmdCmd(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	for i, a := range args[1:] {
		if strings.EqualFold(a, "/c") || strings.EqualFold(a, "/k") {
			return s.execLine(ctx, strings.Join(args[i+2:], " "), stdin, stdout, stderr)
		}
	}
	return 0
}

// syslevels are the components SYSLEVEL lists. The OS/2 and LVM entries
// follow the OS2World "ArcaOS 5.0.6 Syslevel" page; the MPTS level is from
// Arca Noae's change history ("Updated MPTS syslevel to WR_8709"). Whether
// 5.1.2 raised the CSD levels, and the MPTS component ID, are unverified.
var syslevels = []struct{ file, name, version, id, kind, current, prior string }{
	{`C:\OS2\INSTALL\SYSLEVEL.OS2`, "OS/2 Warp 4 Base Operating System", "4.52", "5639A6100", "0C", "XR0C008", "XR04503"},
	{`C:\OS2\INSTALL\SYSLEVEL.LVM`, "Logical Volume Manager", "4.52", "5639A6150", "0C", "XR0C008", "XR04503"},
	{`C:\MPTN\BIN\SYSLEVEL.MPT`, "Multi-Protocol Transport Services", "6.01", "5639A5800", "", "WR_8709", "WR_8708"},
}

func cmdSyslevel(stdout io.Writer) int {
	for _, l := range syslevels {
		wprintf(stdout, "%s\r\n     %s\r\n     Version %s     Component ID %s\r\n", l.file, l.name, l.version, l.id)
		if l.kind != "" {
			wprintf(stdout, "     Type %s\r\n", l.kind)
		}
		wprintf(stdout, "     Current CSD level: %s\r\n     Prior   CSD level: %s\r\n\r\n", l.current, l.prior)
	}
	return 0
}

// cmdPstat shows the process and thread table. PSTAT's exact column layout
// is reconstructed (unverified).
func (s *session) cmdPstat(stdout io.Writer) int {
	wprint(stdout, "\r\n Process and Thread Information\r\n\r\n"+
		"                                                     Parent\r\n"+
		"  Process   Process                         Session  Process  Thread\r\n"+
		"    ID      Name                               ID      ID       ID   Priority  Block ID   State\r\n\r\n")
	for _, pr := range procs(s.fsys) {
		for tid := 1; tid <= pr.threads; tid++ {
			name, sid, ppid := pr.name, fmt.Sprintf("%02X", pr.session), fmtProcID(pr.ppid)
			pid := fmtProcID(pr.pid)
			if tid > 1 {
				name, sid, ppid, pid = "", "", "", ""
			}
			state, prio := "Block", "0200"
			if pr.pid == sessionPID {
				state, prio = "Ready", "0300"
			}
			wprintf(stdout, "  %-4s    %-34s %-2s     %-4s     %02X    %s    %08X   %s\r\n",
				pid, name, sid, ppid, tid, prio, 0xFFFE0000|pr.pid<<8|tid, state)
		}
	}
	return 0
}

// lanMAC is the adapter's MAC address, a QEMU-assigned one.
const lanMAC = "52:54:00:3a:7c:19"

// cmdIfconfig shows the interfaces in the BSD form of IBM TCP/IP 4.x
// (unverified for ArcaOS).
func (s *session) cmdIfconfig(args []string, stdout, stderr io.Writer) int {
	lan := fmt.Sprintf("lan0: flags=8863<UP,BROADCAST,NOTRAILERS,RUNNING,SIMPLEX,MULTICAST>\r\n"+
		"      inet %s netmask 0xffffff00 broadcast %s\r\n      ether %s\r\n",
		s.env.Config.IPv4, subnetHost(s.env.Config.IPv4, 255), lanMAC)
	lo := "lo: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST>\r\n      inet 127.0.0.1 netmask 0xff000000\r\n"
	if len(args) < 2 {
		wprint(stderr, "usage: ifconfig interface\r\n"+
			"       [ af [ address [ dest_addr ] ] [ up ] [ down ] [ netmask mask ] ]\r\n"+
			"       [ metric n ]\r\n       [ mtu n ]\r\n       [ trailers | -trailers ]\r\n"+
			"       [ arp | -arp ]\r\n")
		return 1
	}
	switch strings.ToLower(args[1]) {
	case "-a":
		wprint(stdout, lan+lo)
	case "lan0":
		if len(args) > 2 {
			wprint(stderr, "ifconfig: ioctl (SIOCSIFADDR): permission denied\r\n")
			return 1
		}
		wprint(stdout, lan)
	case "lo":
		wprint(stdout, lo)
	default:
		wprintf(stderr, "ifconfig: ioctl (SIOCGIFFLAGS): no such interface %s\r\n", args[1])
		return 1
	}
	return 0
}

// cmdNetstat shows sockets (the default and -s), routes (-r) or interface
// addresses (-a). The table layouts are reconstructed (unverified).
func (s *session) cmdNetstat(args []string, stdout io.Writer) int {
	ip, gw := s.env.Config.IPv4, s.env.Config.Gateway
	mode := "-s"
	if len(args) > 1 {
		mode = strings.ToLower(args[1])
	}
	switch mode {
	case "-r":
		wprintf(stdout, "\r\nRouting tables\r\n"+
			"destination        router             refcnt  use     flags  snmp    intrf\r\n"+
			"                                                             metric\r\n"+
			"default            %-18s      1   22140  U G       -1    lan0\r\n"+
			"%-18s %-18s      2   90133  U         -1    lan0\r\n"+
			"127.0.0.0          127.0.0.1               1      14  U         -1    lo\r\n",
			gw, subnetHost(ip, 0), ip)
	case "-a":
		wprintf(stdout, "\r\naddr %s interface 0  mask 0xffffff00 broadcast %s\r\n"+
			"addr 127.0.0.1 interface 9  mask 0xff000000 broadcast 127.255.255.255\r\n",
			ip, subnetHost(ip, 255))
	default:
		s.sockets(stdout)
	}
	return 0
}

func cmdRoute(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		wprint(stderr, "usage: route [ -nqv ] cmd [[ -<qualifers> ] args ]\r\n")
		return 1
	}
	switch strings.ToLower(args[1]) {
	case "add", "delete":
		if len(args) < 4 {
			wprint(stderr, "usage: route [ -nqv ] cmd [[ -<qualifers> ] args ]\r\n")
			return 1
		}
		wprintf(stdout, "%s net %s: gateway %s\r\n", strings.ToLower(args[1]), args[2], args[3])
		return 0
	default:
		wprintf(stderr, "route: %s: unknown command\r\n", args[1])
		return 1
	}
}

func (s *session) cmdArp(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 || !strings.EqualFold(args[1], "-a") {
		wprint(stderr, "usage: arp hostname\r\n       arp -a [kernel] [kernel_memory]\r\n"+
			"       arp -d hostname\r\n       arp -s hostname ether_addr [temp] [pub]\r\n       arp -f filename\r\n")
		return 1
	}
	ip := s.env.Config.IPv4
	wprintf(stdout, "\r\n   IP address       LAN address        Interface\r\n"+
		"   %-15s  00:1b:21:aa:42:01  lan0\r\n   %-15s  00:14:5e:8c:21:7a  lan0\r\n"+
		"   %-15s  00:0d:56:0e:91:c4  lan0\r\n", s.env.Config.Gateway, subnetHost(ip, 5), subnetHost(ip, 31))
	return 0
}

// cmdPing pings as the BSD-derived TCP/IP 4.x ping does. The hosts this
// machine talks to answer; everything else is beyond the firewall.
func (s *session) cmdPing(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ip := s.env.Config.IPv4
	count, target := 4, ""
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "-c" && i+1 < len(args):
			if n, err := strconv.Atoi(args[i+1]); err == nil {
				count = min(max(n, 1), 20)
			}
			i++
		case !strings.HasPrefix(args[i], "-"):
			target = args[i]
		default:
		}
	}
	addr := s.hostsLookup(target)
	if addr == "" {
		addr = target
	}
	neighbours := []string{ip, "127.0.0.1"}
	for _, n := range []int{1, 2, 5, 31, 32} {
		neighbours = append(neighbours, subnetHost(ip, n))
	}
	if !slices.Contains(neighbours, addr) {
		sh := s.shell()
		ping := solaris11.NewPingCommand(ip, "bsd")
		return ping(ctx, &shell.Proc{
			Sh: sh, Env: sh.Vars, Stdin: stdin, Stdout: lfToCRLF{stdout}, Stderr: lfToCRLF{stderr},
			Path: "/MPTN/BIN/PING.EXE", Args: append([]string{"ping"}, args[1:]...), PID: sessionPID + 1,
		})
	}
	wprintf(stdout, "PING %s (%s): 56 data bytes\r\n", target, addr)
	for i := range count {
		wprintf(stdout, "64 bytes from %s: icmp_seq=%d. time=%d. ms\r\n", addr, i, i%2)
		if i+1 < count {
			env.SleepJitter(ctx, 900, 1000)
		}
	}
	wprintf(stdout, "\r\n----%s PING Statistics----\r\n%d packets transmitted, %d packets received, 0%% packet loss\r\n"+
		"round-trip (ms)  min/avg/max = 0/0/1\r\n", target, count, count)
	return 0
}

// cmdLookup resolves a name from %ETC%\HOSTS, as host and nslookup do when
// the name server has no answer; their exact output is unverified.
func (s *session) cmdLookup(isHost bool, args []string, stdout, stderr io.Writer) int {
	ops := operands(args[1:])
	tool := "nslookup"
	if isHost {
		tool = "host"
	}
	if len(ops) == 0 {
		wprintf(stderr, "usage: %s name\r\n", tool)
		return 1
	}
	if s.env.OnOutbound != nil {
		s.env.OnOutbound(tool, args[1:])
	}
	name, gw := ops[0], s.env.Config.Gateway
	addr := s.hostsLookup(name)
	if isHost {
		if addr == "" {
			wprintf(stderr, "host: %s: unknown host\r\n", name)
			return 1
		}
		wprintf(stdout, "%s = %s\r\n", name, addr)
		return 0
	}
	wprintf(stdout, "Server:  %s\r\nAddress:  %s\r\n\r\n", gw, gw)
	if addr == "" {
		wprintf(stderr, "*** %s can't find %s: Non-existent domain\r\n", gw, name)
		return 1
	}
	wprintf(stdout, "Name:    %s\r\nAddress:  %s\r\n\r\n", name, addr)
	return 0
}

// hostsLookup returns the address %ETC%\HOSTS gives name, if any.
func (s *session) hostsLookup(name string) string {
	data, err := s.fsys.ReadFile("/MPTN/ETC/HOSTS")
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) > 1 && !strings.HasPrefix(f[0], "#") &&
			slices.ContainsFunc(f[1:], func(n string) bool { return strings.EqualFold(n, name) }) {
			return f[0]
		}
	}
	return ""
}

// cmdClient records an outbound ftp or telnet and fails to connect, as a
// firewalled network does.
func (s *session) cmdClient(ctx context.Context, tool string, args []string, stderr io.Writer) int {
	if s.env.OnOutbound != nil {
		s.env.OnOutbound(tool, args[1:])
	}
	if len(operands(args[1:])) == 0 {
		return 0
	}
	env.SleepJitter(ctx, 1500, 3000)
	wprintf(stderr, "%s: connect: Connection timed out\r\n", tool)
	return 1
}

// lfToCRLF converts the LF line ends of shared Unix-style commands to the
// CR LF of OS/2 programs.
type lfToCRLF struct{ w io.Writer }

func (c lfToCRLF) Write(p []byte) (int, error) {
	if _, err := c.w.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(string(p), "\r\n", "\n"), "\n", "\r\n"))); err != nil {
		return 0, err
	}
	return len(p), nil
}
