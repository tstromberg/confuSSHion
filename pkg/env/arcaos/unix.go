package arcaos

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// unixTools are the RPM-packaged programs in %UNIXROOT%\usr\bin, each
// installed as name.exe.
var unixTools = []string{
	"bash", "sh", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "chmod", "chown", "ln",
	"find", "file", "head", "tail", "grep", "egrep", "fgrep", "wc", "sort", "uniq", "cut", "tr",
	"sed", "awk", "gawk", "date", "whoami", "logname", "groups", "id", "uname", "hostname", "ps",
	"echo", "printf", "true", "false", "sleep", "env", "printenv", "which", "basename", "dirname",
	"pwd", "tee", "du", "dd", "gzip", "gunzip", "tar", "base64", "md5sum", "sha1sum", "sha256sum",
	"sha512sum", "openssl", "ssh", "scp", "ssh-keygen", "xargs", "expr", "seq", "yes", "diff",
	"cmp", "kill", "less", "wget", "curl", "df", "nproc", "uptime", "who", "stat", "rpm", "yum", "nohup",
	"setsid", "nice", "timeout", "test", "clear", "tty", "stty", "users", "hostid", "nl", "rev", "tac",
	"strings", "readlink", "realpath", "mktemp", "sync", "renice", "more", "man", "getent",
}

// nativePrograms are the OS/2 programs bash can run besides the RPM tools.
var nativePrograms = []string{
	"/OS2/CMD.EXE", "/OS2/SYSLEVEL.EXE", "/OS2/PSTAT.EXE", "/OS2/CHKDSK.COM",
	"/MPTN/BIN/IFCONFIG.EXE", "/MPTN/BIN/NETSTAT.EXE", "/MPTN/BIN/ROUTE.EXE", "/MPTN/BIN/ARP.EXE",
	"/MPTN/BIN/PING.EXE", "/TCPIP/BIN/HOST.EXE", "/TCPIP/BIN/NSLOOKUP.EXE", "/TCPIP/BIN/FTP.EXE",
	"/TCPIP/BIN/TELNET.EXE",
}

// Commands implements env.Persona: the RPM tools bash runs, by path.
func (e *Env) Commands() map[string]shell.Command {
	portable := solaris11.PortableCommands()
	solaris11.ApplyGNUCoreutils(portable)
	portable["cat"] = solaris11.CmdGNUCat
	cmds := make(map[string]shell.Command, len(unixTools)+2)
	for _, name := range unixTools {
		if fn := portable[name]; fn != nil {
			cmds["/usr/bin/"+name+".exe"] = fn
		}
	}
	reg := func(fn shell.Command, names ...string) {
		for _, name := range names {
			cmds["/usr/bin/"+name+".exe"] = fn
		}
	}
	reg(portable["awk"], "gawk")
	reg(shell.Bash, "bash", "sh")
	reg(debianriscv.CmdLs, "ls")
	reg(debianriscv.CmdGNUTar, "tar")
	reg(e.cmdUname, "uname")
	reg(e.cmdHostname, "hostname")
	reg(e.cmdPs, "ps")
	reg(cmdID, "id")
	reg(e.cmdOutbound, "ssh", "scp")
	xfer := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound,
		// RPM wget and curl versions are unverified for 5.1.2.
		WgetUA: "Wget/1.21.4", CurlUA: "curl/8.4.0",
		LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(solaris11.NewWgetCommand(xfer), "wget")
	reg(solaris11.NewCurlCommand(xfer), "curl")
	cmds["/usr/sbin/sshd.exe"] = solaris11.NewSshdCommand(DefaultSSHBanner)
	reg(debianriscv.CmdStat, "stat")
	reg(cmdDf, "df")
	reg(cmdNproc, "nproc")
	reg(e.cmdUptime, "uptime")
	reg(cmdWho, "who")
	reg(cmdRPM, "rpm")
	reg(e.cmdYum, "yum")
	for _, p := range nativePrograms {
		cmds[p] = e.cmdNative
	}

	return cmds
}

// cmdUname is GNU coreutils uname over kLIBC, which reports release "1" and
// version "2.45" on OS/2 Warp 4.5 / ArcaOS.
func (e *Env) cmdUname(_ context.Context, p *shell.Proc) int {
	fields := []string{"OS/2", e.Config.Hostname, "1", "2.45", "i386", "OS/2"}
	var want []int
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-a", "--all":
			want = []int{0, 1, 2, 3, 4, 5}
		case "-s", "--kernel-name":
			want = append(want, 0)
		case "-n", "--nodename":
			want = append(want, 1)
		case "-r", "--kernel-release":
			want = append(want, 2)
		case "-v", "--kernel-version":
			want = append(want, 3)
		case "-m", "--machine", "-p", "--processor", "-i", "--hardware-platform":
			want = append(want, 4)
		case "-o", "--operating-system":
			want = append(want, 5)
		default:
			if strings.HasPrefix(arg, "-") && len(arg) > 2 && !strings.HasPrefix(arg, "--") {
				for _, c := range arg[1:] {
					if c == 'a' {
						want = append(want, 0, 1, 2, 3, 4, 5)
						continue
					}
					if i := strings.IndexRune("snrvmo", c); i >= 0 {
						want = append(want, i)
						continue
					}
					p.Errorf("uname: invalid option -- '%c'\nTry 'uname --help' for more information.", c)
					return 1
				}
				continue
			}
			p.Errorf("uname: extra operand '%s'\nTry 'uname --help' for more information.", arg)
			return 1
		}
	}
	if len(want) == 0 {
		want = []int{0}
	}
	var out []string
	for i := range fields {
		if slices.Contains(want, i) {
			out = append(out, fields[i])
		}
	}
	p.Printf("%s\n", strings.Join(out, " "))
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		info, _ := shell.ResolveIDFromFS(p.Sh.FS, name)
		return info
	})
}

// cmdOutbound records an outbound ssh or scp and fails as a firewalled
// network does.
func (e *Env) cmdOutbound(_ context.Context, p *shell.Proc) int {
	name := strings.TrimSuffix(path.Base(p.Args[0]), ".exe")
	if e.OnOutbound != nil {
		e.OnOutbound(name, p.Args[1:])
	}
	host := "host"
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			host = a[strings.LastIndexByte(a, '@')+1:]
			host, _, _ = strings.Cut(host, ":")
			break
		}
	}
	p.Errorf("%s: connect to host %s port 22: Connection timed out", name, host)
	return 255
}

// unknownProgram runs a program bash has no implementation for: an OS/2
// executable starts and is listed among the processes; anything else, such
// as a Linux ELF binary, cannot run.
func (e *Env) unknownProgram(_ context.Context, p *shell.Proc) int {
	data, err := p.Sh.FS.ReadFile(p.Path)
	if err != nil {
		p.ShellErrorf("%s: No such file or directory", p.Args[0])
		return 127
	}
	if msg := e.CheckELF(data, p.Args[0]); msg != "" {
		p.ShellErrorf("%s", msg)
		return 126
	}
	shell.RegisterProc(p.Sh.FS, shell.VirtualProc{Cmd: toOS2(p.Path), Args: strings.Join(p.Args, " "), PPID: sessionPID})
	return 0
}

// os2Proc is a process in the system's process table.
type os2Proc struct {
	name    string // the program as PSTAT shows it
	user    string
	pid     int
	ppid    int
	session int
	threads int
}

// sessionPID is the CMD.EXE (or bash) the remote session runs in.
const sessionPID = 0x2b

// procs returns the process table: the system's resident processes, the
// remote session's, and those it started.
func procs(fsys *vfs.FS) []os2Proc {
	user := fsys.User
	if user == "" {
		user = "root"
	}
	ps := []os2Proc{
		{"SYSINIT", "root", 0x01, 0x00, 0x00, 1},
		{`C:\OS2\SYSTEM\HARDERR.EXE`, "root", 0x02, 0x01, 0x00, 1},
		{`C:\OS2\PMSHELL.EXE`, "root", 0x03, 0x01, 0x01, 4},
		{`C:\IBMCOM\PROTOCOL\NETBIND.EXE`, "root", 0x04, 0x01, 0x00, 1},
		{`C:\MPTN\BIN\CNTRL.EXE`, "root", 0x05, 0x01, 0x00, 3},
		{`C:\IBMCOM\LANMSGEX.EXE`, "root", 0x06, 0x01, 0x00, 1},
		{`C:\OS2\SYSTEM\LOGDAEM.EXE`, "root", 0x07, 0x01, 0x00, 2},
		{`C:\OS2\SYSTEM\ACPIDAEM.EXE`, "root", 0x08, 0x01, 0x00, 2},
		{`C:\usr\sbin\sshd.exe`, "root", 0x09, 0x03, 0x02, 2},
		{`C:\TCPIP\BIN\SYSLOGD.EXE`, "root", 0x0a, 0x03, 0x00, 1},
		{`C:\TCPIP\BIN\INETD.EXE`, "root", 0x0b, 0x03, 0x00, 2},
		{`C:\OS2\PMSHELL.EXE`, "root", 0x0c, 0x03, 0x01, 23},
		{`C:\PROGRAMS\HOSTLINK\HOSTLINK.EXE`, "posadmin", 0x0d, 0x03, 0x00, 6},
		{`C:\TCPIP\BIN\TELNETD.EXE`, "root", 0x0e, 0x0b, 0x00, 2},
	}
	server := os2Proc{`C:\usr\sbin\sshd.exe`, "root", sessionPID - 1, 0x09, 0x03, 2}
	if service, _ := fsys.Meta(env.MetaService); service == "telnet" {
		server.name, server.ppid = `C:\TCPIP\BIN\TELNETD.EXE`, 0x0b
	}
	login := os2Proc{`C:\OS2\CMD.EXE`, user, sessionPID, server.pid, 0x03, 1}
	if usesBash(fsys) {
		login.name = `C:\usr\bin\bash.exe`
	}
	ps = append(ps, server, login)
	for _, vp := range shell.ListProcs(fsys) {
		ps = append(ps, os2Proc{name: vp.Cmd, user: vp.User, pid: vp.PID, ppid: vp.PPID, session: 0x03, threads: 1})
	}
	return ps
}

// cmdPs is the RPM procps ps over kLIBC; its column layout is unverified.
func (e *Env) cmdPs(_ context.Context, p *shell.Proc) int {
	allProcs, allUsers, noTTY, full := false, false, false, false
	for _, a := range p.Args[1:] {
		clean := strings.TrimPrefix(a, "-")
		allProcs = allProcs || strings.ContainsAny(clean, "eA")
		allUsers = allUsers || strings.Contains(clean, "a")
		noTTY = noTTY || strings.Contains(clean, "x")
		full = full || strings.ContainsAny(clean, "efA")
	}
	all := procs(p.Sh.FS)
	curUser := p.Sh.FS.User
	hasScope := allUsers || noTTY
	if !full && !allProcs && !(allUsers && noTTY) {
		p.Printf("  PID TTY          TIME CMD\n")
		for _, pr := range all {
			tty := "?"
			if pr.session == 0x03 {
				tty = "pts/0"
			}
			var keep bool
			if hasScope {
				userOK := allUsers || pr.user == curUser
				ttyOK := noTTY || tty != "?"
				keep = userOK && ttyOK
			} else {
				keep = pr.pid == sessionPID || pr.ppid == sessionPID
			}
			if keep {
				name := procBase(pr.name)
				if noTTY || allUsers {
					name = pr.name
				}
				p.Printf("%5d %-8s 00:00:00 %s\n", pr.pid, tty, name)
			}
		}
		p.Printf("%5d pts/0    00:00:00 ps\n", p.PID)
		return 0
	}
	p.Printf("UID        PID  PPID  C STIME TTY          TIME CMD\n")
	stime := e.BootTime.Format("Jan02")
	for _, pr := range all {
		tty := "?"
		if pr.session == 0x03 {
			tty = "pts/0"
		}
		p.Printf("%-8s %5d %5d  0 %s %-8s 00:00:%02d %s\n", pr.user, pr.pid, pr.ppid, stime, tty, pr.threads, pr.name)
	}
	p.Printf("%-8s %5d %5d  0 %s pts/0    00:00:00 ps %s\n", p.Sh.FS.User, p.PID, sessionPID,
		time.Now().UTC().Format("15:04"), strings.Join(p.Args[1:], " "))
	return 0
}

// procBase returns a process's program name without directory or extension.
func procBase(name string) string {
	name = name[strings.LastIndexAny(name, `\/`)+1:]
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		name = name[:i]
	}
	return strings.ToLower(name)
}

// unixVars returns the environment bash starts with.
func (e *Env) unixVars(user, home string) map[string]string {
	ps1 := `\s-\v\$ `
	return map[string]string{
		"HOME": home, "USER": user, "LOGNAME": user, "HOSTNAME": e.Config.Hostname,
		"PATH": "/usr/local/bin:/usr/bin:/usr/sbin:/mptn/bin:/tcpip/bin:/os2", "SHELL": "/usr/bin/bash", "TERM": "ansi",
		"UNIXROOT": "C:", "TMPDIR": "/var/temp", "PS1": ps1, "OSTYPE": "os2", "MACHTYPE": "i386-pc-os2",
	}
}

// fmtProcID renders a process ID as PSTAT does, in four hex digits.
func fmtProcID(pid int) string {
	return fmt.Sprintf("%04X", pid&0xffff)
}
