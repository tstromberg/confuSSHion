package zos

import (
	"bytes"
	"context"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Commands returns the native z/OS UNIX commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 120)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = zosErrors(fn)
		}
	}
	portable := solaris11.PortableCommands()
	for _, name := range binCommands {
		if fn := portable[name]; fn != nil {
			reg(fn, "/bin/"+name)
		}
	}
	cmds["/bin/sh"] = shell.POSIXSh
	reg(debianriscv.CmdLs, "/bin/ls")
	reg(debianriscv.CmdGNUTar, "/bin/tar")
	reg(e.catCmd(portable["cat"]), "/bin/cat")
	reg(e.copyCmd("cp", portable["cp"]), "/bin/cp")
	reg(e.copyCmd("mv", portable["mv"]), "/bin/mv")
	reg(e.cmdUname, "/bin/uname")
	reg(e.cmdHostname, "/bin/hostname")
	reg(e.cmdID, "/bin/id")
	reg(cmdLogname, "/bin/logname")
	reg(cmdTTY, "/bin/tty")
	reg(e.cmdPs, "/bin/ps")
	reg(e.cmdDf, "/bin/df")
	reg(e.cmdNetstat, "/bin/netstat", "/bin/onetstat")
	reg(e.cmdPing, "/bin/ping", "/bin/oping")
	reg(unixcmd.Who(e.host()), "/bin/who")
	reg(cmdSu, "/bin/su")
	reg(cmdPasswd, "/bin/passwd")
	reg(cmdChtag, "/bin/chtag")
	reg(cmdIconv, "/bin/iconv")
	reg(e.cmdTSO, "/bin/tso")
	reg(e.cmdTSOCmd, "/bin/tsocmd")
	reg(e.cmdSubmit, "/bin/submit")
	reg(cmdSshd, "/usr/sbin/sshd")
	reg(cmdDaemonStub, "/usr/sbin/cron", "/usr/sbin/syslogd", "/usr/sbin/inetd")
	reg(e.cmdMount, "/usr/sbin/mount")
	reg(cmdUnmount, "/usr/sbin/unmount")
	reg(e.cmdZfsadm, "/usr/sbin/zfsadm")
	reg(e.cmdDls, "/usr/lpp/IBM/zoautil/bin/dls")
	reg(e.cmdDcat, "/usr/lpp/IBM/zoautil/bin/dcat")
	reg(e.cmdOpercmd, "/usr/lpp/IBM/zoautil/bin/opercmd")
	reg(cmdJls, "/usr/lpp/IBM/zoautil/bin/jls")
	reg(e.cmdJsub, "/usr/lpp/IBM/zoautil/bin/jsub")
	reg(webapp.JavaCommand(java17Version, javaJar), "/usr/lpp/java/J17.0_64/bin/java")
	reg(webapp.JavaCommand(java8Version, javaJar), "/usr/lpp/java/J8.0_64/bin/java")
	reg(cmdHttpd, "/usr/lpp/ihsa_zos/bin/httpd")
	reg(solaris11.NewCurlCommand(solaris11.TransferConfig{
		Sites: e.WebSites(), Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, CurlUA: "curl/8.7.1",
		LocalHosts: []string{strings.ToLower(e.Config.Hostname), e.fqdn(), e.Config.IPv4},
	}), "/usr/local/zopen/usr/local/bin/curl")
	reg(unixcmd.Outbound(e.OnOutbound), "/bin/ssh", "/bin/scp", "/bin/sftp")
	return cmds
}

// Messages of the z/OS C runtime library, which z/OS UNIX utilities append
// to their diagnostics in place of the strerror(3) text other systems use.
var edcMessages = strings.NewReplacer(
	": No such file or directory", ": EDC5129I No such file or directory.",
	": Permission denied", ": EDC5111I Permission denied.",
	": Is a directory", ": EDC5123I Is a directory.",
	": Not a directory", ": EDC5135I Not a directory.",
	": File exists", ": EDC5117I File exists.",
	": Directory not empty", ": EDC5136I Directory not empty.",
	": Operation not permitted", ": EDC5139I Operation not permitted.",
	": No space left on device", ": EDC5133I No space left on device.",
	": Read-only file system", ": EDC5141I Read-only file system.",
	": Invalid argument", ": EDC5121I Invalid argument.",
)

var (
	lsNotFound = regexp.MustCompile(`^ls: cannot access '?(.*?)'?: EDC5129I No such file or directory\.$`)
	mkdirFail  = regexp.MustCompile(`^mkdir: Failed to make directory "(.*)"; (.*)$`)
	rmFail     = regexp.MustCompile(`^rm: cannot remove '?(.*?)'?: (EDC.*)$`)
)

// zosErrors rewrites a command's diagnostics into z/OS wording.
func zosErrors(fn shell.Command) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		w := &edcWriter{out: p.Stderr}
		p.Stderr = w
		code := fn(ctx, p)
		w.flush()
		return code
	}
}

// edcWriter rewrites each complete line written to it.
type edcWriter struct {
	out io.Writer
	buf []byte
}

func (w *edcWriter) Write(b []byte) (int, error) {
	w.buf = append(w.buf, b...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		w.emit(string(w.buf[:i]))
		w.buf = w.buf[i+1:]
	}
	return len(b), nil
}

func (w *edcWriter) flush() {
	if len(w.buf) > 0 {
		w.emit(string(w.buf))
		w.buf = nil
	}
}

func (w *edcWriter) emit(line string) {
	if !strings.Contains(line, "EDC5") {
		line = edcMessages.Replace(line)
	}
	if m := lsNotFound.FindStringSubmatch(line); m != nil {
		line = `ls: FSUM6785 File or directory "` + m[1] + `" is not found`
	}
	if m := mkdirFail.FindStringSubmatch(line); m != nil {
		line = `mkdir: FSUM6404 directory "` + m[1] + `": ` + edcMessages.Replace(": " + m[2])[2:]
	}
	if m := rmFail.FindStringSubmatch(line); m != nil {
		line = `rm: FSUM9195 cannot unlink entry "` + m[1] + `": ` + m[2]
	}
	_, _ = io.WriteString(w.out, line+"\n") //nolint:errcheck // stderr writes ignore pipe errors
}

func (e *Env) cmdUname(_ context.Context, p *shell.Proc) int {
	var s, n, r, v, m, trueName bool
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			p.Errorf("Usage: uname [-aImnrsv]")
			return 1
		}
		for _, c := range arg[1:] {
			switch c {
			case 'a':
				s, n, r, v, m = true, true, true, true, true
			case 's':
				s = true
			case 'n':
				n = true
			case 'r':
				r = true
			case 'v':
				v = true
			case 'm':
				m = true
			case 'I':
				trueName = true
			default:
				p.Errorf("uname: Unknown option -%c\nUsage: uname [-aImnrsv]", c)
				return 1
			}
		}
	}
	if !n && !r && !v && !m {
		s = true
	}
	sysname, release, version := unameSysname, unameRelease, unameVersion
	if trueName {
		sysname, release, version = trueSysname, trueRelease, trueVersion
	}
	var out []string
	for _, f := range []struct {
		val string
		on  bool
	}{{sysname, s}, {e.Config.Hostname, n}, {release, r}, {version, v}, {machineType, m}} {
		if f.on {
			out = append(out, f.val)
		}
	}
	p.Printf("%s\n", strings.Join(out, " "))
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		switch a {
		case "-s":
			p.Printf("%s\n", strings.ToLower(e.Config.Hostname))
			return 0
		case "-f":
		default:
			p.Errorf("hostname: EDC5139I Operation not permitted.")
			return 1
		}
	}
	p.Printf("%s\n", e.fqdn())
	return 0
}

// cmdID is POSIX id(1) over RACF: user and group names are RACF IDs, and
// the supplementary groups are the user's connect groups.
func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	var opt byte
	name := p.Sh.FS.User
	nameOnly := false
	for _, a := range p.Args[1:] {
		switch {
		case a == "-n":
			nameOnly = true
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for _, c := range a[1:] {
				switch c {
				case 'u', 'g', 'G':
					opt = byte(c)
				case 'n':
					nameOnly = true
				case 'r':
				default:
					p.Errorf("id: Unknown option -%c\nUsage: id [user]\n       id -G [-n] [user]\n"+
						"       id -g [-nr] [user]\n       id -u [-nr] [user]", c)
					return 1
				}
			}
		default:
			name = a
		}
	}
	u := e.racfLookup(name)
	if name != p.Sh.FS.User {
		if _, known := e.LookupPersonaUser(name); !known {
			p.Errorf("id: %s: User not found.", strings.ToUpper(name))
			return 1
		}
	}
	groups := append([]string{u.group}, u.groups...)
	switch opt {
	case 'u':
		if nameOnly {
			p.Printf("%s\n", u.name)
		} else {
			p.Printf("%d\n", u.uid)
		}
	case 'g':
		if nameOnly {
			p.Printf("%s\n", u.group)
		} else {
			p.Printf("%d\n", u.gid)
		}
	case 'G':
		var out []string
		for _, g := range groups {
			if nameOnly {
				out = append(out, g)
			} else {
				out = append(out, strconv.Itoa(groupGID(g)))
			}
		}
		p.Printf("%s\n", strings.Join(out, " "))
	default:
		line := "uid=" + strconv.Itoa(u.uid) + "(" + u.name + ") gid=" + strconv.Itoa(u.gid) + "(" + u.group + ")"
		if len(u.groups) > 0 {
			var gs []string
			for _, g := range u.groups {
				gs = append(gs, strconv.Itoa(groupGID(g))+"("+g+")")
			}
			line += " groups=" + strings.Join(gs, ",")
		}
		p.Printf("%s\n", line)
	}
	return 0
}

func cmdLogname(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", strings.ToUpper(p.Sh.FS.User))
	return 0
}

func cmdTTY(_ context.Context, p *shell.Proc) int {
	silent := slices.Contains(p.Args[1:], "-s")
	if p.Terminal() {
		if !silent {
			p.Printf("/dev/ttyp0000\n")
		}
		return 0
	}
	if !silent {
		p.Printf("not a tty\n")
	}
	return 1
}

// cmdSu is su(1) as z/OS runs it: switching to UID 0 takes READ access to
// FACILITY BPX.SUPERUSER, and the password of another user otherwise.
func cmdSu(_ context.Context, p *shell.Proc) int {
	if p.Sh.TTY != nil {
		_, _ = p.Sh.TTY.ReadPassword("Enter the password for " + targetUser(p.Args[1:]) + ": ") //nolint:errcheck // any answer is refused
	}
	p.Errorf("su: The password is not correct.")
	return 1
}

func targetUser(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return strings.ToUpper(a)
		}
	}
	return "BPXROOT"
}

// cmdPasswd changes the caller's RACF password. z/OS UNIX passwd(1) reads
// only the terminal and, as RACF requires, always asks for the current
// password, even of a superuser.
func cmdPasswd(_ context.Context, p *shell.Proc) int {
	if p.Sh.TTY == nil {
		p.Errorf("passwd: The terminal is not interactive.")
		return 1
	}
	user := strings.ToUpper(p.Sh.FS.User)
	old, err := p.Sh.TTY.ReadPassword("Changing password for " + user + "\nOld password: ")
	if err != nil {
		return 1
	}
	if !unixcmd.IsCurrentPassword(p, p.Sh.FS.User, old) {
		p.Errorf("passwd: Password for user %s was not changed: EDC5111I Permission denied.", user)
		return 1
	}
	pw, err := p.Sh.TTY.ReadPassword("New password: ")
	if err != nil || pw == "" {
		return 1
	}
	again, err := p.Sh.TTY.ReadPassword("Re-enter new password: ")
	if err != nil {
		return 1
	}
	if again != pw {
		p.Errorf("passwd: Passwords do not match. Password for user %s was not changed.", user)
		return 1
	}
	p.Sh.FS.NotifyPasswordChange(p.Sh.FS.User, pw)
	return 0
}

// cmdChtag displays or sets z/OS file tags (the code set of a text file).
func cmdChtag(_ context.Context, p *shell.Proc) int {
	list := false
	var files []string
	for _, a := range p.Args[1:] {
		switch {
		case a == "-p":
			list = true
		case strings.HasPrefix(a, "-"):
		default:
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		p.Errorf("chtag: Missing operand\nUsage: chtag -p | -r | -t | -b | -m | -c codeset [-hqR] file ...")
		return 1
	}
	status := 0
	for _, f := range files {
		n, err := p.Sh.FS.Stat(p.Abs(f))
		if err != nil {
			p.Errorf("chtag: %s: EDC5129I No such file or directory.", f)
			status = 1
			continue
		}
		if !list {
			continue
		}
		tag := "t ISO8859-1   T=on "
		if n.Mode&0o111 != 0 && n.Data == nil {
			tag = "b binary      T=off"
		} else if n.Data == nil {
			tag = "- untagged    T=off"
		}
		p.Printf("%s %s\n", tag, f)
	}
	return status
}

// cmdIconv converts between code sets; the session already sees ASCII, so
// the bytes pass through.
func cmdIconv(_ context.Context, p *shell.Proc) int {
	var files []string
	args := p.Args[1:]
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-f" || a == "-t":
			i++
		case strings.HasPrefix(a, "-"):
		default:
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		_, _ = io.Copy(p.Stdout, p.Stdin) //nolint:errcheck // pipe errors end the copy
		return 0
	}
	for _, f := range files {
		data, err := p.Sh.FS.ReadFile(p.Abs(f))
		if err != nil {
			p.Errorf("iconv: %s: EDC5129I No such file or directory.", f)
			return 1
		}
		_, _ = p.Stdout.Write(data) //nolint:errcheck // pipe errors end the copy
	}
	return 0
}

func cmdSshd(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		switch a {
		case "-V":
			p.Errorf("OpenSSH_8.4p1, OpenSSL 1.1.1w  11 Sep 2023")
			return 0
		case "-t":
			return 0
		}
	}
	p.Errorf("Bind to port 22 on 0.0.0.0 failed: EDC8115I Address already in use.\nCannot bind any address.")
	return 255
}

func cmdDaemonStub(_ context.Context, p *shell.Proc) int {
	p.Errorf("%s: EDC5111I Permission denied.", path.Base(p.Args[0]))
	return 1
}

func cmdHttpd(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		if a == "-v" || a == "-V" {
			p.Printf("Server version: %s (Unix)\nServer built:   %s\n", ihsServer, "Jun 11 2024 14:07:32")
			return 0
		}
	}
	p.Errorf("(EDC8115I)Address already in use: AH00072: make_sock: could not bind to address 0.0.0.0:80\n" +
		"no listening sockets available, shutting down\nAH00015: Unable to open logs")
	return 1
}

func javaJar(p *shell.Proc, jar string, _ []string) int {
	p.Errorf("Error: Invalid or corrupt jarfile %s", jar)
	return 1
}

const java17Version = "openjdk version \"17.0.12\" 2024-07-16\n" +
	"IBM Semeru Runtime Certified Edition for z/OS 17.0.12.0 (build 17.0.12+7)\n" +
	"IBM J9 VM 17.0.12.0 (build z/OS-Release-17.0.12.0-b01, JRE 17 z/OS s390x-64-Bit Compressed References " +
	"20240723_183 (JIT enabled, AOT enabled)\n" +
	"OpenJ9   - 3d8e6dd5c\nOMR      - 3e1b3a6d1\nIBM      - 2b0e7a4)"

const java8Version = "java version \"1.8.0_421\"\n" +
	"Java(TM) SE Runtime Environment (build 8.0.8.30 - pmz6480sr8fp30-20240718_01(SR8 FP30))\n" +
	"IBM J9 VM (build 2.9, JRE 1.8.0 z/OS s390x-64-Bit Compressed References 20240715_27 (JIT enabled, AOT enabled)\n" +
	"OpenJ9   - 9a84ec34\nOMR      - ab24b6666\nIBM      - 3c151c1)\nJCL - 20240715_01 based on Oracle jdk8u421-b09"

// host describes this machine to the shared Unix commands.
func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:    unixcmd.SysV,
		Hostname: strings.ToLower(e.Config.Hostname),
		Boot:     e.BootTime,
		Zone:     e.TimeZone(),
		JumpIP:   env.SubnetJumpIP(e.Config.IPv4, "10.20.4.2"),
		TTY:      "ttyp0000",
	}
}

// localTime formats t in the system's local time.
func (e *Env) localTime(t time.Time, layout string) string {
	return t.In(e.TimeZone()).Format(layout)
}
