package unicos

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// portableAt places the shared POSIX implementations of the UNICOS user
// commands at the paths UNICOS installs them. GNU-only programs (which,
// md5sum, base64, seq, ...) have no place here: UNICOS never shipped them.
var portableAt = map[string][]string{
	"/bin": {
		"cat", "cp", "mv", "rm", "ln", "mkdir", "rmdir", "chmod", "chown", "echo", "pwd", "date", "sleep",
		"kill", "grep", "egrep", "fgrep", "sed", "awk", "head", "tail", "wc", "sort", "uniq", "cut", "tr",
		"tee", "find", "xargs", "env", "touch", "nohup", "true", "false", "test", "expr", "cmp", "diff",
		"more", "basename", "dirname", "nice", "sync", "stty", "tty", "strings", "dd", "du", "printenv",
	},
	"/usr/bin":       {"whoami", "logname", "crontab", "renice", "printf", "strip"},
	"/usr/ucb":       {"groups"},
	"/usr/local/bin": {"gzip", "gunzip", "ssh-keygen"},
}

// Commands returns the native Cray UNICOS commands, keyed by the path of
// the program file. Every key is also an executable in the base tree.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 200)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}
	portable := posixcmd.PortableCommands()
	for dir, names := range portableAt {
		for _, name := range names {
			reg(portable[name], dir+"/"+name)
		}
	}
	reg(portable["more"], "/bin/pg")
	reg(portable["["], "/bin/[")

	reg(shell.POSIXSh, "/bin/sh", "/bin/ksh")
	reg(shell.CshSh, "/bin/csh")
	reg(linuxcmd.CmdSysVLs, "/bin/ls")
	reg(linuxcmd.CmdGNUTar, "/bin/tar")

	reg(e.cmdUname, "/bin/uname")
	reg(e.cmdHostname, "/bin/hostname")
	reg(e.cmdID, "/usr/bin/id")
	reg(unixcmd.Who(e.host()), "/bin/who")
	reg(e.cmdLast, "/usr/ucb/last")
	reg(e.cmdFinger, "/usr/ucb/finger")
	reg(e.cmdPs, "/bin/ps")
	reg(e.cmdDf, "/bin/df")
	reg(cmdFile, "/bin/file")
	reg(cmdMail, "/bin/mail", "/usr/bin/mailx")
	reg(e.cmdMount, "/etc/mount")
	reg(cmdUmount, "/etc/umount")
	reg(e.cmdNetstat, "/usr/ucb/netstat")
	reg(e.cmdIfconfig, "/etc/ifconfig")
	reg(e.cmdRoute, "/etc/route")
	reg(posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingReno), "/etc/ping")
	reg(e.cmdNslookup, "/usr/ucb/nslookup")
	reg(cmdGetconf, "/usr/bin/getconf")

	reg(cmdTarget, "/usr/bin/target")
	reg(cmdSysconf, "/usr/bin/sysconf")
	for _, name := range machids {
		reg(cmdMachid, "/bin/"+name)
	}
	reg(e.cmdQsub, "/usr/bin/qsub")
	reg(e.cmdQstat, "/usr/bin/qstat")
	reg(e.cmdQdel, "/usr/bin/qdel")
	reg(e.cmdQmgr, "/usr/bin/qmgr")
	reg(cmdAdmin("%s: Insufficient privilege"), "/usr/bin/qstart", "/usr/bin/qstop")
	reg(e.cmdJstat, "/usr/bin/jstat")
	reg(e.cmdJa, "/usr/bin/ja")
	reg(cmdUdbsee, "/bin/udbsee")
	reg(e.cmdSar, "/usr/bin/sar")
	reg(cmdDmget, "/usr/bin/dmget", "/usr/bin/dmput")
	reg(cmdDmls, "/usr/bin/dmls")
	reg(cmdCPU, "/etc/cpu")
	reg(cmdCompiler, "/opt/ctl/bin/f90", "/opt/ctl/bin/cc", "/opt/ctl/bin/CC", "/opt/ctl/bin/cft77", "/bin/segldr")
	reg(cmdPerl, "/usr/local/bin/perl")
	reg(cmdMan, "/usr/bin/man", "/usr/bin/apropos", "/usr/bin/whatis")
	reg(cmdVi, "/usr/bin/vi", "/usr/bin/view")
	reg(e.cmdErrpt, "/etc/errpt")
	reg(cmdTpstat, "/usr/bin/tpstat")
	reg(cmdLocale, "/usr/bin/locale")
	reg(cmdHttpd, apacheHTTPD, apacheRoot+"/bin/apachectl")

	reg(unixcmd.SysVPasswd("passwd: %s does not exist"), "/bin/passwd")
	reg(unixcmd.Su(unixcmd.SuBSD), "/bin/su")
	reg(unixcmd.RootPower("%s: Permission denied", ""), "/etc/shutdown", "/etc/reboot")
	reg(cmdAdmin("%s: Permission denied"), "/etc/udbgen", "/etc/wall", "/etc/getty", "/etc/sdaemon", "/etc/initif",
		"/etc/fsck", "/etc/mkfs", "/etc/nu", "/etc/fuser", "/etc/setdate", "/etc/powerfail", "/etc/arp",
		"/etc/exportfs") //nolint:misspell // exportfs(8) is the program's name
	reg(cmdInetdServer, "/etc/telnetd", "/etc/ftpd", "/etc/rshd", "/etc/rlogind", "/etc/rexecd", "/etc/fingerd")
	reg(posixcmd.NewSshdCommand(DefaultSSHBanner), "/usr/local/sbin/sshd")
	reg(e.cmdOutbound, "/usr/local/bin/ssh", "/usr/local/bin/scp", "/usr/ucb/telnet", "/usr/ucb/ftp",
		"/usr/ucb/rcp", "/usr/ucb/rlogin", "/usr/ucb/remsh", "/usr/ucb/tftp")
	for _, d := range daemons {
		if strings.HasPrefix(d.args, "/") {
			reg(cmdDaemon, baseArg(d.args))
		}
	}
	return cmds
}

func baseArg(args string) string {
	cmd, _, _ := strings.Cut(args, " ")
	return cmd
}

// host describes the machine to the shared who(1).
func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:    unixcmd.SysV,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		Boot:     e.BootTime,
		Zone:     e.TimeZone(),
		JumpIP:   e.jumpIP(),
		TTY:      sessionTTY,
		RunLevel: '2', // multi-user: inittab runs /etc/rc at init state 2
		Addrs:    []string{e.Config.IPv4},
		Load:     [3]float64{5.92, 6.11, 6.04},
	}
}

func (e *Env) cmdUname(_ context.Context, p *shell.Proc) int {
	var s, n, r, v, m bool
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			p.Errorf("usage: uname [-amnrsv]")
			return 1
		}
		for _, ch := range arg[1:] {
			switch ch {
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
			default:
				p.Errorf("uname: illegal option -- %c\nusage: uname [-amnrsv]", ch)
				return 1
			}
		}
	}
	if !n && !r && !v && !m {
		s = true
	}
	var parts []string
	for _, f := range []struct {
		val string
		on  bool
	}{{sysname, s}, {e.Config.Hostname, n}, {release, r}, {version, v}, {machine, m}} {
		if f.on {
			parts = append(parts, f.val)
		}
	}
	p.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 {
		if p.Sh.FS.User != "root" {
			p.Errorf("hostname: Not owner")
			return 1
		}
		return 0
	}
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

// cmdID is id(1), which UNICOS extends with -a for the account ID.
func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	var a, g, bigG, n, u bool
	var operands []string
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			operands = append(operands, arg)
			continue
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 'a':
				a = true
			case 'g':
				g = true
			case 'G':
				bigG = true
			case 'n':
				n = true
			case 'u':
				u = true
			case 'r':
			default:
				p.Errorf("id: illegal option -- %c\nusage: id [-a | -G [-n] | -g [-nr] | -u [-nr]] [user]", ch)
				return 1
			}
		}
	}
	name := p.Sh.FS.User
	if len(operands) > 0 {
		name = operands[0]
	}
	acct, ok := lookupAccount(name)
	if !ok {
		if len(operands) > 0 {
			p.Errorf("id: %s: no such user", name)
			return 1
		}
		usr, _ := e.LookupPersonaUser(name)
		acct = account{name: usr.Name, uid: usr.UID, gid: usr.GID, acid: usr.GID, group: usr.Group}
	}
	pick := func(id int, label string) string {
		if n {
			return label
		}
		return strconv.Itoa(id)
	}
	switch {
	case u:
		p.Printf("%s\n", pick(acct.uid, acct.name))
	case g:
		p.Printf("%s\n", pick(acct.gid, groupName(acct.gid)))
	case bigG:
		var ids []string
		ids = append(ids, pick(acct.gid, groupName(acct.gid)))
		for _, gid := range acct.gids {
			if gid != acct.gid {
				ids = append(ids, pick(gid, groupName(gid)))
			}
		}
		p.Printf("%s\n", strings.Join(ids, " "))
	case a:
		p.Printf("acid=%d(%s)\n", acct.acid, groupName(acct.acid))
	default:
		line := fmt.Sprintf("uid=%d(%s) gid=%d(%s)", acct.uid, acct.name, acct.gid, groupName(acct.gid))
		var sup []string
		for _, gid := range acct.gids {
			if gid != acct.gid {
				sup = append(sup, fmt.Sprintf("%d(%s)", gid, groupName(gid)))
			}
		}
		if len(sup) > 0 {
			line += " groups=" + strings.Join(sup, ",")
		}
		p.Printf("%s\n", line)
	}
	return 0
}

// loginRecord is one wtmp entry.
type loginRecord struct {
	user string
	tty  string
	from string
	ago  time.Duration // how long before now the session began
	dur  time.Duration // 0 while still logged in
}

// wtmp is /etc/wtmp, newest first.
var wtmp = []loginRecord{
	{"mrivera", "ttyp002", "10.62.8.44", 26 * time.Hour, 3*time.Hour + 41*time.Minute},
	{"dkowalsk", "ttyp001", "10.62.8.31", 29 * time.Hour, 52 * time.Minute},
	{"hpark", "ttyp003", "10.62.8.57", 50 * time.Hour, 6*time.Hour + 13*time.Minute},
	{"oper", "ttyp000", "10.62.8.20", 73 * time.Hour, 18 * time.Minute},
	{"mrivera", "ttyp002", "10.62.8.44", 98 * time.Hour, 2*time.Hour + 2*time.Minute},
	{"dkowalsk", "ttyp001", "10.62.8.31", 7 * 24 * time.Hour, 4*time.Hour + 30*time.Minute},
	{"lindqvst", "ttyp001", "10.62.8.90", 19 * 24 * time.Hour, 11 * time.Minute},
}

// session returns when wtmp record r began and ended.
func (e *Env) session(r loginRecord) (start, end time.Time) {
	start = e.ago(r.ago)
	return start, start.Add(r.dur)
}

// lastSession returns when user's most recent wtmp session began and ended.
func (e *Env) lastSession(user string) (start, end time.Time) {
	for _, r := range wtmp {
		if r.user == user {
			return e.session(r)
		}
	}
	return e.BootTime, e.BootTime
}

// cmdLast is last(1B): wtmp, newest first, with the boot in its place.
func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	zone := e.TimeZone()
	filter := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			filter = a
		}
	}
	if p.Sh.OnTerminal() && (filter == "" || filter == p.Sh.FS.User) {
		from := e.host().From(p)
		p.Printf("%-8s  %-8s  %-16s %s   still logged in\n", p.Sh.FS.User, sessionTTY, from, p.Sh.Login.In(zone).Format("Mon Jan _2 15:04"))
	}
	type entry struct {
		at   time.Time
		line string
	}
	boot := e.BootTime.In(zone)
	oldest := boot
	var entries []entry
	for _, r := range wtmp {
		start, end := e.session(r)
		if start.Before(oldest) {
			oldest = start
		}
		if filter != "" && r.user != filter && r.tty != filter {
			continue
		}
		d := r.dur.Truncate(time.Minute)
		entries = append(entries, entry{start, fmt.Sprintf("%-8s  %-8s  %-16s %s - %s  (%02d:%02d)\n", r.user, r.tty, r.from,
			start.In(zone).Format("Mon Jan _2 15:04"), end.In(zone).Format("15:04"), int(d.Hours()), int(d.Minutes())%60)})
	}
	if filter == "" || filter == "reboot" {
		entries = append(entries, entry{boot, fmt.Sprintf("%-8s  %-8s  %-16s %s\n", "reboot", "~", "", boot.Format("Mon Jan _2 15:04"))})
	}
	slices.SortFunc(entries, func(a, b entry) int { return b.at.Compare(a.at) })
	for _, en := range entries {
		p.Printf("%s", en.line)
	}
	// The monthly accounting run (csaperiod) starts a new wtmp.
	oldest = oldest.In(zone)
	p.Printf("\nwtmp begins %s\n", time.Date(oldest.Year(), oldest.Month(), 1, 5, 15, 0, 0, zone).Format("Mon Jan _2 15:04"))
	return 0
}

func (e *Env) cmdFinger(_ context.Context, p *shell.Proc) int {
	var names []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			names = append(names, a)
		}
	}
	zone := e.TimeZone()
	if len(names) == 0 {
		if !p.Sh.OnTerminal() {
			p.Printf("No one logged on.\n")
			return 0
		}
		usr, _ := e.LookupPersonaUser(p.Sh.FS.User)
		gecos, _, _ := strings.Cut(usr.GECOS, ",")
		p.Printf("Login       Name               TTY Idle    When    Where\n")
		p.Printf("%-11.11s %-18.18s %-3s       %s %s\n",
			usr.Name, gecos, sessionTTY[4:], p.Sh.Login.In(zone).Format("Mon 15:04"), e.host().From(p))
		return 0
	}
	for i, name := range names {
		if i > 0 {
			p.Printf("\n")
		}
		a, ok := lookupAccount(name)
		if !ok {
			p.Printf("finger: %s: no such user.\n", name)
			continue
		}
		p.Printf("Login name: %-27s In real life: %s\n", a.name, a.gecos)
		p.Printf("Directory: %-28s Shell: %s\n", a.home, a.shell)
		seen := false
		for _, r := range wtmp {
			if r.user == name {
				start, _ := e.session(r)
				p.Printf("Last login %s on %s from %s\n", start.In(zone).Format("Mon Jan _2 15:04"), r.tty, r.from)
				seen = true
				break
			}
		}
		if !seen {
			p.Printf("Never logged in.\n")
		}
		if plan, err := p.Sh.FS.ReadFile(a.home + "/.plan"); err == nil {
			p.Printf("Plan:\n%s", plan)
		} else {
			p.Printf("No Plan.\n")
		}
	}
	return 0
}

// psFilter selects the processes ps lists.
type psFilter struct {
	user, tty         string
	users, pids, jids []string
	jid               int
	all               bool
}

func (f *psFilter) match(pr *proc) bool {
	if len(f.users) > 0 || len(f.pids) > 0 || len(f.jids) > 0 {
		if len(f.users) > 0 {
			uid := ""
			if a, ok := lookupAccount(pr.user); ok {
				uid = strconv.Itoa(a.uid)
			}
			if slices.Contains(f.users, pr.user) || slices.Contains(f.users, uid) {
				return true
			}
		}
		if len(f.pids) > 0 && slices.Contains(f.pids, strconv.Itoa(pr.pid)) {
			return true
		}
		if len(f.jids) > 0 && slices.Contains(f.jids, strconv.Itoa(pr.jid)) {
			return true
		}
		return false
	}
	if f.all {
		return true
	}
	// Without -e, ps lists the caller's processes on its terminal; a
	// session with no terminal sees its own job instead.
	return pr.user == f.user && (pr.tty == f.tty || f.tty == "" && pr.jid == f.jid)
}

// cmdPs is the UNICOS ps(1): System V options plus -j for job IDs. It has
// no BSD syntax, its full listing has no STIME column, and every listing
// shows the command name: ps(1) does not support printing arguments.
func (e *Env) cmdPs(_ context.Context, p *shell.Proc) int {
	const usage = "usage: ps [-aAdefjlLw] [-c corefile] [-g pgrplist] [-G grplist] [-j jidlist] [-n namelist]\n" +
		"          [-o format] [-p proclist] [-t termlist] [-u uidlist] [-U uidlist]"
	var all, full, long bool
	var users, pids, jids []string
	args := p.Args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			p.Errorf("%s", usage)
			return 1
		}
		for j := 1; j < len(arg); j++ {
			ch := arg[j]
			switch ch {
			case 'a', 'A', 'd', 'e':
				all = true
			case 'f':
				full = true
			case 'l', 'L':
				long = true
			case 'w', 'm', 'M':
			case 'u', 'U', 'p', 'j', 'g', 'G', 't', 'o', 'c', 'n':
				val := arg[j+1:]
				if val == "" {
					if i+1 >= len(args) {
						p.Errorf("ps: option requires an argument -- %c\n%s", ch, usage)
						return 1
					}
					i++
					val = args[i]
				}
				list := strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' })
				switch ch {
				case 'u', 'U':
					users = append(users, list...)
				case 'p':
					pids = append(pids, list...)
				case 'j':
					jids = append(jids, list...)
				default:
				}
				j = len(arg)
			default:
				p.Errorf("ps: illegal option -- %c\n%s", ch, usage)
				return 1
			}
		}
	}
	procs := e.processes(p)
	ownTTY := ""
	if p.Sh.OnTerminal() {
		ownTTY = sessionTTY[3:]
	}
	self := proc{pid: p.PID, ppid: p.Sh.PID, jid: sessionJID(p), user: p.Sh.FS.User, tty: ownTTY, cmd: "ps", sz: 60, state: 'R'}
	if ownTTY == "" {
		self.tty = "?"
	}
	procs = append(procs, self)
	sel := psFilter{users: users, pids: pids, jids: jids, all: all, user: p.Sh.FS.User, tty: ownTTY, jid: sessionJID(p)}
	selected := procs[:0:0]
	for i := range procs {
		if sel.match(&procs[i]) {
			selected = append(selected, procs[i])
		}
	}
	printPs(p, selected, full, long)
	if len(selected) == 0 {
		return 1
	}
	return 0
}

// printPs prints the ps listing in the requested format.
func printPs(p *shell.Proc, selected []proc, full, long bool) {
	switch {
	case long:
		p.Printf(" F S      UID   PID  PPID  C PRI NI     ADDR    SZ    WCHAN TTY       TIME CMD\n")
	case full:
		p.Printf("     UID   PID  PPID TTY       TIME CMD\n")
	default:
		p.Printf("   PID TTY       TIME CMD\n")
	}
	for _, pr := range selected {
		cmd := pr.cmd
		user := pr.user
		if !full {
			if a, ok := lookupAccount(pr.user); ok {
				user = strconv.Itoa(a.uid)
			}
		}
		switch {
		case long:
			wchan := "  4c1a20"
			if pr.state == 'R' {
				wchan = "        "
			}
			p.Printf("%2o %c %8s %5d %5d %2d %3d %2d %8o %5d %s %-7s %6s %s\n", 0o11, pr.state, user, pr.pid, pr.ppid,
				min(99, int(pr.cpu/time.Hour)), 60, 20, 0o4000+pr.pid*16, pr.sz, wchan, pr.tty, cpuTime(pr.cpu), cmd)
		case full:
			p.Printf("%8s %5d %5d %-7s %6s %s\n", user, pr.pid, pr.ppid, pr.tty, cpuTime(pr.cpu), cmd)
		default:
			p.Printf("%6d %-7s %6s %s\n", pr.pid, pr.tty, cpuTime(pr.cpu), cmd)
		}
	}
}

// mount is a mounted file system, as /etc/mount and df report it.
type mount struct {
	dir    string
	dev    string
	opts   string
	blocks int64 // 512-byte blocks
	free   int64
	inodes int64
}

// mounts is the mount table in mount order: the kernel mounts root, and
// mount -a the rest from /etc/fstab, CRI_RC options included.
var mounts = []mount{
	{"/", "/dev/dsk/root", "read/write", 880000, 158220, 16404},
	{"/tmp", "/dev/dsk/tmp", `read/write,rw,CRI_RC="NO"`, 4000000, 3061884, 98022},
	{"/usr", "/dev/dsk/usr", `read/write,rw,CRI_RC="NO"`, 1520000, 412870, 26112},
	{"/home", "/dev/dsk/home", "read/write,rw", 16000000, 2214316, 168410},
	{"/usr/tmp", "/dev/dsk/usr_tmp", "read/write,rw", 2000000, 1702244, 49000},
	{"/usr/src", "/dev/dsk/src", "read/write,rw", 960000, 707102, 25290},
	{"/opt", "/dev/dsk/opt", "read/write,rw", 1200000, 531540, 29680},
	{"/dmf", "/dev/dsk/dmf", "read/write,rw,dmf", 60000000, 11094400, 1183020},
	{"/proc", "/proc", "read/write", 0, 0, 0},
}

func (e *Env) cmdMount(_ context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 {
		if p.Sh.FS.User != "root" {
			p.Errorf("mount: must be super-user")
			return 1
		}
		p.Errorf("mount: %s busy", p.Args[len(p.Args)-1])
		return 1
	}
	booted := e.BootTime.In(e.TimeZone())
	for i, m := range mounts {
		p.Printf("%s on %s %s on %s\n", m.dir, m.dev, m.opts,
			booted.Add(time.Duration(38+i)*time.Second).Format("Mon Jan _2 15:04:05 2006"))
	}
	return 0
}

func cmdUmount(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("umount: must be super-user")
		return 1
	}
	if len(p.Args) < 2 {
		p.Errorf("Usage: umount [-f] {special | directory}")
		return 1
	}
	target := p.Args[len(p.Args)-1]
	for _, m := range mounts {
		if m.dir == target || m.dev == target {
			p.Errorf("umount: %s busy", target)
			return 1
		}
	}
	p.Errorf("umount: %s not mounted", target)
	return 1
}

// cmdDf is df(1). Its listing runs in reverse mount order, counts NC1FS
// space in the file systems' 4K blocks, and reports /proc as free memory
// and free process slots, as the J90 administration guide's example does.
func (e *Env) cmdDf(_ context.Context, p *shell.Proc) int {
	unit, label := int64(8), "4K blocks"
	total := false
	var operands []string
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			operands = append(operands, arg)
			continue
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 'k':
				unit, label = 2, "1K blocks"
			case 'B':
				unit, label = 8, "4K blocks"
			case 't':
				total = true
			case 'd', 'f', 'l', 'p', 'P', 'S':
			default:
				p.Errorf("df: illegal option -- %c\nusage: df [-S] [-d] [-f] [-l] [-p] [-P | -t] [-B | -k] [file ...]", ch)
				return 1
			}
		}
	}
	shown := slices.Clone(mounts)
	slices.Reverse(shown)
	if len(operands) > 0 {
		shown = nil
		for _, op := range operands {
			m, ok := mountOf(p.Abs(op), op)
			if !ok {
				p.Errorf("df: %s: No such file or directory", op)
				return 1
			}
			shown = append(shown, m)
		}
	}
	for _, m := range shown {
		items, kind, totalItems := m.inodes, "inodes", m.inodes*4
		if m.dir == "/proc" {
			// A click (512 words) is one 4K block of central memory.
			const clicks = memWords / 512
			used := int64(sysMemWords / 512)
			procs := e.processes(p)
			for i := range procs {
				if !procs[i].shared {
					used += int64(procs[i].sz)
				}
			}
			m.blocks, m.free = clicks*8, (clicks-used)*8
			items, kind, totalItems = int64(maxProcs-len(procs)-1), "procs", maxProcs
		}
		pct := float64(m.free) * 100 / float64(m.blocks)
		p.Printf("%-12s (%-17s): %d %s (%5.1f%%) %9d %s\n", m.dir, m.dev, m.free/unit, label, pct, items, kind)
		if total {
			p.Printf("%33s %d %s %8s %9d %s\n", "total:", m.blocks/unit, label, "", totalItems, kind)
		}
	}
	return 0
}

// mountOf returns the file system holding abs, matching devices by name.
func mountOf(abs, op string) (mount, bool) {
	best := -1
	for i, m := range mounts {
		if m.dev == op {
			return m, true
		}
		if abs == m.dir || strings.HasPrefix(abs, strings.TrimSuffix(m.dir, "/")+"/") {
			if best < 0 || len(m.dir) > len(mounts[best].dir) {
				best = i
			}
		}
	}
	if best < 0 {
		return mount{}, false
	}
	return mounts[best], true
}

// service is a port netstat -a lists as listening.
type service struct {
	name string
	port int
}

var (
	tcpListen = []service{
		{"ssh", 22},
		{"http", 80},
		{"ftp", 21},
		{"telnet", 23},
		{"smtp", 25},
		{"finger", 79},
		{"sunrpc", 111},
		{"exec", 512},
		{"login", 513},
		{"shell", 514},
		{"printer", 515},
		{"nqs", 607},
		{"nfs", 2049},
	}
	udpListen = []service{{"sunrpc", 111}, {"ntp", 123}, {"syslog", 514}, {"nfs", 2049}}
)

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	var all, numeric, routes, ifaces bool
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		for _, ch := range a[1:] {
			switch ch {
			case 'a':
				all = true
			case 'n':
				numeric = true
			case 'r':
				routes = true
			case 'i':
				ifaces = true
			case 's', 'v', 'A', 'f', 'p', 'I':
			default:
				p.Errorf("netstat: illegal option -- %c\nusage: netstat [-Aan] [-f address_family]\n"+
					"       netstat [-imnrsv] [-f address_family]", ch)
				return 1
			}
		}
	}
	local := e.Config.Hostname
	if numeric {
		local = e.Config.IPv4
	}
	switch {
	case routes:
		e.netstatRoutes(p, numeric)
		return 0
	case ifaces:
		// Collisions have no meaning on Cray interfaces (netstat(1B)
		// BUGS), so there is no Coll column.
		net := "atmos-net/24"
		if numeric {
			net = e.subnet() + "/24"
		}
		row := "%-5.5s %-5d %-11.11s %-15.15s %8d %5d %8d %5d\n"
		p.Printf("%-5.5s %-5.5s %-11.11s %-15.15s %8.8s %5.5s %8.8s %5.5s\n",
			"Name", "Mtu", "Network", "Address", "Ipkts", "Ierrs", "Opkts", "Oerrs")
		p.Printf(row, "en0", 1496, "<Link>", "", 48120577, 3, 39410288, 0)
		p.Printf(row, "en0", 1496, net, local, 48120577, 3, 39410288, 0)
		lnet, lhost := "loopback", "localhost"
		if numeric {
			lnet, lhost = "127", "127.0.0.1"
		}
		p.Printf(row, "lo0", 65535, "<Link>", "", 40112, 0, 40112, 0)
		p.Printf(row, "lo0", 65535, lnet, lhost, 40112, 0, 40112, 0)
		return 0
	}
	p.Printf("Active Internet connections")
	if all {
		p.Printf(" (including servers)")
	}
	p.Printf("\nProto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n")
	port := func(n int, name string) string {
		if numeric {
			return strconv.Itoa(n)
		}
		return name
	}
	from := e.host().From(p)
	p.Printf("tcp        0      0  %-22s %-22s ESTABLISHED\n", local+"."+port(22, "ssh"), from+".52814")
	if !all {
		return 0
	}
	for _, l := range tcpListen {
		p.Printf("tcp        0      0  %-22s %-22s LISTEN\n", "*."+port(l.port, l.name), "*.*")
	}
	for _, l := range udpListen {
		p.Printf("udp        0      0  %-22s %-22s\n", "*."+port(l.port, l.name), "*.*")
	}
	return 0
}

// subnet is the local network number, as /etc/networks lists it.
func (e *Env) subnet() string {
	return strings.Join(strings.Split(e.Config.IPv4, ".")[:3], ".")
}

// netstatRoutes prints netstat -r: the default route, the loopback routes,
// the cloning route for the Ethernet and the ARP host routes it has made.
func (e *Env) netstatRoutes(p *shell.Proc, numeric bool) {
	gw := e.Config.Gateway
	sub := e.subnet()
	routes := []struct {
		dst, numDst, gw, numGW, flags, ifname string
		refs, use                             int
	}{
		{"default", "default", "gw-atmos", gw, "UG", "en0", 4, 1877204},
		{"loopback", "127", "localhost", "127.0.0.1", "UR", "lo0", 0, 0},
		{"localhost", "127.0.0.1", "localhost", "127.0.0.1", "UH", "lo0", 6, 40112},
		{"atmos-net/24", sub + "/24", "link#1", "link#1", "UC", "en0", 0, 0},
		{"gw-atmos", gw, "0:0:c:7:ac:1", "0:0:c:7:ac:1", "UHL", "en0", 1, 211},
		{"stratus", sub + ".5", "8:0:20:7a:3c:91", "8:0:20:7a:3c:91", "UHL", "en0", 2, 6402917},
		{"koala", sub + ".31", "8:0:69:2:e1:5d", "8:0:69:2:e1:5d", "UHL", "en0", 1, 88410},
		{"banff", sub + ".44", "8:0:69:7:4b:a2", "8:0:69:7:4b:a2", "UHL", "en0", 0, 1294},
	}
	p.Printf("Routing tables\n%-16.16s %-18.18s %-6.6s  %6.6s%8.8s  %s\n", "Destination", "Gateway", "Flags", "Refs", "Use", "Interface")
	for _, r := range routes {
		dst, via := r.dst, r.gw
		if numeric {
			dst, via = r.numDst, r.numGW
		}
		p.Printf("%-16.16s %-18.18s %-6.6s %6d %8d  %s\n", dst, via, r.flags, r.refs, r.use, r.ifname)
	}
}

// cmdIfconfig is /etc/ifconfig, which takes an interface name: it has no -a.
func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("usage: ifconfig interface\n\t[ af [ address [ dest_addr ] ] [ up ] [ down ] [ netmask mask ] ]\n" +
			"\t[ metric n ]\n\t[ trailers | -trailers ]\n\t[ arp | -arp ]")
		return 1
	}
	target := p.Args[1]
	if len(p.Args) > 2 && p.Sh.FS.User != "root" {
		p.Errorf("ifconfig: ioctl (SIOCSIFADDR): Not owner")
		return 1
	}
	parts := strings.Split(e.Config.IPv4, ".")
	bcast := strings.Join(parts[:3], ".") + ".255"
	switch target {
	case "en0":
		p.Printf("en0: flags=63<UP,BROADCAST,NOTRAILERS,RUNNING>\n\tinet %s netmask ffffff00 broadcast %s\n", e.Config.IPv4, bcast)
	case "lo0":
		p.Printf("lo0: flags=49<UP,LOOPBACK,RUNNING>\n\tinet 127.0.0.1 netmask ff000000\n")
	default:
		p.Errorf("ifconfig: interface %s does not exist", target)
		return 1
	}
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("usage: route [ -n ] [ -f ] [ cmd [ net | host ] args ]")
		return 1
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("route: must be root to alter routing table")
		return 1
	}
	p.Printf("%s net %s: gateway %s\n", p.Args[1], strings.Join(p.Args[2:min(3, len(p.Args))], ""), e.Config.Gateway)
	return 0
}

func (e *Env) cmdNslookup(_ context.Context, p *shell.Proc) int {
	nsIP := e.subnet() + ".5"
	nsName := "stratus." + e.Config.Domain
	if len(p.Args) < 2 {
		p.Printf("Default Server:  %s\nAddress:  %s\n\n> ", nsName, nsIP)
		return 0
	}
	name := p.Args[len(p.Args)-1]
	p.Printf("Server:  %s\nAddress:  %s\n\n", nsName, nsIP)
	q := strings.TrimSuffix(strings.ToLower(name), ".")
	qShort := strings.TrimSuffix(q, "."+strings.ToLower(e.Config.Domain))
	sub := e.subnet()
	switch qShort {
	case "localhost", "loopback":
		p.Printf("Name:    localhost\nAddress:  127.0.0.1\n\n")
		return 0
	case strings.ToLower(e.Config.Hostname), "cray", "j90":
		p.Printf("Name:    %s\nAddress:  %s\n\n", e.fqdn(), e.Config.IPv4)
		return 0
	case "gw-atmos":
		p.Printf("Name:    gw-atmos.%s\nAddress:  %s\n\n", e.Config.Domain, e.Config.Gateway)
		return 0
	case "stratus":
		p.Printf("Name:    stratus.%s\nAddress:  %s.5\n\n", e.Config.Domain, sub)
		return 0
	case "oper1":
		p.Printf("Name:    oper1.%s\nAddress:  %s.20\n\n", e.Config.Domain, sub)
		return 0
	case "koala":
		p.Printf("Name:    koala.%s\nAddress:  %s.31\n\n", e.Config.Domain, sub)
		return 0
	case "banff":
		p.Printf("Name:    banff.%s\nAddress:  %s.44\n\n", e.Config.Domain, sub)
		return 0
	case "jasper":
		p.Printf("Name:    jasper.%s\nAddress:  %s.57\n\n", e.Config.Domain, sub)
		return 0
	case "nimbus":
		p.Printf("Name:    nimbus.%s\nAddress:  %s.90\n\n", e.Config.Domain, sub)
		return 0
	}
	if e.OnOutbound != nil {
		e.OnOutbound("nslookup", p.Args[1:])
	}
	p.Printf("*** %s can't find %s: Non-existent host/domain\n", nsName, name)
	return 1
}

func cmdGetconf(_ context.Context, p *shell.Proc) int {
	vals := map[string]string{
		"ARG_MAX": "50000", "CHILD_MAX": "100", "CLK_TCK": "100", "NGROUPS_MAX": "32", "OPEN_MAX": strconv.Itoa(openMax),
		"PAGESIZE": "4096", "PAGE_SIZE": "4096", "LONG_BIT": "64", "WORD_BIT": "64", "PATH": "/bin:/usr/bin",
		"NPROCESSORS_CONF": strconv.Itoa(ncpu), "NPROCESSORS_ONLN": strconv.Itoa(ncpu), "LOGIN_NAME_MAX": "9",
	}
	if len(p.Args) < 2 {
		p.Errorf("usage: getconf system_var\n       getconf path_var pathname")
		return 1
	}
	if v, ok := vals[p.Args[1]]; ok {
		p.Printf("%s\n", v)
		return 0
	}
	p.Errorf("getconf: Invalid argument (%s)", p.Args[1])
	return 1
}

// cmdFile is file(1) with the classifications UNICOS's /etc/magic makes.
func cmdFile(_ context.Context, p *shell.Proc) int {
	var files []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		p.Errorf("usage: file [-f ffile] [-h] [-m mfile] [-o] file ...\n       file -c [-m mfile]")
		return 1
	}
	width := 0
	for _, f := range files {
		width = max(width, len(f)+1)
	}
	for _, f := range files {
		p.Printf("%-*s\t%s\n", width, f+":", classify(p, f))
	}
	return 0
}

func classify(p *shell.Proc, name string) string {
	abs := p.Abs(name)
	st, err := p.Sh.FS.Stat(abs)
	if err != nil {
		return "cannot open: No such file or directory"
	}
	switch {
	case st.Mode.IsDir():
		return "directory"
	case st.Mode&fs.ModeCharDevice != 0:
		return "character special"
	case st.Size == 0:
		return "empty"
	}
	data, err := p.Sh.FS.ReadFileLimit(abs, 512)
	if err != nil {
		return "cannot open: Permission denied"
	}
	text := string(data)
	switch {
	case isCrayExec(data):
		return "executable not stripped"
	case strings.HasPrefix(text, "\x7fELF"):
		return "data"
	case strings.HasPrefix(text, "#!"):
		if strings.Contains(strings.SplitN(text, "\n", 2)[0], "perl") {
			return "executable perl script"
		}
		return "commands text"
	case !isText(data):
		return "data"
	case strings.Contains(text, "#include") || strings.Contains(text, "main("):
		return "c program text"
	case looksFortran(text):
		return "fortran program text"
	default:
		return "ascii text"
	}
}

func isText(data []byte) bool {
	for _, b := range data {
		if b < 7 || b > 126 && b < 160 {
			return false
		}
	}
	return true
}

func looksFortran(text string) bool {
	low := strings.ToLower(text)
	return strings.Contains(low, "subroutine") || strings.Contains(low, "program ") || strings.Contains(low, "implicit none")
}

// cmdMail prints the caller's mailbox, or that there is none.
func cmdMail(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			p.Errorf("%s: cannot send mail: not configured for remote delivery from this shell", path.Base(p.Args[0]))
			return 1
		}
	}
	data, err := p.Sh.FS.ReadFile("/usr/mail/" + p.Sh.FS.User)
	if err != nil || len(data) == 0 {
		p.Printf("No mail.\n")
		return 1
	}
	p.Printf("%s", data)
	return 0
}

// cmdPerl is the site's Perl 5.004_04, built into /usr/local.
func cmdPerl(ctx context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		switch a {
		case "-v":
			p.Printf("\nThis is perl, version 5.004_04 built for CRAY_J90-unicos\n\n" +
				"Copyright 1987-1997, Larry Wall\n\n" +
				"Perl may be copied only under the terms of either the Artistic License or the\n" +
				"GNU General Public License, which may be found in the Perl 5.0 source kit.\n\n")
			return 0
		case "-V":
			p.Printf("Summary of my perl5 (5.0 patchlevel 4 subversion 4) configuration:\n" +
				"  Platform:\n    osname=unicos, osvers=10.0.0.5, archname=CRAY_J90-unicos\n" +
				"  Compiler:\n    cc='cc', optimize='-O1', gccversion=\n    intsize=8, longsize=8, ptrsize=8, doublesize=8\n")
			return 0
		}
	}
	if p.Sh.Unknown != nil {
		return p.Delegate(ctx)
	}
	return 0
}

// cmdCompiler answers the Cray Programming Environment compiler drivers.
func cmdCompiler(_ context.Context, p *shell.Proc) int {
	name := path.Base(p.Args[0])
	versions := map[string]string{
		"f90":    "Cray CF90 Version 3.3.0.2",
		"cft77":  "Cray CFT77 Version 6.0.4.20",
		"cc":     "Cray Standard C Version 6.3.0.2",
		"CC":     "Cray C++ Version 3.3.0.2",
		"segldr": "SEGLDR Version 10.0.0.5",
	}
	var sources []string
	out := "a.out"
	for i := 1; i < len(p.Args); i++ {
		a := p.Args[i]
		switch {
		case a == "-V":
			p.Errorf("%s %s (%s) %s", versions[name], time.Now().In(env.Zone(zoneName)).Format("01/02/06 15:04:05"), "u1f", machine)
			return 0
		case a == "-o" && i+1 < len(p.Args):
			i++
			out = p.Args[i]
		case strings.HasPrefix(a, "-"):
		default:
			sources = append(sources, a)
		}
	}
	if len(sources) == 0 {
		p.Errorf("%s: no files specified", name)
		return 1
	}
	for _, s := range sources {
		data, err := p.Sh.FS.ReadFile(p.Abs(s))
		if err != nil {
			p.Errorf("%s: cannot open %s: No such file or directory", name, s)
			return 1
		}
		if name == "cc" || name == "CC" {
			if strings.Contains(string(data), "<linux/") || strings.Contains(string(data), "<sys/epoll.h>") {
				p.Errorf("\"%s\", line 1: error: could not open include file %q", s, includeOf(string(data)))
				return 1
			}
		}
	}
	size := int64(180224 + 4096*len(sources))
	if err := p.Sh.FS.WriteFile(p.Abs(out), crayExec(size), 0o755, false); err != nil {
		p.Errorf("segldr: cannot create %s: Permission denied", out)
		return 1
	}
	return 0
}

func includeOf(src string) string {
	for line := range strings.SplitSeq(src, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "#include"); ok {
			rest = strings.TrimSpace(rest)
			if strings.HasPrefix(rest, "<linux/") || rest == "<sys/epoll.h>" {
				return strings.Trim(rest, "<>")
			}
		}
	}
	return "linux/types.h"
}

// crayExec returns a whole Cray a.out of size bytes.
func crayExec(size int64) []byte {
	b := make([]byte, size)
	copy(b, crayExecHeader(size))
	return b
}

func (e *Env) cmdOutbound(ctx context.Context, p *shell.Proc) int {
	name := path.Base(p.Args[0])
	if code, ok := p.Netcat(ctx); ok {
		return code
	}
	if e.OnOutbound != nil {
		e.OnOutbound(name, p.Args[1:])
	}
	switch name {
	case "telnet", "ftp", "tftp":
		if len(p.Args) < 2 {
			p.Printf("%s> ", name)
			return 0
		}
		p.Printf("Trying...\n")
		p.Errorf("%s: connect: Connection timed out", name)
	case "ssh", "scp":
		host := "host"
		if len(p.Args) > 1 {
			host = p.Args[len(p.Args)-1]
		}
		p.Errorf("ssh: connect to host %s port 22: Connection timed out", host)
	default:
		p.Errorf("%s: connect: Connection timed out", name)
	}
	return 1
}

// cmdDaemon answers a boot daemon run again from the shell.
func cmdDaemon(_ context.Context, p *shell.Proc) int {
	name := path.Base(p.Args[0])
	if p.Sh.FS.User != "root" {
		p.Errorf("%s: Permission denied", name)
		return 1
	}
	p.Errorf("%s: already running", name)
	return 1
}

var machids = []string{
	"crayxmp", "crayymp", "crayympe", "crayympel", "crayc90", "crayj90", "crayts", "crayt3d", "crayt3e",
	"pdp11", "sparc", "sun", "u370", "u3b", "u3b5", "vax",
}

// cmdMachid is machid(1): each name is true only on its own hardware.
func cmdMachid(_ context.Context, p *shell.Proc) int {
	if path.Base(p.Args[0]) == "crayj90" {
		return 0
	}
	return 1
}
