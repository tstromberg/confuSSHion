package netbsdvax

import (
	"context"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Commands returns the map of native NetBSD 10.1/vax commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 140)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	portable := solaris11.PortableCommands()
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	reg(shell.POSIXSh, "/bin/sh", "/bin/ksh", "/bin/csh")
	if fn := portable["chown"]; fn != nil {
		reg(fn, "/sbin/chown")
	}
	reg(debianriscv.CmdLs, "/bin/ls")
	reg(debianriscv.CmdStat, "/usr/bin/stat")
	reg(debianriscv.CmdGNUTar, "/bin/tar", "/bin/pax")
	reg(solaris11.CmdBSDChecksum, "/usr/bin/md5", "/usr/bin/sha1", "/usr/bin/sha256", "/usr/bin/sha512")
	reg(solaris11.NewSshdCommand(e.Info().SSHBanner), "/usr/sbin/sshd")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "bsd"), "/sbin/ping")

	reg(e.cmdUname, "/usr/bin/uname")
	reg(cmdWhich, "/usr/bin/which", "/bin/which")
	reg(e.cmdHostname, "/bin/hostname")
	reg(e.cmdSysctl, "/sbin/sysctl")
	reg(cmdDmesg, "/sbin/dmesg")
	reg(cmdVmstat, "/usr/bin/vmstat")
	reg(e.cmdUptime, "/usr/bin/uptime")
	reg(e.cmdW, "/usr/bin/w")
	reg(e.cmdWho, "/usr/bin/who")
	reg(e.cmdID, "/usr/bin/id")
	reg(e.cmdPs, "/bin/ps")
	reg(e.cmdTop, "/usr/bin/top")
	reg(e.cmdPgrepPkill, "/usr/bin/pgrep", "/usr/bin/pkill")
	reg(cmdDf, "/bin/df")
	reg(cmdMount, "/sbin/mount")
	reg(cmdUmount, "/sbin/umount")
	reg(cmdDisklabel, "/sbin/disklabel")
	reg(cmdDkctl, "/sbin/dkctl")
	reg(cmdSwapctl, "/sbin/swapctl")
	reg(cmdDrvctl, "/sbin/drvctl")
	reg(cmdPstat, "/usr/sbin/pstat")
	reg(e.cmdIfconfig, "/sbin/ifconfig")
	reg(e.cmdRoute, "/sbin/route")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(e.cmdSockstat, "/usr/bin/sockstat")
	reg(cmdNpfctl, "/sbin/npfctl")
	reg(cmdPkgInfo, "/usr/sbin/pkg_info")
	reg(cmdPkgin, "/usr/pkg/bin/pkgin")
	reg(e.cmdService, "/usr/sbin/service")
	reg(cmdPasswd, "/usr/bin/passwd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBMasterPasswd, DefaultHome: "/home", DefaultShell: "/bin/sh",
		DefaultGroup: "users", HashPrefix: "$sha1$24000$", GroupPasswd: "*", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/useradd")
	reg(shell.NewUsermodCmd(uadm), "/usr/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/usr/sbin/groupadd", "/usr/sbin/groupdel")
	reg(shell.NewBSDUserCmd(uadm), "/usr/sbin/user", "/usr/sbin/group")
	reg(e.cmdSu, "/usr/bin/su")
	reg(cmdPower, "/sbin/reboot", "/sbin/halt", "/sbin/shutdown")

	xferCfg := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "NetBSD-ftp/20240201", CurlUA: "curl/8.10.1",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/pkg/bin/wget", "/usr/bin/ftp")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/pkg/bin/curl")
	reg(e.mt.HttpdCommand(), e.mt.Httpd)
	reg(e.cmdOutboundStub, "/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/telnet", "/usr/bin/nc")
	return cmds
}

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM, showP bool
	anyFlag := false
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		for _, ch := range arg[1:] {
			anyFlag = true
			switch ch {
			case 'a':
				showS, showN, showR, showV, showM = true, true, true, true, true
			case 's':
				showS = true
			case 'n':
				showN = true
			case 'r':
				showR = true
			case 'v':
				showV = true
			case 'm':
				showM = true
			case 'p':
				showP = true
			default:
				proc.Errorf("uname: unknown option -- %c", ch)
				return 1
			}
		}
	}
	if !anyFlag {
		showS = true
	}
	var parts []string
	if showS {
		parts = append(parts, "NetBSD")
	}
	if showN {
		parts = append(parts, e.Config.Hostname)
	}
	if showR {
		parts = append(parts, kernelRelease)
	}
	if showV {
		parts = append(parts, kernelVersion)
	}
	if showM {
		parts = append(parts, "vax")
	}
	if showP && !showM {
		parts = append(parts, "vax")
	}
	proc.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

// cmdWhich implements NetBSD 10 which(1) (usr.bin/whereis/whereis.c): silent on
// missing commands, returning 3 when none match, 2 on partial matches, 0 when all match.
func cmdWhich(_ context.Context, p *shell.Proc) int {
	all := false
	args := p.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && args[0] != "-" {
		if args[0] == "--" {
			args = args[1:]
			break
		}
		for _, c := range args[0][1:] {
			switch c {
			case 'a':
				all = true
			case 'p':
			default:
				p.Errorf("Usage: which [-ap] program [...]")
				return 1
			}
		}
		args = args[1:]
	}
	if len(args) == 0 {
		p.Errorf("Usage: which [-ap] program [...]")
		return 1
	}
	pathEnv := p.Sh.Vars["PATH"]
	if pathEnv == "" {
		pathEnv = "/sbin:/usr/sbin:/bin:/usr/bin:/usr/pkg/sbin:/usr/pkg/bin:/usr/local/bin"
	}
	dirs := strings.Split(pathEnv, ":")
	found := 0
	for _, name := range args {
		if strings.HasPrefix(name, "/") {
			if st, err := p.Sh.FS.Stat(name); err == nil && !st.Mode.IsDir() && st.Mode&0o111 != 0 {
				p.Printf("%s\n", name)
				found++
			}
			continue
		}
		matched := false
		for _, dir := range dirs {
			if dir == "" {
				dir = "."
			}
			cand := path.Join(dir, name)
			if st, err := p.Sh.FS.Stat(cand); err == nil && !st.Mode.IsDir() && st.Mode&0o111 != 0 {
				p.Printf("%s\n", cand)
				if !matched {
					found++
					matched = true
				}
				if !all {
					break
				}
			}
		}
	}
	switch {
	case found == 0:
		return 3
	case found >= len(args):
		return 0
	default:
		return 2
	}
}

func (e *Env) cmdSysctl(_ context.Context, p *shell.Proc) int {
	vals := map[string]string{
		"kern.ostype":     "NetBSD",
		"kern.osrelease":  kernelRelease,
		"kern.version":    kernelVersion,
		"kern.hostname":   e.Config.Hostname,
		"hw.machine":      "vax",
		"hw.machine_arch": "vax",
		"hw.model":        "VAXstation 4000/90",
		"hw.ncpu":         "1",
		"hw.physmem":      "67108864",
		"hw.physmem64":    "67108864",
		"hw.usermem":      "54288384",
		"hw.usermem64":    "54288384",
		"hw.pagesize":     "4096",
		"hw.disknames":    "sd0",
	}
	getVal := func(k string) (string, bool) {
		if v, ok := p.Sh.FS.Meta("sysctl:" + k); ok {
			return v, true
		}
		v, ok := vals[k]
		return v, ok
	}
	if slices.Contains(p.Args[1:], "-a") || len(p.Args) == 1 {
		keys := []string{
			"kern.ostype", "kern.osrelease", "kern.version", "kern.hostname",
			"hw.machine", "hw.machine_arch", "hw.model", "hw.ncpu", "hw.physmem", "hw.usermem", "hw.pagesize", "hw.disknames",
		}
		for _, k := range keys {
			v, _ := getVal(k)
			p.Printf("%s = %s\n", k, v)
		}
		return 0
	}
	valOnly := slices.Contains(p.Args[1:], "-n")
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if k, v, isWrite := strings.Cut(arg, "="); isWrite {
			oldVal, ok := getVal(k)
			if !ok {
				p.Errorf("sysctl: second level name %s is invalid", k)
				return 1
			}
			p.Sh.FS.SetMeta("sysctl:"+k, v)
			p.Printf("%s: %s -> %s\n", k, oldVal, v)
			continue
		}
		if v, ok := getVal(arg); ok {
			if valOnly {
				p.Printf("%s\n", v)
			} else {
				p.Printf("%s = %s\n", arg, v)
			}
			continue
		}
		p.Errorf("sysctl: second level name %s is invalid", arg)
		return 1
	}
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	p.Printf("%s", dmesgText())
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf(" procs    memory      page                       disks   faults      cpu\n")
	p.Printf(" r b      avm    fre  flt  re  pi   po   fr   sr s0        in   sy  cs us sy id\n")
	p.Printf(" 0 0    18420  34120    8   0   0    0    0    0  1       112   84  42  1  2 97\n")
	return 0
}

func (e *Env) printUptime(p *shell.Proc) {
	dur := max(time.Since(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	p.Printf(" %s  up %d days, %2d:%02d, 1 user, load averages: 0.12, 0.08, 0.05\n",
		time.Now().UTC().Format("3:04PM"), days, hours, mins)
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			p.Errorf("uptime: unknown option -- %c\nusage: uptime", arg[1])
			return 1
		}
	}
	e.printUptime(p)
	return 0
}

func (e *Env) cmdW(_ context.Context, p *shell.Proc) int {
	e.printUptime(p)
	p.Printf("USER    TTY FROM             LOGIN@  IDLE WHAT\n")
	p.Printf("%-7s pts %-16s %s     0 w\n", p.Sh.FS.User, env.SubnetJumpIP(e.Config.IPv4, "10.10.4.2"), time.Now().UTC().Format("3:04PM"))
	return 0
}

func (e *Env) cmdWho(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s pts/0    %s (%s)\n", p.Sh.FS.User, time.Now().UTC().Format("Jan _2 15:04"), env.SubnetJumpIP(e.Config.IPv4, "10.10.4.2"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
}

type procRow struct {
	user, tty, stat, cmd, args string
	pid, vsz, rss              int
}

func (e *Env) procList(p *shell.Proc) []procRow {
	rows := []procRow{
		{pid: 1, user: "root", vsz: 1624, rss: 780, tty: "?", stat: "Is", cmd: "init", args: "/sbin/init"},
		{pid: 184, user: "root", vsz: 2412, rss: 1120, tty: "?", stat: "Ss", cmd: "syslogd", args: "/usr/sbin/syslogd -s"},
		{
			pid: 312, user: "root", vsz: 4820, rss: 2340, tty: "?", stat: "Is",
			cmd: "sshd", args: "sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups",
		},
		{pid: 388, user: "root", vsz: 1840, rss: 940, tty: "?", stat: "Is", cmd: "cron", args: "/usr/sbin/cron"},
	}
	ds := e.webDaemons()
	for i := range ds {
		d := &ds[i]
		rows = append(rows, procRow{pid: d.PID, user: d.User, vsz: d.VSZKB, rss: d.RSSKB, tty: "?", stat: "Is", cmd: d.Comm, args: d.Args})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, procRow{pid: vp.PID, user: vp.User, vsz: 4096, rss: 2048, tty: "?", stat: "S", cmd: vp.Cmd, args: vp.Args})
	}
	rows = append(rows,
		procRow{pid: p.Sh.PID, user: p.Sh.FS.User, vsz: 2120, rss: 1180, tty: "pts/0", stat: "Ss", cmd: "sh", args: "-sh"},
		procRow{
			pid: p.PID, user: p.Sh.FS.User, vsz: 1940, rss: 920, tty: "pts/0", stat: "R+",
			cmd: path.Base(p.Path), args: strings.Join(p.Args, " "),
		},
	)
	return rows
}

func (e *Env) cmdPs(_ context.Context, p *shell.Proc) int {
	p.Printf("USER     PID %%CPU %%MEM   VSZ  RSS TTY   STAT STARTED    TIME COMMAND\n")
	for _, r := range e.procList(p) {
		p.Printf("%-8s %3d  0.0  1.5 %5d %4d %-5s %-4s 10:00AM 0:00.12 %s\n",
			r.user, r.pid, r.vsz, r.rss, r.tty, r.stat, r.args)
	}
	return 0
}

func (e *Env) cmdTop(_ context.Context, p *shell.Proc) int {
	rows := e.procList(p)
	dur := max(time.Since(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	secs := int((dur % time.Minute) / time.Second)
	p.Printf("load averages:  0.12,  0.08,  0.05;               up %d+%02d:%02d:%02d        %s\n",
		days, hours, mins, secs, time.Now().UTC().Format("15:04:05"))
	p.Printf("%d processes: 1 runnable, %d sleeping\n", len(rows), len(rows)-1)
	p.Printf("Memory: 18M Act, 4200K Inact, 6800K Wired, 34M Free\n")
	p.Printf("Swap: 89M Total, 89M Free\n\n")
	p.Printf("  PID USERNAME PRI NICE   SIZE   RES STATE      TIME   WCPU    CPU COMMAND\n")
	for _, r := range rows {
		p.Printf("%5d %-8s  85    0 %5dK %4dK wait       0:00  0.00%%  0.00%% %s\n",
			r.pid, r.user, r.vsz, r.rss, r.cmd)
	}
	return 0
}

func (e *Env) cmdPgrepPkill(_ context.Context, p *shell.Proc) int {
	rows := e.procList(p)
	procs := make([]solaris11.ProcessInfo, len(rows))
	for i, r := range rows {
		procs[i] = solaris11.ProcessInfo{PID: r.pid, Cmd: r.cmd, Args: r.args}
	}
	return solaris11.RunPgrepPkill(p, procs)
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-l") {
		p.Printf("le0 lo0\n")
		return 0
	}
	var iface string
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			iface = arg
			break
		}
	}
	printLe0 := func() {
		p.Printf("le0: flags=0x8863<UP,BROADCAST,NOTRAILERS,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"+
			"\taddress: %s\n\tinet %s/24 broadcast 10.10.4.255 flags 0\n",
			defaultMAC, e.Config.IPv4)
	}
	printLo0 := func() {
		p.Printf("lo0: flags=0x8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 33624\n\tinet 127.0.0.1/8 flags 0\n")
	}
	switch iface {
	case "":
		printLe0()
		printLo0()
	case "le0":
		printLe0()
	case "lo0":
		printLo0()
	default:
		p.Errorf("ifconfig: SIOCGIFFLAGS %s: Device not configured", iface)
		return 1
	}
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("Routing tables\n\nInternet:\nDestination        Gateway            Flags    Refs      Use    Mtu Interface\n")
	p.Printf("default            %-18s UG          -        -      -  le0\n", e.Config.Gateway)
	p.Printf("10.10.4/24         link#1             UC          -        -      -  le0\n")
	p.Printf("127/8              127.0.0.1          UGRS        -        -  33624  lo0\n")
	p.Printf("127.0.0.1          lo0                UHl         -        -  33624  lo0\n")
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	var routeFlag, ifaceFlag bool
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			if strings.ContainsRune(arg, 'r') {
				routeFlag = true
			}
			if strings.ContainsRune(arg, 'i') {
				ifaceFlag = true
			}
		}
	}
	if routeFlag {
		return e.cmdRoute(context.Background(), p) //nolint:contextcheck // pure print helper
	}
	if ifaceFlag {
		p.Printf("Name  Mtu   Network       Address               Ipkts Ierrs    Opkts Oerrs Colls\n")
		p.Printf("le0   1500  <Link>        %s      18421     0    14209     0     0\n", defaultMAC)
		p.Printf("le0   1500  10.10.4/24    %-21s 18421     0    14209     0     0\n", e.Config.IPv4)
		p.Printf("lo0   33624 <Link>                                412     0      412     0     0\n")
		p.Printf("lo0   33624 127/8         127.0.0.1               412     0      412     0     0\n")
		return 0
	}
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.10.4.2")
	p.Printf("Active Internet connections (including servers)\n")
	p.Printf("Proto Recv-Q Send-Q  Local Address          Foreign Address        State\n")
	p.Printf("tcp        0      0  *.22                   *.*                    LISTEN\n")
	ls := webapp.Listeners(e.webDaemons())
	for i := range ls {
		l := &ls[i]
		p.Printf("tcp        0      0  %-22s *.*                    LISTEN\n", "*."+strconv.Itoa(l.Port))
	}
	p.Printf("tcp        0      0  %-22s %-22s ESTABLISHED\n", e.Config.IPv4+".22", jumpIP+".51204")
	return 0
}

func cmdNpfctl(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "show" {
		if data, err := p.Sh.FS.ReadFile("/etc/npf.conf"); err == nil {
			p.Printf("# filtering:\tactive\n%s", string(data))
			return 0
		}
	}
	p.Printf("filtering:\tactive\nconfig:\t\tloaded\n")
	return 0
}

func cmdPkgInfo(_ context.Context, p *shell.Proc) int {
	p.Printf("pkgin-23.8.1        Apt / yum like tool for managing pkgsrc binary packages\n")
	p.Printf("curl-8.10.1         Client that groks URLs\n")
	p.Printf("apache-2.4.62       Apache HTTP (Web) server, version 2.4\n")
	p.Printf("perl-5.40.0         Practical Extraction and Report Language\n")
	return 0
}

func cmdPkgin(_ context.Context, p *shell.Proc) int {
	p.Printf("nothing to do.\n")
	return 0
}

func (e *Env) cmdService(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 3 && p.Args[2] == "status" {
		switch p.Args[1] {
		case "sshd":
			p.Printf("sshd is running as pid 312.\n")
		case "syslogd":
			p.Printf("syslogd is running as pid 184.\n")
		case "cron":
			p.Printf("cron is running as pid 388.\n")
		case "apache":
			p.Printf("apache is running as pid %d.\n", e.mt.PIDs[0])
		case "npf":
			p.Printf("npf is active.\n")
		default:
			p.Errorf("%s does not exist in /etc/rc.d or the local startup directories", p.Args[1])
			return 1
		}
		return 0
	}
	p.Printf("sshd\nsyslogd\ncron\nnpf\nnetwork\napache\n")
	return 0
}

// cmdSockstat lists sockets as sockstat(1) does: the listeners, plus the
// session's own connection unless -l is given.
func (e *Env) cmdSockstat(_ context.Context, p *shell.Proc) int {
	listenOnly := slices.ContainsFunc(p.Args[1:], func(a string) bool { return strings.HasPrefix(a, "-") && strings.Contains(a, "l") })
	p.Printf("USER     COMMAND    PID   FD PROTO  LOCAL ADDRESS         FOREIGN ADDRESS\n")
	row := func(user, cmd string, pid, fd int, local, foreign string) {
		p.Printf("%-8s %-10s %-5d %2d %-6s %-21s %s\n", user, cmd, pid, fd, "tcp", local, foreign)
	}
	if !listenOnly {
		row("root", "sshd", 4120, 4, e.Config.IPv4+".22", env.SubnetJumpIP(e.Config.IPv4, "10.10.4.2")+".51204")
	}
	ls := webapp.Listeners(e.webDaemons())
	for i := range ls {
		l := &ls[i]
		row(l.Daemon.User, l.Daemon.Comm, l.Daemon.PID, 3, "*."+strconv.Itoa(l.Port), "*.*")
	}
	row("root", "sshd", 312, 3, "*.22", "*.*")
	return 0
}

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	return shell.RunPasswd(p, "")
}

func (e *Env) cmdSu(ctx context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	login, preserve, keepDir := false, false, false
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-", "-l":
			login = true
		case "-m":
			preserve = true
		case "-d":
			login, keepDir = true, true
		case "-f", "-K": // no csh startup or Kerberos state is simulated
		default:
			p.Errorf("usage: su [-dfKlm] [login [shell arguments]]")
			return 1
		}
		args = args[1:]
	}
	target := "root"
	if len(args) > 0 {
		target = args[0]
		args = args[1:]
	}
	usr, known := e.LookupPersonaUser(target)
	if !known {
		p.Errorf("su: unknown login %s", target)
		return 1
	}
	caller, ok := shell.ResolveIDFromFS(p.Sh.FS, p.Sh.FS.User)
	if !ok || caller.UID != 0 {
		p.Errorf("su: Sorry")
		return 1
	}
	vars := maps.Clone(p.Env)
	dir := p.Sh.Dir
	if login {
		vars = e.InitialEnv(usr.Name)
		if !keepDir {
			dir = usr.Home
		}
	}
	if !preserve {
		vars["HOME"], vars["SHELL"] = usr.Home, usr.Shell
		if usr.UID != 0 || login {
			vars["USER"], vars["LOGNAME"] = usr.Name, usr.Name
		}
		delete(vars, "PS1")
	}
	vars["SU_FROM"] = p.Sh.FS.User
	// Copy the shell context so nested execution retains the terminal and
	// parent-command flush hook, while identity and cwd changes stay local.
	parent := *p.Sh
	parent.FS = &vfs.FS{Base: p.Sh.FS.Base, Over: p.Sh.FS.Over, User: usr.Name, Group: usr.Group}
	parent.Dir = dir
	child := *p
	child.Sh, child.Env = &parent, vars
	child.Args = append([]string{usr.Shell}, args...)
	return shell.POSIXSh(ctx, &child)
}

func cmdPower(_ context.Context, p *shell.Proc) int {
	p.Sh.Exited = true
	return 0
}

func (e *Env) cmdOutboundStub(_ context.Context, p *shell.Proc) int {
	if e.OnOutbound != nil {
		e.OnOutbound(path.Base(p.Args[0]), p.Args[1:])
	}
	p.Errorf("%s: connect to host: Network is unreachable", path.Base(p.Args[0]))
	return 1
}
