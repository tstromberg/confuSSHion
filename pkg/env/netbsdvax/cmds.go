package netbsdvax

import (
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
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
	h := e.host()

	portable := posixcmd.PortableCommands()
	posixcmd.ApplyBSDCoreutils(portable)
	portable["nohup"] = posixcmd.CmdNetBSDNohup
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	reg(shell.AshSh, "/bin/sh")
	reg(shell.POSIXSh, "/bin/ksh")
	reg(shell.CshSh, "/bin/csh")
	if fn := portable["chown"]; fn != nil {
		reg(fn, "/sbin/chown")
	}
	reg(linuxcmd.CmdLs, "/bin/ls")
	reg(freebsdamd64.CmdStat, "/usr/bin/stat")
	reg(linuxcmd.CmdGNUTar, "/bin/tar", "/bin/pax")
	reg(posixcmd.CmdBSDChecksum, "/usr/bin/md5", "/usr/bin/sha1", "/usr/bin/sha256", "/usr/bin/sha512")
	reg(posixcmd.NewSshdCommand(e.Info().SSHBanner), "/usr/sbin/sshd")
	reg(posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingNetBSD), "/sbin/ping")
	reg(posixcmd.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "bsd"), "/usr/sbin/traceroute", "/usr/sbin/traceroute6")

	reg(e.cmdUname, "/usr/bin/uname")
	reg(cmdWhich, "/usr/bin/which", "/bin/which")
	reg(unixcmd.BSDHostname(h, false), "/bin/hostname")
	reg(e.cmdSysctl, "/sbin/sysctl")
	reg(cmdDmesg, "/sbin/dmesg")
	reg(cmdVmstat, "/usr/bin/vmstat")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime")
	reg(unixcmd.BSDW(h, "pts", 16, "0"), "/usr/bin/w")
	reg(unixcmd.Who(h), "/usr/bin/who")
	reg(e.cmdLast, "/usr/bin/last")
	reg(e.cmdID, "/usr/bin/id")
	reg(unixcmd.BSDPS(h, 64<<10, psTTY, e.procList), "/bin/ps")
	reg(e.cmdTop, "/usr/bin/top")
	reg(unixcmd.Vi(unixcmd.ViBSD), "/usr/bin/vi", "/usr/bin/view")
	reg(posixcmd.NewPgrepCommand(e.procList), "/usr/bin/pgrep", "/usr/bin/pkill")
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
	reg(unixcmd.NetBSDPasswd(), "/usr/bin/passwd")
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
	reg(unixcmd.RootPower("%s: Operation not permitted", ""), "/sbin/reboot", "/sbin/halt", "/sbin/shutdown")

	xferCfg := posixcmd.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "NetBSD-ftp/20240201", CurlUA: "curl/8.10.1",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(posixcmd.NewWgetCommand(xferCfg), "/usr/pkg/bin/wget", "/usr/bin/ftp")
	reg(posixcmd.NewCurlCommand(xferCfg), "/usr/pkg/bin/curl")
	reg(e.mt.HttpdCommand(), e.mt.Httpd)
	reg(linuxcmd.NewPerlCmd("5.40.0"), "/usr/pkg/bin/perl")
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/telnet", "/usr/bin/nc")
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
			if p.Sh.FS.User != "root" {
				p.Errorf("sysctl: %s: Operation not permitted", k)
				return 1
			}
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

// host describes this machine to the shared Unix commands.
func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:    unixcmd.BSD,
		Who:      unixcmd.WhoNetBSD,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		Boot:     e.BootTime,
		Load:     [3]float64{0.12, 0.08, 0.05},
		JumpIP:   env.SubnetJumpIP(e.Config.IPv4, "10.10.4.2"),
		BadFlag:  "uptime: unknown option -- %c\nusage: uptime",
	}
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
}

// psTTY is how NetBSD's ps names terminals.
var psTTY = unixcmd.BSDTTY{Header: "TTY", None: "?", Session: "pts/0"}

// procList is the process table ps, top, and pgrep share.
func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	ms := time.Millisecond
	rows := []unixcmd.Proc{
		{PID: 1, User: "root", TTY: "?", Stat: "Is", VSZKB: 1624, RSSKB: 780, CPU: 1210 * ms, Cmd: "init", Args: "/sbin/init"},
		{
			PID: 184, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 2412, RSSKB: 1120, CPU: 3040 * ms,
			Cmd: "syslogd", Args: "/usr/sbin/syslogd -s",
		},
		{
			PID: 312, PPID: 1, User: "root", TTY: "?", Stat: "Is", VSZKB: 4820, RSSKB: 2340, CPU: 2870 * ms,
			Cmd: "sshd", Args: "sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups",
		},
		{PID: 388, PPID: 1, User: "root", TTY: "?", Stat: "Is", VSZKB: 1840, RSSKB: 940, CPU: 640 * ms, Cmd: "cron", Args: "/usr/sbin/cron"},
	}
	ds := e.webDaemons()
	for i := range ds {
		d := &ds[i]
		rows = append(rows, unixcmd.Proc{
			Start: d.Started, User: d.User, TTY: "?", Stat: "Is", Cmd: d.Comm, Args: d.Args,
			CPU: d.CPU, PID: d.PID, PPID: d.PPID, VSZKB: d.VSZKB, RSSKB: d.RSSKB,
		})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, unixcmd.Proc{
			Start: time.Unix(vp.Started, 0), User: vp.User, TTY: "?", Stat: "S", Cmd: vp.Cmd, Args: vp.Args,
			PID: vp.PID, PPID: vp.PPID, VSZKB: 4096, RSSKB: 2048,
		})
	}
	return append(rows, unixcmd.LoginProcs(p, psTTY, "sh", "-sh", 2120, 1180)...)
}

// cmdTop is NetBSD 10's top(1), running interactively on a PTY unless -b, -n,
// or -d 1 is given. The swap line's "/" separators are itoa(-1).
func (e *Env) cmdTop(ctx context.Context, p *shell.Proc) int {
	opts := unixcmd.ParseUnixtopOpts(p.Args[1:], "mpU")
	topn := unixcmd.TopCount(p.Args[1:], "dmpsoU", -1)
	return unixcmd.RunMonitor(ctx, p, unixcmd.MonitorConfig{
		Interval:          opts.Delay,
		MaxFrames:         opts.Displays,
		Batch:             opts.Batch,
		AltScreen:         true,
		SupportKeys:       true,
		InitialSort:       opts.Sort,
		InitialIdleHidden: opts.IdleHidden,
		Render: func(st unixcmd.MonitorState) string {
			return e.renderTopFrame(p, topn, st)
		},
	})
}

func (e *Env) renderTopFrame(p *shell.Proc, topn int, st unixcmd.MonitorState) string {
	rows := unixcmd.WithWorkload(p.Sh.FS, e.procList(p))
	h := e.host()
	uDelta, sDelta := unixcmd.MonitorCPUJitter(st.Tick)
	loads := h.LoadFor(p.Sh.FS)
	load0 := max(loads[0]+unixcmd.MonitorLoadJitter(st.Tick), 0.0)
	us := max(0.0+uDelta, 0.0)
	sy := max(0.3+sDelta, 0.0)
	_, _, busy := p.Sh.FS.Workload().Snapshot()
	us = min(max(us, busy*98), 100-sy)
	id := max(100.0-us-sy, 0.0)

	var sb strings.Builder
	head := fmt.Sprintf("load averages: %5.2f, %5.2f, %5.2f;", load0, loads[1], loads[2])
	// unixtop rounds uptime to the minute by adding 30 seconds.
	head = fmt.Sprintf("%-48s  %s", head, unixcmd.TopUptime(time.Since(e.BootTime)+30*time.Second))
	fmt.Fprintf(&sb, "%-71s%s\n", head, h.Now().Format("15:04:05"))
	totalProcs := max(len(rows)+unixcmd.LiveProcCountDelta(st), 2)
	running := 1
	for _, row := range rows {
		if row.CPUPct > 0 {
			running++
		}
	}
	fmt.Fprintf(&sb, "%d processes: %d sleeping, %d on CPU\n", totalProcs, max(totalProcs-running, 0), running)
	fmt.Fprintf(&sb, "CPU states: %4.1f%% user,  0.0%% nice, %4.1f%% system,  0.0%% interrupt, %4.1f%% idle\n", us, sy, id)
	sb.WriteString("Memory: 18M Act, 4200K Inact, 6800K Wired, 2412K Exec, 9816K File, 34M Free\n")
	sb.WriteString("Swap: 89M Total, 89M Free / Pools: 3108K Used / Network: 1K In, 1K Out\n\n")
	sb.WriteString("  PID USERNAME PRI NICE   SIZE   RES STATE       TIME   WCPU    CPU COMMAND\n")
	var lines []unixcmd.TopRow
	for i := range rows {
		r := &rows[i]
		pri, state, pct := 85, "wait", 0.0
		if r.CPUPct > 0 {
			pri, state, pct = 43, "CPU", r.CPUPct
		}
		if r.PID == p.PID {
			pri, state, pct = 43, "CPU", max(0.05+uDelta*0.1, 0.0)
		}
		lines = append(lines, unixcmd.TopRow{Key: pct, Line: fmt.Sprintf("%5d %-8.8s %3d %4d%7s %5s %-9.9s%7s %5.2f%% %5.2f%% %s",
			r.PID, r.User, pri, 0, unixcmd.FormatK(r.VSZKB), unixcmd.FormatK(r.RSSKB), state,
			unixcmd.FormatTopTime(r.CPU), pct, pct, r.Cmd)})
	}
	unixcmd.WriteTopRows(&sb, lines, topn)
	return sb.String()
}

func (e *Env) subnet24() (prefix, broadcast string) {
	return env.SubnetPrefix(e.Config.IPv4, "10.10.4") + "/24", env.SubnetBroadcast(e.Config.IPv4, "10.10.4")
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	now := time.Now().UTC()
	jumpIP := e.host().From(p)
	p.Printf("%-8s pts/0    %-16s %s   still logged in\n", user, jumpIP, p.Sh.Login.UTC().Format("Mon Jan _2 15:04"))
	p.Printf("ops      pts/0    %-16s %s - %s  (00:22)\n",
		jumpIP, now.Add(-6*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-5*time.Hour-38*time.Minute).Format("15:04"))
	p.Printf("reboot   ~                         %s\n\nwtmp begins %s\n",
		e.BootTime.UTC().Format("Mon Jan _2 15:04"), e.BootTime.UTC().Format("Mon Jan _2 15:04:05 2006"))
	return 0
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
	_, bcast := e.subnet24()
	printLe0 := func() {
		p.Printf("le0: flags=0x8863<UP,BROADCAST,NOTRAILERS,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"+
			"\taddress: %s\n\tinet %s/24 broadcast %s flags 0\n",
			defaultMAC, e.Config.IPv4, bcast)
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
	net24, _ := e.subnet24()
	p.Printf("Routing tables\n\nInternet:\nDestination        Gateway            Flags    Refs      Use    Mtu Interface\n")
	p.Printf("default            %-18s UG          -        -      -  le0\n", e.Config.Gateway)
	p.Printf("%-18s link#1             UC          -        -      -  le0\n", net24)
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
		net24, _ := e.subnet24()
		p.Printf("Name  Mtu   Network       Address               Ipkts Ierrs    Opkts Oerrs Colls\n")
		p.Printf("le0   1500  <Link>        %s      18421     0    14209     0     0\n", defaultMAC)
		p.Printf("le0   1500  %-13s %-21s 18421     0    14209     0     0\n", net24, e.Config.IPv4)
		p.Printf("lo0   33624 <Link>                                412     0      412     0     0\n")
		p.Printf("lo0   33624 127/8         127.0.0.1               412     0      412     0     0\n")
		return 0
	}
	jumpIP := e.host().From(p)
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
	if p.Sh.FS.User != "root" {
		p.Errorf("npfctl: cannot open '/dev/npf': Permission denied")
		return 1
	}
	if len(p.Args) >= 2 && p.Args[1] == "show" {
		if data, err := p.Sh.FS.ReadFile("/etc/npf.conf"); err == nil {
			p.Printf("# filtering:\tactive\n%s", string(data))
			return 0
		}
	}
	p.Printf("filtering:\tactive\nconfig:\t\tloaded\n")
	return 0
}

var netbsdPkgs = []struct {
	name, desc string
}{
	{"pkgin-23.8.1", "Apt / yum like tool for managing pkgsrc binary packages"},
	{"curl-8.10.1", "Client that groks URLs"},
	{"apache-2.4.62", "Apache HTTP (Web) server, version 2.4"},
	{"perl-5.40.0", "Practical Extraction and Report Language"},
}

func cmdPkgInfo(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-V") {
		p.Printf("20240307\n")
		return 0
	}
	var targets []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			targets = append(targets, a)
		}
	}
	if len(targets) > 0 {
		code := 0
		for _, t := range targets {
			found := false
			for _, pkg := range netbsdPkgs {
				if pkg.name == t || strings.HasPrefix(pkg.name, t+"-") {
					p.Printf("%-20s%s\n", pkg.name, pkg.desc)
					found = true
					break
				}
			}
			if !found {
				p.Errorf("pkg_info: can't find package '%s'", t)
				code = 1
			}
		}
		return code
	}
	for _, pkg := range netbsdPkgs {
		p.Printf("%-20s%s\n", pkg.name, pkg.desc)
	}
	return 0
}

func cmdPkgin(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-v") {
		p.Printf("pkgin 23.8.1 (using SQLite 3.45.2)\n")
		return 0
	}
	sub := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			sub = a
			break
		}
	}
	switch sub {
	case "list", "ls":
		for _, pkg := range netbsdPkgs {
			p.Printf("%-20s%s\n", pkg.name, pkg.desc)
		}
		return 0
	case "in", "install", "rm", "remove", "up", "update", "ug", "upgrade", "fug", "full-upgrade", "ar", "autoremove":
		if p.Sh.FS.User != "root" {
			p.Errorf("You don't have enough rights for this operation.")
			return 1
		}
	}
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
		row("root", "sshd", 4120, 4, e.Config.IPv4+".22", e.host().From(p)+".51204")
	}
	ls := webapp.Listeners(e.webDaemons())
	for i := range ls {
		l := &ls[i]
		row(l.Daemon.User, l.Daemon.Comm, l.Daemon.PID, 3, "*."+strconv.Itoa(l.Port), "*.*")
	}
	row("root", "sshd", 312, 3, "*.22", "*.*")
	return 0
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
	return shell.AshSh(ctx, &child)
}
