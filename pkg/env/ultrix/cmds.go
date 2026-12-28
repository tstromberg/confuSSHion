package ultrix

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Commands returns the map of native DEC ULTRIX V4.5 RISC commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 130)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	portable := solaris11.PortableCommands()
	solaris11.ApplyBSDCoreutils(portable)
	for name, fn := range portable {
		reg(fn, "/bin/"+name, "/usr/bin/"+name, "/usr/ucb/"+name)
	}

	reg(shell.POSIXSh, "/bin/sh", "/bin/sh5")
	reg(shell.CshSh, "/bin/csh")
	if fn := portable["chown"]; fn != nil {
		reg(fn, "/etc/chown")
	}
	reg(debianriscv.CmdUltrixLs, "/bin/ls", "/usr/bin/ls", "/usr/ucb/ls")
	reg(debianriscv.CmdGNUTar, "/bin/tar")
	reg(solaris11.NewSshdCommand(e.Info().SSHBanner), "/usr/local/sbin/sshd")
	reg(solaris11.NewUltrixPingCommand(e.Config.IPv4), "/etc/ping", "/usr/etc/ping")

	reg(e.cmdUname, "/bin/uname")
	reg(e.cmdHostname, "/bin/hostname")
	reg(e.cmdUerf, "/usr/etc/uerf")
	reg(cmdSizer, "/etc/sizer")
	reg(cmdSetld, "/etc/setld")
	reg(cmdPstat, "/etc/pstat")
	reg(cmdVmstat, "/usr/ucb/vmstat")
	reg(cmdIostat, "/usr/bin/iostat", "/usr/ucb/iostat")
	reg(cmdChpt, "/etc/chpt")
	reg(cmdRzdisk, "/etc/rzdisk")
	reg(cmdDmesg, "/etc/dmesg")
	reg(cmdSwapon, "/etc/swapon")
	reg(unixcmd.Uptime(e.host()), "/usr/ucb/uptime")
	reg(unixcmd.Vi(unixcmd.ViClassic), "/usr/ucb/vi", "/usr/ucb/view")
	reg(e.cmdW, "/usr/ucb/w")
	reg(unixcmd.Who(e.host()), "/bin/who")
	reg(e.cmdID, "/bin/id")
	reg(e.cmdPs, "/bin/ps")
	reg(cmdDf, "/bin/df")
	reg(cmdMount, "/etc/mount")
	reg(cmdUmount, "/etc/umount")
	reg(e.cmdIfconfig, "/etc/ifconfig")
	reg(e.cmdRoute, "/etc/route")
	reg(e.cmdNetstat, "/usr/ucb/netstat")
	reg(unixcmd.BSD43Passwd(), "/bin/passwd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBClassicPasswd, DefaultHome: "/usr/users", DefaultShell: "/bin/sh",
		DefaultGroup: "users", GroupPasswd: "*", MinUID: 101,
	}
	reg(shell.NewUseraddCmd(uadm), "/etc/adduser", "/etc/useradd")
	reg(shell.NewUsermodCmd(uadm), "/etc/usermod")
	reg(shell.NewUserdelCmd(uadm), "/etc/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/etc/groupadd")
	reg(unixcmd.Su(unixcmd.SuConfig{Denied: "Sorry", Unknown: "Unknown login: %s", Prompt: "Password:"}), "/bin/su")
	reg(unixcmd.RootPower("%s: NOT super-user", ""), "/etc/reboot", "/etc/halt", "/etc/shutdown")

	xferCfg := solaris11.TransferConfig{Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.9.1"}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/local/bin/wget")
	reg(e.cmdOutboundStub, "/usr/local/bin/ssh", "/usr/local/bin/scp", "/usr/ucb/telnet", "/usr/ucb/ftp")
	return cmds
}

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM bool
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
			default:
				proc.Errorf("uname: illegal option -- %c\nusage: uname [-snrvma]", ch)
				return 1
			}
		}
	}
	if !anyFlag {
		showS = true
	}
	var parts []string
	if showS {
		parts = append(parts, "ULTRIX")
	}
	if showN {
		parts = append(parts, e.Config.Hostname)
	}
	if showR {
		parts = append(parts, "4.5")
	}
	if showV {
		parts = append(parts, "0")
	}
	if showM {
		parts = append(parts, "RISC")
	}
	proc.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func (e *Env) cmdUerf(_ context.Context, p *shell.Proc) int {
	p.Printf("uerf version 4.2-011 (123)\n\n")
	p.Printf("********************************* ENTRY     1. *********************************\n")
	p.Printf("----- EVENT INFORMATION -----\n")
	p.Printf("EVENT CLASS                             OPERATIONAL EVENT\n")
	p.Printf("OS EVENT TYPE                  300.     SYSTEM STARTUP\n")
	p.Printf("EVENT TIME                              %s\n", e.BootTime.Format("Mon Jan _2 15:04:05 2006"))
	p.Printf("MESSAGE                                 ULTRIX V4.5 (Rev. 47) System #1\n")
	p.Printf("                                        real mem  = 67108864\n")
	p.Printf("                                        avail mem = 56844288\n")
	p.Printf("                                        DECstation 5000/240 - KN03-AA\n")
	p.Printf("                                        MIPS R3000A 40MHz (FPU R3010A)\n")
	p.Printf("                                        ln0 at ioasic0 ( %s )\n", defaultMAC)
	p.Printf("                                        asc0 at ioasic0 ( NCR 53C94 SCSI )\n")
	p.Printf("                                        rz0 at asc0 bus 0 target 0 lun 0 (DEC RZ25)\n")
	return 0
}

func cmdSizer(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		switch a {
		case "-m":
			p.Printf("64\n")
			return 0
		case "-v":
			p.Printf("ULTRIX V4.5 (Rev. 47)\n")
			return 0
		case "-r":
			p.Printf("rz0a\n")
			return 0
		case "-b":
			p.Printf("/vmunix\n")
			return 0
		}
	}
	p.Printf("cpu\t\t\"DS5000_300\"\n")
	return 0
}

func cmdSetld(_ context.Context, p *shell.Proc) int {
	subsets := []struct{ id, desc string }{
		{"UDTBASE450", "Base System"},
		{"UDTBIN450", "Additional Commands and Utilities"},
		{"UDTINET450", "TCP/IP Networking Utilities"},
		{"UDTDEV450", "Software Development Utilities"},
		{"UDTMAN450", "Reference Pages"},
	}
	var want []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			want = append(want, a)
		}
	}
	p.Printf("Subset          Status          Description\n")
	p.Printf("------          ------          -----------\n")
	for _, s := range subsets {
		if len(want) > 0 && !slices.Contains(want, s.id) {
			continue
		}
		p.Printf("%-15s installed       %s\n", s.id, s.desc)
	}
	return 0
}

func cmdPstat(_ context.Context, p *shell.Proc) int {
	showTables := false
	showSwap := false
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		if strings.Contains(arg, "T") {
			showTables = true
		}
		if strings.Contains(arg, "s") {
			showSwap = true
		}
	}
	if showTables {
		procCount := 5 + len(shell.ListProcs(p.Sh.FS)) + 3
		p.Printf(" 42/128  files\n")
		p.Printf(" 78/240  gnode\n")
		p.Printf("%3d/96   processes\n", procCount)
		p.Printf("12840/48128 swap\n")
		if !showSwap {
			return 0
		}
	}
	p.Printf("48128k allocated, 12840k used, 35288k available\n")
	return 0
}

func cmdIostat(_ context.Context, p *shell.Proc) int {
	var nums []int
	for _, arg := range p.Args[1:] {
		if n, err := strconv.Atoi(arg); err == nil && n > 0 {
			nums = append(nums, n)
		}
	}
	samples := 1
	if len(nums) >= 2 {
		samples = min(nums[1], 10)
	}
	p.Printf("      tty           rz0             cpu\n")
	p.Printf(" tin tout  bps tps msps  us ni sy id\n")
	for i := range samples {
		if i == 0 {
			p.Printf("   0    4    8   2  0.0   1  0  2 97\n")
		} else {
			p.Printf("   0    2    4   1  0.0   0  0  1 99\n")
		}
	}
	return 0
}

func cmdChpt(_ context.Context, p *shell.Proc) int {
	queryOnly := false
	modifying := false
	var target string
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if strings.Contains(arg, "q") {
				queryOnly = true
			}
			if strings.ContainsAny(arg, "pdav") {
				modifying = true
			}
			continue
		}
		if target == "" {
			target = arg
		}
	}
	if target == "" {
		p.Errorf("usage: chpt [-q | -d | -p<part> <offset> <size>] <raw_device>")
		return 1
	}
	if modifying && !queryOnly && p.Sh.FS.User != "root" {
		p.Errorf("chpt: %s: Permission denied", target)
		return 1
	}
	abs := p.Abs(target)
	if _, err := p.Sh.FS.Stat(abs); err != nil {
		p.Errorf("chpt: %s: No such file or directory", target)
		return 1
	}
	if !strings.HasPrefix(path.Base(abs), "rrz0") && !strings.HasPrefix(path.Base(abs), "rz0") {
		p.Errorf("chpt: %s: Not a SCSI disk device", target)
		return 1
	}
	p.Printf("%s\n", target)
	p.Printf("Current partition table:\n")
	p.Printf("partition     bottom        top       size    overlap\n")
	p.Printf("    a              0      65535      65536    c\n")
	p.Printf("    b          65536     161791      96256    c\n")
	p.Printf("    c              0     832535     832536    a,b,g\n")
	p.Printf("    d              0          0          0\n")
	p.Printf("    e              0          0          0\n")
	p.Printf("    f              0          0          0\n")
	p.Printf("    g         161792     832535     670744    c\n")
	p.Printf("    h              0          0          0\n")
	return 0
}

func cmdRzdisk(_ context.Context, p *shell.Proc) int {
	showGeom := false
	showInq := false
	var target string
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if strings.Contains(arg, "g") {
				showGeom = true
			}
			if strings.Contains(arg, "i") {
				showInq = true
			}
			continue
		}
		if arg == "current" || arg == "default" || arg == "saved" || arg == "changeable" {
			continue
		}
		target = arg
	}
	if target == "" {
		p.Errorf("usage: rzdisk [-g | -i | -c | -f | -r | -s] <raw_device>")
		return 1
	}
	abs := p.Abs(target)
	if _, err := p.Sh.FS.Stat(abs); err != nil {
		p.Errorf("rzdisk: cannot open %s: No such file or directory", target)
		return 1
	}
	if showInq && !showGeom {
		p.Printf("Inquiry data for %s:\n", target)
		p.Printf("  Device type:      0 (Direct-Access)\n")
		p.Printf("  Vendor ID:        DEC\n")
		p.Printf("  Product ID:       RZ25     (C) DEC\n")
		p.Printf("  Firmware rev:     0700\n")
		return 0
	}
	p.Printf("Disk geometry for %s (DEC RZ25):\n", target)
	p.Printf("Number of cylinders:            1492\n")
	p.Printf("Number of heads:                   9\n")
	p.Printf("Sectors per track:                62\n")
	p.Printf("Bytes per sector:                512\n")
	p.Printf("Total logical blocks:         832536\n")
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	data, err := p.Sh.FS.ReadFile("/usr/adm/messages")
	if err != nil {
		p.Errorf("dmesg: cannot open /usr/adm/messages")
		return 1
	}
	_, _ = p.Stdout.Write(data) //nolint:errcheck // stdout writes ignore pipe errors
	return 0
}

func cmdSwapon(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("swapon: permission denied")
		return 1
	}
	if len(p.Args) < 2 {
		p.Errorf("usage: swapon [-a] [name ...]")
		return 1
	}
	if slices.Contains(p.Args[1:], "-a") {
		p.Printf("Adding /dev/rz0b as swap device\n")
		return 0
	}
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if _, err := p.Sh.FS.Stat(p.Abs(arg)); err != nil {
			p.Errorf("swapon: %s: No such file or directory", arg)
			return 1
		}
		p.Printf("Adding %s as swap device\n", arg)
	}
	return 0
}

func cmdUmount(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("umount: must be super-user")
		return 1
	}
	if len(p.Args) < 2 {
		p.Errorf("usage: umount [-a] [special | node]")
		return 1
	}
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		switch arg {
		case "/", "/usr", "/dev/rz0a", "/dev/rz0g":
			p.Errorf("umount: %s: Device busy", arg)
			return 1
		default:
			p.Errorf("umount: %s: not currently mounted", arg)
			return 1
		}
	}
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf(" procs     memory              page            disk       faults      cpu\n")
	p.Printf(" r b w   avm   fre  re at  pi  po  fr  de  sr r0 r1 r2   in   sy  cs us sy id\n")
	_, _, busy := p.Sh.FS.Workload().Snapshot()
	us := 1 + int(busy*96)
	p.Printf(" %d 0 0 14210 38420   0  0   0   0   0   0   0  1  0  0   64  112  38 %2d  2 %2d\n", int(busy+0.5), us, 98-us)
	return 0
}

func (e *Env) cmdW(_ context.Context, p *shell.Proc) int {
	h := e.host()
	users := unixcmd.Users(p)
	p.Printf("%s\n", unixcmd.UptimeLineFor(h, p, users))
	p.Printf("User     tty       login@  idle   JCPU   PCPU  what\n")
	if users == 0 {
		return 0
	}
	p.Printf("%-8s ttyp0     %s         0      0      0  w\n", p.Sh.FS.User, h.Login(p).Format("3:04pm"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunIDCompact(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
}

func (e *Env) cmdPs(_ context.Context, p *shell.Proc) int {
	allProcs, allUsers, noTTY, userFmt, long := false, false, false, false, false
	for _, arg := range p.Args[1:] {
		clean := strings.TrimPrefix(arg, "-")
		for i := range len(clean) {
			switch clean[i] {
			case 'e', 'A':
				allProcs = true
			case 'a':
				allUsers = true
			case 'x':
				noTTY = true
			case 'u':
				userFmt = true
			case 'l':
				long = true
			default:
			}
		}
	}
	type uRow struct {
		user, tty, stat, tm, cmd string
		pid, sz, rss             int
		mem                      float64
	}
	cpu := map[int]float64{}
	parents := map[int]int{42: 1, 84: 1, 112: 1, 140: 1, p.Sh.PID: p.Sh.PID - 1, p.PID: p.Sh.PID}
	curUser := p.Sh.FS.User
	sshdSessPID := max(p.Sh.PID-1, 141)
	loginShell := "-sh"
	if usr, ok := e.LookupPersonaUser(curUser); ok && usr.Shell != "" {
		loginShell = "-" + path.Base(usr.Shell)
	}
	all := []uRow{
		{"root", "?", "I", "0:04", "/etc/init -", 1, 412, 248, 0.4},
		{"root", "?", "S", "0:12", "/etc/update", 42, 310, 184, 0.3},
		{"root", "?", "I", "0:02", "/etc/syslogd", 84, 512, 290, 0.5},
		{"root", "?", "I", "0:01", "/usr/etc/inetd", 112, 480, 260, 0.4},
		{"root", "?", "I", "0:06", "/usr/local/sbin/sshd", 140, 1420, 840, 1.2},
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		state, elapsed := cmp.Or(vp.State, "S"), fmt.Sprintf("%d:%02d", int(vp.CPU.Minutes()), int(vp.CPU.Seconds())%60)
		rss := cmp.Or(vp.RSSKB, 512)
		all = append(all, uRow{vp.User, "?", state, elapsed, vp.Args, vp.PID, rss * 2, rss, float64(rss) * 100 / 65536})
		cpu[vp.PID], parents[vp.PID] = vp.CPUPct, vp.PPID
	}
	all = append(all,
		uRow{curUser, "?", "S", "0:00", "sshd: " + curUser + "@ttyp0", sshdSessPID, 1480, 880, 1.2},
		uRow{curUser, "p0", "S", "0:00", loginShell, p.Sh.PID, 640, 380, 0.6},
		uRow{curUser, "p0", "R", "0:00", strings.Join(p.Args, " "), p.PID, 420, 240, 0.4},
	)
	hasScope := allUsers || noTTY
	var rows []uRow
	for _, r := range all {
		var keep bool
		switch {
		case allProcs || (allUsers && noTTY):
			keep = true
		case hasScope:
			userOK := allUsers || r.user == curUser
			ttyOK := noTTY || r.tty != "?"
			keep = userOK && ttyOK
		default:
			keep = r.user == curUser && r.tty == "p0"
		}
		if keep {
			rows = append(rows, r)
		}
	}
	if long {
		p.Printf("  PID  PPID   SZ  RSS TT STAT  TIME COMMAND\n")
		for _, r := range rows {
			p.Printf("%5d %5d %4d %4d %-2s %-4s %5s %s\n", r.pid, parents[r.pid], r.sz, r.rss, r.tty, r.stat, r.tm, r.cmd)
		}
		return 0
	}
	if userFmt {
		p.Printf("USER       PID %%CPU %%MEM   SZ  RSS TT STAT  TIME COMMAND\n")
		for _, r := range rows {
			p.Printf("%-8s %5d %4.1f  %3.1f %4d %4d %-2s %-4s %5s %s\n", r.user, r.pid, cpu[r.pid], r.mem, r.sz, r.rss, r.tty, r.stat, r.tm, r.cmd)
		}
		return 0
	}
	p.Printf("  PID TT STAT  TIME COMMAND\n")
	for _, r := range rows {
		p.Printf("%5d %-2s %-4s %5s %s\n", r.pid, r.tty, r.stat, r.tm, r.cmd)
	}
	return 0
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	showInodes := false
	var operands []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			operands = append(operands, arg)
			continue
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 'i':
				showInodes = true
			case 't':
				if i+1 < len(p.Args) {
					i++
				}
			default:
				// Authentic ULTRIX 4.5 df rejects GNU -h!
				p.Errorf("df: illegal option -- %c\nusage: df [ -i ] [ -t type ] [ file | file_system ... ]", ch)
				return 1
			}
		}
	}
	type dfRow struct {
		dev, mount, plain, inodes string
	}
	rows := []dfRow{
		{"/dev/rz0a", "/", "/dev/rz0a        31671   18420   10084    65%  /\n", "/dev/rz0a        31671   18420   10084    65%    2140   14244    13% /\n"},
		{"/dev/rz0g", "/usr", "/dev/rz0g       324180  142810  148952    49%  /usr\n", "/dev/rz0g       324180  142810  148952    49%   18420  145420    11% /usr\n"},
	}
	var selected []dfRow
	if len(operands) == 0 {
		selected = rows
	} else {
		for _, op := range operands {
			abs := p.Abs(op)
			if _, err := p.Sh.FS.Stat(abs); err != nil {
				p.Errorf("%s: No such file or directory", op)
				return 1
			}
			if op == "/dev/rz0g" || abs == "/usr" || strings.HasPrefix(abs, "/usr/") {
				selected = append(selected, rows[1])
			} else {
				selected = append(selected, rows[0])
			}
		}
	}
	if showInodes {
		p.Printf("Filesystem      Total    kbytes  kbytes  %%     iused   ifree  %%iused\n")
		p.Printf("node            kbytes   used    free    used  inodes  inodes inodes Mounted on\n")
		for _, r := range selected {
			p.Printf("%s", r.inodes)
		}
		return 0
	}
	// Classic two-line ULTRIX 4.5 df header.
	p.Printf("Filesystem      Total    kbytes  kbytes  %%\n")
	p.Printf("node            kbytes   used    free    used  Mounted on\n")
	for _, r := range selected {
		p.Printf("%s", r.plain)
	}
	return 0
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	p.Printf("/dev/rz0a on / type ufs (rw)\n")
	p.Printf("/dev/rz0g on /usr type ufs (rw)\n")
	return 0
}

func (e *Env) subnetPrefix() string {
	parts := strings.Split(e.Config.IPv4, ".")
	if len(parts) == 4 {
		return strings.Join(parts[:3], ".")
	}
	return "10.45.0"
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	target := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			target = a
			break
		}
	}
	if target != "" && target != "ln0" && target != "lo0" {
		p.Errorf("ifconfig: ioctl (SIOCGIFFLAGS): no such interface")
		return 1
	}
	if target == "" || target == "ln0" {
		p.Printf("ln0: flags=c63<UP,BROADCAST,NOTRAILERS,RUNNING,DYNPROTO,MULTICAST>\n"+
			"\tinet %s netmask ffffff00 broadcast %s.255 ipmtu 1500\n", e.Config.IPv4, e.subnetPrefix())
	}
	if target == "" || target == "lo0" {
		p.Printf("lo0: flags=c49<UP,LOOPBACK,RUNNING,NOARP,DYNPROTO,MULTICAST>\n" +
			"\tinet 127.0.0.1 netmask ff000000 ipmtu 1536\n")
	}
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("usage: route [ -f ] [ -n ] [ cmd [ args ] ]")
		return 1
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("route: must be super-user")
		return 1
	}
	p.Printf("default %s UG ln0\n", e.Config.Gateway)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") || !strings.Contains(a, "r") {
			continue
		}
		p.Printf("Routing tables\nDestination      Gateway            Flags     Refs     Use  Interface\n")
		p.Printf("default          %-18s UG           2    12480  ln0\n", e.Config.Gateway)
		p.Printf("%-16s %-18s U            4     3120  ln0\n", e.subnetPrefix(), e.Config.IPv4)
		p.Printf("127.0.0.1        127.0.0.1          UH           1      140  lo0\n")
		return 0
	}
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.45.0.2")
	p.Printf("Active Internet connections (including servers)\n")
	p.Printf("Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n")
	p.Printf("tcp        0      0  *.22                   *.*                    LISTEN\n")
	p.Printf("tcp        0      0  %-22s %-22s ESTABLISHED\n", e.Config.IPv4+".22", jumpIP+".48210")
	return 0
}

func (e *Env) cmdOutboundStub(ctx context.Context, p *shell.Proc) int {
	if e.OnOutbound != nil {
		e.OnOutbound(path.Base(p.Args[0]), p.Args[1:])
	}
	if code, ok := p.Netcat(ctx); ok {
		return code
	}
	p.Errorf("%s: connect: Network is unreachable", path.Base(p.Args[0]))
	return 1
}

// host describes this machine to the shared Unix commands: ULTRIX's
// uptime(1) and w(1) are 4.3BSD's.
func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:    unixcmd.BSD43,
		Hostname: e.Config.Hostname,
		Boot:     e.BootTime,
		Load:     [3]float64{0.04, 0.03, 0.01},
		JumpIP:   env.SubnetJumpIP(e.Config.IPv4, "10.45.0.2"),
		BadFlag:  "uptime: illegal option -- %c\nusage: uptime",
		TTY:      "ttyp0",
	}
}
