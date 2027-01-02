package unixware

import (
	"context"
	"fmt"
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

// Commands returns the map of native SCO UnixWare 7.1.4 (SVR5) commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 160)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	portable := posixcmd.PortableCommands()
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/nawk", "/bin/nawk")
	}
	if fn := portable["whoami"]; fn != nil {
		reg(fn, "/usr/ucb/whoami")
	}

	reg(shell.SVR4Sh, "/sbin/sh", "/usr/bin/sh", "/bin/sh")
	reg(shell.Sh, "/usr/bin/ksh", "/bin/ksh")
	reg(shell.CshSh, "/usr/bin/csh", "/bin/csh")
	reg(linuxcmd.CmdLs, "/usr/bin/ls", "/bin/ls")
	reg(linuxcmd.CmdGNUTar, "/usr/bin/tar", "/bin/tar")
	reg(posixcmd.NewSshdCommand(e.Info().SSHBanner), "/usr/sbin/sshd", "/usr/local/sbin/sshd")
	reg(posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingUnixWare), "/usr/sbin/ping", "/etc/ping")
	reg(posixcmd.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "solaris"), "/usr/sbin/traceroute", "/etc/traceroute")

	// Core SVR5 identity & hardware inspection.
	reg(e.cmdUname, "/usr/bin/uname", "/bin/uname")
	reg(e.cmdHostname, "/usr/bin/hostname", "/bin/hostname")
	reg(cmdMemsize, "/sbin/memsize", "/usr/bin/memsize")
	reg(cmdPsrinfo, "/usr/sbin/psrinfo", "/usr/bin/psrinfo")
	reg(e.cmdHw, "/sbin/hw", "/usr/sbin/hw")
	reg(cmdResmgr, "/sbin/resmgr")
	reg(cmdSdiconfig, "/sbin/sdiconfig", "/etc/scsi/sdiconfig")
	reg(cmdFstyp, "/sbin/fstyp", "/usr/sbin/fstyp")
	reg(cmdVxdisk, "/sbin/vxdisk", "/usr/sbin/vxdisk")
	reg(cmdVxprint, "/sbin/vxprint", "/usr/sbin/vxprint")
	reg(cmdIdtune, "/etc/conf/bin/idtune")
	reg(cmdPkginfo, "/usr/bin/pkginfo", "/bin/pkginfo")
	reg(cmdPkgparam, "/usr/bin/pkgparam", "/bin/pkgparam")
	reg(cmdPkgAdminStub, "/usr/sbin/pkgadd", "/usr/sbin/pkgrm", "/usr/sbin/swconfig", "/usr/sbin/custom", "/usr/sbin/scoadmin")

	// Performance, memory, and process monitors.
	reg(cmdSwap, "/usr/sbin/swap", "/sbin/swap")
	reg(cmdSar, "/usr/bin/sar", "/bin/sar")
	reg(cmdVmstat, "/usr/bin/vmstat", "/bin/vmstat")
	reg(cmdIostat, "/usr/bin/iostat", "/bin/iostat")
	reg(cmdMpstat, "/usr/bin/mpstat", "/bin/mpstat")
	reg(e.cmdRtpm, "/usr/bin/rtpm", "/bin/rtpm")
	reg(e.cmdTop, "/usr/local/bin/top", "/usr/bin/top")
	reg(unixcmd.Vi(unixcmd.ViClassic), "/usr/bin/vi", "/usr/bin/view")
	reg(e.cmdPs, "/usr/bin/ps", "/bin/ps", "/usr/ucb/ps")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime", "/bin/uptime", "/usr/ucb/uptime")
	reg(cmdW(h), "/usr/bin/w", "/bin/w", "/usr/ucb/w")
	reg(unixcmd.Who(h), "/usr/bin/who", "/bin/who", "/usr/bin/whodo", "/bin/whodo")
	reg(e.cmdLast, "/usr/bin/last", "/bin/last")
	reg(e.cmdID, "/usr/bin/id", "/bin/id")
	reg(cmdDf, "/usr/bin/df", "/bin/df", "/usr/ucb/df")
	reg(cmdMount, "/sbin/mount", "/usr/sbin/mount")
	reg(cmdUmount, "/sbin/umount", "/usr/sbin/umount")

	// Networking.
	reg(e.cmdIfconfig, "/usr/sbin/ifconfig", "/sbin/ifconfig")
	reg(e.cmdRoute, "/usr/sbin/route", "/sbin/route")
	reg(e.cmdNetstat, "/usr/bin/netstat", "/bin/netstat")
	reg(e.cmdArp, "/usr/sbin/arp", "/usr/bin/arp", "/bin/arp")

	// User & system administration.
	reg(unixcmd.SysVPasswd("passwd: User unknown: %s"), "/usr/bin/passwd", "/bin/passwd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/usr/bin/ksh",
		DefaultGroup: "other", HashPrefix: "$1$uw714$", ShadowGroup: "sys", MinUID: 101,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/useradd")
	reg(shell.NewUsermodCmd(uadm), "/usr/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/usr/sbin/groupadd", "/usr/sbin/groupdel")
	reg(unixcmd.Su(unixcmd.SuConfig{
		Denied: "UX:su: ERROR: Sorry", Unknown: "UX:su: ERROR: Unknown id: %s", Prompt: "Password:",
	}), "/usr/bin/su", "/bin/su")
	reg(unixcmd.RootPower("UX:%s: ERROR: Permission denied", ""),
		"/sbin/shutdown", "/usr/sbin/shutdown", "/sbin/uadmin", "/sbin/init", "/usr/sbin/reboot", "/usr/sbin/halt")

	// Transfers & outbound stubs.
	xferCfg := posixcmd.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound,
		WgetUA: "Wget/1.11.4", CurlUA: "curl/7.19.7 (i386-pc-sysv5uw7.1.4)",
	}
	reg(posixcmd.NewWgetCommand(xferCfg), "/usr/local/bin/wget")
	reg(posixcmd.NewCurlCommand(xferCfg), "/usr/local/bin/curl")
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/local/bin/ssh", "/usr/local/bin/scp", "/usr/bin/telnet", "/bin/telnet", "/usr/bin/ftp", "/bin/ftp")
	return cmds
}

func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Boot:     e.BootTime,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		JumpIP:   env.SubnetJumpIP(e.Config.IPv4, "10.71.4.2"),
		BadFlag:  "UX:uptime: ERROR: Illegal option -- %c\nUX:uptime: TO FIX: Usage: uptime",
		TTY:      "pts/0",
		Addrs:    []string{e.Config.IPv4},
		Load:     [3]float64{0.08, 0.06, 0.04},
		Style:    unixcmd.SysV,
	}
}

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM, showP, showAll, showX bool
	anyFlag := false
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		for _, ch := range arg[1:] {
			anyFlag = true
			switch ch {
			case 'a':
				showAll = true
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
			case 'X':
				showX = true
			default:
				proc.Errorf("UX:uname: ERROR: Illegal option -- %c\nUX:uname: TO FIX: Usage:\n\tuname [-snrvmapX]", ch)
				return 1
			}
		}
	}
	if showX {
		proc.Printf("System = UnixWare\nNode = %s\nRelease = 5\nKernelID = 04/04/28\n"+
			"Machine = Pentium III\nBusType = PCI\nSerial = 2FH014829\nUsers = 500-user\n"+
			"OEM# = 0\nOrigin# = 1\nNumCPU = 2\n", e.Config.Hostname)
		return 0
	}
	if showAll {
		proc.Printf("UnixWare %s 5 7.1.4 i386 x86at SCO UNIX_SVR5\n", e.Config.Hostname)
		return 0
	}
	if !anyFlag {
		showS = true
	}
	var parts []string
	if showS {
		parts = append(parts, "UnixWare")
	}
	if showN {
		parts = append(parts, e.Config.Hostname)
	}
	if showR {
		parts = append(parts, "5")
	}
	if showV {
		parts = append(parts, "7.1.4")
	}
	if showM {
		parts = append(parts, "i386")
	}
	if showP {
		parts = append(parts, "x86at")
	}
	proc.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func cmdMemsize(_ context.Context, p *shell.Proc) int {
	p.Printf("2147483648\n")
	return 0
}

func cmdPsrinfo(_ context.Context, p *shell.Proc) int {
	verbose := slices.Contains(p.Args[1:], "-v")
	bootStr := "05/28/2026 04:12:08"
	if verbose {
		for _, id := range []int{0, 1} {
			p.Printf("Status of processor %d as of: %s\n", id, time.Now().UTC().Format("01/02/2006 15:04:05"))
			p.Printf("  Processor has been on-line since %s.\n", bootStr)
			p.Printf("  The i386 processor operates at 1400 MHz,\n")
			p.Printf("        and has an i387 compatible floating point processor.\n")
		}
		return 0
	}
	p.Printf("0\ton-line   since %s\n", bootStr)
	p.Printf("1\ton-line   since %s\n", bootStr)
	return 0
}

func (e *Env) cmdHw(_ context.Context, p *shell.Proc) int {
	p.Printf("SCO UnixWare 7.1.4 Hardware Configuration (%s)\n", e.Config.Hostname)
	p.Printf("  CPU 0: Intel(R) Pentium(R) III-S 1400MHz (512KB L2) — online\n")
	p.Printf("  CPU 1: Intel(R) Pentium(R) III-S 1400MHz (512KB L2) — online\n")
	p.Printf("  Memory: 2048 MB (2147483648 bytes) ECC SDRAM\n")
	p.Printf("  PCI 0:04.0 ciss0  Compaq Smart Array 5i Controller\n")
	p.Printf("  PCI 0:06.0 net0   Intel PRO/1000 MT Server Adapter (%s)\n", defaultMAC)
	p.Printf("  SCSI c0b0t0d0     COMPAQ LOGICAL VOLUME 36.4GB (sd01)\n")
	return 0
}

func cmdResmgr(_ context.Context, p *shell.Proc) int {
	p.Printf("KEY\tMODNAME\tUNIT\tIPL\tITYPE\tIRQ\tIOADDR\n")
	p.Printf("1\tciss\t0\t5\t4\t11\t0x4000-0x40ff\n")
	p.Printf("2\te1000g\t0\t6\t4\t10\t0x4400-0x443f\n")
	p.Printf("3\tasyc\t0\t7\t1\t4\t0x3f8-0x3ff\n")
	return 0
}

func cmdSdiconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("0:0,7,0: HBA     : (ciss,1) Compaq Smart Array 5i\n")
	p.Printf("  0,0,0: DISK    : COMPAQ  LOGICAL VOLUME  2.66\n")
	return 0
}

func cmdFstyp(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("UX:fstyp: ERROR: Usage: fstyp [-v] special")
		return 1
	}
	target := p.Args[len(p.Args)-1]
	if strings.Contains(target, "stand") {
		p.Printf("bfs\n")
		return 0
	}
	p.Printf("vxfs\n")
	return 0
}

func cmdVxdisk(_ context.Context, p *shell.Proc) int {
	p.Printf("DEVICE       TYPE      DISK         GROUP        STATUS\n")
	p.Printf("c0b0t0d0s0   sliced    rootdisk     rootdg       online\n")
	return 0
}

func cmdVxprint(_ context.Context, p *shell.Proc) int {
	p.Printf("Disk group: rootdg\n\n")
	p.Printf("TY NAME         ASSOC        KSTATE   LENGTH   PLOFFS   STATE    TUTIL0  PUTIL0\n")
	p.Printf("dg rootdg       rootdg       -        -        -        -        -       -\n")
	p.Printf("dm rootdisk     c0b0t0d0s0   -        71096640 -        -        -       -\n")
	p.Printf("v  rootvol      root         ENABLED  16777216 -        ACTIVE   -       -\n")
	p.Printf("v  swapvol      swap         ENABLED  4194304  -        ACTIVE   -       -\n")
	p.Printf("v  varvol       fsgen        ENABLED  16777216 -        ACTIVE   -       -\n")
	p.Printf("v  homevol      fsgen        ENABLED  33347904 -        ACTIVE   -       -\n")
	return 0
}

func cmdIdtune(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 3 && p.Args[1] == "-g" {
		vals := map[string]string{
			"SHMMAX":  "536870912\t536870912\t131072\t1073741824",
			"SHMMNI":  "200\t100\t10\t1000",
			"SEMMNI":  "128\t10\t10\t1000",
			"NOFILES": "2048\t64\t64\t4096",
			"MAXUP":   "256\t80\t15\t4096",
			"NPROC":   "2048\t400\t50\t8192",
		}
		if v, ok := vals[p.Args[2]]; ok {
			p.Printf("%s\n", v)
			return 0
		}
		p.Errorf("UX:idtune: ERROR: Tunable parameter %s is not defined.", p.Args[2])
		return 1
	}
	p.Errorf("UX:idtune: ERROR: Usage: idtune [-f] [-g | -m] name [value]")
	return 1
}

func cmdPkginfo(_ context.Context, p *shell.Proc) int {
	longFmt := slices.Contains(p.Args[1:], "-l")
	var filter []string
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			filter = append(filter, arg)
		}
	}
	matched := 0
	for _, pkg := range installedPackages {
		if len(filter) > 0 && !slices.Contains(filter, pkg.name) {
			continue
		}
		matched++
		if longFmt {
			p.Printf("   PKGINST:  %s\n      NAME:  %s\n  CATEGORY:  %s\n      ARCH:  i386\n   VERSION:  %s\n"+
				"    VENDOR:  The SCO Group, Inc.\n    STATUS:  completely installed\n\n",
				pkg.name, pkg.desc, pkg.cat, pkg.version)
		} else {
			p.Printf("%-12s %-14s %s\n", pkg.cat, pkg.name, pkg.desc)
		}
	}
	if len(filter) > 0 && matched == 0 {
		p.Errorf("UX:pkginfo: ERROR: information for %q was not found", filter[0])
		return 1
	}
	return 0
}

func cmdPkgparam(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("UX:pkgparam: ERROR: Usage: pkgparam pkginst [param ...]")
		return 1
	}
	for _, pkg := range installedPackages {
		if pkg.name == p.Args[1] {
			p.Printf("PKG='%s'\nNAME='%s'\nARCH='i386'\nVERSION='%s'\nCATEGORY='%s'\n",
				pkg.name, pkg.desc, pkg.version, pkg.cat)
			return 0
		}
	}
	p.Errorf("UX:pkgparam: ERROR: unable to locate parameter information for %q", p.Args[1])
	return 1
}

func cmdPkgAdminStub(_ context.Context, p *shell.Proc) int {
	name := path.Base(p.Args[0])
	if p.Sh.FS.User != "root" {
		p.Errorf("UX:%s: ERROR: You must be \"root\" for %s to execute properly.", name, name)
		return 1
	}
	p.Errorf("UX:%s: ERROR: no installation media or package spool specified", name)
	return 1
}

func cmdSwap(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-s") {
		p.Printf("total: 312480k bytes allocated + 64120k reserved = 376600k used, 1720552k available\n")
		return 0
	}
	p.Printf("path                 dev  swaplo   blocks     free\n")
	p.Printf("/dev/swap            76,1      0  4194304  3441104\n")
	return 0
}

func cmdSar(_ context.Context, p *shell.Proc) int {
	now := time.Now().UTC()
	p.Printf("\nUnixWare uw7-srv01 5 7.1.4 i386    %s\n\n", now.Format("01/02/2006"))
	p.Printf("%s    %%usr    %%sys    %%wio   %%idle\n", now.Format("15:04:05"))
	p.Printf("%s       2       3       1      94\n", now.Add(time.Second).Format("15:04:05"))
	p.Printf("\nAverage        2       3       1      94\n")
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf(" procs     memory              page            disk       faults      cpu\n")
	p.Printf(" r b w   swap   free  re  mf pi po fr de sr s0 s1 -- --   in   sy  cs us sy id\n")
	p.Printf(" 0 0 0 1720552 1412096  1   4  0  0  0  0  0  2  0  0  0  142  384 118  2  3 95\n")
	return 0
}

func cmdIostat(_ context.Context, p *shell.Proc) int {
	p.Printf("      tty           c0b0t0d0           cpu\n")
	p.Printf(" tin tout  bps tps  serv  us sy wt id\n")
	p.Printf("   0    8   24   3   2.1   2  3  1 94\n")
	return 0
}

func cmdMpstat(_ context.Context, p *shell.Proc) int {
	p.Printf("CPU minf mjf xcal  intr ithr  csw icsw migr smtx  srw syscl  usr sys  wt idl\n")
	p.Printf("  0    4   0   12   142   42   64    2    4    1    0   204    2   3   1  94\n")
	p.Printf("  1    3   0    9    98   28   54    1    3    1    0   180    1   2   0  97\n")
	return 0
}

func (e *Env) cmdRtpm(_ context.Context, p *shell.Proc) int {
	l := e.host().LoadFor(p.Sh.FS)
	p.Printf("SCO UnixWare 7.1.4 Real-Time Performance Monitor (%s)\n", e.Config.Hostname)
	_, _, busy := p.Sh.FS.Workload().Snapshot()
	usr := max(2, int(busy*96))
	p.Printf("CPUs: 2 (Pentium III-S 1400MHz)  %%usr: %d  %%sys: 3  %%wio: 1  %%idle: %d\n", usr, 96-usr)
	p.Printf("Memory: 2048 MB total, 1379 MB free  Swap: 2048 MB total, 1680 MB free\n")
	p.Printf("Procs: 14 total, 1 running, 13 sleeping  Load avg: %.2f, %.2f, %.2f\n", l[0], l[1], l[2])
	return 0
}

// cmdTop is the unixtop 3.5 build in /usr/local/bin, running interactively on
// a PTY unless -b, -n, or -d 1 is given.
func (e *Env) cmdTop(ctx context.Context, p *shell.Proc) int {
	opts := unixcmd.ParseUnixtopOpts(p.Args[1:], "U")
	def := -1
	if !p.Terminal() {
		def = unixcmd.NominalTopN
	}
	topn := unixcmd.TopCount(p.Args[1:], "dsoU", def)
	return unixcmd.RunMonitor(ctx, p, unixcmd.MonitorConfig{
		Interval:    opts.Delay,
		MaxFrames:   opts.Displays,
		Batch:       opts.Batch,
		AltScreen:   false,
		SupportKeys: true,
		InitialSort: opts.Sort,
		Render: func(st unixcmd.MonitorState) string {
			return e.renderUnixWareTopFrame(p, topn, st)
		},
	})
}

func (e *Env) renderUnixWareTopFrame(p *shell.Proc, topn int, st unixcmd.MonitorState) string {
	vprocs := shell.ListProcs(p.Sh.FS)
	type proc struct {
		user, cmd      string
		pid, size, res int
		cpu            time.Duration
		pct            float64
	}
	procs := []proc{
		{"root", "init", 1, 1120, 540, 8 * time.Second, 0},
		{"root", "vxconfigd", 164, 8640, 4120, 42 * time.Second, 0.05},
		{"root", "syslogd", 192, 1840, 920, 5 * time.Second, 0},
		{"root", "rpcbind", 204, 1620, 810, 3 * time.Second, 0},
		{"root", "inetd", 218, 1480, 740, 2 * time.Second, 0},
		{"root", "cron", 231, 1340, 680, 6 * time.Second, 0},
		{"root", "sshd", 248, 4216, 2140, 14 * time.Second, 0.10},
	}
	for _, vp := range vprocs {
		procs = append(procs, proc{vp.User, path.Base(vp.Cmd), vp.PID, 2048, 1024, 0, 0})
	}
	procs = append(procs, proc{p.Sh.FS.User, "ksh", p.Sh.PID, 2240, 1280, 0, 0})
	// sched, pageout, fsflush, and kmdaemon count but are not shown.
	total := len(procs) + 5
	uDelta, sDelta := unixcmd.MonitorCPUJitter(st.Tick)
	loads := e.host().LoadFor(p.Sh.FS)
	load0 := max(loads[0]+unixcmd.MonitorLoadJitter(st.Tick), 0.0)
	_, _, busy := p.Sh.FS.Workload().Snapshot()
	usr := max(2.0+uDelta, busy*95)
	kern := max(3.0+sDelta, 0.0)
	wait := 1.0
	idle := max(100.0-usr-kern-wait, 0.0)

	var sb strings.Builder
	fmt.Fprintf(&sb, "last pid: %5d;  load averages: %5.2f, %5.2f, %5.2f    %s\n",
		p.PID, load0, loads[1], loads[2], time.Now().UTC().Format("15:04:05"))
	fmt.Fprintf(&sb, "%d processes:%s1 on cpu, %d sleeping\n", total, strings.Repeat(" ", max(4-len(strconv.Itoa(total)), 0)), total-1)
	fmt.Fprintf(&sb, "CPU states: %4.1f%% idle, %4.1f%% user, %4.1f%% kernel, %4.1f%% wait\n", idle, usr, kern, wait)
	sb.WriteString("Memory: 2048M phys, 669M used, 1379M free, 368M swapUsed, 1680M swapFree\n\n")
	sb.WriteString("  PID USERNAME PRI  THR  SIZE   RES STATE   TIME      CPU  COMMAND\n")
	rows := make([]unixcmd.TopRow, 0, len(procs)+1)
	for _, r := range procs {
		rows = append(rows, unixcmd.TopRow{Key: r.pct, Line: fmt.Sprintf("%5d %-8.8s %3d %4d %5s %5s %-5s %6s %8.4f%% %.16s",
			r.pid, r.user, 59, 1, unixcmd.FormatK(r.size), unixcmd.FormatK(r.res), "sleep", unixcmd.FormatTopTime(r.cpu), r.pct, r.cmd)})
	}
	// The default "state" order puts processes on a CPU first.
	rows = append(rows, unixcmd.TopRow{Key: 1000, Line: fmt.Sprintf("%5d %-8.8s %3d %4d %5s %5s %-5s %6s %8.4f%% %.16s",
		p.PID, p.Sh.FS.User, 59, 1, "2480K", "1420K", "oncpu", unixcmd.FormatTopTime(0), max(0.08+uDelta*0.1, 0.0), "top")})
	unixcmd.WriteTopRows(&sb, rows, topn)
	return sb.String()
}

func (e *Env) cmdPs(_ context.Context, p *shell.Proc) int {
	allProcs, allUsers, noTTY, full, bsdUser := false, false, false, false, false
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
			case 'f', 'l':
				full = true
			case 'u':
				bsdUser = true
			default:
			}
		}
	}
	type procRow struct {
		user, stime, tty, timeStr, cmd string
		pid, ppid, sz, rss             int
	}
	bootDate := e.BootTime.Format("Jan_02")
	nowHHMM := time.Now().UTC().Format("15:04:05")
	curUser := p.Sh.FS.User
	sshdSessPID := max(p.Sh.PID-1, 249)
	all := []procRow{
		{"root", bootDate, "?", "0:00", "sched", 0, 0, 0, 0},
		{"root", bootDate, "?", "0:08", "/sbin/init", 1, 0, 1120, 540},
		{"root", bootDate, "?", "0:03", "pageout", 2, 0, 0, 0},
		{"root", bootDate, "?", "0:19", "fsflush", 3, 0, 0, 0},
		{"root", bootDate, "?", "0:04", "kmdaemon", 4, 0, 0, 0},
		{"root", bootDate, "?", "0:42", "/sbin/vxconfigd -m boot", 164, 1, 8640, 4120},
		{"root", bootDate, "?", "0:05", "/usr/sbin/syslogd", 192, 1, 1840, 920},
		{"root", bootDate, "?", "0:03", "/usr/sbin/rpcbind", 204, 1, 1620, 810},
		{"root", bootDate, "?", "0:02", "/usr/sbin/inetd", 218, 1, 1480, 740},
		{"root", bootDate, "?", "0:06", "/usr/sbin/cron", 231, 1, 1340, 680},
		{"root", bootDate, "?", "0:14", "/usr/local/sbin/sshd", 248, 1, 4216, 2140},
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		all = append(all, procRow{vp.User, nowHHMM, "?", "0:00", vp.Args, vp.PID, vp.PPID, max(vp.RSSKB*2, 2048), max(vp.RSSKB, 1024)})
	}
	all = append(all,
		procRow{curUser, nowHHMM, "?", "0:00", fmt.Sprintf("sshd: %s@pts/0", curUser), sshdSessPID, 248, 4320, 2240},
		procRow{curUser, nowHHMM, "pts/0", "0:00", "-ksh", p.Sh.PID, sshdSessPID, 2240, 1280},
		procRow{curUser, nowHHMM, "pts/0", "0:00", strings.Join(p.Args, " "), p.PID, p.Sh.PID, 1420, 820},
	)
	hasScope := allUsers || noTTY
	rows := make([]procRow, 0, len(all))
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
			keep = r.user == curUser && r.tty == "pts/0"
		}
		if keep {
			rows = append(rows, r)
		}
	}

	switch {
	case bsdUser:
		p.Printf("USER       PID %%CPU %%MEM   SZ  RSS TT       S    START     TIME COMMAND\n")
		for _, r := range rows {
			p.Printf("%-8s %5d  0.0  0.1 %4d %4d %-8s S %8s %8s %s\n",
				r.user, r.pid, r.sz, r.rss, r.tty, r.stime, r.timeStr, r.cmd)
		}
	case full || allProcs:
		p.Printf("     UID   PID  PPID  C    STIME TTY      TIME CMD\n")
		for _, r := range rows {
			p.Printf("%8s %5d %5d  0 %8s %-8s %4s %s\n",
				r.user, r.pid, r.ppid, r.stime, r.tty, r.timeStr, r.cmd)
		}
	default:
		p.Printf("   PID TTY      TIME CMD\n")
		for _, r := range rows {
			p.Printf("%6d %-8s %4s %s\n", r.pid, r.tty, r.timeStr, r.cmd)
		}
	}
	return 0
}

func cmdW(h *unixcmd.Host) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		users := unixcmd.Users(p)
		p.Printf("%s\n", unixcmd.UptimeLineFor(h, p, users))
		p.Printf("User     tty           login@  idle   JCPU   PCPU  what\n")
		if users > 0 {
			p.Printf("%-8s pts/0        %s         0      0      0  w\n", p.Sh.FS.User, h.Login(p).Format("3:04pm"))
		}
		return 0
	}
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	jump := env.SubnetJumpIP(e.Config.IPv4, "10.71.4.2")
	now := time.Now().UTC()
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", p.Sh.FS.User, jump, now.Format("Mon Jan _2 15:04"))
	p.Printf("%-8s pts/0        %-16s %s - %s  (00:22)\n", "ops", jump,
		now.Add(-7*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-7*time.Hour+22*time.Minute).Format("15:04"))
	p.Printf("%-8s pts/1        %-16s %s - %s  (01:14)\n", "mhenderson", jump,
		now.Add(-28*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-27*time.Hour+14*time.Minute).Format("15:04"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunIDCompact(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	var kilo, posix, verbose bool
	var operands []string
	endOpts := false
	for _, arg := range p.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for ci := 1; ci < len(arg); ci++ {
				switch arg[ci] {
				case 'k', 'h':
					kilo = true
				case 'P':
					posix = true
				case 'v':
					verbose = true
				default:
				}
			}
			continue
		}
		operands = append(operands, arg)
	}

	type uwMount struct {
		dev, mount              string
		kbTotal, kbUsed, kbFree int64
		pct                     int
		blocks512, files        int64
	}
	allMounts := []uwMount{
		{"/dev/root", "/", 8388608, 3124480, 5264128, 37, 10528256, 912440},
		{"/dev/stand", "/stand", 65536, 18420, 47116, 28, 94232, 1980},
		{"/dev/dsk/c0b0t0d0s3", "/var", 8388608, 2418920, 5969688, 29, 11939376, 984120},
		{"/dev/dsk/c0b0t0d0s4", "/home", 16673952, 6814210, 9859742, 41, 19719484, 1842210},
		{"/proc", "/proc", 0, 0, 0, 0, 0, 2014},
		{"/tmp", "/tmp", 262144, 412, 261732, 1, 523464, 64120},
	}

	var selected []uwMount
	exitCode := 0
	if len(operands) > 0 {
		for _, op := range operands {
			absPath := p.Abs(op)
			if _, err := p.Sh.FS.Stat(absPath); err != nil {
				p.Errorf("UX:df: ERROR: Cannot stat %s: No such file or directory", op)
				exitCode = 1
				continue
			}
			bestIdx := -1
			bestLen := -1
			for idx := range allMounts {
				mp := allMounts[idx].mount
				if absPath == mp || mp == "/" || strings.HasPrefix(absPath, mp+"/") {
					if len(mp) > bestLen {
						bestIdx = idx
						bestLen = len(mp)
					}
				}
			}
			if bestIdx >= 0 {
				selected = append(selected, allMounts[bestIdx])
			}
		}
		if len(selected) == 0 {
			return exitCode
		}
	} else {
		selected = allMounts
	}

	if posix {
		mult := int64(2)
		unitHdr := "512-blocks"
		if kilo {
			mult = 1
			unitHdr = "1024-blocks"
		}
		p.Printf("Filesystem          %11s %8s %9s Capacity  Mounted on\n", unitHdr, "Used", "Available")
		for _, m := range selected {
			if len(operands) == 0 && m.mount == "/proc" {
				continue
			}
			p.Printf("%-19s %11d %8d %9d %7d%%  %s\n", m.dev, m.kbTotal*mult, m.kbUsed*mult, m.kbFree*mult, m.pct, m.mount)
		}
		return exitCode
	}

	if kilo || (path.Base(p.Args[0]) == "df" && verbose) {
		p.Printf("Filesystem            kbytes    used   avail capacity  Mounted on\n")
		for _, m := range selected {
			if len(operands) == 0 && m.mount == "/proc" {
				continue
			}
			p.Printf("%-19s %8d %7d %7d %5d%%    %s\n", m.dev, m.kbTotal, m.kbUsed, m.kbFree, m.pct, m.mount)
		}
		return exitCode
	}
	// Classic SVR5 df prints 512-byte blocks and free inodes.
	for _, m := range selected {
		p.Printf("%-18s (%-17s): %8d blocks %8d files\n", m.mount, m.dev, m.blocks512, m.files)
	}
	return exitCode
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	p.Printf("/ on /dev/root read/write/setuid/mincache=closesync on %s\n", time.Now().UTC().AddDate(0, -6, 0).Format("Mon Jan _2 15:04:05 2006"))
	p.Printf("/stand on /dev/stand read/write/setuid\n")
	p.Printf("/var on /dev/dsk/c0b0t0d0s3 read/write/setuid\n")
	p.Printf("/home on /dev/dsk/c0b0t0d0s4 read/write/setuid\n")
	p.Printf("/proc on /proc read/write\n")
	p.Printf("/tmp on /tmp read/write/swapmax=268435456\n")
	return 0
}

func cmdUmount(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("UX:umount: ERROR: Permission denied")
		return 1
	}
	if len(p.Args) < 2 {
		p.Errorf("UX:umount: ERROR: Usage: umount special | mount-point")
		return 1
	}
	p.Errorf("UX:umount: ERROR: %s busy", p.Args[1])
	return 1
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	target := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			target = a
			break
		}
	}
	if target == "" || target == "lo0" {
		p.Printf("lo0: flags=4049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n" +
			"\tinet 127.0.0.1 netmask ff000000\n")
	}
	if target == "" || target == "net0" {
		p.Printf("net0: flags=4043<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n"+
			"\tinet %s netmask ffffff00 broadcast 10.71.4.255\n"+
			"\tether %s\n", e.Config.IPv4, defaultMAC)
	}
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("default %s UG net0\n", e.Config.Gateway)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") || !strings.Contains(a, "r") {
			continue
		}
		p.Printf("Routing tables\nDestination      Gateway            Flags     Refs     Use  Interface\n")
		p.Printf("default          %-18s UG           4    48210  net0\n", e.Config.Gateway)
		p.Printf("10.71.4          %-18s U            6    12840  net0\n", e.Config.IPv4)
		p.Printf("127.0.0.1        127.0.0.1          UH           2      820  lo0\n")
		return 0
	}
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.71.4.2")
	p.Printf("Active Internet connections (including servers)\n")
	p.Printf("Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n")
	p.Printf("tcp        0      0  *.22                   *.*                    LISTEN\n")
	p.Printf("tcp        0      0  *.23                   *.*                    LISTEN\n")
	p.Printf("tcp        0      0  *.111                  *.*                    LISTEN\n")
	p.Printf("tcp        0      0  %-22s %-22s ESTABLISHED\n", e.Config.IPv4+".22", jumpIP+".51420")
	return 0
}

func (e *Env) cmdArp(_ context.Context, p *shell.Proc) int {
	p.Printf("gw.corp.local (%s) at 00:1b:21:71:04:01 [ether] on net0\n", e.Config.Gateway)
	return 0
}
