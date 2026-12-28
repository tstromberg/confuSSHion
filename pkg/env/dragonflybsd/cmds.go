package dragonflybsd

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// metaSnapshots records HAMMER2 snapshots taken during a session.
const metaSnapshots = "hammer2:snapshots"

// psTTY is how DragonFly's ps names terminals: it kept 4.4BSD's "??" for
// processes without one.
var psTTY = unixcmd.BSDTTY{Header: "TT", None: "??", Session: "0"}

// Commands returns the map of native DragonFly BSD 6.4.0-RELEASE commands,
// sharing BSD utilities with the FreeBSD persona (ls, stat, sysctl, pfctl,
// fetch) and POSIX ones via unixcmd, solaris11, debianriscv, and shell.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 160)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	portable := solaris11.PortableCommands()
	solaris11.ApplyBSDCoreutils(portable)
	for name, fn := range portable {
		reg(fn, "/bin/"+name, "/usr/bin/"+name, "/sbin/"+name, "/usr/sbin/"+name, "/usr/local/bin/"+name)
	}
	reg(shell.AshSh, "/bin/sh")
	reg(shell.CshSh, "/bin/csh", "/bin/tcsh")
	reg(shell.Bash, "/usr/local/bin/bash")

	// Shared with FreeBSD, from which DragonFly forked its userland.
	reg(freebsdamd64.CmdLs, "/bin/ls")
	reg(freebsdamd64.CmdStat, "/usr/bin/stat")
	reg(freebsdamd64.CmdJls, "/usr/sbin/jls")
	reg(e.cmdSysctl, "/sbin/sysctl")
	reg(freebsdamd64.NewPfctlCommand("igb0", e.BootTime), "/sbin/pfctl")
	reg(debianriscv.CmdGNUTar, "/usr/bin/tar")
	reg(solaris11.CmdBSDChecksum, "/sbin/md5", "/sbin/sha1", "/sbin/sha256", "/sbin/sha512")

	// Shared unixcmd & solaris11 implementations.
	reg(e.cmdUname, "/usr/bin/uname")
	reg(unixcmd.BSDHostname(h, true), "/bin/hostname")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime")
	reg(unixcmd.Who(h), "/usr/bin/who")
	reg(unixcmd.BSDW(h, "pts/0", 16, "-"), "/usr/bin/w")
	reg(unixcmd.BSDPS(h, memTotalMB<<10, psTTY, e.procList), "/bin/ps")
	reg(solaris11.NewPgrepCommand(e.procList), "/bin/pgrep", "/bin/pkill", "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall")
	reg(unixcmd.Dmesg(dmesgLines()), "/sbin/dmesg")
	reg(e.cmdLast, "/usr/bin/last")
	reg(e.cmdID, "/usr/bin/id")
	reg(solaris11.NewSshdCommand(DefaultSSHBanner), "/usr/sbin/sshd")
	reg(solaris11.CmdCronStub, "/usr/sbin/cron")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "bsd"), "/sbin/ping")
	reg(solaris11.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "bsd"), "/usr/sbin/traceroute", "/usr/sbin/traceroute6")
	listeners := []solaris11.PortListener{{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: sshdPID}}
	listeners = append(listeners, e.webListeners()...)
	reg(solaris11.NewLsofCommand(listeners), "/usr/local/bin/lsof")

	// DragonFly BSD native commands.
	reg(cmdHammer2, "/sbin/hammer2")
	reg(cmdDisklabel64, "/sbin/disklabel64")
	reg(cmdKldstat, "/sbin/kldstat")
	reg(cmdSwapinfo, "/usr/sbin/swapinfo")
	reg(cmdPciconf, "/usr/sbin/pciconf")
	reg(cmdCamcontrol, "/sbin/camcontrol")
	reg(cmdNvmectl, "/sbin/nvmectl")
	reg(e.cmdService, "/usr/sbin/service")
	reg(cmdPkg, "/usr/local/sbin/pkg", "/usr/sbin/pkg")
	reg(e.cmdIfconfig, "/sbin/ifconfig")
	reg(e.cmdRoute, "/sbin/route")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(e.cmdSockstat, "/usr/bin/sockstat")
	reg(e.cmdTop, "/usr/bin/top")
	reg(unixcmd.Vi(unixcmd.ViBSD), "/usr/bin/vi", "/usr/bin/view")
	reg(unixcmd.Vi(unixcmd.ViVim), "/usr/local/bin/vim")
	reg(cmdVmstat, "/usr/bin/vmstat")
	reg(cmdDf, "/bin/df")
	reg(cmdMount, "/sbin/mount")
	reg(cmdUmount, "/sbin/umount")

	// User administration & privilege.
	reg(unixcmd.FreeBSDPasswd(), "/usr/bin/passwd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBMasterPasswd, DefaultHome: "/home", DefaultShell: "/bin/sh",
		HashPrefix: "$6$", GroupPasswd: "*", MinUID: 1001,
	}
	reg(shell.NewFreeBSDPwCmd(uadm), "/usr/sbin/pw")
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/adduser")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/rmuser")
	reg(unixcmd.Su(unixcmd.SuBSD), "/usr/bin/su")
	reg(cmdSudo, "/usr/local/bin/sudo")
	reg(unixcmd.RootPower("%s: Operation not permitted", "Shutdown NOW!"), "/sbin/shutdown", "/sbin/reboot", "/sbin/halt", "/sbin/poweroff")

	// Transfers, webapps, and DB.
	xferCfg := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound,
		CurlUA: "curl/8.4.0", WgetUA: "Wget/1.21.4",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(freebsdamd64.NewFetchCommand(xferCfg), "/usr/bin/fetch")
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/local/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/local/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.kestra.JavaCommand(), e.kestra.Java)
	reg(e.kestra.Command(), "/usr/local/kestra/kestra")
	reg(e.next.NodeCommand(), e.next.Node)
	reg(e.mt.HttpdCommand(), e.mt.Httpd)
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.Config.Hostname+"."+e.Config.Domain, e.Config.IPv4), "/usr/local/bin/psql")
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")
	return cmds
}

func formatBSDLoadavg(l [3]float64) string {
	return fmt.Sprintf("{ %.2f %.2f %.2f }", l[0], l[1], l[2])
}

func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Boot:     e.BootTime,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		JumpIP:   e.jumpIP(),
		BadFlag:  "uptime: illegal option -- %c\nusage: uptime",
		TTY:      "pts/0",
		Addrs:    []string{e.Config.IPv4},
		Load:     [3]float64{0.11, 0.09, 0.08},
		Style:    unixcmd.BSD,
		Who:      unixcmd.WhoNetBSD,
	}
}

func (e *Env) jumpIP() string { return env.SubnetJumpIP(e.Config.IPv4, "10.74.6.2") }

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM, showP, showI bool
	anyFlag := false
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			proc.Errorf("usage: uname [-aimnoprsv]")
			return 1
		}
		anyFlag = true
		for _, ch := range arg[1:] {
			switch ch {
			case 'a':
				showS, showN, showR, showV, showM = true, true, true, true, true
			case 's', 'o':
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
			case 'i':
				showI = true
			default:
				proc.Errorf("uname: illegal option -- %c\nusage: uname [-aimnoprsv]", ch)
				return 1
			}
		}
	}
	if !anyFlag {
		showS = true
	}
	var out []string
	if showS {
		out = append(out, "DragonFly")
	}
	if showN {
		out = append(out, e.Config.Hostname+"."+e.Config.Domain)
	}
	if showR {
		out = append(out, osRelease)
	}
	if showV {
		out = append(out, kernelIdent)
	}
	if showM || showP {
		out = append(out, "x86_64")
	}
	if showI {
		out = append(out, "X86_64_GENERIC")
	}
	proc.Printf("%s\n", strings.Join(out, " "))
	return 0
}

func (e *Env) cmdSysctl(_ context.Context, p *shell.Proc) int {
	order := []string{
		"kern.ostype", "kern.osrelease", "kern.osrevision", "kern.version", "kern.hostname",
		"kern.boottime", "kern.maxfiles", "kern.ipc.somaxconn", "kern.ipc.shm_use_phys",
		"hw.machine", "hw.machine_arch", "hw.model", "hw.ncpu", "hw.physmem", "hw.usermem", "hw.pagesize",
		"hw.sensors.cpu0.temp0", "vm.loadavg", "vm.swap_size",
		"vfs.hammer2.version", "vfs.hammer2.dedup_enable", "vfs.hammer2.cluster_read",
		"lwkt.cache_threads", "net.inet.ip.forwarding", "security.jail.jailed",
	}
	defaults := map[string]string{
		"kern.ostype":              "DragonFly",
		"kern.osrelease":           osRelease,
		"kern.osrevision":          "199506",
		"kern.version":             kernelIdent + "\n",
		"kern.hostname":            e.Config.Hostname + "." + e.Config.Domain,
		"kern.boottime":            "{ sec = " + strconv.FormatInt(e.BootTime.Unix(), 10) + ", usec = 0 } " + e.BootTime.Format(time.ANSIC),
		"kern.maxfiles":            "262144",
		"kern.ipc.somaxconn":       "128",
		"kern.ipc.shm_use_phys":    "1",
		"hw.machine":               "x86_64",
		"hw.machine_arch":          "x86_64",
		"hw.model":                 hwModel,
		"hw.ncpu":                  strconv.Itoa(cpuCores),
		"hw.physmem":               "34199306240",
		"hw.usermem":               "31842107392",
		"hw.pagesize":              "4096",
		"hw.sensors.cpu0.temp0":    "38.00 degC",
		"vm.loadavg":               formatBSDLoadavg(e.host().LoadFor(p.Sh.FS)),
		"vm.swap_size":             "2097152",
		"vfs.hammer2.version":      "1",
		"vfs.hammer2.dedup_enable": "1",
		"vfs.hammer2.cluster_read": "4",
		"lwkt.cache_threads":       "32",
		"net.inet.ip.forwarding":   "0",
		"security.jail.jailed":     "0",
	}
	return freebsdamd64.RunSysctl(p, order, defaults)
}

// snapshots returns the HAMMER2 snapshot labels: the nightly cron ones of
// the last week, then any taken this session.
func snapshots(p *shell.Proc) []string {
	day := time.Now().UTC().Add(-3*time.Hour - 10*time.Minute).Truncate(24 * time.Hour)
	var out []string
	for i := 6; i >= 0; i-- {
		out = append(out, "ROOT."+day.AddDate(0, 0, -i).Add(3*time.Hour+10*time.Minute).Format("20060102.150405"))
	}
	if extra, ok := p.Sh.FS.Meta(metaSnapshots); ok && extra != "" {
		out = append(out, strings.Split(extra, "\n")...)
	}
	return out
}

func cmdHammer2(_ context.Context, p *shell.Proc) int {
	var args []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			args = append(args, a)
		}
	}
	if len(args) == 0 {
		p.Errorf("hammer2: missing command\nusage: hammer2 [-s path] command [arguments...]")
		return 1
	}
	privileged := map[string]bool{"snapshot": true, "pfs-create": true, "pfs-delete": true, "bulkfree": true, "cleanup": true, "setcomp": true}
	if privileged[args[0]] && p.Sh.FS.User != "root" {
		p.Errorf("hammer2: ioctl: Operation not permitted")
		return 1
	}
	switch args[0] {
	case "pfs-list":
		p.Printf("Type        ClusterId (pfs_clid)                 Label\n")
		p.Printf("MASTER      8a1e4b90-4c12-11ee-9a4f-0cc47a640118 LOCAL\n")
		p.Printf("MASTER      8a1e4c18-4c12-11ee-9a4f-0cc47a640118 ROOT\n")
		p.Printf("MASTER      8a1e4d40-4c12-11ee-9a4f-0cc47a640118 BUILD\n")
		for i, s := range snapshots(p) {
			p.Printf("SNAPSHOT    91c2a0%02x-9f88-11ef-8b12-0cc47a640118 %s\n", i, s)
		}
	case "snapshot":
		label := "ROOT." + time.Now().UTC().Format("20060102.150405")
		if len(args) >= 3 {
			label = args[2]
		}
		prev, _ := p.Sh.FS.Meta(metaSnapshots)
		if prev != "" {
			prev += "\n"
		}
		p.Sh.FS.SetMeta(metaSnapshots, prev+label)
	case "stat":
		p.Printf("Inodes        Files         Dirs  TotalSize   DataSize  Path\n")
		p.Printf("  184210       162400        21810    48.20GB    44.80GB  /\n")
	case "info":
		p.Printf("Device %s\n", rootDev)
		p.Printf("    00000000.00 ffff8000 1 00000000 LOCAL\n")
		p.Printf("    00000000.00 ffff8000 1 00000000 ROOT\n")
		p.Printf("    00000000.00 ffff8000 1 00000000 BUILD\n")
	case "version":
		p.Printf("hammer2: version 1\n")
	case "bulkfree":
		p.Printf("hammer2: bulkfree %s\n  ...bulkfree pass 1/1 complete, freed 1.48GB\n", strings.Join(args[1:], " "))
	case "cleanup":
		p.Printf("hammer2 cleanup \"/\" (ROOT)\n    snapshots... done\n    bulkfree... done\n")
	case "setcomp", "pfs-create", "pfs-delete":
	default:
		p.Errorf("hammer2: Unrecognized command: %s", args[0])
		return 1
	}
	return 0
}

func cmdDisklabel64(_ context.Context, p *shell.Proc) int {
	p.Printf("# /dev/nvme0s1:\n#\n# Informational fields calculated from the above\n" +
		"# All byte equivalent offsets must be aligned\n#\n" +
		"# boot space:    1059328 bytes\n" +
		"# data space:  488377344 blocks\t# 476931.00 MB (500098400256 bytes)\n#\n" +
		"diskid: 5cf2a4c0-8e2b-11ed-9a4f-0cc47a640118\nlabel:\n" +
		"boot2 data base:      0x000000001000\npartitions data base: 0x000000103000\n" +
		"partitions data stop: 0x00746f7ff000\nbackup label:         0x00746f7ff000\n" +
		"total size:           0x007470200000\t# 476940.00 MB\nalignment: 4096\n" +
		"display block size: 1024\t# for partition display only\n\n16 partitions:\n" +
		"#          size     offset    fstype   fsuuid\n" +
		"  a:    1048576          0    4.2BSD    #    1024.000MB\n" +
		"  b:    8388608    1048576      swap    #    8192.000MB\n" +
		"  d:  478940160    9437184   HAMMER2    #  467715.000MB\n")
	return 0
}

func cmdKldstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Id Refs Address            Size     Name\n")
	p.Printf(" 1   15 0xffffffff80200000 1d6b1a8  kernel\n")
	p.Printf(" 2    1 0xffffffff81f6c000 92000    hammer2.ko\n")
	p.Printf(" 3    1 0xffffffff81ffe000 61000    pf.ko\n")
	p.Printf(" 4    1 0xffffffff8205f000 1a000    coretemp.ko\n")
	p.Printf(" 5    1 0xffffffff82079000 2d000    ichsmb.ko\n")
	return 0
}

func cmdSwapinfo(_ context.Context, p *shell.Proc) int {
	p.Printf("Device          1K-blocks     Used    Avail Capacity  Type\n")
	p.Printf("/dev/nvme0s1b     8388608     2816  8385792     0%%    Interleaved\n")
	return 0
}

func cmdPciconf(_ context.Context, p *shell.Proc) int {
	p.Printf("hostb0@pci0:0:0:0:\tclass=0x060000 card=0x089815d9 chip=0x59188086 rev=0x05 hdr=0x00\n")
	p.Printf("xhci0@pci0:0:20:0:\tclass=0x0c0330 card=0x089815d9 chip=0xa12f8086 rev=0x31 hdr=0x00\n")
	p.Printf("ahci0@pci0:0:23:0:\tclass=0x010601 card=0x089815d9 chip=0xa1028086 rev=0x31 hdr=0x00\n")
	p.Printf("ichsmb0@pci0:0:31:4:\tclass=0x0c0500 card=0x089815d9 chip=0xa1238086 rev=0x31 hdr=0x00\n")
	p.Printf("igb0@pci0:2:0:0:\tclass=0x020000 card=0x153315d9 chip=0x15338086 rev=0x03 hdr=0x00\n")
	p.Printf("igb1@pci0:3:0:0:\tclass=0x020000 card=0x153315d9 chip=0x15338086 rev=0x03 hdr=0x00\n")
	p.Printf("nvme0@pci0:4:0:0:\tclass=0x010802 card=0xa801144d chip=0xa808144d rev=0x00 hdr=0x00\n")
	p.Printf("vgapci0@pci0:6:0:0:\tclass=0x030000 card=0x089815d9 chip=0x0534102b rev=0x05 hdr=0x00\n")
	return 0
}

func cmdCamcontrol(_ context.Context, p *shell.Proc) int {
	p.Printf("<ATA ST4000NM0035-1V4 TN03>          at scbus0 target 0 lun 0 (pass0,da0)\n")
	return 0
}

func cmdNvmectl(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "info" {
		p.Printf("nvme0:\n    Vendor 144d Samsung SSD 970 PRO 512GB\n    Serial %s  Firmware 1B2QEXP7\n"+
			"    Namespace 1: 488397168 blocks of 1024 bytes\n", diskSerno)
		return 0
	}
	p.Printf("nvme0: Samsung SSD 970 PRO 512GB (512110MB)\n")
	return 0
}

func dmesgLines() []string {
	return []string{
		"Copyright (c) 2003-2022 The DragonFly Project.",
		"Copyright (c) 1992-2003 The FreeBSD Project.",
		"Copyright (c) 1979, 1980, 1983, 1986, 1988, 1989, 1991, 1992, 1993, 1994",
		"\tThe Regents of the University of California. All rights reserved.",
		kernelIdent,
		"TSC clock: 3696021428 Hz",
		"CPU: " + hwModel + " (3696.02-MHz K8-class CPU)",
		"  Origin=\"GenuineIntel\"  Id=0x906e9  Family=0x6  Model=0x9e  Stepping=9",
		"real memory  = 34359738368 (32768 MB)",
		"avail memory = 33116295168 (31582 MB)",
		"DragonFly/MP: Multiprocessor motherboard: 8 CPUs",
		"igb0: <Intel(R) I210 Flashless (Copper)> port 0xd000-0xd01f mem 0xdf200000-0xdf27ffff,0xdf280000-0xdf283fff irq 16 at device 0.0 on pci2",
		"igb0: Ethernet address: " + defaultMAC,
		"igb1: <Intel(R) I210 Flashless (Copper)> port 0xc000-0xc01f mem 0xdf000000-0xdf07ffff,0xdf080000-0xdf083fff irq 17 at device 0.0 on pci3",
		"nvme0: <NVME Controller> mem 0xdf100000-0xdf103fff irq 16 at device 0.0 on pci4",
		"nvme0: mapped 8 MSIX IRQs",
		"nvme0: Model Samsung_SSD_970_PRO_512GB BaseSerial " + diskSerno + " nscount=1",
		"nvme0: Request 64/32 queues, Returns 8/8 queues, rw-sep map (8, 8)",
		"nvme0: Interrupt Coalesce: 100uS / 4 qentries",
		"nvme0: Disk nvme0 ns=1 blksize=512 lbacnt=1000215216 cap=476GB serno=" + diskSerno + "-1",
		"Mounting root from hammer2:serno/" + diskSerno + ".s1d",
		"hammer2_mount: root " + diskSerno + ".s1d@ROOT",
		"igb0: link state changed to UP",
	}
}

func (e *Env) cmdService(_ context.Context, p *shell.Proc) int {
	services := map[string]int{
		"sshd": sshdPID, "dntpd": 528, "syslogd": 412, "cron": 640, "devd": 388,
		"metabase": e.mb.PID, "geoserver": e.geo.PID, e.next.Name: e.next.PID,
		"kestra": e.kestra.PID, "apache24": e.mt.PIDs[0], "postgresql": e.pg.PID,
	}
	switch {
	case slices.Contains(p.Args[1:], "-e"):
		p.Printf("/etc/rc.d/hostname\n/etc/rc.d/devd\n/etc/rc.d/syslogd\n/etc/rc.d/pf\n/etc/rc.d/dntpd\n"+
			"/etc/rc.d/sshd\n/etc/rc.d/cron\n/usr/local/etc/rc.d/postgresql\n/usr/local/etc/rc.d/apache24\n"+
			"/usr/local/etc/rc.d/metabase\n/usr/local/etc/rc.d/geoserver\n/usr/local/etc/rc.d/%s\n"+
			"/usr/local/etc/rc.d/kestra\n", e.next.Name)
		return 0
	case slices.Contains(p.Args[1:], "-l"):
		p.Printf("hostname\ndevd\nsyslogd\npf\ndntpd\nsshd\ncron\npostgresql\napache24\nmetabase\ngeoserver\n%s\nkestra\n", e.next.Name)
		return 0
	case len(p.Args) >= 3:
		name, verb := p.Args[1], p.Args[2]
		if name == "pf" {
			if verb == "status" {
				p.Printf("Status: Enabled for 51 days 06:00:00           Debug: Urgent\n")
				return 0
			}
			if p.Sh.FS.User != "root" {
				p.Errorf("/etc/rc.d/pf: ERROR: must be root")
				return 1
			}
			return 0
		}
		pid, ok := services[name]
		if !ok {
			p.Errorf("%s does not exist in /etc/rc.d or the local startup\ndirectories (/usr/local/etc/rc.d)", name)
			return 1
		}
		if verb == "status" {
			p.Printf("%s is running as pid %d.\n", name, pid)
			return 0
		}
		if p.Sh.FS.User != "root" {
			p.Errorf("/etc/rc.d/%s: ERROR: must be root", name)
			return 1
		}
		switch verb {
		case "stop":
			p.Printf("Stopping %s.\nWaiting for PIDS: %d.\n", name, pid)
		case "restart":
			p.Printf("Stopping %s.\nWaiting for PIDS: %d.\nStarting %s.\n", name, pid, name)
		case "start":
			p.Printf("%s already running? (pid=%d).\n", name, pid)
		default:
		}
		return 0
	default:
		p.Errorf("usage: service [-e | -l | -r] [service command]")
		return 1
	}
}

func cmdPkg(_ context.Context, p *shell.Proc) int {
	sub := ""
	subIdx := -1
	for i, arg := range p.Args[1:] {
		if arg == "-v" || arg == "--version" {
			p.Printf("1.19.2\n")
			return 0
		}
		if !strings.HasPrefix(arg, "-") {
			sub = arg
			subIdx = i + 1
			break
		}
	}
	pkgs := []string{
		"apache24-2.4.58                Version 2.4.x of Apache web server",
		"bash-5.2.21                    GNU Project's Bourne Again SHell",
		"ca_root_nss-3.93               Root certificate bundle from the Mozilla Project",
		"curl-8.4.0                     Command line tool and library for transferring data with URLs",
		"git-lite-2.43.0                Distributed source code management tool (lite package)",
		"lsof-4.99.3,8                  Lists information about open files (similar to fstat(1))",
		"node20-20.11.1                 V8 JavaScript for client and server",
		"openjdk17-17.0.10+7.1          Java Development Kit 17",
		"openjdk21-21.0.2+13.1          Java Development Kit 21",
		"perl5-5.36.3_1                 Practical Extraction and Report Language",
		"pkg-1.19.2                     Package manager",
		"postgresql15-client-15.6       PostgreSQL database (client)",
		"postgresql15-server-15.6       PostgreSQL is the most advanced open-source database available anywhere",
		"rsync-3.2.7                    Network file distribution/synchronization utility",
		"sudo-1.9.15p5                  Allow others to run commands as root",
		"tmux-3.3a_1                    Terminal Multiplexer",
		"vim-9.0.2136                   Improved version of the vi editor (console flavor)",
		"wget-1.21.4                    Retrieve files from the Net via HTTP(S) and FTP",
	}
	switch sub {
	case "info", "query", "version":
		var patterns []string
		for _, a := range p.Args[subIdx+1:] {
			if !strings.HasPrefix(a, "-") {
				patterns = append(patterns, a)
			}
		}
		if sub == "info" && len(patterns) > 0 {
			matched := false
			for _, pat := range patterns {
				patLower := strings.ToLower(pat)
				for _, line := range pkgs {
					name, _, _ := strings.Cut(line, " ")
					if strings.HasPrefix(strings.ToLower(name), patLower) {
						p.Printf("%s\n", line)
						matched = true
					}
				}
			}
			if !matched {
				p.Errorf("pkg: No package(s) matching %s", patterns[0])
				return 1
			}
			return 0
		}
		for _, line := range pkgs {
			p.Printf("%s\n", line)
		}
		return 0
	case "audit":
		p.Printf("vulnxml file up-to-date\ncurl-8.4.0 is vulnerable:\n  curl -- SOCKS5 heap buffer overflow\n" +
			"  CVE: CVE-2023-38545\n  WWW: https://vuxml.freebsd.org/freebsd/d6c19e8c-6806-11ee-9464-b42e991fc52e.html\n\n" +
			"1 problem(s) in 1 installed package(s) found.\n")
		return 1
	case "":
		p.Errorf("Usage: pkg [-v] [-d] [-l] [-N] [-j <jail name or id>|-c <chroot path>|-r <rootdir>] " +
			"[-C <configuration file>] [-R <repo config dir>] [-o var=value] [-4|-6] <command> [<args>]")
		return 1
	default:
		if p.Sh.FS.User != "root" {
			p.Errorf("pkg: Insufficient privileges to %s packages", sub)
			return 77
		}
		p.Printf("Updating Avalon repository catalogue...\nAvalon repository is up to date.\nAll repositories are up to date.\n")
		return 0
	}
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	target := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			target = a
			break
		}
	}
	if target != "" && target != "igb0" && target != "igb1" && target != "lo0" && target != "pflog0" {
		p.Errorf("ifconfig: interface %s does not exist", target)
		return 1
	}
	if target == "" || target == "igb0" {
		p.Printf("igb0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n"+
			"\toptions=1b<RXCSUM,TXCSUM,VLAN_MTU,VLAN_HWTAGGING>\n"+
			"\tinet %s netmask %s broadcast %s.255\n"+
			"\tinet6 fe80::ec4:7aff:fe64:118%%igb0 prefixlen 64 scopeid 0x1\n"+
			"\tether %s\n\tmedia: Ethernet autoselect (1000baseT <full-duplex>)\n\tstatus: active\n",
			e.Config.IPv4, defaultNetmask, subnetPrefix(e.Config.IPv4), defaultMAC)
	}
	if target == "" || target == "igb1" {
		p.Printf("igb1: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500\n" +
			"\toptions=1b<RXCSUM,TXCSUM,VLAN_MTU,VLAN_HWTAGGING>\n\tether 0c:c4:7a:64:01:19\n" +
			"\tmedia: Ethernet autoselect\n\tstatus: no carrier\n")
	}
	if target == "" || target == "lo0" {
		p.Printf("lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384\n" +
			"\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\n" +
			"\tinet6 fe80::1%%lo0 prefixlen 64 scopeid 0x3\n")
	}
	if target == "" || target == "pflog0" {
		p.Printf("pflog0: flags=141<UP,RUNNING,PROMISC> metric 0 mtu 33160\n")
	}
	return 0
}

// subnetPrefix returns the first three octets of an IPv4 address.
func subnetPrefix(ip string) string {
	if i := strings.LastIndexByte(ip, '.'); i > 0 {
		return ip[:i]
	}
	return ip
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("   route to: default\ndestination: default\n       mask: default\n    gateway: %s\n"+
		"  interface: igb0\n      flags: <UP,GATEWAY,DONE,STATIC>\n", e.Config.Gateway)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	routes, ifaces := false, false
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		if strings.Contains(a, "r") {
			routes = true
		}
		if strings.Contains(a, "i") {
			ifaces = true
		}
	}
	if routes {
		p.Printf("Routing tables\n\nInternet:\nDestination        Gateway            Flags    Refs      Use  Netif Expire\n")
		p.Printf("default            %-18s UGSc        2   481203   igb0\n", e.Config.Gateway)
		p.Printf("%-18s link#1             UC          1        0   igb0\n", subnetPrefix(e.Config.IPv4)+".0/24")
		p.Printf("127.0.0.1          127.0.0.1          UH          1     2214    lo0\n")
		return 0
	}
	if ifaces {
		p.Printf("Name    Mtu Network       Address              Ipkts Ierrs    Opkts Oerrs  Coll\n")
		p.Printf("igb0   1500 <Link#1>      %-17s  1842104     0  1294820     0     0\n", defaultMAC)
		p.Printf("igb0   1500 %-13s %-17s  1842104     0  1294820     0     0\n", subnetPrefix(e.Config.IPv4)+".0/24", e.Config.IPv4)
		p.Printf("igb1*  1500 <Link#2>      0c:c4:7a:64:01:19        0     0        0     0     0\n")
		p.Printf("lo0   16384 <Link#3>                           14210     0    14210     0     0\n")
		p.Printf("lo0   16384 127.0.0.0/8   127.0.0.1            14210     0    14210     0     0\n")
		return 0
	}
	p.Printf("Active Internet connections (including servers)\n" +
		"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n")
	p.Printf("tcp4       0     36  %-22s %-22s ESTABLISHED\n", e.Config.IPv4+".22", e.jumpIP()+".53122")
	p.Printf("tcp4       0      0  *.22                   *.*                    LISTEN\n")
	ls := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), p.Sh.FS))
	for i := range ls {
		p.Printf("tcp4       0      0  %-22s *.*                    LISTEN\n", "*."+strconv.Itoa(ls[i].Port))
	}
	p.Printf("udp4       0      0  *.123                  *.*\nudp4       0      0  *.514                  *.*\n")
	return 0
}

func (e *Env) cmdSockstat(_ context.Context, p *shell.Proc) int {
	onlyListen, onlyConn := false, false
	for _, a := range p.Args[1:] {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "l") {
				onlyListen = true
			}
			if strings.Contains(a, "c") {
				onlyConn = true
			}
		}
	}
	showListen := !onlyConn || onlyListen
	showConn := !onlyListen || onlyConn
	p.Printf("USER     COMMAND    PID   FD PROTO  LOCAL ADDRESS         FOREIGN ADDRESS\n")
	if showConn {
		p.Printf("%-8s sshd       %-5d  4 tcp4   %-21s %s:53122\n", p.Sh.FS.User, p.Sh.PID-1, e.Config.IPv4+":22", e.jumpIP())
	}
	if showListen {
		p.Printf("root     sshd       %-5d  3 tcp4   *:22                  *:*\n", sshdPID)
		ls := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), p.Sh.FS))
		for i := range ls {
			l := &ls[i]
			comm := l.Daemon.Comm[:min(len(l.Daemon.Comm), 10)] // sockstat cuts names to 10 bytes
			p.Printf("%-8s %-10s %-5d %2d tcp4   %-21s *:*\n", l.Daemon.User, comm, l.Daemon.PID, 5+i, "*:"+strconv.Itoa(l.Port))
		}
		p.Printf("root     dntpd      528    4 udp4   *:123                 *:*\n")
		p.Printf("root     syslogd    412    6 udp4   *:514                 *:*\n")
	}
	return 0
}

const sshdPID = 712

// procList is the process table ps, pgrep, and top share.
func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	ms := time.Millisecond
	rows := []unixcmd.Proc{
		{PID: 1, User: "root", TTY: "??", Stat: "ILs", VSZKB: 5240, RSSKB: 1280, CPU: 210 * ms, Cmd: "init", Args: "/sbin/init --"},
		{PID: 388, PPID: 1, User: "root", TTY: "??", Stat: "Is", VSZKB: 8820, RSSKB: 2140, CPU: 90 * ms, Cmd: "devd", Args: "/sbin/devd"},
		{PID: 401, PPID: 1, User: "root", TTY: "??", Stat: "Is", VSZKB: 10120, RSSKB: 2840, CPU: 1240 * ms, Cmd: "udevd", Args: "/sbin/udevd"},
		{
			PID: 412, PPID: 1, User: "root", TTY: "??", Stat: "Ss", VSZKB: 9820, RSSKB: 2640,
			CPU: 6810 * ms, Cmd: "syslogd", Args: "/usr/sbin/syslogd -s",
		},
		{PID: 528, PPID: 1, User: "root", TTY: "??", Stat: "Is", VSZKB: 8420, RSSKB: 2120, CPU: 3420 * ms, Cmd: "dntpd", Args: "/usr/sbin/dntpd"},
		{PID: 640, PPID: 1, User: "root", TTY: "??", Stat: "Is", VSZKB: 8120, RSSKB: 1980, CPU: 2810 * ms, Cmd: "cron", Args: "/usr/sbin/cron -s"},
		{
			PID: sshdPID, PPID: 1, User: "root", TTY: "??", Stat: "Is", VSZKB: 18420, RSSKB: 6840,
			CPU: 9120 * ms, Cmd: "sshd", Args: "sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups",
		},
		{
			PID: 731, PPID: 1, User: "root", TTY: "v0", Stat: "Is+", VSZKB: 7420, RSSKB: 1640,
			CPU: 10 * ms, Cmd: "getty", Args: "/usr/libexec/getty Pc ttyv0",
		},
		{
			PID: 732, PPID: 1, User: "root", TTY: "v1", Stat: "Is+", VSZKB: 7420, RSSKB: 1640,
			CPU: 10 * ms, Cmd: "getty", Args: "/usr/libexec/getty Pc ttyv1",
		},
	}
	ds := webapp.SelectDaemons(e.webDaemons(), p.Sh.FS)
	for i := range ds {
		d := &ds[i]
		rows = append(rows, unixcmd.Proc{
			Start: d.Started, User: d.User, TTY: "??", Stat: freebsdamd64.PSState(d), Cmd: d.Comm, Args: d.Args,
			CPU: d.CPU, PID: d.PID, PPID: d.PPID, VSZKB: d.VSZKB, RSSKB: d.RSSKB,
		})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, unixcmd.Proc{
			Start: time.Unix(vp.Started, 0), User: vp.User, TTY: "??", Stat: "Ss", Cmd: vp.Cmd, Args: vp.Args,
			CPU: 120 * ms, PID: vp.PID, PPID: vp.PPID, VSZKB: 20480, RSSKB: 6144,
		})
	}
	sh, login := "sh", "-sh (sh)"
	if usr, ok := e.LookupPersonaUser(p.Sh.FS.User); ok && usr.Shell != "" {
		base := path.Base(usr.Shell)
		sh, login = base, fmt.Sprintf("-%s (%s)", base, base)
	} else if p.Sh.FS.User == "root" {
		sh, login = "csh", "-csh (csh)"
	}
	loginProcs := unixcmd.LoginProcs(p, psTTY, sh, login, 9120, 3420)
	if svc, _ := p.Sh.FS.Meta(env.MetaService); svc != "telnet" {
		user := p.Sh.FS.User
		sessPID := max(p.Sh.PID-1, sshdPID+2)
		sshdArg := fmt.Sprintf("sshd: %s@notty", user)
		if p.Sh.TTY != nil {
			sshdArg = fmt.Sprintf("sshd: %s@pts/0", user)
		}
		sshdParent := sshdPID
		sshdStat := "Ss"
		if user != "" && user != "root" && sessPID-1 > sshdPID {
			privPID := sessPID - 1
			rows = append(rows, unixcmd.Proc{
				PID: privPID, PPID: sshdPID, User: "root", TTY: "??", Stat: "Is", Start: p.Sh.Login,
				VSZKB: 19240, RSSKB: 7420, CPU: 20 * ms, Cmd: "sshd", Args: fmt.Sprintf("sshd: %s [priv]", user),
			})
			sshdParent = privPID
			sshdStat = "S"
		}
		rows = append(rows, unixcmd.Proc{
			PID: sessPID, PPID: sshdParent, User: user, TTY: "??", Stat: sshdStat, Start: p.Sh.Login,
			VSZKB: 19240, RSSKB: 7420, CPU: 20 * ms, Cmd: "sshd", Args: sshdArg,
		})
		if len(loginProcs) > 0 {
			loginProcs[0].PPID = sessPID
		}
	}
	return append(rows, loginProcs...)
}

// dflyTopState returns the wait channel DragonFly BSD's top(1) displays for a
// process.
func dflyTopState(r *unixcmd.Proc, selfPID int) string {
	if r.PID == selfPID {
		return "CPU" + strconv.Itoa(r.PID%cpuCores)
	}
	switch path.Base(r.Cmd) {
	case "init", "csh", "sh", "tcsh", "bash":
		return "wait"
	case "getty":
		return "ttyin"
	case "cron", "dntpd":
		return "nanslp"
	case "java":
		return "umtx"
	case "node", "redis-server":
		return "kqread"
	case "postgres":
		if r.PPID == 1 {
			return "select"
		}
		return "kqread"
	case "httpd":
		if r.PPID == 1 {
			return "select"
		}
		return "accept"
	default:
		return "select"
	}
}

// dflyTopCTime returns cumulative CPU time (self + reaped children) as
// DragonFly BSD's top(1) CTIME column reports it.
func dflyTopCTime(r *unixcmd.Proc) time.Duration {
	switch path.Base(r.Cmd) {
	case "init":
		return r.CPU + 3*time.Second
	case "cron":
		return r.CPU + 42*time.Second
	case "sshd":
		if r.PPID == 1 {
			return r.CPU + 18*time.Second
		}
	case "httpd":
		if r.PPID == 1 {
			return r.CPU + 54*time.Second
		}
	default:
	}
	return r.CPU
}

// cmdTop is DragonFly 6.4's top(1), running interactively on a PTY unless -b,
// -n, or -d 1 is given. kern.lastpid leads the first line, and USERNAME is as
// wide as the longest login name, at least eight.
func (e *Env) cmdTop(ctx context.Context, p *shell.Proc) int {
	opts := unixcmd.ParseUnixtopOpts(p.Args[1:], "mU")
	topn := unixcmd.TopCount(p.Args[1:], "dmosU", -1)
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
	userW := 8
	for i := range rows {
		userW = max(userW, min(len(rows[i].User), 16))
	}
	var lines []unixcmd.TopRow
	totalCPU := 0.0
	running := 0
	for i := range rows {
		r := rows[i]
		isSelf := r.PID == p.PID
		pct := 0.0
		if isSelf {
			pct = 0.05
		}
		state := dflyTopState(&r, p.PID)
		if r.CPUPct > 0 {
			pct = r.CPUPct
			state = "CPU" + strconv.Itoa(r.PID%cpuCores)
		} else if st.Interactive {
			act := unixcmd.LiveProcSample(st, r.PID, r.Cmd, r.RSSKB, isSelf)
			pct = act.CPUPct
			r.CPU += act.ExtraTime
			if act.RSSDeltaKB != 0 {
				r.RSSKB = max(r.RSSKB+act.RSSDeltaKB, 512)
				if r.RSSKB > r.VSZKB {
					r.VSZKB = r.RSSKB + 512
				}
			}
			if act.OnCPU {
				state = "CPU" + strconv.Itoa((r.PID+st.Tick)%cpuCores)
			}
		}
		totalCPU += pct
		if strings.HasPrefix(state, "CPU") {
			running++
		}
		if st.IdleHidden && pct <= 0 && !isSelf {
			continue
		}
		key := pct
		switch st.Sort {
		case unixcmd.SortMem:
			key = float64(r.RSSKB)
		case unixcmd.SortTime:
			key = float64(r.CPU)
		case unixcmd.SortPID:
			key = float64(r.PID)
		default:
		}
		if st.Reverse {
			key = -key
		}
		ctime := dflyTopCTime(&r)
		if r.CPU > ctime {
			ctime = r.CPU
		}
		lines = append(lines, unixcmd.TopRow{Key: key, Line: fmt.Sprintf("%6d %-*.*s %3d%7s %6s %8.8s %3d %6s %7s %5.2f%% %s",
			r.PID, userW, userW, r.User, 0, unixcmd.FormatK(r.VSZKB), unixcmd.FormatK(r.RSSKB),
			state, (r.PID+st.Tick)%cpuCores,
			unixcmd.FormatTopTime(r.CPU), unixcmd.FormatTopTime(ctime), pct, path.Base(r.Cmd))})
	}
	if running == 0 {
		running = 1
	}

	loads := h.LoadFor(p.Sh.FS)
	us, sy := 0.4, 0.2
	if st.Interactive {
		us = min(max(totalCPU*0.30, 0.2), 65.0)
		sy = min(max(totalCPU*0.12, 0.1), 25.0)
	}
	_, _, busy := p.Sh.FS.Workload().Snapshot()
	us = min(max(us, busy*98), 100-sy)
	id := max(100.0-us-sy, 0.0)

	var sb strings.Builder
	// unixtop rounds uptime to the minute by adding 30 seconds.
	head := fmt.Sprintf("last pid: %5d;  load averages: %5.2f, %5.2f, %5.2f  %s",
		p.PID, loads[0], loads[1], loads[2], unixcmd.TopUptime(time.Since(e.BootTime)+30*time.Second))
	totalProcs := max(len(rows)+unixcmd.LiveProcCountDelta(st), running)
	fmt.Fprintf(&sb, "%-71s%s\n", head, h.Now().Format("15:04:05"))
	fmt.Fprintf(&sb, "%d processes: %d running, %d sleeping\n", totalProcs, running, max(totalProcs-running, 0))
	fmt.Fprintf(&sb, "CPU states: %4.1f%% user,  0.0%% nice, %4.1f%% system,  0.0%% interrupt, %4.1f%% idle\n", us, sy, id)
	sb.WriteString("Memory: 2410M Active, 14G Inact, 6120M Wired, 1064M Cache, 412M Buf, 8924M Free\n")
	sb.WriteString("Swap: 8192M Total, 2816K Used, 8189M Free\n\n")
	fmt.Fprintf(&sb, "   PID %-*s NICE  SIZE    RES    STATE   C   TIME   CTIME    CPU COMMAND\n", userW, "USERNAME")
	unixcmd.WriteTopRows(&sb, lines, topn)
	return sb.String()
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf(" procs      memory      page                    disks     faults         cpu\n")
	p.Printf(" r b w     avm    fre   flt  re  pi  po    fr  sr nv0   in   sy   cs us sy id\n")
	p.Printf(" 0 0 0 2467840 9137408   14   0   0   0    12   0   2  128  412  224  0  1 99\n")
	return 0
}

// mounts are the filesystems a default DragonFly HAMMER2 install mounts:
// the build PFS with its null mounts keeps logs, caches, and objects out of
// the ROOT snapshots.
var mounts = []struct {
	dev, dir, fstype string
	kb, used         int
}{
	{rootDev, "/", "hammer2", 478940160, 50541280},
	{"devfs", "/dev", "devfs", 1, 1},
	{"/dev/serno/" + diskSerno + ".s1a", "/boot", "ufs", 1015000, 219136},
	{rootDev + "@BUILD", "/build", "hammer2", 478940160, 50541280},
	{"/build/usr.obj", "/usr/obj", "null", 478940160, 50541280},
	{"/build/var.crash", "/var/crash", "null", 478940160, 50541280},
	{"/build/var.cache", "/var/cache", "null", 478940160, 50541280},
	{"/build/var.spool", "/var/spool", "null", 478940160, 50541280},
	{"/build/var.log", "/var/log", "null", 478940160, 50541280},
	{"/build/var.tmp", "/var/tmp", "null", 478940160, 50541280},
	{"tmpfs", "/tmp", "tmpfs", 8388608, 1228},
	{"procfs", "/proc", "procfs", 4, 4},
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	human, posix := false, false
	var operands []string
	endOpts := false
	for _, a := range p.Args[1:] {
		if !endOpts && a == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(a) > 1 && a[0] == '-' {
			for ci := 1; ci < len(a); ci++ {
				switch a[ci] {
				case 'h':
					human = true
				case 'k':
					human = false
				case 'P':
					posix = true
				default:
				}
			}
			continue
		}
		operands = append(operands, a)
	}

	selected := mounts
	exitCode := 0
	if len(operands) > 0 {
		selected = nil
		for _, op := range operands {
			absPath := p.Abs(op)
			if _, err := p.Sh.FS.Stat(absPath); err != nil {
				p.Errorf("df: %s: No such file or directory", op)
				exitCode = 1
				continue
			}
			bestIdx := -1
			bestLen := -1
			for idx := range mounts {
				mp := mounts[idx].dir
				if absPath == mp || mp == "/" || strings.HasPrefix(absPath, mp+"/") {
					if len(mp) > bestLen {
						bestIdx = idx
						bestLen = len(mp)
					}
				}
			}
			if bestIdx >= 0 {
				selected = append(selected, mounts[bestIdx])
			}
		}
		if len(selected) == 0 {
			return exitCode
		}
	}

	if human {
		p.Printf("%-40s  Size   Used  Avail Capacity  Mounted on\n", "Filesystem")
	} else if posix {
		p.Printf("%-40s 1024-blocks     Used Available Capacity  Mounted on\n", "Filesystem")
	} else {
		p.Printf("%-40s 1K-blocks     Used     Avail Capacity  Mounted on\n", "Filesystem")
	}
	for _, m := range selected {
		pct := m.used * 100 / max(m.kb, 1)
		if human {
			p.Printf("%-40s %5s %6s %6s   %3d%%    %s\n", m.dev, humanKB(m.kb), humanKB(m.used), humanKB(m.kb-m.used), pct, m.dir)
			continue
		}
		p.Printf("%-40s %9d %8d %9d   %3d%%    %s\n", m.dev, m.kb, m.used, m.kb-m.used, pct, m.dir)
	}
	return exitCode
}

// humanKB formats kilobytes as BSD df -h does: three significant digits,
// with one decimal below ten.
func humanKB(kb int) string {
	if kb == 0 {
		return "0B"
	}
	v, unit := float64(kb), 0
	for v >= 1000 && unit < 3 {
		v /= 1024
		unit++
	}
	suffix := "KMGT"[unit : unit+1]
	if v < 9.95 {
		return fmt.Sprintf("%.1f%s", v, suffix)
	}
	return fmt.Sprintf("%.0f%s", v, suffix)
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	for _, m := range mounts {
		p.Printf("%s on %s (%s, local)\n", m.dev, m.dir, m.fstype)
	}
	return 0
}

func cmdUmount(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("umount: Operation not permitted")
		return 1
	}
	if len(p.Args) < 2 {
		p.Errorf("usage: umount [-fv] special | node")
		return 1
	}
	target := p.Args[len(p.Args)-1]
	for _, m := range mounts {
		if m.dir == target || m.dev == target {
			p.Errorf("umount: unmount of %s failed: Device busy", target)
			return 1
		}
	}
	p.Errorf("umount: %s: unknown file system", target)
	return 1
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	jump := e.jumpIP()
	now := time.Now().UTC()
	p.Printf("%-10s pts/0    %-16s %s   still logged in\n", p.Sh.FS.User, jump, now.Format("Mon Jan _2 15:04"))
	for _, s := range []struct {
		user string
		ago  time.Duration
		dur  time.Duration
	}{
		{"ops", 4 * time.Hour, 18 * time.Minute},
		{"dillon", 26 * time.Hour, 52 * time.Minute},
		{"deploy", 50 * time.Hour, 3 * time.Minute},
		{"ops", 73 * time.Hour, 41 * time.Minute},
	} {
		start := now.Add(-s.ago)
		p.Printf("%-10s pts/1    %-16s %s - %s  (00:%02d)\n", s.user, jump,
			start.Format("Mon Jan _2 15:04"), start.Add(s.dur).Format("15:04"), int(s.dur.Minutes()))
	}
	p.Printf("reboot     ~                         %s\n", e.BootTime.Format("Mon Jan _2 15:04"))
	p.Printf("\nwtmp begins %s\n", e.BootTime.AddDate(0, -3, 0).Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		if info, ok := shell.ResolveIDFromFS(p.Sh.FS, name); ok {
			return info
		}
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
}

func cmdSudo(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "sudo") }
