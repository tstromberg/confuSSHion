package dragonflybsd

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Commands returns the map of native DragonFly BSD 6.4.0-RELEASE commands,
// sharing POSIX and BSD utilities via unixcmd, solaris11, debianriscv, and shell.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 160)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	for name, fn := range solaris11.PortableCommands() {
		reg(fn, "/bin/"+name, "/usr/bin/"+name, "/sbin/"+name, "/usr/sbin/"+name, "/usr/local/bin/"+name)
	}
	reg(shell.POSIXSh, "/bin/sh", "/bin/csh", "/bin/tcsh")
	reg(shell.Bash, "/usr/local/bin/bash")
	reg(debianriscv.CmdLs, "/bin/ls")
	reg(debianriscv.CmdStat, "/usr/bin/stat")
	reg(debianriscv.CmdGNUTar, "/usr/bin/tar")
	reg(solaris11.CmdBSDChecksum, "/sbin/md5", "/sbin/sha1", "/sbin/sha256", "/sbin/sha512")

	// Shared unixcmd & solaris11 implementations.
	reg(e.cmdUname, "/usr/bin/uname")
	reg(unixcmd.Hostname(h), "/bin/hostname")
	reg(unixcmd.Nproc(cpuCores), "/usr/bin/nproc", "/bin/nproc")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime")
	reg(unixcmd.Who(h), "/usr/bin/who")
	reg(cmdW(h), "/usr/bin/w")
	reg(e.cmdLast, "/usr/bin/last")
	reg(e.cmdID, "/usr/bin/id")
	reg(solaris11.NewSshdCommand(DefaultSSHBanner), "/usr/sbin/sshd")
	reg(solaris11.CmdCronStub, "/usr/sbin/cron")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "bsd"), "/sbin/ping")
	listeners := []solaris11.PortListener{{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 712}}
	listeners = append(listeners, e.webListeners()...)
	reg(solaris11.NewLsofCommand(listeners), "/usr/local/bin/lsof")
	reg(solaris11.NewFuserCommand(listeners), "/usr/local/bin/fuser")

	// DragonFly BSD native commands.
	reg(e.cmdSysctl, "/sbin/sysctl")
	reg(cmdHammer2, "/sbin/hammer2")
	reg(cmdDisklabel64, "/sbin/disklabel64")
	reg(cmdKldstat, "/sbin/kldstat")
	reg(cmdSwapinfo, "/usr/sbin/swapinfo")
	reg(cmdPciconf, "/usr/sbin/pciconf")
	reg(cmdCamcontrol, "/sbin/camcontrol")
	reg(cmdNvmectl, "/sbin/nvmectl")
	reg(cmdDmesg, "/sbin/dmesg")
	reg(cmdPfctl, "/sbin/pfctl")
	reg(e.cmdService, "/usr/sbin/service")
	reg(cmdPkg, "/usr/local/sbin/pkg", "/usr/local/bin/pkg", "/usr/sbin/pkg")
	reg(e.cmdIfconfig, "/sbin/ifconfig")
	reg(e.cmdRoute, "/sbin/route")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(e.cmdSockstat, "/usr/bin/sockstat")
	reg(e.cmdPs, "/bin/ps")
	reg(e.cmdPgrepPkill, "/bin/pgrep", "/bin/pkill", "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall")
	reg(e.cmdTop, "/usr/bin/top")
	reg(cmdVmstat, "/usr/bin/vmstat")
	reg(cmdDf, "/bin/df")
	reg(cmdMount, "/sbin/mount")
	reg(cmdUmount, "/sbin/umount")

	// User administration & privilege.
	reg(cmdPasswd, "/usr/bin/passwd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBMasterPasswd, DefaultHome: "/home", DefaultShell: "/bin/sh",
		HashPrefix: "$6$", GroupPasswd: "*", MinUID: 1001,
	}
	reg(shell.NewFreeBSDPwCmd(uadm), "/usr/sbin/pw")
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/adduser")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/rmuser")
	reg(unixcmd.Su("su: Sorry"), "/usr/bin/su")
	reg(cmdSudo, "/usr/local/bin/sudo")
	reg(unixcmd.RootPower("%s: Operation not permitted", "Shutdown NOW!"), "/sbin/shutdown", "/sbin/reboot", "/sbin/halt", "/sbin/poweroff")

	// Transfers, webapps, and DB.
	xferCfg := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound,
		CurlUA: "curl/8.4.0", WgetUA: "Wget/1.21.4",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/local/bin/wget", "/usr/bin/fetch")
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

func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Boot:     e.BootTime,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		JumpIP:   env.SubnetJumpIP(e.Config.IPv4, "10.74.6.2"),
		BadFlag:  "uptime: illegal option -- %c\nusage: uptime",
		TTY:      "pts/0",
		Addrs:    []string{e.Config.IPv4},
		Load:     [3]float64{0.11, 0.09, 0.08},
		Style:    unixcmd.BSD,
	}
}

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
		out = append(out, e.Config.Hostname)
	}
	if showR {
		out = append(out, osRelease)
	}
	if showV {
		out = append(out, kernelIdent)
	}
	if showM {
		out = append(out, "x86_64")
	}
	if showP {
		out = append(out, "x86_64")
	}
	if showI {
		out = append(out, "X86_64_GENERIC")
	}
	proc.Printf("%s\n", strings.Join(out, " "))
	return 0
}

func (e *Env) cmdSysctl(_ context.Context, p *shell.Proc) int {
	vals := map[string]string{
		"kern.ostype":              "DragonFly",
		"kern.osrelease":           osRelease,
		"kern.version":             kernelIdent,
		"kern.hostname":            e.Config.Hostname + "." + e.Config.Domain,
		"hw.machine":               "x86_64",
		"hw.machine_arch":          "x86_64",
		"hw.model":                 hwModel,
		"hw.ncpu":                  "8",
		"hw.physmem":               "34359738368",
		"hw.usermem":               "31842107392",
		"vfs.hammer2.version":      "1",
		"vfs.hammer2.dedup_enable": "1",
		"lwkt.cache_threads":       "32",
	}
	valOnly := slices.Contains(p.Args[1:], "-n")
	var keys []string
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			keys = append(keys, arg)
		}
	}
	if len(keys) == 0 {
		all := make([]string, 0, len(vals))
		for k := range vals {
			all = append(all, k)
		}
		slices.Sort(all)
		for _, k := range all {
			p.Printf("%s: %s\n", k, vals[k])
		}
		return 0
	}
	for _, k := range keys {
		if v, ok := vals[k]; ok {
			if valOnly {
				p.Printf("%s\n", v)
			} else {
				p.Printf("%s: %s\n", k, v)
			}
			continue
		}
		matched := false
		for mk, mv := range vals {
			if strings.HasPrefix(mk, k+".") {
				matched = true
				p.Printf("%s: %s\n", mk, mv)
			}
		}
		if !matched {
			p.Errorf("sysctl: unknown oid '%s'", k)
			return 1
		}
	}
	return 0
}

func cmdHammer2(_ context.Context, p *shell.Proc) int {
	sub := "pfs-list"
	if len(p.Args) >= 2 {
		sub = p.Args[1]
	}
	switch sub {
	case "pfs-list":
		p.Printf("Type        ClusterId (pfs_id)                       Label\n")
		p.Printf("MASTER      8a1e4b90-4c12-11ee-9a4f-0cc47a640118     LOCAL\n")
		p.Printf("MASTER      8a1e4c18-4c12-11ee-9a4f-0cc47a640118     ROOT\n")
		p.Printf("MASTER      8a1e4d40-4c12-11ee-9a4f-0cc47a640118     DATA\n")
		p.Printf("SNAPSHOT    91c2a004-9f88-11ef-8b12-0cc47a640118     ROOT.20261130\n")
	case "stat":
		p.Printf("Inodes    Files     Dirs      TotalSize  DataSize   Path\n")
		p.Printf("  184210   162400    21810     48.20GB    44.80GB   /\n")
	case "info":
		p.Printf("/dev/nvme0s1d (1 parts, 460.00GB):\n")
		p.Printf("  Version: 1\n  Label: ROOT\n  Mounts: / (rw)\n")
	default:
		p.Printf("hammer2: %s: completed on /dev/nvme0s1d@ROOT\n", sub)
	}
	return 0
}

func cmdDisklabel64(_ context.Context, p *shell.Proc) int {
	p.Printf("# /dev/nvme0s1:\n")
	p.Printf("total sectors: 976771072\n")
	p.Printf("a:   2097152          0    4.2BSD   # /boot\n")
	p.Printf("b:  16777216    2097152      swap   # swap\n")
	p.Printf("d: 957896704   18874368   HAMMER2   # /\n")
	return 0
}

func cmdKldstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Id Refs Address            Size     Name\n")
	p.Printf(" 1   14 0xffffffff80200000 1c42000  kernel\n")
	p.Printf(" 2    1 0xffffffff81e42000 58000    hammer2.ko\n")
	p.Printf(" 3    1 0xffffffff81e9a000 42000    pf.ko\n")
	p.Printf(" 4    1 0xffffffff81edc000 28000    igb.ko\n")
	return 0
}

func cmdSwapinfo(_ context.Context, p *shell.Proc) int {
	p.Printf("Device          1K-blocks     Used    Avail Capacity  Type\n")
	p.Printf("/dev/nvme0s1b     8388608        0  8388608     0%%    Interleaved\n")
	return 0
}

func cmdPciconf(_ context.Context, p *shell.Proc) int {
	p.Printf("hostb0@pci0:0:0:0:\tclass=0x060000 card=0x089815d9 chip=0x59188086 rev=0x05 hdr=0x00\n")
	p.Printf("igb0@pci0:2:0:0:\tclass=0x020000 card=0x153315d9 chip=0x15338086 rev=0x03 hdr=0x00\n")
	p.Printf("nvme0@pci0:3:0:0:\tclass=0x010802 card=0xa801144d chip=0xa808144d rev=0x00 hdr=0x00\n")
	return 0
}

func cmdCamcontrol(_ context.Context, p *shell.Proc) int {
	p.Printf("<Samsung SSD 970 PRO 512GB 1B2QEXP7>  at scbus0 target 0 lun 0 (pass0,nvme0)\n")
	return 0
}

func cmdNvmectl(_ context.Context, p *shell.Proc) int {
	p.Printf("nvme0: Samsung SSD 970 PRO 512GB (512110MB)\n")
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	p.Printf("Copyright (c) 2003-2023 The DragonFly Project.\n")
	p.Printf("%s\n", kernelIdent)
	p.Printf("CPU: %s (3696.18-MHz K8-class CPU)\n", hwModel)
	p.Printf("real memory  = 34359738368 (32768 MB)\n")
	p.Printf("igb0: <Intel(R) I210 Gigabit Network Connection> Ethernet address: %s\n", defaultMAC)
	p.Printf("nvme0: <Samsung NVMe Controller> 512GB\n")
	p.Printf("Mounting root from hammer2:nvme0s1d@ROOT\n")
	return 0
}

func cmdPfctl(_ context.Context, p *shell.Proc) int {
	p.Printf("Status: Enabled for 51 days 06:14:22           Debug: Urgent\n")
	p.Printf("pass in on igb0 proto tcp from any to any port = ssh flags S/SA keep state\n")
	return 0
}

func (e *Env) cmdService(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-e") {
		p.Printf("/etc/rc.d/sshd\n/etc/rc.d/pf\n/etc/rc.d/dntpd\n" +
			"/usr/local/etc/rc.d/postgresql\n/usr/local/etc/rc.d/metabase\n/usr/local/etc/rc.d/apache24\n")
		return 0
	}
	if len(p.Args) >= 3 && p.Args[2] == "status" {
		p.Printf("%s is running as pid %d.\n", p.Args[1], e.mb.PID)
		return 0
	}
	p.Printf("sshd pf dntpd postgresql metabase geoserver opsportal kestra apache24\n")
	return 0
}

func cmdPkg(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && (p.Args[1] == "info" || p.Args[1] == "query") {
		p.Printf("apache24-2.4.58                Version 2.4.x of Apache web server\n")
		p.Printf("bash-5.2.21                    GNU Project's Bourne Again SHell\n")
		p.Printf("curl-8.4.0                     Command line tool and library for transferring data with URLs\n")
		p.Printf("node20-20.11.1                 V8 JavaScript for client and server\n")
		p.Printf("openjdk17-17.0.10+7.1          Java Development Kit 17\n")
		p.Printf("postgresql15-server-15.6       PostgreSQL is the most advanced open-source database available anywhere\n")
		p.Printf("sudo-1.9.15p5                  Allow others to run commands as root\n")
		p.Printf("wget-1.21.4                    Retrieve files from the Net via HTTP(S) and FTP\n")
		return 0
	}
	p.Printf("Updating Avalon repository catalogue...\nAvalon repository is up to date.\nAll repositories are up to date.\n")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("igb0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"+
		"\toptions=1b<RXCSUM,TXCSUM,VLAN_MTU,VLAN_HWTAGGING>\n"+
		"\tinet %s netmask %s broadcast 10.74.6.255\n"+
		"\tether %s\n\tmedia: Ethernet autoselect (1000baseT <full-duplex>)\n\tstatus: active\n",
		e.Config.IPv4, defaultNetmask, defaultMAC)
	p.Printf("lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n")
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("   route to: default\ndestination: default\n    gateway: %s\n  interface: igb0\n", e.Config.Gateway)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") || !strings.Contains(a, "r") {
			continue
		}
		p.Printf("Routing tables\nInternet:\nDestination        Gateway            Flags      Netif\n")
		p.Printf("default            %-18s UGSc        igb0\n", e.Config.Gateway)
		p.Printf("10.74.6.0/24       link#1             UC          igb0\n")
		p.Printf("127.0.0.1          link#2             UH           lo0\n")
		return 0
	}
	p.Printf("Active Internet connections (including servers)\nProto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n")
	p.Printf("tcp4       0      0  *.22                   *.*                    LISTEN\n")
	listeners := webapp.Listeners(e.webDaemons())
	for i := range listeners {
		p.Printf("tcp4       0      0  *.%-20d *.*                    LISTEN\n", listeners[i].Port)
	}
	return 0
}

func (e *Env) cmdSockstat(_ context.Context, p *shell.Proc) int {
	p.Printf("USER     COMMAND    PID   FD PROTO  LOCAL ADDRESS         FOREIGN ADDRESS\n")
	p.Printf("root     sshd       712    3 tcp4   *:22                  *:*\n")
	listeners := webapp.Listeners(e.webDaemons())
	for i := range listeners {
		l := &listeners[i]
		p.Printf("%-8s %-10s %-5d  6 tcp4   *:%-19d *:*\n", l.Daemon.User, l.Daemon.Comm, l.Daemon.PID, l.Port)
	}
	return 0
}

type dflyProc struct {
	user, tty, stat, cmd, args string
	pid, ppid, vsz, rss        int
}

func (e *Env) procList(p *shell.Proc) []dflyProc {
	rows := []dflyProc{
		{"root", "?", "ILs", "init", "/sbin/init --", 1, 0, 5240, 1280},
		{"root", "?", "Ss", "syslogd", "/usr/sbin/syslogd -s", 412, 1, 9820, 2640},
		{"root", "?", "Ss", "dntpd", "/usr/sbin/dntpd", 520, 1, 8420, 2120},
		{"root", "?", "Ss", "cron", "/usr/sbin/cron -s", 640, 1, 8120, 1980},
		{"root", "?", "Ss", "sshd", "sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups", 712, 1, 18420, 6840},
	}
	daemons := e.webDaemons()
	for i := range daemons {
		d := &daemons[i]
		rows = append(rows, dflyProc{d.User, "?", "Ss", d.Comm, d.Args, d.PID, d.PPID, d.VSZKB, d.RSSKB})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, dflyProc{vp.User, "?", "S", vp.Cmd, vp.Args, vp.PID, 1, 10240, 3200})
	}
	rows = append(rows, dflyProc{p.Sh.FS.User, unixcmd.SessionTTY(p), "Ss", "sh", "-sh", p.Sh.PID, 712, 9120, 3420})
	return rows
}

func (e *Env) cmdPs(_ context.Context, p *shell.Proc) int {
	p.Printf("USER       PID %%CPU %%MEM   VSZ   RSS  TT  STAT STARTED      TIME COMMAND\n")
	boot := e.BootTime.Format("2Jan06")
	for _, r := range e.procList(p) {
		p.Printf("%-8s %5d  0.0  0.1 %5d %5d  %-3s %-4s %-7s  0:00.12 %s\n",
			r.user, r.pid, r.vsz, r.rss, r.tty, r.stat, boot, r.args)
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

func (e *Env) cmdTop(_ context.Context, p *shell.Proc) int {
	rows := e.procList(p)
	p.Printf("load averages:  0.11,  0.09,  0.08;               up 51+06:14:22        %s\n", time.Now().UTC().Format("15:04:05"))
	p.Printf("%d processes: 1 running, %d sleeping\n", len(rows), len(rows)-1)
	p.Printf("CPU states:  0.4%% user,  0.0%% nice,  0.2%% system,  0.0%% interrupt, 99.4%% idle\n")
	p.Printf("Memory: 2410M Active, 14820M Inact, 6120M Wired, 280M Cache, 9138M Free\n")
	p.Printf("Swap: 8192M Total, 8192M Free\n\n")
	p.Printf("  PID USERNAME    PRI NICE  SIZE    RES STATE   C   TIME   WCPU COMMAND\n")
	for _, r := range rows {
		p.Printf("%5d %-10s  152    0 %5dK %5dK select  0   0:01  0.00%% %s\n",
			r.pid, r.user, r.vsz, r.rss, r.cmd)
	}
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf(" procs      memory      page                    disks     faults         cpu\n")
	p.Printf(" r b w     avm    fre   flt  re  pi  po    fr  sr nv0   in   sy   cs us sy id\n")
	p.Printf(" 0 0 0 2467840 9357312   14   0   0   0    12   0   2  128  412  224  0  1 99\n")
	return 0
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-h") {
		p.Printf("Filesystem         Size   Used  Avail Capacity  Mounted on\n")
		p.Printf("nvme0s1d@ROOT      456G    48G   408G    11%%    /\n")
		p.Printf("/dev/nvme0s1a      1.0G   214M   786M    21%%    /boot\n")
		p.Printf("tmpfs              8.0G   1.2M   8.0G     0%%    /tmp\n")
		return 0
	}
	p.Printf("Filesystem    1K-blocks     Used     Avail Capacity  Mounted on\n")
	p.Printf("nvme0s1d@ROOT 478948352 50541280 428407072    11%%    /\n")
	p.Printf("/dev/nvme0s1a   1048576   219136    804864    21%%    /boot\n")
	p.Printf("tmpfs           8388608     1228   8387380     0%%    /tmp\n")
	return 0
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	p.Printf("nvme0s1d@ROOT on / (hammer2, local)\n")
	p.Printf("/dev/nvme0s1a on /boot (ufs, local)\n")
	p.Printf("tmpfs on /tmp (tmpfs, local)\n")
	p.Printf("procfs on /proc (procfs, local)\n")
	return 0
}

func cmdUmount(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("umount: Operation not permitted")
		return 1
	}
	target := "/"
	if len(p.Args) >= 2 {
		target = p.Args[1]
	}
	p.Errorf("umount: unmount of %s failed: Device busy", target)
	return 1
}

func cmdW(h *unixcmd.Host) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		users := unixcmd.Users(p)
		p.Printf("%s\n", unixcmd.UptimeLine(h, users))
		p.Printf("USER       TTY      FROM              LOGIN@  IDLE WHAT\n")
		if users > 0 {
			p.Printf("%-10s pts/0    %-16s %s     - w\n", p.Sh.FS.User, h.From(p), h.Now().Format("3:04PM"))
		}
		return 0
	}
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	jump := env.SubnetJumpIP(e.Config.IPv4, "10.74.6.2")
	now := time.Now().UTC()
	p.Printf("%-10s pts/0    %-16s %s   still logged in\n", p.Sh.FS.User, jump, now.Format("Mon Jan _2 15:04"))
	p.Printf("%-10s pts/1    %-16s %s - %s  (00:18)\n", "ops", jump,
		now.Add(-4*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-4*time.Hour+18*time.Minute).Format("15:04"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
}

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	return shell.RunPasswd(p, "")
}

func cmdSudo(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "sudo") }
