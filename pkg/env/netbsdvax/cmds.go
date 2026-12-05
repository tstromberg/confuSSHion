package netbsdvax

import (
	"context"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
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
	reg(shell.Sh, "/bin/sh", "/bin/ksh", "/bin/csh")
	reg(debianriscv.CmdLs, "/bin/ls")
	reg(debianriscv.CmdStat, "/usr/bin/stat")
	reg(debianriscv.CmdGNUTar, "/bin/tar")

	reg(e.cmdUname, "/usr/bin/uname")
	reg(e.cmdHostname, "/bin/hostname")
	reg(e.cmdSysctl, "/sbin/sysctl")
	reg(cmdDmesg, "/sbin/dmesg")
	reg(cmdVmstat, "/usr/bin/vmstat")
	reg(e.cmdUptime, "/usr/bin/uptime")
	reg(e.cmdW, "/usr/bin/w")
	reg(cmdWho, "/usr/bin/who")
	reg(e.cmdID, "/usr/bin/id")
	reg(cmdPs, "/bin/ps")
	reg(cmdTop, "/usr/bin/top")
	reg(cmdPgrepPkill, "/usr/bin/pgrep", "/usr/bin/pkill")
	reg(cmdDf, "/bin/df")
	reg(cmdMount, "/sbin/mount")
	reg(e.cmdIfconfig, "/sbin/ifconfig")
	reg(e.cmdRoute, "/sbin/route")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(cmdNpfctl, "/sbin/npfctl")
	reg(cmdPkgInfo, "/usr/sbin/pkg_info")
	reg(cmdPkgin, "/usr/pkg/bin/pkgin")
	reg(cmdService, "/usr/sbin/service")
	reg(cmdPasswd, "/usr/bin/passwd")
	reg(cmdSu, "/usr/bin/su")
	reg(cmdPower, "/sbin/reboot", "/sbin/halt", "/sbin/shutdown")

	xferCfg := solaris11.TransferConfig{Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "NetBSD-ftp/20240201", CurlUA: "curl/8.10.1"}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/pkg/bin/wget", "/usr/bin/ftp")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/pkg/bin/curl")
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

func (e *Env) cmdSysctl(_ context.Context, p *shell.Proc) int {
	vals := map[string]string{
		"kern.ostype":    "NetBSD",
		"kern.osrelease": kernelRelease,
		"kern.hostname":  e.Config.Hostname,
		"hw.machine":     "vax",
		"hw.model":       "VAXstation 4000/90",
		"hw.ncpu":        "1",
		"hw.physmem":     "67108864",
		"hw.usermem":     "54288384",
		"hw.pagesize":    "4096",
	}
	if slices.Contains(p.Args[1:], "-a") || len(p.Args) == 1 {
		keys := []string{"kern.ostype", "kern.osrelease", "kern.hostname", "hw.machine", "hw.model", "hw.ncpu", "hw.physmem"}
		for _, k := range keys {
			p.Printf("%s = %s\n", k, vals[k])
		}
		return 0
	}
	valOnly := slices.Contains(p.Args[1:], "-n")
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if v, ok := vals[arg]; ok {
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
	p.Printf("[     1.000000] Copyright (c) 1996, 1997, 1998, 1999, 2000-2024\n")
	p.Printf("[     1.000000]     The NetBSD Foundation, Inc.  All rights reserved.\n")
	p.Printf("[     1.000000] %s\n", kernelVersion)
	p.Printf("[     1.000000] total memory = 65536 KB\n")
	p.Printf("[     1.000000] avail memory = 56124 KB\n")
	p.Printf("[     1.000000] mainbus0 (root)\n")
	p.Printf("[     1.000000] cpu0 at mainbus0: KA49, NVAX (0x01040006)\n")
	p.Printf("[     1.000000] vsbus0 at mainbus0\n")
	p.Printf("[     1.000000] le0 at vsbus0 csr 0x200e0000 vec 770 ipl 14 maskbit 1 buf 0x00000000-0x0000ffff\n")
	p.Printf("[     1.000000] le0: address %s\n", defaultMAC)
	p.Printf("[     1.000000] asc0 at vsbus0 csr 0x200c0080 vec 774 ipl 14 maskbit 0: NCR53C94, 25MHz, SCSI ID 6\n")
	p.Printf("[     1.000000] sd0 at scsibus0 target 0 lun 0: <DEC, RZ26     (C) DEC, 392A> disk fixed\n")
	p.Printf("[     1.000000] sd0: 1001 MB, 2570 cyl, 14 head, 57 sec, 512 bytes/sect x 2050860 sectors\n")
	p.Printf("[     1.000000] boot device: sd0\n")
	p.Printf("[     1.000000] root on sd0a dumps on sd0b\n")
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf(" procs    memory      page                       disks   faults      cpu\n")
	p.Printf(" r b      avm    fre  flt  re  pi   po   fr   sr s0        in   sy  cs us sy id\n")
	p.Printf(" 0 0    18420  34120    8   0   0    0    0    0  1       112   84  42  1  2 97\n")
	return 0
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	dur := max(time.Since(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	p.Printf(" %s  up %d days, %2d:%02d, 1 user, load averages: 0.12, 0.08, 0.05\n",
		time.Now().UTC().Format("3:04PM"), days, hours, mins)
	return 0
}

func (e *Env) cmdW(_ context.Context, p *shell.Proc) int {
	_ = e.cmdUptime(context.Background(), p) //nolint:contextcheck // pure print helper
	p.Printf("USER    TTY FROM             LOGIN@  IDLE WHAT\n")
	p.Printf("%-7s pts 10.10.4.2        %s     0 w\n", p.Sh.FS.User, time.Now().UTC().Format("3:04PM"))
	return 0
}

func cmdWho(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s pts/0    %s (10.10.4.2)\n", p.Sh.FS.User, time.Now().UTC().Format("Jan _2 15:04"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	usr, _ := e.LookupPersonaUser(p.Sh.FS.User)
	p.Printf("uid=%d(%s) gid=%d(%s) groups=%d(%s)\n", usr.UID, usr.Name, usr.GID, usr.Group, usr.GID, usr.Group)
	return 0
}

type procRow struct {
	user, tty, stat, cmd, args string
	pid, vsz, rss              int
}

func procList(p *shell.Proc) []procRow {
	rows := []procRow{
		{pid: 1, user: "root", vsz: 1624, rss: 780, tty: "?", stat: "Is", cmd: "init", args: "/sbin/init"},
		{pid: 184, user: "root", vsz: 2412, rss: 1120, tty: "?", stat: "Ss", cmd: "syslogd", args: "/usr/sbin/syslogd -s"},
		{
			pid: 312, user: "root", vsz: 4820, rss: 2340, tty: "?", stat: "Is",
			cmd: "sshd", args: "sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups",
		},
		{pid: 388, user: "root", vsz: 1840, rss: 940, tty: "?", stat: "Is", cmd: "cron", args: "/usr/sbin/cron"},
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

func cmdPs(_ context.Context, p *shell.Proc) int {
	p.Printf("USER     PID %%CPU %%MEM   VSZ  RSS TTY   STAT STARTED    TIME COMMAND\n")
	for _, r := range procList(p) {
		p.Printf("%-8s %3d  0.0  1.5 %5d %4d %-5s %-4s 10:00AM 0:00.12 %s\n",
			r.user, r.pid, r.vsz, r.rss, r.tty, r.stat, r.args)
	}
	return 0
}

func cmdTop(_ context.Context, p *shell.Proc) int {
	rows := procList(p)
	p.Printf("load averages:  0.12,  0.08,  0.05;               up 62+14:02:18\n")
	p.Printf("%d processes: 1 runnable, %d sleeping\n", len(rows), len(rows)-1)
	p.Printf("Memory: 18M Act, 4200K Inact, 6800K Wired, 34M Free\n\n")
	p.Printf("  PID USERNAME PRI NICE   SIZE   RES STATE      TIME   WCPU    CPU COMMAND\n")
	for _, r := range rows {
		p.Printf("%5d %-8s  85    0 %5dK %4dK wait       0:00  0.00%%  0.00%% %s\n",
			r.pid, r.user, r.vsz, r.rss, r.cmd)
	}
	return 0
}

func cmdPgrepPkill(_ context.Context, p *shell.Proc) int {
	rows := procList(p)
	procs := make([]solaris11.ProcessInfo, len(rows))
	for i, r := range rows {
		procs[i] = solaris11.ProcessInfo{PID: r.pid, Cmd: r.cmd, Args: r.args}
	}
	return solaris11.RunPgrepPkill(p, procs)
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-h") {
		p.Printf("Filesystem         Size       Used      Avail %%Cap Mounted on\n")
		p.Printf("/dev/sd0a          912M       418M       448M  48%% /\n")
		p.Printf("tmpfs               16M        12K        16M   0%% /tmp\n")
		return 0
	}
	p.Printf("Filesystem    1K-blocks       Used      Avail %%Cap Mounted on\n")
	p.Printf("/dev/sd0a        933888     428032     459160  48%% /\n")
	p.Printf("tmpfs             16384         12      16372   0%% /tmp\n")
	return 0
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	p.Printf("/dev/sd0a on / type ffs (local)\n")
	p.Printf("tmpfs on /tmp type tmpfs (local)\n")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("le0: flags=0x8863<UP,BROADCAST,NOTRAILERS,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"+
		"\taddress: %s\n\tinet %s/24 broadcast 10.10.4.255 flags 0\n",
		defaultMAC, e.Config.IPv4)
	p.Printf("lo0: flags=0x8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 33624\n\tinet 127.0.0.1/8 flags 0\n")
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("Routing tables\nInternet:\nDestination        Gateway            Flags    Interface\n")
	p.Printf("default            %-18s UG       le0\n", e.Config.Gateway)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (including servers)\n")
	p.Printf("Proto Recv-Q Send-Q  Local Address          Foreign Address        State\n")
	p.Printf("tcp        0      0  *.22                   *.*                    LISTEN\n")
	p.Printf("tcp        0      0  %-22s 10.10.4.2.51204        ESTABLISHED\n", e.Config.IPv4+".22")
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
	return 0
}

func cmdPkgin(_ context.Context, p *shell.Proc) int {
	p.Printf("nothing to do.\n")
	return 0
}

func cmdService(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 3 && p.Args[2] == "status" {
		p.Printf("%s is running as pid 312.\n", p.Args[1])
		return 0
	}
	p.Printf("sshd\nsyslogd\ncron\nnpf\n")
	return 0
}

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	p.Errorf("passwd: Unable to change password")
	return 1
}

func cmdSu(_ context.Context, p *shell.Proc) int {
	p.Errorf("su: Sorry")
	return 1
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
