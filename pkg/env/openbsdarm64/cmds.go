package openbsdarm64

import (
	"context"
	"io/fs"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Commands returns the map of native OpenBSD 8.0 arm64 commands keyed by
// resolved filesystem path.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 128)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	for name, fn := range solaris11.PortableCommands() {
		reg(fn, "/bin/"+name, "/usr/bin/"+name, "/sbin/"+name, "/usr/sbin/"+name, "/usr/local/bin/"+name)
	}
	reg(shell.Sh, "/bin/ksh", "/bin/sh")
	reg(shell.Bash, "/usr/local/bin/bash")

	reg(e.cmdUname, "/usr/bin/uname")
	reg(cmdArch, "/usr/bin/arch", "/usr/bin/machine")
	reg(e.cmdHostname, "/bin/hostname")
	reg(e.cmdSysctl, "/sbin/sysctl")
	reg(cmdPcidump, "/usr/sbin/pcidump")
	reg(e.cmdDmesg, "/sbin/dmesg")
	reg(e.cmdIfconfig, "/sbin/ifconfig")
	reg(e.cmdRoute, "/sbin/route")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(cmdPfctl, "/sbin/pfctl")
	reg(cmdRcctl, "/usr/sbin/rcctl")
	reg(cmdPkgInfo, "/usr/sbin/pkg_info")
	reg(cmdPkgAdd, "/usr/sbin/pkg_add")
	reg(cmdDoas, "/usr/bin/doas")
	reg(e.cmdPs, "/bin/ps")
	reg(cmdPgrepPkill, "/usr/bin/pgrep", "/usr/bin/pkill")
	reg(e.cmdTop, "/usr/bin/top")
	reg(cmdVmstat, "/usr/bin/vmstat")
	reg(cmdDf, "/bin/df")
	reg(cmdMount, "/sbin/mount")
	reg(e.cmdUptime, "/usr/bin/uptime")
	reg(cmdWho, "/usr/bin/who")
	reg(e.cmdW, "/usr/bin/w")
	reg(e.cmdLast, "/usr/bin/last")
	reg(e.cmdID, "/usr/bin/id")
	reg(cmdLs, "/bin/ls")
	reg(cmdStat, "/usr/bin/stat")
	reg(cmdPasswd, "/usr/bin/passwd")
	reg(cmdSu, "/usr/bin/su")
	reg(cmdPower, "/sbin/shutdown", "/sbin/reboot", "/sbin/halt")
	xferCfg := solaris11.TransferConfig{
		Fetcher:    e.Fetcher,
		OnOutbound: e.OnOutbound,
		WgetUA:     "Wget/1.25.0",
		CurlUA:     "curl/8.15.0",
	}
	reg(e.cmdFTP, "/usr/bin/ftp")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/local/bin/curl")
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/local/bin/wget")
	reg(e.cmdOutboundStub, "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")

	return cmds
}

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM, showP bool
	anyFlag := false
	endOpts := false
	for _, arg := range proc.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if endOpts || arg == "-" || !strings.HasPrefix(arg, "-") {
			proc.Errorf("usage: uname [-amnprsv]")
			return 1
		}
		anyFlag = true
		for i := 1; i < len(arg); i++ {
			switch arg[i] {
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
				proc.Errorf("uname: unknown option -- %c\nusage: uname [-amnprsv]", arg[i])
				return 1
			}
		}
	}
	if !anyFlag {
		showS = true
	}
	var out []string
	if showS {
		out = append(out, "OpenBSD")
	}
	if showN {
		out = append(out, e.Config.Hostname)
	}
	if showR {
		out = append(out, osRelease)
	}
	if showV {
		out = append(out, kernelVersion)
	}
	if showM {
		out = append(out, "arm64")
	}
	if showP {
		out = append(out, "aarch64")
	}
	proc.Printf("%s\n", strings.Join(out, " "))
	return 0
}

func cmdArch(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-s") || path.Base(p.Args[0]) == "machine" {
		p.Printf("arm64\n")
		return 0
	}
	p.Printf("OpenBSD.arm64\n")
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-s") {
		p.Printf("%s\n", e.Config.Hostname)
		return 0
	}
	p.Printf("%s.%s\n", e.Config.Hostname, e.Config.Domain)
	return 0
}

func (e *Env) cmdSysctl(_ context.Context, proc *shell.Proc) int {
	order := []string{
		"kern.ostype", "kern.osrelease", "kern.version", "kern.hostname",
		"kern.boottime", "kern.securelevel",
		"hw.machine", "hw.model", "hw.vendor", "hw.product",
		"hw.ncpu", "hw.ncpuonline", "hw.cpuspeed",
		"hw.physmem", "hw.usermem", "hw.pagesize",
		"vm.loadavg",
		"net.inet.ip.forwarding", "net.inet6.ip6.forwarding",
	}
	defaults := map[string]string{
		"kern.ostype":              "OpenBSD",
		"kern.osrelease":           osRelease,
		"kern.version":             "OpenBSD " + osRelease + " (GENERIC.MP) #0: Thu Oct  8 12:14:22 MDT 2026",
		"kern.hostname":            e.Config.Hostname + "." + e.Config.Domain,
		"kern.boottime":            e.BootTime.UTC().Format(time.ANSIC),
		"kern.securelevel":         "1",
		"hw.machine":               "arm64",
		"hw.model":                 hwModel,
		"hw.vendor":                "Raspberry Pi Foundation",
		"hw.product":               "Raspberry Pi 4 Model B",
		"hw.ncpu":                  strconv.Itoa(e.Cores),
		"hw.ncpuonline":            strconv.Itoa(e.Cores),
		"hw.cpuspeed":              "1500",
		"hw.physmem":               "4159500288",
		"hw.usermem":               "4110213120",
		"hw.pagesize":              "4096",
		"vm.loadavg":               "0.05 0.07 0.04",
		"net.inet.ip.forwarding":   "0",
		"net.inet6.ip6.forwarding": "0",
	}
	lookup := func(key string) (string, bool) {
		if val, ok := proc.Sh.FS.Meta("sysctl:" + key); ok {
			return val, true
		}
		val, ok := defaults[key]
		return val, ok
	}
	noName := false
	var specs []string
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'n':
					noName = true
				case 'a':
					specs = nil
				default:
				}
			}
			continue
		}
		specs = append(specs, arg)
	}
	if len(specs) == 0 {
		for _, k := range order {
			val, _ := lookup(k)
			if noName {
				proc.Printf("%s\n", val)
			} else {
				proc.Printf("%s=%s\n", k, val)
			}
		}
		return 0
	}
	status := 0
	for _, spec := range specs {
		if k, newVal, isWrite := strings.Cut(spec, "="); isWrite {
			oldVal, ok := lookup(k)
			if !ok {
				proc.Errorf("sysctl: %s: value is not available", k)
				status = 1
				continue
			}
			if proc.Sh.FS.User != "root" {
				proc.Errorf("sysctl: %s: Operation not permitted", k)
				status = 1
				continue
			}
			proc.Sh.FS.SetMeta("sysctl:"+k, newVal)
			proc.Printf("%s: %s -> %s\n", k, oldVal, newVal)
			continue
		}
		if val, ok := lookup(spec); ok {
			if noName {
				proc.Printf("%s\n", val)
			} else {
				proc.Printf("%s=%s\n", spec, val)
			}
			continue
		}
		prefix := spec + "."
		matched := false
		for _, k := range order {
			if !strings.HasPrefix(k, prefix) {
				continue
			}
			matched = true
			val, _ := lookup(k)
			if noName {
				proc.Printf("%s\n", val)
			} else {
				proc.Printf("%s=%s\n", k, val)
			}
		}
		if !matched {
			proc.Errorf("sysctl: %s: value is not available", spec)
			status = 1
		}
	}
	return status
}

func cmdPcidump(_ context.Context, proc *shell.Proc) int {
	verbose := false
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") && strings.Contains(arg, "v") {
			verbose = true
		}
	}
	proc.Printf("Domain /dev/pci0:\n")
	proc.Printf(" 0:0:0: Broadcom BCM2711\n")
	if verbose {
		proc.Printf("\t0x0000: Vendor ID: 14e4, Product ID: 2711\n")
		proc.Printf("\t0x0008: Class: 06 bridge, Subclass: 04 PCI\n")
	}
	proc.Printf(" 1:0:0: VIA VL805 xHCI\n")
	if verbose {
		proc.Printf("\t0x0000: Vendor ID: 1106, Product ID: 3483\n")
		proc.Printf("\t0x0008: Class: 0c serial bus, Subclass: 03 USB\n")
	}
	return 0
}

func (*Env) cmdDmesg(_ context.Context, p *shell.Proc) int {
	lines := []string{
		"OpenBSD " + osRelease + " (GENERIC.MP) #0: Thu Oct  8 12:14:22 MDT 2026",
		"    deraadt@arm64.openbsd.org:/usr/src/sys/arch/arm64/compile/GENERIC.MP",
		"real mem  = 4159500288 (3966MB)",
		"avail mem = 3981213696 (3796MB)",
		"random: good seed from bootblocks",
		"mainbus0 at root: " + hwModel,
		"psci0 at mainbus0: PSCI 1.1, SMCCC 1.2",
		"cpu0 at mainbus0 mpidr 0: ARM Cortex-A72 r0p3",
		"cpu1 at mainbus0 mpidr 1: ARM Cortex-A72 r0p3",
		"cpu2 at mainbus0 mpidr 2: ARM Cortex-A72 r0p3",
		"cpu3 at mainbus0 mpidr 3: ARM Cortex-A72 r0p3",
		"simplebus0 at mainbus0: \"soc\"",
		"bse0 at simplebus0: address " + defaultMAC,
		"brgphy0 at bse0 phy 1: BCM54213PE 10/100/1000baseT PHY, rev. 2",
		"sdhc0 at simplebus0",
		"sdmmc0 at sdhc0: 4-bit, sd high-speed, mmc high-speed, dma",
		"scsibus0 at sdmmc0: 2 targets, initiator 0",
		"sd0 at scsibus0 targ 1 lun 0: <SD/MMC, SD64G, 0080> removable",
		"sd0: 60906MB, 512 bytes/sector, 124735488 sectors",
		"vscsi0 at root",
		"softraid0 at root",
		"root on sd0a (c4b81a92e0d412f1.a) swap on sd0b dump on sd0b",
	}
	for _, line := range lines {
		p.Printf("%s\n", line)
	}
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 32768\n")
	p.Printf("\tindex 3 priority 0 llprio 3\n\tgroups: lo\n")
	p.Printf("\tinet6 ::1 prefixlen 128\n\tinet6 fe80::1%%lo0 prefixlen 64 scopeid 0x3\n\tinet 127.0.0.1 netmask 0xff000000\n")
	p.Printf("bse0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n")
	p.Printf("\tlladdr %s\n\tindex 1 priority 0 llprio 3\n\tgroups: egress\n", defaultMAC)
	p.Printf("\tmedia: Ethernet autoselect (1000baseT full-duplex,rxpause,txpause)\n\tstatus: active\n")
	p.Printf("\tinet %s netmask %s broadcast 10.64.4.255\n", e.Config.IPv4, defaultNetmask)
	p.Printf("\tinet6 %s prefixlen 64 scopeid 0x1\n", defaultIPv6)
	p.Printf("pflog0: flags=141<UP,RUNNING,PROMISC> mtu 33136\n\tindex 4 priority 0 llprio 3\n\tgroups: pflog\n")
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("Routing tables\n\nInternet:\n")
	p.Printf("Destination        Gateway            Flags   Refs      Use   Mtu  Prio Iface\n")
	p.Printf("default            %-18s UGS        4   218490     -     8 bse0\n", e.Config.Gateway)
	p.Printf("10.64.4/24         %-18s UCn        1        0     -     4 bse0\n", e.Config.IPv4)
	p.Printf("127/8              127.0.0.1          UGRS       0        0 32768     8 lo0\n")
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && strings.Contains(arg, "r") {
			return e.cmdRoute(context.Background(), p) //nolint:contextcheck // pure print helper
		}
	}
	p.Printf("Active Internet connections (including servers)\n")
	p.Printf("Proto   Recv-Q Send-Q  Local Address          Foreign Address        TCP-State\n")
	p.Printf("tcp          0      0  *.22                   *.*                    LISTEN\n")
	p.Printf("tcp          0      0  %-22s 10.64.4.2.49182        ESTABLISHED\n", e.Config.IPv4+".22")
	p.Printf("tcp6         0      0  *.22                   *.*                    LISTEN\n")
	return 0
}

func cmdPfctl(_ context.Context, proc *shell.Proc) int {
	if proc.Sh.FS.User != "root" {
		proc.Errorf("pfctl: /dev/pf: Permission denied")
		return 1
	}
	enabled := true
	if st, ok := proc.Sh.FS.Meta("fw:pf:enabled"); ok {
		enabled = st == "1"
	}
	defaultRules := "block return all\npass out quick inet all flags S/SA\n" +
		"pass in on egress inet proto tcp from any to any port = 22 flags S/SA\n"
	rules, ok := proc.Sh.FS.Meta("fw:pf:rules")
	if !ok {
		rules = defaultRules
	}
	args := proc.Args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-d":
			proc.Sh.FS.SetMeta("fw:pf:enabled", "0")
			proc.Printf("pf disabled\n")
			return 0
		case arg == "-e":
			proc.Sh.FS.SetMeta("fw:pf:enabled", "1")
			proc.Printf("pf enabled\n")
			return 0
		case arg == "-F" && i+1 < len(args):
			i++
			if args[i] == "all" || args[i] == "rules" {
				proc.Sh.FS.SetMeta("fw:pf:rules", "")
			}
			proc.Printf("rules cleared\n")
			return 0
		case arg == "-f" && i+1 < len(args):
			i++
			data, err := proc.Sh.FS.ReadFile(proc.Abs(args[i]))
			if err != nil {
				proc.Errorf("pfctl: %s: No such file or directory", args[i])
				return 1
			}
			proc.Sh.FS.SetMeta("fw:pf:rules", string(data))
			return 0
		case arg == "-sr" || (strings.HasPrefix(arg, "-s") && strings.Contains(arg, "r")):
			proc.Printf("%s", rules)
			return 0
		case arg == "-sa":
			proc.Printf("FILTER RULES:\n%s\n", rules)
			proc.Printf("INFO:\nStatus: %s\n", obsdPFStatus(enabled))
			return 0
		default:
		}
	}
	proc.Printf("Status: %s              Debug: err\n", obsdPFStatus(enabled))
	proc.Printf("State Table                          Total             Rate\n")
	proc.Printf("  current entries                        4\n")
	return 0
}

func obsdPFStatus(enabled bool) string {
	if enabled {
		return "Enabled for 31 days 08:14:12"
	}
	return "Disabled"
}

func cmdRcctl(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 3 && p.Args[1] == "ls" {
		p.Printf("cron\nntpd\npflogd\nslaacd\nsshd\nsyslogd\n")
		return 0
	}
	if len(p.Args) >= 3 && p.Args[1] == "check" {
		p.Printf("%s(ok)\n", p.Args[2])
		return 0
	}
	p.Printf("sshd_flags=\nntpd_flags=\n")
	return 0
}

func cmdPkgInfo(_ context.Context, p *shell.Proc) int {
	p.Printf("bash-5.2.37         GNU Bourne Again Shell\n")
	p.Printf("curl-8.15.0         transfer files with URL syntax\n")
	p.Printf("quirks-7.82         exceptions to pkg_add rules\n")
	p.Printf("wget-1.25.0         retrieve files from the web via HTTP, HTTPS and FTP\n")
	return 0
}

func cmdPkgAdd(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("pkg_add must be run as root")
		return 1
	}
	p.Errorf("https://cdn.openbsd.org/pub/OpenBSD/%s/packages/aarch64/: no route to host", osRelease)
	return 1
}

func cmdDoas(ctx context.Context, p *shell.Proc) int {
	return solaris11.RunSudo(ctx, p, "doas")
}

func cmdPgrepPkill(_ context.Context, p *shell.Proc) int {
	procs := []solaris11.ProcessInfo{
		{PID: 1, Cmd: "init", Args: "/sbin/init"},
		{PID: 214, Cmd: "syslogd", Args: "syslogd: [priv]"},
		{PID: 268, Cmd: "pflogd", Args: "pflogd: [running]"},
		{PID: 388, Cmd: "ntpd", Args: "ntpd: ntp engine"},
		{PID: 412, Cmd: "sshd", Args: "sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups"},
		{PID: 456, Cmd: "cron", Args: "/usr/sbin/cron"},
		{PID: p.Sh.PID, Cmd: "ksh", Args: "-ksh (ksh)"},
	}
	return solaris11.RunPgrepPkill(p, procs)
}

func (e *Env) cmdPs(_ context.Context, p *shell.Proc) int {
	p.Printf("USER       PID %%CPU %%MEM   VSZ   RSS TT  STAT   STARTED       TIME COMMAND\n")
	boot := e.BootTime.Format("Jan02")
	p.Printf("root         1  0.0  0.0   912   724 ??  Is     %-6s     0:01.14 /sbin/init\n", boot)
	p.Printf("_syslogd   214  0.0  0.1  1420  2180 ??  Ip     %-6s     0:03.42 syslogd: [priv]\n", boot)
	p.Printf("_pflogd    268  0.0  0.0   880  1120 ??  Sp     %-6s     0:02.18 pflogd: [running]\n", boot)
	p.Printf("_ntp       388  0.0  0.1  1180  1940 ??  Sp     %-6s     0:08.91 ntpd: ntp engine\n", boot)
	p.Printf("root       412  0.0  0.1  1620  2840 ??  Is     %-6s     0:04.12 sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups\n", boot)
	p.Printf("root       456  0.0  0.0   840  1140 ??  Is     %-6s     0:01.08 /usr/sbin/cron\n", boot)
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		p.Printf("%-10s %5d  0.0  0.2  8192  4096 ??  Ss     %s     0:00.10 %s\n",
			vp.User, vp.PID, time.Unix(vp.Started, 0).UTC().Format("15:04"), vp.Args)
	}
	p.Printf("%-10s %3d  0.0  0.1  1240  2120 p0  Ss     %s     0:00.04 -ksh (ksh)\n", p.Sh.FS.User, p.Sh.PID, time.Now().UTC().Format("15:04"))
	return 0
}

func (e *Env) cmdTop(_ context.Context, p *shell.Proc) int {
	p.Printf("load averages:  0.05,  0.07,  0.04    %s.%s %s\n",
		e.Config.Hostname, e.Config.Domain, time.Now().UTC().Format("15:04:05"))
	p.Printf("24 processes: 23 idle, 1 on processor\n")
	p.Printf("Memory: Real: 214M/982M act/tot Free: 2912M Cache: 612M Swap: 0K/1024M\n")
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf(" procs    memory       page                    disks    traps          cpu\n")
	p.Printf(" r   s   avm     fre  flt  re  pi  po  fr  sr sd0  int   sys   cs us sy id\n")
	p.Printf(" 1  23  214M   2912M   14   0   0   0   0   0   1   48   112   84  0  1 99\n")
	return 0
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	p.Printf("Filesystem     Size    Used   Avail Capacity  Mounted on\n")
	p.Printf("/dev/sd0a     1005M    142M    813M    15%%    /\n")
	p.Printf("/dev/sd0d      2.0G    128K    1.9G     1%%    /tmp\n")
	p.Printf("/dev/sd0e      4.0G    218M    3.6G     6%%    /var\n")
	p.Printf("/dev/sd0f     12.0G    1.8G    9.6G    16%%    /usr\n")
	p.Printf("/dev/sd0g     38.0G    412M   35.7G     1%%    /home\n")
	return 0
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	p.Printf("/dev/sd0a on / type ffs (local)\n")
	p.Printf("/dev/sd0d on /tmp type ffs (local, nodev, nosuid)\n")
	p.Printf("/dev/sd0e on /var type ffs (local, nodev, nosuid)\n")
	p.Printf("/dev/sd0f on /usr type ffs (local, nodev)\n")
	p.Printf("/dev/sd0g on /home type ffs (local, nodev, nosuid)\n")
	return 0
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	dur := max(time.Since(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	p.Printf(" %s  up %d days, %2d:%02d, 1 user, load averages: 0.05, 0.07, 0.04\n",
		time.Now().UTC().Format("3:04PM"), days, hours, mins)
	return 0
}

func cmdWho(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s ttyp0    %s\t(10.64.4.2)\n", p.Sh.FS.User, time.Now().UTC().Format("Jan _2 15:04"))
	return 0
}

func (e *Env) cmdW(_ context.Context, p *shell.Proc) int {
	_ = e.cmdUptime(context.Background(), p) //nolint:contextcheck // pure print helper
	p.Printf("USER    TTY FROM              LOGIN@  IDLE WHAT\n")
	p.Printf("%-7s p0  10.64.4.2        %s     0 w\n", p.Sh.FS.User, time.Now().UTC().Format("3:04PM"))
	return 0
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s ttyp0    10.64.4.2        %s   still logged in\n", p.Sh.FS.User, time.Now().UTC().Format("Mon Jan _2 15:04"))
	p.Printf("reboot   ~                         %s\n", e.BootTime.Format("Mon Jan _2 15:04"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	u, _ := e.LookupPersonaUser(p.Sh.FS.User)
	extra := ""
	if u.Name == "ops" {
		extra = ", 0(wheel)"
	}
	p.Printf("uid=%d(%s) gid=%d(%s) groups=%d(%s)%s\n", u.UID, u.Name, u.GID, u.Group, u.GID, u.Group, extra)
	return 0
}

func cmdLs(_ context.Context, p *shell.Proc) int {
	showAll, longFmt := false, false
	var targets []string
	for _, arg := range p.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			if strings.ContainsAny(arg[1:], "aA") {
				showAll = true
			}
			if strings.Contains(arg[1:], "l") {
				longFmt = true
			}
			continue
		}
		targets = append(targets, arg)
	}
	if len(targets) == 0 {
		targets = []string{"."}
	}
	status := 0
	for _, tgt := range targets {
		abs := p.Abs(tgt)
		node, err := p.Sh.FS.Lstat(abs)
		if err != nil {
			p.Errorf("ls: %s: No such file or directory", tgt)
			status = 1
			continue
		}
		if !node.Mode.IsDir() {
			printBSDLs(p, tgt, node, longFmt)
			continue
		}
		names, err := p.Sh.FS.ReadDir(abs)
		if err != nil {
			p.Errorf("ls: %s: %v", tgt, err)
			status = 1
			continue
		}
		for _, name := range names {
			if !showAll && strings.HasPrefix(name, ".") {
				continue
			}
			if child, cErr := p.Sh.FS.Lstat(path.Join(abs, name)); cErr == nil {
				printBSDLs(p, name, child, longFmt)
			}
		}
	}
	return status
}

func printBSDLs(p *shell.Proc, name string, node vfs.Node, longFmt bool) {
	if !longFmt {
		p.Printf("%s\n", name)
		return
	}
	owner, group := node.Owner, node.Group
	if owner == "" {
		owner = "root"
	}
	if group == "" {
		group = "wheel"
	}
	disp := name
	if node.Mode&fs.ModeSymlink != 0 && node.Target != "" {
		disp += " -> " + node.Target
	}
	p.Printf("%s 1 %-8s %-8s %8d %s %s\n",
		node.Mode.String(), owner, group, node.Size, node.MTime.Format("Jan _2 15:04"), disp)
}

func cmdStat(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		node, err := p.Sh.FS.Lstat(p.Abs(arg))
		if err != nil {
			p.Errorf("stat: %s: No such file or directory", arg)
			return 1
		}
		p.Printf("0 0 %s 1 %s %s 0 %d %q %s\n",
			node.Mode.String(), node.Owner, node.Group, node.Size, node.MTime.Format("Jan _2 15:04:05 2006"), arg)
	}
	return 0
}

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	p.Errorf("passwd: permission denied")
	return 1
}

func cmdSu(_ context.Context, p *shell.Proc) int {
	p.Errorf("Sorry")
	return 1
}

func cmdPower(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("%s: Operation not permitted", path.Base(p.Args[0]))
		return 1
	}
	p.Sh.Exited = true
	p.Printf("System going down IMMEDIATELY\n")
	return 0
}

// cmdFTP implements OpenBSD's native `ftp(1)` HTTP/HTTPS fetcher (`ftp -o - URL`).
func (e *Env) cmdFTP(ctx context.Context, p *shell.Proc) int {
	outPath, targetURL := "", ""
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if arg == "-o" && i+1 < len(p.Args) {
			i++
			outPath = p.Args[i]
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if targetURL == "" {
			targetURL = arg
		}
	}
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		if e.OnOutbound != nil {
			e.OnOutbound("ftp", p.Args[1:])
		}
		p.Errorf("ftp: connect: Connection timed out")
		return 1
	}
	if e.Fetcher == nil {
		p.Errorf("ftp: no address associated with name")
		return 1
	}
	resp, err := e.Fetcher.Get(ctx, targetURL, "OpenBSD ftp")
	if err != nil {
		p.Errorf("ftp: %v", err)
		return 1
	}
	if outPath == "-" {
		_, _ = p.Stdout.Write(resp.Body) //nolint:errcheck // best-effort stdout
		return 0
	}
	if outPath == "" {
		outPath = filenameFromURL(targetURL)
	}
	destAbs := p.Abs(outPath)
	p.Sh.FS.SetSourceURL(destAbs, targetURL)
	if err := p.Sh.FS.WriteFile(destAbs, resp.Body, 0o644, false); err != nil {
		p.Errorf("ftp: %s: %v", outPath, err)
		return 1
	}
	p.Errorf("100%% |***********************************************| %d       00:00", len(resp.Body))
	return 0
}

func (e *Env) cmdOutboundStub(_ context.Context, p *shell.Proc) int {
	tool := path.Base(p.Args[0])
	if e.OnOutbound != nil {
		e.OnOutbound(tool, p.Args[1:])
	}
	p.Errorf("%s: Connection timed out", tool)
	return 1
}

func filenameFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "index.html"
	}
	base := path.Base(u.Path)
	if base == "" || base == "/" || base == "." {
		return "index.html"
	}
	return base
}
