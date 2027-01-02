package openbsdarm64

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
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
	h := e.host()

	portable := posixcmd.PortableCommands()
	posixcmd.ApplyBSDCoreutils(portable)
	portable["sleep"] = posixcmd.CmdOpenBSDSleep
	portable["nohup"] = posixcmd.CmdNetBSDNohup
	for name, fn := range portable {
		reg(fn, "/bin/"+name, "/usr/bin/"+name, "/sbin/"+name, "/usr/sbin/"+name, "/usr/local/bin/"+name)
	}
	reg(shell.POSIXSh, "/bin/ksh", "/bin/sh")
	reg(shell.Bash, "/usr/local/bin/bash")

	reg(e.cmdUname, "/usr/bin/uname")
	reg(cmdArch, "/usr/bin/arch", "/usr/bin/machine")
	reg(unixcmd.BSDHostname(h, true), "/bin/hostname")
	reg(e.cmdSysctl, "/sbin/sysctl")
	reg(cmdPcidump, "/usr/sbin/pcidump")
	reg(e.cmdDmesg, "/sbin/dmesg")
	reg(e.cmdIfconfig, "/sbin/ifconfig")
	reg(e.cmdRoute, "/sbin/route")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(e.cmdPfctl, "/sbin/pfctl")
	reg(cmdRcctl, "/usr/sbin/rcctl")
	reg(cmdPkgInfo, "/usr/sbin/pkg_info")
	reg(cmdPkgAdd, "/usr/sbin/pkg_add")
	reg(cmdDoas, "/usr/bin/doas")
	reg(unixcmd.BSDPS(h, e.MemoryMB*1024, psTTY, e.procList), "/bin/ps")
	reg(posixcmd.NewPgrepCommand(e.procList), "/usr/bin/pgrep", "/usr/bin/pkill")
	reg(e.cmdTop, "/usr/bin/top")
	reg(unixcmd.Vi(unixcmd.ViBSD), "/usr/bin/vi", "/usr/bin/view")
	reg(cmdVmstat, "/usr/bin/vmstat")
	reg(cmdDf, "/bin/df")
	reg(cmdMount, "/sbin/mount")
	reg(cmdUmount, "/sbin/umount")
	reg(cmdDisklabel, "/sbin/disklabel")
	reg(cmdFdisk, "/sbin/fdisk")
	reg(cmdSwapctl, "/sbin/swapctl")
	reg(cmdBioctl, "/sbin/bioctl")
	reg(cmdUsbdevs, "/usr/sbin/usbdevs")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime")
	reg(cmdWho(h), "/usr/bin/who")
	reg(unixcmd.BSDW(h, "p0", 17, "0"), "/usr/bin/w")
	reg(e.cmdLast, "/usr/bin/last")
	reg(e.cmdID, "/usr/bin/id")
	reg(cmdLs, "/bin/ls")
	reg(cmdStat, "/usr/bin/stat")
	reg(linuxcmd.CmdGNUTar, "/bin/tar")
	reg(posixcmd.CmdBSDChecksum, "/bin/md5", "/bin/sha1", "/bin/sha256", "/bin/sha512")
	reg(posixcmd.NewSshdCommand(e.SSHBanner), "/usr/sbin/sshd")
	reg(posixcmd.CmdCronStub, "/usr/sbin/cron")
	reg(posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingOpenBSD), "/sbin/ping", "/sbin/ping6")
	reg(posixcmd.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "bsd"), "/usr/sbin/traceroute", "/usr/sbin/traceroute6")
	reg(cmdUserinfo, "/usr/sbin/userinfo")
	reg(cmdConfig, "/usr/sbin/config")
	reg(cmdNslookup, "/usr/bin/nslookup")
	reg(cmdGroupinfo, "/usr/sbin/groupinfo")
	reg(unixcmd.OpenBSDPasswd(), "/usr/bin/passwd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBMasterPasswd, DefaultHome: "/home", DefaultShell: "/bin/ksh",
		HashPrefix: "$2b$10$", GroupPasswd: "*", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/useradd", "/usr/sbin/adduser")
	reg(shell.NewUsermodCmd(uadm), "/usr/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/usr/sbin/groupadd", "/usr/sbin/groupdel")
	reg(shell.NewBSDUserCmd(uadm), "/usr/sbin/user", "/usr/sbin/group")
	reg(unixcmd.Su(unixcmd.SuOpenBSD), "/usr/bin/su")
	reg(unixcmd.RootPower("%s: Operation not permitted", "System going down IMMEDIATELY"), "/sbin/shutdown", "/sbin/reboot", "/sbin/halt")
	xferCfg := posixcmd.TransferConfig{
		Fetcher:    e.Fetcher,
		OnOutbound: e.OnOutbound,
		Sites:      e.WebSites(),
		LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
		WgetUA:     "Wget/1.25.0",
		CurlUA:     "curl/8.15.0",
	}
	reg(e.cmdFTP, "/usr/bin/ftp")
	reg(posixcmd.NewCurlCommand(xferCfg), "/usr/local/bin/curl")
	reg(posixcmd.NewWgetCommand(xferCfg), "/usr/local/bin/wget")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.kestra.JavaCommand(), e.kestra.Java)
	reg(e.kestra.Command(), e.kestra.Dir+"/kestra")
	reg(e.next.NodeCommand(), e.next.Node)
	reg(e.mt.HttpdCommand(), e.mt.Httpd)
	e.pgCommands(reg)
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")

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

func (e *Env) cmdSysctl(_ context.Context, proc *shell.Proc) int {
	order := []string{
		"kern.ostype", "kern.osrelease", "kern.version", "kern.hostname",
		"kern.boottime", "kern.securelevel",
		"hw.machine", "hw.model", "hw.vendor", "hw.product",
		"hw.ncpu", "hw.ncpuonline", "hw.cpuspeed",
		"hw.physmem", "hw.usermem", "hw.pagesize",
		"hw.disknames", "hw.diskcount",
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
		"hw.disknames":             "sd0:c4b81a92e0d412f1",
		"hw.diskcount":             "1",
		"vm.loadavg":               formatOpenBSDLoadavg(e.host().LoadFor(proc.Sh.FS)),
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

func dmesgText() string {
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
		"brcmpcie0 at mainbus0",
		"pci0 at brcmpcie0",
		"ppb0 at pci0 dev 0 function 0 \"Broadcom BCM2711\" rev 0x20",
		"pci1 at ppb0 bus 1",
		"xhci0 at pci1 dev 0 function 0 \"VIA VL805 xHCI\" rev 0x01: msi, xHCI 1.0",
		"usb0 at xhci0: USB revision 3.0",
		"uhub0 at usb0 configuration 1 interface 0 \"Generic xHCI root hub\" rev 3.00/1.00 addr 1",
		"sdhc0 at simplebus0",
		"sdmmc0 at sdhc0: 4-bit, sd high-speed, mmc high-speed, dma",
		"scsibus0 at sdmmc0: 2 targets, initiator 0",
		"sd0 at scsibus0 targ 1 lun 0: <SD/MMC, SD64G, 0080> removable",
		"sd0: 60906MB, 512 bytes/sector, 124735488 sectors",
		"vscsi0 at root",
		"softraid0 at root",
		"root on sd0a (c4b81a92e0d412f1.a) swap on sd0b dump on sd0b",
	}
	return strings.Join(lines, "\n") + "\n"
}

func (*Env) cmdDmesg(_ context.Context, p *shell.Proc) int {
	p.Printf("%s", dmesgText())
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	target := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			target = a
			break
		}
	}
	if target != "" && target != "lo0" && target != "bse0" && target != "pflog0" && target != "egress" {
		p.Errorf("ifconfig: %s: no such interface", target)
		return 1
	}
	if target == "" || target == "lo0" {
		p.Printf("lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 32768\n")
		p.Printf("\tindex 3 priority 0 llprio 3\n\tgroups: lo\n")
		p.Printf("\tinet6 ::1 prefixlen 128\n\tinet6 fe80::1%%lo0 prefixlen 64 scopeid 0x3\n\tinet 127.0.0.1 netmask 0xff000000\n")
	}
	if target == "" || target == "bse0" || target == "egress" {
		p.Printf("bse0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n")
		p.Printf("\tlladdr %s\n\tindex 1 priority 0 llprio 3\n\tgroups: egress\n", defaultMAC)
		p.Printf("\tmedia: Ethernet autoselect (1000baseT full-duplex,rxpause,txpause)\n\tstatus: active\n")
		p.Printf("\tinet %s netmask %s broadcast %s.255\n", e.Config.IPv4, defaultNetmask, env.SubnetPrefix(e.Config.IPv4, "10.30.2"))
		p.Printf("\tinet6 %s prefixlen 64 scopeid 0x1\n", defaultIPv6)
	}
	if target == "" || target == "pflog0" {
		p.Printf("pflog0: flags=141<UP,RUNNING,PROMISC> mtu 33136\n\tindex 4 priority 0 llprio 3\n\tgroups: pflog\n")
	}
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("Routing tables\n\nInternet:\n")
	p.Printf("Destination        Gateway            Flags   Refs      Use   Mtu  Prio Iface\n")
	p.Printf("default            %-18s UGS        4   218490     -     8 bse0\n", e.Config.Gateway)
	p.Printf("%-18s %-18s UCn        1        0     -     4 bse0\n", env.SubnetPrefix(e.Config.IPv4, "10.30.2")+"/24", e.Config.IPv4)
	p.Printf("127/8              127.0.0.1          UGRS       0        0 32768     8 lo0\n")
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && strings.Contains(arg, "r") {
			return e.cmdRoute(context.Background(), p) //nolint:contextcheck // pure print helper
		}
		if strings.HasPrefix(arg, "-") && strings.Contains(arg, "i") {
			p.Printf("Name    Mtu   Network     Address              Ipkts Ierrs    Opkts Oerrs Colls\n")
			p.Printf("lo0     32768 <Link>                           14210     0    14210     0     0\n")
			p.Printf("lo0     32768 127/8       127.0.0.1            14210     0    14210     0     0\n")
			p.Printf("bse0    1500  <Link>      %-17s   842104     0   594820     0     0\n", defaultMAC)
			p.Printf("bse0    1500  %-11s %-17s   842104     0   594820     0     0\n", env.SubnetPrefix(e.Config.IPv4, "10.30.2")+"/24", e.Config.IPv4)
			p.Printf("pflog0  33136 <Link>                               0     0        0     0     0\n")
			return 0
		}
	}
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.64.4.2")
	p.Printf("Active Internet connections (including servers)\n")
	p.Printf("Proto   Recv-Q Send-Q  Local Address          Foreign Address        TCP-State\n")
	p.Printf("tcp          0      0  *.22                   *.*                    LISTEN\n")
	lns := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), p.Sh.FS))
	for i := range lns {
		l := &lns[i]
		p.Printf("tcp          0      0  %-22s *.*                    LISTEN\n", "*."+strconv.Itoa(l.Port))
		if l.Port == pgsql.Port || l.Port == redis.Port { // these listen on IPv6 too
			p.Printf("tcp6         0      0  %-22s *.*                    LISTEN\n", "*."+strconv.Itoa(l.Port))
		}
	}
	p.Printf("tcp          0      0  %-22s %-22s ESTABLISHED\n", e.Config.IPv4+".22", jumpIP+".49182")
	p.Printf("tcp6         0      0  *.22                   *.*                    LISTEN\n")
	return 0
}

func (e *Env) cmdPfctl(_ context.Context, proc *shell.Proc) int {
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
			proc.Printf("INFO:\nStatus: %s\n", e.obsdPFStatus(enabled))
			return 0
		default:
		}
	}
	proc.Printf("Status: %s              Debug: err\n", e.obsdPFStatus(enabled))
	proc.Printf("State Table                          Total             Rate\n")
	proc.Printf("  current entries                        4\n")
	return 0
}

func (e *Env) obsdPFStatus(enabled bool) string {
	if !enabled {
		return "Disabled"
	}
	dur := max(time.Since(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	secs := int((dur % time.Minute) / time.Second)
	return fmt.Sprintf("Enabled for %d days %02d:%02d:%02d", days, hours, mins, secs)
}

func cmdRcctl(_ context.Context, p *shell.Proc) int {
	known := []string{
		"apache2", "cron", "geoserver", "kestra", "metabase", "ntpd",
		"pflogd", "portal", "postgresql", "redis", "slaacd", "sshd", "syslogd",
	}
	if len(p.Args) >= 3 && p.Args[1] == "ls" {
		for _, s := range known {
			p.Printf("%s\n", s)
		}
		return 0
	}
	if len(p.Args) >= 3 {
		action, svc := p.Args[1], p.Args[2]
		if !slices.Contains(known, svc) {
			p.Errorf("rcctl: service %s does not exist", svc)
			return 1
		}
		switch action {
		case "check":
			p.Printf("%s(ok)\n", svc)
			return 0
		case "start", "stop", "restart", "reload", "enable", "disable":
			if p.Sh.FS.User != "root" {
				p.Errorf("rcctl: %s: need root privileges", action)
				return 1
			}
			p.Printf("%s(ok)\n", svc)
			return 0
		}
	}
	p.Printf("sshd_flags=\nntpd_flags=\n")
	return 0
}

func cmdPkgInfo(_ context.Context, p *shell.Proc) int {
	pkgs := []string{
		fmt.Sprintf("apache-httpd-%s apache HTTP server", apacheVersion),
		"bash-5.2.37         GNU Bourne Again Shell",
		"curl-8.15.0         transfer files with URL syntax",
		"jdk-17.0.13.11.1v0  OpenJDK Software Development Kit v17",
		"jdk-21.0.8.9.1v0    OpenJDK Software Development Kit v21",
		fmt.Sprintf("node-%s       JavaScript runtime built on Chrome's V8 JavaScript engine", strings.TrimPrefix(nodeVersion, "v")),
		"postgresql-client-17.6 PostgreSQL RDBMS (client)",
		"postgresql-server-17.6 PostgreSQL RDBMS (server)",
		"redis-7.2.7         persistent key-value database",
		"quirks-7.82         exceptions to pkg_add rules",
		"wget-1.25.0         retrieve files from the web via HTTP, HTTPS and FTP",
	}
	var filters []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			filters = append(filters, a)
		}
	}
	if len(filters) > 0 {
		matched := false
		for _, f := range filters {
			fl := strings.ToLower(f)
			for _, line := range pkgs {
				name, _, _ := strings.Cut(line, " ")
				if strings.HasPrefix(strings.ToLower(name), fl) {
					p.Printf("%s\n", line)
					matched = true
				}
			}
		}
		if !matched {
			p.Errorf("pkg_info: can't find package '%s'", filters[0])
			return 1
		}
		return 0
	}
	for _, line := range pkgs {
		p.Printf("%s\n", line)
	}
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
	return posixcmd.RunSudo(ctx, p, "doas")
}

// psTTY is how OpenBSD's ps names terminals.
var psTTY = unixcmd.BSDTTY{Header: "TT", None: "??", Session: "p0"}

// procList is the process table ps and pgrep share.
func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	ms := time.Millisecond
	rows := []unixcmd.Proc{
		{PID: 1, User: "root", TTY: "??", Stat: "Is", VSZKB: 912, RSSKB: 724, CPU: 1140 * ms, Cmd: "init", Args: "/sbin/init"},
		{
			PID: 214, PPID: 1, User: "_syslogd", TTY: "??", Stat: "Ip", VSZKB: 1420, RSSKB: 2180, CPU: 3420 * ms,
			Cmd: "syslogd", Args: "syslogd: [priv]",
		},
		{
			PID: 268, PPID: 1, User: "_pflogd", TTY: "??", Stat: "Sp", VSZKB: 880, RSSKB: 1120, CPU: 2180 * ms,
			Cmd: "pflogd", Args: "pflogd: [running]",
		},
		{PID: 388, PPID: 1, User: "_ntp", TTY: "??", Stat: "Sp", VSZKB: 1180, RSSKB: 1940, CPU: 8910 * ms, Cmd: "ntpd", Args: "ntpd: ntp engine"},
		{
			PID: 412, PPID: 1, User: "root", TTY: "??", Stat: "Is", VSZKB: 1620, RSSKB: 2840, CPU: 4120 * ms,
			Cmd: "sshd", Args: "sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups",
		},
		{PID: 456, PPID: 1, User: "root", TTY: "??", Stat: "Is", VSZKB: 840, RSSKB: 1140, CPU: 1080 * ms, Cmd: "cron", Args: "/usr/sbin/cron"},
	}
	ds := webapp.SelectDaemons(e.webDaemons(), p.Sh.FS)
	for i := range ds {
		d := &ds[i]
		rows = append(rows, unixcmd.Proc{
			Start: d.Started, User: d.User, TTY: "??", Stat: "I", Cmd: d.Comm, Args: d.Args,
			CPU: d.CPU, PID: d.PID, PPID: d.PPID, VSZKB: d.VSZKB, RSSKB: d.RSSKB,
		})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, unixcmd.Proc{
			Start: time.Unix(vp.Started, 0), User: vp.User, TTY: "??", Stat: "Ss", Cmd: vp.Cmd, Args: vp.Args,
			CPU: 100 * ms, PID: vp.PID, PPID: vp.PPID, VSZKB: 8192, RSSKB: 4096,
		})
	}
	return append(rows, unixcmd.LoginProcs(p, psTTY, "ksh", "-ksh (ksh)", 1240, 2120)...)
}

// cmdTop is OpenBSD's top(1), running interactively on a PTY unless -b, -n,
// or -d 1 is given. Uptime closes the process line, each CPU has its own states
// line up to eight CPUs (toggled with '1'), and the busiest processes come first.
func (e *Env) cmdTop(ctx context.Context, p *shell.Proc) int {
	combine := e.Cores > 8
	for _, a := range p.Args[1:] {
		if len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a, '1') {
			combine = true
		}
	}
	opts := unixcmd.ParseUnixtopOpts(p.Args[1:], "gpTU")
	topn := unixcmd.TopCount(p.Args[1:], "dgopsTU", -1)
	return unixcmd.RunMonitor(ctx, p, unixcmd.MonitorConfig{
		Interval:          opts.Delay,
		MaxFrames:         opts.Displays,
		Batch:             opts.Batch,
		AltScreen:         true,
		SupportKeys:       true,
		InitialPerCPU:     !combine,
		InitialSort:       opts.Sort,
		InitialIdleHidden: opts.IdleHidden,
		Render: func(st unixcmd.MonitorState) string {
			return e.renderTopFrame(p, topn, st)
		},
	})
}

func (e *Env) renderTopFrame(p *shell.Proc, topn int, st unixcmd.MonitorState) string {
	vprocs := shell.ListProcs(p.Sh.FS)
	daemons := webapp.SelectDaemons(e.webDaemons(), p.Sh.FS)
	total := max(23+len(daemons)+len(vprocs)+unixcmd.LiveProcCountDelta(st), 2)
	rss := 0
	for i := range daemons {
		rss += daemons[i].RSSKB
	}
	act := 214 + rss/1024
	up := max(int(time.Since(e.BootTime)/time.Second), 0)
	uDelta, sDelta := unixcmd.MonitorCPUJitter(st.Tick)
	loads := e.host().LoadFor(p.Sh.FS)
	load0 := max(loads[0]+unixcmd.MonitorLoadJitter(st.Tick), 0.0)
	us := max(0.2+uDelta, 0.0)
	sy := max(0.3+sDelta, 0.0)
	_, _, busy := p.Sh.FS.Workload().Snapshot()
	us = min(max(us, busy*98), 100-sy)
	id := max(100.0-us-sy, 0.0)
	states := fmt.Sprintf("%4.1f%% user,  0.0%% nice, %4.1f%% sys,  0.0%% spin,  0.0%% intr, %4.1f%% idle", us, sy, id)

	var sb strings.Builder
	fmt.Fprintf(&sb, "load averages: %5.2f, %5.2f, %5.2f    %s.%s %s\n",
		load0, loads[1], loads[2], e.Config.Hostname, e.Config.Domain, time.Now().UTC().Format("15:04:05"))
	fmt.Fprintf(&sb, "%d processes: %d idle, 1 on processor  up %d days %02d:%02d:%02d\n",
		total, total-1, up/86400, up%86400/3600, up%3600/60, up%60)
	if !st.PerCPU {
		fmt.Fprintf(&sb, "%-3d CPUs: %s\n", e.Cores, states)
	} else {
		width := len(strconv.Itoa(e.Cores))
		for cpu := range e.Cores {
			fmt.Fprintf(&sb, "CPU%0*d states: %s\n", width, cpu, states)
		}
	}
	fmt.Fprintf(&sb, "Memory: Real: %dM/%dM act/tot Free: %dM Cache: 612M Swap: 0K/1024M\n\n", act, act+120, max(e.MemoryMB-act-120-612, 64))
	sb.WriteString("  PID USERNAME PRI NICE  SIZE   RES STATE     WAIT      TIME    CPU COMMAND\n")
	rows := []unixcmd.TopRow{
		{Line: "    1 root      10    0  912K  724K idle      wait      0:01  0.00% init"},
		{Line: "  214 _syslogd   2    0 1420K 2180K idle      kqread    0:03  0.00% syslogd"},
		{Line: "  268 _pflogd    4    0  880K 1120K sleep/0   bpf       0:02  0.00% pflogd"},
		{Line: "  388 _ntp       2    0 1180K 1940K sleep/0   poll      0:08  0.00% ntpd"},
		{Line: "  412 root       2    0 1620K 2840K idle      kqread    0:04  0.00% sshd"},
	}
	for i := range daemons {
		d := daemons[i]
		wait := map[string]string{"java": "fsleep", "node": "kqread", "redis-server": "kqread"}[d.Comm]
		if wait == "" {
			wait = "select"
		}
		pct := float64(d.PID%40) / 100
		stateCol := "sleep/1"
		if st.Interactive {
			act := unixcmd.LiveProcSample(st, d.PID, d.Comm, d.RSSKB, false)
			pct = act.CPUPct
			d.CPU += act.ExtraTime
			if act.RSSDeltaKB != 0 {
				d.RSSKB = max(d.RSSKB+act.RSSDeltaKB, 512)
			}
			if act.OnCPU {
				stateCol = fmt.Sprintf("onproc/%d", (d.PID+st.Tick)%max(e.Cores, 1))
				wait = "-"
			}
		}
		rows = append(rows, unixcmd.TopRow{Key: pct, Line: fmt.Sprintf("%5d %-8s   2    0 %5s %5s %-9s %-7s %3d:%02d %5.2f%% %s",
			d.PID, d.User, topSize(d.VSZKB), topSize(d.RSSKB), stateCol, wait, int(d.CPU.Minutes()), int(d.CPU.Seconds())%60, pct, d.Comm)})
	}
	rows = append(rows, unixcmd.TopRow{Line: "  456 root       2    0  840K 1140K idle      nanoslp   0:01  0.00% cron"})
	for _, vp := range vprocs {
		state := "sleep/0"
		if vp.CPUPct > 0 {
			state = "onproc/0"
		}
		if vp.State == "T" {
			state = "stop"
		}
		rows = append(rows, unixcmd.TopRow{Key: vp.CPUPct, Line: fmt.Sprintf("%5d %-8s   2    0 %5s %5s %-9s poll    %d:%02d %5.2f%% %s",
			vp.PID, vp.User, topSize(max(vp.RSSKB*2, 8192)), topSize(max(vp.RSSKB, 4096)),
			state, int(vp.CPU.Minutes()), int(vp.CPU.Seconds())%60, vp.CPUPct, path.Base(vp.Cmd))})
	}
	topPct := max(0.05+uDelta*0.1, 0.0)
	rows = append(rows,
		unixcmd.TopRow{Line: fmt.Sprintf("%5d %-8s  18    0 1240K 2120K idle      sigsusp   0:00  0.00%% ksh", p.Sh.PID, p.Sh.FS.User)},
		unixcmd.TopRow{Key: topPct, Line: fmt.Sprintf("%5d %-8s  28    0 1560K 2480K onproc/0  -         0:00  %4.2f%% top", p.PID, p.Sh.FS.User, topPct)})
	unixcmd.WriteTopRows(&sb, rows, topn)
	return sb.String()
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf(" procs    memory       page                    disks    traps          cpu\n")
	p.Printf(" r   s   avm     fre  flt  re  pi  po  fr  sr sd0  int   sys   cs us sy id\n")
	p.Printf(" 1  23  214M   2912M   14   0   0   0   0   0   1   48   112   84  0  1 99\n")
	return 0
}

// host describes this machine to the shared Unix commands.
func formatOpenBSDLoadavg(l [3]float64) string {
	return fmt.Sprintf("%.2f %.2f %.2f", l[0], l[1], l[2])
}

func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:    unixcmd.BSD,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		Boot:     e.BootTime,
		Load:     [3]float64{0.05, 0.07, 0.04},
		JumpIP:   env.SubnetJumpIP(e.Config.IPv4, "10.64.4.2"),
		BadFlag:  "uptime: unknown option -- %c\nusage: uptime",
	}
}

// cmdWho returns OpenBSD who(1), whose ptys are named ttyp0 rather than pts/0.
func cmdWho(h *unixcmd.Host) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		for _, a := range p.Args[1:] {
			if len(a) < 2 || a[0] != '-' || a == "--" {
				continue
			}
			if i := strings.IndexFunc(a[1:], func(r rune) bool { return !strings.ContainsRune("HmqsTu", r) }); i >= 0 {
				p.Errorf("who: unknown option -- %c\nusage: who [-HmqTu] [file]\n       who am i", a[1+i])
				return 1
			}
		}
		if unixcmd.Users(p) > 0 {
			p.Printf("%-8s ttyp0    %s\t(%s)\n", p.Sh.FS.User, h.Login(p).Format("Jan _2 15:04"), h.From(p))
		}
		return 0
	}
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s ttyp0    %-16s %s   still logged in\n",
		p.Sh.FS.User, env.SubnetJumpIP(e.Config.IPv4, "10.64.4.2"), p.Sh.Login.UTC().Format("Mon Jan _2 15:04"))
	p.Printf("reboot   ~                         %s\n", e.BootTime.Format("Mon Jan _2 15:04"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		if info, ok := shell.ResolveIDFromFS(p.Sh.FS, name); ok {
			return info
		}
		u, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: u.Name, Group: u.Group, UID: u.UID, GID: u.GID}
	})
}

func cmdLs(_ context.Context, p *shell.Proc) int {
	showAll, longFmt, human, dirOnly := false, false, false, false
	var targets []string
	for _, arg := range p.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			if strings.ContainsAny(arg[1:], "aA") {
				showAll = true
			}
			if strings.Contains(arg[1:], "l") {
				longFmt = true
			}
			if strings.Contains(arg[1:], "h") {
				human = true
			}
			if strings.Contains(arg[1:], "d") {
				dirOnly = true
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
		if !node.Mode.IsDir() || dirOnly {
			printBSDLs(p, tgt, node, longFmt, human)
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
				printBSDLs(p, name, child, longFmt, human)
			}
		}
	}
	return status
}

func resolveBSDOwner(s, fallback string) string {
	switch s {
	case "", "0":
		return fallback
	case "7":
		return "bin"
	default:
		return s
	}
}

func printBSDLs(p *shell.Proc, name string, node vfs.Node, longFmt, human bool) {
	if !longFmt {
		p.Printf("%s\n", name)
		return
	}
	owner := resolveBSDOwner(node.Owner, "root")
	group := resolveBSDOwner(node.Group, "wheel")
	disp := name
	if node.Mode&fs.ModeSymlink != 0 && node.Target != "" {
		disp += " -> " + node.Target
	}
	var sizeStr string
	if human && node.Size >= 1024 {
		sizeStr = linuxcmd.GNUHumanKB(uint64(node.Size) / 1024)
	} else {
		sizeStr = strconv.FormatInt(node.Size, 10)
	}
	p.Printf("%s 1 %-8s %-8s %8s %s %s\n",
		linuxcmd.FormatPOSIXMode(node.Mode), owner, group, sizeStr, node.MTime.Format("Jan _2 15:04"), disp)
}

func cmdStat(_ context.Context, p *shell.Proc) int {
	fmtSpec := ""
	var files []string
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if (arg == "-f" || arg == "-c") && i+1 < len(p.Args) {
			i++
			fmtSpec = p.Args[i]
			continue
		}
		if strings.HasPrefix(arg, "-f") && len(arg) > 2 {
			fmtSpec = arg[2:]
			continue
		}
		if strings.HasPrefix(arg, "-c") && len(arg) > 2 {
			fmtSpec = arg[2:]
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		files = append(files, arg)
	}
	for _, arg := range files {
		node, err := p.Sh.FS.Lstat(p.Abs(arg))
		if err != nil {
			p.Errorf("stat: %s: No such file or directory", arg)
			return 1
		}
		modeStr := linuxcmd.FormatPOSIXMode(node.Mode)
		owner := resolveBSDOwner(node.Owner, "root")
		group := resolveBSDOwner(node.Group, "wheel")
		if fmtSpec != "" {
			r := strings.NewReplacer(
				"%z", strconv.FormatInt(node.Size, 10),
				"%s", strconv.FormatInt(node.Size, 10),
				"%Sp", modeStr,
				"%A", modeStr,
				"%Lp", fmt.Sprintf("%o", unixcmd.Permissions(node.Mode)),
				"%a", fmt.Sprintf("%o", unixcmd.Permissions(node.Mode)),
				"%Su", owner,
				"%U", owner,
				"%Sg", group,
				"%G", group,
				"%N", arg,
				"%n", arg,
				"%m", strconv.FormatInt(node.MTime.Unix(), 10),
				"%Y", strconv.FormatInt(node.MTime.Unix(), 10),
				"%Sm", node.MTime.Format("Jan _2 15:04:05 2006"),
			)
			p.Printf("%s\n", r.Replace(fmtSpec))
			continue
		}
		p.Printf("0 0 %s 1 %s %s 0 %d %q %s\n",
			modeStr, owner, group, node.Size, node.MTime.Format("Jan _2 15:04:05 2006"), arg)
	}
	return 0
}

func cmdUserinfo(_ context.Context, p *shell.Proc) int {
	var target string
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			target = arg
			break
		}
	}
	if target == "" {
		p.Errorf("usage: userinfo [-e] user")
		return 1
	}
	data, err := p.Sh.FS.ReadFile("/etc/passwd")
	if err != nil {
		p.Errorf("userinfo: can't find user `%s'", target)
		return 1
	}
	for raw := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimSpace(raw), ":")
		if len(f) < 7 || (f[0] != target && f[2] != target) {
			continue
		}
		grpName := f[3]
		if gData, gErr := p.Sh.FS.ReadFile("/etc/group"); gErr == nil {
			var groups []string
			for graw := range strings.Lines(string(gData)) {
				gf := strings.Split(strings.TrimSpace(graw), ":")
				if len(gf) < 4 {
					continue
				}
				if gf[2] == f[3] {
					grpName = gf[0]
					groups = append([]string{gf[0]}, groups...)
				} else if slices.Contains(strings.Split(gf[3], ","), f[0]) {
					groups = append(groups, gf[0])
				}
			}
			if len(groups) > 0 {
				grpName = strings.Join(groups, " ")
			}
		}
		p.Printf("login\t%s\npasswd\t*\nuid\t%s\ngroups\t%s\nchange\tNEVER\nclass\tdefault\ngecos\t%s\ndir\t%s\nshell\t%s\nexpire\tNEVER\n",
			f[0], f[2], grpName, f[4], f[5], f[6])
		return 0
	}
	p.Errorf("userinfo: can't find user `%s'", target)
	return 1
}

func cmdGroupinfo(_ context.Context, p *shell.Proc) int {
	var target string
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			target = arg
			break
		}
	}
	if target == "" {
		p.Errorf("usage: groupinfo [-e] group")
		return 1
	}
	data, err := p.Sh.FS.ReadFile("/etc/group")
	if err != nil {
		p.Errorf("groupinfo: can't find group `%s'", target)
		return 1
	}
	for raw := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimSpace(raw), ":")
		if len(f) < 4 || (f[0] != target && f[2] != target) {
			continue
		}
		members := strings.ReplaceAll(f[3], ",", " ")
		p.Printf("name\t%s\npasswd\t%s\ngid\t%s\nmembers\t%s\n", f[0], f[1], f[2], members)
		return 0
	}
	p.Errorf("groupinfo: can't find group `%s'", target)
	return 1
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
		p.Sh.FS.CaptureSample(path.Join("/dev/stdout", path.Base(targetURL)), targetURL, resp.Body)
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

// cmdConfig is config(8), which makes a kernel build directory from a
// configuration file. Given anything else, as the Cisco-style `config
// terminal` probe does, it cannot read the file. Building from a real
// configuration and -e kernel editing are left to the delegate.
func cmdConfig(ctx context.Context, p *shell.Proc) int {
	usage := func() int {
		p.Errorf("usage: config [-p] [-b builddir] [-s srcdir] [config-file]\n" +
			"       config -e [-u] [-c cmdfile] [-f | -o outfile] infile")
		return 1
	}
	eflag := false
	args := p.Args[1:]
	var operands []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			operands = args[i+1:]
			break
		}
		if len(a) < 2 || a[0] != '-' {
			operands = args[i:]
			break
		}
		for j := 1; j < len(a); j++ {
			switch c := a[j]; c {
			case 'e':
				eflag = true
			case 'p', 'f', 'u':
			case 'c', 'b', 's', 'o':
				if j+1 == len(a) {
					if i+1 == len(args) {
						p.Errorf("config: option requires an argument -- %c", c)
						return usage()
					}
					i++
				}
				j = len(a)
			default:
				p.Errorf("config: unknown option -- %c", c)
				return usage()
			}
		}
	}
	if len(operands) > 1 || eflag && len(operands) == 0 {
		return usage()
	}
	if eflag {
		return p.Delegate(ctx)
	}
	conffile := "CONFIG"
	if len(operands) == 1 {
		conffile = operands[0]
	}
	if _, err := p.Sh.FS.ReadFile(p.Abs(conffile)); err != nil && !errors.Is(err, vfs.ErrIsDir) {
		p.Errorf("config: cannot read %s: %s", conffile, shell.Strerror(err))
		return 2
	}
	return p.Delegate(ctx)
}

// cmdNslookup is nslookup(1) from usr.bin/dig, which asks the first
// nameserver in resolv.conf for a name's A records. A name of more than one
// label is asked for as it is; one of a single label is tried in the search
// domain, then as it is. The site's server knows the hosts in /etc/hosts;
// any other name is looked up in DNS. Interactive use, options, a named
// server and reverse lookups are left to the delegate.
func cmdNslookup(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) != 2 || strings.HasPrefix(p.Args[1], "-") {
		return p.Delegate(ctx)
	}
	name := p.Args[1]
	if _, err := netip.ParseAddr(name); err == nil || name == "" {
		return p.Delegate(ctx)
	}
	server, search := "127.0.0.1", ""
	if raw, err := p.Sh.FS.ReadFile("/etc/resolv.conf"); err == nil {
		gotServer := false
		for line := range strings.Lines(string(raw)) {
			f := strings.Fields(line)
			switch {
			case len(f) < 2:
			case f[0] == "nameserver" && !gotServer:
				server, gotServer = f[1], true
			case f[0] == "search" || f[0] == "domain":
				search = f[1]
			default:
			}
		}
	}
	p.Printf("Server:\t\t%s\nAddress:\t%s#53\n\n", server, server)
	tries := []string{name}
	if !strings.Contains(strings.TrimSuffix(name, "."), ".") && !strings.HasSuffix(name, ".") && search != "" {
		tries = []string{name + "." + search, name}
	}
	for _, try := range tries {
		try = strings.TrimSuffix(try, ".")
		addrs := posixcmd.HostsAddrs(p, try)
		if len(addrs) == 0 && p.Sh.Resolve != nil && strings.Contains(try, ".") {
			addrs = p.Sh.Resolve(ctx, try)
		}
		var answer strings.Builder
		for _, a := range addrs {
			if a.Is4() {
				fmt.Fprintf(&answer, "Name:\t%s\nAddress: %s\n", try, a)
			}
		}
		if answer.Len() > 0 {
			p.Printf("Non-authoritative answer:\n%s\n", answer.String())
			return 0
		}
	}
	p.Printf("** server can't find %s: NXDOMAIN\n\n", strings.TrimSuffix(name, "."))
	return 1
}
