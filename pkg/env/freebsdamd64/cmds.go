package freebsdamd64

import (
	"context"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Commands returns the map of native FreeBSD 15.1-RELEASE amd64 commands keyed
// by resolved filesystem path.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 128)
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

	reg(e.cmdUname, "/usr/bin/uname")
	reg(e.cmdFreeBSDVersion, "/bin/freebsd-version")
	reg(unixcmd.BSDHostname(h, e.Config.ReferenceHost == ""), "/bin/hostname")
	reg(e.cmdNproc, "/usr/bin/nproc", "/bin/nproc")
	reg(e.cmdSysctl, "/sbin/sysctl")
	reg(cmdPciconf, "/usr/sbin/pciconf")
	if e.Config.ReferenceHost == "" {
		reg(solaris11.NewNvidiaSMICommand(solaris11.GPUConfig{
			Name:      "NVIDIA L4",
			PCIID:     "00000000:01:00.0",
			MemoryMiB: 24576,
			PowerCapW: 72,
		}), "/usr/local/bin/nvidia-smi", "/usr/bin/nvidia-smi")
	}
	reg(cmdDmesg, "/sbin/dmesg")
	reg(e.cmdIfconfig, "/sbin/ifconfig")
	reg(e.cmdRoute, "/sbin/route")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(e.cmdSockstat, "/usr/bin/sockstat")
	reg(cmdZfs, "/sbin/zfs")
	reg(cmdZpool, "/sbin/zpool")
	reg(cmdJls, "/usr/sbin/jls")
	reg(cmdGpart, "/sbin/gpart")
	reg(cmdGeom, "/sbin/geom")
	reg(cmdNvmecontrol, "/sbin/nvmecontrol")
	reg(cmdCamcontrol, "/sbin/camcontrol")
	reg(cmdSwapinfo, "/usr/sbin/swapinfo")
	reg(cmdFdisk, "/sbin/fdisk")
	reg(e.cmdService, "/usr/sbin/service")
	reg(cmdPkg, "/usr/sbin/pkg")
	reg(NewPfctlCommand("igb0", e.BootTime), "/sbin/pfctl")
	reg(cmdIpfw, "/sbin/ipfw")
	reg(unixcmd.BSDPS(h, 32<<20, psTTY, e.procList), "/bin/ps")
	reg(solaris11.NewPgrepCommand(e.procList), "/bin/pgrep", "/bin/pkill", "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall")
	reg(e.cmdTop, "/usr/bin/top")
	reg(unixcmd.Vi(unixcmd.ViBSD), "/usr/bin/vi", "/usr/bin/view")
	reg(cmdVmstat, "/usr/bin/vmstat")
	reg(cmdDf, "/bin/df")
	reg(cmdMount, "/sbin/mount")
	reg(cmdUmount, "/sbin/umount")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime")
	reg(unixcmd.Who(h), "/usr/bin/who")
	reg(unixcmd.BSDW(h, "pts", 16, "-"), "/usr/bin/w")
	reg(e.cmdLast, "/usr/bin/last")
	reg(e.cmdID, "/usr/bin/id")
	reg(cmdLs, "/bin/ls")
	reg(cmdStat, "/usr/bin/stat")
	reg(unixcmd.BSDOd, "/usr/bin/od")
	reg(unixcmd.FreeBSDDaemon, "/usr/sbin/daemon")
	reg(unixcmd.FreeBSDProcstat(e.procList), "/usr/bin/procstat")
	reg(unixcmd.FreeBSDTruss, "/usr/bin/truss")
	reg(unixcmd.FreeBSDKtrace, "/usr/bin/ktrace")
	if e.Config.ReferenceHost != "" {
		reg(unixcmd.File(unixcmd.FileConfig{Release: 546}), "/usr/bin/file")
	}
	reg(debianriscv.CmdGNUTar, "/usr/bin/tar")
	reg(solaris11.CmdBSDChecksum, "/sbin/md5", "/sbin/sha1", "/sbin/sha256", "/sbin/sha512")
	reg(solaris11.NewSshdCommand(e.SSHBanner), "/usr/sbin/sshd")
	reg(solaris11.CmdCronStub, "/usr/sbin/cron")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "bsd"), "/sbin/ping")
	reg(solaris11.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "bsd"), "/usr/sbin/traceroute", "/usr/sbin/traceroute6")
	reg(cmdSudo, "/usr/local/bin/sudo")
	if e.Config.ReferenceHost != "" {
		reg(func(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "doas") }, "/usr/local/bin/doas")
	}
	reg(unixcmd.FreeBSDPasswd(), "/usr/bin/passwd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBMasterPasswd, DefaultHome: "/home", DefaultShell: "/bin/sh",
		HashPrefix: "$6$", GroupPasswd: "*", MinUID: 1001,
	}
	reg(shell.NewFreeBSDPwCmd(uadm), "/usr/sbin/pw")
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/adduser")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/rmuser")
	reg(unixcmd.Su(unixcmd.SuBSD), "/usr/bin/su")
	reg(unixcmd.RootPower("%s: Operation not permitted", "Shutdown NOW!"), "/sbin/shutdown", "/sbin/reboot", "/sbin/halt", "/sbin/poweroff")

	// Native FreeBSD fetch(1) + shared curl/wget with Solaris.
	xferCfg := e.transferConfig()
	reg(NewFetchCommand(xferCfg), "/usr/bin/fetch")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/local/bin/curl")
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/local/bin/wget")
	if e.mb != nil {
		reg(e.mb.JavaCommand(), e.mb.Java)
		reg(e.kestra.JavaCommand(), e.kestra.Java)
		reg(e.kestra.Command(), "/usr/local/kestra/kestra")
		reg(e.next.NodeCommand(), e.next.Node)
		reg(e.mt.HttpdCommand(), e.mt.Httpd)
		e.pgCommands(reg)
	}
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")
	if e.Config.ReferenceHost != "" {
		e.registerReferenceCommands(reg)
	}

	return cmds
}

func (e *Env) cmdNproc(_ context.Context, p *shell.Proc) int {
	cores := e.Cores
	if cores <= 0 {
		cores = 8
	}
	ignore := 0
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case arg == "--all":
		case arg == "--version":
			p.Printf("nproc (FreeBSD)\n")
			return 0
		case arg == "--help":
			p.Printf("usage: nproc [--all] [--ignore=count]\n")
			return 0
		case strings.HasPrefix(arg, "--ignore="):
			if n, err := strconv.Atoi(strings.TrimPrefix(arg, "--ignore=")); err == nil && n > 0 {
				ignore = n
			}
		case arg == "--ignore" && i+1 < len(p.Args):
			i++
			if n, err := strconv.Atoi(p.Args[i]); err == nil && n > 0 {
				ignore = n
			}
		case strings.HasPrefix(arg, "-"):
			p.Errorf("nproc: invalid option -- %s", strings.TrimLeft(arg, "-"))
			return 1
		default:
		}
	}
	n := max(cores-ignore, 1)
	p.Printf("%d\n", n)
	return 0
}

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM, showP, showI, showK, showU bool
	anyFlag := false
	endOpts := false
	for _, arg := range proc.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if endOpts || arg == "-" || !strings.HasPrefix(arg, "-") {
			proc.Errorf("usage: uname [-abiKmnoprsUv]")
			return 1
		}
		anyFlag = true
		for i := 1; i < len(arg); i++ {
			switch arg[i] {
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
			case 'K':
				showK = true
			case 'U':
				showU = true
			default:
				proc.Errorf("uname: illegal option -- %c\nusage: uname [-abiKmnoprsUv]", arg[i])
				return 1
			}
		}
	}
	if !anyFlag {
		showS = true
	}
	var out []string
	if showS {
		out = append(out, "FreeBSD")
	}
	if showN {
		out = append(out, e.Config.Hostname)
	}
	if showR {
		out = append(out, e.identity.release)
	}
	if showV {
		out = append(out, e.identity.kernel)
	}
	if showM {
		out = append(out, e.identity.arch)
	}
	if showP {
		out = append(out, e.identity.machineArch)
	}
	if showI {
		out = append(out, "GENERIC")
	}
	if showK {
		out = append(out, "1501000")
	}
	if showU {
		out = append(out, "1501000")
	}
	proc.Printf("%s\n", strings.Join(out, " "))
	return 0
}

func (e *Env) cmdFreeBSDVersion(_ context.Context, p *shell.Proc) int {
	showK, showR, showU := false, false, false
	jail := ""
	args := p.Args[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			continue
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			p.Errorf("usage: freebsd-version [-kru] [-j jail]")
			return 1
		}
		for pos, opt := range arg[1:] {
			switch opt {
			case 'k':
				showK = true
			case 'r':
				showR = true
			case 'u':
				showU = true
			case 'j':
				if pos+2 < len(arg) {
					jail = arg[pos+2:]
				} else if i+1 < len(args) {
					i++
					jail = args[i]
				} else {
					p.Errorf("No arg for -j option\nusage: freebsd-version [-kru] [-j jail]")
					return 1
				}
				goto nextArg
			default:
				p.Errorf("Illegal option -%c\nusage: freebsd-version [-kru] [-j jail]", opt)
				return 1
			}
		}
	nextArg:
	}
	if jail != "" {
		jails := []string{"bots", "build", "gauntlet", "prism", "scan"}
		if e.Config.ReferenceHost == "bilbo" {
			for i, name := range jails {
				if jail != name && jail != strconv.Itoa(i+1) {
					continue
				}
				if p.Sh.FS.User != "root" {
					p.Errorf("jexec: jail_attach(%d): Operation not permitted", i+1)
					return 1
				}
				if showK {
					p.Printf("%s\n", e.identity.release)
				}
				if showR {
					p.Printf("%s\n", e.identity.release)
				}
				if showU {
					p.Printf("%s\n", e.identity.release)
				}
				p.Printf("15.1-RELEASE\n")
				return 0
			}
		}
		p.Errorf("jexec: jail %q not found", jail)
		return 1
	}
	release := osPatchRelease
	if e.Config.ReferenceHost != "" {
		release = e.identity.release
	}
	if !showK && !showR && !showU {
		showU = true
	}
	if showK {
		p.Printf("%s\n", release)
	}
	if showR {
		p.Printf("%s\n", release)
	}
	if showU {
		p.Printf("%s\n", release)
	}
	return 0
}

func (e *Env) cmdSysctl(_ context.Context, proc *shell.Proc) int {
	order := []string{
		"kern.ostype", "kern.osrelease", "kern.osrevision", "kern.version",
		"kern.hostname", "kern.boottime", "kern.vm_guest", "kern.maxfiles",
		"kern.maxfilesperproc", "kern.maxproc", "kern.maxprocperuid",
		"kern.disks", "kern.ipc.somaxconn",
		"hw.machine", "hw.machine_arch", "hw.model", "hw.ncpu",
		"hw.physmem", "hw.realmem", "hw.usermem", "hw.pagesize", "hw.hv_vendor",
		"vm.loadavg", "vm.swap_total", "security.jail.jailed", "vfs.zfs.arc.max",
		"net.inet.ip.forwarding", "net.inet6.ip6.forwarding",
	}
	tun := shell.NewFreeBSDTunables(e.identity.physmem)
	hostname := e.Config.Hostname + "." + e.Config.Domain
	if e.Config.ReferenceHost != "" {
		hostname = e.Config.Hostname
	}
	defaults := map[string]string{
		"kern.ostype":              "FreeBSD",
		"kern.osrelease":           e.identity.release,
		"kern.osrevision":          "199506",
		"kern.version":             e.identity.kernel,
		"kern.hostname":            hostname,
		"kern.boottime":            "{ sec = " + strconv.FormatInt(e.BootTime.Unix(), 10) + ", usec = 0 } " + e.BootTime.UTC().Format(time.ANSIC),
		"kern.vm_guest":            "none",
		"kern.maxfiles":            strconv.FormatInt(tun.MaxFiles, 10),
		"kern.maxfilesperproc":     strconv.FormatInt(tun.MaxFilesPerProc, 10),
		"kern.maxproc":             strconv.FormatInt(tun.MaxProc, 10),
		"kern.maxprocperuid":       strconv.FormatInt(tun.MaxProcPerUID, 10),
		"kern.disks":               "nvd1 nvd0",
		"kern.ipc.somaxconn":       "128",
		"hw.machine":               e.identity.arch,
		"hw.machine_arch":          e.identity.machineArch,
		"hw.model":                 e.identity.model,
		"hw.ncpu":                  strconv.Itoa(e.Cores),
		"hw.physmem":               strconv.FormatInt(e.identity.physmem, 10),
		"hw.realmem":               "34359738368",
		"hw.usermem":               "32914210816",
		"hw.pagesize":              "4096",
		"hw.hv_vendor":             "",
		"vm.loadavg":               formatBSDLoadavg(e.host().LoadFor(proc.Sh.FS)),
		"vm.swap_total":            "17179869184",
		"security.jail.jailed":     "0",
		"vfs.zfs.arc.max":          "25769803776",
		"net.inet.ip.forwarding":   "0",
		"net.inet6.ip6.forwarding": "0",
	}
	switch e.Config.ReferenceHost {
	case "bilbo":
		defaults["kern.disks"] = "nda0"
		defaults["hw.realmem"], defaults["hw.usermem"] = "68717379584", "30356631552"
		defaults["vm.swap_total"], defaults["vfs.zfs.arc.max"] = "2147483648", "38654705664"
		defaults["kern.maxfiles"], defaults["kern.maxproc"] = "2076658", "70276"
	case "smaug":
		defaults["kern.disks"] = "da5 da4 da3 da2 da0 da1 nda3 nda2 nda1 nda0"
		defaults["hw.realmem"], defaults["hw.usermem"] = "274607804416", "223635058688"
		defaults["vm.swap_total"], defaults["vfs.zfs.arc.max"] = "4294967296", "0"
		defaults["kern.maxfiles"], defaults["kern.maxproc"] = "8372891", "99999"
	}
	return RunSysctl(proc, order, defaults)
}

// RunSysctl runs BSD sysctl(8) over the oids in order, whose values are
// defaults until root writes one; writes persist in the session metadata.
func RunSysctl(proc *shell.Proc, order []string, defaults map[string]string) int {
	lookup := func(key string) (string, bool) {
		if val, ok := proc.Sh.FS.Meta("sysctl:" + key); ok {
			return val, true
		}
		val, ok := defaults[key]
		return val, ok
	}
	noName := false
	ignoreUnknown := false
	quiet := false
	var specs []string
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'n':
					noName = true
				case 'i', 'e':
					ignoreUnknown = true
				case 'q':
					quiet = true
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
				proc.Printf("%s: %s\n", k, val)
			}
		}
		return 0
	}
	status := 0
	for _, spec := range specs {
		if k, newVal, isWrite := strings.Cut(spec, "="); isWrite {
			oldVal, ok := lookup(k)
			if !ok {
				if !ignoreUnknown {
					proc.Errorf("sysctl: unknown oid '%s'", k)
					status = 1
				}
				continue
			}
			if proc.Sh.FS.User != "root" {
				proc.Errorf("sysctl: oid '%s' is read only: Operation not permitted", k)
				status = 1
				continue
			}
			proc.Sh.FS.SetMeta("sysctl:"+k, newVal)
			if !quiet {
				proc.Printf("%s: %s -> %s\n", k, oldVal, newVal)
			}
			continue
		}
		if val, ok := lookup(spec); ok {
			if noName {
				proc.Printf("%s\n", val)
			} else {
				proc.Printf("%s: %s\n", spec, val)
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
				proc.Printf("%s: %s\n", k, val)
			}
		}
		if !matched && !ignoreUnknown {
			proc.Errorf("sysctl: unknown oid '%s'", spec)
			status = 1
		}
	}
	return status
}

func cmdPciconf(_ context.Context, proc *shell.Proc) int {
	verbose := false
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") && strings.Contains(arg, "v") {
			verbose = true
		}
	}
	type pciEntry struct {
		header   string
		vendor   string
		device   string
		class    string
		subclass string
	}
	entries := []pciEntry{
		{
			header:   "hostb0@pci0:0:0:0:\tclass=0x060000 rev=0x07 hdr=0x00 vendor=0x8086 device=0x2020 subvendor=0x15d9 subdevice=0x0960",
			vendor:   "Intel Corporation",
			device:   "Sky Lake-E DMI3 Registers",
			class:    "bridge",
			subclass: "HOST-PCI",
		},
		{
			header:   "vgapci0@pci0:1:0:0:\tclass=0x030200 rev=0xa1 hdr=0x00 vendor=0x10de device=0x27b8 subvendor=0x10de subdevice=0x16da",
			vendor:   "NVIDIA Corporation",
			device:   "AD104GL [L4]",
			class:    "display",
			subclass: "3D",
		},
		{
			header:   "igb0@pci0:2:0:0:\tclass=0x020000 rev=0x01 hdr=0x00 vendor=0x8086 device=0x1521 subvendor=0x15d9 subdevice=0x1521",
			vendor:   "Intel Corporation",
			device:   "I350 Gigabit Network Connection",
			class:    "network",
			subclass: "ethernet",
		},
		{
			header:   "nvme0@pci0:3:0:0:\tclass=0x010802 rev=0x00 hdr=0x00 vendor=0x8086 device=0x0a54 subvendor=0x8086 subdevice=0x4702",
			vendor:   "Intel Corporation",
			device:   "NVMe Datacenter SSD [3DNAND, Beta Rock Controller]",
			class:    "mass storage",
			subclass: "NVM",
		},
		{
			header:   "nvme1@pci0:4:0:0:\tclass=0x010802 rev=0x00 hdr=0x00 vendor=0x8086 device=0x0a54 subvendor=0x8086 subdevice=0x4702",
			vendor:   "Intel Corporation",
			device:   "NVMe Datacenter SSD [3DNAND, Beta Rock Controller]",
			class:    "mass storage",
			subclass: "NVM",
		},
	}
	for _, entry := range entries {
		proc.Printf("%s\n", entry.header)
		if verbose {
			proc.Printf("    vendor     = '%s'\n", entry.vendor)
			proc.Printf("    device     = '%s'\n", entry.device)
			proc.Printf("    class      = %s\n", entry.class)
			proc.Printf("    subclass   = %s\n", entry.subclass)
		}
	}
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	lines := []string{
		"---<<BOOT>>---",
		"Copyright (c) 1992-2026 The FreeBSD Project.",
		kernelIdent,
		"FreeBSD clang version 19.1.7 (https://github.com/llvm/llvm-project.git llvmorg-19.1.7-0-gcd708029e0b2)",
		"CPU: " + hwModel + " (2200.04-MHz K8-class CPU)",
		"  Origin=\"GenuineIntel\"  Id=0x50657  Family=0x6  Model=0x55  Stepping=7",
		"real memory  = 34359738368 (32768 MB)",
		"avail memory = 33284126208 (31742 MB)",
		"FreeBSD/SMP: Multiprocessor System Detected: 8 CPUs",
		"nvidia0: <NVIDIA L4> on vgapci0",
		"igb0: <Intel(R) I350 (Copper)> mem 0xd2100000-0xd21fffff at device 0.0 on pci2",
		"igb0: Ethernet address: " + defaultMAC,
		"nvme0: <Generic NVMe Device> mem 0xd2200000-0xd2203fff at device 0.0 on pci3",
		"nvd0: <INTEL SSDPE2KX010T8> NVMe namespace",
		"nvd0: 953869MB (1953525168 512 byte sectors)",
		"nvme1: <Generic NVMe Device> mem 0xd2300000-0xd2303fff at device 0.0 on pci4",
		"nvd1: <INTEL SSDPE2KX010T8> NVMe namespace",
		"nvd1: 953869MB (1953525168 512 byte sectors)",
		"ZFS filesystem version: 5",
		"Trying to mount root from zfs:zroot/ROOT/default []...",
		"igb0: link state changed to UP",
	}
	for _, line := range lines {
		p.Printf("%s\n", line)
	}
	return 0
}

func (e *Env) subnetPrefix() string {
	parts := strings.Split(e.Config.IPv4, ".")
	if len(parts) == 4 {
		return strings.Join(parts[:3], ".")
	}
	return "10.72.8"
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	listOnly := false
	upOnly := false
	target := ""
	for _, a := range p.Args[1:] {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.ContainsRune(a[1:], 'l') {
				listOnly = true
			}
			if strings.ContainsRune(a[1:], 'u') {
				upOnly = true
			}
			continue
		}
		if target == "" {
			target = a
		}
	}
	if listOnly {
		if upOnly {
			p.Printf("igb0 lo0 pflog0\n")
		} else {
			p.Printf("igb0 lo0 pflog0\n")
		}
		return 0
	}
	if target != "" && target != "igb0" && target != "lo0" && target != "pflog0" {
		p.Errorf("ifconfig: interface %s does not exist", target)
		return 1
	}
	if target == "" || target == "igb0" {
		p.Printf("igb0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n")
		p.Printf("\tether %s\n", defaultMAC)
		p.Printf("\tinet %s netmask %s broadcast %s.255\n", e.Config.IPv4, defaultNetmask, e.subnetPrefix())
		p.Printf("\tinet6 %s prefixlen 64 scopeid 0x1\n", defaultIPv6)
		p.Printf("\tmedia: Ethernet autoselect (1000baseT <full-duplex>)\n\tstatus: active\n")
	}
	if target == "" || target == "lo0" {
		p.Printf("lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384\n")
		p.Printf("\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\n")
	}
	if target == "" || target == "pflog0" {
		p.Printf("pflog0: flags=141<UP,RUNNING,PROMISC> metric 0 mtu 33152\n")
	}
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	if e.Config.ReferenceHost != "" {
		iface, ip, link := "re0", "10.9.8.6", "2"
		if e.Config.ReferenceHost == "smaug" {
			iface, ip, link = "ix0", "10.9.8.10", "4"
		}
		if slices.Equal(p.Args[1:], []string{"-n", "get", "default"}) {
			p.Printf("   route to: 0.0.0.0\ndestination: 0.0.0.0\n       mask: 0.0.0.0\n    gateway: 10.9.8.1\n        fib: 0\n  interface: %s\n      flags: <UP,GATEWAY,DONE,STATIC>\n recvpipe  sendpipe  ssthresh  rtt,msec    mtu        weight    expire\n       0         0         0         0      1500         1         0 \n", iface)
			return 0
		}
		p.Printf("Routing tables\n\nInternet:\nDestination        Gateway            Flags         Netif Expire\ndefault            10.9.8.1           UGS             %s\n10.9.8.0/24        link#%s             U               %s\n%-18s link#%s             UHS             lo0\n127.0.0.1          link#%s             UH              lo0\n", iface, map[bool]string{true: "1", false: "3"}[e.Config.ReferenceHost == "bilbo"], iface, ip, link, link)
		return 0
	}
	p.Printf("Routing tables\n\nInternet:\n")
	p.Printf("Destination        Gateway            Flags     Netif Expire\n")
	p.Printf("default            %-18s UGS        igb0\n", e.Config.Gateway)
	p.Printf("%-18s link#1             U          igb0\n", e.subnetPrefix()+".0/24")
	p.Printf("%-18s link#2             UHS         lo0\n", e.Config.IPv4)
	p.Printf("127.0.0.1          link#2             UH          lo0\n")
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && strings.Contains(arg, "r") {
			return e.cmdRoute(context.Background(), p) //nolint:contextcheck // pure print helper
		}
		if strings.HasPrefix(arg, "-") && strings.Contains(arg, "i") {
			p.Printf("Name    Mtu Network       Address              Ipkts Ierrs Idrop    Opkts Oerrs  Coll\n")
			p.Printf("igb0   1500 <Link#1>      %-17s  2410820     0     0  1842910     0     0\n", defaultMAC)
			p.Printf("igb0   1500 %-13s %-17s  2410820     0     0  1842910     0     0\n", e.subnetPrefix()+".0/24", e.Config.IPv4)
			p.Printf("lo0   16384 <Link#2>                           28410     0     0    28410     0     0\n")
			p.Printf("lo0   16384 127.0.0.0/8   127.0.0.1            28410     0     0    28410     0     0\n")
			return 0
		}
	}
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.72.8.2")
	p.Printf("Active Internet connections (including servers)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address          Foreign Address        (state)\n")
	p.Printf("tcp4       0      0 *.22                   *.*                    LISTEN\n")
	ls := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), p.Sh.FS))
	for i := range ls {
		l := &ls[i]
		p.Printf("%-5s      0      0 %-22s %-22s LISTEN\n", sockProto(&l.Daemon, l.Port), "*."+strconv.Itoa(l.Port), "*.*")
		if l.Port == pgsql.Port || l.Port == redis.Port { // these bind IPv4 and IPv6 sockets apart
			p.Printf("tcp6       0      0 %-22s %-22s LISTEN\n", "*."+strconv.Itoa(l.Port), "*.*")
		}
	}
	p.Printf("tcp4       0      0 %-22s %-22s ESTABLISHED\n", e.Config.IPv4+".22", jumpIP+".52418")
	p.Printf("tcp6       0      0 *.22                   *.*                    LISTEN\n")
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
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.72.8.2")
	p.Printf("USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS\n")
	if showListen {
		p.Printf("root     sshd       812   4   tcp6   *:22                  *:*\n")
		p.Printf("root     sshd       812   5   tcp4   *:22                  *:*\n")
	}
	if showConn {
		p.Printf("%-8s sshd       1428  4   tcp4   %-21s %s:52418\n", user, e.Config.IPv4+":22", jumpIP)
	}
	if showListen {
		ls := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), p.Sh.FS))
		for i := range ls {
			l := &ls[i]
			p.Printf("%-8s %-10s %-5d %-3d %-6s %-21s *:*\n", truncate(l.Daemon.User, 8), truncate(l.Daemon.Comm, 10),
				l.Daemon.PID, 20+i, sockProto(&l.Daemon, l.Port), "*:"+strconv.Itoa(l.Port))
			if l.Port == pgsql.Port || l.Port == redis.Port { // these bind IPv4 and IPv6 sockets apart
				p.Printf("%-8s %-10s %-5d %-3d %-6s %-21s *:*\n", truncate(l.Daemon.User, 8), truncate(l.Daemon.Comm, 10),
					l.Daemon.PID, 7, "tcp6", "*:"+strconv.Itoa(l.Port))
			}
		}
		p.Printf("ntpd     ntpd       614   20  udp4   *:123                 *:*\n")
		p.Printf("root     syslogd    512   7   udp4   *:514                 *:*\n")
	}
	return 0
}

func cmdJls(_ context.Context, p *shell.Proc) int {
	p.Printf("   JID  IP Address      Hostname                      Path\n")
	return 0
}

func (e *Env) cmdService(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-e") {
		p.Printf("/etc/rc.d/hostid\n/etc/rc.d/zfs\n/etc/rc.d/pf\n/etc/rc.d/syslogd\n/etc/rc.d/ntpd\n/etc/rc.d/sshd\n/etc/rc.d/cron\n"+
			"/usr/local/etc/rc.d/postgresql\n/usr/local/etc/rc.d/redis\n"+
			"/usr/local/etc/rc.d/apache24\n/usr/local/etc/rc.d/metabase\n/usr/local/etc/rc.d/%s\n/usr/local/etc/rc.d/kestra\n", e.next.Name)
		return 0
	}
	if slices.Contains(p.Args[1:], "-l") {
		p.Printf("hostid\nzfs\npf\nsyslogd\nntpd\nsshd\ncron\npostgresql\nredis\napache24\nmetabase\n%s\nkestra\n", e.next.Name)
		return 0
	}
	if len(p.Args) >= 3 {
		name, verb := p.Args[1], p.Args[2]
		if name == "pf" {
			if verb == "status" {
				p.Printf("Status: %s           Debug: Urgent\n", pfStatusLine(true, e.BootTime))
				return 0
			}
			if p.Sh.FS.User != "root" {
				p.Errorf("/etc/rc.d/pf: ERROR: must be root")
				return 1
			}
			return 0
		}
		pids := map[string]int{
			"syslogd": 512,
			"ntpd":    614,
			"sshd":    812,
			"cron":    864,
		}
		for k, v := range e.webServices() {
			pids[k] = v
		}
		pid, ok := pids[name]
		if !ok {
			p.Errorf("%s does not exist in /etc/rc.d or the local startup\ndirectories (/usr/local/etc/rc.d), or is not executable", name)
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
	}
	p.Errorf("Usage: service [-e | -l | -r] [service command]")
	return 1
}

func cmdPkg(_ context.Context, p *shell.Proc) int {
	sub := ""
	subIdx := -1
	for i, arg := range p.Args[1:] {
		if arg == "-v" || arg == "--version" {
			p.Printf("2.1.2\n")
			return 0
		}
		if !strings.HasPrefix(arg, "-") {
			sub = arg
			subIdx = i + 1
			break
		}
	}
	pkgs := []string{
		"apache24-2.4.62                Version 2.4.x of Apache web server",
		"bash-5.2.37                    GNU Project's Bourne Again SHell",
		"ca_root_nss-3.108              Root certificate bundle from the Mozilla Project",
		"curl-8.14.1                    Command line tool and library for transferring data",
		"node20-20.18.3                 V8 JavaScript for client and server",
		"openjdk17-17.0.13+11.1         Java Development Kit 17",
		"openjdk21-21.0.5+11.1          Java Development Kit 21",
		"pkg-2.1.2                      Package manager",
		"postgresql17-client-17.6       PostgreSQL database (client)",
		"postgresql17-server-17.6       PostgreSQL is the most advanced open-source database available anywhere",
		"redis62-6.2.20                 Persistent key-value database with built-in net interface",
		"sudo-1.9.16p2                  Allow others to run commands as root",
		"wget-1.25.0                    Retrieve files from the Net via HTTP(S) and FTP",
	}
	switch sub {
	case "info", "version":
		var patterns []string
		for _, a := range p.Args[subIdx+1:] {
			if !strings.HasPrefix(a, "-") {
				patterns = append(patterns, a)
			}
		}
		if sub == "info" && len(patterns) > 0 {
			matched := false
			for _, pat := range patterns {
				pl := strings.ToLower(pat)
				for _, line := range pkgs {
					name, _, _ := strings.Cut(line, " ")
					if strings.HasPrefix(strings.ToLower(name), pl) {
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
	default:
		if p.Sh.FS.User != "root" {
			p.Errorf("pkg: Insufficient privileges")
			return 1
		}
		p.Errorf("Updating FreeBSD repository catalogue...\npkg: Repository FreeBSD cannot be opened.")
		return 1
	}
}

// NewPfctlCommand returns pfctl(8) for a host whose pf has been enabled
// since boot, with a default ruleset passing ssh in on iface.
func NewPfctlCommand(iface string, since time.Time) shell.Command {
	return func(ctx context.Context, proc *shell.Proc) int {
		return runPfctl(ctx, proc, iface, since)
	}
}

func runPfctl(_ context.Context, proc *shell.Proc, iface string, since time.Time) int {
	if proc.Sh.FS.User != "root" {
		proc.Errorf("pfctl: /dev/pf: Permission denied")
		return 1
	}
	enabled := true
	if st, ok := proc.Sh.FS.Meta("fw:pf:enabled"); ok {
		enabled = st == "1"
	}
	defaultRules := "block drop in all\npass out all flags S/SA keep state\n" +
		"pass in on " + iface + " proto tcp from any to any port = ssh flags S/SA keep state\n"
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
			what := args[i]
			if what == "all" || what == "rules" {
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
			proc.Printf("INFO:\nStatus: %s\n", pfStatusLine(enabled, since))
			return 0
		default:
		}
	}
	proc.Printf("Status: %s           Debug: Urgent\n", pfStatusLine(enabled, since))
	proc.Printf("State Table                          Total             Rate\n")
	proc.Printf("  current entries                        6\n")
	return 0
}

func pfStatusLine(enabled bool, since time.Time) string {
	if !enabled {
		return "Disabled"
	}
	up := int(time.Since(since) / time.Second)
	return fmt.Sprintf("Enabled for %d days %02d:%02d:%02d", up/86400, up%86400/3600, up%3600/60, up%60)
}

func cmdIpfw(_ context.Context, proc *shell.Proc) int {
	if proc.Sh.FS.User != "root" {
		proc.Errorf("ipfw: socket: Operation not permitted")
		return 1
	}
	var pos []string
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			pos = append(pos, arg)
		}
	}
	if len(pos) == 0 {
		proc.Printf("usage: ipfw [options] command\n")
		return 0
	}
	rules, ok := proc.Sh.FS.Meta("fw:ipfw:rules")
	if !ok {
		rules = "65535 allow ip from any to any"
	}
	switch pos[0] {
	case "list", "show":
		for line := range strings.Lines(rules) {
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				proc.Printf("%s\n", trimmed)
			}
		}
		return 0
	case "flush":
		proc.Sh.FS.SetMeta("fw:ipfw:rules", "65535 allow ip from any to any")
		proc.Printf("Flushed all rules.\n")
		return 0
	case "add":
		line := strings.Join(pos[1:], " ")
		if line != "" {
			if rules != "" {
				rules = line + "\n" + rules
			} else {
				rules = line
			}
			proc.Sh.FS.SetMeta("fw:ipfw:rules", rules)
			proc.Printf("%s\n", line)
		}
		return 0
	default:
		return 0
	}
}

// psTTY is how FreeBSD's ps names terminals.
var psTTY = unixcmd.BSDTTY{Header: "TT", None: "-", Session: "0"}

// procList is the process table ps and pgrep share.
func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	ms := time.Millisecond
	rows := []unixcmd.Proc{
		{PID: 1, User: "root", TTY: "-", Stat: "ILs", VSZKB: 12840, RSSKB: 1240, CPU: 1140 * ms, Cmd: "init", Args: "/sbin/init"},
		{
			PID: 512, PPID: 1, User: "root", TTY: "-", Stat: "Ss", VSZKB: 14210, RSSKB: 3180, CPU: 4220 * ms,
			Cmd: "syslogd", Args: "/usr/sbin/syslogd -s",
		},
		{
			PID: 614, PPID: 1, User: "ntpd", TTY: "-", Stat: "Ss", VSZKB: 21840, RSSKB: 5420, CPU: 12400 * ms,
			Cmd: "ntpd", Args: "/usr/sbin/ntpd -p /var/db/ntp/ntpd.pid",
		},
		{
			PID: 812, PPID: 1, User: "root", TTY: "-", Stat: "Is", VSZKB: 24180, RSSKB: 8120, CPU: 6180 * ms,
			Cmd: "sshd", Args: "sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups",
		},
		{PID: 864, PPID: 1, User: "root", TTY: "-", Stat: "Is", VSZKB: 13840, RSSKB: 2410, CPU: 2040 * ms, Cmd: "cron", Args: "/usr/sbin/cron -s"},
	}
	ds := webapp.SelectDaemons(e.webDaemons(), p.Sh.FS)
	for i := range ds {
		d := &ds[i]
		row := unixcmd.Proc{
			Start: d.Started, User: d.User, TTY: "-", Stat: psState(d), Cmd: d.Comm, Args: d.Args,
			CPU: d.CPU, PID: d.PID, PPID: d.PPID, VSZKB: d.VSZKB, RSSKB: d.RSSKB,
		}
		if e.next != nil && d.PID == e.next.PID {
			row.Exe, row.CWD = e.next.Node, e.next.Dir
		}
		rows = append(rows, row)
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, unixcmd.Proc{
			Start: time.Unix(vp.Started, 0), User: vp.User, TTY: "-", Stat: "Ss", Cmd: vp.Cmd, Args: vp.Args,
			CPU: 120 * ms, PID: vp.PID, PPID: vp.PPID, VSZKB: 24576, RSSKB: 8192,
		})
	}
	return append(rows, unixcmd.LoginProcs(p, psTTY, "sh", "-sh (sh)", 14120, 3420)...)
}

// cmdTop is FreeBSD 15's top(1), running interactively on a PTY unless -b, -n,
// or -d 1 is given. In batch mode it prints the busiest processes first (18
// when output is not a terminal) and a closing blank line.
func (e *Env) cmdTop(ctx context.Context, p *shell.Proc) int {
	opts := unixcmd.ParseUnixtopOpts(p.Args[1:], "JmpU")
	def := -1
	if !p.Terminal() {
		def = unixcmd.NominalTopN
	}
	topn := unixcmd.TopCount(p.Args[1:], "dJmopsU", def)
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
	vprocs := shell.ListProcs(p.Sh.FS)
	h := e.host()
	rows := []unixcmd.TopRow{
		{Line: "    1 root          1  20    0    13M  1240K wait     0   0:01   0.00% init"},
		{Line: "  512 root          1  20    0    14M  3180K select   1   0:04   0.00% syslogd"},
		{Line: "  614 ntpd          1  20    0    21M  5420K select   2   0:12   0.00% ntpd"},
		{Line: "  812 root          1  20    0    24M  8120K select   0   0:06   0.00% sshd"},
		{Line: "  864 root          1  20    0    14M  2410K nanslp   3   0:02   0.00% cron"},
	}
	totalCPU := 0.0
	running := 1
	ds := webapp.SelectDaemons(e.webDaemons(), p.Sh.FS)
	for i := range ds {
		d := ds[i]
		pct := float64(d.PID%40) / 100
		state := topState(&d)
		if st.Interactive {
			act := unixcmd.LiveProcSample(st, d.PID, d.Comm, d.RSSKB, false)
			pct = act.CPUPct
			d.CPU += act.ExtraTime
			if act.RSSDeltaKB != 0 {
				d.RSSKB = max(d.RSSKB+act.RSSDeltaKB, 512)
				if d.RSSKB > d.VSZKB {
					d.VSZKB = d.RSSKB + 512
				}
			}
			if act.OnCPU {
				state = fmt.Sprintf("CPU%d", (d.PID+st.Tick)%4)
				running++
			}
		}
		totalCPU += pct
		key := pct
		switch st.Sort {
		case unixcmd.SortMem:
			key = float64(d.RSSKB)
		case unixcmd.SortTime:
			key = float64(d.CPU)
		case unixcmd.SortPID:
			key = float64(d.PID)
		default:
		}
		if st.Reverse {
			key = -key
		}
		thr := threads(&d)
		thr += unixcmd.LiveThreadDelta(st, d.PID, thr)
		rows = append(rows, unixcmd.TopRow{Key: key, Line: fmt.Sprintf("%5d %-11s %3d  20    0 %6s %6s %-8s %d %6s %6.2f%% %s",
			d.PID, truncate(d.User, 11), thr, memSize(d.VSZKB), memSize(d.RSSKB), state, (d.PID+st.Tick)%4, topTime(d.CPU), pct, truncate(d.Comm, 16))})
	}
	for _, vp := range vprocs {
		state := "select"
		if vp.CPUPct > 0 {
			state = "CPU0"
			running++
		}
		if vp.State == "T" {
			state = "stop"
		}
		rows = append(rows, unixcmd.TopRow{Key: vp.CPUPct, Line: fmt.Sprintf("%5d %-11s   1  20    0 %6s %6s %-8s 0 %6s %6.2f%% %s",
			vp.PID, vp.User, memSize(max(vp.RSSKB*2, 24576)), memSize(max(vp.RSSKB, 8192)),
			state, topTime(vp.CPU), vp.CPUPct, path.Base(vp.Cmd))})
	}
	topPct := 0.10
	if st.Interactive {
		topAct := unixcmd.LiveProcSample(st, p.PID, "top", 3820, true)
		topPct = topAct.CPUPct
	}
	totalCPU += topPct
	rows = append(rows,
		unixcmd.TopRow{Line: fmt.Sprintf("%5d %-11s   1  20    0    14M  3420K wait     0   0:00   0.00%% sh", p.Sh.PID, p.Sh.FS.User)},
		unixcmd.TopRow{Key: topPct, Line: fmt.Sprintf("%5d %-11s   1  20    0    15M  3820K CPU0     0   0:00 %6.2f%% top", p.PID, p.Sh.FS.User, topPct)})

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
	total := max(34+len(vprocs)+unixcmd.LiveProcCountDelta(st), running)
	fmt.Fprintf(&sb, "last pid: %5d;  load averages: %7.2f, %7.2f, %7.2f  %s    %s\n",
		p.PID, loads[0], loads[1], loads[2], unixcmd.TopUptime(time.Since(e.BootTime)), h.Now().Format("15:04:05"))
	fmt.Fprintf(&sb, "%d processes:%s%d running, %d sleeping\n", total, strings.Repeat(" ", max(4-len(strconv.Itoa(total)), 0)), running, max(total-running, 0))
	fmt.Fprintf(&sb, "CPU: %4.1f%% user,  0.0%% nice, %4.1f%% system,  0.0%% interrupt, %4.1f%% idle\n", us, sy, id)
	sb.WriteString("Mem: 842M Active, 2140M Inact, 41M Laundry, 4120M Wired, 1956K Buf, 24G Free\n")
	sb.WriteString("ARC: 2810M Total, 912M MFU, 1608M MRU, 2112K Anon, 41M Header, 247M Other\n")
	sb.WriteString("     1980M Compressed, 4316M Uncompressed, 2.18:1 Ratio\n")
	sb.WriteString("Swap: 16G Total, 16G Free\n\n")
	sb.WriteString("  PID USERNAME    THR PRI NICE   SIZE    RES STATE    C   TIME    WCPU COMMAND\n")
	unixcmd.WriteTopRows(&sb, rows, topn)
	return sb.String()
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf(" procs    memory    page                       disks     faults       cpu\n")
	p.Printf(" r  b  w  avm  fre  flt  re  pi  po    fr   sr nv0 nv1   in    sy    cs us sy id\n")
	p.Printf(" 1  0  0 842M  24G   18   0   0   0    12    0   1   1   64   182   112  0  1 99\n")
	return 0
}

// host describes this machine to the shared Unix commands.
func formatBSDLoadavg(l [3]float64) string {
	return fmt.Sprintf("{ %.2f %.2f %.2f }", l[0], l[1], l[2])
}

func (e *Env) host() *unixcmd.Host {
	h := &unixcmd.Host{
		Style:    unixcmd.BSD,
		Who:      unixcmd.WhoFreeBSD,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		Boot:     e.BootTime,
		Load:     [3]float64{0.06, 0.09, 0.05},
		JumpIP:   env.SubnetJumpIP(e.Config.IPv4, "10.72.8.2"),
		BadFlag:  "uptime: illegal option -- %c\nusage: uptime",
	}
	if e.Config.ReferenceHost != "" {
		h.Zone, _ = time.LoadLocation("America/New_York")
		if e.Config.ReferenceHost == "bilbo" {
			h.Load = [3]float64{0.30, 0.29, 0.30}
		} else {
			h.Load = [3]float64{46.46, 31.48, 32.07}
		}
	}
	return h
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s pts/0    %-16s %s   still logged in\n",
		p.Sh.FS.User, env.SubnetJumpIP(e.Config.IPv4, "10.72.8.2"), p.Sh.Login.UTC().Format("Mon Jan _2 15:04"))
	p.Printf("boot time                         %s\n", e.BootTime.Format("Mon Jan _2 15:04"))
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
	var showAll, longFmt, human, dirOnly, onePerLine, columns, classify bool
	var targets []string
	for _, arg := range p.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			for _, ch := range arg[1:] {
				switch ch {
				case 'a', 'A':
					showAll = true
				case 'l':
					longFmt, onePerLine, columns = true, false, false
				case '1':
					onePerLine, longFmt, columns = true, false, false
				case 'C':
					columns, longFmt, onePerLine = true, false, false
				case 'h':
					human = true
				case 'd':
					dirOnly = true
				case 'F':
					classify = true
				default:
				}
			}
			continue
		}
		targets = append(targets, arg)
	}
	if len(targets) == 0 {
		targets = []string{"."}
	}
	useCols := !longFmt && (columns || (!onePerLine && p.Terminal()))
	status := 0
	var fileNames []string
	flushFiles := func() {
		if len(fileNames) == 0 {
			return
		}
		if useCols {
			debianriscv.PrintLsColumns(p, fileNames)
		} else {
			for _, name := range fileNames {
				p.Printf("%s\n", name)
			}
		}
		fileNames = nil
	}
	for _, tgt := range targets {
		abs := p.Abs(tgt)
		node, err := p.Sh.FS.Lstat(abs)
		if err != nil {
			p.Errorf("ls: %s: No such file or directory", tgt)
			status = 1
			continue
		}
		if !node.Mode.IsDir() || dirOnly {
			if !longFmt {
				fileNames = append(fileNames, tgt+bsdLsClassify(node.Mode, classify))
				continue
			}
			printFreeBSDLs(p, tgt, node, longFmt, human, classify)
			continue
		}
		flushFiles()
		names, err := p.Sh.FS.ReadDir(abs)
		if err != nil {
			p.Errorf("ls: %s: %v", tgt, err)
			status = 1
			continue
		}
		if !longFmt {
			var visible []string
			for _, name := range names {
				if !showAll && strings.HasPrefix(name, ".") {
					continue
				}
				if child, cErr := p.Sh.FS.Lstat(path.Join(abs, name)); cErr == nil {
					visible = append(visible, name+bsdLsClassify(child.Mode, classify))
				}
			}
			if useCols {
				debianriscv.PrintLsColumns(p, visible)
			} else {
				for _, name := range visible {
					p.Printf("%s\n", name)
				}
			}
			continue
		}
		for _, name := range names {
			if !showAll && strings.HasPrefix(name, ".") {
				continue
			}
			if child, cErr := p.Sh.FS.Lstat(path.Join(abs, name)); cErr == nil {
				printFreeBSDLs(p, name, child, longFmt, human, classify)
			}
		}
	}
	flushFiles()
	return status
}

func bsdLsClassify(mode fs.FileMode, classify bool) string {
	if !classify {
		return ""
	}
	switch {
	case mode.IsDir():
		return "/"
	case mode&fs.ModeSymlink != 0:
		return "@"
	case mode&0o111 != 0 && mode.IsRegular():
		return "*"
	default:
		return ""
	}
}

func resolveFreeBSDOwner(s, fallback string) string {
	switch s {
	case "", "0":
		return fallback
	default:
		return s
	}
}

func printFreeBSDLs(p *shell.Proc, name string, node vfs.Node, longFmt, human, classify bool) {
	if !longFmt {
		p.Printf("%s%s\n", name, bsdLsClassify(node.Mode, classify))
		return
	}
	owner := resolveFreeBSDOwner(node.Owner, "root")
	group := resolveFreeBSDOwner(node.Group, "wheel")
	disp := name + bsdLsClassify(node.Mode, classify)
	if node.Mode&fs.ModeSymlink != 0 && node.Target != "" {
		disp = name + " -> " + node.Target
	}
	var sizeStr string
	if human && node.Size >= 1024 {
		sizeStr = debianriscv.GNUHumanKB(uint64(node.Size) / 1024)
	} else {
		sizeStr = strconv.FormatInt(node.Size, 10)
	}
	p.Printf("%s 1 %-8s %-8s %8s %s %s\n",
		debianriscv.FormatPOSIXMode(node.Mode), owner, group, sizeStr, node.MTime.Format("Jan _2 15:04"), disp)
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
			p.Errorf("stat: %s: stat: No such file or directory", arg)
			return 1
		}
		modeStr := debianriscv.FormatPOSIXMode(node.Mode)
		owner := resolveFreeBSDOwner(node.Owner, "root")
		group := resolveFreeBSDOwner(node.Group, "wheel")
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

func cmdSudo(ctx context.Context, p *shell.Proc) int {
	return solaris11.RunSudo(ctx, p, "sudo")
}

// NewFetchCommand returns FreeBSD's native fetch(1) HTTP/HTTPS downloader,
// which DragonFly BSD ships too.
func NewFetchCommand(cfg solaris11.TransferConfig) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		return runFetch(ctx, p, &cfg)
	}
}

func runFetch(ctx context.Context, p *shell.Proc, cfg *solaris11.TransferConfig) int {
	outPath, targetURL := "", ""
	quiet := false
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		if arg == "-o" && i+1 < len(p.Args) {
			i++
			outPath = p.Args[i]
			continue
		}
		if arg == "-q" {
			quiet = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if targetURL == "" {
			targetURL = arg
		}
	}
	if targetURL == "" {
		p.Errorf("usage: fetch [-q] [-o file] URL")
		return 1
	}
	u, err := url.Parse(targetURL)
	if err != nil || u.Host == "" {
		p.Errorf("fetch: %s: Invalid URL", targetURL)
		return 1
	}
	if cfg.Fetcher == nil && !cfg.IsLocal(u.Hostname()) {
		p.Errorf("fetch: %s: No address record", targetURL)
		return 1
	}
	resp, err := cfg.GetWithFS(ctx, p.Sh.FS, targetURL, u, "fetch libfetch/2.0")
	if err != nil {
		p.Errorf("fetch: %s: %v", targetURL, err)
		return 1
	}
	if outPath == "-" {
		p.Sh.FS.CaptureSample(path.Join("/dev/stdout", path.Base(u.Path)), targetURL, resp.Body)
		_, _ = p.Stdout.Write(resp.Body) //nolint:errcheck // best-effort stdout
		return 0
	}
	if outPath == "" {
		outPath = filenameFromURL(targetURL)
	}
	destAbs := p.Abs(outPath)
	p.Sh.FS.SetSourceURL(destAbs, targetURL)
	if err := p.Sh.FS.WriteFile(destAbs, resp.Body, 0o644, false); err != nil {
		p.Errorf("fetch: %s: %v", outPath, err)
		return 1
	}
	if !quiet {
		p.Errorf("%s                                           %d  B  3120 kBps    00s", outPath, len(resp.Body))
	}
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
