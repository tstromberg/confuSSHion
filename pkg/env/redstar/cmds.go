package redstar

import (
	"context"
	"io"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Commands returns the map of native Red Star OS 3.0 Server commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 160)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	portable := solaris11.PortableCommands()
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/gawk", "/usr/bin/nawk")
	}
	reg(debianriscv.CmdGNUWhich, "/usr/bin/which", "/bin/which")

	reg(shell.Bash, "/usr/bin/bash", "/bin/bash")
	reg(shell.POSIXSh, "/usr/bin/sh", "/bin/sh")
	reg(debianriscv.CmdLs, "/usr/bin/ls", "/bin/ls")
	reg(debianriscv.CmdStat, "/usr/bin/stat", "/bin/stat")
	reg(debianriscv.CmdGNUTar, "/usr/bin/tar", "/bin/tar")
	reg(solaris11.CmdGNUChmod, "/usr/bin/chmod", "/bin/chmod")
	reg(solaris11.CmdGNUDD, "/usr/bin/dd", "/bin/dd")

	reg(e.cmdUname, "/usr/bin/uname", "/bin/uname")
	reg(cmdArch, "/usr/bin/arch", "/bin/arch")
	reg(e.cmdHostname, "/usr/bin/hostname", "/bin/hostname")
	reg(cmdHostid, "/usr/bin/hostid", "/bin/hostid")
	reg(cmdNproc, "/usr/bin/nproc", "/bin/nproc")
	reg(cmdLscpu, "/usr/bin/lscpu", "/bin/lscpu")
	reg(cmdLsblk, "/usr/bin/lsblk", "/bin/lsblk")
	reg(cmdLspci, "/usr/bin/lspci", "/bin/lspci")
	reg(cmdLsusb, "/usr/bin/lsusb", "/bin/lsusb")
	reg(cmdFdisk, "/usr/bin/fdisk", "/usr/sbin/fdisk", "/sbin/fdisk")
	reg(cmdBlkid, "/usr/bin/blkid", "/usr/sbin/blkid", "/sbin/blkid")
	reg(cmdSwapon, "/usr/bin/swapon", "/usr/sbin/swapon", "/sbin/swapon")
	reg(cmdPvs, "/usr/bin/pvs", "/usr/sbin/pvs", "/sbin/pvs")
	reg(cmdVgs, "/usr/bin/vgs", "/usr/sbin/vgs", "/sbin/vgs")
	reg(cmdLvs, "/usr/bin/lvs", "/usr/sbin/lvs", "/sbin/lvs")
	reg(debianriscv.CmdLsmod, "/usr/bin/lsmod", "/bin/lsmod", "/usr/sbin/lsmod", "/sbin/lsmod")
	reg(debianriscv.CmdModprobe, "/usr/bin/modprobe", "/usr/sbin/modprobe", "/sbin/modprobe")
	reg(cmdDmidecode, "/usr/bin/dmidecode", "/usr/sbin/dmidecode", "/sbin/dmidecode")
	reg(debianriscv.CmdSysctl, "/usr/bin/sysctl", "/usr/sbin/sysctl", "/sbin/sysctl")
	reg(cmdFree, "/usr/bin/free", "/bin/free")
	reg(cmdVmstat, "/usr/bin/vmstat", "/bin/vmstat")
	reg(e.cmdUptime, "/usr/bin/uptime", "/bin/uptime")
	reg(cmdDate, "/usr/bin/date", "/bin/date")
	reg(cmdDmesg, "/usr/bin/dmesg", "/bin/dmesg")
	reg(e.cmdPs, "/usr/bin/ps", "/bin/ps")
	reg(e.cmdTop, "/usr/bin/top", "/bin/top")
	reg(e.cmdPgrepPkill, "/usr/bin/pgrep", "/bin/pgrep", "/usr/bin/pkill", "/bin/pkill",
		"/usr/bin/killall", "/bin/killall", "/usr/bin/pidof", "/bin/pidof", "/usr/sbin/pidof", "/sbin/pidof")
	reg(e.cmdW, "/usr/bin/w", "/bin/w")
	reg(e.cmdWho, "/usr/bin/who", "/bin/who")
	reg(e.cmdLast, "/usr/bin/last", "/bin/last")
	reg(solaris11.CmdLastlog, "/usr/bin/lastlog", "/bin/lastlog")
	reg(e.cmdID, "/usr/bin/id", "/bin/id")
	reg(cmdDf, "/usr/bin/df", "/bin/df")
	reg(cmdMount, "/usr/bin/mount", "/bin/mount")

	// Red Star OS 3.0 / EL6 SysV / rtscan / DB tools.
	reg(cmdYum, "/usr/bin/yum", "/bin/yum")
	reg(cmdRpm, "/usr/bin/rpm", "/bin/rpm")
	reg(e.cmdService, "/sbin/service", "/usr/sbin/service", "/usr/bin/service")
	reg(cmdChkconfig, "/sbin/chkconfig", "/usr/sbin/chkconfig", "/usr/bin/chkconfig")
	reg(cmdRtscanCtl, "/usr/sbin/rtscan-ctl", "/sbin/rtscan-ctl", "/usr/bin/rtscan-ctl")
	reg(cmdGetenforce, "/usr/bin/getenforce", "/usr/sbin/getenforce", "/sbin/getenforce")
	reg(cmdSetenforce, "/usr/bin/setenforce", "/usr/sbin/setenforce", "/sbin/setenforce")
	reg(cmdSestatus, "/usr/bin/sestatus", "/usr/sbin/sestatus", "/sbin/sestatus")
	reg(cmdNtpstat, "/usr/bin/ntpstat", "/bin/ntpstat")
	reg(cmdNtpq, "/usr/sbin/ntpq", "/sbin/ntpq", "/usr/bin/ntpq")
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.Config.Hostname+"."+e.Config.Domain, e.Config.IPv4), "/usr/bin/psql", "/bin/psql")
	reg(debianriscv.NewPython3Cmd("2.6.6"), "/usr/bin/python", "/usr/bin/python2", "/usr/bin/python2.6", "/bin/python")

	// Networking & firewall.
	listeners := []solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 1012},
	}
	listeners = append(listeners, e.webListeners()...)
	reg(solaris11.NewLsofCommand(listeners), "/usr/bin/lsof", "/usr/sbin/lsof", "/bin/lsof")
	reg(solaris11.NewFuserCommand(listeners), "/usr/bin/fuser", "/usr/sbin/fuser", "/bin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/bin/ping")
	reg(e.cmdIP, "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip")
	reg(e.cmdSS, "/usr/bin/ss", "/usr/sbin/ss", "/bin/ss")
	reg(e.cmdNetstat, "/usr/bin/netstat", "/bin/netstat")
	reg(e.cmdIfconfig, "/usr/bin/ifconfig", "/usr/sbin/ifconfig", "/sbin/ifconfig")
	reg(cmdIptables, "/usr/bin/iptables", "/usr/sbin/iptables", "/sbin/iptables")
	reg(cmdIptablesSave, "/usr/bin/iptables-save", "/usr/sbin/iptables-save", "/sbin/iptables-save")
	reg(debianriscv.CmdIptablesRestore, "/usr/bin/iptables-restore", "/usr/sbin/iptables-restore", "/sbin/iptables-restore")

	// Admin & transfers.
	reg(cmdSshd, "/usr/sbin/sshd", "/sbin/sshd", "/usr/bin/sshd")
	reg(cmdCrontab, "/usr/bin/crontab", "/bin/crontab")
	reg(solaris11.CmdCronStub, "/usr/sbin/crond", "/sbin/crond", "/usr/bin/crond")
	reg(debianriscv.CmdInitStub, "/usr/sbin/init", "/sbin/init")
	reg(debianriscv.CmdChattr, "/usr/bin/chattr", "/bin/chattr")
	reg(debianriscv.CmdLsattr, "/usr/bin/lsattr", "/bin/lsattr")
	reg(cmdPasswd, "/usr/bin/passwd", "/bin/passwd")
	reg(debianriscv.CmdChpasswd, "/usr/bin/chpasswd", "/usr/sbin/chpasswd", "/sbin/chpasswd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/bash",
		HashPrefix: "$6$rs30kcc$", ShadowGroup: "root", MinUID: 500,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/bin/useradd", "/usr/sbin/useradd", "/sbin/useradd",
		"/usr/bin/adduser", "/usr/sbin/adduser", "/sbin/adduser")
	reg(shell.NewUsermodCmd(uadm), "/usr/bin/usermod", "/usr/sbin/usermod", "/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/bin/userdel", "/usr/sbin/userdel", "/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/usr/bin/groupadd", "/usr/sbin/groupadd", "/sbin/groupadd",
		"/usr/bin/groupdel", "/usr/sbin/groupdel", "/sbin/groupdel")
	reg(shell.NewGpasswdCmd(uadm), "/usr/bin/gpasswd", "/bin/gpasswd")
	reg(cmdSu, "/usr/bin/su", "/bin/su")
	reg(cmdSudo, "/usr/bin/sudo", "/bin/sudo")
	reg(cmdPower, "/usr/bin/shutdown", "/usr/bin/reboot", "/usr/bin/halt", "/usr/bin/poweroff",
		"/usr/sbin/shutdown", "/usr/sbin/reboot", "/usr/sbin/halt", "/usr/sbin/poweroff",
		"/sbin/shutdown", "/sbin/reboot", "/sbin/halt", "/sbin/poweroff")

	xferCfg := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.12 (linux-gnu)", CurlUA: "curl/7.19.7",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/bin/wget", "/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/bin/curl", "/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.mt.HttpdCommand(), e.mt.Httpd, "/usr/bin/httpd")
	reg(e.cmdOutboundStub, "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")
	return cmds
}

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM, showP, showI, showO bool
	anyFlag := false
	endOpts := false
	for _, arg := range proc.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if endOpts || arg == "-" || !strings.HasPrefix(arg, "-") {
			proc.Errorf("uname: extra operand `%s'\nTry `uname --help' for more information.", arg)
			return 1
		}
		if strings.HasPrefix(arg, "--") {
			anyFlag = true
			switch arg {
			case "--all":
				showS, showN, showR, showV, showM, showP, showI, showO = true, true, true, true, true, true, true, true
			case "--kernel-name":
				showS = true
			case "--nodename":
				showN = true
			case "--kernel-release":
				showR = true
			case "--kernel-version":
				showV = true
			case "--machine":
				showM = true
			case "--processor":
				showP = true
			case "--hardware-platform":
				showI = true
			case "--operating-system":
				showO = true
			default:
				proc.Errorf("uname: unrecognized option `%s'\nTry `uname --help' for more information.", arg)
				return 1
			}
			continue
		}
		for _, ch := range arg[1:] {
			anyFlag = true
			switch ch {
			case 'a':
				showS, showN, showR, showV, showM, showP, showI, showO = true, true, true, true, true, true, true, true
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
			case 'i':
				showI = true
			case 'o':
				showO = true
			default:
				proc.Errorf("uname: invalid option -- '%c'\nTry `uname --help' for more information.", ch)
				return 1
			}
		}
	}
	if !anyFlag {
		showS = true
	}
	var parts []string
	if showS {
		parts = append(parts, "Linux")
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
		parts = append(parts, "i686")
	}
	if showP {
		parts = append(parts, "i686")
	}
	if showI {
		parts = append(parts, "i386")
	}
	if showO {
		parts = append(parts, "GNU/Linux")
	}
	proc.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func cmdArch(_ context.Context, p *shell.Proc) int   { p.Printf("i686\n"); return 0 }
func cmdHostid(_ context.Context, p *shell.Proc) int { p.Printf("030a0f4c\n"); return 0 }
func cmdNproc(_ context.Context, p *shell.Proc) int  { p.Printf("%d\n", cpuLogicalCPUs); return 0 }

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-f") {
		p.Printf("%s.%s\n", e.Config.Hostname, e.Config.Domain)
		return 0
	}
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func cmdDate(_ context.Context, p *shell.Proc) int {
	kst := time.Now().In(pyongyangZone)
	for _, arg := range p.Args[1:] {
		if arg == "-u" || arg == "--utc" {
			p.Printf("%s\n", time.Now().UTC().Format("Mon Jan _2 15:04:05 UTC 2006"))
			return 0
		}
		if fmtStr, ok := strings.CutPrefix(arg, "+"); ok {
			switch fmtStr {
			case "%s":
				p.Printf("%d\n", kst.Unix())
			case "%Y%m%d":
				p.Printf("%s\n", kst.Format("20060102"))
			case "%Y-%m-%d":
				p.Printf("%s\n", kst.Format("2006-01-02"))
			default:
				p.Printf("주체%d. %02d. %02d. %s KST\n", jucheYear(kst), int(kst.Month()), kst.Day(), kst.Format("15:04:05"))
			}
			return 0
		}
	}
	p.Printf("주체%d(%d)년 %d월 %d일 %s KST\n",
		jucheYear(kst), kst.Year(), int(kst.Month()), kst.Day(), kst.Format("15:04:05"))
	return 0
}

func cmdLscpu(_ context.Context, p *shell.Proc) int {
	p.Printf("Architecture:          i686\n")
	p.Printf("CPU op-mode(s):        32-bit, 64-bit\n")
	p.Printf("Byte Order:            Little Endian\n")
	p.Printf("CPU(s):                %d\n", cpuLogicalCPUs)
	p.Printf("On-line CPU(s) list:   0-%d\n", cpuLogicalCPUs-1)
	p.Printf("Thread(s) per core:    %d\n", cpuThreadsPerCore)
	p.Printf("Core(s) per socket:    %d\n", cpuPhysicalCores)
	p.Printf("Socket(s):             1\n")
	p.Printf("NUMA node(s):          1\n")
	p.Printf("Vendor ID:             GenuineIntel\n")
	p.Printf("CPU family:            6\n")
	p.Printf("Model:                 62\n")
	p.Printf("Stepping:              4\n")
	p.Printf("CPU MHz:               2199.920\n")
	p.Printf("BogoMIPS:              4399.84\n")
	p.Printf("Virtualization:        VT-x\n")
	p.Printf("L1d cache:             32K\n")
	p.Printf("L1i cache:             32K\n")
	p.Printf("L2 cache:              256K\n")
	p.Printf("L3 cache:              15360K\n")
	return 0
}

func redstarDisks() []debianriscv.DiskDevice {
	return []debianriscv.DiskDevice{
		{
			Name: "sda", DevPath: "/dev/sda", Model: "ST500NM0011",
			DiskID: "0x000a7630", Type: "disk",
			SizeHuman: "465.8G", FdiskSize: "465.8 GiB", SizeBytes: 500107862016, Sectors: 976773168,
			Major: 8, Minor: 0, IsDisk: true,
		},
		{
			Name: "sda1", DevPath: "/dev/sda1", Parent: "sda", FSType: "ext4",
			UUID: "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d", Type: "part", PartType: "Linux",
			Mountpoint: "/boot", SizeHuman: "500M", FSAvail: "392M", FSUsePct: "17%", BlockSize: "4096",
			SizeBytes: 524288000, StartSector: 2048, EndSector: 1026047, Sectors: 1024000, Major: 8, Minor: 1,
		},
		{
			Name: "sda2", DevPath: "/dev/sda2", Parent: "sda", FSType: "LVM2_member",
			UUID: "kC1cP2-yG3n-S4rV-5xY6-zA7b-8C9d-eF0gH1", Type: "part", PartType: "Linux LVM",
			SizeHuman: "465.3G", SizeBytes: 499582525440, StartSector: 1026048, EndSector: 976773119, Sectors: 975747072,
			Major: 8, Minor: 2,
		},
		{
			Name: "vg_redstar-lv_root", DevPath: "/dev/mapper/vg_redstar-lv_root", Parent: "sda2", FSType: "ext4",
			UUID: "9b8a7c6d-5e4f-4321-a1b2-c3d4e5f60718", Type: "lvm", Mountpoint: "/",
			SizeHuman: "450G", FdiskSize: "450 GiB", FSAvail: "402G", FSUsePct: "10%", BlockSize: "4096",
			SizeBytes: 483183820800, Sectors: 943718400, Major: 253, Minor: 0, IsDisk: true,
		},
		{
			Name: "vg_redstar-lv_swap", DevPath: "/dev/mapper/vg_redstar-lv_swap", Parent: "sda2", FSType: "swap",
			UUID: "4d3c2b1a-9f8e-4765-b4c3-d2e1f0a9b8c7", Type: "lvm", Mountpoint: "[SWAP]",
			SizeHuman: "8G", FdiskSize: "8 GiB", SizeBytes: 8589934592, Sectors: 16777216,
			Major: 253, Minor: 1, IsDisk: true,
		},
	}
}

func redstarMounts() []debianriscv.MountInfo {
	return []debianriscv.MountInfo{
		{Device: "proc", Mountpoint: "/proc", FSType: "proc", Options: "rw"},
		{Device: "sysfs", Mountpoint: "/sys", FSType: "sysfs", Options: "rw"},
		{Device: "selinuxfs", Mountpoint: "/selinux", FSType: "selinuxfs", Options: "rw"},
		{
			Device: "/dev/mapper/vg_redstar-lv_root", Mountpoint: "/", FSType: "ext4",
			Options: "rw,seclabel,relatime,barrier=1,data=ordered",
			SizeKB:  464446200, UsedKB: 44120000, AvailKB: 396726200,
		},
		{
			Device: "tmpfs", Mountpoint: "/dev/shm", FSType: "tmpfs",
			Options: "rw,seclabel",
			SizeKB:  8167424, UsedKB: 0, AvailKB: 8167424,
		},
		{
			Device: "/dev/sda1", Mountpoint: "/boot", FSType: "ext4",
			Options: "rw,seclabel,relatime",
			SizeKB:  495844, UsedKB: 78240, AvailKB: 392004,
		},
	}
}

func redstarProcMounts() string     { return debianriscv.FormatProcMounts(redstarMounts()) }
func redstarProcPartitions() string { return debianriscv.FormatProcPartitions(redstarDisks()) }

func cmdLsblk(_ context.Context, p *shell.Proc) int { return debianriscv.RunLsblk(p, redstarDisks()) }

func cmdFdisk(_ context.Context, p *shell.Proc) int { return debianriscv.RunFdisk(p, redstarDisks()) }

func cmdBlkid(_ context.Context, p *shell.Proc) int  { return debianriscv.RunBlkid(p, redstarDisks()) }
func cmdSwapon(_ context.Context, p *shell.Proc) int { return debianriscv.RunSwapon(p) }
func cmdDf(_ context.Context, p *shell.Proc) int     { return debianriscv.RunDf(p, redstarMounts()) }

func cmdMount(_ context.Context, p *shell.Proc) int { return debianriscv.RunMount(p, redstarMounts()) }

func checkLVMRoot(p *shell.Proc) bool {
	if p.Sh.FS.User != "root" {
		p.Errorf("  WARNING: Running as a non-root user. Functionality may be unavailable.\n" +
			"  /var/lock/lvm/P_global:aux: open failed: Permission denied")
		return false
	}
	return true
}

func cmdPvs(_ context.Context, p *shell.Proc) int {
	if !checkLVMRoot(p) {
		return 5
	}
	p.Printf("  PV         VG         Fmt  Attr PSize   PFree\n")
	p.Printf("  /dev/sda2  vg_redstar lvm2 a--  465.27g 7.27g\n")
	return 0
}

func cmdVgs(_ context.Context, p *shell.Proc) int {
	if !checkLVMRoot(p) {
		return 5
	}
	p.Printf("  VG         #PV #LV #SN Attr   VSize   VFree\n")
	p.Printf("  vg_redstar   1   2   0 wz--n- 465.27g 7.27g\n")
	return 0
}

func cmdLvs(_ context.Context, p *shell.Proc) int {
	if !checkLVMRoot(p) {
		return 5
	}
	p.Printf("  LV      VG         Attr       LSize   Pool Origin Data%%  Move Log Cpy%%Sync Convert\n")
	p.Printf("  lv_root vg_redstar -wi-ao---- 450.00g\n")
	p.Printf("  lv_swap vg_redstar -wi-ao----   8.00g\n")
	return 0
}

func cmdLsusb(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunLsusb(p, []string{
		"Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub",
	})
}

func cmdLspci(_ context.Context, proc *shell.Proc) int {
	var numeric, both, verbose, kernel bool
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		if strings.Contains(arg, "nn") {
			both = true
		} else if strings.Contains(arg, "n") {
			numeric = true
		}
		if strings.Contains(arg, "v") {
			verbose = true
		}
		if strings.Contains(arg, "k") {
			kernel = true
		}
	}
	devs := []struct{ slot, cls, clsID, desc, vid, drv string }{
		{"00:00.0", "Host bridge", "0600", "Intel Corporation Xeon E5 v2/Core i7 DMI2", "8086:0e00", ""},
		{"00:1f.2", "SATA controller", "0106", "Intel Corporation C600/X79 series chipset 6-Port SATA AHCI", "8086:1d02", "ahci"},
		{"02:00.0", "Ethernet controller", "0200", "Intel Corporation I350 Gigabit Network Connection", "8086:1521", "igb"},
		{"05:00.0", "VGA compatible controller", "0300", "ASPEED Technology, Inc. ASPEED Graphics Family (rev 30)", "1a03:2000", "ast"},
	}
	for _, dev := range devs {
		switch {
		case both:
			proc.Printf("%s %s [%s]: %s [%s]\n", dev.slot, dev.cls, dev.clsID, dev.desc, dev.vid)
		case numeric:
			proc.Printf("%s %s: %s\n", dev.slot, dev.clsID, dev.vid)
		default:
			proc.Printf("%s %s: %s\n", dev.slot, dev.cls, dev.desc)
		}
		if (verbose || kernel) && dev.drv != "" {
			proc.Printf("\tKernel driver in use: %s\n", dev.drv)
			proc.Printf("\tKernel modules: %s\n", dev.drv)
		}
	}
	return 0
}

func cmdDmidecode(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("/dev/mem: Permission denied")
		return 1
	}
	p.Printf("# dmidecode 2.11\nSystem Information\n\tManufacturer: LENOVO\n\tProduct Name: ThinkServer RD440\n")
	return 0
}

func cmdFree(_ context.Context, p *shell.Proc) int {
	var mega, giga bool
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-m", "--mega":
			mega = true
		case "-g", "--giga":
			giga = true
		default:
		}
	}
	scale := func(kb int) int {
		switch {
		case giga:
			return kb / (1024 * 1024)
		case mega:
			return kb / 1024
		default:
			return kb
		}
	}
	// Classic procps 3.2.8 (EL6) free output layout.
	p.Printf("             total       used       free     shared    buffers     cached\n")
	p.Printf("Mem:    %10d %10d %10d %10d %10d %10d\n",
		scale(memTotalKB), scale(4492248), scale(11842600), 0, scale(184200), scale(2640120))
	p.Printf("-/+ buffers/cache: %10d %10d\n", scale(1667928), scale(14666920))
	p.Printf("Swap:   %10d %10d %10d\n", scale(8388604), 0, scale(8388604))
	return 0
}

func (e *Env) printUptime(p *shell.Proc, users int) {
	now := time.Now().In(pyongyangZone)
	dur := max(time.Since(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	unit := "users"
	if users == 1 {
		unit = "user"
	}
	p.Printf(" %s up %d days, %2d:%02d, %2d %s,  load average: 0.06, 0.08, 0.07\n",
		now.Format("15:04:05"), days, hours, mins, users, unit)
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if arg == "-V" {
			p.Printf("procps version 3.2.7\n")
			return 0
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			p.Errorf("uptime: invalid option -- '%c'\nUsage: uptime [-V]", arg[1])
			return 1
		}
	}
	users := 0
	if p.Sh.TTY != nil {
		users = 1
	}
	e.printUptime(p, users)
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", kernelBuildLine)
	p.Printf("DMI: LENOVO ThinkServer RD440/ThinkServer RD440, BIOS A1TS44A 06/18/2013\n")
	p.Printf("SELinux:  Initializing.\n")
	p.Printf("rtscan: Red Star real-time file monitor registered (/dev/res, major 249)\n")
	p.Printf("sda: sda1 sda2\n")
	p.Printf("igb: eth0 NIC Link is Up 1000 Mbps Full Duplex, Flow Control: RX\n")
	return 0
}

type procRow struct {
	user, tty, stat, cmd, args string
	pid, ppid, vsz, rss        int
}

func (e *Env) procList(p *shell.Proc) []procRow {
	rows := []procRow{
		{pid: 1, ppid: 0, user: "root", tty: "?", stat: "Ss", vsz: 19364, rss: 1520, cmd: "init", args: "/sbin/init"},
		{
			pid: 612, ppid: 1, user: "root", tty: "?", stat: "Sl", vsz: 249120, rss: 4120,
			cmd: "rsyslogd", args: "/sbin/rsyslogd -i /var/run/syslogd.pid -c 5",
		},
		{pid: 824, ppid: 1, user: "root", tty: "?", stat: "Ssl", vsz: 112400, rss: 6820, cmd: "opprc", args: "/usr/sbin/opprc -d /dev/res"},
		{pid: 848, ppid: 1, user: "root", tty: "?", stat: "Ssl", vsz: 96200, rss: 5410, cmd: "scnprc", args: "/usr/sbin/scnprc"},
		{pid: 876, ppid: 1, user: "root", tty: "?", stat: "Ssl", vsz: 148900, rss: 19420, cmd: "rsbav", args: "/usr/sbin/rsbav --daemon"},
		{pid: 932, ppid: 1, user: "ntp", tty: "?", stat: "Ss", vsz: 26120, rss: 1980, cmd: "ntpd", args: "ntpd -u ntp:ntp -p /var/run/ntpd.pid -g"},
		{pid: 984, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 117324, rss: 1240, cmd: "crond", args: "crond"},
		{pid: 1012, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 66240, rss: 1204, cmd: "sshd", args: "/usr/sbin/sshd"},
	}
	ds := e.webDaemons()
	for i := range ds {
		d := &ds[i]
		stat := "Ssl"
		switch {
		case d.Comm == "postmaster" || d.Comm == "httpd":
			stat = "Ss"
		case d.PPID != 1:
			stat = "S"
		default:
		}
		vsz := d.VSZKB
		// A 32-bit i686 Linux process has a 3 GiB user virtual address space limit.
		if vsz > 2486272 {
			vsz = 1984512
		}
		rss := d.RSSKB
		if rss > vsz {
			rss = vsz / 2
		}
		rows = append(rows, procRow{
			pid: d.PID, ppid: d.PPID, user: d.User, tty: "?", stat: stat, vsz: vsz, rss: rss, cmd: d.Comm, args: d.Args,
		})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, procRow{
			pid: vp.PID, ppid: vp.PPID, user: vp.User, tty: "?", stat: "Ssl",
			vsz: 65536, rss: 24576, cmd: vp.Cmd, args: vp.Args,
		})
	}
	rows = append(rows,
		procRow{pid: p.Sh.PID, ppid: 1012, user: p.Sh.FS.User, tty: "pts/0", stat: "Ss", vsz: 108340, rss: 1840, cmd: "bash", args: "-bash"},
		procRow{
			pid: p.PID, ppid: p.Sh.PID, user: p.Sh.FS.User, tty: "pts/0", stat: "R+",
			vsz: 110240, rss: 1120, cmd: path.Base(p.Path), args: strings.Join(p.Args, " "),
		},
	)
	return rows
}

func (e *Env) cmdPs(_ context.Context, p *shell.Proc) int {
	boot := e.BootTime.Format("Jan02")
	aux, full := false, false
	for _, arg := range p.Args[1:] {
		clean := strings.TrimPrefix(arg, "-")
		if strings.Contains(clean, "u") {
			aux = true
		}
		if strings.ContainsAny(clean, "feA") {
			full = true
		}
	}
	if aux {
		p.Printf("%-10s %5s %4s %4s %7s %6s %-8s %-4s %-6s %5s %s\n",
			"USER", "PID", "%CPU", "%MEM", "VSZ", "RSS", "TTY", "STAT", "START", "TIME", "COMMAND")
		for _, pr := range e.procList(p) {
			p.Printf("%-10s %5d  0.0  0.1 %7d %6d %-8s %-4s %-6s  0:01 %s\n",
				pr.user, pr.pid, pr.vsz, pr.rss, pr.tty, pr.stat, boot, pr.args)
		}
		return 0
	}
	if full || len(p.Args) > 1 {
		p.Printf("%-10s %5s %5s  C %-6s %-8s %8s %s\n", "UID", "PID", "PPID", "STIME", "TTY", "TIME", "CMD")
		for _, pr := range e.procList(p) {
			p.Printf("%-10s %5d %5d  0 %-6s %-8s 00:00:01 %s\n", pr.user, pr.pid, pr.ppid, boot, pr.tty, pr.args)
		}
		return 0
	}
	p.Printf("%5s %-8s %8s %s\n", "PID", "TTY", "TIME", "CMD")
	p.Printf("%5d %-8s 00:00:00 bash\n", p.Sh.PID, "pts/0")
	p.Printf("%5d %-8s 00:00:00 ps\n", p.PID, "pts/0")
	return 0
}

func (e *Env) cmdTop(_ context.Context, p *shell.Proc) int {
	if !debianriscv.CheckTopTTY(p) {
		return 1
	}
	rows := e.procList(p)
	p.Printf("top - %s up 68 days, 11:04,  1 user,  load average: 0.06, 0.08, 0.07\n", time.Now().In(pyongyangZone).Format("15:04:05"))
	p.Printf("Tasks: %3d total,   1 running, %3d sleeping,   0 stopped,   0 zombie\n", len(rows), len(rows)-1)
	p.Printf("Cpu(s):  0.3%%us,  0.1%%sy,  0.0%%ni, 99.6%%id,  0.0%%wa,  0.0%%hi,  0.0%%si,  0.0%%st\n")
	p.Printf("Mem:  16334848k total,  4492248k used, 11842600k free,   184200k buffers\n")
	p.Printf("Swap:  8388604k total,        0k used,  8388604k free,  2640120k cached\n\n")
	p.Printf("  PID USER      PR  NI  VIRT  RES  SHR S %%CPU %%MEM    TIME+  COMMAND\n")
	for _, pr := range rows {
		p.Printf("%5d %-9s 20   0 %5d %4d %4d S  0.0  0.1   0:01.04 %s\n",
			pr.pid, pr.user, pr.vsz, pr.rss, pr.rss/2, pr.cmd)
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

func (e *Env) cmdW(_ context.Context, p *shell.Proc) int {
	if p.Sh.TTY == nil {
		e.printUptime(p, 0)
		p.Printf("USER     TTY      FROM              LOGIN@   IDLE   JCPU   PCPU WHAT\n")
		return 0
	}
	e.printUptime(p, 1)
	p.Printf("USER     TTY      FROM              LOGIN@   IDLE   JCPU   PCPU WHAT\n")
	from := env.SubnetJumpIP(e.Config.IPv4, "10.76.3.2")
	if peer, ok := p.Sh.FS.Meta(env.MetaPeer); ok && peer != "" {
		if host, _, err := net.SplitHostPort(peer); err == nil && host != "" {
			from = host
		} else {
			from = peer
		}
	}
	p.Printf("%-8s pts/0    %-16s %s    0.00s  0.01s  0.00s w\n",
		p.Sh.FS.User, from, time.Now().In(pyongyangZone).Format("15:04"))
	return 0
}

func (e *Env) cmdWho(_ context.Context, p *shell.Proc) int {
	if p.Sh.TTY == nil {
		return 0
	}
	from := env.SubnetJumpIP(e.Config.IPv4, "10.76.3.2")
	if peer, ok := p.Sh.FS.Meta(env.MetaPeer); ok && peer != "" {
		if host, _, err := net.SplitHostPort(peer); err == nil && host != "" {
			from = host
		} else {
			from = peer
		}
	}
	p.Printf("%-8s pts/0        %s (%s)\n",
		p.Sh.FS.User, time.Now().In(pyongyangZone).Format("2006-01-02 15:04"), from)
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf("procs -----------memory---------- ---swap-- -----io---- --system-- -----cpu-----\n")
	p.Printf(" r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n")
	p.Printf(" 1  0      0 11842600 184200 2640120    0    0     1     1   24   68  0  0 99  0  0\n")
	return 0
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	now := time.Now().In(pyongyangZone)
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.76.3.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, jumpIP, now.Format("Mon Jan _2 15:04"))
	p.Printf("ckim     pts/1        %-16s %s - %s  (00:14)\n",
		jumpIP, now.Add(-6*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-5*time.Hour-46*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\nwtmp begins %s\n",
		kernelRelease, e.BootTime.In(pyongyangZone).Format("Mon Jan _2 15:04"), e.BootTime.In(pyongyangZone).Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{
			User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID,
			Suffix: " context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023",
		}
	})
}

func cmdYum(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "repolist" {
		p.Printf("Loaded plugins: fastestmirror, security\nrepo id          repo name                                     status\n" +
			"redstar-base     Red Star OS 3.0 Server - Base (repo.kcc.kp)   4,182\n" +
			"redstar-updates  Red Star OS 3.0 Server - Updates              312\nrepolist: 4,494\n")
		return 0
	}
	p.Printf("Loaded plugins: fastestmirror, security\nSetting up Package Process\nNothing to do\n")
	return 0
}

func cmdRpm(_ context.Context, p *shell.Proc) int {
	pkgs := []string{
		"redstar-release-server-1.0.0-0.RSS3.noarch",
		"kernel-2.6.32-201305.RSS3.i686",
		"glibc-2.12.1.107-20130521.RSS3.i686",
		"bash-4.1.2-14.RSS3.i686",
		"coreutils-8.4-19.RSS3.i686",
		"openssh-server-5.3p1-84.1.RSS3.i686",
		"intcheck-server-1.0-12.RSS3.i686",
		"rssmon-0.1-5.RSS3.i686",
		"sadm-1.0-1.RSS3.i686",
		"cps-1.1-0.RSS3.i686",
		"kcj2fsprogs-2.0.0-0.i686",
		"kdnkit-1.0-1.RSS3.i686",
		"klocale-1.0.0-kp.RSS3.noarch",
		"selinux-policy-rss-3.7.19-195.RSS3.noarch",
		"rs-rtscan-3.0.4-2.RSS3.i686",
		"rs-opprc-3.0.2-1.RSS3.i686",
		"rs-scnprc-3.0.2-1.RSS3.i686",
		"rs-rsbav-3.0.1-4.RSS3.i686",
		"rs-firewall-3.0.1-2.RSS3.noarch",
		"naenara-cert-3.0-2.RSS3.noarch",
		"postgresql-server-8.4.13-1.RSS3.i686",
		"httpd-2.2.15-26.RSS3.i686",
		"ntp-4.2.4p8-3.RSS3.i686",
		"rsyslog-5.8.10-6.RSS3.i686",
		"yum-3.2.29-40.RSS3.noarch",
	}
	var queries []string
	for i := 1; i < len(p.Args); i++ {
		if p.Args[i] == "--version" {
			p.Printf("RPM version 4.8.0\n")
			return 0
		}
		if !strings.HasPrefix(p.Args[i], "-") {
			queries = append(queries, p.Args[i])
		}
	}
	if len(queries) > 0 {
		exitCode := 0
		for _, query := range queries {
			found := false
			for _, pkg := range pkgs {
				if pkg == query || strings.HasPrefix(pkg, query+"-") {
					p.Printf("%s\n", pkg)
					found = true
				}
			}
			if !found {
				p.Printf("package %s is not installed\n", query)
				exitCode = 1
			}
		}
		return exitCode
	}
	for _, pkg := range pkgs {
		p.Printf("%s\n", pkg)
	}
	return 0
}

func (e *Env) cmdService(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]")
		return 1
	}
	svc := p.Args[1]
	pids := map[string]int{
		"cps":        792,
		"intcheckd":  810,
		"sshd":       1012,
		"crond":      984,
		"rsyslog":    612,
		"ntpd":       932,
		"opprc":      824,
		"scnprc":     848,
		"rsbav":      876,
		"postgresql": e.pg.PID,
		"httpd":      e.mt.PIDs[0],
		"metabase":   e.mb.PID,
		"geoserver":  e.geo.PID,
	}
	if svc == "--status-all" {
		for _, name := range []string{
			"cps", "crond", "geoserver", "httpd", "intcheckd", "metabase", "ntpd", "opprc", "postgresql", "rsbav", "rsyslog", "scnprc", "sshd",
		} {
			p.Printf("%s (pid %d) is running...\n", name, pids[name])
		}
		return 0
	}
	pid, ok := pids[svc]
	if !ok {
		p.Errorf("%s: unrecognized service", svc)
		return 1
	}
	p.Printf("%s (pid  %d) is running...\n", svc, pid)
	return 0
}

func cmdChkconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("cps            \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
		"crond          \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
		"geoserver      \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
		"httpd          \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
		"intcheckd      \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
		"iptables       \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
		"metabase       \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
		"ntpd           \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
		"opprc          \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
		"postgresql     \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
		"rsbav          \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
		"scnprc         \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
		"sshd           \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n")
	return 0
}

func cmdRtscanCtl(_ context.Context, p *shell.Proc) int {
	p.Printf("Red Star Real-Time Monitor (rtscan 3.0.4)\n" +
		"  Kernel module: rtscan (loaded, /dev/res major 249)\n" +
		"  opprc daemon : running (pid 824) — file watermark policy: ENFORCING\n" +
		"  scnprc daemon: running (pid 848) — process watcher: ACTIVE\n" +
		"  rsbav daemon : running (pid 876) — signature db: KCC-20261115\n")
	return 0
}

func cmdGetenforce(_ context.Context, p *shell.Proc) int { p.Printf("Enforcing\n"); return 0 }
func cmdSetenforce(_ context.Context, _ *shell.Proc) int { return 0 }
func cmdSestatus(_ context.Context, p *shell.Proc) int {
	p.Printf("SELinux status:                 enabled\nSELinuxfs mount:                /selinux\n" +
		"Current mode:                   enforcing\nMode from config file:          enforcing\n" +
		"Policy version:                 24\nPolicy from config file:        targeted\n")
	return 0
}

func cmdNtpstat(_ context.Context, p *shell.Proc) int {
	p.Printf("synchronised to NTP server (10.76.1.10) at stratum 2\n" +
		"   time correct to within 14 ms\n" +
		"   polling server every 1024 s\n")
	return 0
}

func cmdNtpq(_ context.Context, p *shell.Proc) int {
	p.Printf("     remote           refid      st t when poll reach   delay   offset  jitter\n" +
		"==============================================================================\n" +
		"*10.76.1.10      .GPS.            1 u  214 1024  377    0.412   -0.184   0.041\n")
	return 0
}

func cmdIptables(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("iptables v1.4.7: can't initialize iptables table `filter': Permission denied (you must be root)")
		return 3
	}
	if slices.Contains(p.Args[1:], "-S") {
		p.Printf("-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n" +
			"-A INPUT -i lo -j ACCEPT\n" +
			"-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n" +
			"-A INPUT -s 10.76.0.0/16 -p tcp -m tcp --dport 22 -j ACCEPT\n" +
			"-A INPUT -p tcp -m multiport --dports 80,443,5432,8000 -j ACCEPT\n")
		return 0
	}
	p.Printf("Chain INPUT (policy DROP)\n" +
		"target     prot opt source               destination\n" +
		"ACCEPT     all  --  0.0.0.0/0            0.0.0.0/0\n" +
		"ACCEPT     all  --  0.0.0.0/0            0.0.0.0/0           state RELATED,ESTABLISHED\n" +
		"ACCEPT     tcp  --  10.76.0.0/16         0.0.0.0/0           tcp dpt:22\n" +
		"ACCEPT     tcp  --  0.0.0.0/0            0.0.0.0/0           multiport dports 80,443,5432,8000\n\n" +
		"Chain FORWARD (policy DROP)\n" +
		"target     prot opt source               destination\n\n" +
		"Chain OUTPUT (policy ACCEPT)\n" +
		"target     prot opt source               destination\n")
	return 0
}

func cmdIptablesSave(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		return 0
	}
	p.Printf("# Generated by iptables-save v1.4.7 on %s\n"+
		"*filter\n:INPUT DROP [412:24810]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [18924:3124080]\n"+
		"-A INPUT -i lo -j ACCEPT\n"+
		"-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n"+
		"-A INPUT -s 10.76.0.0/16 -p tcp -m tcp --dport 22 -j ACCEPT\n"+
		"-A INPUT -p tcp -m multiport --dports 80,443,5432,8000 -j ACCEPT\nCOMMIT\n",
		time.Now().In(pyongyangZone).Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && strings.HasPrefix(p.Args[1], "r") {
		p.Printf("10.76.3.0/24 dev eth0  proto kernel  scope link  src %s\ndefault via %s dev eth0\n",
			e.Config.IPv4, e.Config.Gateway)
		return 0
	}
	p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 16436 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n")
	p.Printf("2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/24 brd 10.76.3.255 scope global eth0\n",
		defaultMAC, e.Config.IPv4)
	return 0
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	p.Printf("State       Recv-Q Send-Q Local Address:Port               Peer Address:Port\n")
	p.Printf("LISTEN      0      128    0.0.0.0:22                       0.0.0.0:*         users:((\"sshd\",1012,3))\n")
	ls := webapp.Listeners(e.webDaemons())
	for i := range ls {
		l := &ls[i]
		addr, _, _ := listenAddr(&l.Daemon, l.Port)
		peer := "0.0.0.0:*"
		if strings.HasPrefix(addr, "*") {
			peer = "*:*"
		}
		p.Printf("LISTEN      0      %-6d %-32s %-17s users:((\"%s\",%d,%d))\n",
			backlog(&l.Daemon, l.Port), addr, peer, l.Daemon.Comm, l.Daemon.PID, 20+i)
	}
	p.Printf("ESTAB       0      0      %-32s %-17s users:((\"sshd\",1440,4))\n",
		e.Config.IPv4+":22", env.SubnetJumpIP(e.Config.IPv4, "10.76.3.2")+":51420")
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      1012/sshd\n")
	ls := webapp.Listeners(e.webDaemons())
	for i := range ls {
		l := &ls[i]
		_, addr, proto := listenAddr(&l.Daemon, l.Port)
		foreign := "0.0.0.0:*"
		if proto == "tcp6" {
			foreign = ":::*"
		}
		prog := l.Daemon.Comm
		if len(prog) > 18-len(strconv.Itoa(l.Daemon.PID)) {
			prog = prog[:18-len(strconv.Itoa(l.Daemon.PID))]
		}
		// RHEL 6 net-tools 1.60 prints "tcp" for both IPv4 and IPv6 sockets.
		p.Printf("tcp        0      0 %-23s %-23s LISTEN      %d/%s\n", addr, foreign, l.Daemon.PID, prog)
	}
	p.Printf("tcp        0      0 %-23s %-23s ESTABLISHED 1440/sshd\n",
		e.Config.IPv4+":22", env.SubnetJumpIP(e.Config.IPv4, "10.76.3.2")+":51420")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("eth0      Link encap:Ethernet  HWaddr %s\n"+
		"          inet addr:%s  Bcast:10.76.3.255  Mask:%s\n"+
		"          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n",
		strings.ToUpper(defaultMAC), e.Config.IPv4, defaultNetmask)
	return 0
}

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	target := p.Sh.FS.User
	useStdin := false
	for _, arg := range p.Args[1:] {
		switch {
		case arg == "--stdin":
			useStdin = true
		case strings.HasPrefix(arg, "-"):
		default:
			if target == p.Sh.FS.User {
				target = arg
			}
		}
	}
	if target == "" {
		target = "root"
	}
	if target != p.Sh.FS.User && p.Sh.FS.User != "root" {
		p.Errorf("passwd: Only root can specify a user name.")
		return 1
	}
	if useStdin && p.Sh.FS.User != "root" {
		p.Errorf("Only root can do that.")
		return 1
	}
	p.Printf("Changing password for user %s.\n", target)
	if useStdin || (p.Sh.TTY != nil && p.Stdin == p.Sh.Stdin) {
		return shell.RunPasswd(p, "passwd: all authentication tokens updated successfully.")
	}
	p.Errorf("passwd: Have exhausted maximum number of retries for service")
	return 1
}

func cmdSu(_ context.Context, p *shell.Proc) int {
	p.Errorf("su: incorrect password")
	return 1
}

func cmdSudo(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "sudo") }

func cmdPower(_ context.Context, p *shell.Proc) int {
	p.Sh.Exited = true
	return 0
}

func (e *Env) cmdOutboundStub(_ context.Context, p *shell.Proc) int {
	name := path.Base(p.Args[0])
	if name == "ssh" && slices.Contains(p.Args[1:], "-V") {
		p.Errorf("OpenSSH_5.3p1, OpenSSL 1.0.0-fips 29 Mar 2010")
		return 0
	}
	if e.OnOutbound != nil {
		e.OnOutbound(name, p.Args[1:])
	}
	p.Errorf("%s: connect to host: Network is unreachable", name)
	return 1
}

func cmdSshd(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-V":
			p.Errorf("OpenSSH_5.3p1, OpenSSL 1.0.0-fips 29 Mar 2010")
			return 0
		case "-t":
			return 0
		case "-T":
			p.Printf("port 22\naddressfamily any\nlistenaddress 0.0.0.0:22\n" +
				"permitrootlogin yes\npasswordauthentication yes\npubkeyauthentication yes\n" +
				"usepam yes\nx11forwarding no\nprintmotd yes\n")
			return 0
		}
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("sshd re-exec requires execution with an absolute path")
		return 1
	}
	p.Errorf("sshd: no hostkeys available -- exiting.")
	return 1
}

// cmdCrontab implements RHEL 6 / cronie crontab(1), which stores per-user
// crontabs directly under /var/spool/cron/<user>.
func cmdCrontab(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	args := p.Args[1:]
	if len(args) >= 2 && args[0] == "-u" {
		if p.Sh.FS.User != "root" && args[1] != p.Sh.FS.User {
			p.Errorf("must be privileged to use -u")
			return 1
		}
		user = args[1]
		args = args[2:]
	}
	cronDir := "/var/spool/cron"
	cronPath := cronDir + "/" + user
	if len(args) == 0 {
		if p.Sh.TTY != nil && p.Stdin == p.Sh.Stdin {
			p.Errorf("usage:  crontab [-u user] file\n\tcrontab [-u user] [ -e | -l | -r ]")
			return 1
		}
		args = []string{"-"}
	}
	switch args[0] {
	case "-l":
		data, err := p.Sh.FS.ReadFile(cronPath)
		if err != nil {
			p.Errorf("no crontab for %s", user)
			return 1
		}
		_, _ = p.Stdout.Write(data) //nolint:errcheck // best-effort output
		return 0
	case "-r":
		if err := p.Sh.FS.Remove(cronPath); err != nil {
			p.Errorf("no crontab for %s", user)
			return 1
		}
		return 0
	case "-e":
		p.Errorf("crontab: cannot invoke editor on non-interactive terminal")
		return 1
	default:
		var data []byte
		var err error
		if args[0] == "-" {
			data, err = io.ReadAll(io.LimitReader(p.Stdin, 64<<10))
		} else {
			data, err = p.Sh.FS.ReadFile(p.Abs(args[0]))
		}
		if err != nil {
			p.Errorf("crontab: %s: %v", args[0], err)
			return 1
		}
		_ = p.Sh.FS.Mkdir(cronDir, 0o700) //nolint:errcheck // it usually exists; WriteFile reports real failures
		if err := p.Sh.FS.WriteFile(cronPath, data, 0o600, false); err != nil {
			p.Errorf("crontab: %s: %v", cronPath, err)
			return 1
		}
		return 0
	}
}
