package redstar

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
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

	h := e.host()
	// procps 3.2.8 free and vmstat over /proc/meminfo.
	mem := unixcmd.Memory{
		TotalKB: memTotalKB, FreeKB: 11842600, BuffersKB: 184200, CachedKB: 2640120,
		SwapTotalKB: 8388604, SwapFreeKB: 8388604,
	}

	portable := posixcmd.PortableCommands()
	posixcmd.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	portable["file"] = unixcmd.File(unixcmd.FileConfig{Release: 503})
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/bin/gawk", "/usr/bin/gawk", "/usr/bin/nawk")
	}
	reg(linuxcmd.CmdGNUWhich, "/usr/bin/which", "/bin/which")

	reg(shell.Bash, "/usr/bin/bash", "/bin/bash")
	reg(shell.Bash, "/usr/bin/sh", "/bin/sh")
	reg(linuxcmd.CmdLs, "/usr/bin/ls", "/bin/ls")
	reg(linuxcmd.Stat("8.4"), "/usr/bin/stat", "/bin/stat")
	reg(linuxcmd.CmdGNUTar, "/usr/bin/tar", "/bin/tar")
	reg(posixcmd.CmdGNUChmod, "/usr/bin/chmod", "/bin/chmod")
	reg(posixcmd.CmdGNUDD, "/usr/bin/dd", "/bin/dd")
	reg(posixcmd.CmdGNUCat, "/usr/bin/cat", "/bin/cat")

	reg(unixcmd.Uname(h), "/usr/bin/uname", "/bin/uname")
	reg(unixcmd.Arch(h), "/usr/bin/arch", "/bin/arch")
	reg(unixcmd.Hostname(h), "/usr/bin/hostname", "/bin/hostname")
	reg(cmdHostid, "/usr/bin/hostid", "/bin/hostid")
	reg(unixcmd.Nproc(h, cpuLogicalCPUs), "/usr/bin/nproc", "/bin/nproc")
	reg(cmdLscpu, "/usr/bin/lscpu", "/bin/lscpu")
	reg(cmdLsblk, "/usr/bin/lsblk", "/bin/lsblk")
	// EL6 pciutils and usbutils install lspci in /sbin and lsusb in /usr/sbin.
	reg(unixcmd.Lspci(pciDevices), "/sbin/lspci", "/usr/bin/lspci", "/bin/lspci")
	reg(cmdLsusb, "/usr/sbin/lsusb", "/usr/bin/lsusb", "/bin/lsusb")
	reg(cmdFdisk, "/usr/bin/fdisk", "/usr/sbin/fdisk", "/sbin/fdisk")
	reg(cmdBlkid, "/usr/bin/blkid", "/usr/sbin/blkid", "/sbin/blkid")
	reg(cmdSwapon, "/usr/bin/swapon", "/usr/sbin/swapon", "/sbin/swapon")
	reg(cmdPvs, "/usr/bin/pvs", "/usr/sbin/pvs", "/sbin/pvs")
	reg(cmdVgs, "/usr/bin/vgs", "/usr/sbin/vgs", "/sbin/vgs")
	reg(cmdLvs, "/usr/bin/lvs", "/usr/sbin/lvs", "/sbin/lvs")
	reg(linuxcmd.CmdLsmod, "/usr/bin/lsmod", "/bin/lsmod", "/usr/sbin/lsmod", "/sbin/lsmod")
	reg(linuxcmd.CmdModprobe, "/usr/bin/modprobe", "/usr/sbin/modprobe", "/sbin/modprobe")
	reg(unixcmd.Dmidecode(unixcmd.DMI{Version: "2.11", Manufacturer: "LENOVO", Product: "ThinkServer RD440"}),
		"/usr/bin/dmidecode", "/usr/sbin/dmidecode", "/sbin/dmidecode")
	reg(linuxcmd.CmdSysctl, "/usr/bin/sysctl", "/usr/sbin/sysctl", "/sbin/sysctl")
	reg(unixcmd.Free(h, mem), "/usr/bin/free", "/bin/free")
	reg(unixcmd.Vmstat(h, mem), "/usr/bin/vmstat", "/bin/vmstat")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime", "/bin/uptime")
	reg(cmdDate, "/usr/bin/date", "/bin/date")
	reg(unixcmd.Dmesg(dmesgLines), "/usr/bin/dmesg", "/bin/dmesg")
	reg(unixcmd.PS(h, mem, e.procList), "/usr/bin/ps", "/bin/ps")
	reg(unixcmd.Top(h, mem, e.procList), "/usr/bin/top", "/bin/top")
	reg(unixcmd.Vi(unixcmd.ViVim), "/usr/bin/vi", "/usr/bin/vim", "/usr/bin/view", "/bin/vi")
	reg(posixcmd.NewPgrepCommand(e.procList), "/usr/bin/pgrep", "/bin/pgrep", "/usr/bin/pkill", "/bin/pkill",
		"/usr/bin/killall", "/bin/killall", "/usr/bin/pidof", "/bin/pidof", "/usr/sbin/pidof", "/sbin/pidof")
	reg(unixcmd.W(h), "/usr/bin/w", "/bin/w")
	reg(unixcmd.Who(h), "/usr/bin/who", "/bin/who")
	reg(e.cmdLast, "/usr/bin/last", "/bin/last")
	reg(posixcmd.CmdLastlog, "/usr/bin/lastlog", "/bin/lastlog")
	reg(unixcmd.ID(e.LookupPersonaUser, unixcmd.SELinuxContext), "/usr/bin/id", "/bin/id")
	reg(cmdDf, "/usr/bin/df", "/bin/df")
	reg(cmdMount, "/usr/bin/mount", "/bin/mount")
	reg(func(_ context.Context, p *shell.Proc) int { return linuxcmd.RunUmount(p, redstarMounts()) }, "/usr/bin/umount", "/bin/umount")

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
	reg(linuxcmd.NewPython3Cmd("2.6.6"), "/usr/bin/python", "/usr/bin/python2", "/usr/bin/python2.6", "/bin/python")

	// Networking & firewall.
	listeners := []posixcmd.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 1012},
	}
	listeners = append(listeners, e.webListeners()...)
	reg(posixcmd.NewLsofCommand(listeners), "/usr/bin/lsof", "/usr/sbin/lsof", "/bin/lsof")
	reg(posixcmd.NewFuserCommand(listeners), "/sbin/fuser", "/usr/bin/fuser", "/usr/sbin/fuser", "/bin/fuser")
	reg(posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingIputils20071127), "/usr/bin/ping", "/bin/ping")
	reg(posixcmd.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "linux"),
		"/bin/traceroute", "/usr/bin/traceroute", "/bin/traceroute6", "/usr/bin/traceroute6")
	reg(e.cmdIP, "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip")
	reg(e.cmdSS, "/usr/bin/ss", "/usr/sbin/ss", "/bin/ss")
	reg(e.cmdNetstat, "/usr/bin/netstat", "/bin/netstat")
	reg(e.cmdIfconfig, "/usr/bin/ifconfig", "/usr/sbin/ifconfig", "/sbin/ifconfig")
	reg(cmdIptables, "/usr/bin/iptables", "/usr/sbin/iptables", "/sbin/iptables")
	reg(cmdIptablesSave, "/usr/bin/iptables-save", "/usr/sbin/iptables-save", "/sbin/iptables-save")
	reg(linuxcmd.CmdIptablesRestore, "/usr/bin/iptables-restore", "/usr/sbin/iptables-restore", "/sbin/iptables-restore")

	// Admin & transfers.
	reg(cmdSshd, "/usr/sbin/sshd", "/sbin/sshd", "/usr/bin/sshd")
	reg(cmdCrontab, "/usr/bin/crontab", "/bin/crontab")
	reg(posixcmd.CmdCronStub, "/usr/sbin/crond", "/sbin/crond", "/usr/bin/crond")
	reg(linuxcmd.CmdInitStub, "/usr/sbin/init", "/sbin/init")
	reg(linuxcmd.CmdChattr, "/usr/bin/chattr", "/bin/chattr")
	reg(linuxcmd.CmdLsattr, "/usr/bin/lsattr", "/bin/lsattr")
	reg(unixcmd.LibuserPasswd(unixcmd.LinuxPAM{Quality: unixcmd.PAMCracklib, Retries: 3, Cracklib: true, CurrentPrompt: unixcmd.LegacyPAM, Aborted: "Password change aborted."}), "/usr/bin/passwd", "/bin/passwd")
	reg(linuxcmd.CmdChpasswd, "/usr/bin/chpasswd", "/usr/sbin/chpasswd", "/sbin/chpasswd")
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
	reg(unixcmd.Su(unixcmd.SuCoreutils), "/usr/bin/su", "/bin/su")
	reg(posixcmd.NewSudoCommand("sudo"), "/usr/bin/sudo", "/bin/sudo")
	reg(unixcmd.RootPower("%s: Operation not permitted", ""), "/usr/bin/shutdown", "/usr/bin/reboot", "/usr/bin/halt", "/usr/bin/poweroff",
		"/usr/sbin/shutdown", "/usr/sbin/reboot", "/usr/sbin/halt", "/usr/sbin/poweroff",
		"/sbin/shutdown", "/sbin/reboot", "/sbin/halt", "/sbin/poweroff")

	xferCfg := posixcmd.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.12 (linux-gnu)", CurlUA: "curl/7.19.7",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(posixcmd.NewWgetCommand(xferCfg), "/usr/bin/wget", "/bin/wget")
	reg(posixcmd.NewCurlCommand(xferCfg), "/usr/bin/curl", "/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.mt.HttpdCommand(), e.mt.Httpd, "/usr/bin/httpd")
	reg(e.docker.Command(), "/usr/bin/docker", "/bin/docker")
	outbound := unixcmd.Outbound(e.OnOutbound)
	reg(outbound, "/usr/bin/scp", "/usr/bin/telnet", "/usr/bin/nc")
	reg(func(ctx context.Context, p *shell.Proc) int {
		if slices.Contains(p.Args[1:], "-V") {
			p.Errorf("OpenSSH_5.3p1, OpenSSL 1.0.0-fips 29 Mar 2010")
			return 0
		}
		return outbound(ctx, p)
	}, "/usr/bin/ssh")
	return cmds
}

func cmdHostid(_ context.Context, p *shell.Proc) int { p.Printf("030a0f4c\n"); return 0 }

func cmdDate(_ context.Context, p *shell.Proc) int {
	kst := time.Now().In(pyongyangZone)
	for _, arg := range p.Args[1:] {
		if arg == "-u" || arg == "--utc" {
			p.Printf("%s\n", time.Now().UTC().Format("Mon Jan _2 15:04:05 UTC 2006"))
			return 0
		}
		if fmtStr, ok := strings.CutPrefix(arg, "+"); ok {
			// coreutils expands +FORMAT itself; only the default output is localized.
			p.Printf("%s\n", posixcmd.FormatStrftime(fmtStr, kst))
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

func redstarDisks() []linuxcmd.DiskDevice {
	return []linuxcmd.DiskDevice{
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

func redstarMounts() []linuxcmd.MountInfo {
	return []linuxcmd.MountInfo{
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

func redstarProcMounts() string     { return linuxcmd.FormatProcMounts(redstarMounts()) }
func redstarProcPartitions() string { return linuxcmd.FormatProcPartitions(redstarDisks()) }

func cmdLsblk(_ context.Context, p *shell.Proc) int { return linuxcmd.RunLsblk(p, redstarDisks()) }

func cmdFdisk(_ context.Context, p *shell.Proc) int { return linuxcmd.RunFdisk(p, redstarDisks()) }

func cmdBlkid(_ context.Context, p *shell.Proc) int  { return linuxcmd.RunBlkid(p, redstarDisks()) }
func cmdSwapon(_ context.Context, p *shell.Proc) int { return linuxcmd.RunSwapon(p) }
func cmdDf(_ context.Context, p *shell.Proc) int     { return linuxcmd.RunDf84(p, redstarMounts()) }

func cmdMount(_ context.Context, p *shell.Proc) int { return linuxcmd.RunMount(p, redstarMounts()) }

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
	return linuxcmd.RunLsusb(p, []string{
		"Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub",
	})
}

func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	up := max(time.Since(e.BootTime), time.Minute)
	rows := []unixcmd.Proc{
		{
			PID: 1, PPID: 0, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 19364, RSSKB: 1520, SHRKB: 1216, CPU: unixcmd.DaemonCPU(up, 52000, 2*time.Second),
			Cmd: "init", Args: "/sbin/init",
		},
	}
	rows = append(rows, unixcmd.LinuxKernelThreads(cpuLogicalCPUs, true, up)...)
	rows = append(rows,
		unixcmd.Proc{
			PID: 612, PPID: 1, User: "root", TTY: "?", Stat: "Sl",
			VSZKB: 249120, RSSKB: 4120, SHRKB: 1840, CPU: unixcmd.DaemonCPU(up, 18000, 14*time.Second),
			Cmd: "rsyslogd", Args: "/sbin/rsyslogd -i /var/run/syslogd.pid -c 5",
		},
		unixcmd.Proc{
			PID: 824, PPID: 1, User: "root", TTY: "?", Stat: "Ssl",
			VSZKB: 112400, RSSKB: 6820, SHRKB: 2640, CPU: unixcmd.DaemonCPU(up, 14000, 22*time.Second),
			Cmd: "opprc", Args: "/usr/sbin/opprc -d /dev/res",
		},
		unixcmd.Proc{
			PID: 848, PPID: 1, User: "root", TTY: "?", Stat: "Ssl",
			VSZKB: 96200, RSSKB: 5410, SHRKB: 2120, CPU: unixcmd.DaemonCPU(up, 21000, 11*time.Second),
			Cmd: "scnprc", Args: "/usr/sbin/scnprc",
		},
		unixcmd.Proc{
			PID: 876, PPID: 1, User: "root", TTY: "?", Stat: "Ssl",
			VSZKB: 148900, RSSKB: 19420, SHRKB: 4820, CPU: unixcmd.DaemonCPU(up, 6500, 48*time.Second),
			Cmd: "rsbav", Args: "/usr/sbin/rsbav --daemon",
		},
		unixcmd.Proc{
			PID: 932, PPID: 1, User: "ntp", TTY: "?", Stat: "Ss",
			VSZKB: 26120, RSSKB: 1980, SHRKB: 1412, CPU: unixcmd.DaemonCPU(up, 95000, time.Second),
			Cmd: "ntpd", Args: "ntpd -u ntp:ntp -p /var/run/ntpd.pid -g",
		},
		unixcmd.Proc{
			PID: 984, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 117324, RSSKB: 1240, SHRKB: 896, CPU: unixcmd.DaemonCPU(up, 80000, time.Second),
			Cmd: "crond", Args: "crond",
		},
		unixcmd.Proc{
			PID: 1012, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 66240, RSSKB: 1204, SHRKB: 840, CPU: unixcmd.DaemonCPU(up, 120000, 800*time.Millisecond),
			Cmd: "sshd", Args: "/usr/sbin/sshd",
		},
	)
	ds := webapp.SelectDaemons(e.webDaemons(), p.Sh.FS)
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
		shr := min(rss/3, 4800)
		switch d.Comm {
		case "java":
			shr = 22480
			if d.PID > 10000 {
				shr = 19840
			}
		case "postmaster":
			if d.PPID == 1 {
				shr = 11240
			} else {
				shr = min(rss*2/3, 4960)
			}
		case "httpd":
			if d.PPID == 1 {
				shr = 3620
			} else {
				shr = 4840
			}
		default:
		}
		cpu := d.CPU
		if cpu <= 0 {
			cpu = unixcmd.DaemonCPU(up, 15000+int64(i)*2000, 2*time.Second)
		}
		rows = append(rows, unixcmd.Proc{
			PID: d.PID, PPID: d.PPID, User: d.User, TTY: "?", Stat: stat, Start: d.Started,
			VSZKB: vsz, RSSKB: rss, SHRKB: shr, CPU: cpu, Cmd: d.Comm, Args: d.Args,
		})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, unixcmd.Proc{
			PID: vp.PID, PPID: vp.PPID, User: vp.User, TTY: "?", Stat: "Ssl",
			VSZKB: 65536, RSSKB: 24576, SHRKB: 4200, CPU: 120 * time.Millisecond, Cmd: vp.Cmd, Args: vp.Args,
		})
	}
	rows = append(rows, unixcmd.SessionProcs(p, 1012, "sshd", 108340, 1840, 110240, 1120)...)
	return rows
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	now := time.Now().In(pyongyangZone)
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.76.3.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, e.host().From(p), p.Sh.Login.In(now.Location()).Format("Mon Jan _2 15:04"))
	p.Printf("ckim     pts/1        %-16s %s - %s  (00:14)\n",
		jumpIP, now.Add(-6*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-5*time.Hour-46*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\nwtmp begins %s\n",
		kernelRelease, e.BootTime.In(pyongyangZone).Format("Mon Jan _2 15:04"), e.BootTime.In(pyongyangZone).Format("Mon Jan _2 15:04:05 2006"))
	return 0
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
		"docker-io-1.7.1-2.RSS3.i686",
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
		"docker":     e.docker.PID,
	}
	if svc == "--status-all" {
		for _, name := range []string{
			"cps", "crond", "docker", "geoserver", "httpd", "intcheckd", "metabase",
			"ntpd", "opprc", "postgresql", "rsbav", "rsyslog", "scnprc", "sshd",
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
		"docker         \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n" +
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
			"-A INPUT -p tcp -m multiport --dports 80,443,2375,5432,6379,8000 -j ACCEPT\n")
		return 0
	}
	p.Printf("Chain INPUT (policy DROP)\n" +
		"target     prot opt source               destination\n" +
		"ACCEPT     all  --  0.0.0.0/0            0.0.0.0/0\n" +
		"ACCEPT     all  --  0.0.0.0/0            0.0.0.0/0           state RELATED,ESTABLISHED\n" +
		"ACCEPT     tcp  --  10.76.0.0/16         0.0.0.0/0           tcp dpt:22\n" +
		"ACCEPT     tcp  --  0.0.0.0/0            0.0.0.0/0           multiport dports 80,443,2375,5432,6379,8000\n\n" +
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
		"-A INPUT -p tcp -m multiport --dports 80,443,2375,5432,6379,8000 -j ACCEPT\nCOMMIT\n",
		time.Now().In(pyongyangZone).Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	obj := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			obj = a
			break
		}
	}
	switch {
	case strings.HasPrefix(obj, "r"):
		// EL6 network scripts add the zeroconf route unless NOZEROCONF=yes.
		p.Printf("10.76.3.0/24 dev eth0  proto kernel  scope link  src %s \n"+
			"169.254.0.0/16 dev eth0  scope link  metric 1002 \ndefault via %s dev eth0 \n",
			e.Config.IPv4, e.Config.Gateway)
		return 0
	case obj == "" || strings.HasPrefix(obj, "a") || strings.HasPrefix(obj, "l"):
	default:
		p.Errorf("Object \"%s\" is unknown, try \"ip help\".", obj)
		return 255
	}
	addrs := !strings.HasPrefix(obj, "l")
	p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 16436 qdisc noqueue state UNKNOWN \n" +
		"    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n")
	if addrs {
		p.Printf("    inet 127.0.0.1/8 scope host lo\n")
	}
	p.Printf("2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP qlen 1000\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n", defaultMAC)
	if addrs {
		p.Printf("    inet %s/24 brd 10.76.3.255 scope global eth0\n", e.Config.IPv4)
	}
	p.Printf("3: eth1: <BROADCAST,MULTICAST> mtu 1500 qdisc noop state DOWN qlen 1000\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n", secondMAC)
	return 0
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	p.Printf("State       Recv-Q Send-Q Local Address:Port               Peer Address:Port\n")
	p.Printf("LISTEN      0      128    0.0.0.0:22                       0.0.0.0:*         users:((\"sshd\",1012,3))\n")
	ls := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), p.Sh.FS))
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
	ls := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), p.Sh.FS))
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
	all := slices.Contains(p.Args[1:], "-a")
	up := time.Since(e.BootTime).Hours()
	rxPkts, txPkts := int(up*41870), int(up*12415)
	rxBytes, txBytes := rxPkts*412, txPkts*1086
	p.Printf("eth0      Link encap:Ethernet  HWaddr %s  \n"+
		"          inet addr:%s  Bcast:10.76.3.255  Mask:%s\n"+
		"          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n"+
		"          RX packets:%d errors:0 dropped:0 overruns:0 frame:0\n"+
		"          TX packets:%d errors:0 dropped:0 overruns:0 carrier:0\n"+
		"          collisions:0 txqueuelen:1000 \n"+
		"          RX bytes:%d (%s)  TX bytes:%d (%s)\n"+
		"          Memory:dfa20000-dfa40000 \n\n",
		strings.ToUpper(defaultMAC), e.Config.IPv4, defaultNetmask,
		rxPkts, txPkts, rxBytes, netToolsBytes(rxBytes), txBytes, netToolsBytes(txBytes))
	if all {
		p.Printf("eth1      Link encap:Ethernet  HWaddr %s  \n"+
			"          BROADCAST MULTICAST  MTU:1500  Metric:1\n"+
			"          RX packets:0 errors:0 dropped:0 overruns:0 frame:0\n"+
			"          TX packets:0 errors:0 dropped:0 overruns:0 carrier:0\n"+
			"          collisions:0 txqueuelen:1000 \n"+
			"          RX bytes:0 (0.0 b)  TX bytes:0 (0.0 b)\n"+
			"          Memory:dfa00000-dfa20000 \n\n", strings.ToUpper(secondMAC))
	}
	lo := int(up * 380)
	p.Printf("lo        Link encap:Local Loopback  \n"+
		"          inet addr:127.0.0.1  Mask:255.0.0.0\n"+
		"          UP LOOPBACK RUNNING  MTU:16436  Metric:1\n"+
		"          RX packets:%d errors:0 dropped:0 overruns:0 frame:0\n"+
		"          TX packets:%d errors:0 dropped:0 overruns:0 carrier:0\n"+
		"          collisions:0 txqueuelen:0 \n"+
		"          RX bytes:%d (%s)  TX bytes:%d (%s)\n\n",
		lo, lo, lo*190, netToolsBytes(lo*190), lo*190, netToolsBytes(lo*190))
	return 0
}

// netToolsBytes formats a byte count as net-tools 1.60 ifconfig does.
func netToolsBytes(n int) string {
	v := float64(n)
	for _, unit := range []string{"b", "KiB", "MiB", "GiB"} {
		if v < 1024 || unit == "GiB" {
			return fmt.Sprintf("%.1f %s", v, unit)
		}
		v /= 1024
	}
	return ""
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

// pciDevices is what lspci(8) lists on the ThinkServer RD440 (one Xeon
// E5-2420 v2, C602 PCH, two-port I350, Emulex Pilot BMC with its Matrox
// G200e), named as the ISO's 2012-09-22 pci.ids names them: Ivy Bridge-EP
// is still "Ivytown" there, and root port 1a (0e02) is not yet listed. The
// kernel has no mgag200 driver, so the VGA function has none bound.
var pciDevices = []unixcmd.PCIDevice{
	{Slot: "00:00.0", Class: "Host bridge", ClassID: "0600", Desc: "Intel Corporation Ivytown DMI2 (rev 04)", ID: "8086:0e00"},
	{Slot: "00:01.0", Class: "PCI bridge", ClassID: "0604", Desc: "Intel Corporation Device 0e02 (rev 04)", ID: "8086:0e02", Driver: "pcieport"},
	{
		Slot: "00:02.0", Class: "PCI bridge", ClassID: "0604",
		Desc: "Intel Corporation Ivytown PCI Express Root Port 2a (rev 04)", ID: "8086:0e04", Driver: "pcieport",
	},
	{
		Slot: "00:03.0", Class: "PCI bridge", ClassID: "0604",
		Desc: "Intel Corporation Ivytown PCI Express Root Port 3a (rev 04)", ID: "8086:0e08", Driver: "pcieport",
	},
	cbdma(0), cbdma(1), cbdma(2), cbdma(3), cbdma(4), cbdma(5), cbdma(6), cbdma(7),
	{Slot: "00:05.0", Class: "System peripheral", ClassID: "0880", Desc: "Intel Corporation Ivytown VTd/Memory Map/Misc (rev 04)", ID: "8086:0e28"},
	{Slot: "00:05.2", Class: "System peripheral", ClassID: "0880", Desc: "Intel Corporation Ivytown IIO RAS (rev 04)", ID: "8086:0e2a"},
	{Slot: "00:05.4", Class: "PIC", ClassID: "0800", Desc: "Intel Corporation Ivytown IOAPIC (rev 04)", ID: "8086:0e2c"},
	{
		Slot: "00:11.0", Class: "PCI bridge", ClassID: "0604",
		Desc: "Intel Corporation C600/X79 series chipset PCI Express Virtual Root Port (rev 05)", ID: "8086:1d3e", Driver: "pcieport",
	},
	{
		Slot: "00:16.0", Class: "Communication controller", ClassID: "0780",
		Desc: "Intel Corporation C600/X79 series chipset MEI Controller #1 (rev 05)", ID: "8086:1d3a",
	},
	{
		Slot: "00:16.1", Class: "Communication controller", ClassID: "0780",
		Desc: "Intel Corporation C600/X79 series chipset MEI Controller #2 (rev 05)", ID: "8086:1d3b",
	},
	{
		Slot: "00:1a.0", Class: "USB controller", ClassID: "0c03",
		Desc: "Intel Corporation C600/X79 series chipset USB2 Enhanced Host Controller #2 (rev 05)", ID: "8086:1d2d", Driver: "ehci_hcd",
	},
	{
		Slot: "00:1c.0", Class: "PCI bridge", ClassID: "0604",
		Desc: "Intel Corporation C600/X79 series chipset PCI Express Root Port 1 (rev b5)", ID: "8086:1d10", Driver: "pcieport",
	},
	{
		Slot: "00:1c.7", Class: "PCI bridge", ClassID: "0604",
		Desc: "Intel Corporation C600/X79 series chipset PCI Express Root Port 8 (rev b5)", ID: "8086:1d1e", Driver: "pcieport",
	},
	{
		Slot: "00:1d.0", Class: "USB controller", ClassID: "0c03",
		Desc: "Intel Corporation C600/X79 series chipset USB2 Enhanced Host Controller #1 (rev 05)", ID: "8086:1d26", Driver: "ehci_hcd",
	},
	{Slot: "00:1e.0", Class: "PCI bridge", ClassID: "0604", Desc: "Intel Corporation 82801 PCI Bridge (rev a5)", ID: "8086:244e"},
	{
		Slot: "00:1f.0", Class: "ISA bridge", ClassID: "0601",
		Desc: "Intel Corporation C600/X79 series chipset LPC Controller (rev 05)", ID: "8086:1d41",
	},
	{
		Slot: "00:1f.2", Class: "SATA controller", ClassID: "0106",
		Desc: "Intel Corporation C600/X79 series chipset 6-Port SATA AHCI Controller (rev 05)", ID: "8086:1d02", Driver: "ahci",
	},
	{
		Slot: "00:1f.3", Class: "SMBus", ClassID: "0c05",
		Desc: "Intel Corporation C600/X79 series chipset SMBus Host Controller (rev 05)", ID: "8086:1d22", Driver: "i801_smbus",
	},
	{
		Slot: "02:00.0", Class: "Ethernet controller", ClassID: "0200",
		Desc: "Intel Corporation I350 Gigabit Network Connection (rev 01)", ID: "8086:1521", Driver: "igb",
	},
	{
		Slot: "02:00.1", Class: "Ethernet controller", ClassID: "0200",
		Desc: "Intel Corporation I350 Gigabit Network Connection (rev 01)", ID: "8086:1521", Driver: "igb",
	},
	{
		Slot: "06:00.0", Class: "VGA compatible controller", ClassID: "0300",
		Desc: "Matrox Electronics Systems Ltd. MGA G200e [Pilot] ServerEngines (SEP1) (rev 02)", ID: "102b:0522",
	},
	uncore("08.0", "QPI Link 0", "0e80"),
	uncore("09.0", "QPI Link 1", "0e90"),
	uncore("0a.0", "Power Control Unit 0", "0ec0"),
	uncore("0a.1", "Power Control Unit 1", "0ec1"),
	uncore("0a.2", "Power Control Unit 2", "0ec2"),
	uncore("0a.3", "Power Control Unit 3", "0ec3"),
	uncore("0b.0", "Semaphore and Scratchpad Configuration Registers", "0e1e"),
	uncore("0b.3", "Semaphore and Scratchpad Configuration Registers", "0e1f"),
	uncore("0e.0", "Home Agent 0", "0ea0"),
	uncore("0f.0", "Integrated Memory Controller 0 Target Address/Thermal Registers", "0ea8"),
	uncore("0f.1", "Integrated Memory Controller 0 RAS Registers", "0e71"),
	uncore("0f.2", "Integrated Memory Controller 0 Channel Target Address Decoder Registers", "0eaa"),
	uncore("0f.3", "Integrated Memory Controller 0 Channel Target Address Decoder Registers", "0eab"),
	uncore("0f.4", "Integrated Memory Controller 0 Channel Target Address Decoder Registers", "0eac"),
	uncore("0f.5", "Integrated Memory Controller 0 Channel Target Address Decoder Registers", "0ead"),
	uncore("13.0", "R2PCIe", "0e1d"),
	uncore("16.0", "System Address Decoder", "0ec8"),
	uncore("16.1", "Broadcast Registers", "0ec9"),
	uncore("16.2", "Broadcast Registers", "0eca"),
}

// cbdma returns Crystal Beach DMA channel n, which ioatdma drives.
func cbdma(n int) unixcmd.PCIDevice {
	return unixcmd.PCIDevice{
		Slot: fmt.Sprintf("00:04.%d", n), Class: "System peripheral", ClassID: "0880",
		Desc: fmt.Sprintf("Intel Corporation Ivytown Crystal Beach DMA Channel %d (rev 04)", n),
		ID:   fmt.Sprintf("8086:0e%02x", 0x20+n), Driver: "ioatdma",
	}
}

// uncore returns one of the processor's uncore functions on bus 3f.
func uncore(devfn, name, id string) unixcmd.PCIDevice {
	return unixcmd.PCIDevice{
		Slot: "3f:" + devfn, Class: "System peripheral", ClassID: "0880",
		Desc: "Intel Corporation Ivytown " + name + " (rev 04)", ID: "8086:" + id,
	}
}

// host describes this machine to the shared Unix commands.
func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:    unixcmd.LinuxLegacy,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		// 32-bit EL6 coreutils reports the processor and platform.
		Kernel: unixcmd.Kernel{
			Name: "Linux", Release: kernelRelease, Version: kernelVersion,
			Machine: "i686", Processor: "i686", Platform: "i386", OS: "GNU/Linux",
		},
		Boot:      e.BootTime,
		Zone:      pyongyangZone,
		Load:      [3]float64{0.06, 0.08, 0.07},
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.76.3.2"),
		Procps:    "3.2.8",
		Coreutils: "8.4",
		Addrs:     []string{e.Config.IPv4},
	}
}

var dmesgLines = []string{
	kernelBuildLine,
	"DMI: LENOVO ThinkServer RD440/ThinkServer RD440, BIOS A1TS44A 06/18/2013",
	"SELinux:  Initializing.",
	"rtscan: Red Star real-time file monitor registered (/dev/res, major 249)",
	"sda: sda1 sda2",
	"igb: eth0 NIC Link is Up 1000 Mbps Full Duplex, Flow Control: RX",
}
