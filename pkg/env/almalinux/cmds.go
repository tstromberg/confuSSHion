package almalinux

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Commands returns the map of native AlmaLinux 9 x86_64 commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 170)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	mem := unixcmd.Memory{
		TotalKB: memTotalKB, FreeKB: 54810200, SharedKB: 26400, BuffersKB: 304120, CachedKB: 6412800,
		AvailableKB: 61527120, SwapTotalKB: 16777212, SwapFreeKB: 16777212,
	}

	portable := solaris11.PortableCommands()
	solaris11.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	portable["file"] = unixcmd.File(unixcmd.FileConfig{Release: 539})
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/gawk", "/usr/bin/nawk")
	}
	reg(debianriscv.CmdGNUWhich, "/usr/bin/which", "/bin/which")

	reg(shell.Bash, "/usr/bin/bash", "/bin/bash")
	reg(shell.Bash, "/usr/bin/sh", "/bin/sh")
	reg(debianriscv.CmdLs, "/usr/bin/ls", "/bin/ls")
	reg(debianriscv.CmdStat, "/usr/bin/stat", "/bin/stat")
	reg(debianriscv.CmdGNUTar, "/usr/bin/tar", "/bin/tar")
	reg(solaris11.CmdGNUChmod, "/usr/bin/chmod", "/bin/chmod")
	reg(solaris11.CmdGNUDD, "/usr/bin/dd", "/bin/dd")
	reg(solaris11.CmdGNUCat, "/usr/bin/cat", "/bin/cat")

	reg(unixcmd.Uname(h), "/usr/bin/uname", "/bin/uname")
	reg(unixcmd.Arch(h), "/usr/bin/arch", "/bin/arch")
	reg(unixcmd.Hostname(h), "/usr/bin/hostname", "/bin/hostname")
	reg(cmdHostid, "/usr/bin/hostid", "/bin/hostid")
	reg(unixcmd.Nproc(h, cpuCores), "/usr/bin/nproc", "/bin/nproc")
	reg(unixcmd.Lscpu(lscpuLines), "/usr/bin/lscpu", "/bin/lscpu")
	reg(cmdLsblk, "/usr/bin/lsblk", "/bin/lsblk")
	reg(unixcmd.Lspci(pciDevices), "/usr/bin/lspci", "/bin/lspci")
	reg(cmdLsusb, "/usr/bin/lsusb", "/bin/lsusb")
	reg(cmdFdisk, "/usr/bin/fdisk", "/usr/sbin/fdisk", "/sbin/fdisk")
	reg(cmdBlkid, "/usr/bin/blkid", "/usr/sbin/blkid", "/sbin/blkid")
	reg(cmdFindmnt, "/usr/bin/findmnt", "/bin/findmnt")
	reg(cmdSwapon, "/usr/bin/swapon", "/usr/sbin/swapon", "/sbin/swapon")
	reg(cmdPvs, "/usr/bin/pvs", "/usr/sbin/pvs", "/sbin/pvs")
	reg(cmdVgs, "/usr/bin/vgs", "/usr/sbin/vgs", "/sbin/vgs")
	reg(cmdLvs, "/usr/bin/lvs", "/usr/sbin/lvs", "/sbin/lvs")
	reg(debianriscv.CmdLsmod, "/usr/bin/lsmod", "/bin/lsmod", "/usr/sbin/lsmod", "/sbin/lsmod")
	reg(debianriscv.CmdModprobe, "/usr/bin/modprobe", "/usr/sbin/modprobe", "/sbin/modprobe")
	reg(unixcmd.Dmidecode(unixcmd.DMI{Version: "3.6", Manufacturer: "Dell Inc.", Product: "PowerEdge R650"}),
		"/usr/bin/dmidecode", "/usr/sbin/dmidecode", "/sbin/dmidecode")
	reg(debianriscv.CmdSysctl, "/usr/bin/sysctl", "/usr/sbin/sysctl", "/sbin/sysctl")
	reg(unixcmd.Free(h, mem), "/usr/bin/free", "/bin/free")
	reg(unixcmd.Vmstat(h, mem), "/usr/bin/vmstat", "/bin/vmstat")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime", "/bin/uptime")
	reg(unixcmd.Dmesg(dmesgLines), "/usr/bin/dmesg", "/bin/dmesg")
	reg(unixcmd.PS(h, mem, e.procList), "/usr/bin/ps", "/bin/ps")
	reg(unixcmd.Top(h, mem, e.procList), "/usr/bin/top", "/bin/top")
	reg(unixcmd.Vi(unixcmd.ViVim), "/usr/bin/vi", "/usr/bin/vim", "/usr/bin/view", "/bin/vi")
	reg(solaris11.NewPgrepCommand(e.procList), "/usr/bin/pgrep", "/bin/pgrep", "/usr/bin/pkill", "/bin/pkill",
		"/usr/bin/killall", "/bin/killall", "/usr/bin/pidof", "/bin/pidof", "/usr/sbin/pidof", "/sbin/pidof")
	reg(unixcmd.W(h), "/usr/bin/w", "/bin/w")
	reg(unixcmd.Who(h), "/usr/bin/who", "/bin/who")
	reg(e.cmdLast, "/usr/bin/last", "/bin/last")
	reg(solaris11.CmdLastlog, "/usr/bin/lastlog", "/bin/lastlog")
	reg(unixcmd.ID(e.LookupPersonaUser, unixcmd.SELinuxContext), "/usr/bin/id", "/bin/id")
	reg(cmdDf, "/usr/bin/df", "/bin/df")
	reg(cmdMount, "/usr/bin/mount", "/bin/mount")
	reg(cmdUmount, "/usr/bin/umount", "/bin/umount")

	// AlmaLinux / RPM / NUT UPS / container / DB tools.
	reg(cmdDnf, "/usr/bin/dnf", "/bin/dnf", "/usr/bin/dnf4", "/usr/bin/yum", "/bin/yum")
	reg(cmdRpm, "/usr/bin/rpm", "/bin/rpm")
	reg(cmdGetenforce, "/usr/bin/getenforce", "/usr/sbin/getenforce", "/sbin/getenforce")
	reg(cmdSetenforce, "/usr/bin/setenforce", "/usr/sbin/setenforce", "/sbin/setenforce")
	reg(cmdSestatus, "/usr/bin/sestatus", "/usr/sbin/sestatus", "/sbin/sestatus")
	reg(cmdFirewallCmd, "/usr/bin/firewall-cmd", "/bin/firewall-cmd")
	reg(cmdUpsc, "/usr/bin/upsc", "/bin/upsc")
	reg(e.docker.Command(), "/usr/bin/docker", "/bin/docker")
	reg(cmdPodman, "/usr/bin/podman", "/bin/podman")
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.Config.Hostname+"."+e.Config.Domain, e.Config.IPv4), "/usr/bin/psql", "/bin/psql")
	reg(debianriscv.NewPython3Cmd("3.9.21"), "/usr/bin/python3", "/usr/bin/python3.9", "/bin/python3")
	reg(debianriscv.NewPerlCmd("5.32.1"), "/usr/bin/perl", "/bin/perl")

	// Networking & firewall.
	listeners := []solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 916},
	}
	listeners = append(listeners, e.webListeners()...)
	reg(solaris11.NewLsofCommand(listeners), "/usr/bin/lsof", "/usr/sbin/lsof", "/bin/lsof")
	reg(solaris11.NewFuserCommand(listeners), "/usr/bin/fuser", "/usr/sbin/fuser", "/bin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/bin/ping", "/usr/bin/ping6", "/bin/ping6")
	reg(solaris11.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "linux"),
		"/usr/bin/traceroute", "/bin/traceroute", "/usr/bin/traceroute6", "/bin/traceroute6")
	reg(e.cmdIP, "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip")
	reg(e.cmdSS, "/usr/bin/ss", "/usr/sbin/ss", "/bin/ss")
	reg(e.cmdNetstat, "/usr/bin/netstat", "/bin/netstat")
	reg(e.cmdIfconfig, "/usr/bin/ifconfig", "/usr/sbin/ifconfig", "/sbin/ifconfig")
	reg(debianriscv.CmdIptables,
		"/usr/bin/iptables", "/usr/sbin/iptables", "/sbin/iptables",
		"/usr/bin/ip6tables", "/usr/sbin/ip6tables", "/sbin/ip6tables")
	reg(debianriscv.CmdIptablesSave, "/usr/bin/iptables-save", "/usr/sbin/iptables-save", "/sbin/iptables-save")
	reg(debianriscv.CmdIptablesRestore, "/usr/bin/iptables-restore", "/usr/sbin/iptables-restore", "/sbin/iptables-restore")
	reg(debianriscv.CmdNft, "/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft")

	// Admin & transfers.
	reg(e.cmdSystemctl, "/usr/bin/systemctl", "/bin/systemctl")
	reg(debianriscv.NewJournalctlCmd("/var/log/messages"), "/usr/bin/journalctl", "/bin/journalctl")
	reg(debianriscv.NewHostnamectlCmd(debianriscv.HostIdentity{
		Hostname:     e.Config.Hostname,
		OSPrettyName: "AlmaLinux 9.9 (Chartreuse Bobcat)",
		Kernel:       kernelRelease,
		Arch:         "x86-64",
		Chassis:      "server",
		Vendor:       "Dell Inc.",
		Model:        "PowerEdge R650",
	}), "/usr/bin/hostnamectl", "/bin/hostnamectl")
	reg(cmdTimedatectl, "/usr/bin/timedatectl", "/bin/timedatectl")
	reg(debianriscv.CmdLoginctl, "/usr/bin/loginctl", "/bin/loginctl")
	reg(solaris11.NewSshdCommand(e.Info().SSHBanner), "/usr/sbin/sshd", "/sbin/sshd", "/usr/bin/sshd")
	reg(solaris11.CmdCronStub, "/usr/sbin/crond", "/sbin/crond", "/usr/bin/crond", "/usr/sbin/cron", "/sbin/cron")
	reg(debianriscv.CmdInitStub, "/usr/sbin/init", "/sbin/init")
	reg(debianriscv.CmdSystemdDetectVirt, "/usr/bin/systemd-detect-virt", "/bin/systemd-detect-virt")
	reg(debianriscv.CmdChattr, "/usr/bin/chattr", "/bin/chattr")
	reg(debianriscv.CmdLsattr, "/usr/bin/lsattr", "/bin/lsattr")
	reg(unixcmd.LibuserPasswd(unixcmd.LinuxPAM{Quality: unixcmd.PWQuality}), "/usr/bin/passwd", "/bin/passwd")
	reg(debianriscv.CmdChpasswd, "/usr/bin/chpasswd", "/usr/sbin/chpasswd", "/sbin/chpasswd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/bash",
		HashPrefix: "$6$alma9ua$", ShadowGroup: "root", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/bin/useradd", "/usr/sbin/useradd", "/sbin/useradd",
		"/usr/bin/adduser", "/usr/sbin/adduser", "/sbin/adduser")
	reg(shell.NewUsermodCmd(uadm), "/usr/bin/usermod", "/usr/sbin/usermod", "/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/bin/userdel", "/usr/sbin/userdel", "/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/usr/bin/groupadd", "/usr/sbin/groupadd", "/sbin/groupadd",
		"/usr/bin/groupdel", "/usr/sbin/groupdel", "/sbin/groupdel")
	reg(shell.NewGpasswdCmd(uadm), "/usr/bin/gpasswd", "/bin/gpasswd")
	reg(unixcmd.Su(unixcmd.SuUtilLinux), "/usr/bin/su", "/bin/su")
	reg(cmdSudo, "/usr/bin/sudo", "/bin/sudo")
	reg(unixcmd.RootPower("%s: Operation not permitted", ""), "/usr/bin/shutdown", "/usr/bin/reboot", "/usr/bin/halt", "/usr/bin/poweroff",
		"/usr/sbin/shutdown", "/usr/sbin/reboot", "/usr/sbin/halt", "/usr/sbin/poweroff",
		"/sbin/shutdown", "/sbin/reboot", "/sbin/halt", "/sbin/poweroff")

	xferCfg := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.21.1", CurlUA: "curl/7.76.1",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/bin/wget", "/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/bin/curl", "/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.kestra.JavaCommand(), e.kestra.Java)
	reg(e.kestra.Command(), "/opt/kestra/kestra")
	reg(e.next.NodeCommand(), e.next.Node, e.next.NodeLink)
	reg(e.mt.HttpdCommand(), e.mt.Httpd, "/usr/bin/httpd")
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")
	return cmds
}

func cmdHostid(_ context.Context, p *shell.Proc) int { p.Printf("120a1438\n"); return 0 }

// lscpuLines is lscpu's output on this machine.
var lscpuLines = []string{
	"Architecture:             x86_64",
	"  CPU op-mode(s):         32-bit, 64-bit",
	"  Byte Order:             Little Endian",
	fmt.Sprintf("CPU(s):                   %d", cpuCores),
	fmt.Sprintf("  On-line CPU(s) list:    0-%d", cpuCores-1),
	"Vendor ID:                GenuineIntel",
	fmt.Sprintf("  Model name:             %s", cpuModelName),
	"    CPU family:           6",
	"    Model:                106",
	"    Thread(s) per core:   1",
	fmt.Sprintf("    Core(s) per socket:   %d", cpuCores),
	"    Socket(s):            1",
	"    BogoMIPS:             5800.00",
}

func almaDisks() []debianriscv.DiskDevice {
	return []debianriscv.DiskDevice{
		{
			Name: "nvme0n1", DevPath: "/dev/nvme0n1", Model: "Dell Express Flash NVMe P5520",
			DiskID: "D1E2F3A4-0909-4B5C-8D7E-112233445500", Type: "disk",
			SizeHuman: "465.8G", FdiskSize: "465.76 GiB", SizeBytes: 500107862016, Sectors: 976773168,
			Major: 259, Minor: 0, IsDisk: true,
		},
		{
			Name: "nvme0n1p1", DevPath: "/dev/nvme0n1p1", Parent: "nvme0n1", FSType: "vfat",
			UUID: "5D9A-4E12", PartUUID: "d1e2f3a4-0909-4b5c-8d7e-112233445501", PartLabel: "EFI System Partition",
			Type: "part", PartType: "EFI System", Mountpoint: "/boot/efi", SizeHuman: "600M", FSAvail: "591M",
			FSUsePct: "2%", BlockSize: "512", SizeBytes: 629145600, StartSector: 2048, EndSector: 1230847, Sectors: 1228800,
			Major: 259, Minor: 1,
		},
		{
			Name: "nvme0n1p2", DevPath: "/dev/nvme0n1p2", Parent: "nvme0n1", FSType: "xfs",
			UUID: "4a2c8e10-9f3b-4d72-8c11-2e5a9b4f1d30", PartUUID: "d1e2f3a4-0909-4b5c-8d7e-112233445502",
			Type: "part", PartType: "Linux extended boot", Mountpoint: "/boot", SizeHuman: "1G", FSAvail: "668M",
			FSUsePct: "28%", BlockSize: "4096", SizeBytes: 1073741824, StartSector: 1230848, EndSector: 3327999, Sectors: 2097152,
			Major: 259, Minor: 2,
		},
		{
			Name: "nvme0n1p3", DevPath: "/dev/nvme0n1p3", Parent: "nvme0n1", FSType: "LVM2_member",
			UUID: "uA1vB2-wC3x-D4yE-5zF6-aG7h-8I9j-kL0mN1", PartUUID: "d1e2f3a4-0909-4b5c-8d7e-112233445503",
			Type: "part", PartType: "Linux LVM", SizeHuman: "464.2G", SizeBytes: 498403901440,
			StartSector: 3328000, EndSector: 976773119, Sectors: 973445120, Major: 259, Minor: 3,
		},
		{
			Name: "almalinux-root", DevPath: "/dev/mapper/almalinux-root", Parent: "nvme0n1p3", FSType: "xfs",
			UUID: "7c4e9b21-1d6a-4f83-a205-6b8d3e1c9a42", Type: "lvm", Mountpoint: "/",
			SizeHuman: "440G", FdiskSize: "440 GiB", FSAvail: "388G", FSUsePct: "12%", BlockSize: "512",
			SizeBytes: 472446402560, Sectors: 922746880, Major: 253, Minor: 0, IsDisk: true,
		},
		{
			Name: "almalinux-swap", DevPath: "/dev/mapper/almalinux-swap", Parent: "nvme0n1p3", FSType: "swap",
			UUID: "9f1a6d38-3c5e-4a94-b716-8e2f5c7a3b18", Type: "lvm", Mountpoint: "[SWAP]",
			SizeHuman: "16G", FdiskSize: "16 GiB", SizeBytes: 17179869184, Sectors: 33554432,
			Major: 253, Minor: 1, IsDisk: true,
		},
	}
}

func almaMounts() []debianriscv.MountInfo {
	return []debianriscv.MountInfo{
		{Device: "sysfs", Mountpoint: "/sys", FSType: "sysfs", Options: "rw,seclabel,nosuid,nodev,noexec,relatime"},
		{Device: "proc", Mountpoint: "/proc", FSType: "proc", Options: "rw,nosuid,nodev,noexec,relatime"},
		{Device: "selinuxfs", Mountpoint: "/sys/fs/selinux", FSType: "selinuxfs", Options: "rw,nosuid,noexec,relatime"},
		{
			Device: "/dev/mapper/almalinux-root", Mountpoint: "/", FSType: "xfs",
			Options: "rw,seclabel,relatime,attr2,inode64,logbufs=8,logbsize=32k,noquota",
			SizeKB:  461373440, UsedKB: 55364812, AvailKB: 406008628,
		},
		{
			Device: "devtmpfs", Mountpoint: "/dev", FSType: "devtmpfs",
			Options: "rw,seclabel,nosuid,size=32820000k,nr_inodes=8205000,mode=755",
			SizeKB:  32820000, UsedKB: 0, AvailKB: 32820000,
		},
		{Device: "devpts", Mountpoint: "/dev/pts", FSType: "devpts", Options: "rw,seclabel,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000"},
		{
			Device: "tmpfs", Mountpoint: "/run", FSType: "tmpfs",
			Options: "rw,seclabel,nosuid,nodev,size=13137056k,nr_inodes=819200,mode=755",
			SizeKB:  13137056, UsedKB: 1840, AvailKB: 13135216,
		},
		{
			Device: "tmpfs", Mountpoint: "/tmp", FSType: "tmpfs",
			Options: "rw,seclabel,nosuid,nodev",
			SizeKB:  32842640, UsedKB: 1024, AvailKB: 32841616,
		},
		{
			Device: "/dev/nvme0n1p2", Mountpoint: "/boot", FSType: "xfs",
			Options: "rw,seclabel,relatime,attr2,inode64,logbufs=8,logbsize=32k,noquota",
			SizeKB:  1014560, UsedKB: 284160, AvailKB: 730400,
		},
		{
			Device: "/dev/nvme0n1p1", Mountpoint: "/boot/efi", FSType: "vfat",
			Options: "rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=ascii,shortname=winnt,errors=remount-ro",
			SizeKB:  613184, UsedKB: 8192, AvailKB: 604992,
		},
	}
}

func almaProcMounts() string     { return debianriscv.FormatProcMounts(almaMounts()) }
func almaProcPartitions() string { return debianriscv.FormatProcPartitions(almaDisks()) }

func cmdLsblk(_ context.Context, p *shell.Proc) int { return debianriscv.RunLsblk(p, almaDisks()) }

func cmdFdisk(_ context.Context, p *shell.Proc) int { return debianriscv.RunFdisk(p, almaDisks()) }

func cmdBlkid(_ context.Context, p *shell.Proc) int { return debianriscv.RunBlkid(p, almaDisks()) }

func cmdFindmnt(_ context.Context, p *shell.Proc) int { return debianriscv.RunFindmnt(p, almaMounts()) }
func cmdSwapon(_ context.Context, p *shell.Proc) int  { return debianriscv.RunSwapon(p) }
func cmdDf(_ context.Context, p *shell.Proc) int      { return debianriscv.RunDf(p, almaMounts()) }
func cmdMount(_ context.Context, p *shell.Proc) int   { return debianriscv.RunMount(p, almaMounts()) }
func cmdUmount(_ context.Context, p *shell.Proc) int {
	var targets []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		p.Errorf("umount: bad usage\nTry 'umount --help' for more information.")
		return 1
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("umount: %s: must be superuser to unmount.", targets[0])
		return 32
	}
	mounts := almaMounts()
	for _, t := range targets {
		abs := p.Abs(t)
		mounted := false
		for _, m := range mounts {
			if m.Mountpoint == abs || m.Device == t {
				mounted = true
				break
			}
		}
		if mounted {
			p.Errorf("umount: %s: target is busy.", t)
		} else {
			p.Errorf("umount: %s: not mounted.", t)
		}
	}
	return 32
}

func checkLVMRoot(p *shell.Proc) bool {
	if p.Sh.FS.User != "root" {
		p.Errorf("  WARNING: Running as a non-root user. Functionality may be unavailable.\n" +
			"  /run/lock/lvm/P_global:aux: open failed: Permission denied")
		return false
	}
	return true
}

func cmdPvs(_ context.Context, p *shell.Proc) int {
	if !checkLVMRoot(p) {
		return 5
	}
	p.Printf("  PV             VG        Fmt  Attr PSize    PFree\n")
	p.Printf("  /dev/nvme0n1p3 almalinux lvm2 a--  <464.17g <8.17g\n")
	return 0
}

func cmdVgs(_ context.Context, p *shell.Proc) int {
	if !checkLVMRoot(p) {
		return 5
	}
	p.Printf("  VG        #PV #LV #SN Attr   VSize    VFree\n")
	p.Printf("  almalinux   1   2   0 wz--n- <464.17g <8.17g\n")
	return 0
}

func cmdLvs(_ context.Context, p *shell.Proc) int {
	if !checkLVMRoot(p) {
		return 5
	}
	p.Printf("  LV   VG        Attr       LSize   Pool Origin Data%%  Meta%%  Move Log Cpy%%Sync Convert\n")
	p.Printf("  root almalinux -wi-ao---- 440.00g\n")
	p.Printf("  swap almalinux -wi-ao----  16.00g\n")
	return 0
}

func cmdLsusb(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunLsusb(p, []string{
		"Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub",
		"Bus 001 Device 003: ID 051d:0003 American Power Conversion UPS",
	})
}

func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	up := max(time.Since(e.BootTime), time.Minute)
	rows := []unixcmd.Proc{
		{
			PID: 1, PPID: 0, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 24640, RSSKB: 14280, SHRKB: 9510, CPU: unixcmd.DaemonCPU(up, 24000, 3*time.Second),
			Cmd: "systemd", Args: "/usr/lib/systemd/systemd --switched-root --system",
		},
	}
	rows = append(rows, unixcmd.LinuxKernelThreads(cpuCores, false, up, "xfsaild/dm-0", "xfsaild/nvme0n1")...)
	rows = append(rows,
		unixcmd.Proc{
			PID: 430, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 42810, RSSKB: 11420, SHRKB: 7920, CPU: unixcmd.DaemonCPU(up, 19000, 4*time.Second),
			Cmd: "systemd-journald", Args: "/usr/lib/systemd/systemd-journald",
		},
		unixcmd.Proc{
			PID: 784, PPID: 1, User: "root", TTY: "?", Stat: "Ssl",
			VSZKB: 318200, RSSKB: 45120, SHRKB: 12600, CPU: unixcmd.DaemonCPU(up, 42000, 2*time.Second),
			Cmd: "firewalld", Args: "/usr/bin/python3 -s /usr/sbin/firewalld --nofork --nopid",
		},
		unixcmd.Proc{
			PID: 846, PPID: 1, User: "chrony", TTY: "?", Stat: "S",
			VSZKB: 19400, RSSKB: 3820, SHRKB: 2540, CPU: unixcmd.DaemonCPU(up, 72000, time.Second),
			Cmd: "chronyd", Args: "/usr/sbin/chronyd -F 2",
		},
		unixcmd.Proc{
			PID: 890, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 7240, RSSKB: 3190, SHRKB: 2210, CPU: unixcmd.DaemonCPU(up, 95000, time.Second),
			Cmd: "crond", Args: "/usr/sbin/crond -n",
		},
		unixcmd.Proc{
			PID: 916, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 16840, RSSKB: 8920, SHRKB: 6180, CPU: unixcmd.DaemonCPU(up, 110000, 800*time.Millisecond),
			Cmd: "sshd", Args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
		},
		unixcmd.Proc{
			PID: 942, PPID: 1, User: "nut", TTY: "?", Stat: "Ss",
			VSZKB: 11420, RSSKB: 2910, SHRKB: 1840, CPU: unixcmd.DaemonCPU(up, 64000, time.Second),
			Cmd: "upsmon", Args: "/usr/sbin/upsmon -F",
		},
	)
	ds := webapp.SelectDaemons(e.webDaemons(), p.Sh.FS)
	for i := range ds {
		d := &ds[i]
		stat := debianriscv.DaemonStat(*d)
		cpu := d.CPU
		if cpu <= 0 && d.Comm != "sleep" {
			cpu = unixcmd.DaemonCPU(up, 18000+int64(i)*2137, 2*time.Second)
		}
		rows = append(rows, unixcmd.Proc{
			PID: d.PID, PPID: d.PPID, User: d.User, TTY: "?", Stat: stat, Start: d.Started,
			VSZKB: d.VSZKB, RSSKB: d.RSSKB, CPU: cpu, Cmd: d.Comm, Args: d.Args,
		})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, unixcmd.Proc{
			PID: vp.PID, PPID: vp.PPID, User: vp.User, TTY: "?", Stat: "Ssl",
			VSZKB: 65536, RSSKB: 24576, SHRKB: 4200, CPU: 120 * time.Millisecond, Cmd: vp.Cmd, Args: vp.Args,
		})
	}
	rows = append(rows, unixcmd.SessionProcs(p, 916, "sshd", 8640, 4210, 7340, 3220)...)
	return rows
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	now := time.Now().In(eetZone)
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.56.18.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, e.host().From(p), p.Sh.Login.In(now.Location()).Format("Mon Jan _2 15:04"))
	p.Printf("okovalen pts/1        %-16s %s - %s  (00:27)\n",
		jumpIP, now.Add(-4*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-3*time.Hour-33*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\nwtmp begins %s\n",
		kernelRelease, e.BootTime.In(eetZone).Format("Mon Jan _2 15:04"), e.BootTime.In(eetZone).Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

var almaRPMs = []string{
	"almalinux-release-9.9-1.el9.x86_64",
	"kernel-5.14.0-611.9.1.el9_9.x86_64",
	"openssh-server-8.7p1-45.el9.x86_64",
	"docker-ce-27.3.1-1.el9.x86_64",
	"postgresql-server-16.6-1.module_el9+122.x86_64",
	"redis-6.2.7-1.el9.x86_64",
	"nut-client-2.8.0-3.el9.x86_64",
	"httpd-2.4.62-1.el9.x86_64",
	"firewalld-1.3.4-9.el9.noarch",
	"dnf-4.14.0-17.el9.noarch",
	"bash-5.1.8-9.el9.x86_64",
	"coreutils-8.32-36.el9.x86_64",
	"perl-5.32.1-481.el9.x86_64",
	"python3-3.9.21-1.el9.x86_64",
}

func cmdDnf(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--version") {
		p.Printf("4.14.0\n  Installed: dnf-0:4.14.0-17.el9.noarch\n")
		return 0
	}
	sub := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			sub = a
			break
		}
	}
	switch sub {
	case "install", "remove", "erase", "update", "upgrade", "reinstall", "downgrade", "autoremove":
		if p.Sh.FS.User != "root" {
			p.Errorf("Error: This command has to be run with superuser privileges (under the root user on most systems).")
			return 1
		}
	case "repolist":
		p.Printf("repo id             repo name\n" +
			"appstream           AlmaLinux 9 - AppStream (mirror.mirohost.net)\n" +
			"baseos              AlmaLinux 9 - BaseOS (mirror.mirohost.net)\n" +
			"epel                Extra Packages for Enterprise Linux 9 - x86_64\n" +
			"extras              AlmaLinux 9 - Extras\n")
		return 0
	case "list":
		p.Printf("Installed Packages\n")
		for _, pkg := range almaRPMs {
			p.Printf("%s\n", pkg)
		}
		return 0
	}
	p.Printf("Last metadata expiration check: 0:48:19 ago.\nDependencies resolved.\nNothing to do.\nComplete!\n")
	return 0
}

func cmdRpm(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--version") {
		p.Printf("RPM version 4.16.1.3\n")
		return 0
	}
	queryAll := false
	query := false
	var targets []string
	for _, a := range p.Args[1:] {
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
			if strings.Contains(a, "q") {
				query = true
			}
			if strings.Contains(a, "a") {
				queryAll = true
			}
			continue
		}
		if !strings.HasPrefix(a, "-") {
			targets = append(targets, a)
		}
	}
	if query && !queryAll && len(targets) > 0 {
		code := 0
		for _, t := range targets {
			found := false
			for _, pkg := range almaRPMs {
				if pkg == t || strings.HasPrefix(pkg, t+"-") {
					p.Printf("%s\n", pkg)
					found = true
					break
				}
			}
			if !found {
				p.Printf("package %s is not installed\n", t)
				code = 1
			}
		}
		return code
	}
	for _, pkg := range almaRPMs {
		p.Printf("%s\n", pkg)
	}
	return 0
}

func cmdGetenforce(_ context.Context, p *shell.Proc) int { p.Printf("Enforcing\n"); return 0 }
func cmdSetenforce(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("usage:  setenforce [ Enforcing | Permissive | 1 | 0 ]")
		return 1
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("setenforce: setenforce() failed")
		return 1
	}
	return 0
}
func cmdSestatus(_ context.Context, p *shell.Proc) int {
	p.Printf("SELinux status:                 enabled\nSELinuxfs mount:                /sys/fs/selinux\n" +
		"Current mode:                   enforcing\nMode from config file:          enforcing\n" +
		"Loaded policy name:             targeted\n")
	return 0
}

func cmdFirewallCmd(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" && !slices.Contains(p.Args[1:], "--version") {
		p.Errorf("Authorization failed.\n    Make sure polkit agent is running or run the application as superuser.")
		return 254
	}
	if slices.Contains(p.Args[1:], "--state") {
		p.Printf("running\n")
		return 0
	}
	if slices.Contains(p.Args[1:], "--reload") {
		p.Printf("success\n")
		return 0
	}
	p.Printf("public (active)\n  target: default\n  interfaces: eno1\n  services: cockpit dhcpv6-client ssh\n  ports: \n")
	return 0
}

func cmdUpsc(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "-l" {
		p.Printf("apc-rack-ua07\n")
		return 0
	}
	p.Printf("battery.charge: 100\n" +
		"battery.runtime: 2840\n" +
		"device.mfr: American Power Conversion\n" +
		"device.model: Smart-UPS SRT 5000\n" +
		"input.frequency: 50.0\n" +
		"input.voltage: 230.4\n" +
		"ups.load: 31\n" +
		"ups.status: OL\n")
	return 0
}

func cmdPodman(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "ps" {
		p.Printf("CONTAINER ID  IMAGE  COMMAND  CREATED  STATUS  PORTS  NAMES\n")
		return 0
	}
	p.Printf("podman version 5.2.2\n")
	return 0
}

func cmdTimedatectl(_ context.Context, p *shell.Proc) int {
	utc := time.Now().UTC()
	eet := utc.In(eetZone)
	p.Printf("               Local time: %s\n", eet.Format("Mon 2006-01-02 15:04:05 EET"))
	p.Printf("           Universal time: %s\n", utc.Format("Mon 2006-01-02 15:04:05 UTC"))
	p.Printf("                 RTC time: %s\n", utc.Format("Mon 2006-01-02 15:04:05"))
	p.Printf("                Time zone: Europe/Kyiv (EET, +0200)\n")
	p.Printf("System clock synchronized: yes\n")
	p.Printf("              NTP service: active\n")
	p.Printf("          RTC in local TZ: no\n")
	return 0
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && strings.HasPrefix(p.Args[1], "r") {
		p.Printf("default via %s dev eno1 proto static metric 100\n", e.Config.Gateway)
		return 0
	}
	p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n")
	p.Printf("2: eno1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/24 scope global eno1\n",
		defaultMAC, e.Config.IPv4)
	return 0
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	p.Printf("Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n")
	p.Printf("tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:((\"sshd\",pid=916,fd=3))\n")
	ls := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), p.Sh.FS))
	for i := range ls {
		l := &ls[i]
		addr, _, _ := listenAddr(&l.Daemon, l.Port)
		peer := "0.0.0.0:*"
		if strings.HasPrefix(addr, "*") {
			peer = "*:*"
		}
		p.Printf("tcp   LISTEN 0      %-6d %-18s %-17s users:((\"%s\",pid=%d,fd=%d))\n",
			backlog(&l.Daemon, l.Port), addr, peer, l.Daemon.Comm, l.Daemon.PID, 20+i)
		if l.Daemon.Comm == "postmaster" {
			p.Printf("tcp   LISTEN 0      %-6d %-18s %-17s users:((\"%s\",pid=%d,fd=%d))\n",
				backlog(&l.Daemon, l.Port), "[::]:"+strconv.Itoa(l.Port), "[::]:*", l.Daemon.Comm, l.Daemon.PID, 20+i)
		}
	}
	sessPID := max(p.Sh.PID-2, 1198)
	p.Printf("tcp   ESTAB  0      0      %-18s %-17s users:((\"sshd\",pid=%d,fd=4))\n",
		e.Config.IPv4+":22", e.host().From(p)+":51420", sessPID)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      916/sshd\n")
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
		p.Printf("%s       0      0 %-23s %-23s LISTEN      %d/%s\n", proto, addr, foreign, l.Daemon.PID, prog)
		if l.Daemon.Comm == "postmaster" {
			p.Printf("tcp6       0      0 %-23s %-23s LISTEN      %d/%s\n", ":::"+strconv.Itoa(l.Port), ":::*", l.Daemon.PID, prog)
		}
	}
	sessPID := max(p.Sh.PID-2, 1198)
	p.Printf("tcp        0      0 %-23s %-23s ESTABLISHED %d/sshd\n",
		e.Config.IPv4+":22", e.host().From(p)+":51420", sessPID)
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("eno1: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"+
		"        inet %s  netmask %s\n        ether %s  (Ethernet)\n",
		e.Config.IPv4, defaultNetmask, defaultMAC)
	return 0
}

func (e *Env) cmdSystemctl(ctx context.Context, proc *shell.Proc) int {
	return debianriscv.RunSystemctl(ctx, proc, e.Config.Hostname, e.Units)
}

func cmdSudo(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "sudo") }

var pciDevices = []unixcmd.PCIDevice{
	{Slot: "00:00.0", Class: "Host bridge", ClassID: "0600", Desc: "Intel Corporation Ice Lake-SP Host Bridge", ID: "8086:09a2"},
	{
		Slot: "01:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "Intel Corporation NVMe Datacenter SSD [3DNAND, Beta Rock]", ID: "8086:0b60", Driver: "nvme",
	},
	{
		Slot: "03:00.0", Class: "VGA compatible controller", ClassID: "0300",
		Desc: "Matrox Electronics Systems Ltd. Integrated Matrox G200eW3 Graphics Controller (rev 04)", ID: "102b:0536", Driver: "mgag200",
	},
	{
		Slot: "04:00.0", Class: "Ethernet controller", ClassID: "0200",
		Desc: "Broadcom Inc. BCM57414 NetXtreme-E 10Gb/25Gb Ethernet", ID: "14e4:16d7", Driver: "bnxt_en",
	},
}

var dmesgLines = []string{
	"[    0.000000] " + kernelBuildLine,
	"[    0.000000] DMI: Dell Inc. PowerEdge R650/0PYXJJ, BIOS 1.14.2 04/12/2024",
	"[    1.092400] SELinux:  Initializing.",
	"[    1.462100] nvme0: pci function 0000:01:00.0",
	"[    1.476320]  nvme0n1: p1 p2 p3",
	"[    1.841920] bnxt_en 0000:04:00.0 eno1: NIC Link is Up, 10000 Mbps full duplex",
}

// host describes this machine to the shared Unix commands.
func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:    unixcmd.Linux,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		Kernel: unixcmd.Kernel{
			Name: "Linux", Release: kernelRelease, Version: kernelVersion,
			Machine: "x86_64", Processor: "x86_64", Platform: "x86_64", OS: "GNU/Linux",
		},
		Boot:      e.BootTime,
		Zone:      eetZone,
		Load:      [3]float64{0.14, 0.16, 0.13},
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.56.18.2"),
		Procps:    "3.3.17",
		Coreutils: "8.32",
		Addrs:     []string{e.Config.IPv4},
	}
}
