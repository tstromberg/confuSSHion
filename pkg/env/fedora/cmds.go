package fedora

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

// Commands returns the map of native Fedora 42 x86_64 commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 160)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	mem := unixcmd.Memory{
		TotalKB: memTotalKB, FreeKB: 24120800, SharedKB: 18420, BuffersKB: 248120, CachedKB: 4812400,
		AvailableKB: 29184200, SwapTotalKB: 8388604, SwapFreeKB: 8388604,
	}

	portable := solaris11.PortableCommands()
	solaris11.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	portable["file"] = unixcmd.File(unixcmd.FileConfig{Release: 546})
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
	reg(solaris11.CmdGNUDD, "/usr/bin/dd", "/bin/dd")
	reg(solaris11.CmdGNUCat, "/usr/bin/cat", "/bin/cat")
	reg(solaris11.CmdGNUEgrep, "/usr/bin/egrep", "/bin/egrep")
	reg(solaris11.CmdGNUFgrep, "/usr/bin/fgrep", "/bin/fgrep")

	reg(unixcmd.Uname(h), "/usr/bin/uname", "/bin/uname")
	reg(unixcmd.Arch(h), "/usr/bin/arch", "/bin/arch")
	reg(unixcmd.Hostname(h), "/usr/bin/hostname", "/bin/hostname")
	reg(unixcmd.Nproc(h, cpuCores), "/usr/bin/nproc")
	reg(unixcmd.Lscpu(lscpuLines), "/usr/bin/lscpu")
	reg(cmdLsblk, "/usr/bin/lsblk", "/bin/lsblk")
	reg(unixcmd.Lspci(pciDevices), "/usr/bin/lspci", "/bin/lspci")
	reg(cmdLsusb, "/usr/bin/lsusb", "/bin/lsusb")
	reg(cmdFdisk, "/usr/bin/fdisk", "/usr/sbin/fdisk", "/sbin/fdisk")
	reg(cmdBlkid, "/usr/bin/blkid", "/usr/sbin/blkid", "/sbin/blkid")
	reg(cmdFindmnt, "/usr/bin/findmnt", "/bin/findmnt")
	reg(cmdSwapon, "/usr/bin/swapon", "/usr/sbin/swapon", "/sbin/swapon")
	reg(cmdZramctl, "/usr/bin/zramctl", "/usr/sbin/zramctl", "/sbin/zramctl")
	reg(cmdPvs, "/usr/bin/pvs", "/usr/sbin/pvs", "/sbin/pvs")
	reg(cmdVgs, "/usr/bin/vgs", "/usr/sbin/vgs", "/sbin/vgs")
	reg(cmdLvs, "/usr/bin/lvs", "/usr/sbin/lvs", "/sbin/lvs")
	reg(debianriscv.CmdLsmod, "/usr/bin/lsmod", "/usr/sbin/lsmod", "/sbin/lsmod")
	reg(debianriscv.CmdModprobe, "/usr/bin/modprobe", "/usr/sbin/modprobe", "/sbin/modprobe")
	reg(unixcmd.Dmidecode(unixcmd.DMI{Version: "3.6", Manufacturer: "Dell Inc.", Product: "PowerEdge R6515"}),
		"/usr/bin/dmidecode", "/usr/sbin/dmidecode", "/sbin/dmidecode")
	reg(debianriscv.CmdSysctl, "/usr/bin/sysctl", "/usr/sbin/sysctl", "/sbin/sysctl")
	reg(unixcmd.Free(h, mem), "/usr/bin/free")
	reg(unixcmd.Vmstat(h, mem), "/usr/bin/vmstat")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime")
	reg(unixcmd.Dmesg(dmesgLines), "/usr/bin/dmesg")
	reg(unixcmd.PS(h, mem, e.procList), "/usr/bin/ps", "/bin/ps")
	reg(unixcmd.Top(h, mem, e.procList), "/usr/bin/top")
	reg(unixcmd.Vi(unixcmd.ViVim), "/usr/bin/vi", "/usr/bin/vim", "/usr/bin/view")
	reg(solaris11.NewPgrepCommand(e.procList), "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall", "/usr/bin/pidof",
		"/usr/sbin/pidof", "/sbin/pidof", "/bin/pidof")
	reg(unixcmd.W(h), "/usr/bin/w")
	reg(unixcmd.Who(h), "/usr/bin/who")
	reg(e.cmdLast, "/usr/bin/last")
	reg(solaris11.CmdLastlog, "/usr/bin/lastlog")
	reg(unixcmd.ID(e.LookupPersonaUser, unixcmd.SELinuxContext), "/usr/bin/id")
	reg(cmdDf, "/usr/bin/df", "/bin/df")
	reg(cmdMount, "/usr/bin/mount", "/bin/mount")
	reg(cmdUmount, "/usr/bin/umount", "/bin/umount")

	// Fedora / RHEL ecosystem tools.
	reg(cmdDnf, "/usr/bin/dnf", "/usr/bin/dnf5", "/usr/bin/yum")
	reg(cmdRpm, "/usr/bin/rpm")
	reg(cmdGetenforce, "/usr/bin/getenforce", "/usr/sbin/getenforce", "/sbin/getenforce")
	reg(cmdSetenforce, "/usr/bin/setenforce", "/usr/sbin/setenforce", "/sbin/setenforce")
	reg(cmdSestatus, "/usr/bin/sestatus", "/usr/sbin/sestatus", "/sbin/sestatus")
	reg(cmdFirewallCmd, "/usr/bin/firewall-cmd")
	reg(cmdPodman, "/usr/bin/podman")
	reg(e.docker.Command(), "/usr/bin/docker")
	reg(debianriscv.NewPython3Cmd("3.13.3"), "/usr/bin/python3", "/bin/python3")
	reg(debianriscv.NewPerlCmd("5.40.1"), e.mt.Perl)

	// Networking & firewall.
	fedoraListeners := []solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 912},
		{Command: "systemd", User: "root", Proto: "TCP", Addr: "*:9090", Port: 9090, PID: 1},
	}
	fedoraListeners = append(fedoraListeners, e.webListeners()...)
	reg(solaris11.NewLsofCommand(fedoraListeners), "/usr/bin/lsof", "/usr/sbin/lsof")
	reg(solaris11.NewFuserCommand(fedoraListeners), "/usr/bin/fuser", "/usr/sbin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/bin/ping", "/usr/bin/ping6", "/bin/ping6")
	reg(solaris11.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "linux"), "/usr/bin/traceroute", "/usr/bin/traceroute6")
	reg(e.cmdIP, "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip")
	reg(e.cmdSS, "/usr/bin/ss", "/usr/sbin/ss")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(e.cmdIfconfig, "/usr/bin/ifconfig", "/usr/sbin/ifconfig", "/sbin/ifconfig")
	reg(debianriscv.CmdIptables,
		"/usr/bin/iptables", "/usr/sbin/iptables", "/sbin/iptables",
		"/usr/bin/ip6tables", "/usr/sbin/ip6tables", "/sbin/ip6tables")
	reg(debianriscv.CmdIptablesSave, "/usr/bin/iptables-save", "/usr/sbin/iptables-save", "/sbin/iptables-save")
	reg(debianriscv.CmdIptablesRestore, "/usr/bin/iptables-restore", "/usr/sbin/iptables-restore", "/sbin/iptables-restore")
	reg(debianriscv.CmdNft, "/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft")

	// Admin & transfers.
	reg(e.cmdSystemctl, "/usr/bin/systemctl")
	reg(debianriscv.NewJournalctlCmd("/var/log/messages"), "/usr/bin/journalctl")
	reg(debianriscv.NewHostnamectlCmd(debianriscv.HostIdentity{
		Hostname:     e.Config.Hostname,
		OSPrettyName: "Fedora Linux 42 (Server Edition)",
		Kernel:       kernelRelease,
		Arch:         "x86-64",
		Chassis:      "server",
		Vendor:       "Dell Inc.",
		Model:        "PowerEdge R6515",
	}), "/usr/bin/hostnamectl")
	reg(debianriscv.CmdTimedatectl, "/usr/bin/timedatectl")
	reg(debianriscv.CmdLoginctl, "/usr/bin/loginctl")
	reg(solaris11.NewSshdCommand(e.Info().SSHBanner), "/usr/sbin/sshd", "/usr/bin/sshd")
	reg(solaris11.CmdCronStub, "/usr/sbin/crond", "/usr/bin/crond", "/usr/sbin/cron")
	reg(debianriscv.CmdInitStub, "/usr/sbin/init", "/sbin/init")
	reg(debianriscv.CmdSystemdDetectVirt, "/usr/bin/systemd-detect-virt")
	reg(debianriscv.CmdChattr, "/usr/bin/chattr")
	reg(debianriscv.CmdChroot, "/usr/bin/chroot", "/usr/sbin/chroot")
	reg(debianriscv.CmdLsattr, "/usr/bin/lsattr")
	reg(cmdGetcap, "/usr/bin/getcap")
	reg(unixcmd.ShadowPasswd(unixcmd.LinuxPAM{Quality: unixcmd.PWQuality}, true), "/usr/bin/passwd")
	reg(debianriscv.CmdChpasswd, "/usr/bin/chpasswd", "/usr/sbin/chpasswd", "/sbin/chpasswd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/bash",
		HashPrefix: "$y$j9T$", ShadowGroup: "root", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm),
		"/usr/bin/useradd", "/usr/sbin/useradd", "/sbin/useradd",
		"/usr/bin/adduser", "/usr/sbin/adduser", "/sbin/adduser")
	reg(shell.NewUsermodCmd(uadm), "/usr/bin/usermod", "/usr/sbin/usermod", "/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/bin/userdel", "/usr/sbin/userdel", "/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm),
		"/usr/bin/groupadd", "/usr/sbin/groupadd", "/sbin/groupadd",
		"/usr/bin/groupdel", "/usr/sbin/groupdel", "/sbin/groupdel")
	reg(shell.NewGpasswdCmd(uadm), "/usr/bin/gpasswd")
	reg(unixcmd.Su(unixcmd.SuUtilLinux), "/usr/bin/su")
	reg(cmdSudo, "/usr/bin/sudo")
	reg(unixcmd.RootPower("%s: Operation not permitted", ""), "/usr/bin/shutdown", "/usr/bin/reboot", "/usr/bin/halt", "/usr/bin/poweroff",
		"/usr/sbin/shutdown", "/usr/sbin/reboot", "/usr/sbin/halt", "/usr/sbin/poweroff")

	xferCfg := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/2.2.0", CurlUA: "curl/8.11.1",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.kestra.JavaCommand(), e.kestra.Java)
	reg(e.kestra.Command(), "/opt/kestra/kestra")
	reg(e.next.NodeCommand(), e.next.Node, e.next.NodeLink)
	reg(e.mt.HttpdCommand(), e.mt.Httpd, "/usr/sbin/httpd")
	e.pgCommands(reg)
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")
	return cmds
}

// lscpuLines is lscpu's output on this machine.
var lscpuLines = []string{
	"Architecture:             x86_64",
	"  CPU op-mode(s):         32-bit, 64-bit",
	"  Address sizes:          48 bits physical, 48 bits virtual",
	"  Byte Order:             Little Endian",
	fmt.Sprintf("CPU(s):                   %d", cpuCores),
	fmt.Sprintf("  On-line CPU(s) list:    0-%d", cpuCores-1),
	"Vendor ID:                AuthenticAMD",
	"  BIOS Vendor ID:         Advanced Micro Devices, Inc.",
	fmt.Sprintf("  Model name:             %s", cpuModelName),
	"    BIOS Model name:      AMD EPYC 72F3 8-Core Processor                  Unknown CPU @ 3.7GHz",
	"    BIOS CPU family:      107",
	"    CPU family:           25",
	"    Model:                1",
	"    Thread(s) per core:   1",
	fmt.Sprintf("    Core(s) per socket:   %d", cpuCores),
	"    Socket(s):            1",
	"    Stepping:             1",
	"    Frequency boost:      enabled",
	"    CPU(s) scaling MHz:   71%",
	"    CPU max MHz:          4136.7178",
	"    CPU min MHz:          1500.0000",
	"    BogoMIPS:             7386.92",
	"Virtualization features:  ",
	"  Virtualization:         AMD-V",
	"Caches (sum of all):      ",
	"  L1d:                    256 KiB (8 instances)",
	"  L1i:                    256 KiB (8 instances)",
	"  L2:                     4 MiB (8 instances)",
	"  L3:                     256 MiB (8 instances)",
	"NUMA:                     ",
	"  NUMA node(s):           1",
	fmt.Sprintf("  NUMA node0 CPU(s):      0-%d", cpuCores-1),
}

func fedoraDisks() []debianriscv.DiskDevice {
	return []debianriscv.DiskDevice{
		{
			Name:      "nvme0n1",
			DevPath:   "/dev/nvme0n1",
			Model:     "Micron_7450_MTFDKBA480TFR",
			DiskID:    "A0B1C2D3-1111-4222-8333-010203040500",
			Type:      "disk",
			SizeHuman: "465.8G",
			FdiskSize: "465.76 GiB",
			SizeBytes: 500107862016,
			Sectors:   976773168,
			Major:     259,
			Minor:     0,
			IsDisk:    true,
		},
		{
			Name:        "nvme0n1p1",
			DevPath:     "/dev/nvme0n1p1",
			Parent:      "nvme0n1",
			FSType:      "vfat",
			UUID:        "8F2A-4C19",
			PartUUID:    "a0b1c2d3-1111-4222-8333-010203040501",
			PartLabel:   "EFI System Partition",
			Type:        "part",
			PartType:    "EFI System",
			Mountpoint:  "/boot/efi",
			SizeHuman:   "600M",
			FSAvail:     "592M",
			FSUsePct:    "2%",
			BlockSize:   "512",
			SizeBytes:   629145600,
			StartSector: 2048,
			EndSector:   1230847,
			Sectors:     1228800,
			Major:       259,
			Minor:       1,
		},
		{
			Name:        "nvme0n1p2",
			DevPath:     "/dev/nvme0n1p2",
			Parent:      "nvme0n1",
			FSType:      "ext4",
			UUID:        "64e19a8c-3b12-4d7e-a890-1c2b3d4e5f6a",
			PartUUID:    "a0b1c2d3-1111-4222-8333-010203040502",
			Type:        "part",
			PartType:    "Linux extended boot",
			Mountpoint:  "/boot",
			SizeHuman:   "1G",
			FSAvail:     "623M",
			FSUsePct:    "32%",
			BlockSize:   "4096",
			SizeBytes:   1073741824,
			StartSector: 1230848,
			EndSector:   3327999,
			Sectors:     2097152,
			Major:       259,
			Minor:       2,
		},
		{
			Name:        "nvme0n1p3",
			DevPath:     "/dev/nvme0n1p3",
			Parent:      "nvme0n1",
			FSType:      "LVM2_member",
			UUID:        "kL9mN0-pQ1r-S2tU-3vW4-xY5z-6A7B-cD8eF9",
			PartUUID:    "a0b1c2d3-1111-4222-8333-010203040503",
			Type:        "part",
			PartType:    "Linux LVM",
			SizeHuman:   "464.2G",
			SizeBytes:   498403901440,
			StartSector: 3328000,
			EndSector:   976773119,
			Sectors:     973445120,
			Major:       259,
			Minor:       3,
		},
		{
			Name:       "fedora-root",
			DevPath:    "/dev/mapper/fedora-root",
			Parent:     "nvme0n1p3",
			FSType:     "xfs",
			UUID:       "9b4c2d10-7e3a-4f8b-9c12-3d4e5f6a7b8c",
			Type:       "lvm",
			Mountpoint: "/",
			SizeHuman:  "450G",
			FdiskSize:  "450 GiB",
			FSAvail:    "408G",
			FSUsePct:   "10%",
			BlockSize:  "512",
			SizeBytes:  483183820800,
			Sectors:    943718400,
			Major:      253,
			Minor:      0,
			IsDisk:     true,
		},
		{
			Name:       "zram0",
			DevPath:    "/dev/zram0",
			FSType:     "swap",
			Label:      "zram0",
			UUID:       "7c3e9a10-4b2d-4e8f-a1b2-9c8d7e6f5a4b",
			Type:       "disk",
			Mountpoint: "[SWAP]",
			SizeHuman:  "8G",
			FdiskSize:  "8 GiB",
			SizeBytes:  8589934592,
			Sectors:    16777216,
			SectorSize: 4096,
			Major:      252,
			Minor:      0,
			IsDisk:     true,
		},
	}
}

func fedoraMounts() []debianriscv.MountInfo {
	return []debianriscv.MountInfo{
		{Device: "sysfs", Mountpoint: "/sys", FSType: "sysfs", Options: "rw,seclabel,nosuid,nodev,noexec,relatime"},
		{Device: "proc", Mountpoint: "/proc", FSType: "proc", Options: "rw,nosuid,nodev,noexec,relatime"},
		{Device: "selinuxfs", Mountpoint: "/sys/fs/selinux", FSType: "selinuxfs", Options: "rw,nosuid,noexec,relatime"},
		{
			Device: "/dev/mapper/fedora-root", Mountpoint: "/", FSType: "xfs",
			Options: "rw,seclabel,relatime,attr2,inode64,logbufs=8,logbsize=32k,noquota",
			SizeKB:  471859200, UsedKB: 44040192, AvailKB: 427819008,
		},
		{
			Device: "devtmpfs", Mountpoint: "/dev", FSType: "devtmpfs",
			Options: "rw,seclabel,nosuid,size=16401408k,nr_inodes=4100352,mode=755",
			SizeKB:  16401408, UsedKB: 0, AvailKB: 16401408,
		},
		{Device: "devpts", Mountpoint: "/dev/pts", FSType: "devpts", Options: "rw,seclabel,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000"},
		{
			Device: "tmpfs", Mountpoint: "/dev/shm", FSType: "tmpfs",
			Options: "rw,seclabel,nosuid,nodev",
			SizeKB:  16421320, UsedKB: 0, AvailKB: 16421320,
		},
		{
			Device: "tmpfs", Mountpoint: "/run", FSType: "tmpfs",
			Options: "rw,seclabel,nosuid,nodev,size=6568528k,nr_inodes=819200,mode=755",
			SizeKB:  6568528, UsedKB: 1536, AvailKB: 6566992,
		},
		{
			Device: "tmpfs", Mountpoint: "/tmp", FSType: "tmpfs",
			Options: "rw,seclabel,nosuid,nodev",
			SizeKB:  16421320, UsedKB: 1228, AvailKB: 16420092,
		},
		{
			Device: "/dev/nvme0n1p2", Mountpoint: "/boot", FSType: "ext4",
			Options: "rw,seclabel,relatime",
			SizeKB:  996780, UsedKB: 290816, AvailKB: 637952,
		},
		{
			Device: "/dev/nvme0n1p1", Mountpoint: "/boot/efi", FSType: "vfat",
			Options: "rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=ascii,shortname=winnt,errors=remount-ro",
			SizeKB:  613184, UsedKB: 7168, AvailKB: 606016,
		},
	}
}

func fedoraProcMounts() string     { return debianriscv.FormatProcMounts(fedoraMounts()) }
func fedoraProcPartitions() string { return debianriscv.FormatProcPartitions(fedoraDisks()) }

func cmdLsblk(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunLsblk(p, fedoraDisks())
}

func cmdFdisk(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunFdisk(p, fedoraDisks())
}

func cmdBlkid(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunBlkid(p, fedoraDisks())
}

func cmdFindmnt(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunFindmnt(p, fedoraMounts())
}

func cmdSwapon(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunSwapon(p)
}

func cmdZramctl(_ context.Context, p *shell.Proc) int {
	p.Printf("NAME       ALGORITHM DISKSIZE DATA COMPR TOTAL STREAMS MOUNTPOINT\n")
	p.Printf("/dev/zram0 lzo-rle         8G   4K   80B   12K       8 [SWAP]\n")
	return 0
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
	p.Printf("  PV             VG     Fmt  Attr PSize    PFree\n")
	p.Printf("  /dev/nvme0n1p3 fedora lvm2 a--  <464.17g <14.17g\n")
	return 0
}

func cmdVgs(_ context.Context, p *shell.Proc) int {
	if !checkLVMRoot(p) {
		return 5
	}
	p.Printf("  VG     #PV #LV #SN Attr   VSize    VFree\n")
	p.Printf("  fedora   1   1   0 wz--n- <464.17g <14.17g\n")
	return 0
}

func cmdLvs(_ context.Context, p *shell.Proc) int {
	if !checkLVMRoot(p) {
		return 5
	}
	p.Printf("  LV   VG     Attr       LSize   Pool Origin Data%%  Meta%%  Move Log Cpy%%Sync Convert\n")
	p.Printf("  root fedora -wi-ao---- 450.00g\n")
	return 0
}

func cmdLsusb(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunLsusb(p, []string{
		"Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub",
		"Bus 001 Device 002: ID 413c:a001 Dell Computer Corp. Hub",
		"Bus 002 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub",
	})
}

func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	up := max(time.Since(e.BootTime), time.Minute)
	rows := []unixcmd.Proc{
		{
			PID: 1, PPID: 0, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 24180, RSSKB: 14120, SHRKB: 9420, CPU: unixcmd.DaemonCPU(up, 24000, 3*time.Second),
			Cmd: "systemd", Args: "/usr/lib/systemd/systemd --switched-root --system",
		},
	}
	rows = append(rows, unixcmd.LinuxKernelThreads(cpuCores, false, up, "xfsaild/dm-0", "jbd2/nvme0n1p2-")...)
	rows = append(rows,
		unixcmd.Proc{
			PID: 420, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 42180, RSSKB: 11240, SHRKB: 7840, CPU: unixcmd.DaemonCPU(up, 19000, 4*time.Second),
			Cmd: "systemd-journald", Args: "/usr/lib/systemd/systemd-journald",
		},
		unixcmd.Proc{
			PID: 780, PPID: 1, User: "root", TTY: "?", Stat: "Ssl",
			VSZKB: 312400, RSSKB: 44820, SHRKB: 12400, CPU: unixcmd.DaemonCPU(up, 42000, 2*time.Second),
			Cmd: "firewalld", Args: "/usr/bin/python3 -sP /usr/sbin/firewalld --nofork --nopid",
		},
		unixcmd.Proc{
			PID: 884, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 7120, RSSKB: 3140, SHRKB: 2180, CPU: unixcmd.DaemonCPU(up, 95000, time.Second),
			Cmd: "crond", Args: "/usr/sbin/crond -n",
		},
		unixcmd.Proc{
			PID: 912, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 16420, RSSKB: 8840, SHRKB: 6120, CPU: unixcmd.DaemonCPU(up, 110000, 800*time.Millisecond),
			Cmd: "sshd", Args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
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
	rows = append(rows, unixcmd.SessionProcs(p, 912, "sshd-session", 8420, 4120, 7210, 3180)...)
	return rows
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	now := time.Now().UTC()
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.42.8.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, e.host().From(p), p.Sh.Login.In(now.Location()).Format("Mon Jan _2 15:04"))
	p.Printf("ops      pts/1        %-16s %s - %s  (00:25)\n",
		jumpIP, now.Add(-4*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-3*time.Hour-35*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\nwtmp begins %s\n",
		kernelRelease, e.BootTime.Format("Mon Jan _2 15:04"), e.BootTime.Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunDf(p, fedoraMounts())
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunMount(p, fedoraMounts())
}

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
	mounts := fedoraMounts()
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

var fedoraRPMs = []string{
	"fedora-release-server-42-30.noarch",
	"kernel-6.14.4-300.fc42.x86_64",
	"systemd-257.5-2.fc42.x86_64",
	"bash-5.2.37-1.fc42.x86_64",
	"coreutils-9.6-4.fc42.x86_64",
	"openssh-server-9.9p1-7.fc42.x86_64",
	"podman-5.4.2-1.fc42.x86_64",
	"firewalld-2.3.0-2.fc42.noarch",
	"selinux-policy-targeted-41.36-1.fc42.noarch",
	"httpd-2.4.63-1.fc42.x86_64",
	"postgresql-server-16.9-1.fc42.x86_64",
	"docker-ce-28.3.3-1.fc42.x86_64",
	"containerd.io-1.7.27-3.1.fc42.x86_64",
	"python3-3.13.3-1.fc42.x86_64",
	"perl-5.40.1-514.fc42.x86_64",
	"nodejs-22.19.0-1.fc42.x86_64",
	"java-21-openjdk-21.0.8.0.9-1.fc42.x86_64",
	"curl-8.11.1-4.fc42.x86_64",
	"wget2-2.2.0-3.fc42.x86_64",
	"cockpit-ws-336-1.fc42.x86_64",
	"dnf5-5.2.12-1.fc42.x86_64",
	"rpm-4.20.1-1.fc42.x86_64",
}

func cmdDnf(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--version") {
		p.Printf("dnf5 version 5.2.12.0\ndnf5 plugin API version 2.0\nlibdnf5 version 5.2.12.0\nlibdnf5 plugin API version 2.2\n")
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
			p.Errorf("This command has to be run with superuser privileges (under the root user on most systems).")
			return 1
		}
	case "repolist":
		p.Printf("Updating and loading repositories:\n Repositories loaded.\n")
		p.Printf("repo id                         repo name\n")
		p.Printf("fedora                          Fedora 42 - x86_64\n")
		p.Printf("updates                         Fedora 42 - x86_64 - Updates\n")
		return 0
	case "list":
		p.Printf("Installed packages\n")
		for _, pkg := range fedoraRPMs {
			p.Printf("%s\n", pkg)
		}
		return 0
	}
	p.Printf("Updating and loading repositories:\n Repositories loaded.\nNothing to do.\n")
	return 0
}

func cmdRpm(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--version") {
		p.Printf("RPM version 4.20.1\n")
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
			for _, pkg := range fedoraRPMs {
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
	for _, pkg := range fedoraRPMs {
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
	p.Printf("FedoraServer (default, active)\n  target: default\n  interfaces: eno1\n" +
		"  services: cockpit dhcpv6-client ssh\n  ports: \n")
	return 0
}

func cmdPodman(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "ps" {
		p.Printf("CONTAINER ID  IMAGE                                    COMMAND     CREATED      STATUS          PORTS  NAMES\n")
		p.Printf("9c2e14a81f04  registry.fedoraproject.org/fedora:42     /bin/sleep  8 days ago   Up 8 days ago          api-worker\n")
		return 0
	}
	p.Printf("podman version 5.4.2\n")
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
	p.Printf("tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:((\"sshd\",pid=912,fd=3))\n")
	p.Printf("tcp   LISTEN 0      4096   *:9090             *:*               users:((\"systemd\",pid=1,fd=48))\n")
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
	}
	pgSS, _ := e.pgV6Socket()
	p.Printf("%s", pgSS)
	sessPID := max(p.Sh.PID-2, 1198)
	p.Printf("tcp   ESTAB  0      0      %-18s %-17s users:((\"sshd-session\",pid=%d,fd=4))\n",
		e.Config.IPv4+":22", e.host().From(p)+":50120", sessPID)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      912/sshd\n")
	p.Printf("tcp6       0      0 :::9090                 :::*                    LISTEN      1/systemd\n")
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
	}
	_, pgNetstat := e.pgV6Socket()
	p.Printf("%s", pgNetstat)
	sessPID := max(p.Sh.PID-2, 1198)
	p.Printf("tcp        0      0 %-23s %-23s ESTABLISHED %d/sshd-session\n",
		e.Config.IPv4+":22", e.host().From(p)+":50120", sessPID)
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
	{
		Slot: "00:00.0", Class: "Host bridge", ClassID: "0600",
		Desc: "Advanced Micro Devices, Inc. [AMD] Starship/Matisse Root Complex", ID: "1022:1480",
	},
	{
		Slot: "01:00.0", Class: "Ethernet controller", ClassID: "0200",
		Desc: "Intel Corporation I350 Gigabit Network Connection (rev 01)", ID: "8086:1521", Driver: "igb",
	},
	{
		Slot: "02:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "Micron Technology Inc 7450 PRO NVMe SSD", ID: "1344:51c1", Driver: "nvme",
	},
	{
		Slot: "03:00.0", Class: "VGA compatible controller", ClassID: "0300",
		Desc: "Matrox Electronics Systems Ltd. Integrated Matrox G200eW3 Graphics Controller (rev 04)", ID: "102b:0536", Driver: "mgag200",
	},
}

var dmesgLines = []string{
	"[    0.000000] " + kernelBuildLine,
	"[    0.000000] DMI: Dell Inc. PowerEdge R6515/0R4CNN, BIOS 2.14.2 09/12/2024",
	"[    1.042180] SELinux:  Initializing.",
	"[    1.418220] nvme0: pci function 0000:02:00.0",
	"[    1.432910]  nvme0n1: p1 p2 p3",
	"[    2.118400] zram0: detected capacity change from 0 to 16777216",
}

// host describes this machine to the shared Unix commands.
func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:    unixcmd.Linux,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		Kernel: unixcmd.Kernel{
			Name: "Linux", Release: kernelRelease, Version: kernelVersion,
			// Fedora dropped the uname -p/-i patch in coreutils 9.1-7, so they
			// print "unknown" and drop out of -a.
			Machine: "x86_64", OS: "GNU/Linux",
		},
		Boot:      e.BootTime,
		Load:      [3]float64{0.08, 0.11, 0.09},
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.42.8.2"),
		Procps:    "4.0.4",
		Coreutils: "9.6",
		Addrs:     []string{e.Config.IPv4},
	}
}
