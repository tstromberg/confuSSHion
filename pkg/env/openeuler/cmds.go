package openeuler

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

// Commands returns the map of native openEuler 24.03 LTS loongarch64 commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 160)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	mem := unixcmd.Memory{
		TotalKB: memTotalKB, FreeKB: 55140200, SharedKB: 24180, BuffersKB: 312400, CachedKB: 6148200,
		AvailableKB: 61600800, SwapTotalKB: 16777212, SwapFreeKB: 16777212,
	}

	portable := solaris11.PortableCommands()
	solaris11.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	portable["file"] = unixcmd.File(unixcmd.FileConfig{Release: 545})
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
	reg(solaris11.CmdGNUEgrep, "/usr/bin/egrep", "/bin/egrep")
	reg(solaris11.CmdGNUFgrep, "/usr/bin/fgrep", "/bin/fgrep")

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
	reg(unixcmd.Dmidecode(unixcmd.DMI{Version: "3.5", Manufacturer: "Loongson Technology LLC", Product: "LS3C5000-7A2000-2W-V1.0"}),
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

	// openEuler / RPM / container / DB ecosystem tools.
	reg(cmdDnf, "/usr/bin/dnf", "/bin/dnf", "/usr/bin/dnf4", "/usr/bin/dnf-3", "/usr/bin/yum", "/bin/yum")
	reg(cmdRpm, "/usr/bin/rpm", "/bin/rpm")
	reg(cmdGetenforce, "/usr/bin/getenforce", "/usr/sbin/getenforce", "/sbin/getenforce")
	reg(cmdSetenforce, "/usr/bin/setenforce", "/usr/sbin/setenforce", "/sbin/setenforce")
	reg(cmdSestatus, "/usr/bin/sestatus", "/usr/sbin/sestatus", "/sbin/sestatus")
	reg(cmdFirewallCmd, "/usr/bin/firewall-cmd", "/bin/firewall-cmd")
	reg(e.docker.Command(), "/usr/bin/docker", "/bin/docker")
	reg(cmdIsula, "/usr/bin/isula", "/bin/isula")
	reg(cmdPodman, "/usr/bin/podman", "/bin/podman")
	reg(cmdAtuneAdm, "/usr/bin/atune-adm", "/bin/atune-adm")
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.Config.Hostname+"."+e.Config.Domain, e.Config.IPv4), "/usr/bin/psql", "/bin/psql")
	reg(debianriscv.NewPython3Cmd("3.11.6"), "/usr/bin/python3", "/usr/bin/python3.11", "/bin/python3")

	// Networking & firewall.
	listeners := []solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 918},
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
		"/usr/bin/ip6tables", "/usr/sbin/ip6tables", "/sbin/ip6tables",
		"/usr/sbin/iptables-nft", "/usr/sbin/ip6tables-nft")
	reg(debianriscv.CmdIptablesSave,
		"/usr/bin/iptables-save", "/usr/sbin/iptables-save", "/sbin/iptables-save",
		"/usr/sbin/ip6tables-save", "/sbin/ip6tables-save")
	reg(debianriscv.CmdIptablesRestore,
		"/usr/bin/iptables-restore", "/usr/sbin/iptables-restore", "/sbin/iptables-restore",
		"/usr/sbin/ip6tables-restore", "/sbin/ip6tables-restore")
	reg(debianriscv.CmdNft, "/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft")

	// Admin & transfers.
	reg(e.cmdSystemctl, "/usr/bin/systemctl", "/bin/systemctl")
	reg(debianriscv.NewJournalctlCmd("/var/log/messages"), "/usr/bin/journalctl", "/bin/journalctl")
	reg(debianriscv.NewHostnamectlCmd(debianriscv.HostIdentity{
		Hostname:     e.Config.Hostname,
		OSPrettyName: "openEuler 24.03 (LTS)",
		Kernel:       kernelRelease,
		Arch:         "loongarch64",
		Chassis:      "server",
		Vendor:       "Loongson Technology LLC",
		Model:        "LS3C5000-7A2000-2W-V1.0",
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
		HashPrefix: "$6$oe2403$", ShadowGroup: "root", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm),
		"/usr/bin/useradd", "/usr/sbin/useradd", "/sbin/useradd",
		"/usr/bin/adduser", "/usr/sbin/adduser", "/sbin/adduser")
	reg(shell.NewUsermodCmd(uadm), "/usr/bin/usermod", "/usr/sbin/usermod", "/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/bin/userdel", "/usr/sbin/userdel", "/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm),
		"/usr/bin/groupadd", "/usr/sbin/groupadd", "/sbin/groupadd",
		"/usr/bin/groupdel", "/usr/sbin/groupdel", "/sbin/groupdel")
	reg(shell.NewGpasswdCmd(uadm), "/usr/bin/gpasswd", "/bin/gpasswd")
	reg(unixcmd.Su(unixcmd.SuUtilLinux), "/usr/bin/su", "/bin/su")
	reg(cmdSudo, "/usr/bin/sudo", "/bin/sudo")
	reg(unixcmd.RootPower("%s: Operation not permitted", ""), "/usr/bin/shutdown", "/usr/bin/reboot", "/usr/bin/halt", "/usr/bin/poweroff",
		"/usr/sbin/shutdown", "/usr/sbin/reboot", "/usr/sbin/halt", "/usr/sbin/poweroff",
		"/sbin/shutdown", "/sbin/reboot", "/sbin/halt", "/sbin/poweroff")

	xferCfg := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.21.4", CurlUA: "curl/8.4.0",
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

func cmdHostid(_ context.Context, p *shell.Proc) int { p.Printf("0c0a1430\n"); return 0 }

// lscpuLines is lscpu's output on this machine.
var lscpuLines = []string{
	"Architecture:             loongarch64",
	"  Byte Order:             Little Endian",
	fmt.Sprintf("CPU(s):                   %d", cpuCores),
	fmt.Sprintf("  On-line CPU(s) list:    0-%d", cpuCores-1),
	fmt.Sprintf("Model name:               %s", cpuModelName),
	"  CPU family:             Loongson-64bit",
	"  Thread(s) per core:     1",
	fmt.Sprintf("  Core(s) per socket:     %d", cpuCores),
	"  Socket(s):              1",
	"  BogoMIPS:               4400.00",
	"  Flags:                  cpucfg lam ual fpu lsx lasx crc32 complex crypto lspw lvz lbt_x86 lbt_arm lbt_mips",
}

func openEulerDisks() []debianriscv.DiskDevice {
	return []debianriscv.DiskDevice{
		{
			Name:      "nvme0n1",
			DevPath:   "/dev/nvme0n1",
			Model:     "Micron_7450_MTFDKBA480TFR",
			DiskID:    "C4D5E6F7-2222-4333-8444-112233445500",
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
			UUID:        "4C1E-9A2B",
			PartUUID:    "c4d5e6f7-2222-4333-8444-112233445501",
			PartLabel:   "EFI System Partition",
			Type:        "part",
			PartType:    "EFI System",
			Mountpoint:  "/boot/efi",
			SizeHuman:   "600M",
			FSAvail:     "591M",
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
			UUID:        "31f8c4a2-7b9d-4e0a-9c52-8d1f3a6e4b71",
			PartUUID:    "c4d5e6f7-2222-4333-8444-112233445502",
			Type:        "part",
			PartType:    "Linux extended boot",
			Mountpoint:  "/boot",
			SizeHuman:   "1G",
			FSAvail:     "648M",
			FSUsePct:    "29%",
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
			UUID:        "mN1pQ2-rS3t-U4vW-5xY6-zA7b-8C9d-eF0gH1",
			PartUUID:    "c4d5e6f7-2222-4333-8444-112233445503",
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
			Name:       "openeuler-root",
			DevPath:    "/dev/mapper/openeuler-root",
			Parent:     "nvme0n1p3",
			FSType:     "xfs",
			UUID:       "8e7a5c14-2d6f-4b31-a890-5c1e9f3a2b40",
			Type:       "lvm",
			Mountpoint: "/",
			SizeHuman:  "440G",
			FdiskSize:  "440 GiB",
			FSAvail:    "392G",
			FSUsePct:   "11%",
			BlockSize:  "512",
			SizeBytes:  472446402560,
			Sectors:    922746880,
			Major:      253,
			Minor:      0,
			IsDisk:     true,
		},
		{
			Name:       "openeuler-swap",
			DevPath:    "/dev/mapper/openeuler-swap",
			Parent:     "nvme0n1p3",
			FSType:     "swap",
			UUID:       "5d2b9e80-6a14-4c72-b318-9e4f2a7c1d05",
			Type:       "lvm",
			Mountpoint: "[SWAP]",
			SizeHuman:  "16G",
			FdiskSize:  "16 GiB",
			SizeBytes:  17179869184,
			Sectors:    33554432,
			Major:      253,
			Minor:      1,
			IsDisk:     true,
		},
	}
}

func openEulerMounts() []debianriscv.MountInfo {
	return []debianriscv.MountInfo{
		{Device: "sysfs", Mountpoint: "/sys", FSType: "sysfs", Options: "rw,seclabel,nosuid,nodev,noexec,relatime"},
		{Device: "proc", Mountpoint: "/proc", FSType: "proc", Options: "rw,nosuid,nodev,noexec,relatime"},
		{Device: "selinuxfs", Mountpoint: "/sys/fs/selinux", FSType: "selinuxfs", Options: "rw,nosuid,noexec,relatime"},
		{
			Device: "/dev/mapper/openeuler-root", Mountpoint: "/", FSType: "xfs",
			Options: "rw,seclabel,relatime,attr2,inode64,logbufs=8,logbsize=32k,noquota",
			SizeKB:  461373440, UsedKB: 50331648, AvailKB: 411041792,
		},
		{
			Device: "devtmpfs", Mountpoint: "/dev", FSType: "devtmpfs",
			Options: "rw,seclabel,nosuid,size=32820000k,nr_inodes=8205000,mode=755",
			SizeKB:  32820000, UsedKB: 0, AvailKB: 32820000,
		},
		{Device: "devpts", Mountpoint: "/dev/pts", FSType: "devpts", Options: "rw,seclabel,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000"},
		{
			Device: "tmpfs", Mountpoint: "/dev/shm", FSType: "tmpfs",
			Options: "rw,seclabel,nosuid,nodev",
			SizeKB:  32842640, UsedKB: 0, AvailKB: 32842640,
		},
		{
			Device: "tmpfs", Mountpoint: "/run", FSType: "tmpfs",
			Options: "rw,seclabel,nosuid,nodev,size=13137056k,nr_inodes=819200,mode=755",
			SizeKB:  13137056, UsedKB: 1792, AvailKB: 13135264,
		},
		{
			Device: "tmpfs", Mountpoint: "/tmp", FSType: "tmpfs",
			Options: "rw,seclabel,nosuid,nodev",
			SizeKB:  32842640, UsedKB: 1024, AvailKB: 32841616,
		},
		{
			Device: "/dev/nvme0n1p2", Mountpoint: "/boot", FSType: "ext4",
			Options: "rw,seclabel,relatime",
			SizeKB:  996780, UsedKB: 264192, AvailKB: 664576,
		},
		{
			Device: "/dev/nvme0n1p1", Mountpoint: "/boot/efi", FSType: "vfat",
			Options: "rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=ascii,shortname=winnt,errors=remount-ro",
			SizeKB:  613184, UsedKB: 8192, AvailKB: 604992,
		},
	}
}

func openEulerProcMounts() string     { return debianriscv.FormatProcMounts(openEulerMounts()) }
func openEulerProcPartitions() string { return debianriscv.FormatProcPartitions(openEulerDisks()) }

func cmdLsblk(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunLsblk(p, openEulerDisks())
}

func cmdFdisk(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunFdisk(p, openEulerDisks())
}

func cmdBlkid(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunBlkid(p, openEulerDisks())
}

func cmdFindmnt(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunFindmnt(p, openEulerMounts())
}

func cmdSwapon(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunSwapon(p)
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
	p.Printf("  /dev/nvme0n1p3 openeuler lvm2 a--  <464.17g <8.17g\n")
	return 0
}

func cmdVgs(_ context.Context, p *shell.Proc) int {
	if !checkLVMRoot(p) {
		return 5
	}
	p.Printf("  VG        #PV #LV #SN Attr   VSize    VFree\n")
	p.Printf("  openeuler   1   2   0 wz--n- <464.17g <8.17g\n")
	return 0
}

func cmdLvs(_ context.Context, p *shell.Proc) int {
	if !checkLVMRoot(p) {
		return 5
	}
	p.Printf("  LV   VG        Attr       LSize   Pool Origin Data%%  Meta%%  Move Log Cpy%%Sync Convert\n")
	p.Printf("  root openeuler -wi-ao---- 440.00g\n")
	p.Printf("  swap openeuler -wi-ao----  16.00g\n")
	return 0
}

func cmdLsusb(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunLsusb(p, []string{
		"Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub",
		"Bus 002 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub",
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
	rows = append(rows, unixcmd.LinuxKernelThreads(cpuCores, false, up, "xfsaild/dm-0", "jbd2/nvme0n1p2-")...)
	rows = append(rows,
		unixcmd.Proc{
			PID: 432, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 42810, RSSKB: 11420, SHRKB: 7920, CPU: unixcmd.DaemonCPU(up, 19000, 4*time.Second),
			Cmd: "systemd-journald", Args: "/usr/lib/systemd/systemd-journald",
		},
		unixcmd.Proc{
			PID: 786, PPID: 1, User: "root", TTY: "?", Stat: "Ssl",
			VSZKB: 318200, RSSKB: 45120, SHRKB: 12600, CPU: unixcmd.DaemonCPU(up, 42000, 2*time.Second),
			Cmd: "firewalld", Args: "/usr/bin/python3 -s /usr/sbin/firewalld --nofork --nopid",
		},
		unixcmd.Proc{
			PID: 892, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 7240, RSSKB: 3190, SHRKB: 2210, CPU: unixcmd.DaemonCPU(up, 95000, time.Second),
			Cmd: "crond", Args: "/usr/sbin/crond -n",
		},
		unixcmd.Proc{
			PID: 918, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 16840, RSSKB: 8920, SHRKB: 6180, CPU: unixcmd.DaemonCPU(up, 110000, 800*time.Millisecond),
			Cmd: "sshd", Args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
		},
		unixcmd.Proc{
			PID: 940, PPID: 1, User: "root", TTY: "?", Stat: "Ssl",
			VSZKB: 148200, RSSKB: 22480, SHRKB: 9420, CPU: unixcmd.DaemonCPU(up, 32000, 2*time.Second),
			Cmd: "atuned", Args: "/usr/bin/atuned",
		},
		unixcmd.Proc{
			PID: 964, PPID: 1, User: "root", TTY: "?", Stat: "Ssl",
			VSZKB: 412800, RSSKB: 28460, SHRKB: 14200, CPU: unixcmd.DaemonCPU(up, 16000, 5*time.Second),
			Cmd: "isulad", Args: "/usr/bin/isulad",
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
	rows = append(rows, unixcmd.SessionProcs(p, 918, "sshd", 8640, 4210, 7340, 3220)...)
	return rows
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	now := time.Now().In(cstZone)
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.48.12.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, e.host().From(p), p.Sh.Login.In(now.Location()).Format("Mon Jan _2 15:04"))
	p.Printf("ops      pts/1        %-16s %s - %s  (00:22)\n",
		jumpIP, now.Add(-4*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-3*time.Hour-38*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\nwtmp begins %s\n",
		kernelRelease, e.BootTime.In(cstZone).Format("Mon Jan _2 15:04"), e.BootTime.In(cstZone).Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunDf(p, openEulerMounts())
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunMount(p, openEulerMounts())
}

func cmdDnf(_ context.Context, p *shell.Proc) int {
	p.Printf("Last metadata expiration check: 1:14:22 ago.\nDependencies resolved.\nNothing to do.\nComplete!\n")
	return 0
}

func cmdRpm(_ context.Context, p *shell.Proc) int {
	p.Printf("openEuler-release-24.03LTS-56.oe2403.loongarch64\n" +
		"kernel-6.6.0-28.0.0.34.oe2403.loongarch64\n" +
		"openssh-server-9.3p2-3.oe2403.loongarch64\n" +
		"docker-engine-24.0.9-2.oe2403.loongarch64\n" +
		"postgresql-server-15.8-1.oe2403.loongarch64\n" +
		"atune-1.0.0-12.oe2403.loongarch64\n" +
		"bisheng-jdk-17.0.11-1.oe2403.loongarch64\n" +
		"iSulad-2.1.5-4.oe2403.loongarch64\n" +
		"firewalld-1.2.5-3.oe2403.noarch\n" +
		"dnf-4.16.2-3.oe2403.noarch\n")
	return 0
}

func cmdGetenforce(_ context.Context, p *shell.Proc) int { p.Printf("Enforcing\n"); return 0 }
func cmdSetenforce(_ context.Context, _ *shell.Proc) int { return 0 }
func cmdSestatus(_ context.Context, p *shell.Proc) int {
	p.Printf("SELinux status:                 enabled\nSELinuxfs mount:                /sys/fs/selinux\n" +
		"Current mode:                   enforcing\nMode from config file:          enforcing\n" +
		"Loaded policy name:             targeted\n")
	return 0
}

func cmdFirewallCmd(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--state") {
		p.Printf("running\n")
		return 0
	}
	if slices.Contains(p.Args[1:], "--reload") {
		p.Printf("success\n")
		return 0
	}
	p.Printf("public (active)\n  target: default\n  interfaces: enp3s0\n" +
		"  services: dhcpv6-client ssh\n  ports: \n")
	return 0
}

func cmdIsula(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "ps" {
		p.Printf("CONTAINER ID  IMAGE                                 COMMAND     CREATED      STATUS          PORTS  NAMES\n")
		p.Printf("7f3b91e20a4c  hub.oepkgs.net/openeuler/openeuler:24.03-lts  /bin/sleep  12 days ago  Up 12 days             loong-worker\n")
		return 0
	}
	p.Printf("Client:\n  Version:\t2.1.5\n  OS/Arch:\tlinux/loongarch64\n")
	return 0
}

func cmdPodman(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "ps" {
		p.Printf("CONTAINER ID  IMAGE  COMMAND  CREATED  STATUS  PORTS  NAMES\n")
		return 0
	}
	p.Printf("podman version 4.9.3\n")
	return 0
}

func cmdAtuneAdm(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "list" {
		p.Printf("\nSupport profiles:\n+----------------------------------------+---------+\n" +
			"| ProfileName                            | Active  |\n+========================================+=========+\n" +
			"| default-default                        | false   |\n" +
			"| postgresql-2p-tpcc                     | true    |\n" +
			"| web-nginx-http-short-connection        | false   |\n" +
			"+----------------------------------------+---------+\n")
		return 0
	}
	p.Printf("atune-adm version 1.0.0\n")
	return 0
}

func cmdTimedatectl(_ context.Context, p *shell.Proc) int {
	utc := time.Now().UTC()
	cst := utc.In(cstZone)
	p.Printf("               Local time: %s\n", cst.Format("Mon 2006-01-02 15:04:05 CST"))
	p.Printf("           Universal time: %s\n", utc.Format("Mon 2006-01-02 15:04:05 UTC"))
	p.Printf("                 RTC time: %s\n", utc.Format("Mon 2006-01-02 15:04:05"))
	p.Printf("                Time zone: Asia/Shanghai (CST, +0800)\n")
	p.Printf("System clock synchronized: yes\n")
	p.Printf("              NTP service: active\n")
	p.Printf("          RTC in local TZ: no\n")
	return 0
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && strings.HasPrefix(p.Args[1], "r") {
		p.Printf("default via %s dev enp3s0 proto static metric 100\n", e.Config.Gateway)
		return 0
	}
	p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n")
	p.Printf("2: enp3s0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/24 scope global enp3s0\n",
		defaultMAC, e.Config.IPv4)
	return 0
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	p.Printf("Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n")
	p.Printf("tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:((\"sshd\",pid=918,fd=3))\n")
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
		if l.Daemon.Comm == "postmaster" { // PostgreSQL binds an IPv6-only socket beside its IPv4 one
			p.Printf("tcp   LISTEN 0      %-6d %-18s %-17s users:((\"%s\",pid=%d,fd=%d))\n",
				backlog(&l.Daemon, l.Port), "[::]:"+strconv.Itoa(l.Port), "[::]:*", l.Daemon.Comm, l.Daemon.PID, 20+i)
		}
	}
	p.Printf("tcp   ESTAB  0      0      %s:22       %s:51420   users:((\"sshd\",pid=1440,fd=4))\n",
		e.Config.IPv4, env.SubnetJumpIP(e.Config.IPv4, "10.48.12.2"))
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      918/sshd\n")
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
	p.Printf("tcp        0      0 %-23s %-23s ESTABLISHED 1440/sshd\n",
		e.Config.IPv4+":22", env.SubnetJumpIP(e.Config.IPv4, "10.48.12.2")+":51420")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("enp3s0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"+
		"        inet %s  netmask %s\n        ether %s  (Ethernet)\n",
		e.Config.IPv4, defaultNetmask, defaultMAC)
	return 0
}

func (e *Env) cmdSystemctl(ctx context.Context, proc *shell.Proc) int {
	return debianriscv.RunSystemctl(ctx, proc, e.Config.Hostname, e.Units)
}

func cmdSudo(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "sudo") }

var pciDevices = []unixcmd.PCIDevice{
	{Slot: "00:00.0", Class: "Host bridge", ClassID: "0600", Desc: "Loongson Technology LLC 7A2000 Host Bridge", ID: "0014:7a00"},
	{
		Slot: "00:03.0", Class: "Ethernet controller", ClassID: "0200",
		Desc: "Loongson Technology LLC 7A2000 Gigabit Ethernet", ID: "0014:7a03", Driver: "dwmac-loongson",
	},
	{
		Slot: "00:06.1", Class: "VGA compatible controller", ClassID: "0300",
		Desc: "Loongson Technology LLC 7A2000 Display Controller (rev 01)", ID: "0014:7a36", Driver: "loonggpu",
	},
	{
		Slot: "01:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "Micron Technology Inc 7450 PRO NVMe SSD", ID: "1344:51c1", Driver: "nvme",
	},
}

var dmesgLines = []string{
	"[    0.000000] " + kernelBuildLine,
	"[    0.000000] CPU0 revision is: 0014c011 (Loongson-64bit)",
	"[    0.000000] DMI: Loongson Technology LLC LS3C5000-7A2000-2W-V1.0/LS3C5000-7A2000-2W, " +
		"BIOS Loongson-UDK2018-V4.0.05622-stable202402 02/18/2024",
	"[    1.128400] SELinux:  Initializing.",
	"[    1.482100] nvme0: pci function 0000:01:00.0",
	"[    1.496320]  nvme0n1: p1 p2 p3",
	"[    1.812940] loongson-dwmac 0000:00:03.0 enp3s0: Link is Up - 1Gbps/Full - flow control rx/tx",
}

// host describes this machine to the shared Unix commands.
func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:    unixcmd.Linux,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		Kernel: unixcmd.Kernel{
			Name: "Linux", Release: kernelRelease, Version: kernelVersion,
			Machine: "loongarch64", Processor: "loongarch64", Platform: "loongarch64", OS: "GNU/Linux",
		},
		Boot:      e.BootTime,
		Zone:      cstZone,
		Load:      [3]float64{0.09, 0.12, 0.10},
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.48.12.2"),
		Procps:    "4.0.4",
		Coreutils: "9.4",
		Addrs:     []string{e.Config.IPv4},
	}
}
