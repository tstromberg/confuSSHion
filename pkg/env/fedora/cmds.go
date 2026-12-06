package fedora

import (
	"context"
	"fmt"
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

// Commands returns the map of native Fedora 42 x86_64 commands.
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
	reg(solaris11.CmdGNUDD, "/usr/bin/dd", "/bin/dd")
	reg(solaris11.CmdGNUEgrep, "/usr/bin/egrep", "/bin/egrep")
	reg(solaris11.CmdGNUFgrep, "/usr/bin/fgrep", "/bin/fgrep")

	reg(e.cmdUname, "/usr/bin/uname", "/bin/uname")
	reg(cmdArch, "/usr/bin/arch", "/bin/arch")
	reg(e.cmdHostname, "/usr/bin/hostname", "/bin/hostname")
	reg(cmdNproc, "/usr/bin/nproc")
	reg(cmdLscpu, "/usr/bin/lscpu")
	reg(cmdLsblk, "/usr/bin/lsblk", "/bin/lsblk")
	reg(cmdLspci, "/usr/bin/lspci", "/bin/lspci")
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
	reg(cmdDmidecode, "/usr/bin/dmidecode", "/usr/sbin/dmidecode", "/sbin/dmidecode")
	reg(debianriscv.CmdSysctl, "/usr/bin/sysctl", "/usr/sbin/sysctl", "/sbin/sysctl")
	reg(cmdFree, "/usr/bin/free")
	reg(cmdVmstat, "/usr/bin/vmstat")
	reg(e.cmdUptime, "/usr/bin/uptime")
	reg(cmdDmesg, "/usr/bin/dmesg")
	reg(e.cmdPs, "/usr/bin/ps", "/bin/ps")
	reg(e.cmdTop, "/usr/bin/top")
	reg(e.cmdPgrepPkill, "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall", "/usr/bin/pidof",
		"/usr/sbin/pidof", "/sbin/pidof", "/bin/pidof")
	reg(e.cmdW, "/usr/bin/w")
	reg(e.cmdWho, "/usr/bin/who")
	reg(e.cmdLast, "/usr/bin/last")
	reg(solaris11.CmdLastlog, "/usr/bin/lastlog")
	reg(e.cmdID, "/usr/bin/id")
	reg(cmdDf, "/usr/bin/df", "/bin/df")
	reg(cmdMount, "/usr/bin/mount", "/bin/mount")

	// Fedora / RHEL ecosystem tools.
	reg(cmdDnf, "/usr/bin/dnf", "/usr/bin/yum")
	reg(cmdRpm, "/usr/bin/rpm")
	reg(cmdGetenforce, "/usr/bin/getenforce", "/usr/sbin/getenforce", "/sbin/getenforce")
	reg(cmdSetenforce, "/usr/bin/setenforce", "/usr/sbin/setenforce", "/sbin/setenforce")
	reg(cmdSestatus, "/usr/bin/sestatus", "/usr/sbin/sestatus", "/sbin/sestatus")
	reg(cmdFirewallCmd, "/usr/bin/firewall-cmd")
	reg(cmdPodman, "/usr/bin/podman")
	reg(e.docker.Command(), "/usr/bin/docker")
	reg(debianriscv.NewPython3Cmd("3.13.3"), "/usr/bin/python3", "/bin/python3")

	// Networking & firewall.
	fedoraListeners := []solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 912},
		{Command: "systemd", User: "root", Proto: "TCP", Addr: "*:9090", Port: 9090, PID: 1},
	}
	fedoraListeners = append(fedoraListeners, e.webListeners()...)
	reg(solaris11.NewLsofCommand(fedoraListeners), "/usr/bin/lsof", "/usr/sbin/lsof")
	reg(solaris11.NewFuserCommand(fedoraListeners), "/usr/bin/fuser", "/usr/sbin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/bin/ping", "/usr/bin/ping6", "/bin/ping6")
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
	reg(cmdPasswd, "/usr/bin/passwd")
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
	reg(cmdSu, "/usr/bin/su")
	reg(cmdSudo, "/usr/bin/sudo")
	reg(cmdPower, "/usr/bin/shutdown", "/usr/bin/reboot", "/usr/bin/halt", "/usr/bin/poweroff",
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
	reg(e.cmdOutboundStub, "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")
	return cmds
}

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM, showO bool
	anyFlag := false
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		for _, ch := range arg[1:] {
			anyFlag = true
			switch ch {
			case 'a':
				showS, showN, showR, showV, showM, showO = true, true, true, true, true, true
			case 's':
				showS = true
			case 'n':
				showN = true
			case 'r':
				showR = true
			case 'v':
				showV = true
			case 'm', 'p', 'i':
				showM = true
			case 'o':
				showO = true
			default:
				proc.Errorf("uname: invalid option -- '%c'", ch)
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
		parts = append(parts, "x86_64")
	}
	if showO {
		parts = append(parts, "GNU/Linux")
	}
	proc.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func cmdArch(_ context.Context, p *shell.Proc) int  { p.Printf("x86_64\n"); return 0 }
func cmdNproc(_ context.Context, p *shell.Proc) int { p.Printf("%d\n", cpuCores); return 0 }

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-f") {
		p.Printf("%s.%s\n", e.Config.Hostname, e.Config.Domain)
		return 0
	}
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func cmdLscpu(_ context.Context, p *shell.Proc) int {
	debianriscv.PrintLscpu(p, []string{
		"Architecture:             x86_64",
		"  CPU op-mode(s):         32-bit, 64-bit",
		"  Byte Order:             Little Endian",
		fmt.Sprintf("CPU(s):                   %d", cpuCores),
		"Vendor ID:                AuthenticAMD",
		fmt.Sprintf("  Model name:             %s", cpuModelName),
		fmt.Sprintf("    Core(s) per socket:   %d", cpuCores),
	})
	return 0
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
		{"00:00.0", "Host bridge", "0600", "Advanced Micro Devices, Inc. [AMD] Starship/Matisse Root Complex", "1022:1480", ""},
		{"01:00.0", "Ethernet controller", "0200", "Intel Corporation I350 Gigabit Network Connection (rev 01)", "8086:1521", "igb"},
		{"02:00.0", "Non-Volatile memory controller", "0108", "Micron Technology Inc 7450 PRO NVMe SSD", "1344:51c1", "nvme"},
		{
			"03:00.0", "VGA compatible controller", "0300",
			"Matrox Electronics Systems Ltd. Integrated Matrox G200eW3 Graphics Controller (rev 04)", "102b:0536", "mgag200",
		},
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
		p.Errorf("/sys/firmware/dmi/tables/smbios_entry_point: Permission denied")
		return 1
	}
	p.Printf("# dmidecode 3.6\nSystem Information\n\tManufacturer: Dell Inc.\n\tProduct Name: PowerEdge R6515\n")
	return 0
}

func cmdFree(_ context.Context, p *shell.Proc) int {
	div := 1
	if slices.Contains(p.Args[1:], "-m") {
		div = 1024
	}
	p.Printf("               total        used        free      shared  buff/cache   available\n")
	p.Printf("Mem:     %11d %11d %11d %11d %11d %11d\n",
		memTotalKB/div, 3661320/div, 24120800/div, 18420/div, 5060520/div, 29184200/div)
	p.Printf("Swap:    %11d %11d %11d\n", 8388604/div, 0, 8388604/div)
	return 0
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	now := time.Now().UTC()
	dur := max(now.Sub(e.BootTime), time.Minute)
	for _, arg := range p.Args[1:] {
		if arg == "-p" || arg == "--pretty" {
			p.Printf("%s\n", debianriscv.FormatPrettyUptime(dur))
			return 0
		}
		if arg == "-s" || arg == "--since" {
			p.Printf("%s\n", e.BootTime.Format("2006-01-02 15:04:05"))
			return 0
		}
	}
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	p.Printf(" %s up %d days, %2d:%02d,  1 user,  load average: 0.08, 0.11, 0.09\n",
		now.Format("15:04:05"), days, hours, mins)
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("dmesg: read kernel buffer failed: Operation not permitted")
		return 1
	}
	p.Printf("[    0.000000] %s\n", kernelBuildLine)
	p.Printf("[    0.000000] DMI: Dell Inc. PowerEdge R6515/0R4CNN, BIOS 2.14.2 09/12/2024\n")
	p.Printf("[    1.042180] SELinux:  Initializing.\n")
	p.Printf("[    1.418220] nvme0: pci function 0000:02:00.0\n")
	p.Printf("[    1.432910]  nvme0n1: p1 p2 p3\n")
	p.Printf("[    2.118400] zram0: detected capacity change from 0 to 16777216\n")
	return 0
}

type procRow struct {
	user, tty, stat, cmd, args string
	pid, ppid, vsz, rss        int
}

func (e *Env) procList(p *shell.Proc) []procRow {
	rows := []procRow{
		{
			pid: 1, ppid: 0, user: "root", tty: "?", stat: "Ss", vsz: 24180, rss: 14120,
			cmd: "systemd", args: "/usr/lib/systemd/systemd --switched-root --system",
		},
		{
			pid: 420, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 42180, rss: 11240,
			cmd: "systemd-journald", args: "/usr/lib/systemd/systemd-journald",
		},
		{
			pid: 780, ppid: 1, user: "root", tty: "?", stat: "Ssl", vsz: 312400, rss: 44820,
			cmd: "firewalld", args: "/usr/bin/python3 -sP /usr/sbin/firewalld --nofork --nopid",
		},
		{pid: 884, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 7120, rss: 3140, cmd: "crond", args: "/usr/sbin/crond -n"},
		{
			pid: 912, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 16420, rss: 8840,
			cmd: "sshd", args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
		},
	}
	ds := e.webDaemons()
	for i := range ds {
		d := &ds[i]
		stat := "Ssl"
		switch {
		case d.Comm == "postmaster": // single-threaded, its workers too
			stat = "Ss"
		case d.PPID != 1:
			stat = "Sl"
		case d.Comm == "httpd":
			stat = "Ss"
		default:
		}
		rows = append(rows, procRow{
			pid: d.PID, ppid: d.PPID, user: d.User, tty: "?", stat: stat, vsz: d.VSZKB, rss: d.RSSKB, cmd: d.Comm, args: d.Args,
		})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, procRow{
			pid: vp.PID, ppid: vp.PPID, user: vp.User, tty: "?", stat: "Ssl",
			vsz: 65536, rss: 24576, cmd: vp.Cmd, args: vp.Args,
		})
	}
	rows = append(rows,
		procRow{pid: p.Sh.PID, ppid: 912, user: p.Sh.FS.User, tty: "pts/0", stat: "Ss", vsz: 8420, rss: 4120, cmd: "bash", args: "-bash"},
		procRow{
			pid: p.PID, ppid: p.Sh.PID, user: p.Sh.FS.User, tty: "pts/0", stat: "R+",
			vsz: 7210, rss: 3180, cmd: path.Base(p.Path), args: strings.Join(p.Args, " "),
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
	p.Printf("top - %s up 18 days,  1 user,  load average: 0.08, 0.11, 0.09\n", time.Now().UTC().Format("15:04:05"))
	p.Printf("Tasks: %3d total,   1 running, %3d sleeping,   0 stopped,   0 zombie\n", len(rows), len(rows)-1)
	p.Printf("%%Cpu(s):  0.6 us,  0.3 sy,  0.0 ni, 99.1 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n")
	p.Printf("MiB Mem :  32072.9 total,  23555.5 free,   3575.5 used,   4941.9 buff/cache\n")
	p.Printf("MiB Swap:   8192.0 total,   8192.0 free,      0.0 used.  28497.4 avail Mem\n\n")
	p.Printf("    PID USER      PR  NI    VIRT    RES    SHR S  %%CPU  %%MEM     TIME+ COMMAND\n")
	for _, pr := range rows {
		p.Printf("%7d %-9s 20   0 %7d %6d %6d S   0.0  0.1   0:01.05 %s\n",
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
	_ = e.cmdUptime(context.Background(), p) //nolint:contextcheck // pure print helper
	p.Printf("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n")
	p.Printf("%-8s pts/0    %-16s %s    0.00s  0.02s  0.00s w\n",
		p.Sh.FS.User, env.SubnetJumpIP(e.Config.IPv4, "10.42.8.2"), time.Now().UTC().Format("15:04"))
	return 0
}

func (e *Env) cmdWho(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s pts/0        %s (%s)\n",
		p.Sh.FS.User, time.Now().UTC().Format("2006-01-02 15:04"), env.SubnetJumpIP(e.Config.IPv4, "10.42.8.2"))
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf("procs -----------memory---------- ---swap-- -----io---- -system-- -------cpu-------\n")
	p.Printf(" r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st gu\n")
	p.Printf(" 1  0      0 24120800 248120 4812400    0    0     1     3   44  118  1  0 99  0  0  0\n")
	return 0
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	now := time.Now().UTC()
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.42.8.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, jumpIP, now.Format("Mon Jan _2 15:04"))
	p.Printf("ops      pts/1        %-16s %s - %s  (00:25)\n",
		jumpIP, now.Add(-4*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-3*time.Hour-35*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\nwtmp begins %s\n",
		kernelRelease, e.BootTime.Format("Mon Jan _2 15:04"), e.BootTime.Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{
			User:   usr.Name,
			Group:  usr.Group,
			UID:    usr.UID,
			GID:    usr.GID,
			Suffix: " context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023",
		}
	})
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunDf(p, fedoraMounts())
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunMount(p, fedoraMounts())
}

func cmdDnf(_ context.Context, p *shell.Proc) int {
	p.Printf("Updating and loading repositories:\n Repositories loaded.\nNothing to do.\n")
	return 0
}

func cmdRpm(_ context.Context, p *shell.Proc) int {
	p.Printf("fedora-release-server-42-30.noarch\nkernel-6.14.4-300.fc42.x86_64\n" +
		"openssh-server-9.9p1-7.fc42.x86_64\npodman-5.4.2-1.fc42.x86_64\nfirewalld-2.3.0-2.fc42.noarch\n")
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
	p.Printf("FedoraServer (default, active)\n  target: default\n  interfaces: ens3\n" +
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
		p.Printf("default via %s dev ens3 proto static metric 100\n", e.Config.Gateway)
		return 0
	}
	p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n")
	p.Printf("2: ens3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/24 scope global ens3\n",
		defaultMAC, e.Config.IPv4)
	return 0
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	p.Printf("Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n")
	p.Printf("tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:((\"sshd\",pid=912,fd=3))\n")
	p.Printf("tcp   LISTEN 0      4096   *:9090             *:*               users:((\"systemd\",pid=1,fd=48))\n")
	ls := webapp.Listeners(e.webDaemons())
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
	p.Printf("tcp   ESTAB  0      0      %s:22       10.42.8.2:50120   users:((\"sshd\",pid=1402,fd=4))\n", e.Config.IPv4)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      912/sshd\n")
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
		p.Printf("%s       0      0 %-23s %-23s LISTEN      %d/%s\n", proto, addr, foreign, l.Daemon.PID, prog)
	}
	_, pgNetstat := e.pgV6Socket()
	p.Printf("%s", pgNetstat)
	p.Printf("tcp        0      0 %-23s 10.42.8.2:50120         ESTABLISHED 1402/sshd\n", e.Config.IPv4+":22")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("ens3: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"+
		"        inet %s  netmask %s\n        ether %s  (Ethernet)\n",
		e.Config.IPv4, defaultNetmask, defaultMAC)
	return 0
}

func (e *Env) cmdSystemctl(ctx context.Context, proc *shell.Proc) int {
	return debianriscv.RunSystemctl(ctx, proc, e.Config.Hostname, e.Units)
}

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	return shell.RunPasswd(p, "passwd: all authentication tokens updated successfully.")
}

func cmdSu(_ context.Context, p *shell.Proc) int {
	p.Errorf("su: Authentication failure")
	return 1
}

func cmdSudo(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "sudo") }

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
