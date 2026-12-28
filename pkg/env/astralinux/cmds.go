package astralinux

import (
	"context"
	"fmt"
	"maps"
	"path"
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

// Commands returns the map of native Astra Linux SE 1.7.5 commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 170)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	mem := unixcmd.Memory{
		TotalKB: memTotalKB, FreeKB: 54410200, SharedKB: 22528, BuffersKB: 284120, CachedKB: 6824400,
		AvailableKB: 61518720, SwapTotalKB: 16777212, SwapFreeKB: 16777212,
	}

	portable := solaris11.PortableCommands()
	solaris11.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	portable["file"] = unixcmd.File(unixcmd.FileConfig{Release: 535})
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/gawk", "/usr/bin/nawk")
	}
	reg(debianriscv.CmdGNUWhich, "/usr/bin/which", "/bin/which")

	reg(shell.Bash, "/usr/bin/bash", "/bin/bash")
	reg(shell.DashSh, "/usr/bin/sh", "/bin/sh", "/usr/bin/dash", "/bin/dash")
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
	reg(unixcmd.Dmidecode(unixcmd.DMI{Version: "3.2", Manufacturer: "Aquarius", Product: "Aquarius Server T50 D112CF"}),
		"/usr/bin/dmidecode", "/usr/sbin/dmidecode", "/sbin/dmidecode")
	reg(debianriscv.CmdSysctl, "/usr/bin/sysctl", "/usr/sbin/sysctl", "/sbin/sysctl")
	reg(cmdFree, "/usr/bin/free", "/bin/free")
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
	reg(unixcmd.ID(e.LookupPersonaUser, ""), "/usr/bin/id", "/bin/id")
	reg(cmdDf, "/usr/bin/df", "/bin/df")
	reg(cmdMount, "/usr/bin/mount", "/bin/mount")
	reg(cmdUmount, "/usr/bin/umount", "/bin/umount")

	// Astra Linux / PARSEC / CryptoPro / Debian / container / DB tools.
	reg(cmdApt, "/usr/bin/apt", "/bin/apt", "/usr/bin/apt-get", "/bin/apt-get")
	reg(cmdAptCache, "/usr/bin/apt-cache", "/bin/apt-cache")
	reg(cmdDpkg, "/usr/bin/dpkg", "/bin/dpkg")
	reg(cmdPdpID, "/usr/bin/pdp-id", "/bin/pdp-id")
	reg(cmdPdpLs, "/usr/bin/pdp-ls", "/bin/pdp-ls")
	reg(cmdAstraModeswitch, "/usr/sbin/astra-modeswitch", "/sbin/astra-modeswitch", "/usr/bin/astra-modeswitch")
	reg(cmdAstraMicControl, "/usr/sbin/astra-mic-control", "/sbin/astra-mic-control", "/usr/bin/astra-mic-control")
	reg(cmdAstraMacControl, "/usr/sbin/astra-mac-control", "/sbin/astra-mac-control", "/usr/bin/astra-mac-control")
	reg(cmdAstraDigsigControl, "/usr/sbin/astra-digsig-control", "/sbin/astra-digsig-control", "/usr/bin/astra-digsig-control")
	reg(cmdCsptest, "/opt/cprocsp/bin/amd64/csptest", "/usr/bin/csptest", "/bin/csptest")
	reg(cmdUfw, "/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw")
	reg(e.docker.Command(), "/usr/bin/docker", "/bin/docker")
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.Config.Hostname+"."+e.Config.Domain, e.Config.IPv4),
		"/usr/bin/psql", "/bin/psql", "/usr/share/postgresql-common/pg_wrapper", e.pg.Bin+"/psql")
	reg(e.pg.LsclustersCommand(), "/usr/bin/pg_lsclusters", "/bin/pg_lsclusters")
	reg(debianriscv.NewPython3Cmd("3.9.2"), "/usr/bin/python3", "/usr/bin/python3.9", "/bin/python3")
	reg(debianriscv.NewPerlCmd("5.28.1"), "/usr/bin/perl", "/bin/perl")

	// Networking & firewall.
	listeners := []solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 914},
	}
	listeners = append(listeners, e.webListeners()...)
	reg(solaris11.NewLsofCommand(listeners), "/usr/bin/lsof", "/usr/sbin/lsof", "/bin/lsof")
	reg(solaris11.NewFuserCommand(listeners), "/usr/bin/fuser", "/usr/sbin/fuser", "/bin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/bin/ping", "/usr/bin/ping6", "/bin/ping6")
	reg(solaris11.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "linux"),
		"/usr/bin/traceroute", "/usr/sbin/traceroute", "/bin/traceroute", "/usr/bin/traceroute6")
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
	reg(debianriscv.NewJournalctlCmd("/var/log/syslog"), "/usr/bin/journalctl", "/bin/journalctl")
	reg(debianriscv.NewHostnamectlCmd(debianriscv.HostIdentity{
		Hostname:     e.Config.Hostname,
		OSPrettyName: "Astra Linux 1.7.5 (Smolensk)",
		Kernel:       kernelRelease,
		Arch:         "x86-64",
		Chassis:      "server",
		Vendor:       "Aquarius",
		Model:        "Aquarius Server T50 D112CF",
	}), "/usr/bin/hostnamectl", "/bin/hostnamectl")
	reg(cmdTimedatectl, "/usr/bin/timedatectl", "/bin/timedatectl")
	reg(debianriscv.CmdLoginctl, "/usr/bin/loginctl", "/bin/loginctl")
	reg(solaris11.NewSshdCommand(e.Info().SSHBanner), "/usr/sbin/sshd", "/sbin/sshd", "/usr/bin/sshd")
	reg(solaris11.CmdCronStub, "/usr/sbin/cron", "/sbin/cron", "/usr/sbin/crond", "/sbin/crond")
	reg(debianriscv.CmdInitStub, "/usr/sbin/init", "/sbin/init")
	reg(debianriscv.CmdSystemdDetectVirt, "/usr/bin/systemd-detect-virt", "/bin/systemd-detect-virt")
	reg(debianriscv.CmdChattr, "/usr/bin/chattr", "/bin/chattr")
	reg(debianriscv.CmdLsattr, "/usr/bin/lsattr", "/bin/lsattr")
	reg(unixcmd.ShadowPasswd(unixcmd.LinuxPAM{CurrentPrompt: unixcmd.LegacyPAM}, false), "/usr/bin/passwd", "/bin/passwd")
	reg(debianriscv.CmdChpasswd, "/usr/bin/chpasswd", "/usr/sbin/chpasswd", "/sbin/chpasswd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/bash",
		HashPrefix: "$6$astra175$", ShadowGroup: "shadow", MinUID: 1000,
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
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.20.1 (linux-gnu)", CurlUA: "curl/7.64.0",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/bin/wget", "/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/bin/curl", "/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.kestra.JavaCommand(), e.kestra.Java)
	reg(e.kestra.Command(), "/opt/kestra/kestra")
	reg(e.next.NodeCommand(), e.next.Node, e.next.NodeLink)
	reg(e.mt.HttpdCommand(), e.mt.Httpd, "/usr/sbin/httpd")
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")
	return cmds
}

func cmdHostid(_ context.Context, p *shell.Proc) int { p.Printf("160a143e\n"); return 0 }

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
	"    BogoMIPS:             4200.00",
}

func astraDisks() []debianriscv.DiskDevice {
	return []debianriscv.DiskDevice{
		{
			Name: "nvme0n1", DevPath: "/dev/nvme0n1", Model: "SAMSUNG MZQL2960HCJR-00A07",
			DiskID: "E2F3A4B5-1705-4C6D-8E9F-223344556600", Type: "disk",
			SizeHuman: "465.8G", FdiskSize: "465.76 GiB", SizeBytes: 500107862016, Sectors: 976773168,
			Major: 259, Minor: 0, IsDisk: true,
		},
		{
			Name: "nvme0n1p1", DevPath: "/dev/nvme0n1p1", Parent: "nvme0n1", FSType: "vfat",
			UUID: "6B4F-2A91", PartUUID: "e2f3a4b5-1705-4c6d-8e9f-223344556601", PartLabel: "EFI System Partition",
			Type: "part", PartType: "EFI System", Mountpoint: "/boot/efi", SizeHuman: "512M", FSAvail: "504M",
			FSUsePct: "2%", BlockSize: "512", SizeBytes: 536870912, StartSector: 2048, EndSector: 1050623, Sectors: 1048576,
			Major: 259, Minor: 1,
		},
		{
			Name: "nvme0n1p2", DevPath: "/dev/nvme0n1p2", Parent: "nvme0n1", FSType: "ext4",
			UUID: "2e8c4a10-6f3b-4d72-9a15-3b7d1e9f2c40", PartUUID: "e2f3a4b5-1705-4c6d-8e9f-223344556602",
			Type: "part", PartType: "Linux filesystem", Mountpoint: "/boot", SizeHuman: "1G", FSAvail: "712M",
			FSUsePct: "24%", BlockSize: "4096", SizeBytes: 1073741824, StartSector: 1050624, EndSector: 3147775, Sectors: 2097152,
			Major: 259, Minor: 2,
		},
		{
			Name: "nvme0n1p3", DevPath: "/dev/nvme0n1p3", Parent: "nvme0n1", FSType: "LVM2_member",
			UUID: "pR2sT3-uV4w-X5yZ-6aB7-cD8e-9F0g-hI1jK2", PartUUID: "e2f3a4b5-1705-4c6d-8e9f-223344556603",
			Type: "part", PartType: "Linux LVM", SizeHuman: "464.3G", SizeBytes: 498497290240,
			StartSector: 3147776, EndSector: 976773119, Sectors: 973625344, Major: 259, Minor: 3,
		},
		{
			Name: "astra--vg-root", DevPath: "/dev/mapper/astra--vg-root", Parent: "nvme0n1p3", FSType: "ext4",
			UUID: "5a1d9c34-8e2b-4f61-b038-7c4e2a9d5f12", Type: "lvm", Mountpoint: "/",
			SizeHuman: "440G", FdiskSize: "440 GiB", FSAvail: "390G", FSUsePct: "11%", BlockSize: "4096",
			SizeBytes: 472446402560, Sectors: 922746880, Major: 253, Minor: 0, IsDisk: true,
		},
		{
			Name: "astra--vg-swap_1", DevPath: "/dev/mapper/astra--vg-swap_1", Parent: "nvme0n1p3", FSType: "swap",
			UUID: "8f3b2e76-4c1a-4d95-a621-9e5c3b8a1d04", Type: "lvm", Mountpoint: "[SWAP]",
			SizeHuman: "16G", FdiskSize: "16 GiB", SizeBytes: 17179869184, Sectors: 33554432,
			Major: 253, Minor: 1, IsDisk: true,
		},
	}
}

func astraMounts() []debianriscv.MountInfo {
	return []debianriscv.MountInfo{
		{Device: "sysfs", Mountpoint: "/sys", FSType: "sysfs", Options: "rw,nosuid,nodev,noexec,relatime"},
		{Device: "proc", Mountpoint: "/proc", FSType: "proc", Options: "rw,nosuid,nodev,noexec,relatime"},
		{
			Device: "/dev/mapper/astra--vg-root", Mountpoint: "/", FSType: "ext4",
			Options: "rw,relatime,errors=remount-ro",
			SizeKB:  461373440, UsedKB: 48234496, AvailKB: 390140928,
		},
		{
			Device: "devtmpfs", Mountpoint: "/dev", FSType: "devtmpfs",
			Options: "rw,nosuid,size=32820000k,nr_inodes=8205000,mode=755",
			SizeKB:  32820000, UsedKB: 0, AvailKB: 32820000,
		},
		{Device: "devpts", Mountpoint: "/dev/pts", FSType: "devpts", Options: "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000"},
		{
			Device: "tmpfs", Mountpoint: "/run", FSType: "tmpfs",
			Options: "rw,nosuid,nodev,size=13137056k,nr_inodes=819200,mode=755",
			SizeKB:  13137056, UsedKB: 1720, AvailKB: 13135336,
		},
		{
			Device: "tmpfs", Mountpoint: "/tmp", FSType: "tmpfs",
			Options: "rw,nosuid,nodev",
			SizeKB:  32842640, UsedKB: 1024, AvailKB: 32841616,
		},
		{
			Device: "/dev/nvme0n1p2", Mountpoint: "/boot", FSType: "ext4",
			Options: "rw,relatime",
			SizeKB:  996780, UsedKB: 241920, AvailKB: 702440,
		},
		{
			Device: "/dev/nvme0n1p1", Mountpoint: "/boot/efi", FSType: "vfat",
			Options: "rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=ascii,shortname=mixed,utf8,errors=remount-ro",
			SizeKB:  523248, UsedKB: 8192, AvailKB: 515056,
		},
	}
}

func astraProcMounts() string     { return debianriscv.FormatProcMounts(astraMounts()) }
func astraProcPartitions() string { return debianriscv.FormatProcPartitions(astraDisks()) }

func cmdLsblk(_ context.Context, p *shell.Proc) int { return debianriscv.RunLsblk(p, astraDisks()) }
func cmdFdisk(_ context.Context, p *shell.Proc) int { return debianriscv.RunFdisk(p, astraDisks()) }
func cmdBlkid(_ context.Context, p *shell.Proc) int { return debianriscv.RunBlkid(p, astraDisks()) }
func cmdFindmnt(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunFindmnt(p, astraMounts())
}
func cmdSwapon(_ context.Context, p *shell.Proc) int { return debianriscv.RunSwapon(p) }
func cmdDf(_ context.Context, p *shell.Proc) int     { return debianriscv.RunDf(p, astraMounts()) }
func cmdMount(_ context.Context, p *shell.Proc) int  { return debianriscv.RunMount(p, astraMounts()) }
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
	mounts := astraMounts()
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
	p.Printf("  PV             VG       Fmt  Attr PSize    PFree\n")
	p.Printf("  /dev/nvme0n1p3 astra-vg lvm2 a--  <464.26g <8.26g\n")
	return 0
}

func cmdVgs(_ context.Context, p *shell.Proc) int {
	if !checkLVMRoot(p) {
		return 5
	}
	p.Printf("  VG       #PV #LV #SN Attr   VSize    VFree\n")
	p.Printf("  astra-vg   1   2   0 wz--n- <464.26g <8.26g\n")
	return 0
}

func cmdLvs(_ context.Context, p *shell.Proc) int {
	if !checkLVMRoot(p) {
		return 5
	}
	p.Printf("  LV     VG       Attr       LSize   Pool Origin Data%%  Meta%%  Move Log Cpy%%Sync Convert\n")
	p.Printf("  root   astra-vg -wi-ao---- 440.00g\n")
	p.Printf("  swap_1 astra-vg -wi-ao----  16.00g\n")
	return 0
}

func cmdLsusb(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunLsusb(p, []string{
		"Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub",
		"Bus 001 Device 004: ID 0a89:0030 Aktiv Co. Rutoken ECP",
	})
}

func cmdFree(_ context.Context, p *shell.Proc) int {
	var human, bytes, mega, giga bool
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-h", "--human":
			human = true
		case "-b", "--bytes":
			bytes = true
		case "-m", "--mega", "--mebi":
			mega = true
		case "-g", "--giga", "--gibi":
			giga = true
		default:
		}
	}
	p.Printf("               total        used        free      shared  buff/cache   available\n")
	if human {
		p.Printf("Mem:            62Gi       4.0Gi        51Gi        22Mi       6.8Gi        58Gi\n")
		p.Printf("Swap:           16Gi          0B        16Gi\n")
		return 0
	}
	scale := func(kb int) int {
		switch {
		case bytes:
			return kb * 1024
		case giga:
			return kb / (1024 * 1024)
		case mega:
			return kb / 1024
		default:
			return kb
		}
	}
	p.Printf("Mem:     %11d %11d %11d %11d %11d %11d\n",
		scale(memTotalKB), scale(4166560), scale(54410200), scale(22528), scale(7108520), scale(61518720))
	p.Printf("Swap:    %11d %11d %11d\n", scale(16777212), 0, scale(16777212))
	return 0
}

func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	up := max(time.Since(e.BootTime), time.Minute)
	rows := []unixcmd.Proc{
		{
			PID: 1, PPID: 0, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 24640, RSSKB: 14280, SHRKB: 9510, CPU: unixcmd.DaemonCPU(up, 24000, 3*time.Second),
			Cmd: "systemd", Args: "/lib/systemd/systemd --system --deserialize 24",
		},
	}
	rows = append(rows, unixcmd.LinuxKernelThreads(cpuCores, false, up, "jbd2/dm-0-8", "jbd2/nvme0n1p2-")...)
	rows = append(rows,
		unixcmd.Proc{
			PID: 426, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 42810, RSSKB: 11420, SHRKB: 7920, CPU: unixcmd.DaemonCPU(up, 19000, 4*time.Second),
			Cmd: "systemd-journald", Args: "/lib/systemd/systemd-journald",
		},
		unixcmd.Proc{
			PID: 742, PPID: 1, User: "root", TTY: "?", Stat: "Ssl",
			VSZKB: 38400, RSSKB: 7120, SHRKB: 3420, CPU: unixcmd.DaemonCPU(up, 26000, 2*time.Second),
			Cmd: "parsec-audit", Args: "/usr/sbin/parsec-audit --foreground",
		},
		unixcmd.Proc{
			PID: 768, PPID: 1, User: "root", TTY: "?", Stat: "Ssl",
			VSZKB: 16420, RSSKB: 2940, SHRKB: 1860, CPU: unixcmd.DaemonCPU(up, 84000, time.Second),
			Cmd: "pcscd", Args: "/usr/sbin/pcscd --foreground --auto-exit",
		},
		unixcmd.Proc{
			PID: 842, PPID: 1, User: "_chrony", TTY: "?", Stat: "S",
			VSZKB: 19240, RSSKB: 3820, SHRKB: 2540, CPU: unixcmd.DaemonCPU(up, 72000, time.Second),
			Cmd: "chronyd", Args: "/usr/sbin/chronyd -F -1",
		},
		unixcmd.Proc{
			PID: 886, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 7120, RSSKB: 3040, SHRKB: 2120, CPU: unixcmd.DaemonCPU(up, 95000, time.Second),
			Cmd: "cron", Args: "/usr/sbin/cron -f",
		},
		unixcmd.Proc{
			PID: 914, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 16840, RSSKB: 8920, SHRKB: 6180, CPU: unixcmd.DaemonCPU(up, 110000, 800*time.Millisecond),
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
	rows = append(rows, unixcmd.SessionProcs(p, 914, "sshd", 8640, 4210, 7340, 3220)...)
	return rows
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	now := time.Now().In(mskZone)
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.62.22.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, e.host().From(p), p.Sh.Login.In(now.Location()).Format("Mon Jan _2 15:04"))
	p.Printf("asokolov pts/1        %-16s %s - %s  (00:31)\n",
		jumpIP, now.Add(-4*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-3*time.Hour-29*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\nwtmp begins %s\n",
		kernelRelease, e.BootTime.In(mskZone).Format("Mon Jan _2 15:04"), e.BootTime.In(mskZone).Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

type astraPkg struct {
	name, version, arch, desc string
	local                     bool
}

var astraPackages = []astraPkg{
	{"aldpro-client", "2.2.0-astra1", "amd64", "ALD Pro directory domain client", false},
	{"apache2", "2.4.59-1+astra1", "amd64", "Apache HTTP Server", false},
	{"astra-digsig-control", "1.7.5+se16", "amd64", "GOST digital signature enforcement control", false},
	{"astra-safepolicy", "1.7.5+se16", "amd64", "Astra Linux Special Edition security policies", false},
	{"chrony", "3.4-4+deb10u2+astra1", "amd64", "Versatile implementation of the Network Time Protocol", false},
	{"cprocsp-base", "5.0.12900-7", "amd64", "CryptoPro CSP 5.0 R2 base package", true},
	{"cprocsp-rdr-rutoken", "5.0.12900-7", "amd64", "CryptoPro CSP Aktiv Rutoken ECP reader module", true},
	{"docker.io", "24.0.9-1+astra1", "amd64", "Linux container runtime", false},
	{"libccid", "1.4.30-1", "amd64", "PC/SC driver for USB CCID smart card readers", false},
	{"openssh-server", "1:8.4p1-5+astra2", "amd64", "secure shell (SSH) server", false},
	{"parsec-tools", "1.6.4-astra1", "amd64", "PARSEC mandatory access control utilities", false},
	{"pcscd", "1.8.24-1", "amd64", "Middleware to access a smart card using PC/SC", false},
	{"postgresql-15", "15.7-0+astra1", "amd64", "The World's Most Advanced Open Source Relational Database", false},
	{"redis-server", "5:5.0.3-4+deb10u3+astra1", "amd64", "Persistent key-value database with network interface", false},
	{"ufw", "0.36-1+astra1", "all", "program for managing a Netfilter firewall", false},
}

func lookupAstraPkg(name string) (astraPkg, bool) {
	for _, pkg := range astraPackages {
		if pkg.name == name {
			return pkg, true
		}
	}
	return astraPkg{}, false
}

func cmdApt(_ context.Context, p *shell.Proc) int {
	sub := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			sub = a
			break
		}
	}
	if sub == "list" {
		p.Printf("Listing... Done\n")
		for _, pkg := range astraPackages {
			if pkg.local {
				p.Printf("%s/now %s %s [installed,local]\n", pkg.name, pkg.version, pkg.arch)
			} else {
				p.Printf("%s/1.7_x86-64,now %s %s [installed]\n", pkg.name, pkg.version, pkg.arch)
			}
		}
		return 0
	}
	if sub == "show" {
		if len(p.Args) < 3 {
			p.Errorf("E: No packages found")
			return 100
		}
		if pkg, ok := lookupAstraPkg(p.Args[2]); ok {
			p.Printf("Package: %s\nVersion: %s\nArchitecture: %s\nStatus: install ok installed\nDescription: %s\n",
				pkg.name, pkg.version, pkg.arch, pkg.desc)
			return 0
		}
		p.Errorf("N: Unable to locate package %s", p.Args[2])
		return 100
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\nE: Unable to lock directory /var/lib/apt/lists/")
		return 100
	}
	if sub == "update" {
		p.Printf("Hit:1 https://dl.astralinux.ru/astra/frozen/1.7_x86-64/1.7.5/repository-main 1.7_x86-64 InRelease\n" +
			"Hit:2 https://dl.astralinux.ru/astra/frozen/1.7_x86-64/1.7.5/repository-update 1.7_x86-64 InRelease\n" +
			"Hit:3 https://dl.astralinux.ru/astra/frozen/1.7_x86-64/1.7.5/repository-base 1.7_x86-64 InRelease\n" +
			"Reading package lists... Done\nBuilding dependency tree\nReading state information... Done\n" +
			"All packages are up to date.\n")
		return 0
	}
	p.Printf("Reading package lists... Done\nBuilding dependency tree\nReading state information... Done\n" +
		"0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
	return 0
}

func cmdAptCache(_ context.Context, p *shell.Proc) int {
	name := "astra-safepolicy"
	if len(p.Args) >= 3 && (p.Args[1] == "policy" || p.Args[1] == "show") {
		name = p.Args[2]
	}
	pkg, ok := lookupAstraPkg(name)
	if !ok {
		if len(p.Args) >= 2 && p.Args[1] == "show" {
			p.Errorf("N: Unable to locate package %s\nE: No packages found", name)
			return 100
		}
		p.Printf("N: Unable to locate package %s\n", name)
		return 0
	}
	if len(p.Args) >= 2 && p.Args[1] == "show" {
		p.Printf("Package: %s\nVersion: %s\nArchitecture: %s\nDescription: %s\n", pkg.name, pkg.version, pkg.arch, pkg.desc)
		return 0
	}
	p.Printf("%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n"+
		" *** %s 500\n        500 https://dl.astralinux.ru/astra/frozen/1.7_x86-64/1.7.5/repository-update 1.7_x86-64/main amd64 Packages\n"+
		"        100 /var/lib/dpkg/status\n", pkg.name, pkg.version, pkg.version, pkg.version)
	return 0
}

func cmdDpkg(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--print-architecture") {
		p.Printf("amd64\n")
		return 0
	}
	if len(p.Args) >= 3 && (p.Args[1] == "-s" || p.Args[1] == "--status") {
		if pkg, ok := lookupAstraPkg(p.Args[2]); ok {
			p.Printf("Package: %s\nStatus: install ok installed\nArchitecture: %s\nVersion: %s\nDescription: %s\n",
				pkg.name, pkg.arch, pkg.version, pkg.desc)
			return 0
		}
		p.Errorf("dpkg-query: package '%s' is not installed and no information is available", p.Args[2])
		return 1
	}
	p.Printf("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n" +
		"+++-===========================-==========================-============-==============================================\n")
	for _, pkg := range astraPackages {
		p.Printf("ii  %-27s %-26s %-12s %s\n", pkg.name, pkg.version, pkg.arch, pkg.desc)
	}
	return 0
}

func cmdPdpID(_ context.Context, p *shell.Proc) int {
	target := p.Sh.FS.User
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			target = arg
			break
		}
	}
	if target == "root" {
		p.Printf("Уровень_0:Несекретно, целостность: 63, категории: 0x0, флаги: 0x0\n")
		return 0
	}
	p.Printf("Уровень_0:Несекретно, целостность: 0, категории: 0x0, флаги: 0x0\n")
	return 0
}

func cmdPdpLs(_ context.Context, p *shell.Proc) int {
	target := p.Abs(".")
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			target = p.Abs(arg)
			break
		}
	}
	names, err := p.Sh.FS.ReadDir(target)
	if err != nil {
		p.Errorf("pdp-ls: cannot access '%s': No such file or directory", target)
		return 2
	}
	for _, name := range names {
		st, lErr := p.Sh.FS.Lstat(path.Join(target, name))
		if lErr != nil {
			continue
		}
		p.Printf("%s %-8s %-8s 0:0:0:0 %s\n", st.Mode.String(), st.Owner, st.Group, name)
	}
	return 0
}

func cmdAstraModeswitch(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 {
		switch p.Args[1] {
		case "get":
			p.Printf("2\n")
			return 0
		case "list":
			p.Printf("0: Базовый («Орёл»)\n1: Усиленный («Воронеж»)\n2: Максимальный («Смоленск»)\n")
			return 0
		case "set":
			if p.Sh.FS.User != "root" {
				p.Errorf("astra-modeswitch: must be run as root")
				return 1
			}
			return 0
		default:
		}
	}
	p.Printf("Текущий уровень защищённости: 2 (Максимальный «Смоленск»)\n")
	return 0
}

func cmdAstraMicControl(_ context.Context, p *shell.Proc) int {
	p.Printf("ACTIVE\n")
	return 0
}

func cmdAstraMacControl(_ context.Context, p *shell.Proc) int {
	p.Printf("ACTIVE\n")
	return 0
}

func cmdAstraDigsigControl(_ context.Context, p *shell.Proc) int {
	p.Printf("ACTIVE\n")
	return 0
}

func cmdCsptest(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-enum_cont") {
		p.Printf("CSP (Type:80) v5.0.10008 KC1 Release Ver:5.0.12900 OS:Linux CPU:AMD64 FastCode:READY:AVX.\n" +
			"AcquireContext: OK. HCRYPTPROV: 41209616\n" +
			"\\\\.\\Aktiv Co. Rutoken ECP 00 00\\ksc-msk-m9-2026\n" +
			"OK.\nTotal: SYS: 0.010 sec USR: 0.020 sec UTC: 0.040 sec\n[ErrorCode: 0x00000000]\n")
		return 0
	}
	p.Printf("CSP (Type:80) v5.0.10008 KC1 Release Ver:5.0.12900 OS:Linux CPU:AMD64 FastCode:READY:AVX.\n" +
		"CryptoPro CSP 5.0 R2 (GOST R 34.10-2012 / 34.11-2012) — Rutoken ECP active.\n" +
		"[ErrorCode: 0x00000000]\n")
	return 0
}

func cmdUfw(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" && !slices.Contains(p.Args[1:], "--version") {
		p.Errorf("ERROR: You need to be root to run this script")
		return 1
	}
	p.Printf("Status: active\n\nTo                         Action      From\n--                         ------      ----\n" +
		"22/tcp                     ALLOW       10.62.22.0/24\n" +
		"80/tcp                     ALLOW       Anywhere\n" +
		"443/tcp                    ALLOW       Anywhere\n")
	return 0
}

func cmdTimedatectl(_ context.Context, p *shell.Proc) int {
	utc := time.Now().UTC()
	msk := utc.In(mskZone)
	p.Printf("               Local time: %s\n", msk.Format("Mon 2006-01-02 15:04:05 MSK"))
	p.Printf("           Universal time: %s\n", utc.Format("Mon 2006-01-02 15:04:05 UTC"))
	p.Printf("                 RTC time: %s\n", utc.Format("Mon 2006-01-02 15:04:05"))
	p.Printf("                Time zone: Europe/Moscow (MSK, +0300)\n")
	p.Printf("System clock synchronized: yes\n")
	p.Printf("              NTP service: active\n")
	p.Printf("          RTC in local TZ: no\n")
	return 0
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && strings.HasPrefix(p.Args[1], "r") {
		p.Printf("default via %s dev ens192 proto static\n", e.Config.Gateway)
		return 0
	}
	p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n")
	p.Printf("2: ens192: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/24 scope global ens192\n",
		defaultMAC, e.Config.IPv4)
	return 0
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	p.Printf("Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n")
	p.Printf("tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:((\"sshd\",pid=914,fd=3))\n")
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
		if splitStack(&l.Daemon) {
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
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      914/sshd\n")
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
		if splitStack(&l.Daemon) {
			p.Printf("tcp6       0      0 %-23s %-23s LISTEN      %d/%s\n", ":::"+strconv.Itoa(l.Port), ":::*", l.Daemon.PID, prog)
		}
	}
	sessPID := max(p.Sh.PID-2, 1198)
	p.Printf("tcp        0      0 %-23s %-23s ESTABLISHED %d/sshd\n",
		e.Config.IPv4+":22", e.host().From(p)+":51420", sessPID)
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("ens192: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"+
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
		Desc: "Samsung Electronics Co Ltd NVMe SSD Controller PM9A3", ID: "144d:a80a", Driver: "nvme",
	},
	{
		Slot: "02:00.0", Class: "VGA compatible controller", ClassID: "0300",
		Desc: "ASPEED Technology, Inc. ASPEED Graphics Family (rev 41)", ID: "1a03:2000", Driver: "ast",
	},
	{
		Slot: "03:00.0", Class: "Ethernet controller", ClassID: "0200",
		Desc: "Intel Corporation Ethernet Controller X710 for 10GbE SFP+", ID: "8086:1572", Driver: "i40e",
	},
}

var dmesgLines = []string{
	"[    0.000000] " + kernelBuildLine,
	"[    0.000000] DMI: Aquarius Aquarius Server T50 D112CF/AQMB-T50-D112, BIOS AQ-T50-2.18.0 03/22/2024",
	"[    0.912400] parsec: PARSEC LSM initialized (MAC=1, MIC=63, Smolensk mode)",
	"[    1.451200] nvme0: pci function 0000:01:00.0",
	"[    1.464100]  nvme0n1: p1 p2 p3",
	"[    1.812400] i40e 0000:03:00.0 ens192: NIC Link is Up, 10 Gbps Full Duplex",
}

// host describes this machine to the shared Unix commands. Astra Linux SE
// 1.7 is built on Debian 10, whose coreutils leave uname -p and -i unknown
// and whose procps-ng is 3.3.15.
func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:    unixcmd.Linux,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		Kernel: unixcmd.Kernel{
			Name: "Linux", Release: kernelRelease, Version: kernelVersion, Machine: "x86_64", OS: "GNU/Linux",
		},
		Boot:      e.BootTime,
		Zone:      mskZone,
		Load:      [3]float64{0.10, 0.13, 0.11},
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.62.22.2"),
		Procps:    "3.3.15",
		Coreutils: "8.30",
		Addrs:     []string{e.Config.IPv4},
	}
}
