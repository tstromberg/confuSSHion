package astralinux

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

// Commands returns the map of native Astra Linux SE 1.7.5 commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 170)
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
	reg(cmdFindmnt, "/usr/bin/findmnt", "/bin/findmnt")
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

	// Networking & firewall.
	listeners := []solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 914},
	}
	listeners = append(listeners, e.webListeners()...)
	reg(solaris11.NewLsofCommand(listeners), "/usr/bin/lsof", "/usr/sbin/lsof", "/bin/lsof")
	reg(solaris11.NewFuserCommand(listeners), "/usr/bin/fuser", "/usr/sbin/fuser", "/bin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/bin/ping", "/usr/bin/ping6", "/bin/ping6")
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
	reg(cmdPasswd, "/usr/bin/passwd", "/bin/passwd")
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
	reg(cmdSu, "/usr/bin/su", "/bin/su")
	reg(cmdSudo, "/usr/bin/sudo", "/bin/sudo")
	reg(cmdPower, "/usr/bin/shutdown", "/usr/bin/reboot", "/usr/bin/halt", "/usr/bin/poweroff",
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
			proc.Errorf("uname: extra operand '%s'\nTry 'uname --help' for more information.", arg)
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
				proc.Errorf("uname: unrecognized option '%s'\nTry 'uname --help' for more information.", arg)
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
				proc.Errorf("uname: invalid option -- '%c'\nTry 'uname --help' for more information.", ch)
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
	if showP && !showM {
		parts = append(parts, "x86_64")
	}
	if showI && !showM && !showP {
		parts = append(parts, "x86_64")
	}
	if showO {
		parts = append(parts, "GNU/Linux")
	}
	proc.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func cmdArch(_ context.Context, p *shell.Proc) int   { p.Printf("x86_64\n"); return 0 }
func cmdHostid(_ context.Context, p *shell.Proc) int { p.Printf("160a143e\n"); return 0 }
func cmdNproc(_ context.Context, p *shell.Proc) int  { p.Printf("%d\n", cpuCores); return 0 }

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
		fmt.Sprintf("  On-line CPU(s) list:    0-%d", cpuCores-1),
		"Vendor ID:                GenuineIntel",
		fmt.Sprintf("  Model name:             %s", cpuModelName),
		"    CPU family:           6",
		"    Model:                106",
		"    Thread(s) per core:   1",
		fmt.Sprintf("    Core(s) per socket:   %d", cpuCores),
		"    Socket(s):            1",
		"    BogoMIPS:             4200.00",
	})
	return 0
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
		{"00:00.0", "Host bridge", "0600", "Intel Corporation Ice Lake-SP Host Bridge", "8086:09a2", ""},
		{"01:00.0", "Non-Volatile memory controller", "0108", "Samsung Electronics Co Ltd NVMe SSD Controller PM9A3", "144d:a80a", "nvme"},
		{"02:00.0", "VGA compatible controller", "0300", "ASPEED Technology, Inc. ASPEED Graphics Family (rev 41)", "1a03:2000", "ast"},
		{"03:00.0", "Ethernet controller", "0200", "Intel Corporation Ethernet Controller X710 for 10GbE SFP+", "8086:1572", "i40e"},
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
	p.Printf("# dmidecode 3.2\nSystem Information\n\tManufacturer: Aquarius\n\tProduct Name: Aquarius Server T50 D112CF\n")
	return 0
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
	p.Printf(" %s up %d days, %2d:%02d,  1 user,  load average: 0.10, 0.13, 0.11\n",
		now.In(mskZone).Format("15:04:05"), days, hours, mins)
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("dmesg: read kernel buffer failed: Operation not permitted")
		return 1
	}
	p.Printf("[    0.000000] %s\n", kernelBuildLine)
	p.Printf("[    0.000000] DMI: Aquarius Aquarius Server T50 D112CF/AQMB-T50-D112, BIOS AQ-T50-2.18.0 03/22/2024\n")
	p.Printf("[    0.912400] parsec: PARSEC LSM initialized (MAC=1, MIC=63, Smolensk mode)\n")
	p.Printf("[    1.451200] nvme0: pci function 0000:01:00.0\n")
	p.Printf("[    1.464100]  nvme0n1: p1 p2 p3\n")
	p.Printf("[    1.812400] i40e 0000:03:00.0 ens192: NIC Link is Up, 10 Gbps Full Duplex\n")
	return 0
}

type procRow struct {
	user, tty, stat, cmd, args string
	pid, ppid, vsz, rss        int
}

func (e *Env) procList(p *shell.Proc) []procRow {
	rows := []procRow{
		{
			pid: 1, ppid: 0, user: "root", tty: "?", stat: "Ss", vsz: 24640, rss: 14280,
			cmd: "systemd", args: "/lib/systemd/systemd --system --deserialize 24",
		},
		{
			pid: 426, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 42810, rss: 11420,
			cmd: "systemd-journald", args: "/lib/systemd/systemd-journald",
		},
		{
			pid: 742, ppid: 1, user: "root", tty: "?", stat: "Ssl", vsz: 38400, rss: 7120,
			cmd: "parsec-audit", args: "/usr/sbin/parsec-audit --foreground",
		},
		{
			pid: 768, ppid: 1, user: "root", tty: "?", stat: "Ssl", vsz: 16420, rss: 2940,
			cmd: "pcscd", args: "/usr/sbin/pcscd --foreground --auto-exit",
		},
		{pid: 842, ppid: 1, user: "_chrony", tty: "?", stat: "S", vsz: 19240, rss: 3820, cmd: "chronyd", args: "/usr/sbin/chronyd -F -1"},
		{pid: 886, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 7120, rss: 3040, cmd: "cron", args: "/usr/sbin/cron -f"},
		{
			pid: 914, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 16840, rss: 8920,
			cmd: "sshd", args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
		},
	}
	ds := e.webDaemons()
	for i := range ds {
		d := &ds[i]
		stat := "Ssl"
		switch {
		case d.Comm == "postgres" && d.PPID == 1:
			stat = "Ss"
		case d.PPID != 1:
			stat = "Sl"
		case d.Comm == "apache2":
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
		procRow{pid: p.Sh.PID, ppid: 914, user: p.Sh.FS.User, tty: "pts/0", stat: "Ss", vsz: 8640, rss: 4210, cmd: "bash", args: "-bash"},
		procRow{
			pid: p.PID, ppid: p.Sh.PID, user: p.Sh.FS.User, tty: "pts/0", stat: "R+",
			vsz: 7340, rss: 3220, cmd: path.Base(p.Path), args: strings.Join(p.Args, " "),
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
	p.Printf("top - %s up 34 days,  1 user,  load average: 0.10, 0.13, 0.11\n", time.Now().In(mskZone).Format("15:04:05"))
	p.Printf("Tasks: %3d total,   1 running, %3d sleeping,   0 stopped,   0 zombie\n", len(rows), len(rows)-1)
	p.Printf("%%Cpu(s):  0.5 us,  0.2 sy,  0.0 ni, 99.3 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n")
	p.Printf("MiB Mem :  64145.8 total,  53135.0 free,   4068.9 used,   6941.9 buff/cache\n")
	p.Printf("MiB Swap:  16384.0 total,  16384.0 free,      0.0 used.  60076.9 avail Mem\n\n")
	p.Printf("    PID USER      PR  NI    VIRT    RES    SHR S  %%CPU  %%MEM     TIME+ COMMAND\n")
	for _, pr := range rows {
		p.Printf("%7d %-9s 20   0 %7d %6d %6d S   0.0  0.1   0:01.08 %s\n",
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
		p.Sh.FS.User, env.SubnetJumpIP(e.Config.IPv4, "10.62.22.2"), time.Now().In(mskZone).Format("15:04"))
	return 0
}

func (e *Env) cmdWho(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s pts/0        %s (%s)\n",
		p.Sh.FS.User, time.Now().In(mskZone).Format("2006-01-02 15:04"), env.SubnetJumpIP(e.Config.IPv4, "10.62.22.2"))
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf("procs -----------memory---------- ---swap-- -----io---- -system-- -------cpu-------\n")
	p.Printf(" r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st gu\n")
	p.Printf(" 1  0      0 54410200 284120 6824400    0    0     1     2   41  109  0  0 99  0  0  0\n")
	return 0
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	now := time.Now().In(mskZone)
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.62.22.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, jumpIP, now.Format("Mon Jan _2 15:04"))
	p.Printf("asokolov pts/1        %-16s %s - %s  (00:31)\n",
		jumpIP, now.Add(-4*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-3*time.Hour-29*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\nwtmp begins %s\n",
		kernelRelease, e.BootTime.In(mskZone).Format("Mon Jan _2 15:04"), e.BootTime.In(mskZone).Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
}

func cmdApt(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "update" {
		p.Printf("Hit:1 https://dl.astralinux.ru/astra/frozen/1.7_x86-64/1.7.5/repository-main 1.7_x86-64 InRelease\n" +
			"Hit:2 https://dl.astralinux.ru/astra/frozen/1.7_x86-64/1.7.5/repository-update 1.7_x86-64 InRelease\n" +
			"Hit:3 https://dl.astralinux.ru/astra/frozen/1.7_x86-64/1.7.5/repository-base 1.7_x86-64 InRelease\n" +
			"Reading package lists... Done\nBuilding dependency tree\nReading state information... Done\n" +
			"All packages are up to date.\n")
		return 0
	}
	if len(p.Args) >= 2 && p.Args[1] == "list" {
		p.Printf("Listing... Done\n" +
			"aldpro-client/1.7_x86-64,now 2.2.0-astra1 amd64 [installed]\n" +
			"apache2/1.7_x86-64,now 2.4.59-1+astra1 amd64 [installed]\n" +
			"astra-digsig-control/1.7_x86-64,now 1.7.5+se16 amd64 [installed]\n" +
			"astra-safepolicy/1.7_x86-64,now 1.7.5+se16 amd64 [installed]\n" +
			"cprocsp-base/now 5.0.12900-7 amd64 [installed,local]\n" +
			"docker.io/1.7_x86-64,now 24.0.9-1+astra1 amd64 [installed]\n" +
			"openssh-server/1.7_x86-64,now 1:8.4p1-5+astra2 amd64 [installed]\n" +
			"parsec-tools/1.7_x86-64,now 1.6.4-astra1 amd64 [installed]\n" +
			"postgresql-15/1.7_x86-64,now 15.7-0+astra1 amd64 [installed]\n")
		return 0
	}
	p.Printf("Reading package lists... Done\nBuilding dependency tree\nReading state information... Done\n" +
		"0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
	return 0
}

func cmdAptCache(_ context.Context, p *shell.Proc) int {
	pkg := "astra-safepolicy"
	if len(p.Args) >= 3 && p.Args[1] == "policy" {
		pkg = p.Args[2]
	}
	p.Printf("%s:\n  Installed: 1.7.5+se16\n  Candidate: 1.7.5+se16\n  Version table:\n"+
		" *** 1.7.5+se16 500\n        500 https://dl.astralinux.ru/astra/frozen/1.7_x86-64/1.7.5/repository-update 1.7_x86-64/main amd64 Packages\n"+
		"        100 /var/lib/dpkg/status\n", pkg)
	return 0
}

func cmdDpkg(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--print-architecture") {
		p.Printf("amd64\n")
		return 0
	}
	p.Printf("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n" +
		"+++-===========================-==========================-============-==============================================\n" +
		"ii  aldpro-client               2.2.0-astra1               amd64        ALD Pro directory domain client\n" +
		"ii  apache2                     2.4.59-1+astra1            amd64        Apache HTTP Server\n" +
		"ii  astra-digsig-control        1.7.5+se16                 amd64        GOST digital signature enforcement control\n" +
		"ii  astra-safepolicy            1.7.5+se16                 amd64        Astra Linux Special Edition security policies\n" +
		"ii  chrony                      3.4-4+deb10u2+astra1       amd64        Versatile implementation of the Network Time Protocol\n" +
		"ii  cprocsp-base                5.0.12900-7                amd64        CryptoPro CSP 5.0 R2 base package\n" +
		"ii  cprocsp-rdr-rutoken         5.0.12900-7                amd64        CryptoPro CSP Aktiv Rutoken ECP reader module\n" +
		"ii  docker.io                   24.0.9-1+astra1            amd64        Linux container runtime\n" +
		"ii  libccid                     1.4.30-1                   amd64        PC/SC driver for USB CCID smart card readers\n" +
		"ii  openssh-server              1:8.4p1-5+astra2           amd64        secure shell (SSH) server\n" +
		"ii  parsec-tools                1.6.4-astra1               amd64        PARSEC mandatory access control utilities\n" +
		"ii  pcscd                       1.8.24-1                   amd64        Middleware to access a smart card using PC/SC\n" +
		"ii  postgresql-15               15.7-0+astra1              amd64        The World's Most Advanced Open Source Relational Database\n" +
		"ii  ufw                         0.36-1+astra1              all          program for managing a Netfilter firewall\n")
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
		if l.Daemon.Comm == "postgres" {
			p.Printf("tcp   LISTEN 0      %-6d %-18s %-17s users:((\"%s\",pid=%d,fd=%d))\n",
				backlog(&l.Daemon, l.Port), "[::]:"+strconv.Itoa(l.Port), "[::]:*", l.Daemon.Comm, l.Daemon.PID, 20+i)
		}
	}
	p.Printf("tcp   ESTAB  0      0      %s:22       %s:51420   users:((\"sshd\",pid=1440,fd=4))\n",
		e.Config.IPv4, env.SubnetJumpIP(e.Config.IPv4, "10.62.22.2"))
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      914/sshd\n")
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
		if l.Daemon.Comm == "postgres" {
			p.Printf("tcp6       0      0 %-23s %-23s LISTEN      %d/%s\n", ":::"+strconv.Itoa(l.Port), ":::*", l.Daemon.PID, prog)
		}
	}
	p.Printf("tcp        0      0 %-23s %-23s ESTABLISHED 1440/sshd\n",
		e.Config.IPv4+":22", env.SubnetJumpIP(e.Config.IPv4, "10.62.22.2")+":51420")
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

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	return shell.RunPasswd(p, "passwd: password updated successfully")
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
