package opensuse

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

// Commands returns the map of native openSUSE Leap 15.6 x86_64 commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 180)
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

	// openSUSE / YaST / Snapper / Btrfs / AppArmor / container / DB tools.
	reg(cmdZypper, "/usr/bin/zypper", "/bin/zypper")
	reg(cmdRpm, "/usr/bin/rpm", "/bin/rpm")
	reg(cmdYast, "/usr/sbin/yast", "/sbin/yast", "/usr/sbin/yast2", "/sbin/yast2")
	reg(cmdSnapper, "/usr/bin/snapper", "/bin/snapper")
	reg(cmdBtrfs, "/usr/sbin/btrfs", "/sbin/btrfs", "/usr/bin/btrfs")
	reg(cmdAAStatus, "/usr/sbin/aa-status", "/sbin/aa-status", "/usr/sbin/apparmor_status")
	reg(e.cmdWicked, "/usr/sbin/wicked", "/sbin/wicked")
	reg(cmdFirewallCmd, "/usr/bin/firewall-cmd", "/bin/firewall-cmd")
	reg(e.docker.Command(), "/usr/bin/docker", "/bin/docker")
	reg(cmdPodman, "/usr/bin/podman", "/bin/podman")
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.Config.Hostname+"."+e.Config.Domain, e.Config.IPv4), "/usr/bin/psql", "/bin/psql")
	reg(debianriscv.NewPython3Cmd("3.11.10"), "/usr/bin/python3", "/usr/bin/python3.11", "/bin/python3")

	// Networking & firewall.
	listeners := []solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 912},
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
	reg(debianriscv.NewJournalctlCmd("/var/log/messages"), "/usr/bin/journalctl", "/bin/journalctl")
	reg(debianriscv.NewHostnamectlCmd(debianriscv.HostIdentity{
		Hostname:     e.Config.Hostname,
		OSPrettyName: "openSUSE Leap 15.6",
		Kernel:       kernelRelease,
		Arch:         "x86-64",
		Chassis:      "server",
		Vendor:       "FUJITSU",
		Model:        "PRIMERGY RX2530 M6",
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
		HashPrefix: "$6$suse156$", ShadowGroup: "shadow", MinUID: 1000,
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
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.20.3 (linux-gnu)", CurlUA: "curl/8.6.0",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/bin/wget", "/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/bin/curl", "/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.kestra.JavaCommand(), e.kestra.Java)
	reg(e.kestra.Command(), "/opt/kestra/kestra")
	reg(e.next.NodeCommand(), e.next.Node, e.next.NodeLink)
	reg(e.mt.HttpdCommand(), e.mt.Httpd, "/usr/sbin/httpd", "/usr/sbin/httpd2")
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
func cmdHostid(_ context.Context, p *shell.Proc) int { p.Printf("0e0a1434\n"); return 0 }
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
		"    BogoMIPS:             4800.00",
	})
	return 0
}

func openSUSEDisks() []debianriscv.DiskDevice {
	return []debianriscv.DiskDevice{
		{
			Name:      "nvme0n1",
			DevPath:   "/dev/nvme0n1",
			Model:     "SAMSUNG MZQL2960HCJR-00A07",
			DiskID:    "A2B4C6D8-1506-4A2B-8C9D-001122334400",
			Type:      "disk",
			SizeHuman: "894.3G",
			FdiskSize: "894.25 GiB",
			SizeBytes: 960197124096,
			Sectors:   1875385008,
			Major:     259,
			Minor:     0,
			IsDisk:    true,
		},
		{
			Name:        "nvme0n1p1",
			DevPath:     "/dev/nvme0n1p1",
			Parent:      "nvme0n1",
			FSType:      "vfat",
			UUID:        "7A2E-1C4B",
			PartUUID:    "a2b4c6d8-1506-4a2b-8c9d-001122334401",
			PartLabel:   "EFI System Partition",
			Type:        "part",
			PartType:    "EFI System",
			Mountpoint:  "/boot/efi",
			SizeHuman:   "512M",
			FSAvail:     "504M",
			FSUsePct:    "2%",
			BlockSize:   "512",
			SizeBytes:   536870912,
			StartSector: 2048,
			EndSector:   1050623,
			Sectors:     1048576,
			Major:       259,
			Minor:       1,
		},
		{
			Name:        "nvme0n1p2",
			DevPath:     "/dev/nvme0n1p2",
			Parent:      "nvme0n1",
			FSType:      "btrfs",
			UUID:        "b4f91a2c-5e8d-41b3-90e1-7c3d2a6f8b10",
			PartUUID:    "a2b4c6d8-1506-4a2b-8c9d-001122334402",
			Type:        "part",
			PartType:    "Linux filesystem",
			Mountpoint:  "/",
			SizeHuman:   "877.8G",
			FSAvail:     "788G",
			FSUsePct:    "10%",
			BlockSize:   "4096",
			SizeBytes:   942480384000,
			StartSector: 1050624,
			EndSector:   1841830527,
			Sectors:     1840779904,
			Major:       259,
			Minor:       2,
		},
		{
			Name:        "nvme0n1p3",
			DevPath:     "/dev/nvme0n1p3",
			Parent:      "nvme0n1",
			FSType:      "swap",
			UUID:        "e2c84d19-3a6b-4f0c-8d12-9a5e1b7c3f44",
			PartUUID:    "a2b4c6d8-1506-4a2b-8c9d-001122334403",
			Type:        "part",
			PartType:    "Linux swap",
			Mountpoint:  "[SWAP]",
			SizeHuman:   "16G",
			SizeBytes:   17179869184,
			StartSector: 1841830528,
			EndSector:   1875384959,
			Sectors:     33554432,
			Major:       259,
			Minor:       3,
		},
	}
}

func openSUSEMounts() []debianriscv.MountInfo {
	return []debianriscv.MountInfo{
		{Device: "sysfs", Mountpoint: "/sys", FSType: "sysfs", Options: "rw,nosuid,nodev,noexec,relatime"},
		{Device: "proc", Mountpoint: "/proc", FSType: "proc", Options: "rw,nosuid,nodev,noexec,relatime"},
		{
			Device: "/dev/nvme0n1p2", Mountpoint: "/", FSType: "btrfs",
			Options: "rw,relatime,ssd,discard=async,space_cache=v2,subvolid=266,subvol=/@/.snapshots/1/snapshot",
			SizeKB:  920391000, UsedKB: 91248000, AvailKB: 826280000,
		},
		{
			Device: "/dev/nvme0n1p2", Mountpoint: "/.snapshots", FSType: "btrfs",
			Options: "rw,relatime,ssd,discard=async,space_cache=v2,subvolid=265,subvol=/@/.snapshots",
			SizeKB:  920391000, UsedKB: 91248000, AvailKB: 826280000,
		},
		{
			Device: "/dev/nvme0n1p2", Mountpoint: "/home", FSType: "btrfs",
			Options: "rw,relatime,ssd,discard=async,space_cache=v2,subvolid=261,subvol=/@/home",
			SizeKB:  920391000, UsedKB: 91248000, AvailKB: 826280000,
		},
		{
			Device: "/dev/nvme0n1p2", Mountpoint: "/var", FSType: "btrfs",
			Options: "rw,relatime,ssd,discard=async,space_cache=v2,subvolid=258,subvol=/@/var",
			SizeKB:  920391000, UsedKB: 91248000, AvailKB: 826280000,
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
			SizeKB:  13137056, UsedKB: 1940, AvailKB: 13135116,
		},
		{
			Device: "tmpfs", Mountpoint: "/tmp", FSType: "tmpfs",
			Options: "rw,nosuid,nodev",
			SizeKB:  32842640, UsedKB: 1024, AvailKB: 32841616,
		},
		{
			Device: "/dev/nvme0n1p1", Mountpoint: "/boot/efi", FSType: "vfat",
			Options: "rw,relatime,fmask=0022,dmask=0022,codepage=437,iocharset=iso8859-1,shortname=mixed,utf8,errors=remount-ro",
			SizeKB:  523248, UsedKB: 8192, AvailKB: 515056,
		},
	}
}

func openSUSEProcMounts() string     { return debianriscv.FormatProcMounts(openSUSEMounts()) }
func openSUSEProcPartitions() string { return debianriscv.FormatProcPartitions(openSUSEDisks()) }

func cmdLsblk(_ context.Context, p *shell.Proc) int { return debianriscv.RunLsblk(p, openSUSEDisks()) }

func cmdFdisk(_ context.Context, p *shell.Proc) int { return debianriscv.RunFdisk(p, openSUSEDisks()) }

func cmdBlkid(_ context.Context, p *shell.Proc) int { return debianriscv.RunBlkid(p, openSUSEDisks()) }

func cmdFindmnt(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunFindmnt(p, openSUSEMounts())
}
func cmdSwapon(_ context.Context, p *shell.Proc) int { return debianriscv.RunSwapon(p) }
func cmdDf(_ context.Context, p *shell.Proc) int     { return debianriscv.RunDf(p, openSUSEMounts()) }

func cmdMount(_ context.Context, p *shell.Proc) int { return debianriscv.RunMount(p, openSUSEMounts()) }

func cmdLsusb(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunLsusb(p, []string{
		"Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub",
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
		{"00:00.0", "Host bridge", "0600", "Intel Corporation Ice Lake-SP Host Bridge", "8086:09a2", ""},
		{"01:00.0", "Non-Volatile memory controller", "0108", "Samsung Electronics Co Ltd NVMe SSD Controller PM9A3", "144d:a80a", "nvme"},
		{"02:00.0", "VGA compatible controller", "0300", "ASPEED Technology, Inc. ASPEED Graphics Family (rev 51)", "1a03:2000", "ast"},
		{"03:00.0", "Ethernet controller", "0200", "Intel Corporation Ethernet Controller E810-XXV for SFP", "8086:1592", "ice"},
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
	p.Printf("# dmidecode 3.5\nSystem Information\n\tManufacturer: FUJITSU\n\tProduct Name: PRIMERGY RX2530 M6\n")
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
		p.Printf("Mem:            62Gi       4.1Gi        51Gi        28Mi       7.4Gi        58Gi\n")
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
		scale(memTotalKB), scale(4045960), scale(53920400), scale(28640), scale(7718920), scale(61639320))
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
	p.Printf(" %s  up %d days %2d:%02d,  1 user,  load average: 0.11, 0.14, 0.12\n",
		now.In(cetZone).Format("15:04:05"), days, hours, mins)
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("dmesg: read kernel buffer failed: Operation not permitted")
		return 1
	}
	p.Printf("[    0.000000] %s\n", kernelBuildLine)
	p.Printf("[    0.000000] DMI: FUJITSU PRIMERGY RX2530 M6/D3891-A1, BIOS V5.0.0.21 R1.24.0 for D3891-A1x 03/14/2024\n")
	p.Printf("[    0.842100] AppArmor: AppArmor initialized\n")
	p.Printf("[    1.214320] Btrfs loaded, zoned=yes, fsverity=yes\n")
	p.Printf("[    1.512400] nvme0: pci function 0000:01:00.0\n")
	p.Printf("[    1.524100]  nvme0n1: p1 p2 p3\n")
	p.Printf("[    1.908220] ice 0000:03:00.0 eth0: NIC Link is up 10 Gbps Full Duplex\n")
	return 0
}

type procRow struct {
	user, tty, stat, cmd, args string
	pid, ppid, vsz, rss        int
}

func (e *Env) procList(p *shell.Proc) []procRow {
	rows := []procRow{
		{
			pid: 1, ppid: 0, user: "root", tty: "?", stat: "Ss", vsz: 24820, rss: 14110,
			cmd: "systemd", args: "/usr/lib/systemd/systemd --switched-root --system",
		},
		{
			pid: 428, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 41200, rss: 10940,
			cmd: "systemd-journald", args: "/usr/lib/systemd/systemd-journald",
		},
		{
			pid: 780, ppid: 1, user: "root", tty: "?", stat: "Ssl", vsz: 314200, rss: 43800,
			cmd: "firewalld", args: "/usr/bin/python3 /usr/sbin/firewalld --nofork --nopid",
		},
		{
			pid: 844, ppid: 1, user: "chrony", tty: "?", stat: "S", vsz: 19240, rss: 3980,
			cmd: "chronyd", args: "/usr/sbin/chronyd",
		},
		{pid: 888, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 7120, rss: 3040, cmd: "cron", args: "/usr/sbin/cron -n"},
		{
			pid: 912, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 16420, rss: 8710,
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
		case d.Comm == "httpd-prefork":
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
		procRow{pid: p.Sh.PID, ppid: 912, user: p.Sh.FS.User, tty: "pts/0", stat: "Ss", vsz: 8640, rss: 4210, cmd: "bash", args: "-bash"},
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
	p.Printf("top - %s up 41 days,  1 user,  load average: 0.11, 0.14, 0.12\n", time.Now().In(cetZone).Format("15:04:05"))
	p.Printf("Tasks: %3d total,   1 running, %3d sleeping,   0 stopped,   0 zombie\n", len(rows), len(rows)-1)
	p.Printf("%%Cpu(s):  0.5 us,  0.2 sy,  0.0 ni, 99.3 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n")
	p.Printf("MiB Mem :  64145.8 total,  52656.6 free,   3951.1 used,   7538.0 buff/cache\n")
	p.Printf("MiB Swap:  16384.0 total,  16384.0 free,      0.0 used.  60194.6 avail Mem\n\n")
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
		p.Sh.FS.User, env.SubnetJumpIP(e.Config.IPv4, "10.52.14.2"), time.Now().In(cetZone).Format("15:04"))
	return 0
}

func (e *Env) cmdWho(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s pts/0        %s (%s)\n",
		p.Sh.FS.User, time.Now().In(cetZone).Format("2006-01-02 15:04"), env.SubnetJumpIP(e.Config.IPv4, "10.52.14.2"))
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf("procs -----------memory---------- ---swap-- -----io---- -system-- -------cpu-------\n")
	p.Printf(" r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st gu\n")
	p.Printf(" 1  0      0 53920400 298120 7420800    0    0     1     2   42  112  0  0 99  0  0  0\n")
	return 0
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	now := time.Now().In(cetZone)
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.52.14.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, jumpIP, now.Format("Mon Jan _2 15:04"))
	p.Printf("mweber   pts/1        %-16s %s - %s  (00:19)\n",
		jumpIP, now.Add(-5*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-4*time.Hour-41*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\nwtmp begins %s\n",
		kernelRelease, e.BootTime.In(cetZone).Format("Mon Jan _2 15:04"), e.BootTime.In(cetZone).Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
}

func cmdZypper(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && (p.Args[1] == "lr" || p.Args[1] == "repos") {
		p.Printf("# | Alias                   | Name                                    | Enabled | GPG Check | Refresh\n" +
			"--+-------------------------+-----------------------------------------+---------+-----------+--------\n" +
			"1 | repo-oss                | Haupt-Repository (OSS)                  | Yes     | (r ) Yes  | Yes\n" +
			"2 | repo-update             | Hauptaktualisierungs-Repository         | Yes     | (r ) Yes  | Yes\n" +
			"3 | repo-sle-update         | Update repository with updates from SLE | Yes     | (r ) Yes  | Yes\n")
		return 0
	}
	p.Printf("Loading repository data...\nReading installed packages...\nNothing to do.\n")
	return 0
}

func cmdRpm(_ context.Context, p *shell.Proc) int {
	p.Printf("openSUSE-release-15.6-lp156.283.1.x86_64\n" +
		"kernel-default-6.4.0-150600.23.25.1.x86_64\n" +
		"openssh-server-9.6p1-150600.5.9.1.x86_64\n" +
		"zypper-1.14.77-150600.10.6.1.x86_64\n" +
		"snapper-0.10.7-150600.3.3.1.x86_64\n" +
		"docker-26.1.4_ce-150000.198.1.x86_64\n" +
		"postgresql16-server-16.4-150600.3.3.1.x86_64\n" +
		"apache2-2.4.58-150600.5.6.1.x86_64\n" +
		"wicked-0.6.77-150600.3.3.1.x86_64\n" +
		"firewalld-2.0.1-150600.3.3.1.noarch\n")
	return 0
}

func cmdYast(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("YaST requires root privileges.")
		return 1
	}
	p.Printf("YaST2 control center (ncurses) requires an interactive terminal.\n" +
		"Available modules: lan, firewall, repositories, sw_single, snapper, security, ntp-client\n")
	return 0
}

func cmdSnapper(_ context.Context, p *shell.Proc) int {
	p.Printf(" # | Type   | Pre # | Date                     | User | Cleanup | Description           | Userdata\n" +
		"---+--------+-------+--------------------------+------+---------+-----------------------+---------\n" +
		"0  | single |       |                          | root |         | current               |\n" +
		"1* | single |       | Mon Oct 14 02:10:04 2024 | root |         | first root filesystem |\n" +
		"42 | pre    |       | Sun Nov 15 03:00:11 2026 | root | number  | zypp(zypper)          | important=yes\n" +
		"43 | post   |    42 | Sun Nov 15 03:01:48 2026 | root | number  |                       | important=yes\n")
	return 0
}

func cmdBtrfs(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "subvolume" {
		p.Printf("ID 256 gen 4120 top level 5 path @\n" +
			"ID 258 gen 4890 top level 256 path @/var\n" +
			"ID 261 gen 4882 top level 256 path @/home\n" +
			"ID 265 gen 4891 top level 256 path @/.snapshots\n" +
			"ID 266 gen 4891 top level 265 path @/.snapshots/1/snapshot\n")
		return 0
	}
	p.Printf("Label: none  uuid: b4f91a2c-5e8d-41b3-90e1-7c3d2a6f8b10\n" +
		"\tTotal devices 1 FS bytes used 87.02GiB\n" +
		"\tdevid    1 size 877.75GiB used 94.04GiB path /dev/nvme0n1p2\n")
	return 0
}

func cmdAAStatus(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("apparmor module is loaded.\nYou do not have enough privilege to read the profile set.")
		return 4
	}
	p.Printf("apparmor module is loaded.\n28 profiles are loaded.\n26 profiles are in enforce mode.\n" +
		"   /usr/sbin/chronyd\n   /usr/sbin/sshd\n   docker-default\n2 profiles are in complain mode.\n" +
		"4 processes have profiles defined.\n")
	return 0
}

func (e *Env) cmdWicked(_ context.Context, p *shell.Proc) int {
	p.Printf("lo              up\n      link:     #1, state up\n      type:     loopback\n      addr:     ipv4 127.0.0.1/8 [static]\n")
	p.Printf("eth0            up\n      link:     #2, state up, mtu 1500\n      type:     ethernet, hwaddr %s\n"+
		"      config:   compat:suse:/etc/sysconfig/network/ifcfg-eth0\n      addr:     ipv4 %s/24 [static]\n      route:    ipv4 default via %s\n",
		defaultMAC, e.Config.IPv4, e.Config.Gateway)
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
	p.Printf("public (active)\n  target: default\n  interfaces: eth0\n  services: dhcpv6-client ssh\n  ports: \n")
	return 0
}

func cmdPodman(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "ps" {
		p.Printf("CONTAINER ID  IMAGE  COMMAND  CREATED  STATUS  PORTS  NAMES\n")
		return 0
	}
	p.Printf("podman version 4.9.5\n")
	return 0
}

func cmdTimedatectl(_ context.Context, p *shell.Proc) int {
	utc := time.Now().UTC()
	cet := utc.In(cetZone)
	p.Printf("               Local time: %s\n", cet.Format("Mon 2006-01-02 15:04:05 CET"))
	p.Printf("           Universal time: %s\n", utc.Format("Mon 2006-01-02 15:04:05 UTC"))
	p.Printf("                 RTC time: %s\n", utc.Format("Mon 2006-01-02 15:04:05"))
	p.Printf("                Time zone: Europe/Berlin (CET, +0100)\n")
	p.Printf("System clock synchronized: yes\n")
	p.Printf("              NTP service: active\n")
	p.Printf("          RTC in local TZ: no\n")
	return 0
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && strings.HasPrefix(p.Args[1], "r") {
		p.Printf("default via %s dev eth0 proto static\n", e.Config.Gateway)
		return 0
	}
	p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n")
	p.Printf("2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/24 scope global eth0\n",
		defaultMAC, e.Config.IPv4)
	return 0
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	p.Printf("Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n")
	p.Printf("tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:((\"sshd\",pid=912,fd=3))\n")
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
		e.Config.IPv4, env.SubnetJumpIP(e.Config.IPv4, "10.52.14.2"))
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
		if l.Daemon.Comm == "postgres" {
			p.Printf("tcp6       0      0 %-23s %-23s LISTEN      %d/%s\n", ":::"+strconv.Itoa(l.Port), ":::*", l.Daemon.PID, prog)
		}
	}
	p.Printf("tcp        0      0 %-23s %-23s ESTABLISHED 1440/sshd\n",
		e.Config.IPv4+":22", env.SubnetJumpIP(e.Config.IPv4, "10.52.14.2")+":51420")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"+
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
