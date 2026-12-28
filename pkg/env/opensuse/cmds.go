package opensuse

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

// Commands returns the map of native openSUSE Leap 15.6 x86_64 commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 180)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	mem := unixcmd.Memory{
		TotalKB: memTotalKB, FreeKB: 53920400, SharedKB: 28640, BuffersKB: 298120, CachedKB: 7420800,
		AvailableKB: 61639320, SwapTotalKB: 16777212, SwapFreeKB: 16777212,
	}

	portable := solaris11.PortableCommands()
	solaris11.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	portable["file"] = unixcmd.File(unixcmd.FileConfig{Release: 532})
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
	reg(solaris11.NewGNUCat("8.32"), "/usr/bin/cat", "/bin/cat")

	reg(unixcmd.Uname(h), "/usr/bin/uname", "/bin/uname")
	reg(unixcmd.Arch(h), "/usr/bin/arch", "/bin/arch")
	reg(unixcmd.Hostname(h), "/usr/bin/hostname", "/bin/hostname")
	reg(cmdHostid, "/usr/bin/hostid", "/bin/hostid")
	reg(unixcmd.Nproc(h, cpuCores), "/usr/bin/nproc", "/bin/nproc")
	reg(unixcmd.Getconf(cpuCores, mem, "2.38"), "/usr/bin/getconf", "/bin/getconf")
	reg(unixcmd.Lscpu(lscpuLines), "/usr/bin/lscpu", "/bin/lscpu")
	reg(cmdLsblk, "/usr/bin/lsblk", "/bin/lsblk")
	reg(unixcmd.Lspci(pciDevices), "/usr/bin/lspci", "/bin/lspci")
	reg(cmdLsusb, "/usr/bin/lsusb", "/bin/lsusb")
	reg(cmdFdisk, "/usr/bin/fdisk", "/usr/sbin/fdisk", "/sbin/fdisk")
	reg(cmdBlkid, "/usr/bin/blkid", "/usr/sbin/blkid", "/sbin/blkid")
	reg(cmdFindmnt, "/usr/bin/findmnt", "/bin/findmnt")
	reg(cmdSwapon, "/usr/bin/swapon", "/usr/sbin/swapon", "/sbin/swapon")
	reg(debianriscv.CmdLsmod, "/usr/bin/lsmod", "/bin/lsmod", "/usr/sbin/lsmod", "/sbin/lsmod")
	reg(debianriscv.CmdModprobe, "/usr/bin/modprobe", "/usr/sbin/modprobe", "/sbin/modprobe")
	reg(unixcmd.Dmidecode(unixcmd.DMI{Version: "3.5", Manufacturer: "FUJITSU", Product: "PRIMERGY RX2530 M6"}),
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
	reg(unixcmd.ID(e.LookupPersonaUser, ""), "/usr/bin/id", "/bin/id")
	reg(cmdDf, "/usr/bin/df", "/bin/df")
	reg(cmdMount, "/usr/bin/mount", "/bin/mount")
	reg(cmdUmount, "/usr/bin/umount", "/bin/umount")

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
	reg(debianriscv.NewPerlCmd("5.26.1"), "/usr/bin/perl", "/bin/perl")

	// Networking & firewall.
	listeners := []solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 912},
	}
	listeners = append(listeners, e.webListeners()...)
	reg(solaris11.NewLsofCommand(listeners), "/usr/bin/lsof", "/usr/sbin/lsof", "/bin/lsof")
	reg(solaris11.NewFuserCommand(listeners), "/usr/bin/fuser", "/usr/sbin/fuser", "/bin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/bin/ping", "/usr/bin/ping6", "/bin/ping6")
	reg(solaris11.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "linux"),
		"/usr/bin/traceroute", "/usr/sbin/traceroute", "/bin/traceroute", "/usr/bin/traceroute6", "/usr/sbin/traceroute6")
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
	reg(unixcmd.ShadowPasswd(unixcmd.LinuxPAM{Quality: unixcmd.PAMCracklib, Cracklib: true, CurrentPrompt: unixcmd.LegacyPAM}, false), "/usr/bin/passwd", "/bin/passwd")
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
	reg(unixcmd.Su(unixcmd.SuUtilLinux), "/usr/bin/su", "/bin/su")
	reg(cmdSudo, "/usr/bin/sudo", "/bin/sudo")
	reg(unixcmd.RootPower("%s: Operation not permitted", ""), "/usr/bin/shutdown", "/usr/bin/reboot", "/usr/bin/halt", "/usr/bin/poweroff",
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
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")
	return cmds
}

func cmdHostid(_ context.Context, p *shell.Proc) int { p.Printf("0e0a1434\n"); return 0 }

// lscpuLines is lscpu's output on this machine.
var lscpuLines = []string{
	"Architecture:                            x86_64",
	"  CPU op-mode(s):                        32-bit, 64-bit",
	"  Address sizes:                         46 bits physical, 57 bits virtual",
	"  Byte Order:                            Little Endian",
	fmt.Sprintf("CPU(s):                                  %d", cpuCores),
	fmt.Sprintf("  On-line CPU(s) list:                   0-%d", cpuCores-1),
	"Vendor ID:                               GenuineIntel",
	fmt.Sprintf("  Model name:                            %s", cpuModelName),
	"    CPU family:                          6",
	"    Model:                               106",
	"    Thread(s) per core:                  1",
	fmt.Sprintf("    Core(s) per socket:                  %d", cpuCores),
	"    Socket(s):                           1",
	"    Stepping:                            6",
	"    CPU(s) scaling MHz:                  100%",
	"    CPU max MHz:                         3400.0000",
	"    CPU min MHz:                         800.0000",
	"    BogoMIPS:                            4800.00",
	"    Flags:                               " + cpuFlags,
	"Virtualization features:",
	"  Virtualization:                        VT-x",
	"Caches (sum of all):",
	fmt.Sprintf("  L1d:                                   %d KiB (%d instances)", 48*cpuCores, cpuCores),
	fmt.Sprintf("  L1i:                                   %d KiB (%d instances)", 32*cpuCores, cpuCores),
	fmt.Sprintf("  L2:                                    %d MiB (%d instances)", 20, cpuCores),
	"  L3:                                    24 MiB (1 instance)",
	"NUMA:",
	"  NUMA node(s):                          1",
	fmt.Sprintf("  NUMA node0 CPU(s):                     0-%d", cpuCores-1),
	"Vulnerabilities:",
	"  Gather data sampling:                  Mitigation; Microcode",
	"  Itlb multihit:                         Not affected",
	"  L1tf:                                  Not affected",
	"  Mds:                                   Not affected",
	"  Meltdown:                              Not affected",
	"  Mmio stale data:                       Mitigation; Clear CPU buffers; SMT disabled",
	"  Reg file data sampling:                Not affected",
	"  Retbleed:                              Not affected",
	"  Spec rstack overflow:                  Not affected",
	"  Spec store bypass:                     Mitigation; Speculative Store Bypass disabled via prctl",
	"  Spectre v1:                            Mitigation; usercopy/swapgs barriers and __user pointer sanitization",
	"  Spectre v2:                            Mitigation; Enhanced / Automatic IBRS; IBPB conditional; RSB filling; PBRSB-eIBRS SW sequence; " +
		"BHI SW loop, KVM SW loop",
	"  Srbds:                                 Not affected",
	"  Tsx async abort:                       Not affected",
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
	mounts := openSUSEMounts()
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
			VSZKB: 24820, RSSKB: 14110, SHRKB: 9420, CPU: unixcmd.DaemonCPU(up, 24000, 3*time.Second),
			Cmd: "systemd", Args: "/usr/lib/systemd/systemd --switched-root --system",
		},
	}
	rows = append(rows, unixcmd.LinuxKernelThreads(cpuCores, false, up, "btrfs-cleaner", "btrfs-transacti")...)
	rows = append(rows,
		unixcmd.Proc{
			PID: 428, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 41200, RSSKB: 10940, SHRKB: 7640, CPU: unixcmd.DaemonCPU(up, 18430, 4*time.Second),
			Cmd: "systemd-journald", Args: "/usr/lib/systemd/systemd-journald",
		},
		unixcmd.Proc{
			PID: 462, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 28940, RSSKB: 6420, SHRKB: 4820, CPU: unixcmd.DaemonCPU(up, 67300, 900*time.Millisecond),
			Cmd: "systemd-udevd", Args: "/usr/lib/systemd/systemd-udevd",
		},
		unixcmd.Proc{
			PID: 718, PPID: 1, User: "messagebus", TTY: "?", Stat: "Ss",
			VSZKB: 9840, RSSKB: 4180, SHRKB: 3210, CPU: unixcmd.DaemonCPU(up, 51400, time.Second),
			Cmd: "dbus-daemon", Args: "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only",
		},
		unixcmd.Proc{
			PID: 744, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 15820, RSSKB: 6940, SHRKB: 5620, CPU: unixcmd.DaemonCPU(up, 83200, 700*time.Millisecond),
			Cmd: "systemd-logind", Args: "/usr/lib/systemd/systemd-logind",
		},
		unixcmd.Proc{
			PID: 780, PPID: 1, User: "root", TTY: "?", Stat: "Ssl",
			VSZKB: 314200, RSSKB: 43800, SHRKB: 12100, CPU: unixcmd.DaemonCPU(up, 43900, 2*time.Second),
			Cmd: "firewalld", Args: "/usr/bin/python3 /usr/sbin/firewalld --nofork --nopid",
		},
		unixcmd.Proc{
			PID: 844, PPID: 1, User: "chrony", TTY: "?", Stat: "S",
			VSZKB: 19240, RSSKB: 3980, SHRKB: 2580, CPU: unixcmd.DaemonCPU(up, 73800, time.Second),
			Cmd: "chronyd", Args: "/usr/sbin/chronyd",
		},
		unixcmd.Proc{
			PID: 888, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 7120, RSSKB: 3040, SHRKB: 2120, CPU: unixcmd.DaemonCPU(up, 91400, time.Second),
			Cmd: "cron", Args: "/usr/sbin/cron -n",
		},
		unixcmd.Proc{
			PID: 912, PPID: 1, User: "root", TTY: "?", Stat: "Ss",
			VSZKB: 16420, RSSKB: 8710, SHRKB: 6040, CPU: unixcmd.DaemonCPU(up, 114200, 800*time.Millisecond),
			Cmd: "sshd", Args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
		},
		unixcmd.Proc{
			PID: 946, PPID: 1, User: "root", TTY: "tty1", Stat: "Ss+",
			VSZKB: 5980, RSSKB: 1840, SHRKB: 1520, CPU: 10 * time.Millisecond,
			Cmd: "agetty", Args: "/sbin/agetty -o -p -- \\u --noclear tty1 linux",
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
	rows = append(rows, unixcmd.SessionProcs(p, 912, "sshd", 8640, 4210, 7340, 3220)...)
	return rows
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	now := time.Now().In(cetZone)
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.52.14.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, e.host().From(p), p.Sh.Login.In(now.Location()).Format("Mon Jan _2 15:04"))
	p.Printf("mweber   pts/1        %-16s %s - %s  (00:19)\n",
		jumpIP, now.Add(-5*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-4*time.Hour-41*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\nwtmp begins %s\n",
		kernelRelease, e.BootTime.In(cetZone).Format("Mon Jan _2 15:04"), e.BootTime.In(cetZone).Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

var suseRPMs = []string{
	"openSUSE-release-15.6-lp156.283.1.x86_64",
	"kernel-default-6.4.0-150600.23.25.1.x86_64",
	"openssh-server-9.6p1-150600.5.9.1.x86_64",
	"zypper-1.14.77-150600.10.6.1.x86_64",
	"snapper-0.10.7-150600.3.3.1.x86_64",
	"docker-26.1.4_ce-150000.198.1.x86_64",
	"postgresql16-server-16.4-150600.3.3.1.x86_64",
	"apache2-2.4.58-150600.5.6.1.x86_64",
	"wicked-0.6.77-150600.3.3.1.x86_64",
	"firewalld-2.0.1-150600.3.3.1.noarch",
	"bash-4.4-150400.25.22.x86_64",
	"coreutils-8.32-150400.9.6.1.x86_64",
	"perl-5.26.1-150300.17.14.1.x86_64",
	"python311-3.11.10-150600.3.12.1.x86_64",
}

func cmdZypper(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--version") {
		p.Printf("zypper 1.14.77\n")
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
	case "lr", "repos":
		p.Printf("# | Alias                   | Name                                    | Enabled | GPG Check | Refresh\n" +
			"--+-------------------------+-----------------------------------------+---------+-----------+--------\n" +
			"1 | repo-oss                | Haupt-Repository (OSS)                  | Yes     | (r ) Yes  | Yes\n" +
			"2 | repo-update             | Hauptaktualisierungs-Repository         | Yes     | (r ) Yes  | Yes\n" +
			"3 | repo-sle-update         | Update repository with updates from SLE | Yes     | (r ) Yes  | Yes\n")
		return 0
	case "in", "install", "rm", "remove", "up", "update", "dup", "dist-upgrade", "patch", "ref", "refresh":
		if p.Sh.FS.User != "root" {
			p.Errorf("Root privileges are required to run this command.")
			return 1
		}
	}
	p.Printf("Loading repository data...\nReading installed packages...\nNothing to do.\n")
	return 0
}

func cmdRpm(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--version") {
		p.Printf("RPM version 4.14.3\n")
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
			for _, pkg := range suseRPMs {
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
	for _, pkg := range suseRPMs {
		p.Printf("%s\n", pkg)
	}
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
	if p.Sh.FS.User != "root" {
		p.Errorf("Failure (org.freedesktop.DBus.Error.AccessDenied).")
		return 1
	}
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
		if l.Daemon.Comm == "postgres" {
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
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      912/sshd\n")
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
		if l.Daemon.Comm == "postgres" {
			p.Printf("tcp6       0      0 %-23s %-23s LISTEN      %d/%s\n", ":::"+strconv.Itoa(l.Port), ":::*", l.Daemon.PID, prog)
		}
	}
	sessPID := max(p.Sh.PID-2, 1198)
	p.Printf("tcp        0      0 %-23s %-23s ESTABLISHED %d/sshd\n",
		e.Config.IPv4+":22", e.host().From(p)+":51420", sessPID)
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

func cmdSudo(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "sudo") }

var pciDevices = []unixcmd.PCIDevice{
	{Slot: "00:00.0", Class: "Host bridge", ClassID: "0600", Desc: "Intel Corporation Ice Lake-SP Host Bridge", ID: "8086:09a2"},
	{
		Slot: "01:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "Samsung Electronics Co Ltd NVMe SSD Controller PM9A3", ID: "144d:a80a", Driver: "nvme",
	},
	{
		Slot: "02:00.0", Class: "VGA compatible controller", ClassID: "0300",
		Desc: "Matrox Electronics Systems Ltd. MGA G200e [Pilot] ServerEngines (SEP1) (rev 05)", ID: "102b:0522", Driver: "mgag200",
	},
	{
		Slot: "03:00.0", Class: "Ethernet controller", ClassID: "0200",
		Desc: "Intel Corporation Ethernet Controller E810-XXV for SFP", ID: "8086:1592", Driver: "ice",
	},
}

var dmesgLines = []string{
	"[    0.000000] " + kernelBuildLine,
	"[    0.000000] DMI: FUJITSU PRIMERGY RX2530 M6/D3891-A1, BIOS V5.0.0.21 R1.24.0 for D3891-A1x 03/14/2024",
	"[    0.842100] AppArmor: AppArmor initialized",
	"[    1.214320] Btrfs loaded, zoned=yes, fsverity=yes",
	"[    1.512400] nvme0: pci function 0000:01:00.0",
	"[    1.524100]  nvme0n1: p1 p2 p3",
	"[    1.908220] ice 0000:03:00.0 eth0: NIC Link is up 10 Gbps Full Duplex",
}

// host describes this machine to the shared Unix commands. SUSE's
// coreutils report the machine name for uname -p and -i, and Leap 15.6's
// default procps package is procps-ng 3.3.17.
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
		Zone:      cetZone,
		Load:      [3]float64{0.11, 0.14, 0.12},
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.52.14.2"),
		Procps:    "3.3.17",
		Coreutils: "8.32",
		Addrs:     []string{e.Config.IPv4},
	}
}
