package ubuntuamd64

import (
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Commands returns the map of native Ubuntu 24.04 x86_64 + GPU commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 160)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	mem := unixcmd.Memory{
		TotalKB: memTotalKB, FreeKB: 54218400, SharedKB: 24576, BuffersKB: 412880, CachedKB: 7421920,
		AvailableKB: 61482100, SwapTotalKB: 8388604, SwapFreeKB: 8388604,
	}

	portable := solaris11.PortableCommands()
	solaris11.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	portable["file"] = unixcmd.File(unixcmd.FileConfig{Release: 545})
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/mawk", "/usr/bin/gawk", "/usr/bin/nawk")
	}
	reg(debianriscv.CmdWhich, "/usr/bin/which", "/bin/which", "/usr/bin/which.debianutils")

	reg(shell.Bash, "/usr/bin/bash", "/bin/bash")
	reg(shell.DashSh, "/usr/bin/dash", "/bin/dash", "/usr/bin/sh", "/bin/sh")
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
	reg(unixcmd.Nproc(h, cpuCores), "/usr/bin/nproc")
	reg(cmdLscpu, "/usr/bin/lscpu")
	reg(cmdLsblk, "/usr/bin/lsblk", "/bin/lsblk")
	reg(unixcmd.Lspci(pciDevices), "/usr/bin/lspci", "/bin/lspci")
	reg(cmdLsusb, "/usr/bin/lsusb", "/bin/lsusb")
	reg(cmdFdisk, "/usr/sbin/fdisk", "/sbin/fdisk")
	reg(cmdBlkid, "/usr/sbin/blkid", "/sbin/blkid")
	reg(cmdFindmnt, "/usr/bin/findmnt", "/bin/findmnt")
	reg(cmdSwapon, "/usr/sbin/swapon", "/sbin/swapon")
	reg(debianriscv.CmdLsmod, "/usr/sbin/lsmod", "/sbin/lsmod", "/usr/bin/lsmod", "/bin/lsmod")
	reg(debianriscv.CmdModprobe, "/usr/sbin/modprobe", "/sbin/modprobe")
	reg(unixcmd.Dmidecode(unixcmd.DMI{
		Version: "3.5", Manufacturer: "Supermicro", Product: "SYS-740GP-TNRT",
		Extra: []string{"Version: 0123456789", "Serial Number: S481920X2409112"},
	}), "/usr/sbin/dmidecode", "/sbin/dmidecode")
	reg(debianriscv.CmdSysctl, "/usr/sbin/sysctl", "/sbin/sysctl")
	reg(unixcmd.Free(h, mem), "/usr/bin/free")
	reg(unixcmd.Vmstat(h, mem), "/usr/bin/vmstat")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime")
	reg(unixcmd.Dmesg(dmesgLines), "/usr/bin/dmesg", "/bin/dmesg")
	reg(unixcmd.PS(h, mem, e.procList), "/usr/bin/ps", "/bin/ps")
	reg(unixcmd.Top(h, mem, e.procList), "/usr/bin/top")
	reg(unixcmd.Vi(unixcmd.ViVim), "/usr/bin/vi", "/usr/bin/vim", "/usr/bin/view")
	reg(solaris11.NewPgrepCommand(e.procList), "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall", "/usr/bin/pidof",
		"/bin/pgrep", "/bin/pkill", "/bin/killall", "/bin/pidof", "/usr/sbin/pidof", "/sbin/pidof")
	reg(unixcmd.W(h), "/usr/bin/w", "/usr/bin/w.procps")
	reg(unixcmd.Who(h), "/usr/bin/who")
	reg(e.cmdLast, "/usr/bin/last")
	reg(solaris11.CmdLastlog, "/usr/bin/lastlog")
	reg(unixcmd.ID(e.LookupPersonaUser, ""), "/usr/bin/id")
	reg(cmdDf, "/usr/bin/df", "/bin/df")
	reg(cmdMount, "/usr/bin/mount", "/bin/mount")

	// GPU & ML stack.
	reg(solaris11.NewNvidiaSMICommand(solaris11.GPUConfig{
		Name:          "NVIDIA GeForce RTX 4090",
		PCIID:         "00000000:01:00.0",
		DriverVersion: "550.144.03",
		CUDAVersion:   "12.4",
		MemoryMiB:     24576,
		PowerCapW:     450,
	}), "/usr/bin/nvidia-smi", "/bin/nvidia-smi")
	reg(cmdNvcc, "/usr/local/cuda/bin/nvcc", "/usr/bin/nvcc")
	reg(e.docker.Command(), "/usr/bin/docker", "/bin/docker")
	reg(debianriscv.NewPython3Cmd("3.12.3"), "/usr/bin/python3", "/bin/python3")
	reg(debianriscv.NewPerlCmd("5.38.2"), "/usr/bin/perl", "/bin/perl")

	// Networking & firewall.
	ubuntuListeners := append([]solaris11.PortListener{
		{Command: "systemd-r", User: "systemd-resolve", Proto: "TCP", Addr: "127.0.0.53:53", Port: 53, PID: 618},
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 812},
		{Command: "docker-pr", User: "root", Proto: "TCP", Addr: "127.0.0.1:8000", Port: 8000, PID: 1014},
	}, debianriscv.PortListeners(e.webSockets(nil))...)
	reg(solaris11.NewLsofCommand(ubuntuListeners), "/usr/bin/lsof", "/usr/sbin/lsof")
	reg(solaris11.NewFuserCommand(ubuntuListeners), "/usr/bin/fuser", "/bin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/bin/ping", "/usr/bin/ping6", "/bin/ping6")
	reg(solaris11.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "linux"),
		"/usr/bin/traceroute", "/usr/sbin/traceroute", "/bin/traceroute", "/usr/bin/traceroute6")
	reg(e.cmdIP, "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip")
	reg(e.cmdSS, "/usr/bin/ss", "/usr/sbin/ss", "/bin/ss")
	reg(e.cmdNetstat, "/usr/bin/netstat", "/bin/netstat")
	reg(e.cmdIfconfig, "/usr/sbin/ifconfig", "/sbin/ifconfig")
	reg(debianriscv.CmdIptables, "/usr/sbin/iptables", "/sbin/iptables", "/usr/sbin/ip6tables", "/sbin/ip6tables")
	reg(debianriscv.CmdIptablesSave, "/usr/sbin/iptables-save", "/sbin/iptables-save", "/usr/sbin/ip6tables-save", "/sbin/ip6tables-save")
	reg(debianriscv.CmdIptablesRestore,
		"/usr/sbin/iptables-restore", "/sbin/iptables-restore",
		"/usr/sbin/ip6tables-restore", "/sbin/ip6tables-restore")
	reg(debianriscv.CmdNft, "/usr/sbin/nft", "/sbin/nft")
	reg(debianriscv.CmdUfw, "/usr/sbin/ufw", "/sbin/ufw")

	// Administration.
	reg(e.cmdSystemctl, "/usr/bin/systemctl", "/bin/systemctl")
	reg(debianriscv.NewJournalctlCmd("/var/log/syslog"), "/usr/bin/journalctl", "/bin/journalctl")
	reg(debianriscv.NewHostnamectlCmd(debianriscv.HostIdentity{
		Hostname:     e.Config.Hostname,
		OSPrettyName: "Ubuntu 24.04.5 LTS",
		Kernel:       kernelRelease,
		Arch:         "x86-64",
		Chassis:      "server",
		Vendor:       "Supermicro",
		Model:        "SYS-740GP-TNRT",
	}), "/usr/bin/hostnamectl", "/bin/hostnamectl")
	reg(debianriscv.CmdTimedatectl, "/usr/bin/timedatectl", "/bin/timedatectl")
	reg(debianriscv.CmdLoginctl, "/usr/bin/loginctl", "/bin/loginctl")
	reg(solaris11.NewSshdCommand(e.Info().SSHBanner), "/usr/sbin/sshd", "/sbin/sshd")
	reg(solaris11.CmdCronStub, "/usr/sbin/cron", "/sbin/cron")
	reg(debianriscv.CmdInitStub, "/usr/sbin/init", "/sbin/init")
	reg(debianriscv.CmdSystemdDetectVirt, "/usr/bin/systemd-detect-virt", "/bin/systemd-detect-virt")
	reg(debianriscv.CmdChattr, "/usr/bin/chattr", "/bin/chattr")
	reg(debianriscv.CmdChroot, "/usr/sbin/chroot", "/sbin/chroot")
	reg(debianriscv.CmdLsattr, "/usr/bin/lsattr", "/bin/lsattr")
	reg(cmdDpkg, "/usr/bin/dpkg")
	reg(cmdApt, "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/apt-cache")
	reg(unixcmd.ShadowPasswd(unixcmd.LinuxPAM{}, false), "/usr/bin/passwd")
	reg(debianriscv.CmdChpasswd, "/usr/sbin/chpasswd", "/sbin/chpasswd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/bash",
		HashPrefix: "$y$j9T$", ShadowGroup: "shadow", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/useradd", "/sbin/useradd", "/usr/sbin/adduser", "/sbin/adduser")
	reg(shell.NewUsermodCmd(uadm), "/usr/sbin/usermod", "/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/userdel", "/sbin/userdel", "/usr/sbin/deluser", "/sbin/deluser")
	reg(shell.NewGroupaddCmd(uadm),
		"/usr/sbin/groupadd", "/sbin/groupadd", "/usr/sbin/addgroup", "/sbin/addgroup",
		"/usr/sbin/groupdel", "/sbin/groupdel", "/usr/sbin/delgroup", "/sbin/delgroup")
	reg(shell.NewGpasswdCmd(uadm), "/usr/bin/gpasswd", "/bin/gpasswd")
	reg(unixcmd.Su("su: Authentication failure"), "/usr/bin/su", "/bin/su")
	reg(cmdSudo, "/usr/bin/sudo")
	reg(unixcmd.RootPower("%s: Operation not permitted", ""),
		"/usr/sbin/shutdown", "/sbin/shutdown", "/usr/sbin/reboot", "/sbin/reboot",
		"/usr/sbin/halt", "/sbin/halt", "/usr/sbin/poweroff", "/sbin/poweroff")

	// Transfers.
	xferCfg := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.21.4", CurlUA: "curl/8.5.0",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.FQDN(), e.Config.IPv4},
	}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.kestra.JavaCommand(), e.kestra.Java)
	reg(e.kestra.Command(), "/opt/kestra/kestra")
	reg(e.next.NodeCommand(), e.next.Node)
	reg(e.mt.HttpdCommand(), e.mt.Httpd)
	e.pgCommands(reg)
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc", "/usr/bin/nc.openbsd")
	return cmds
}

func cmdLscpu(_ context.Context, p *shell.Proc) int {
	if p.Terminal() {
		p.Printf("Architecture:             x86_64\n")
		p.Printf("  CPU op-mode(s):         32-bit, 64-bit\n")
		p.Printf("  Byte Order:             Little Endian\n")
		p.Printf("CPU(s):                   %d\n", cpuCores)
		p.Printf("  On-line CPU(s) list:    0-%d\n", cpuCores-1)
		p.Printf("Vendor ID:                GenuineIntel\n")
		p.Printf("  Model name:             %s\n", cpuModelName)
		p.Printf("    CPU family:           6\n")
		p.Printf("    Model:                106\n")
		p.Printf("    Thread(s) per core:   1\n")
		p.Printf("    Core(s) per socket:   %d\n", cpuCores)
		p.Printf("    Socket(s):            1\n")
		p.Printf("    CPU max MHz:          3400.0000\n")
		p.Printf("    CPU min MHz:          800.0000\n")
		return 0
	}
	p.Printf("Architecture:                         x86_64\n")
	p.Printf("CPU op-mode(s):                       32-bit, 64-bit\n")
	p.Printf("Byte Order:                           Little Endian\n")
	p.Printf("CPU(s):                               %d\n", cpuCores)
	p.Printf("On-line CPU(s) list:                  0-%d\n", cpuCores-1)
	p.Printf("Vendor ID:                            GenuineIntel\n")
	p.Printf("Model name:                           %s\n", cpuModelName)
	p.Printf("CPU family:                           6\n")
	p.Printf("Model:                                106\n")
	p.Printf("Thread(s) per core:                   1\n")
	p.Printf("Core(s) per socket:                   %d\n", cpuCores)
	p.Printf("Socket(s):                            1\n")
	p.Printf("CPU max MHz:                          3400.0000\n")
	p.Printf("CPU min MHz:                          800.0000\n")
	return 0
}

func ubuntuDisks() []debianriscv.DiskDevice {
	return []debianriscv.DiskDevice{
		{
			Name:      "nvme0n1",
			DevPath:   "/dev/nvme0n1",
			Model:     "SAMSUNG MZVL21T0HCLR-00B00",
			DiskID:    "D4E5F6A7-1234-4B5C-8D9E-010203040500",
			Type:      "disk",
			SizeHuman: "953.9G",
			FdiskSize: "953.87 GiB",
			SizeBytes: 1024209543168,
			Sectors:   2000409264,
			Major:     259,
			Minor:     0,
			IsDisk:    true,
		},
		{
			Name:        "nvme0n1p1",
			DevPath:     "/dev/nvme0n1p1",
			Parent:      "nvme0n1",
			FSType:      "vfat",
			UUID:        "A1B2-C3D4",
			PartUUID:    "d4e5f6a7-1234-4b5c-8d9e-010203040501",
			PartLabel:   "EFI System Partition",
			Type:        "part",
			PartType:    "EFI System",
			Mountpoint:  "/boot/efi",
			SizeHuman:   "512M",
			FSAvail:     "505M",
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
			FSType:      "ext4",
			UUID:        "a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
			PartUUID:    "d4e5f6a7-1234-4b5c-8d9e-010203040502",
			Type:        "part",
			PartType:    "Linux filesystem",
			Mountpoint:  "/",
			SizeHuman:   "953.4G",
			FSAvail:     "757G",
			FSUsePct:    "16%",
			BlockSize:   "4096",
			SizeBytes:   1023671271424,
			StartSector: 1050624,
			EndSector:   2000408575,
			Sectors:     1999357952,
			Major:       259,
			Minor:       2,
		},
		{
			Name:      "nvme1n1",
			DevPath:   "/dev/nvme1n1",
			Model:     "SAMSUNG MZVL22T0HBLB-00B00",
			DiskID:    "E7F8A9B0-5678-4C6D-9E0F-020304050600",
			Type:      "disk",
			SizeHuman: "1.8T",
			FdiskSize: "1.82 TiB",
			SizeBytes: 2000398934016,
			Sectors:   3907029168,
			Major:     259,
			Minor:     3,
			IsDisk:    true,
		},
		{
			Name:        "nvme1n1p1",
			DevPath:     "/dev/nvme1n1p1",
			Parent:      "nvme1n1",
			FSType:      "ext4",
			UUID:        "88d1e420-1c7a-4b92-9f11-4c22e81b9a03",
			PartUUID:    "e7f8a9b0-5678-4c6d-9e0f-020304050601",
			Type:        "part",
			PartType:    "Linux filesystem",
			Mountpoint:  "/srv/models",
			SizeHuman:   "1.8T",
			FSAvail:     "1.3T",
			FSUsePct:    "24%",
			BlockSize:   "4096",
			SizeBytes:   2000397795328,
			StartSector: 2048,
			EndSector:   3907028991,
			Sectors:     3907026944,
			Major:       259,
			Minor:       4,
		},
	}
}

func ubuntuMounts() []debianriscv.MountInfo {
	return []debianriscv.MountInfo{
		{Device: "sysfs", Mountpoint: "/sys", FSType: "sysfs", Options: "rw,nosuid,nodev,noexec,relatime"},
		{Device: "proc", Mountpoint: "/proc", FSType: "proc", Options: "rw,nosuid,nodev,noexec,relatime"},
		{
			Device: "/dev/nvme0n1p2", Mountpoint: "/", FSType: "ext4",
			Options: "rw,relatime,errors=remount-ro",
			SizeKB:  982874112, UsedKB: 140509184, AvailKB: 793772032,
		},
		{
			Device: "devtmpfs", Mountpoint: "/dev", FSType: "devtmpfs",
			Options: "rw,nosuid,size=32882688k,nr_inodes=8220672,mode=755",
			SizeKB:  32882688, UsedKB: 0, AvailKB: 32882688,
		},
		{Device: "devpts", Mountpoint: "/dev/pts", FSType: "devpts", Options: "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000"},
		{
			Device: "tmpfs", Mountpoint: "/dev/shm", FSType: "tmpfs",
			Options: "rw,nosuid,nodev",
			SizeKB:  32906240, UsedKB: 0, AvailKB: 32906240,
		},
		{
			Device: "tmpfs", Mountpoint: "/run", FSType: "tmpfs",
			Options: "rw,nosuid,nodev,noexec,relatime,size=6581248k,mode=755",
			SizeKB:  6581248, UsedKB: 2152, AvailKB: 6579096,
		},
		{
			Device: "/dev/nvme1n1p1", Mountpoint: "/srv/models", FSType: "ext4",
			Options: "rw,noatime",
			SizeKB:  1921802240, UsedKB: 432013312, AvailKB: 1391460352,
		},
		{
			Device: "/dev/nvme0n1p1", Mountpoint: "/boot/efi", FSType: "vfat",
			Options: "rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro",
			SizeKB:  523248, UsedKB: 6348, AvailKB: 516900,
		},
	}
}

func ubuntuProcMounts() string     { return debianriscv.FormatProcMounts(ubuntuMounts()) }
func ubuntuProcPartitions() string { return debianriscv.FormatProcPartitions(ubuntuDisks()) }

func cmdLsblk(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunLsblk(p, ubuntuDisks())
}

func cmdFdisk(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunFdisk(p, ubuntuDisks())
}

func cmdBlkid(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunBlkid(p, ubuntuDisks())
}

func cmdFindmnt(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunFindmnt(p, ubuntuMounts())
}

func cmdSwapon(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunSwapon(p)
}

func cmdLsusb(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunLsusb(p, []string{
		"Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub",
		"Bus 001 Device 002: ID 046b:ff10 American Megatrends, Inc. Virtual Keyboard and Mouse",
		"Bus 002 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub",
	})
}

func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	now := time.Now()
	sessTTY := "?"
	sessStat := "Ss"
	psStat := "R"
	shellArgs := "bash"
	sshdSessArgs := fmt.Sprintf("sshd: %s@notty", p.Sh.FS.User)
	if p.Sh.TTY != nil {
		sessTTY = "pts/0"
		psStat = "R+"
		shellArgs = "-bash"
		sshdSessArgs = fmt.Sprintf("sshd: %s@pts/0", p.Sh.FS.User)
	}
	rows := []unixcmd.Proc{
		{
			PID: 1, PPID: 0, User: "root", TTY: "?", Stat: "Ss", VSZKB: 22410, RSSKB: 12180,
			CPU: 14 * time.Second, Cmd: "systemd", Args: "/sbin/init",
		},
		{
			PID: 412, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 49120, RSSKB: 15240,
			CPU: 8 * time.Second, Cmd: "systemd-journald", Args: "/usr/lib/systemd/systemd-journald",
		},
		{
			PID: 618, PPID: 1, User: "systemd-resolve", TTY: "?", Stat: "Ss", VSZKB: 19840, RSSKB: 8420,
			CPU: 3 * time.Second, Cmd: "systemd-resolved", Args: "/usr/lib/systemd/systemd-resolved",
		},
		{
			PID: 788, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 14820, RSSKB: 4120,
			CPU: 1 * time.Second, Cmd: "nvidia-persistenced",
			Args: "/usr/bin/nvidia-persistenced --user nvidia-persistenced",
		},
		{
			PID: 801, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 6812, RSSKB: 2940,
			CPU: 2 * time.Second, Cmd: "cron", Args: "/usr/sbin/cron -f -P",
		},
		{
			PID: 812, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 15640, RSSKB: 8120,
			CPU: 4 * time.Second, Cmd: "sshd", Args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
		},
		{
			PID: 1014, PPID: 944, User: "root", TTY: "?", Stat: "Sl", VSZKB: 1236480, RSSKB: 6420,
			CPU: 6 * time.Second, Cmd: "docker-proxy",
			Args: "/usr/bin/docker-proxy -proto tcp -host-ip 127.0.0.1 -host-port 8000 -container-ip 172.17.0.2 -container-port 8000",
		},
	}
	rows = append(rows, e.webProcRows(p.Sh.FS)...)
	slices.SortStableFunc(rows, func(a, b unixcmd.Proc) int { return a.PID - b.PID })
	sessPID := max(p.Sh.PID-1, 1140)
	sshdParent := 812
	sshdStat := "Ss"
	if p.Sh.FS.User != "" && p.Sh.FS.User != "root" && sessPID-1 > 812 {
		privPID := sessPID - 1
		rows = append(rows, unixcmd.Proc{
			PID: privPID, PPID: 812, User: "root", TTY: "?", Stat: "Ss", VSZKB: 17840, RSSKB: 9840,
			Start: p.Sh.Login, Cmd: "sshd", Args: fmt.Sprintf("sshd: %s [priv]", p.Sh.FS.User),
		})
		sshdParent = privPID
		sshdStat = "S"
	}
	rows = append(rows, []unixcmd.Proc{
		{
			PID: sessPID, PPID: sshdParent, User: p.Sh.FS.User, TTY: "?", Stat: sshdStat, VSZKB: 17420, RSSKB: 9640,
			Start: p.Sh.Login, Cmd: "sshd", Args: sshdSessArgs,
		},
	}...)
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, unixcmd.Proc{
			PID: vp.PID, PPID: vp.PPID, User: vp.User, TTY: "?", Stat: "Ssl",
			VSZKB: 65536, RSSKB: 24576, Start: now, Cmd: vp.Cmd, Args: vp.Args,
		})
	}
	rows = append(rows,
		unixcmd.Proc{
			PID: p.Sh.PID, PPID: sessPID, User: p.Sh.FS.User, TTY: sessTTY, Stat: sessStat,
			VSZKB: 8420, RSSKB: 4120, Start: p.Sh.Login, Cmd: "bash", Args: shellArgs,
		},
		unixcmd.Proc{
			PID: p.PID, PPID: p.Sh.PID, User: p.Sh.FS.User, TTY: sessTTY, Stat: psStat,
			VSZKB: 7210, RSSKB: 3180, Start: now, Cmd: path.Base(p.Path), Args: strings.Join(p.Args, " "),
		},
	)
	return rows
}

// webProcRows returns the web daemons' ps rows in PID order.
func (e *Env) webProcRows(fsys *vfs.FS) []unixcmd.Proc {
	daemons := webapp.SelectDaemons(e.webDaemons(), fsys)
	slices.SortFunc(daemons, func(a, b webapp.Daemon) int { return a.PID - b.PID })
	rows := make([]unixcmd.Proc, len(daemons))
	for i := range daemons {
		d := &daemons[i]
		rows[i] = unixcmd.Proc{
			PID: d.PID, PPID: d.PPID, User: d.User, TTY: "?", Stat: debianriscv.DaemonStat(*d), VSZKB: d.VSZKB, RSSKB: d.RSSKB,
			CPU: d.CPU,
			Cmd: d.Comm, Args: d.Args,
		}
	}
	return rows
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunDf(p, ubuntuMounts())
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunMount(p, ubuntuMounts())
}

func cmdNvcc(_ context.Context, p *shell.Proc) int {
	p.Printf("nvcc: NVIDIA (R) Cuda compiler driver\nCopyright (c) 2005-2024 NVIDIA Corporation\nCuda compilation tools, release 12.4, V12.4.131\n")
	return 0
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	user := p.Sh.FS.User
	if user == "" {
		user = "root"
	}
	now := time.Now().UTC()
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.32.4.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, jumpIP, now.Format("Mon Jan _2 15:04"))
	p.Printf("mlops    pts/1        %-16s %s - %s  (00:42)\n",
		jumpIP, now.Add(-5*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-4*time.Hour-18*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\nwtmp begins %s\n",
		kernelRelease, e.BootTime.Format("Mon Jan _2 15:04"), e.BootTime.Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "r") {
			p.Printf("default via %s dev eno1 proto static\n10.32.4.0/24 dev eno1 proto kernel scope link src %s\n", e.Config.Gateway, e.Config.IPv4)
			return 0
		}
	}
	p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n")
	p.Printf("2: eno1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/24 scope global eno1\n    inet6 %s scope link\n",
		defaultMAC, e.Config.IPv4, defaultIPv6)
	return 0
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	var wantTCP, wantUDP, listenOnly, showAll bool
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		if strings.ContainsRune(arg, 't') {
			wantTCP = true
		}
		if strings.ContainsRune(arg, 'u') {
			wantUDP = true
		}
		if strings.ContainsRune(arg, 'l') {
			listenOnly = true
		}
		if strings.ContainsRune(arg, 'a') {
			showAll = true
		}
	}
	if !wantTCP && !wantUDP {
		wantTCP, wantUDP = true, true
	}
	p.Printf("Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n")
	if wantUDP && (listenOnly || showAll) {
		p.Printf("udp   UNCONN 0      0      127.0.0.53%%lo:53    0.0.0.0:*         users:((\"systemd-resolve\",pid=618,fd=14))\n")
		p.Printf("udp   UNCONN 0      0      127.0.0.54:53       0.0.0.0:*         users:((\"systemd-resolve\",pid=618,fd=16))\n")
	}
	if wantTCP {
		if listenOnly || showAll {
			p.Printf("tcp   LISTEN 0      4096   127.0.0.53%%lo:53    0.0.0.0:*         users:((\"systemd-resolve\",pid=618,fd=15))\n")
			p.Printf("tcp   LISTEN 0      4096   127.0.0.54:53       0.0.0.0:*         users:((\"systemd-resolve\",pid=618,fd=17))\n")
			p.Printf("tcp   LISTEN 0      128    0.0.0.0:22          0.0.0.0:*         users:((\"sshd\",pid=812,fd=3))\n")
			p.Printf("tcp   LISTEN 0      4096   127.0.0.1:8000      0.0.0.0:*         users:((\"docker-proxy\",pid=1014,fd=4))\n")
			socks := e.webSockets(p.Sh.FS)
			for i := range socks {
				p.Printf("%s", socks[i].SSLine())
			}
			p.Printf("tcp   LISTEN 0      128    [::]:22             [::]:*            users:((\"sshd\",pid=812,fd=4))\n")
		}
		if !listenOnly || showAll {
			p.Printf("tcp   ESTAB  0      0      %-19s 10.32.4.2:54102   users:((\"sshd\",pid=1140,fd=4))\n", e.Config.IPv4+":22")
		}
	}
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	var wantTCP, wantUDP, listenOnly, showAll, showRoutes bool
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		if strings.ContainsRune(arg, 't') {
			wantTCP = true
		}
		if strings.ContainsRune(arg, 'u') {
			wantUDP = true
		}
		if strings.ContainsRune(arg, 'l') {
			listenOnly = true
		}
		if strings.ContainsRune(arg, 'a') {
			showAll = true
		}
		if strings.ContainsRune(arg, 'r') {
			showRoutes = true
		}
	}
	if showRoutes {
		p.Printf("Kernel IP routing table\n")
		p.Printf("Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n")
		p.Printf("0.0.0.0         %-15s 0.0.0.0         UG        0 0          0 eno1\n", e.Config.Gateway)
		p.Printf("10.32.4.0       0.0.0.0         255.255.255.0   U         0 0          0 eno1\n")
		return 0
	}
	if !wantTCP && !wantUDP {
		wantTCP, wantUDP = true, true
	}
	header := "Active Internet connections (w/o servers)"
	switch {
	case showAll:
		header = "Active Internet connections (servers and established)"
	case listenOnly:
		header = "Active Internet connections (only servers)"
	default:
	}
	p.Printf("%s\n", header)
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	if wantTCP {
		if listenOnly || showAll {
			p.Printf("tcp        0      0 127.0.0.53:53           0.0.0.0:*               LISTEN      618/systemd-resolve\n")
			p.Printf("tcp        0      0 127.0.0.54:53           0.0.0.0:*               LISTEN      618/systemd-resolve\n")
			p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      812/sshd: /usr/sbin\n")
			p.Printf("tcp        0      0 127.0.0.1:8000          0.0.0.0:*               LISTEN      1014/docker-proxy\n")
			socks := e.webSockets(p.Sh.FS)
			for i := range socks {
				p.Printf("%s", socks[i].NetstatLine())
			}
		}
		if !listenOnly || showAll {
			p.Printf("tcp        0      0 %-23s 10.32.4.2:54102         ESTABLISHED 1140/sshd\n", e.Config.IPv4+":22")
		}
		if listenOnly || showAll {
			p.Printf("tcp6       0      0 :::22                   :::*                    LISTEN      812/sshd: /usr/sbin\n")
		}
	}
	if wantUDP && (listenOnly || showAll) {
		p.Printf("udp        0      0 127.0.0.53:53           0.0.0.0:*                           618/systemd-resolve\n")
		p.Printf("udp        0      0 127.0.0.54:53           0.0.0.0:*                           618/systemd-resolve\n")
	}
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("eno1: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet %s  netmask %s\n        ether %s  (Ethernet)\n",
		e.Config.IPv4, defaultNetmask, defaultMAC)
	return 0
}

func (e *Env) cmdSystemctl(ctx context.Context, proc *shell.Proc) int {
	return debianriscv.RunSystemctl(ctx, proc, e.Config.Hostname, e.Units)
}

func cmdDpkg(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--print-architecture") {
		p.Printf("amd64\n")
		return 0
	}
	p.Printf("ii  base-files                     13ubuntu10.2                   amd64        Debian base system miscellaneous files\n")
	p.Printf("ii  nvidia-driver-550              550.144.03-0ubuntu0.24.04.1    amd64        NVIDIA driver metapackage\n")
	p.Printf("ii  docker-ce                      5:27.3.1-1~ubuntu.24.04~noble  amd64        Docker: the open-source application container engine\n")
	return 0
}

func cmdApt(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)")
		return 100
	}
	p.Printf("Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\n" +
		"Hit:2 http://security.ubuntu.com/ubuntu noble-security InRelease\nAll packages are up to date.\n")
	return 0
}

func cmdSudo(ctx context.Context, p *shell.Proc) int {
	return solaris11.RunSudo(ctx, p, "sudo")
}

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
		Load:      [3]float64{0.14, 0.18, 0.12},
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.32.4.2"),
		Procps:    "4.0.4",
		Coreutils: "9.4",
		Addrs:     []string{e.Config.IPv4},
	}
}

var pciDevices = []unixcmd.PCIDevice{
	{
		Slot: "00:00.0", Class: "Host bridge", ClassID: "0600",
		Desc: "Intel Corporation 10nm Ice Lake-SP Host Bridge (rev 06)", ID: "8086:09a2", Driver: "skx_edac",
	},
	{
		Slot: "01:00.0", Class: "VGA compatible controller", ClassID: "0300",
		Desc: "NVIDIA Corporation AD102 [GeForce RTX 4090] (rev a1)", ID: "10de:2684", Driver: "nvidia",
	},
	{
		Slot: "02:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "Samsung Electronics Co Ltd NVMe SSD Controller PM9A1/PM9A3/980PRO", ID: "144d:a80a", Driver: "nvme",
	},
	{
		Slot: "03:00.0", Class: "Ethernet controller", ClassID: "0200",
		Desc: "Intel Corporation Ethernet Controller I225-V (rev 03)", ID: "8086:15f3", Driver: "igc",
	},
	{
		Slot: "04:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "Samsung Electronics Co Ltd NVMe SSD Controller PM9A1/PM9A3/980PRO", ID: "144d:a80a", Driver: "nvme",
	},
}

var dmesgLines = []string{
	"[    0.000000] " + kernelBuildLine,
	"[    0.000000] DMI: Supermicro SYS-740GP-TNRT/X12DPG-QT6, BIOS 2.1 08/14/2024",
	"[    1.241008] nvme0: pci function 0000:02:00.0",
	"[    1.258412] nvme1: pci function 0000:04:00.0",
	"[    1.312044]  nvme0n1: p1 p2",
	"[    1.319820]  nvme1n1: p1",
	"[    2.884210] nvidia: loading out-of-tree module taints kernel.",
	"[    2.942180] NVRM: loading NVIDIA UNIX x86_64 Kernel Module  550.144.03",
}
