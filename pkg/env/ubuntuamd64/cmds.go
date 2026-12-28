package ubuntuamd64

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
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
	reg(unixcmd.Last(h, e.priorLogins), "/usr/bin/last")
	reg(unixcmd.Lastlog(h, e.priorLogins), "/usr/bin/lastlog")
	reg(unixcmd.ID(e.LookupPersonaUser, ""), "/usr/bin/id")
	reg(cmdDf, "/usr/bin/df", "/bin/df")
	reg(cmdMount, "/usr/bin/mount", "/bin/mount")
	reg(cmdUmount, "/usr/bin/umount", "/bin/umount")

	// GPU & ML stack.
	reg(solaris11.NewNvidiaSMICommand(solaris11.GPUConfig{
		Name:          "NVIDIA GeForce RTX 4090",
		PCIID:         "00000000:01:00.0",
		DriverVersion: "550.144.03",
		CUDAVersion:   "12.4",
		Architecture:  "Ada Lovelace",
		UUID:          "GPU-5d1f7c3a-2e84-b96d-70af-c18e43d2b605",
		VBIOSVersion:  "95.02.3C.40.9A",
		ComputeCap:    "8.9",
		PCIDeviceID:   "0x268410DE",
		ECCMode:       "Off",
		PState:        "P8",
		HasFan:        true,
		MemoryMiB:     24564,
		PowerCapW:     450,
		IdleTempC:     41,
		IdlePowerW:    21,

		// vLLM reserves nine tenths of the card up front, busy or not.
		IdleMemUsedMiB: engineGPUMiB + 13,
		ReservedMiB:    343,
		IdleProcesses:  []solaris11.GPUProcess{{Name: containerPy, PID: vllmEnginePID, MemMiB: engineGPUMiB}},
	}), "/usr/bin/nvidia-smi", "/bin/nvidia-smi")
	reg(cmdNvcc, "/usr/local/cuda/bin/nvcc", "/usr/bin/nvcc")
	reg(e.docker.Command(), "/usr/bin/docker", "/bin/docker")
	reg(debianriscv.NewPython3Cmd("3.12.3"), "/usr/bin/python3", "/bin/python3")
	reg(debianriscv.NewPerlCmd("5.38.2"), "/usr/bin/perl", "/bin/perl")

	// Networking & firewall.
	ubuntuListeners := append([]solaris11.PortListener{
		{Command: "systemd-r", User: "systemd-resolve", Proto: "TCP", Addr: "127.0.0.53:53", Port: 53, PID: 618},
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 812},
		{Command: "docker-pr", User: "root", Proto: "TCP", Addr: "127.0.0.1:8000", Port: 8000, PID: dockerProxyPID},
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
	reg(unixcmd.Su(unixcmd.SuUtilLinux), "/usr/bin/su", "/bin/su")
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

func cmdDf(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunDf(p, ubuntuMounts())
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	return debianriscv.RunMount(p, ubuntuMounts())
}

func cmdUmount(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("umount: must be superuser to unmount")
		return 32
	}
	var target string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			target = a
			break
		}
	}
	if target == "" {
		p.Errorf("umount: bad usage")
		return 1
	}
	for _, m := range ubuntuMounts() {
		if target == m.Mountpoint || target == m.Device {
			p.Errorf("umount: %s: target is busy.", target)
			return 32
		}
	}
	p.Errorf("umount: %s: not mounted.", target)
	return 32
}

func cmdNvcc(_ context.Context, p *shell.Proc) int {
	p.Printf("nvcc: NVIDIA (R) Cuda compiler driver\nCopyright (c) 2005-2024 NVIDIA Corporation\nCuda compilation tools, release 12.4, V12.4.131\n")
	return 0
}

func (e *Env) cmdSystemctl(ctx context.Context, proc *shell.Proc) int {
	width := 0
	if proc.Terminal() {
		width, _ = proc.Sh.WindowSize()
	}
	rows, units := e.daemonRows(time.Now(), nil), slices.Clone(e.Units)
	for i := range units {
		units[i].Detail = unitDetail(&units[i], rows, width)
		units[i].Static = slices.Contains(staticUnits, units[i].Name)
	}
	return debianriscv.RunSystemctl(ctx, proc, e.Config.Hostname, units)
}

func cmdApt(_ context.Context, p *shell.Proc) int {
	var pos []string
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			pos = append(pos, a)
		}
	}
	sub := ""
	if len(pos) > 0 {
		sub = pos[0]
	}
	// Read-only queries work for unprivileged users and read dpkg's status.
	switch sub {
	case "list":
		p.Printf("Listing... Done\n")
		for _, e := range dpkgEntries(p) {
			base, _, _ := strings.Cut(e.name, ":")
			p.Printf("%s/noble,now %s %s [installed]\n", base, e.version, e.arch)
		}
		return 0
	case "show":
		if len(pos) < 2 {
			p.Errorf("E: No packages found")
			return 100
		}
		found := false
		for _, name := range pos[1:] {
			for _, e := range dpkgEntries(p) {
				if base, _, _ := strings.Cut(e.name, ":"); base == name {
					p.Printf("Package: %s\nVersion: %s\nArchitecture: %s\nDescription: %s\n\n", base, e.version, e.arch, e.desc)
					found = true
				}
			}
		}
		if !found {
			p.Errorf("N: Unable to locate package %s", pos[1])
			return 100
		}
		return 0
	case "policy":
		if len(pos) < 2 {
			p.Printf("Package files:\n 100 /var/lib/dpkg/status\n     release a=now\n")
			return 0
		}
		for _, name := range pos[1:] {
			ver := "(none)"
			for _, e := range dpkgEntries(p) {
				if base, _, _ := strings.Cut(e.name, ":"); base == name {
					ver = e.version
					break
				}
			}
			p.Printf("%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n", name, ver, ver)
			if ver != "(none)" {
				p.Printf(" *** %s 500\n        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n        100 /var/lib/dpkg/status\n", ver)
			}
		}
		return 0
	}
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

// baseLoad is what the load averages wander around.
var baseLoad = [3]float64{0.24, 0.21, 0.18}

// mem is the host's memory: some 5 GB each is vLLM's and the Java and web
// services', and the kernel caches files in little of the rest.
var mem = unixcmd.Memory{
	TotalKB: memTotalKB, FreeKB: 47_627_680, SharedKB: 24_576, BuffersKB: 412_880, CachedKB: 7_421_920, SReclaimableKB: 612_340,
	AvailableKB: 54_926_996, SwapTotalKB: 8_388_604, SwapFreeKB: 8_388_604, Drifts: true,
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
		Load:      baseLoad,
		CPUs:      cpuCores,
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
	"[    0.000000] DMI: Supermicro SYS-740GP-TNRT/X12DPG-QT6, BIOS 3.4 08/14/2024",
	"[    1.241008] nvme0: pci function 0000:02:00.0",
	"[    1.258412] nvme1: pci function 0000:04:00.0",
	"[    1.312044]  nvme0n1: p1 p2",
	"[    1.319820]  nvme1n1: p1",
	"[    2.884210] nvidia: loading out-of-tree module taints kernel.",
	"[    2.942180] NVRM: loading NVIDIA UNIX x86_64 Kernel Module  550.144.03",
}
