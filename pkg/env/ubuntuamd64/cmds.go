package ubuntuamd64

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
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

	portable := solaris11.PortableCommands()
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/mawk", "/usr/bin/gawk", "/usr/bin/nawk")
	}
	reg(debianriscv.CmdWhich, "/usr/bin/which", "/bin/which", "/usr/bin/which.debianutils")

	reg(shell.Bash, "/usr/bin/bash", "/bin/bash")
	reg(shell.Sh, "/usr/bin/dash", "/bin/dash", "/usr/bin/sh", "/bin/sh")
	reg(debianriscv.CmdLs, "/usr/bin/ls", "/bin/ls")
	reg(debianriscv.CmdStat, "/usr/bin/stat", "/bin/stat")
	reg(debianriscv.CmdGNUTar, "/usr/bin/tar", "/bin/tar")
	reg(solaris11.CmdGNUChmod, "/usr/bin/chmod", "/bin/chmod")
	reg(solaris11.CmdGNUDD, "/usr/bin/dd", "/bin/dd")

	reg(e.cmdUname, "/usr/bin/uname", "/bin/uname")
	reg(cmdArch, "/usr/bin/arch", "/bin/arch")
	reg(e.cmdHostname, "/usr/bin/hostname", "/bin/hostname")
	reg(cmdNproc, "/usr/bin/nproc")
	reg(cmdLscpu, "/usr/bin/lscpu")
	reg(cmdLsblk, "/usr/bin/lsblk", "/bin/lsblk")
	reg(cmdLspci, "/usr/bin/lspci", "/bin/lspci")
	reg(cmdLsusb, "/usr/bin/lsusb", "/bin/lsusb")
	reg(cmdFdisk, "/usr/sbin/fdisk", "/sbin/fdisk")
	reg(cmdBlkid, "/usr/sbin/blkid", "/sbin/blkid")
	reg(cmdFindmnt, "/usr/bin/findmnt", "/bin/findmnt")
	reg(cmdSwapon, "/usr/sbin/swapon", "/sbin/swapon")
	reg(debianriscv.CmdLsmod, "/usr/sbin/lsmod", "/sbin/lsmod", "/usr/bin/lsmod", "/bin/lsmod")
	reg(debianriscv.CmdModprobe, "/usr/sbin/modprobe", "/sbin/modprobe")
	reg(cmdDmidecode, "/usr/sbin/dmidecode", "/sbin/dmidecode")
	reg(debianriscv.CmdSysctl, "/usr/sbin/sysctl", "/sbin/sysctl")
	reg(cmdFree, "/usr/bin/free")
	reg(cmdVmstat, "/usr/bin/vmstat")
	reg(e.cmdUptime, "/usr/bin/uptime")
	reg(cmdDmesg, "/usr/bin/dmesg", "/bin/dmesg")
	reg(e.cmdPs, "/usr/bin/ps", "/bin/ps")
	reg(e.cmdTop, "/usr/bin/top")
	reg(e.cmdPgrepPkill, "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall", "/usr/bin/pidof",
		"/bin/pgrep", "/bin/pkill", "/bin/killall", "/bin/pidof", "/usr/sbin/pidof", "/sbin/pidof")
	reg(e.cmdW, "/usr/bin/w", "/usr/bin/w.procps")
	reg(cmdWho, "/usr/bin/who")
	reg(e.cmdLast, "/usr/bin/last")
	reg(solaris11.CmdLastlog, "/usr/bin/lastlog")
	reg(e.cmdID, "/usr/bin/id")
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
	reg(cmdDocker, "/usr/bin/docker", "/bin/docker")
	reg(debianriscv.NewPython3Cmd("3.12.3"), "/usr/bin/python3", "/bin/python3")

	// Networking & firewall.
	ubuntuListeners := append([]solaris11.PortListener{
		{Command: "systemd-r", User: "systemd-resolve", Proto: "TCP", Addr: "127.0.0.53:53", Port: 53, PID: 618},
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 812},
		{Command: "docker-pr", User: "root", Proto: "TCP", Addr: "127.0.0.1:8000", Port: 8000, PID: 1014},
	}, debianriscv.PortListeners(e.webSockets())...)
	reg(solaris11.NewLsofCommand(ubuntuListeners), "/usr/bin/lsof", "/usr/sbin/lsof")
	reg(solaris11.NewFuserCommand(ubuntuListeners), "/usr/bin/fuser", "/bin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/bin/ping", "/usr/bin/ping6", "/bin/ping6")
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
	reg(debianriscv.CmdLsattr, "/usr/bin/lsattr", "/bin/lsattr")
	reg(cmdDpkg, "/usr/bin/dpkg")
	reg(cmdApt, "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/apt-cache")
	reg(cmdPasswd, "/usr/bin/passwd")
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
	reg(cmdSu, "/usr/bin/su", "/bin/su")
	reg(cmdSudo, "/usr/bin/sudo")
	reg(cmdPower,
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
	reg(e.cmdOutboundStub, "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc", "/usr/bin/nc.openbsd")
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
				proc.Errorf("uname: unrecognized option '%s'", arg)
				return 1
			}
			continue
		}
		anyFlag = true
		for i := 1; i < len(arg); i++ {
			switch arg[i] {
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
				proc.Errorf("uname: invalid option -- '%c'", arg[i])
				return 1
			}
		}
	}
	if !anyFlag {
		showS = true
	}
	var out []string
	if showS {
		out = append(out, "Linux")
	}
	if showN {
		out = append(out, e.Config.Hostname)
	}
	if showR {
		out = append(out, kernelRelease)
	}
	if showV {
		out = append(out, kernelVersion)
	}
	if showM {
		out = append(out, "x86_64")
	}
	if showP {
		out = append(out, "x86_64")
	}
	if showI {
		out = append(out, "x86_64")
	}
	if showO {
		out = append(out, "GNU/Linux")
	}
	proc.Printf("%s\n", strings.Join(out, " "))
	return 0
}

func cmdArch(_ context.Context, p *shell.Proc) int  { p.Printf("x86_64\n"); return 0 }
func cmdNproc(_ context.Context, p *shell.Proc) int { p.Printf("%d\n", cpuCores); return 0 }

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-f", "--fqdn", "--long":
			p.Printf("%s\n", e.FQDN())
			return 0
		case "-I", "-i":
			p.Printf("%s\n", e.Config.IPv4)
			return 0
		default:
		}
	}
	p.Printf("%s\n", e.Config.Hostname)
	return 0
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

func cmdLspci(_ context.Context, proc *shell.Proc) int {
	numeric := false
	verbose := false
	for _, arg := range proc.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "n") {
				numeric = true
			}
			if strings.Contains(arg, "v") || strings.Contains(arg, "k") {
				verbose = true
			}
		}
	}
	devs := []struct{ slot, cls, clsID, desc, vid, drv string }{
		{"00:00.0", "Host bridge", "0600", "Intel Corporation 10nm Ice Lake-SP Host Bridge (rev 06)", "8086:09a2", "skx_edac"},
		{"01:00.0", "VGA compatible controller", "0300", "NVIDIA Corporation AD102 [GeForce RTX 4090] (rev a1)", "10de:2684", "nvidia"},
		{
			"02:00.0", "Non-Volatile memory controller", "0108",
			"Samsung Electronics Co Ltd NVMe SSD Controller PM9A1/PM9A3/980PRO", "144d:a80a", "nvme",
		},
		{"03:00.0", "Ethernet controller", "0200", "Intel Corporation Ethernet Controller I225-V (rev 03)", "8086:15f3", "igc"},
		{
			"04:00.0", "Non-Volatile memory controller", "0108",
			"Samsung Electronics Co Ltd NVMe SSD Controller PM9A1/PM9A3/980PRO", "144d:a80a", "nvme",
		},
	}
	for _, d := range devs {
		if numeric {
			proc.Printf("%s %s [%s]: %s [%s]\n", d.slot, d.cls, d.clsID, d.desc, d.vid)
		} else {
			proc.Printf("%s %s: %s\n", d.slot, d.cls, d.desc)
		}
		if verbose {
			proc.Printf("\tKernel driver in use: %s\n", d.drv)
		}
	}
	return 0
}

func cmdDmidecode(_ context.Context, proc *shell.Proc) int {
	if proc.Sh.FS.User != "root" {
		proc.Errorf("/sys/firmware/dmi/tables/smbios_entry_point: Permission denied")
		return 1
	}
	proc.Printf("# dmidecode 3.5\nSystem Information\n\tManufacturer: Supermicro\n" +
		"\tProduct Name: SYS-740GP-TNRT\n\tVersion: 0123456789\n\tSerial Number: S481920X2409112\n")
	return 0
}

func cmdFree(_ context.Context, p *shell.Proc) int {
	human, div := false, 1
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-h", "--human":
			human = true
		case "-m", "--mebi":
			div = 1024
		case "-g", "--gibi":
			div = 1024 * 1024
		default:
		}
	}
	if human {
		p.Printf("               total        used        free      shared  buff/cache   available\n")
		p.Printf("Mem:            62Gi       3.6Gi        51Gi        24Mi       7.5Gi        58Gi\n")
		p.Printf("Swap:          8.0Gi          0B       8.0Gi\n")
		return 0
	}
	p.Printf("               total        used        free      shared  buff/cache   available\n")
	p.Printf("Mem:     %11d %11d %11d %11d %11d %11d\n",
		memTotalKB/div, 3759280/div, 54218400/div, 24576/div, 7834800/div, 61482100/div)
	p.Printf("Swap:    %11d %11d %11d\n", 8388604/div, 0, 8388604/div)
	return 0
}

func (e *Env) uptimeSpan(now time.Time) string {
	dur := max(now.Sub(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	switch {
	case days > 0:
		dayWord := "days"
		if days == 1 {
			dayWord = "day"
		}
		if hours == 0 {
			return fmt.Sprintf("%d %s, %2d min", days, dayWord, mins)
		}
		return fmt.Sprintf("%d %s, %2d:%02d", days, dayWord, hours, mins)
	case hours > 0:
		return fmt.Sprintf("%2d:%02d", hours, mins)
	default:
		return fmt.Sprintf("%d min", mins)
	}
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	now := time.Now().UTC()
	for _, arg := range p.Args[1:] {
		if arg == "-p" || arg == "--pretty" {
			p.Printf("%s\n", debianriscv.FormatPrettyUptime(now.Sub(e.BootTime)))
			return 0
		}
		if arg == "-s" || arg == "--since" {
			p.Printf("%s\n", e.BootTime.Format("2006-01-02 15:04:05"))
			return 0
		}
	}
	p.Printf(" %s up %s,  1 user,  load average: 0.14, 0.18, 0.12\n", now.Format("15:04:05"), e.uptimeSpan(now))
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("dmesg: read kernel buffer failed: Operation not permitted")
		return 1
	}
	p.Printf("[    0.000000] %s\n", kernelBuildLine)
	p.Printf("[    0.000000] DMI: Supermicro SYS-740GP-TNRT/X12DPG-QT6, BIOS 2.1 08/14/2024\n")
	p.Printf("[    1.241008] nvme0: pci function 0000:02:00.0\n")
	p.Printf("[    1.258412] nvme1: pci function 0000:04:00.0\n")
	p.Printf("[    1.312044]  nvme0n1: p1 p2\n")
	p.Printf("[    1.319820]  nvme1n1: p1\n")
	p.Printf("[    2.884210] nvidia: loading out-of-tree module taints kernel.\n")
	p.Printf("[    2.942180] NVRM: loading NVIDIA UNIX x86_64 Kernel Module  550.144.03\n")
	return 0
}

type procRow struct {
	user, tty, stat, cmd, args, start, cpuTime string
	pid, ppid, vsz, rss                        int
}

func (e *Env) procList(p *shell.Proc, bootDate string) []procRow {
	nowHM := time.Now().UTC().Format("15:04")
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
	rows := []procRow{
		{
			pid: 1, ppid: 0, user: "root", tty: "?", stat: "Ss", vsz: 22410, rss: 12180,
			start: bootDate, cpuTime: "0:14", cmd: "systemd", args: "/sbin/init",
		},
		{
			pid: 412, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 49120, rss: 15240,
			start: bootDate, cpuTime: "0:08", cmd: "systemd-journald", args: "/usr/lib/systemd/systemd-journald",
		},
		{
			pid: 618, ppid: 1, user: "systemd-resolve", tty: "?", stat: "Ss", vsz: 19840, rss: 8420,
			start: bootDate, cpuTime: "0:03", cmd: "systemd-resolved", args: "/usr/lib/systemd/systemd-resolved",
		},
		{
			pid: 788, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 14820, rss: 4120,
			start: bootDate, cpuTime: "0:01", cmd: "nvidia-persistenced",
			args: "/usr/bin/nvidia-persistenced --user nvidia-persistenced",
		},
		{
			pid: 801, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 6812, rss: 2940,
			start: bootDate, cpuTime: "0:02", cmd: "cron", args: "/usr/sbin/cron -f -P",
		},
		{
			pid: 812, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 15640, rss: 8120,
			start: bootDate, cpuTime: "0:04", cmd: "sshd", args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
		},
		{
			pid: 880, ppid: 1, user: "root", tty: "?", stat: "Ssl", vsz: 1421680, rss: 58240,
			start: bootDate, cpuTime: "1:12", cmd: "containerd", args: "/usr/bin/containerd",
		},
		{
			pid: 944, ppid: 1, user: "root", tty: "?", stat: "Ssl", vsz: 1842200, rss: 98420,
			start: bootDate, cpuTime: "1:45", cmd: "dockerd",
			args: "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
		},
		{
			pid: 1014, ppid: 944, user: "root", tty: "?", stat: "Sl", vsz: 1236480, rss: 6420,
			start: bootDate, cpuTime: "0:06", cmd: "docker-proxy",
			args: "/usr/bin/docker-proxy -proto tcp -host-ip 127.0.0.1 -host-port 8000 -container-ip 172.17.0.2 -container-port 8000",
		},
	}
	rows = append(rows, e.webProcRows(bootDate)...)
	rows = append(rows, []procRow{
		{
			pid: 1140, ppid: 812, user: p.Sh.FS.User, tty: "?", stat: "Ss", vsz: 17420, rss: 9640,
			start: nowHM, cpuTime: "0:00", cmd: "sshd", args: sshdSessArgs,
		},
	}...)
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, procRow{
			pid: vp.PID, ppid: vp.PPID, user: vp.User, tty: "?", stat: "Ssl",
			vsz: 65536, rss: 24576, start: nowHM, cpuTime: "0:00", cmd: vp.Cmd, args: vp.Args,
		})
	}
	rows = append(rows,
		procRow{
			pid: p.Sh.PID, ppid: 1140, user: p.Sh.FS.User, tty: sessTTY, stat: sessStat,
			vsz: 8420, rss: 4120, start: nowHM, cpuTime: "0:00", cmd: "bash", args: shellArgs,
		},
		procRow{
			pid: p.PID, ppid: p.Sh.PID, user: p.Sh.FS.User, tty: sessTTY, stat: psStat,
			vsz: 7210, rss: 3180, start: nowHM, cpuTime: "0:00", cmd: path.Base(p.Path), args: strings.Join(p.Args, " "),
		},
	)
	return rows
}

// webProcRows returns the web daemons' ps rows in PID order.
func (e *Env) webProcRows(bootDate string) []procRow {
	daemons := e.webDaemons()
	slices.SortFunc(daemons, func(a, b webapp.Daemon) int { return a.PID - b.PID })
	rows := make([]procRow, len(daemons))
	for i := range daemons {
		d := &daemons[i]
		rows[i] = procRow{
			pid: d.PID, ppid: d.PPID, user: d.User, tty: "?", stat: debianriscv.DaemonStat(*d), vsz: d.VSZKB, rss: d.RSSKB,
			start: bootDate, cpuTime: fmt.Sprintf("%d:%02d", int(d.CPU/time.Minute), int(d.CPU%time.Minute/time.Second)),
			cmd: d.Comm, args: d.Args,
		}
	}
	return rows
}

func formatPSUser(user string) string {
	if len(user) > 8 {
		return user[:7] + "+"
	}
	return user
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
		p.Printf("%-8s %7s %4s %4s %7s %6s %-8s %-4s %-5s %6s %s\n",
			"USER", "PID", "%CPU", "%MEM", "VSZ", "RSS", "TTY", "STAT", "START", "TIME", "COMMAND")
		rows := e.procList(p, boot)
		for i := range rows {
			pr := &rows[i]
			memPct := float64(pr.rss) * 100.0 / float64(memTotalKB)
			p.Printf("%-8s %7d  0.0 %4.1f %7d %6d %-8s %-4s %-5s %6s %s\n",
				formatPSUser(pr.user), pr.pid, memPct, pr.vsz, pr.rss, pr.tty, pr.stat, pr.start, pr.cpuTime, pr.args)
		}
		return 0
	}
	if full || len(p.Args) > 1 {
		p.Printf("%-8s %7s %7s  C %-5s %-8s %8s %s\n", "UID", "PID", "PPID", "STIME", "TTY", "TIME", "CMD")
		rows := e.procList(p, boot)
		for i := range rows {
			pr := &rows[i]
			p.Printf("%-8s %7d %7d  0 %-5s %-8s 00:%05s %s\n",
				formatPSUser(pr.user), pr.pid, pr.ppid, pr.start, pr.tty, pr.cpuTime, pr.args)
		}
		return 0
	}
	tty := "?"
	if p.Sh.TTY != nil {
		tty = "pts/0"
	}
	p.Printf("%7s %-8s %8s %s\n", "PID", "TTY", "TIME", "CMD")
	p.Printf("%7d %-8s 00:00:00 bash\n", p.Sh.PID, tty)
	p.Printf("%7d %-8s 00:00:00 ps\n", p.PID, tty)
	return 0
}

func (e *Env) cmdTop(_ context.Context, p *shell.Proc) int {
	batch := false
	for _, arg := range p.Args[1:] {
		if arg == "--batch" || (len(arg) > 1 && arg[0] == '-' && arg[1] != '-' && strings.ContainsRune(arg[1:], 'b')) {
			batch = true
		}
	}
	if !batch && !p.Terminal() {
		if strings.TrimSpace(p.Env["TERM"]) == "" {
			p.Errorf("TERM environment variable not set.")
		} else {
			p.Errorf("top: failed tty get")
		}
		return 1
	}

	now := time.Now().UTC()
	rows := e.procList(p, e.BootTime.Format("Jan02"))
	p.Printf("top - %s up %s,  1 user,  load average: 0.14, 0.18, 0.12\n", now.Format("15:04:05"), e.uptimeSpan(now))
	p.Printf("Tasks: %3d total,   1 running, %3d sleeping,   0 stopped,   0 zombie\n", len(rows), len(rows)-1)
	p.Printf("%%Cpu(s):  1.2 us,  0.4 sy,  0.0 ni, 98.4 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n")
	p.Printf("MiB Mem :  64270.0 total,  52947.7 free,   3671.2 used,   7651.2 buff/cache\n")
	p.Printf("MiB Swap:   8192.0 total,   8192.0 free,      0.0 used.  60041.1 avail Mem\n\n")
	p.Printf("    PID USER      PR  NI    VIRT    RES    SHR S  %%CPU  %%MEM     TIME+ COMMAND\n")
	for i := range rows {
		pr := &rows[i]
		state := "S"
		if pr.pid == p.PID {
			state = "R"
		}
		memPct := float64(pr.rss) * 100.0 / float64(memTotalKB)
		p.Printf("%7d %-9s 20   0 %7d %6d %6d %s   0.0 %4.1f   %s.00 %s\n",
			pr.pid, formatPSUser(pr.user), pr.vsz, pr.rss, pr.rss/2, state, memPct, pr.cpuTime, pr.cmd)
	}
	return 0
}

func (e *Env) cmdPgrepPkill(_ context.Context, p *shell.Proc) int {
	rows := e.procList(p, "")
	procs := make([]solaris11.ProcessInfo, len(rows))
	for i := range rows {
		procs[i] = solaris11.ProcessInfo{PID: rows[i].pid, Cmd: rows[i].cmd, Args: rows[i].args}
	}
	return solaris11.RunPgrepPkill(p, procs)
}

func (e *Env) cmdW(_ context.Context, p *shell.Proc) int {
	showFrom := true
	ipAddr := false
	noHeader := false
	for _, arg := range p.Args[1:] {
		if arg == "--ip-addr" {
			showFrom = true
			ipAddr = true
			continue
		}
		if arg == "--from" {
			showFrom = !showFrom
			continue
		}
		if arg == "--no-header" {
			noHeader = true
			continue
		}
		if len(arg) > 1 && arg[0] == '-' && arg[1] != '-' {
			if strings.ContainsRune(arg[1:], 'f') {
				showFrom = !showFrom
			}
			if strings.ContainsRune(arg[1:], 'i') {
				showFrom = true
				ipAddr = true
			}
			if strings.ContainsRune(arg[1:], 'h') {
				noHeader = true
			}
		}
	}
	if !noHeader {
		_ = e.cmdUptime(context.Background(), p) //nolint:contextcheck // pure print helper
	}
	nowHM := time.Now().UTC().Format("15:04")
	tty := ""
	what := fmt.Sprintf("sshd: %s [priv]", p.Sh.FS.User)
	if p.Sh.TTY != nil {
		tty = "pts/0"
		what = "w"
	}
	if showFrom {
		from := "-"
		if fields := strings.Fields(p.Env["SSH_CLIENT"]); len(fields) > 0 {
			from = fields[0]
		} else if ipAddr || p.Sh.TTY != nil {
			from = env.SubnetJumpIP(e.Config.IPv4, "10.32.4.2")
		}
		if !noHeader {
			p.Printf("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU  WHAT\n")
		}
		p.Printf("%-8s %-8s %-16s %s    0.00s  0.00s  0.01s %s\n",
			p.Sh.FS.User, tty, from, nowHM, what)
		return 0
	}
	if !noHeader {
		p.Printf("USER     TTY       LOGIN@   IDLE   JCPU   PCPU  WHAT\n")
	}
	p.Printf("%-8s %-9s %s    0.00s  0.00s  0.01s %s\n", p.Sh.FS.User, tty, nowHM, what)
	return 0
}

func cmdWho(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s pts/0        %s\n", p.Sh.FS.User, time.Now().UTC().Format("2006-01-02 15:04"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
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

func cmdDocker(_ context.Context, p *shell.Proc) int {
	sub := ""
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			sub = arg
			break
		}
	}
	switch sub {
	case "ps":
		p.Printf("CONTAINER ID   IMAGE                           COMMAND                  " +
			"CREATED       STATUS       PORTS                    NAMES\n")
		p.Printf("a4f8c21e9b01   pytorch/pytorch:2.4.0-cuda12.4  \"python3 -m vllm.ent…\"   " +
			"11 days ago   Up 11 days   127.0.0.1:8000->8000/tcp inference-worker\n")
	case "images":
		p.Printf("REPOSITORY        TAG               IMAGE ID       CREATED        SIZE\n")
		p.Printf("pytorch/pytorch   2.4.0-cuda12.4    9e2b4a1c8d7f   2 months ago   8.42GB\n")
	case "version", "info":
		p.Printf("Client: Docker Engine - Community\n Version: 27.3.1\n" +
			"Server: Docker Engine - Community\n Engine Version: 27.3.1\n Runtimes: nvidia runc\n")
	default:
		p.Printf("Usage:  docker [OPTIONS] COMMAND\n")
	}
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf("procs -----------memory---------- ---swap-- -----io---- -system-- -------cpu-------\n")
	p.Printf(" r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st gu\n")
	p.Printf(" 1  0      0 54218400 412880 7422140    0    0     1     4   58  142  1  0 99  0  0  0\n")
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
			socks := e.webSockets()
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
			socks := e.webSockets()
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

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	return shell.RunShadowPasswd(p)
}

func cmdSu(_ context.Context, p *shell.Proc) int {
	p.Errorf("su: Authentication failure")
	return 1
}

func cmdSudo(ctx context.Context, p *shell.Proc) int {
	return solaris11.RunSudo(ctx, p, "sudo")
}

func cmdPower(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("%s: Operation not permitted", path.Base(p.Args[0]))
		return 1
	}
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
