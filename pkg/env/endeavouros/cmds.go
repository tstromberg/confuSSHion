package endeavouros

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
	"github.com/tstromberg/confuSSHion/pkg/redis"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Commands returns the map of native EndeavourOS (galadriel) commands,
// maximizing shared implementations from unixcmd, solaris11, debianriscv,
// shell, and pgsql.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 160)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	mem := unixcmd.Memory{
		TotalKB: memTotalKB, FreeKB: 107907228, SharedKB: 37176100,
		BuffersKB: 5263108, CachedKB: 91935216, AvailableKB: 165641232,
		SwapTotalKB: 0, SwapFreeKB: 0,
	}

	// Shared portable GNU/POSIX coreutils & text tools.
	portable := solaris11.PortableCommands()
	solaris11.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/gawk")
	}
	reg(debianriscv.CmdWhich, "/usr/bin/which")

	// Shells & GNU coreutils overrides.
	reg(shell.Bash, "/usr/bin/bash", "/usr/bin/sh")
	reg(debianriscv.CmdLs, "/usr/bin/ls")
	reg(debianriscv.CmdStat, "/usr/bin/stat")
	reg(debianriscv.CmdGNUTar, "/usr/bin/tar")
	reg(solaris11.CmdGNUChmod, "/usr/bin/chmod")
	reg(solaris11.CmdGNUDD, "/usr/bin/dd")
	reg(solaris11.CmdGNUCat, "/usr/bin/cat")
	reg(solaris11.CmdGNUEgrep, "/usr/bin/egrep")
	reg(solaris11.CmdGNUFgrep, "/usr/bin/fgrep")

	// Shared unixcmd system identity, memory, process, and hardware recon.
	reg(unixcmd.Uname(h), "/usr/bin/uname")
	reg(unixcmd.Arch(h), "/usr/bin/arch")
	reg(unixcmd.Hostname(h), "/usr/bin/hostname")
	reg(unixcmd.Nproc(h, cpuThreads), "/usr/bin/nproc")
	reg(unixcmd.Lscpu(lscpuLines), "/usr/bin/lscpu")
	reg(unixcmd.Lspci(pciDevices), "/usr/bin/lspci")
	reg(unixcmd.Dmidecode(unixcmd.DMI{
		Version:       "3.7",
		SMBIOSVersion: "3.7.0",
		Manufacturer:  "Gigabyte Technology Co., Ltd.",
		Product:       "TRX50 AI TOP",
		Extra: []string{
			"Version: Default string-CF",
			"Serial Number: Default string",
			"UUID: 03ff0210-04e0-05b5-2806-420700080009",
			"Wake-up Type: Power Switch",
			"SKU Number: Default string",
			"Family: TRX50 MB",
		},
		BIOSVendor:       "American Megatrends International, LLC.",
		BIOSVersion:      "F12g",
		BIOSDate:         "03/31/2026",
		BaseboardVendor:  "Gigabyte Technology Co., Ltd.",
		BaseboardProduct: "TRX50 AI TOP",
		BaseboardExtra: []string{
			"Version: Default string",
			"Serial Number: Default string",
			"Type: Motherboard",
		},
	}), "/usr/bin/dmidecode")
	reg(unixcmd.Free(h, mem), "/usr/bin/free")
	reg(unixcmd.Vmstat(h, mem), "/usr/bin/vmstat")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime")
	reg(unixcmd.Dmesg(dmesgLines), "/usr/bin/dmesg")
	reg(unixcmd.PS(h, mem, e.procList), "/usr/bin/ps")
	reg(unixcmd.Top(h, mem, e.procList), "/usr/bin/top")
	reg(unixcmd.Vi(unixcmd.ViVim), "/usr/bin/vi", "/usr/bin/vim", "/usr/bin/view")
	reg(solaris11.NewPgrepCommand(e.procList), "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall", "/usr/bin/pidof")
	reg(unixcmd.W(h), "/usr/bin/w")
	reg(unixcmd.Who(h), "/usr/bin/who")
	reg(e.cmdLast, "/usr/bin/last")
	reg(solaris11.CmdLastlog, "/usr/bin/lastlog")
	reg(unixcmd.ID(e.LookupPersonaUser, ""), "/usr/bin/id")

	// Hardware, storage, ZFS, and sensors.
	reg(cmdLsblk, "/usr/bin/lsblk")
	reg(cmdLsusb, "/usr/bin/lsusb")
	reg(cmdDf, "/usr/bin/df")
	reg(cmdMount, "/usr/bin/mount")
	reg(cmdFindmnt, "/usr/bin/findmnt")
	reg(cmdBlkid, "/usr/bin/blkid")
	reg(cmdFdisk, "/usr/bin/fdisk")
	reg(cmdSwapon, "/usr/bin/swapon")
	reg(cmdZpool, "/usr/bin/zpool")
	reg(cmdZfs, "/usr/bin/zfs")
	reg(cmdSensors, "/usr/bin/sensors")
	reg(debianriscv.CmdLsmod, "/usr/bin/lsmod")
	reg(debianriscv.CmdModprobe, "/usr/bin/modprobe")
	reg(debianriscv.CmdSysctl, "/usr/bin/sysctl")

	// GPU, CUDA, and toolchains.
	reg(solaris11.NewNvidiaSMICommand(solaris11.GPUConfig{
		Name:           gpuName,
		UUID:           gpuUUID,
		PCIID:          "00000000:01:00.0",
		PCIDeviceID:    "0x2BB110DE",
		DriverVersion:  gpuDriver,
		CUDAVersion:    gpuCUDA,
		Architecture:   "Blackwell",
		VBIOSVersion:   gpuVBIOS,
		ComputeCap:     gpuComputeCap,
		Serial:         "1794725110078",
		PState:         "P1",
		MemoryMiB:      gpuMemoryMiB,
		PowerCapW:      gpuPowerCapW,
		HasFan:         true,
		FanPct:         64,
		PersistenceOn:  true,
		DisplayActive:  true,
		IdleTempC:      84,
		IdlePowerW:     492,
		IdleMemUsedMiB: 95410,
		IdleUtilPct:    100,
		IdleMemUtilPct: 86,
		IdleProcesses: []solaris11.GPUProcess{
			{Name: "VLLM::EngineCore", PID: vllmPID, MemMiB: 95388},
		},
	}), "/usr/bin/nvidia-smi")
	reg(cmdNvcc, "/opt/cuda/bin/nvcc", "/usr/bin/nvcc")
	reg(debianriscv.NewPython3Cmd("3.14.10"), "/usr/bin/python3", "/usr/bin/python")
	reg(debianriscv.NewPerlCmd("5.40.2"), "/usr/bin/perl")
	reg(cmdGCC, "/usr/bin/gcc")
	reg(cmdClang, "/usr/bin/clang")
	reg(cmdGo, "/usr/bin/go")
	reg(cmdRustc, "/usr/bin/rustc")

	// Networking & firewall.
	listeners := []solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 912},
		{Command: "dockerd", User: "root", Proto: "TCP", Addr: "*:2375", Port: 2375, PID: dockerdPID},
		{Command: "postgres", User: "postgres", Proto: "TCP", Addr: "*:5432", Port: 5432, PID: pgPID},
		{Command: "vllm", User: "vllm", Proto: "TCP", Addr: "*:8000", Port: 8000, PID: vllmPID},
		{Command: "llm-router", User: "vllm", Proto: "TCP", Addr: "*:8888", Port: 8888, PID: 4720},
		{Command: "redis-server", User: "alex", Proto: "TCP", Addr: "*:6379", Port: redis.Port, PID: redisPID},
	}
	reg(solaris11.NewLsofCommand(listeners), "/usr/bin/lsof")
	reg(solaris11.NewFuserCommand(listeners), "/usr/bin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/usr/bin/ping6")
	reg(solaris11.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "linux"), "/usr/bin/traceroute", "/usr/bin/traceroute6")
	reg(e.cmdIP, "/usr/bin/ip")
	reg(e.cmdSS, "/usr/bin/ss")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(e.cmdIfconfig, "/usr/bin/ifconfig")
	reg(debianriscv.CmdIptables, "/usr/bin/iptables", "/usr/bin/ip6tables")
	reg(debianriscv.CmdIptablesSave, "/usr/bin/iptables-save", "/usr/bin/ip6tables-save")
	reg(debianriscv.CmdIptablesRestore, "/usr/bin/iptables-restore", "/usr/bin/ip6tables-restore")
	reg(debianriscv.CmdNft, "/usr/bin/nft")

	// Systemd, Arch/EndeavourOS package management, and privilege escalation.
	reg(e.cmdSystemctl, "/usr/bin/systemctl")
	reg(debianriscv.NewJournalctlCmd("/var/log/syslog"), "/usr/bin/journalctl")
	reg(debianriscv.NewHostnamectlCmd(debianriscv.HostIdentity{
		Hostname:        e.Config.Hostname,
		OSPrettyName:    "EndeavourOS",
		Kernel:          kernelRelease,
		Arch:            "x86-64",
		Chassis:         "desktop",
		Vendor:          "Gigabyte Technology Co., Ltd.",
		Model:           "TRX50 AI TOP",
		HardwareVersion: "Default string-CF",
		FirmwareVersion: "F12g",
		FirmwareDate:    "Tue 2026-03-31",
	}), "/usr/bin/hostnamectl")
	reg(debianriscv.CmdTimedatectl, "/usr/bin/timedatectl")
	reg(debianriscv.CmdLoginctl, "/usr/bin/loginctl")
	reg(solaris11.NewSshdCommand(e.Info().SSHBanner), "/usr/bin/sshd")
	reg(solaris11.CmdCronStub, "/usr/bin/crond")
	reg(debianriscv.CmdInitStub, "/usr/bin/init")
	reg(debianriscv.CmdSystemdDetectVirt, "/usr/bin/systemd-detect-virt")
	reg(debianriscv.CmdChattr, "/usr/bin/chattr")
	reg(debianriscv.CmdChroot, "/usr/bin/chroot")
	reg(debianriscv.CmdLsattr, "/usr/bin/lsattr")
	reg(cmdPacman, "/usr/bin/pacman")
	reg(cmdYay, "/usr/bin/yay")
	reg(unixcmd.ShadowPasswd(unixcmd.LinuxPAM{}, false), "/usr/bin/passwd")
	reg(debianriscv.CmdChpasswd, "/usr/bin/chpasswd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/bash",
		HashPrefix: "$y$j9T$", ShadowGroup: "root", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/bin/useradd")
	reg(shell.NewUsermodCmd(uadm), "/usr/bin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/bin/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/usr/bin/groupadd", "/usr/bin/groupdel")
	reg(shell.NewGpasswdCmd(uadm), "/usr/bin/gpasswd")
	reg(unixcmd.Su("su: Authentication failure"), "/usr/bin/su")
	reg(func(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "doas") }, "/usr/bin/doas")
	reg(func(ctx context.Context, p *shell.Proc) int { return solaris11.RunSudo(ctx, p, "sudo") }, "/usr/bin/sudo")
	reg(unixcmd.RootPower("%s: Operation not permitted", ""), "/usr/bin/shutdown", "/usr/bin/reboot", "/usr/bin/halt", "/usr/bin/poweroff")

	// Transfers, Docker & PostgreSQL.
	xferCfg := solaris11.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.25.0", CurlUA: "curl/8.14.1",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.FQDN(), e.Config.IPv4},
	}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/bin/curl")
	reg(e.docker.Command(), "/usr/bin/docker")
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")
	e.pgCommands(reg)

	return cmds
}

func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:    unixcmd.Linux,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		Addrs:    []string{e.Config.IPv4},
		Kernel: unixcmd.Kernel{
			Name:    "Linux",
			Release: kernelRelease,
			Version: kernelVersion,
			Machine: "x86_64",
			OS:      "GNU/Linux",
		},
		Boot:      e.BootTime,
		Load:      [3]float64{3.20, 3.86, 3.85},
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.18.4.2"),
		Coreutils: "9.8",
		Procps:    "4.0.5",
	}
}

func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	up := max(time.Since(e.BootTime), 0)
	boot := e.BootTime
	procs := []unixcmd.Proc{
		{PID: 1, PPID: 0, User: "root", TTY: "?", Stat: "Ss", Cmd: "systemd", Args: "/usr/lib/systemd/systemd --switched-root --system --deserialize=62", VSZKB: 22348, RSSKB: 12948, CPU: up / 1300, Start: boot},
		{PID: 2, PPID: 0, User: "root", TTY: "?", Stat: "S", Cmd: "kthreadd", Args: "[kthreadd]", VSZKB: 0, RSSKB: 0, CPU: up / 4200, Start: boot},
		{PID: 410, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "systemd-journal", Args: "/usr/lib/systemd/systemd-journald", VSZKB: 98412, RSSKB: 24180, CPU: up / 3500, Start: boot},
		{PID: 432, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "systemd-udevd", Args: "/usr/lib/systemd/systemd-udevd", VSZKB: 28416, RSSKB: 7420, CPU: up / 9000, Start: boot},
		{PID: 615, PPID: 1, User: "dbus", TTY: "?", Stat: "Ss", Cmd: "dbus-broker", Args: "dbus-broker --log 10 --controller 9", VSZKB: 14820, RSSKB: 5120, CPU: up / 5400, Start: boot},
		{PID: 742, PPID: 1, User: "root", TTY: "?", Stat: "Ssl", Cmd: "NetworkManager", Args: "/usr/bin/NetworkManager --no-daemon", VSZKB: 326412, RSSKB: 19840, CPU: up / 6100, Start: boot},
		{PID: 894, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "crond", Args: "/usr/bin/crond -n", VSZKB: 12416, RSSKB: 3120, CPU: up / 12000, Start: boot},
		{PID: 912, PPID: 1, User: "root", TTY: "?", Stat: "Ss", Cmd: "sshd", Args: "sshd: /usr/bin/sshd -D [listener] 0 of 10-100 startups", VSZKB: 18420, RSSKB: 6412, CPU: up / 8000, Start: boot},
		{PID: 1084, PPID: 1, User: "clamav", TTY: "?", Stat: "Ssl", Cmd: "clamd", Args: "/usr/bin/clamd --foreground=true", VSZKB: 1684210, RSSKB: 1412840, CPU: up / 1800, Start: boot},
		{PID: vllmPID, PPID: 1, User: "vllm", TTY: "?", Stat: "Sl", Cmd: "VLLM::EngineCor", Args: "/data/vllm/venv/bin/python3 -m vllm.entrypoints.openai.api_server --model Qwen/Qwen3.8-27B-FP8 --port 8000", VSZKB: 112480120, RSSKB: 48120400, CPU: up / 18, Start: boot.Add(22 * time.Second)},
		{PID: 4720, PPID: 1, User: "vllm", TTY: "?", Stat: "Ssl", Cmd: "llm-router", Args: "/usr/local/bin/llm-router --listen :8888", VSZKB: 1248400, RSSKB: 42180, CPU: up / 900, Start: boot.Add(28 * time.Second)},
	}
	if e.docker != nil {
		daemons := slices.Concat(e.docker.Daemons(), e.redis.Daemons())
		for i := range daemons {
			d := &daemons[i]
			procs = append(procs, unixcmd.Proc{
				PID: d.PID, PPID: d.PPID, User: d.User, TTY: "?", Stat: "Ssl",
				Cmd: d.Comm, Args: d.Args, VSZKB: d.VSZKB, RSSKB: d.RSSKB, CPU: d.CPU, Start: d.Started,
			})
		}
	}
	if e.pg != nil {
		for _, d := range e.pg.Daemons() {
			procs = append(procs, unixcmd.Proc{
				PID: d.PID, PPID: d.PPID, User: d.User, TTY: "?", Stat: "Ss",
				Cmd: d.Comm, Args: d.Args, VSZKB: d.VSZKB, RSSKB: d.RSSKB, CPU: d.CPU, Start: d.Started,
			})
		}
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		procs = append(procs, unixcmd.Proc{
			PID: vp.PID, PPID: vp.PPID, User: vp.User, TTY: "?", Stat: "Sl",
			Cmd: vp.Cmd, Args: vp.Args, VSZKB: 42180, RSSKB: 14210, Start: time.Now().UTC(),
		})
	}
	return append(procs, unixcmd.SessionProcs(p, 912, "sshd-session", 12840, 5120, 7210, 3180)...)
}

var lscpuLines = []string{
	"Architecture:                            x86_64",
	"  CPU op-mode(s):                        32-bit, 64-bit",
	"  Address sizes:                         52 bits physical, 57 bits virtual",
	"  Byte Order:                            Little Endian",
	"CPU(s):                                  128",
	"  On-line CPU(s) list:                   0-127",
	"Vendor ID:                               AuthenticAMD",
	"  Model name:                            AMD Ryzen Threadripper 9980X 64-Cores",
	"    CPU family:                          26",
	"    Model:                               8",
	"    Thread(s) per core:                  2",
	"    Core(s) per socket:                  64",
	"    Socket(s):                           1",
	"    Stepping:                            1",
	"    Microcode version:                   0xb008121",
	"    Frequency boost:                     enabled",
	"    CPU(s) scaling MHz:                  40%",
	"    CPU max MHz:                         5476.2891",
	"    CPU min MHz:                         1220.6190",
	"    BogoMIPS:                            6392.15",
	"    Flags:                               " + cpuFlags,
	"Virtualization features:",
	"  Virtualization:                        AMD-V",
	"Caches (sum of all):",
	"  L1d:                                   3 MiB (64 instances)",
	"  L1i:                                   2 MiB (64 instances)",
	"  L2:                                    64 MiB (64 instances)",
	"  L3:                                    256 MiB (8 instances)",
	"NUMA:",
	"  NUMA node(s):                          1",
	"  NUMA node0 CPU(s):                     0-127",
	"Vulnerabilities:",
	"  Gather data sampling:                  Not affected",
	"  Ghostwrite:                            Not affected",
	"  Indirect target selection:             Not affected",
	"  Itlb multihit:                         Not affected",
	"  L1tf:                                  Not affected",
	"  Mds:                                   Not affected",
	"  Meltdown:                              Not affected",
	"  Mmio stale data:                       Not affected",
	"  Old microcode:                         Not affected",
	"  Reg file data sampling:                Not affected",
	"  Retbleed:                              Not affected",
	"  Spec rstack overflow:                  Mitigation; IBPB on context switch",
	"  Spec store bypass:                     Mitigation; Speculative Store Bypass disabled via prctl",
	"  Spectre v1:                            Mitigation; usercopy/swapgs barriers and __user pointer sanitization",
	"  Spectre v2:                            Mitigation; Enhanced / Automatic IBRS; IBPB conditional; STIBP always-on; PBRSB-eIBRS Not affected; BHI Not affected",
	"  Srbds:                                 Not affected",
	"  Tsa:                                   Vulnerable: No microcode",
	"  Tsx async abort:                       Not affected",
	"  Vmscape:                               Mitigation; IBPB before exit to userspace",
}

var pciDevices = []unixcmd.PCIDevice{
	{Slot: "00:00.0", Class: "Host bridge", ClassID: "0600", Desc: "Advanced Micro Devices, Inc. [AMD] Turin Root Complex", ID: "1022:153a"},
	{Slot: "00:00.2", Class: "IOMMU", ClassID: "0806", Desc: "Advanced Micro Devices, Inc. [AMD] Turin IOMMU (rev 01)", ID: "1022:153b"},
	{Slot: "00:14.0", Class: "SMBus", ClassID: "0c05", Desc: "Advanced Micro Devices, Inc. [AMD] FCH SMBus Controller (rev 71)", ID: "1022:790b", Driver: "piix4_smbus"},
	{Slot: "00:14.3", Class: "ISA bridge", ClassID: "0601", Desc: "Advanced Micro Devices, Inc. [AMD] FCH LPC Bridge (rev 51)", ID: "1022:790e"},
	{Slot: "01:00.0", Class: "VGA compatible controller", ClassID: "0300", Desc: "NVIDIA Corporation GB202GL [RTX PRO 6000 Blackwell Workstation Edition] (rev a1)", ID: "10de:2bb1", Driver: "nvidia"},
	{Slot: "01:00.1", Class: "Audio device", ClassID: "0403", Desc: "NVIDIA Corporation GB202 High Definition Audio Controller (rev a1)", ID: "10de:22e8", Driver: "snd_hda_intel"},
	{Slot: "41:00.4", Class: "USB controller", ClassID: "0c03", Desc: "Advanced Micro Devices, Inc. [AMD] Turin USB 3.1 xHCI (rev da)", ID: "1022:1557", Driver: "xhci_hcd"},
	{Slot: "61:00.0", Class: "Non-Volatile memory controller", ClassID: "0108", Desc: "Samsung Electronics Co Ltd NVMe SSD Controller SM981/PM981/PM983", ID: "144d:a808", Driver: "nvme"},
	{Slot: "64:00.0", Class: "Ethernet controller", ClassID: "0200", Desc: "Aquantia Corp. AQC113C NBase-T/IEEE 802.3an Ethernet Controller [Marvell Scalable mGig] (rev 03)", ID: "1d6a:04c0", Driver: "atlantic"},
	{Slot: "65:00.0", Class: "Network controller", ClassID: "0280", Desc: "Qualcomm Technologies, Inc NCM8x5/WCN785x Wi-Fi 7(802.11be) 320MHz 2x2 [FastConnect 7800] (rev 01)", ID: "17cb:1107", Driver: "ath12k_pci"},
	{Slot: "67:00.0", Class: "Ethernet controller", ClassID: "0200", Desc: "Aquantia Corp. AQC113C NBase-T/IEEE 802.3an Ethernet Controller [Marvell Scalable mGig] (rev 03)", ID: "1d6a:04c0", Driver: "atlantic"},
	{Slot: "6a:00.0", Class: "USB controller", ClassID: "0c03", Desc: "Intel Corporation Thunderbolt 4 NHI [Maple Ridge 4C 2020]", ID: "8086:1137", Driver: "thunderbolt"},
	{Slot: "78:00.0", Class: "Non-Volatile memory controller", ClassID: "0108", Desc: "Sandisk Corp WD PC SN8050S / WD_BLACK SN8100 NVMe SSD", ID: "15b7:5050", Driver: "nvme"},
	{Slot: "a9:00.5", Class: "Encryption controller", ClassID: "1080", Desc: "Advanced Micro Devices, Inc. [AMD] Turin CCP/ASP", ID: "1022:1537", Driver: "ccp"},
	{Slot: "c1:00.0", Class: "Non-Volatile memory controller", ClassID: "0108", Desc: "Sandisk Corp WD PC SN8050S / WD_BLACK SN8100 NVMe SSD", ID: "15b7:5050", Driver: "nvme"},
}

var dmesgLines = []string{
	"[    0.000000] " + kernelBuildLine,
	"[    0.000000] Command line: initrd=\\d4684d304a154317a8cf2ee713d263b1\\" + kernelRelease + "\\initrd nvme_load=YES nowatchdog rw root=UUID=45ae3972-aa2f-46fc-b86a-69c5aa908a9c",
	"[    0.000000] DMI: Gigabyte Technology Co., Ltd. TRX50 AI TOP/TRX50 AI TOP, BIOS F12g 03/31/2026",
	"[    0.214812] smpboot: CPU0: AMD Ryzen Threadripper 9980X 64-Cores (family: 0x1a, model: 0x8, stepping: 0x1)",
	"[    0.482190] smp: Brought up 1 node, 128 CPUs",
	"[    1.128404] nvme nvme2: pci function 0000:c1:00.0",
	"[    1.132811] nvme nvme1: pci function 0000:78:00.0",
	"[    1.138004] nvme nvme0: pci function 0000:61:00.0",
	"[    2.441920] EXT4-fs (nvme2n1p2): mounted filesystem 45ae3972-aa2f-46fc-b86a-69c5aa908a9c r/w with ordered data mode.",
	"[    4.812440] ZFS: Loaded module v2.3.5-1, ZFS pool version 5000, ZFS filesystem version 5",
	"[    5.904112] nvidia: loading out-of-tree module taints kernel.",
	"[    6.210440] NVRM: loading NVIDIA UNIX Open Kernel Module for x86_64  620.73.04  Release Build",
	"[    7.104810] atlantic 0000:64:00.0 eno1: renamed from eth0",
}

func cmdLsblk(_ context.Context, p *shell.Proc) int {
	p.Printf(`NAME        MAJ:MIN RM   SIZE RO TYPE MOUNTPOINTS
sr0          11:0    1  1024M  1 rom  
nvme2n1     259:0    0   3.6T  0 disk 
|-nvme2n1p1 259:2    0     2G  0 part /efi
` + "`" + `-nvme2n1p2 259:3    0   3.6T  0 part /
nvme1n1     259:1    0   7.3T  0 disk 
|-nvme1n1p1 259:4    0   7.3T  0 part 
` + "`" + `-nvme1n1p9 259:5    0     8M  0 part 
nvme0n1     259:6    0 931.5G  0 disk 
|-nvme0n1p1 259:7    0   256M  0 part 
|-nvme0n1p2 259:8    0 931.3G  0 part 
` + "`" + `-nvme0n1p9 259:9    0     8M  0 part 
`)
	return 0
}

func cmdLsusb(_ context.Context, p *shell.Proc) int {
	p.Printf(`Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub
Bus 002 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub
Bus 003 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub
Bus 004 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub
Bus 007 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub
Bus 007 Device 002: ID 0bda:5411 Realtek Semiconductor Corp. RTS5411 Hub
Bus 007 Device 003: ID 0414:a00b Giga-Byte Technology Co., Ltd USB Audio
Bus 007 Device 004: ID 048d:5711 Integrated Technology Express, Inc. GIGABYTE Device 
Bus 007 Device 006: ID 0489:e10d Foxconn / Hon Hai 
Bus 008 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub
`)
	return 0
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	human, showType, posix := false, false, false
	var targets []string
	endOpts := false
	for _, arg := range p.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(arg, "--") {
			switch arg {
			case "--human-readable":
				human = true
			case "--print-type":
				showType = true
			case "--portability":
				posix = true
			default:
			}
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for ci := 1; ci < len(arg); ci++ {
				switch arg[ci] {
				case 'h':
					human = true
				case 'T':
					showType = true
				case 'k':
					human = false
				case 'P':
					posix = true
				default:
				}
			}
			continue
		}
		targets = append(targets, arg)
	}
	type row struct {
		fs, typ, kb, usedKB, availKB, hSize, hUsed, hAvail, pct, mnt string
	}
	rows := []row{
		{"/dev/nvme2n1p2", "ext4", "3842485156", "2734647480", "912575328", "3.6T", "2.6T", "871G", "75%", "/"},
		{"devtmpfs", "devtmpfs", "4096", "0", "4096", "4.0M", "0", "4.0M", "0%", "/dev"},
		{"tmpfs", "tmpfs", "131603040", "69008", "131534032", "126G", "68M", "126G", "1%", "/dev/shm"},
		{"tmpfs", "tmpfs", "52641216", "2476", "52638740", "51G", "2.5M", "51G", "1%", "/run"},
		{"tmpfs", "tmpfs", "16777216", "20660", "16756556", "16G", "21M", "16G", "1%", "/tmp"},
		{"/dev/nvme2n1p1", "vfat", "2093048", "534868", "1558180", "2.0G", "523M", "1.5G", "26%", "/efi"},
		{"evo", "zfs", "862262784", "546561024", "315701760", "823G", "522G", "302G", "64%", "/data"},
		{"evo/vllm", "zfs", "354325632", "38623872", "315701760", "338G", "37G", "302G", "11%", "/data/vllm"},
		{"tank/pgdata", "zfs", "7486832640", "6354370560", "1132462080", "7.2T", "6.1T", "1.1T", "85%", "/var/lib/postgres/data"},
	}

	var selected []row
	exitCode := 0
	if len(targets) > 0 {
		for _, tgt := range targets {
			absPath := p.Abs(tgt)
			if _, err := p.Sh.FS.Stat(absPath); err != nil {
				p.Errorf("df: %s: No such file or directory", tgt)
				exitCode = 1
				continue
			}
			bestIdx := -1
			bestLen := -1
			for idx := range rows {
				mp := rows[idx].mnt
				if absPath == mp || mp == "/" || strings.HasPrefix(absPath, mp+"/") {
					if len(mp) > bestLen {
						bestIdx = idx
						bestLen = len(mp)
					}
				}
			}
			if bestIdx >= 0 {
				selected = append(selected, rows[bestIdx])
			}
		}
		if len(selected) == 0 {
			return exitCode
		}
	} else {
		selected = rows
	}

	sizeHdr, useHdr := "1K-blocks", "Use%"
	if posix {
		sizeHdr, useHdr = "1024-blocks", "Capacity"
	}
	switch {
	case human && showType:
		p.Printf("Filesystem      Type      Size  Used Avail %s Mounted on\n", useHdr)
		for _, r := range selected {
			p.Printf("%-15s %-9s %4s %5s %5s %4s %s\n", r.fs, r.typ, r.hSize, r.hUsed, r.hAvail, r.pct, r.mnt)
		}
	case human:
		p.Printf("Filesystem      Size  Used Avail %s Mounted on\n", useHdr)
		for _, r := range selected {
			p.Printf("%-15s %4s %5s %5s %4s %s\n", r.fs, r.hSize, r.hUsed, r.hAvail, r.pct, r.mnt)
		}
	case showType:
		p.Printf("Filesystem     Type       %s       Used  Available %s Mounted on\n", sizeHdr, useHdr)
		for _, r := range selected {
			p.Printf("%-14s %-8s %11s %10s %10s %4s %s\n", r.fs, r.typ, r.kb, r.usedKB, r.availKB, r.pct, r.mnt)
		}
	default:
		p.Printf("Filesystem       %s       Used  Available %s Mounted on\n", sizeHdr, useHdr)
		for _, r := range selected {
			p.Printf("%-15s %10s %10s %10s %4s %s\n", r.fs, r.kb, r.usedKB, r.availKB, r.pct, r.mnt)
		}
	}
	return exitCode
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 && p.Sh.FS.User != "root" {
		p.Errorf("mount: must be superuser to use mount")
		return 32
	}
	data, err := p.Sh.FS.ReadFile("/proc/mounts")
	if err != nil {
		return 1
	}
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) >= 4 {
			p.Printf("%s on %s type %s (%s)\n", f[0], f[1], f[2], f[3])
		}
	}
	return 0
}

func cmdFindmnt(_ context.Context, p *shell.Proc) int {
	raw := false
	for _, a := range p.Args[1:] {
		if strings.HasPrefix(a, "-") && (strings.Contains(a, "r") || strings.Contains(a, "n")) {
			raw = true
		}
	}
	if !raw {
		p.Printf("TARGET                           SOURCE          FSTYPE OPTIONS\n")
	}
	data, err := p.Sh.FS.ReadFile("/proc/mounts")
	if err != nil {
		return 1
	}
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) >= 4 {
			if raw {
				p.Printf("%s %s %s %s\n", f[1], f[0], f[2], f[3])
			} else {
				p.Printf("%-32s %-15s %-6s %s\n", f[1], f[0], f[2], f[3])
			}
		}
	}
	return 0
}

func cmdBlkid(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		return 0
	}
	p.Printf(`/dev/nvme2n1p2: LABEL="endeavouros" UUID="45ae3972-aa2f-46fc-b86a-69c5aa908a9c" BLOCK_SIZE="4096" TYPE="ext4" PARTLABEL="endeavouros" PARTUUID="0ea183c1-6c7d-4d95-a720-fb3d04e49487"
/dev/nvme2n1p1: UUID="8592-4B92" BLOCK_SIZE="512" TYPE="vfat" PARTLABEL="EFI" PARTUUID="73482a28-e773-483f-a3c8-7a74bc530cf9"
/dev/nvme0n1p2: LABEL="evo" UUID="17894741354409727582" BLOCK_SIZE="512" TYPE="zfs_member" PARTLABEL="zfs"
/dev/nvme1n1p1: LABEL="tank" UUID="3123197278063054574" BLOCK_SIZE="4096" TYPE="zfs_member" PARTLABEL="zfs-510e5089d5aa31ea"
`)
	return 0
}

func cmdFdisk(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("fdisk: cannot open /dev/nvme2n1: Permission denied")
		return 1
	}
	p.Printf(`Disk /dev/nvme2n1: 3.64 TiB, 4000787030016 bytes, 7814037168 sectors
Disk model: WD_BLACK SN8100 4000GB
Units: sectors of 1 * 512 = 512 bytes
Sector size (logical/physical): 512 bytes / 512 bytes
Disklabel type: gpt

Device           Start        End    Sectors Size Type
/dev/nvme2n1p1    4096    4198399    4194304   2G EFI System
/dev/nvme2n1p2 4198400 7814037101 7809838702 3.6T Linux filesystem

Disk /dev/nvme1n1: 7.28 TiB, 8001563222016 bytes, 15628053168 sectors
Disk model: WD_BLACK SN8100 HS 8000GB
Disklabel type: gpt

Device               Start         End     Sectors Size Type
/dev/nvme1n1p1        2048 15628036095 15628034048 7.3T ZFS pool member
/dev/nvme1n1p9 15628036096 15628052479       16384   8M Solaris reserved 1

Disk /dev/nvme0n1: 931.51 GiB, 1000204886016 bytes, 1953525168 sectors
Disk model: Samsung SSD 970 EVO Plus 1TB
Disklabel type: gpt

Device              Start        End    Sectors   Size Type
/dev/nvme0n1p1        256     524543     524288   256M EFI System
/dev/nvme0n1p2     524544 1953508750 1952984207 931.3G ZFS pool member
/dev/nvme0n1p9 1953508751 1953525134      16384     8M Solaris reserved 1
`)
	return 0
}

func cmdSwapon(_ context.Context, _ *shell.Proc) int {
	// galadriel has no swap configured.
	return 0
}

func cmdZpool(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("missing command\nusage: zpool command args ...")
		return 2
	}
	switch p.Args[1] {
	case "status":
		if slices.Contains(p.Args[2:], "-x") {
			p.Printf("all pools are healthy\n")
			return 0
		}
		p.Printf(`  pool: evo
 state: ONLINE
config:

	NAME                                                 STATE     READ WRITE CKSUM
	evo                                                  ONLINE       0     0     0
	  nvme-Samsung_SSD_970_EVO_Plus_1TB_S4P4NF0M539227A  ONLINE       0     0     0

errors: No known data errors

  pool: tank
 state: ONLINE
  scan: resilvered 3.47T in 00:56:53 with 0 errors on Wed Oct 28 12:41:48 2026
config:

	NAME                                           STATE     READ WRITE CKSUM
	tank                                           ONLINE       0     0     0
	  nvme-WD_BLACK_SN8100_HS_8000GB_25411S800107  ONLINE       0     0     0

errors: No known data errors
`)
		return 0
	case "list":
		p.Printf("NAME   SIZE  ALLOC   FREE  CKPOINT  EXPANDSZ   FRAG    CAP  DEDUP    HEALTH  ALTROOT\n")
		p.Printf("evo    928G   598G   330G        -         -    12%%    64%%  1.00x    ONLINE  -\n")
		p.Printf("tank  7.27T  6.07T  1.20T        -         -    18%%    83%%  1.00x    ONLINE  -\n")
		return 0
	default:
		p.Errorf("zpool: unrecognized command '%s'", p.Args[1])
		return 2
	}
}

func cmdZfs(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("missing command\nusage: zfs command args ...")
		return 2
	}
	if p.Args[1] == "list" {
		p.Printf("NAME              USED  AVAIL  REFER  MOUNTPOINT\n")
		p.Printf("evo               598G   301G   521G  /data\n")
		p.Printf("evo/vllm         36.8G   301G  36.8G  /data/vllm\n")
		p.Printf("tank             6.07T  1.07T    96K  /mnt/tank\n")
		p.Printf("tank/pgdata      6.07T  1.07T  6.06T  /var/lib/postgres/data\n")
		p.Printf("tank/pgdata/wal  4.43G  1.07T  4.43G  /var/lib/postgres/data/pg_wal\n")
		return 0
	}
	p.Errorf("zfs: unrecognized command '%s'", p.Args[1])
	return 2
}

func cmdSensors(_ context.Context, p *shell.Proc) int {
	p.Printf(`eno1-pci-6400
Adapter: PCI adapter
PHY Temperature:  +47.0 C  
MAC Temperature:  +47.0 C  

nvme-pci-6100
Adapter: PCI adapter
Composite:    +60.9 C  (low  = -273.1 C, high = +84.8 C)
                       (crit = +84.8 C)
Sensor 1:     +60.9 C  (low  = -273.1 C, high = +65261.8 C)
Sensor 2:     +62.9 C  (low  = -273.1 C, high = +65261.8 C)

nvme-pci-c100
Adapter: PCI adapter
Composite:    +60.9 C  (low  = -273.1 C, high = +89.8 C)
                       (crit = +93.8 C)
Sensor 1:     +75.8 C  (low  = -273.1 C, high = +65261.8 C)
Sensor 2:     +58.9 C  (low  = -273.1 C, high = +65261.8 C)

enp103s0-pci-6700
Adapter: PCI adapter
PHY Temperature:  +45.0 C  
MAC Temperature:  +45.0 C  

k10temp-pci-00c3
Adapter: PCI adapter
Tctl:         +54.1 C  

nvme-pci-7800
Adapter: PCI adapter
Composite:    +50.9 C  (low  = -273.1 C, high = +89.8 C)
                       (crit = +93.8 C)
Sensor 1:     +75.8 C  (low  = -273.1 C, high = +65261.8 C)
Sensor 2:     +50.9 C  (low  = -273.1 C, high = +65261.8 C)
`)
	return 0
}

func cmdNvcc(_ context.Context, p *shell.Proc) int {
	p.Printf(`nvcc: NVIDIA (R) Cuda compiler driver
Copyright (c) 2005-2026 NVIDIA Corporation
Built on Mon_Oct_12_19:25:48_PDT_2026
Cuda compilation tools, release 13.5, V13.5.37
Build cuda_13.5.r13.5/compiler.39125733_0
`)
	return 0
}

func cmdGCC(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--version") || slices.Contains(p.Args[1:], "-v") {
		p.Printf("gcc (GCC) 16.2.1 20260810\nCopyright (C) 2026 Free Software Foundation, Inc.\n")
		return 0
	}
	p.Errorf("gcc: fatal error: no input files\ncompilation terminated.")
	return 1
}

func cmdClang(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--version") {
		p.Printf("clang version 23.1.5\nTarget: x86_64-pc-linux-gnu\nThread model: posix\n")
		return 0
	}
	p.Errorf("clang: error: no input files")
	return 1
}

func cmdGo(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "version" {
		p.Printf("go version go1.27.4-X:nodwarf5 linux/amd64\n")
		return 0
	}
	p.Printf("Go is a tool for managing Go source code.\n")
	return 0
}

func cmdRustc(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--version") || slices.Contains(p.Args[1:], "-V") {
		p.Printf("rustc 1.100.0 (0ef1bc386 2026-11-09) (Arch Linux rust 1:1.100.0-1)\n")
		return 0
	}
	p.Errorf("error: no input filename given")
	return 1
}

type archPkg struct {
	name, version, desc, size string
}

var archPackages = []archPkg{
	{"amd-ucode", "20261124-1", "Microcode update image for AMD CPUs", "104.00 KiB"},
	{"archlinux-keyring", "20260909-1", "Arch Linux PGP keyring", "1.64 MiB"},
	{"base", "3-3", "Minimal package set to define a basic Arch Linux installation", "0.00 B"},
	{"base-devel", "1-2", "Basic tools to build Arch Linux packages", "0.00 B"},
	{"bash", "5.3.20-1", "The GNU Bourne Again shell", "8.62 MiB"},
	{"clang", "23.1.5-1", "C language family frontend for LLVM", "245.10 MiB"},
	{"containerd", "1.7.28-1", "An open and reliable container runtime", "104.20 MiB"},
	{"coreutils", "9.8-1", "The basic file, shell and text manipulation utilities of the GNU operating system", "17.42 MiB"},
	{"cronie", "1.7.2-1", "Daemon that runs specified programs at scheduled times", "242.00 KiB"},
	{"cuda", "13.5.0-1", "NVIDIA's GPU programming toolkit", "5.84 GiB"},
	{"curl", "8.14.1-1", "Command line tool and library for transferring data with URLs", "2.18 MiB"},
	{"docker", "1:28.5.1-1", "Pack, ship and run any application as a lightweight container", "118.40 MiB"},
	{"docker-buildx", "0.27.0-1", "Docker CLI plugin for extended build capabilities with BuildKit", "64.20 MiB"},
	{"docker-compose", "2.39.2-1", "Fast, isolated development environments using Docker", "68.50 MiB"},
	{"dracut", "113_eos-1", "An event driven initramfs infrastructure", "1.82 MiB"},
	{"endeavouros-keyring", "20231222-1", "EndeavourOS PGP keyring", "24.00 KiB"},
	{"endeavouros-mirrorlist", "26.10-1", "EndeavourOS mirrorlist", "12.00 KiB"},
	{"eos-hooks", "1.16.3-1", "EndeavourOS pacman hooks", "18.00 KiB"},
	{"fish", "4.9.3-1", "Smart and user friendly shell intended mostly for interactive use", "15.40 MiB"},
	{"gcc", "16.2.1+r23+gd564253eb6c8-1", "The GNU Compiler Collection - C and C++ frontends", "218.60 MiB"},
	{"glibc", "2.44+r78+gfcfb867c58ab-1", "GNU C Library", "48.12 MiB"},
	{"go", "2:1.27.4-1", "Core compiler tools for the Go programming language", "236.40 MiB"},
	{"linux", "7.3.6.arch1-1", "The Linux kernel and modules", "162.40 MiB"},
	{"linux-lts", "6.18.65-1", "The LTS Linux kernel and modules", "156.13 MiB"},
	{"linux-lts-headers", "6.18.65-1", "Headers and scripts for building modules for the LTS Linux kernel", "128.50 MiB"},
	{"lm_sensors", "1:3.6.0.r41.g31d1f125-3", "Collection of user space tools for general SMBus access and hardware monitoring", "482.00 KiB"},
	{"networkmanager", "1.54.0-1", "Network connection manager and user applications", "22.10 MiB"},
	{"nvidia-container-toolkit", "1.17.8-1", "NVIDIA container runtime toolkit", "18.40 MiB"},
	{"nvidia-open", "620.73.04-2", "NVIDIA open kernel modules", "9.40 MiB"},
	{"nvidia-open-lts", "620.73.04-2", "NVIDIA open kernel modules for linux-lts", "9.40 MiB"},
	{"nvidia-utils", "620.73.04-1", "NVIDIA drivers utilities", "684.20 MiB"},
	{"opendoas", "6.8.2-3", "Run commands as super user or another user", "54.00 KiB"},
	{"openssh", "10.6p2-1", "SSH protocol implementation for remote login, command execution and file transfer", "5.94 MiB"},
	{"pacman", "7.1.0.r9.g54d9411-4", "A library-based package manager with dependency support", "4.88 MiB"},
	{"postgresql", "18.7-1", "Sophisticated object-relational DBMS", "48.32 MiB"},
	{"procps-ng", "4.0.5-3", "Utilities for monitoring your system and its processes", "2.41 MiB"},
	{"python", "3.14.10-1", "The Python programming language", "74.80 MiB"},
	{"runc", "1.3.2-1", "CLI tool for managing OCI compliant containers", "12.40 MiB"},
	{"rust", "1:1.100.0-1", "Systems programming language focused on safety, speed and concurrency", "384.20 MiB"},
	{"sudo", "1.9.17.p2-7", "Give certain users the ability to run some commands as root", "6.24 MiB"},
	{"systemd", "262.2-1", "system and service manager", "31.40 MiB"},
	{"wget", "1.25.0-2", "Network utility to retrieve files from the Web", "3.28 MiB"},
	{"yay", "13.1.0-1", "Yet another yogurt. Pacman wrapper and AUR helper written in go.", "9.12 MiB"},
	{"zfs-dkms", "2.3.5-1", "Kernel modules for the Zettabyte File System.", "84.10 MiB"},
	{"zfs-utils", "2.3.5-1", "Userspace utilities for the Zettabyte File System.", "14.20 MiB"},
}

func findArchPkg(name string) (archPkg, bool) {
	for _, p := range archPackages {
		if p.name == name {
			return p, true
		}
	}
	return archPkg{}, false
}

func cmdPacman(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Errorf("error: no operation specified (use -h for help)")
		return 1
	}
	op := p.Args[1]
	rest := p.Args[2:]
	switch {
	case op == "-V" || op == "--version":
		p.Printf("\n .--.                  Pacman v7.1.0 - libalpm v16.0.1\n/ _.-' .-.  .-.  .-.   Copyright (C) 2006-2025 Pacman Development Team\n\\  '-. '-'  '-'  '-'   Copyright (C) 2002-2006 Judd Vinet\n '--'\n")
		return 0
	case op == "-h" || op == "--help":
		p.Printf("usage:  pacman <operation> [...]\noperations:\n    pacman {-h --help}\n    pacman {-V --version}\n    pacman {-Q --query}   [options] [package(s)]\n    pacman {-S --sync}    [options] [package(s)]\n    pacman {-R --remove}  [options] <package(s)>\n")
		return 0
	case strings.HasPrefix(op, "-Q"):
		return runPacmanQuery(p, op, rest)
	case strings.HasPrefix(op, "-S"):
		if strings.Contains(op, "s") {
			term := strings.ToLower(strings.Join(rest, " "))
			for _, pkg := range archPackages {
				if term == "" || strings.Contains(pkg.name, term) || strings.Contains(strings.ToLower(pkg.desc), term) {
					p.Printf("extra/%s %s [installed]\n    %s\n", pkg.name, pkg.version, pkg.desc)
				}
			}
			return 0
		}
		if p.Sh.FS.User != "root" {
			p.Errorf("error: you cannot perform this operation unless you are root.")
			return 1
		}
		sleepJitter(ctx, 120, 260)
		p.Printf(":: Synchronizing package databases...\n endeavouros is up to date\n core is up to date\n extra is up to date\n multilib is up to date\n")
		if strings.Contains(op, "u") {
			p.Printf(":: Starting full system upgrade...\n there is nothing to do\n")
		}
		return 0
	case strings.HasPrefix(op, "-R"):
		if p.Sh.FS.User != "root" {
			p.Errorf("error: you cannot perform this operation unless you are root.")
			return 1
		}
		p.Printf("checking dependencies...\n")
		return 0
	default:
		p.Errorf("error: invalid option '%s'", op)
		return 1
	}
}

func runPacmanQuery(p *shell.Proc, op string, rest []string) int {
	info := strings.Contains(op, "i")
	search := strings.Contains(op, "s")
	var targets []string
	for _, a := range rest {
		if !strings.HasPrefix(a, "-") {
			targets = append(targets, a)
		}
	}
	if search {
		term := strings.ToLower(strings.Join(targets, " "))
		for _, pkg := range archPackages {
			if term == "" || strings.Contains(pkg.name, term) || strings.Contains(strings.ToLower(pkg.desc), term) {
				p.Printf("local/%s %s\n    %s\n", pkg.name, pkg.version, pkg.desc)
			}
		}
		return 0
	}
	if len(targets) == 0 {
		for _, pkg := range archPackages {
			if info {
				printPacmanInfo(p, pkg)
			} else {
				p.Printf("%s %s\n", pkg.name, pkg.version)
			}
		}
		return 0
	}
	rc := 0
	for _, t := range targets {
		pkg, ok := findArchPkg(t)
		if !ok {
			p.Errorf("error: package '%s' was not found", t)
			rc = 1
			continue
		}
		if info {
			printPacmanInfo(p, pkg)
		} else {
			p.Printf("%s %s\n", pkg.name, pkg.version)
		}
	}
	return rc
}

func printPacmanInfo(p *shell.Proc, pkg archPkg) {
	p.Printf(`Name            : %s
Version         : %s
Description     : %s
Architecture    : x86_64
Installed Size  : %s
Install Reason  : Explicitly installed
Validated By    : Signature

`, pkg.name, pkg.version, pkg.desc, pkg.size)
}

func cmdYay(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && (p.Args[1] == "--version" || p.Args[1] == "-V") {
		p.Printf("yay v13.1.0 - libalpm v16.0.1\n")
		return 0
	}
	if len(p.Args) == 1 {
		if p.Sh.FS.User == "root" {
			p.Errorf(" -> Avoid running yay as root/sudo.")
			return 1
		}
		p.Printf(":: Synchronizing package databases...\n there is nothing to do\n")
		return 0
	}
	return cmdPacman(ctx, p)
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	args := p.Args[1:]
	brief := false
	var rest []string
	for _, a := range args {
		if a == "-br" || a == "-brief" {
			brief = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		rest = append(rest, a)
	}
	sub := "addr"
	if len(rest) > 0 {
		sub = rest[0]
	}
	switch {
	case strings.HasPrefix(sub, "r"):
		p.Printf("default via %s dev eno1 proto dhcp src %s metric 100 \n", e.Config.Gateway, e.Config.IPv4)
		p.Printf("%s/24 dev eno1 proto kernel scope link src %s metric 100 \n", subnetPrefix(e.Config.IPv4), e.Config.IPv4)
		p.Printf("172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 \n")
		return 0
	case brief:
		p.Printf("lo               UNKNOWN        127.0.0.1/8 ::1/128 \n")
		p.Printf("eno1             UP             %s/24 %s \n", e.Config.IPv4, defaultIPv6)
		p.Printf("enp103s0         DOWN           \n")
		p.Printf("wlan0            DOWN           \n")
		p.Printf("docker0          UP             172.17.0.1/16 \n")
		return 0
	default:
		p.Printf(`1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
    inet6 ::1/128 scope host noprefixroute 
       valid_lft forever preferred_lft forever
2: eno1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000
    link/ether %s brd ff:ff:ff:ff:ff:ff
    inet %s/24 brd %s scope global dynamic noprefixroute eno1
       valid_lft 71240sec preferred_lft 71240sec
    inet6 %s scope link noprefixroute 
       valid_lft forever preferred_lft forever
3: enp103s0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc mq state DOWN group default qlen 1000
    link/ether 74:56:3c:8a:41:0a brd ff:ff:ff:ff:ff:ff
4: wlan0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN group default qlen 1000
    link/ether 9c:29:76:3e:11:42 brd ff:ff:ff:ff:ff:ff
5: docker0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP group default
    link/ether 02:42:ac:11:00:01 brd ff:ff:ff:ff:ff:ff
    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0
       valid_lft forever preferred_lft forever
`, defaultMAC, e.Config.IPv4, broadcastAddr(e.Config.IPv4), defaultIPv6)
		return 0
	}
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	p.Printf("Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n")
	p.Printf("tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*     users:((\"sshd\",pid=912,fd=3))\n")
	p.Printf("tcp   LISTEN 0      4096         0.0.0.0:2375      0.0.0.0:*     users:((\"dockerd\",pid=%d,fd=5))\n", dockerdPID)
	p.Printf("tcp   LISTEN 0      200          0.0.0.0:5432      0.0.0.0:*     users:((\"postgres\",pid=%d,fd=6))\n", pgPID)
	p.Printf("tcp   LISTEN 0      2048         0.0.0.0:8000      0.0.0.0:*     users:((\"vllm\",pid=%d,fd=18))\n", vllmPID)
	p.Printf("tcp   LISTEN 0      511          0.0.0.0:6379      0.0.0.0:*     users:((\"redis-server\",pid=%d,fd=7))\n", redisPID)
	p.Printf("tcp   LISTEN 0      4096               *:8888            *:*     users:((\"llm-router\",pid=4720,fd=8))\n")
	p.Printf("tcp   LISTEN 0      128             [::]:22           [::]:*     users:((\"sshd\",pid=912,fd=4))\n")
	p.Printf("tcp   LISTEN 0      511             [::]:6379         [::]:*     users:((\"redis-server\",pid=%d,fd=6))\n", redisPID)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (only servers)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      912/sshd\n")
	p.Printf("tcp        0      0 0.0.0.0:2375            0.0.0.0:*               LISTEN      %d/dockerd\n", dockerdPID)
	p.Printf("tcp        0      0 0.0.0.0:5432            0.0.0.0:*               LISTEN      %d/postgres\n", pgPID)
	p.Printf("tcp        0      0 0.0.0.0:8000            0.0.0.0:*               LISTEN      %d/vllm\n", vllmPID)
	p.Printf("tcp        0      0 0.0.0.0:6379            0.0.0.0:*               LISTEN      %d/redis-server\n", redisPID)
	p.Printf("tcp6       0      0 :::22                   :::*                    LISTEN      912/sshd\n")
	p.Printf("tcp6       0      0 :::6379                 :::*                    LISTEN      %d/redis-server\n", redisPID)
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf(`eno1: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet %s  netmask %s  broadcast %s
        ether %s  txqueuelen 1000  (Ethernet)

lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
        loop  txqueuelen 1000  (Local Loopback)
`, e.Config.IPv4, defaultNetmask, broadcastAddr(e.Config.IPv4), defaultMAC)
	return 0
}

func (e *Env) cmdSystemctl(ctx context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "--version") {
		p.Printf("systemd 262 (262.2-1-arch)\n+PAM +AUDIT -SELINUX +APPARMOR -IMA +IPE +SMACK +SECCOMP +GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 +PWQUALITY +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD +BPF_FRAMEWORK +BTF +UTMP +LIBARCHIVE\n")
		return 0
	}
	return debianriscv.RunSystemctl(ctx, p, e.Config.Hostname, e.Units)
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	now := time.Now().UTC()
	jump := env.SubnetJumpIP(e.Config.IPv4, "10.18.4.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", p.Sh.FS.User, jump, now.Add(-2*time.Hour).Format("Mon Jan _2 15:04"))
	p.Printf("%-8s pts/0        %-16s %s - %s  (02:14)\n", "alex", jump, now.Add(-26*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-23*time.Hour-46*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\n", kernelRelease, e.BootTime.Format("Mon Jan _2 15:04"))
	p.Printf("wtmp begins %s\n", e.BootTime.AddDate(0, -2, 0).Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func subnetPrefix(ip string) string {
	if i := strings.LastIndexByte(ip, '.'); i > 0 {
		return ip[:i] + ".0"
	}
	return "10.18.4.0"
}

func broadcastAddr(ip string) string {
	if i := strings.LastIndexByte(ip, '.'); i > 0 {
		return ip[:i] + ".255"
	}
	return "10.18.4.255"
}
