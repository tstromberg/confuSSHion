package raspios

import (
	"context"
	"maps"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

var (
	lscpuLines = []string{
		"Architecture:            aarch64",
		"  CPU op-mode(s):        32-bit, 64-bit",
		"  Byte Order:            Little Endian",
		"CPU(s):                  4",
		"  On-line CPU(s) list:   0-3",
		"Vendor ID:               ARM",
		"  Model name:            Cortex-A76",
		"    Model:               1",
		"    Thread(s) per core:  1",
		"    Core(s) per cluster: 4",
		"    Socket(s):           -",
		"    Cluster(s):          1",
		"    Stepping:            r4p1",
		"    CPU(s) scaling MHz:  100%",
		"    CPU max MHz:         2400.0000",
		"    CPU min MHz:         1500.0000",
		"    BogoMIPS:            108.00",
		"    Flags:               fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp",
	}

	pciDevices = []unixcmd.PCIDevice{
		{
			Slot: "0002:00:00.0", Class: "PCI bridge", ClassID: "0604",
			Desc: "Broadcom Inc. and subsidiaries BCM2712 PCIe Bridge (rev 21)", ID: "14e4:2712", Driver: "pcieport",
		},
		{
			Slot: "0002:01:00.0", Class: "Ethernet controller", ClassID: "0200",
			Desc: "Raspberry Pi Ltd RP1 PCIe 2.0 South Bridge", ID: "1de4:0001", Driver: "rp1",
		},
	}

	dmesgLines = []string{
		"[    0.000000] Booting Linux on physical CPU 0x0000000000 [0x414fd0b1]",
		"[    0.000000] " + kernelBuildLine,
		"[    0.000000] Machine model: " + hwModel,
		"[    0.842110] rp1 0002:01:00.0: enabling device (0000 -> 0002)",
		"[    1.124810] macb 1f00100000.ethernet eth0: Cadence GEM rev 0x00070109 at 0x1f00100000 irq 107 (" + defaultMAC + ")",
		"[    1.512040] mmc0: new ultra high speed DDR50 SDXC card at address aaaa",
		"[    1.519210] mmcblk0: mmc0:aaaa SN64G 59.5 GiB",
		"[    2.381014] brcmfmac: F1 signature read @0x18000000=0x15264345",
		"[    2.842100] EXT4-fs (mmcblk0p2): mounted filesystem with ordered data mode.",
	}
)

// Commands returns the map of native Raspberry Pi OS 13 (Trixie) commands,
// sharing standard Linux/POSIX implementations via unixcmd, debianriscv, and posixcmd.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 175)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	mem := unixcmd.Memory{
		TotalKB: memTotalKB, FreeKB: 5142816, SharedKB: 18432, BuffersKB: 184320, CachedKB: 1482752,
		AvailableKB: 6721408, SwapTotalKB: 524284, SwapFreeKB: 524284,
	}

	portable := posixcmd.PortableCommands()
	posixcmd.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	portable["file"] = unixcmd.File(unixcmd.FileConfig{Release: 546})
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/gawk", "/usr/bin/nawk")
	}
	reg(linuxcmd.CmdWhich, "/usr/bin/which", "/bin/which")
	reg(shell.Bash, "/usr/bin/bash", "/bin/bash")
	reg(shell.DashSh, "/usr/bin/sh", "/bin/sh")
	reg(linuxcmd.CmdLs, "/usr/bin/ls", "/bin/ls")
	reg(linuxcmd.Stat("9.7"), "/usr/bin/stat", "/bin/stat")
	reg(linuxcmd.CmdGNUTar, "/usr/bin/tar", "/bin/tar")
	reg(posixcmd.CmdGNUChmod, "/usr/bin/chmod", "/bin/chmod")
	reg(posixcmd.CmdGNUDD, "/usr/bin/dd", "/bin/dd")
	reg(posixcmd.CmdGNUCat, "/usr/bin/cat", "/bin/cat")
	reg(posixcmd.CmdGNUEgrep, "/usr/bin/egrep", "/bin/egrep")
	reg(posixcmd.CmdGNUFgrep, "/usr/bin/fgrep", "/bin/fgrep")

	// Shared unixcmd implementations.
	reg(unixcmd.Uname(h), "/usr/bin/uname", "/bin/uname")
	reg(unixcmd.Arch(h), "/usr/bin/arch", "/bin/arch")
	reg(unixcmd.Hostname(h), "/usr/bin/hostname", "/bin/hostname")
	reg(unixcmd.Hostid("a8c02a01"), "/usr/bin/hostid", "/bin/hostid")
	reg(unixcmd.Nproc(h, cpuCores), "/usr/bin/nproc", "/bin/nproc")
	reg(unixcmd.Lscpu(lscpuLines), "/usr/bin/lscpu", "/bin/lscpu")
	reg(unixcmd.Lspci(pciDevices), "/usr/bin/lspci", "/bin/lspci")
	reg(unixcmd.Free(h, mem), "/usr/bin/free", "/bin/free")
	reg(unixcmd.Vmstat(h, mem), "/usr/bin/vmstat", "/bin/vmstat")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime", "/bin/uptime")
	reg(unixcmd.Dmesg(dmesgLines), "/usr/bin/dmesg", "/bin/dmesg")
	reg(unixcmd.PS(h, mem, e.procList), "/usr/bin/ps", "/bin/ps")
	reg(unixcmd.Top(h, mem, e.procList), "/usr/bin/top", "/bin/top")
	reg(unixcmd.Vi(unixcmd.ViVim), "/usr/bin/vi", "/usr/bin/vim", "/usr/bin/view", "/bin/vi")
	reg(posixcmd.NewPgrepCommand(e.procList), "/usr/bin/pgrep", "/bin/pgrep", "/usr/bin/pkill", "/bin/pkill",
		"/usr/bin/killall", "/bin/killall", "/usr/bin/pidof", "/bin/pidof", "/usr/sbin/pidof", "/sbin/pidof")
	reg(unixcmd.W(h), "/usr/bin/w", "/bin/w")
	reg(unixcmd.Who(h), "/usr/bin/who", "/bin/who")
	reg(unixcmd.SimpleLast(h, "pi", "pi", 5*time.Hour, 19*time.Minute), "/usr/bin/last", "/bin/last")
	reg(posixcmd.CmdLastlog, "/usr/bin/lastlog", "/bin/lastlog")
	reg(e.cmdID, "/usr/bin/id", "/bin/id")

	// Hardware, storage, and Raspberry Pi OS native tools.
	reg(cmdLsblk, "/usr/bin/lsblk", "/bin/lsblk")
	reg(cmdLsusb, "/usr/bin/lsusb", "/bin/lsusb")
	reg(cmdFdisk, "/usr/sbin/fdisk", "/sbin/fdisk", "/usr/bin/fdisk")
	reg(cmdBlkid, "/usr/sbin/blkid", "/sbin/blkid", "/usr/bin/blkid")
	reg(cmdFindmnt, "/usr/bin/findmnt", "/bin/findmnt")
	reg(cmdSwapon, "/usr/sbin/swapon", "/sbin/swapon", "/usr/bin/swapon")
	reg(cmdDf, "/usr/bin/df", "/bin/df")
	reg(cmdMount, "/usr/bin/mount", "/bin/mount")
	reg(cmdUmount, "/usr/bin/umount", "/bin/umount")
	reg(linuxcmd.CmdLsmod, "/usr/sbin/lsmod", "/sbin/lsmod", "/usr/bin/lsmod", "/bin/lsmod")
	reg(linuxcmd.CmdModprobe, "/usr/sbin/modprobe", "/sbin/modprobe", "/usr/bin/modprobe")
	reg(linuxcmd.CmdSysctl, "/usr/sbin/sysctl", "/sbin/sysctl", "/usr/bin/sysctl")
	reg(cmdVcgencmd, "/usr/bin/vcgencmd", "/bin/vcgencmd")
	reg(e.cmdRaspiConfig, "/usr/bin/raspi-config", "/bin/raspi-config")
	reg(cmdPinctrl, "/usr/bin/pinctrl", "/bin/pinctrl")
	reg(cmdGpiodetect, "/usr/bin/gpiodetect", "/bin/gpiodetect")
	reg(cmdGpioinfo, "/usr/bin/gpioinfo", "/bin/gpioinfo")
	reg(cmdRpiEepromUpdate, "/usr/bin/rpi-eeprom-update", "/bin/rpi-eeprom-update")
	reg(cmdI2cdetect, "/usr/sbin/i2cdetect", "/sbin/i2cdetect", "/usr/bin/i2cdetect")
	reg(cmdNmcli, "/usr/bin/nmcli", "/bin/nmcli")
	reg(cmdIwconfig, "/usr/sbin/iwconfig", "/sbin/iwconfig", "/usr/sbin/iw", "/sbin/iw")

	// APT / Debian / containers / DB / Python.
	aptCmd, aptCacheCmd, dpkgCmd := unixcmd.AptDpkg(unixcmd.AptConfig{
		Arch: "arm64", Suite: "stable", DefaultPkg: "raspi-config",
		RepoURL: "http://archive.raspberrypi.com/debian trixie/main arm64 Packages",
		UpdateLines: []string{
			"Hit:1 http://deb.debian.org/debian trixie InRelease",
			"Hit:2 http://deb.debian.org/debian-security trixie-security InRelease",
			"Hit:3 http://archive.raspberrypi.com/debian trixie InRelease",
		},
		Packages: raspiosPackages,
	})
	reg(aptCmd, "/usr/bin/apt", "/bin/apt", "/usr/bin/apt-get", "/bin/apt-get")
	reg(aptCacheCmd, "/usr/bin/apt-cache", "/bin/apt-cache")
	reg(dpkgCmd, "/usr/bin/dpkg", "/bin/dpkg")
	reg(e.docker.Command(), "/usr/bin/docker", "/bin/docker")
	reg(e.pg.PsqlCommand(e.Config.Hostname, e.Config.Hostname+"."+e.Config.Domain, e.Config.IPv4),
		"/usr/bin/psql", "/bin/psql", "/usr/share/postgresql-common/pg_wrapper", e.pg.Bin+"/psql")
	reg(e.pg.LsclustersCommand(), "/usr/bin/pg_lsclusters", "/bin/pg_lsclusters")
	reg(linuxcmd.NewPython3Cmd("3.13.5"), "/usr/bin/python3", "/usr/bin/python3.13", "/bin/python3")

	// Networking & firewall.
	listeners := append([]posixcmd.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 712},
	}, posixcmd.WebPortListeners(e.webDaemons())...)
	listeners = append(listeners, e.k3s.Listeners()...)
	reg(posixcmd.NewLsofCommand(listeners), "/usr/bin/lsof", "/usr/sbin/lsof", "/bin/lsof")
	reg(posixcmd.NewFuserCommand(listeners), "/usr/bin/fuser", "/usr/sbin/fuser", "/bin/fuser")
	reg(
		posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingIputils20240905),
		"/usr/bin/ping", "/bin/ping", "/usr/bin/ping6", "/bin/ping6",
	)
	reg(posixcmd.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "linux"),
		"/usr/bin/traceroute", "/usr/sbin/traceroute", "/bin/traceroute", "/usr/bin/traceroute6")
	_, _, ssCmd, netstatCmd := unixcmd.LinuxNet(unixcmd.LinuxNetConfig{
		Iface: "eth0", MAC: defaultMAC, IPv4: e.Config.IPv4, Netmask: defaultNetmask, Gateway: e.Config.Gateway,
		Host: h, SSHDPID: 712, SessionComm: "sshd-session", Daemons: e.webDaemons,
		SplitStack: func(d *webapp.Daemon) bool { return d.Comm == "postgres" || d.Comm == "redis-server" },
	})
	reg(e.cmdIP, "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip")
	reg(ssCmd, "/usr/bin/ss", "/usr/sbin/ss", "/bin/ss")
	reg(netstatCmd, "/usr/bin/netstat", "/bin/netstat")
	reg(e.cmdIfconfig, "/usr/sbin/ifconfig", "/sbin/ifconfig", "/usr/bin/ifconfig")
	reg(linuxcmd.CmdIptables,
		"/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables",
		"/usr/sbin/ip6tables", "/sbin/ip6tables", "/usr/bin/ip6tables")
	reg(linuxcmd.CmdIptablesSave, "/usr/sbin/iptables-save", "/sbin/iptables-save", "/usr/bin/iptables-save")
	reg(linuxcmd.CmdIptablesRestore, "/usr/sbin/iptables-restore", "/sbin/iptables-restore", "/usr/bin/iptables-restore")
	reg(linuxcmd.CmdNft, "/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft")
	reg(linuxcmd.CmdUfw, "/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw")

	// Systemd, users, and transfers.
	reg(e.cmdSystemctl, "/usr/bin/systemctl", "/bin/systemctl")
	reg(linuxcmd.NewJournalctlCmd("/var/log/syslog"), "/usr/bin/journalctl", "/bin/journalctl")
	reg(linuxcmd.NewHostnamectlCmd(linuxcmd.HostIdentity{
		Hostname:     e.Config.Hostname,
		OSPrettyName: "Debian GNU/Linux 13 (trixie)",
		Kernel:       kernelRelease,
		Arch:         "arm64",
		Chassis:      "embedded",
		Vendor:       "Raspberry Pi Foundation",
		Model:        hwModel,
	}), "/usr/bin/hostnamectl", "/bin/hostnamectl")
	reg(linuxcmd.NewTimedatectlCmd(time.UTC), "/usr/bin/timedatectl", "/bin/timedatectl")
	reg(linuxcmd.CmdLoginctl, "/usr/bin/loginctl", "/bin/loginctl")
	reg(posixcmd.NewSshdCommand(e.Info().SSHBanner), "/usr/sbin/sshd", "/sbin/sshd", "/usr/bin/sshd")
	reg(posixcmd.CmdCronStub, "/usr/sbin/cron", "/sbin/cron")
	reg(linuxcmd.CmdInitStub, "/usr/sbin/init", "/sbin/init")
	reg(linuxcmd.CmdSystemdDetectVirt, "/usr/bin/systemd-detect-virt", "/bin/systemd-detect-virt")
	reg(linuxcmd.CmdChattr, "/usr/bin/chattr", "/bin/chattr")
	reg(linuxcmd.CmdLsattr, "/usr/bin/lsattr", "/bin/lsattr")
	reg(unixcmd.ShadowPasswd(unixcmd.LinuxPAM{}, false), "/usr/bin/passwd", "/bin/passwd")
	reg(linuxcmd.CmdChpasswd, "/usr/sbin/chpasswd", "/sbin/chpasswd", "/usr/bin/chpasswd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/bash",
		HashPrefix: "$y$j9T$rpi$", ShadowGroup: "shadow", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm), "/usr/sbin/useradd", "/sbin/useradd", "/usr/sbin/adduser", "/sbin/adduser")
	reg(shell.NewUsermodCmd(uadm), "/usr/sbin/usermod", "/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/sbin/userdel", "/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/usr/sbin/groupadd", "/sbin/groupadd", "/usr/sbin/groupdel", "/sbin/groupdel")
	reg(shell.NewGpasswdCmd(uadm), "/usr/bin/gpasswd", "/bin/gpasswd")
	reg(unixcmd.Su(unixcmd.SuUtilLinux), "/usr/bin/su", "/bin/su")
	reg(posixcmd.NewSudoCommand("sudo"), "/usr/bin/sudo", "/bin/sudo")
	reg(unixcmd.RootPower("%s: Operation not permitted", ""),
		"/usr/sbin/shutdown", "/usr/sbin/reboot", "/usr/sbin/halt", "/usr/sbin/poweroff",
		"/sbin/shutdown", "/sbin/reboot", "/sbin/halt", "/sbin/poweroff")

	xferCfg := posixcmd.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.25.0", CurlUA: "curl/8.14.1",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(posixcmd.NewWgetCommand(xferCfg), "/usr/bin/wget", "/bin/wget")
	reg(posixcmd.NewCurlCommand(xferCfg), "/usr/bin/curl", "/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.kestra.JavaCommand(), e.kestra.Java)
	reg(e.kestra.Command(), "/opt/kestra/kestra")
	reg(e.next.NodeCommand(), e.next.Node, e.next.NodeLink)
	reg(e.mt.HttpdCommand(), e.mt.Httpd, "/usr/sbin/httpd")
	reg(unixcmd.Outbound(e.OnOutbound), "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")
	reg(busyboxCommand(cmds), "/usr/bin/busybox", "/bin/busybox")
	e.k3s.Wrap(cmds)
	return cmds
}

func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Boot:      e.BootTime,
		Hostname:  e.Config.Hostname,
		Domain:    e.Config.Domain,
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "192.168.1.2"),
		Procps:    "4.0.4",
		Coreutils: "9.7",
		Addrs:     []string{e.Config.IPv4},
		Load:      [3]float64{0.14, 0.18, 0.15},
		Style:     unixcmd.Linux,
		Kernel: unixcmd.Kernel{
			Name:    "Linux",
			Release: kernelRelease,
			Version: kernelVersion,
			Machine: "aarch64",
			OS:      "GNU/Linux",
		},
	}
}

func (e *Env) procList(p *shell.Proc) []unixcmd.Proc {
	procs := []unixcmd.Proc{
		{PID: 1, PPID: 0, User: "root", TTY: "?", Stat: "Ss", VSZKB: 168420, RSSKB: 12480, CPU: 8 * time.Second, Cmd: "systemd", Args: "/sbin/init"},
		{
			PID: 342, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 74120, RSSKB: 9840,
			CPU: 4 * time.Second, Cmd: "systemd-journal", Args: "/lib/systemd/systemd-journald",
		},
		{
			PID: 498, PPID: 1, User: "systemd-timesync", TTY: "?", Stat: "Ssl", VSZKB: 92400, RSSKB: 6120,
			CPU: time.Second, Cmd: "systemd-timesyn", Args: "/lib/systemd/systemd-timesyncd",
		},
		{
			PID: 584, PPID: 1, User: "root", TTY: "?", Stat: "Ssl", VSZKB: 248120, RSSKB: 16420,
			CPU: 3 * time.Second, Cmd: "NetworkManager", Args: "/usr/sbin/NetworkManager --no-daemon",
		},
		{
			PID: 602, PPID: 1, User: "avahi", TTY: "?", Stat: "Ss", VSZKB: 7480, RSSKB: 3240,
			CPU: time.Second, Cmd: "avahi-daemon", Args: "avahi-daemon: running [" + e.Config.Hostname + ".local]",
		},
		{PID: 688, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 6120, RSSKB: 2480, CPU: time.Second, Cmd: "cron", Args: "/usr/sbin/cron -f"},
		{
			PID: 712, PPID: 1, User: "root", TTY: "?", Stat: "Ss", VSZKB: 15840, RSSKB: 6420,
			CPU: 2 * time.Second, Cmd: "sshd", Args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
		},
	}
	daemons := webapp.SelectDaemons(e.webDaemons(), p.Sh.FS)
	for i := range daemons {
		d := &daemons[i]
		procs = append(procs, unixcmd.Proc{
			Start: d.Started, PID: d.PID, PPID: d.PPID, User: d.User, TTY: "?", Stat: "Ssl",
			VSZKB: d.VSZKB, RSSKB: d.RSSKB, CPU: 2 * time.Second, Cmd: d.Comm, Args: d.Args,
		})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		procs = append(procs, unixcmd.Proc{
			Start: time.Now(), PID: vp.PID, PPID: 1, User: vp.User, TTY: "?", Stat: "S",
			VSZKB: 12480, RSSKB: 4120, Cmd: vp.Cmd, Args: vp.Args,
		})
	}
	return append(procs, unixcmd.SessionProcs(p, 712, "sshd-session", 9840, 4820, 7210, 3180)...)
}

func cmdVcgencmd(_ context.Context, p *shell.Proc) int {
	if len(p.Args) < 2 {
		p.Printf("Usage: vcgencmd <command> [args]\n")
		return 0
	}
	switch p.Args[1] {
	case "measure_temp":
		p.Printf("temp=46.2'C\n")
	case "get_throttled":
		p.Printf("throttled=0x0\n")
	case "measure_volts":
		p.Printf("volt=0.8750V\n")
	case "measure_clock":
		p.Printf("frequency(0)=2400000000\n")
	case "get_mem":
		if len(p.Args) >= 3 && p.Args[2] == "gpu" {
			p.Printf("gpu=0M\n")
		} else {
			p.Printf("arm=8192M\n")
		}
	case "version":
		p.Printf("2026/12/02 14:22:18 \nCopyright (c) 2012 Broadcom\nversion 5eafcb4f (release) (embedded)\n")
	case "bootloader_version":
		p.Printf("2026/12/02 14:22:18\nversion 5eafcb4f9d4e2026 (release)\ntimestamp 1796221338\nupdate-time 1796472000\ncapabilities 0x0000007f\n")
	case "commands":
		p.Printf("commands=\"commands, get_throttled, measure_clock, measure_volts, measure_temp, get_mem, version, bootloader_version\"\n")
	default:
		p.Printf("error=1 error_msg=\"Command not registered\"\n")
		return 1
	}
	return 0
}

func (e *Env) cmdRaspiConfig(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 3 && p.Args[1] == "nonint" {
		switch p.Args[2] {
		case "get_hostname":
			p.Printf("%s\n", e.Config.Hostname)
		case "get_pi_type":
			p.Printf("5\n")
		default:
			// get_ssh, get_i2c, get_spi, etc. all report 0 (enabled).
			p.Printf("0\n")
		}
		return 0
	}
	if p.Sh.FS.User != "root" {
		p.Errorf("Script must be run as root. Try 'sudo raspi-config'")
		return 1
	}
	p.Errorf("raspi-config: interactive whiptail UI requires a full terminal; use 'raspi-config nonint <cmd>'")
	return 1
}

func cmdPinctrl(_ context.Context, p *shell.Proc) int {
	p.Printf(" 0: ip    pu | hi // ID_SDA/GPIO0 = input\n")
	p.Printf(" 1: ip    pu | hi // ID_SCL/GPIO1 = input\n")
	p.Printf(" 2: a3    pu | hi // GPIO2 = SDA1\n")
	p.Printf(" 3: a3    pu | hi // GPIO3 = SCL1\n")
	p.Printf(" 4: ip    pu | hi // GPIO4 = input\n")
	p.Printf("14: a4    pn | hi // GPIO14 = TXD0\n")
	p.Printf("15: a4    pu | hi // GPIO15 = RXD0\n")
	return 0
}

func cmdGpiodetect(_ context.Context, p *shell.Proc) int {
	p.Printf("gpiochip0 [pinctrl-rp1] (54 lines)\n")
	p.Printf("gpiochip1 [gpio-brcmstb@107d508500] (32 lines)\n")
	p.Printf("gpiochip2 [gpio-brcmstb@107d508520] (4 lines)\n")
	p.Printf("gpiochip3 [gpio-brcmstb@107d517c00] (38 lines)\n")
	p.Printf("gpiochip4 [pinctrl-rp1] (54 lines)\n")
	return 0
}

func cmdGpioinfo(_ context.Context, p *shell.Proc) int {
	p.Printf("gpiochip0 - 54 lines:\n")
	p.Printf("\tline   2:      \"GPIO2\"       \"i2c-1\"   input  active-high [used]\n")
	p.Printf("\tline   3:      \"GPIO3\"       \"i2c-1\"   input  active-high [used]\n")
	p.Printf("\tline  14:      \"GPIO14\"       unused   input  active-high\n")
	p.Printf("\tline  15:      \"GPIO15\"       unused   input  active-high\n")
	return 0
}

func cmdRpiEepromUpdate(_ context.Context, p *shell.Proc) int {
	p.Printf("BOOTLOADER: up to date\n")
	p.Printf("   CURRENT: Wed  2 Dec 14:22:18 UTC 2026 (1796221338)\n")
	p.Printf("    LATEST: Wed  2 Dec 14:22:18 UTC 2026 (1796221338)\n")
	p.Printf("   RELEASE: default (/usr/lib/firmware/raspberrypi/bootloader-2712/default)\n")
	return 0
}

func cmdI2cdetect(_ context.Context, p *shell.Proc) int {
	p.Printf("     0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f\n")
	p.Printf("00:                         -- -- -- -- -- -- -- --\n")
	p.Printf("10: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --\n")
	p.Printf("20: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --\n")
	p.Printf("30: -- -- -- -- -- -- -- -- -- -- -- -- 3c -- -- --\n")
	p.Printf("40: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --\n")
	p.Printf("50: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --\n")
	p.Printf("60: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --\n")
	p.Printf("70: -- -- -- -- -- -- 76 --\n")
	return 0
}

func cmdNmcli(_ context.Context, p *shell.Proc) int {
	p.Printf("DEVICE  TYPE      STATE                   CONNECTION\n")
	p.Printf("eth0    ethernet  connected               Wired connection 1\n")
	p.Printf("wlan0   wifi      connected               HomeLab-5G\n")
	p.Printf("docker0 bridge    connected (externally)  docker0\n")
	p.Printf("lo      loopback  connected (externally)  lo\n")
	return 0
}

func cmdIwconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("lo        no wireless extensions.\n\neth0      no wireless extensions.\n\n")
	p.Printf("wlan0     IEEE 802.11  ESSID:\"HomeLab-5G\"\n")
	p.Printf("          Mode:Managed  Frequency:5.18 GHz  Access Point: D4:6E:0E:19:42:A0\n")
	p.Printf("          Bit Rate=433.3 Mb/s   Tx-Power=31 dBm\n")
	p.Printf("          Link Quality=64/70  Signal level=-46 dBm\n")
	return 0
}

func cmdLsblk(_ context.Context, p *shell.Proc) int {
	p.Printf("NAME        MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n")
	p.Printf("mmcblk0     179:0    0 59.5G  0 disk\n")
	p.Printf("├─mmcblk0p1 179:1    0  512M  0 part /boot/firmware\n")
	p.Printf("└─mmcblk0p2 179:2    0   59G  0 part /\n")
	return 0
}

func cmdLsusb(_ context.Context, p *shell.Proc) int {
	p.Printf("Bus 004 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub\n")
	p.Printf("Bus 003 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub\n")
	p.Printf("Bus 002 Device 001: ID 1d6b:0003 Linux Foundation 3.0 root hub\n")
	p.Printf("Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub\n")
	return 0
}

func cmdFdisk(_ context.Context, p *shell.Proc) int {
	p.Printf("Disk /dev/mmcblk0: 59.48 GiB, 63864569856 bytes, 124735488 sectors\n")
	p.Printf("Units: sectors of 1 * 512 = 512 bytes\n\n")
	p.Printf("Device         Boot   Start       End   Sectors  Size Id Type\n")
	p.Printf("/dev/mmcblk0p1         8192   1056767   1048576  512M  c W95 FAT32 (LBA)\n")
	p.Printf("/dev/mmcblk0p2      1056768 124735487 123678720   59G 83 Linux\n")
	return 0
}

func cmdBlkid(_ context.Context, p *shell.Proc) int {
	p.Printf("/dev/mmcblk0p1: LABEL_FATBOOT=\"bootfs\" LABEL=\"bootfs\" UUID=\"5E21-9A4B\" TYPE=\"vfat\" PARTUUID=\"a8c41b29-01\"\n")
	p.Printf("/dev/mmcblk0p2: LABEL=\"rootfs\" UUID=\"4f92c810-3a14-4d62-8b91-7c2e1f8a5042\" TYPE=\"ext4\" PARTUUID=\"a8c41b29-02\"\n")
	return 0
}

func cmdFindmnt(_ context.Context, p *shell.Proc) int {
	p.Printf("TARGET         SOURCE         FSTYPE OPTIONS\n")
	p.Printf("/              /dev/mmcblk0p2 ext4   rw,noatime\n")
	p.Printf("├─/boot/firmware /dev/mmcblk0p1 vfat rw,relatime\n")
	p.Printf("├─/proc        proc           proc   rw,nosuid,nodev,noexec,relatime\n")
	p.Printf("└─/sys         sysfs          sysfs  rw,nosuid,nodev,noexec,relatime\n")
	return 0
}

func cmdSwapon(_ context.Context, p *shell.Proc) int {
	p.Printf("NAME      TYPE SIZE USED PRIO\n")
	p.Printf("/var/swap file 512M   0B   -2\n")
	return 0
}

func raspiosMounts() []linuxcmd.MountInfo {
	root := linuxcmd.MountInfo{
		Device: "/dev/mmcblk0p2", Mountpoint: "/", FSType: "ext4", Options: "rw,noatime",
		SizeKB: 60712448, UsedKB: 14417920, AvailKB: 43202560,
	}
	return append(linuxcmd.SystemMounts(linuxcmd.Initramfs, &root, memTotalKB, 1840, false), []linuxcmd.MountInfo{
		linuxcmd.JournaldCredentials(),
		{
			Device: "tmpfs", Mountpoint: "/tmp", FSType: "tmpfs", Options: "rw,nosuid,nodev,nr_inodes=1048576,inode64",
			SizeKB: memTotalKB / 2, UsedKB: 16, AvailKB: memTotalKB/2 - 16,
		},
		{
			Device: "/dev/mmcblk0p1", Mountpoint: "/boot/firmware", FSType: "vfat",
			Options: "rw,relatime,fmask=0022,dmask=0022,codepage=437,iocharset=ascii,shortname=mixed,errors=remount-ro",
			SizeKB:  522230, UsedKB: 75420, AvailKB: 446810,
		},
	}...)
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	return linuxcmd.RunDf(p, raspiosMounts())
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	return linuxcmd.RunMount(p, raspiosMounts())
}

func cmdUmount(_ context.Context, p *shell.Proc) int {
	return linuxcmd.RunUmount(p, raspiosMounts())
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
}

var raspiosPackages = []unixcmd.DebPkg{
	{Name: "apache2", Version: "2.4.65-2+deb13u1", Arch: "arm64", Desc: "Apache HTTP Server"},
	{Name: "docker-ce", Version: "5:28.5.1-1~debian.13~trixie", Arch: "arm64", Desc: "Docker: the open-source application container engine"},
	{Name: "gpiod", Version: "2.2.1-2+deb13u1", Arch: "arm64", Desc: "Tools for interacting with Linux GPIO character device"},
	{Name: "i2c-tools", Version: "4.4-2", Arch: "arm64", Desc: "heterogeneous set of I2C tools for Linux"},
	{Name: "openssh-server", Version: "1:10.0p1-7+deb13u4", Arch: "arm64", Desc: "secure shell (SSH) server, for secure access"},
	{Name: "postgresql-17", Version: "17.7-0+deb13u1", Arch: "arm64", Desc: "The World's Most Advanced Open Source Relational Database"},
	{Name: "python3", Version: "3.13.5-1", Arch: "arm64", Desc: "interactive high-level object-oriented language"},
	{Name: "raspi-config", Version: "20261026+2", Arch: "all", Desc: "Raspberry Pi configuration tool"},
	{Name: "raspi-firmware", Version: "1:1.20261202-1", Arch: "all", Desc: "Raspberry Pi family GPU firmware and bootloaders"},
	{Name: "raspi-utils", Version: "20261202-1", Arch: "arm64", Desc: "Raspberry Pi hardware utilities (vcgencmd, pinctrl)"},
	{Name: "rpi-eeprom", Version: "28.41-1", Arch: "all", Desc: "Raspberry Pi 4/5 boot EEPROM updater"},
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && strings.HasPrefix(p.Args[1], "r") {
		p.Printf("default via %s dev eth0 proto dhcp src %s metric 100\n", e.Config.Gateway, e.Config.IPv4)
		p.Printf("172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1\n")
		return 0
	}
	p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n")
	p.Printf("2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/24 brd 192.168.1.255 scope global dynamic eth0\n",
		defaultMAC, e.Config.IPv4)
	p.Printf("3: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n", defaultWlanMAC)
	p.Printf("4: docker0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"+
		"        inet %s  netmask %s  broadcast 192.168.1.255\n        ether %s  txqueuelen 1000  (Ethernet)\n\n",
		e.Config.IPv4, defaultNetmask, defaultMAC)
	p.Printf("wlan0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"+
		"        ether %s  txqueuelen 1000  (Ethernet)\n", defaultWlanMAC)
	return 0
}

func (e *Env) cmdSystemctl(ctx context.Context, proc *shell.Proc) int {
	return linuxcmd.RunSystemctl(ctx, proc, e.Config.Hostname, e.Units)
}
