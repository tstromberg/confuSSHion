package debianriscv

import (
	"context"
	"maps"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Commands returns the map of native Debian 13 (trixie) RISC-V commands keyed
// by their resolved filesystem paths, ready to assign to shell.Shell.Cmds.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 128)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	h := e.host()
	mem := unixcmd.Memory{
		TotalKB: e.Hardware.MemoryKB, FreeKB: 4921340, SharedKB: 1428, BuffersKB: 184220, CachedKB: 1892412,
		AvailableKB: 6814200, SwapTotalKB: 2097148, SwapFreeKB: 2097148,
	}

	// Register portable POSIX commands at Debian's usrmerge paths.
	portable := posixcmd.PortableCommands()
	posixcmd.ApplyGNUCoreutils(portable)
	maps.Copy(portable, unixcmd.DumpCommands())
	portable["file"] = unixcmd.File(unixcmd.FileConfig{Release: 546})
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	// Register Debian alternatives / implementation targets directly as well.
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/mawk", "/usr/bin/gawk", "/usr/bin/nawk")
	}
	reg(linuxcmd.CmdWhich, "/usr/bin/which", "/bin/which", "/usr/bin/which.debianutils")
	if fn := portable["less"]; fn != nil {
		reg(fn, "/usr/bin/pager")
	}

	// Shells.
	reg(shell.Bash, "/usr/bin/bash", "/bin/bash")
	reg(shell.DashSh, "/usr/bin/dash", "/bin/dash", "/usr/bin/sh", "/bin/sh")

	// GNU file & archive tools with Linux/GNU flags.
	reg(linuxcmd.CmdLs, "/usr/bin/ls", "/bin/ls")
	reg(linuxcmd.Stat("9.7"), "/usr/bin/stat", "/bin/stat")
	reg(linuxcmd.CmdGNUTar, "/usr/bin/tar", "/bin/tar")
	reg(posixcmd.CmdGNUDD, "/usr/bin/dd", "/bin/dd")
	reg(posixcmd.CmdGNUCat, "/usr/bin/cat", "/bin/cat")
	reg(posixcmd.CmdGNUEgrep, "/usr/bin/egrep", "/bin/egrep")
	reg(posixcmd.CmdGNUFgrep, "/usr/bin/fgrep", "/bin/fgrep")

	// Linux & RISC-V system recon commands.
	reg(unixcmd.Uname(h), "/usr/bin/uname", "/bin/uname")
	reg(unixcmd.Arch(h), "/usr/bin/arch", "/bin/arch")
	reg(unixcmd.Hostname(h), "/usr/bin/hostname", "/bin/hostname")
	reg(e.cmdHostid, "/usr/bin/hostid")
	reg(unixcmd.Nproc(h, e.Hardware.Cores), "/usr/bin/nproc")
	reg(e.cmdLscpu, "/usr/bin/lscpu")
	reg(e.cmdLsblk, "/usr/bin/lsblk", "/bin/lsblk")
	reg(unixcmd.Lspci(pciDevices), "/usr/bin/lspci", "/bin/lspci")
	reg(e.cmdLsusb, "/usr/bin/lsusb", "/bin/lsusb")
	reg(e.cmdFdisk, "/usr/sbin/fdisk", "/sbin/fdisk")
	reg(e.cmdBlkid, "/usr/sbin/blkid", "/sbin/blkid")
	reg(e.cmdFindmnt, "/usr/bin/findmnt", "/bin/findmnt")
	reg(e.cmdSwapon, "/usr/sbin/swapon", "/sbin/swapon")
	reg(linuxcmd.CmdLsmod, "/usr/sbin/lsmod", "/sbin/lsmod", "/usr/bin/lsmod", "/bin/lsmod")
	reg(linuxcmd.CmdModprobe, "/usr/sbin/modprobe", "/sbin/modprobe")
	reg(e.cmdDmidecode, "/usr/sbin/dmidecode", "/sbin/dmidecode")
	reg(linuxcmd.CmdSysctl, "/usr/sbin/sysctl", "/sbin/sysctl")
	reg(unixcmd.Free(h, mem), "/usr/bin/free")
	reg(unixcmd.Vmstat(h, mem), "/usr/bin/vmstat")
	reg(unixcmd.Uptime(h), "/usr/bin/uptime")
	reg(unixcmd.Dmesg(e.dmesgLines()), "/usr/bin/dmesg", "/bin/dmesg")
	reg(unixcmd.PS(h, mem, e.procs), "/usr/bin/ps", "/bin/ps")
	reg(unixcmd.Top(h, mem, e.procs), "/usr/bin/top")
	reg(unixcmd.Vi(unixcmd.ViVim), "/usr/bin/vi", "/usr/bin/vim", "/usr/bin/view")
	reg(posixcmd.NewPgrepCommand(e.procs), "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall", "/usr/bin/pidof",
		"/bin/pgrep", "/bin/pkill", "/bin/killall", "/bin/pidof", "/usr/sbin/pidof", "/sbin/pidof")
	reg(unixcmd.Who(h), "/usr/bin/who")
	reg(unixcmd.W(h), "/usr/bin/w", "/usr/bin/w.procps")
	reg(e.cmdLast, "/usr/bin/last")
	reg(unixcmd.ID(e.LookupPersonaUser, ""), "/usr/bin/id")
	reg(e.cmdDf, "/usr/bin/df", "/bin/df")
	reg(e.cmdMount, "/usr/bin/mount", "/bin/mount")
	reg(e.cmdUmount, "/usr/bin/umount", "/bin/umount")

	// Linux networking commands.
	reg(e.cmdIP, "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip")
	reg(e.cmdSS, "/usr/bin/ss", "/usr/sbin/ss", "/bin/ss")
	reg(e.cmdNetstat, "/usr/bin/netstat", "/bin/netstat")
	reg(e.cmdIfconfig, "/usr/sbin/ifconfig", "/sbin/ifconfig")
	reg(linuxcmd.CmdIptables, "/usr/sbin/iptables", "/sbin/iptables", "/usr/sbin/ip6tables", "/sbin/ip6tables",
		"/usr/sbin/iptables-nft", "/usr/sbin/ip6tables-nft")
	reg(linuxcmd.CmdIptablesSave, "/usr/sbin/iptables-save", "/sbin/iptables-save",
		"/usr/sbin/ip6tables-save", "/sbin/ip6tables-save")
	reg(linuxcmd.CmdIptablesRestore, "/usr/sbin/iptables-restore", "/sbin/iptables-restore",
		"/usr/sbin/ip6tables-restore", "/sbin/ip6tables-restore")
	reg(linuxcmd.CmdNft, "/usr/sbin/nft", "/sbin/nft")
	reg(linuxcmd.CmdUfw, "/usr/sbin/ufw", "/sbin/ufw")

	// Debian / systemd administration commands.
	debListeners := append([]posixcmd.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 446},
	}, linuxcmd.PortListeners(e.webSockets(nil))...)
	debListeners = append(debListeners, e.k3s.Listeners()...)
	reg(posixcmd.NewLsofCommand(debListeners), "/usr/bin/lsof", "/usr/sbin/lsof")
	reg(posixcmd.NewFuserCommand(debListeners), "/usr/bin/fuser", "/bin/fuser")
	reg(
		posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingIputils20240905),
		"/usr/bin/ping", "/bin/ping", "/usr/bin/ping6", "/bin/ping6",
	)
	reg(posixcmd.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "linux"),
		"/usr/bin/traceroute", "/usr/sbin/traceroute", "/bin/traceroute", "/usr/bin/traceroute6")
	reg(posixcmd.CmdLastlog, "/usr/bin/lastlog")
	reg(linuxcmd.NewPython3Cmd("3.13.2"), "/usr/bin/python3", "/bin/python3")
	reg(linuxcmd.NewPerlCmd("5.40.1"), "/usr/bin/perl", "/bin/perl")
	reg(func(ctx context.Context, p *shell.Proc) int {
		return linuxcmd.RunSystemctl(ctx, p, e.Config.Hostname, e.Units)
	}, "/usr/bin/systemctl", "/bin/systemctl")
	reg(linuxcmd.NewJournalctlCmd("/var/log/syslog"), "/usr/bin/journalctl", "/bin/journalctl")
	reg(linuxcmd.NewHostnamectlCmd(linuxcmd.HostIdentity{
		Hostname:     e.Config.Hostname,
		OSPrettyName: "Debian GNU/Linux 13 (trixie)",
		Kernel:       kernelRelease,
		Arch:         "riscv64",
		Chassis:      "embedded",
		Vendor:       "StarFive",
		Model:        e.Hardware.Model,
	}), "/usr/bin/hostnamectl", "/bin/hostnamectl")
	reg(linuxcmd.CmdTimedatectl, "/usr/bin/timedatectl", "/bin/timedatectl")
	reg(linuxcmd.CmdLoginctl, "/usr/bin/loginctl", "/bin/loginctl")
	reg(posixcmd.NewSshdCommand(e.SSHBanner), "/usr/sbin/sshd", "/sbin/sshd")
	reg(posixcmd.CmdCronStub, "/usr/sbin/cron", "/sbin/cron")
	reg(linuxcmd.CmdInitStub, "/usr/sbin/init", "/sbin/init")
	reg(linuxcmd.CmdSystemdDetectVirt, "/usr/bin/systemd-detect-virt", "/bin/systemd-detect-virt")
	reg(linuxcmd.CmdChattr, "/usr/bin/chattr", "/bin/chattr")
	reg(e.docker.Command(), "/usr/bin/docker", "/bin/docker")
	reg(linuxcmd.CmdChroot, "/usr/sbin/chroot", "/sbin/chroot")
	reg(linuxcmd.CmdLsattr, "/usr/bin/lsattr", "/bin/lsattr")
	reg(e.cmdDpkg, "/usr/bin/dpkg")
	reg(e.cmdApt, "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/apt-cache")
	reg(unixcmd.ShadowPasswd(unixcmd.LinuxPAM{}, true), "/usr/bin/passwd")
	reg(linuxcmd.CmdChpasswd, "/usr/sbin/chpasswd", "/sbin/chpasswd")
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
	reg(e.cmdSudo, "/usr/bin/sudo")
	reg(unixcmd.RootPower("%s: Operation not permitted",
		"Broadcast message from root on pts/0:\nThe system is going down for reboot NOW!"),
		"/usr/sbin/shutdown", "/sbin/shutdown", "/usr/sbin/reboot", "/sbin/reboot",
		"/usr/sbin/halt", "/sbin/halt", "/usr/sbin/poweroff", "/sbin/poweroff")

	// Transfer and outbound commands (shared wget/curl with Solaris).
	xferCfg := posixcmd.TransferConfig{
		Fetcher:    e.Fetcher,
		OnOutbound: e.OnOutbound,
		Sites:      e.WebSites(),
		LocalHosts: []string{e.Config.Hostname, e.FQDN(), e.Config.IPv4},
		WgetUA:     "Wget/1.25.0",
		CurlUA:     "curl/8.14.1",
	}
	reg(posixcmd.NewWgetCommand(xferCfg), "/usr/bin/wget")
	reg(posixcmd.NewCurlCommand(xferCfg), "/usr/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.kestra.JavaCommand(), e.kestra.Java)
	reg(e.kestra.Command(), "/opt/kestra/kestra")
	reg(e.next.NodeCommand(), e.next.Node, e.next.NodeLink)
	reg(e.mt.HttpdCommand(), e.mt.Httpd)
	e.pgCommands(reg)
	reg(e.cmdScp, "/usr/bin/scp")
	reg(e.cmdSSH, "/usr/bin/ssh")
	reg(e.cmdRemoteStub, "/usr/bin/telnet", "/usr/bin/nc", "/usr/bin/nc.openbsd", "/usr/bin/nc.traditional")

	e.k3s.Wrap(cmds)
	return cmds
}

func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:    unixcmd.Linux,
		Hostname: e.Config.Hostname,
		Domain:   e.Config.Domain,
		Kernel: unixcmd.Kernel{
			Name: "Linux", Release: kernelRelease, Version: kernelVersion, Machine: e.Hardware.Arch, OS: "GNU/Linux",
		},
		Boot:      e.BootTime,
		Load:      [3]float64{0.08, 0.12, 0.09},
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.24.6.2"),
		Procps:    "4.0.4",
		Coreutils: "9.7",
		Addrs:     []string{e.Config.IPv4},
	}
}

var pciDevices = []unixcmd.PCIDevice{
	{
		Slot: "0000:00:00.0", Class: "PCI bridge", ClassID: "0604",
		Desc: "PLDA PCI Express Root Port (rev 02)", ID: "1556:1111", Driver: "pcieport",
	},
	{
		Slot: "0000:01:00.0", Class: "Non-Volatile memory controller", ClassID: "0108",
		Desc: "Samsung Electronics Co Ltd NVMe SSD Controller SM981/PM981/PM983", ID: "144d:a808", Driver: "nvme",
	},
}
