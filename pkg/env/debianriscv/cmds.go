package debianriscv

import (
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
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

	// Register portable POSIX commands at Debian's usrmerge paths.
	portable := solaris11.PortableCommands()
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	// Register Debian alternatives / implementation targets directly as well.
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/mawk", "/usr/bin/gawk", "/usr/bin/nawk")
	}
	reg(cmdWhichSilent, "/usr/bin/which", "/bin/which", "/usr/bin/which.debianutils")
	if fn := portable["less"]; fn != nil {
		reg(fn, "/usr/bin/pager")
	}

	// Shells.
	reg(shell.Bash, "/usr/bin/bash", "/bin/bash")
	reg(shell.POSIXSh, "/usr/bin/dash", "/bin/dash", "/usr/bin/sh", "/bin/sh")

	// GNU file & archive tools with Linux/GNU flags.
	reg(e.cmdLs, "/usr/bin/ls", "/bin/ls")
	reg(e.cmdStat, "/usr/bin/stat", "/bin/stat")
	reg(cmdGNUTar, "/usr/bin/tar", "/bin/tar")
	reg(solaris11.CmdGNUDD, "/usr/bin/dd", "/bin/dd")
	reg(solaris11.CmdGNUEgrep, "/usr/bin/egrep", "/bin/egrep")
	reg(solaris11.CmdGNUFgrep, "/usr/bin/fgrep", "/bin/fgrep")

	// Linux & RISC-V system recon commands.
	reg(e.cmdUname, "/usr/bin/uname", "/bin/uname")
	reg(e.cmdArch, "/usr/bin/arch", "/bin/arch")
	reg(e.cmdHostname, "/usr/bin/hostname", "/bin/hostname")
	reg(e.cmdHostid, "/usr/bin/hostid")
	reg(e.cmdNproc, "/usr/bin/nproc")
	reg(e.cmdLscpu, "/usr/bin/lscpu")
	reg(e.cmdLsblk, "/usr/bin/lsblk", "/bin/lsblk")
	reg(e.cmdLspci, "/usr/bin/lspci", "/bin/lspci")
	reg(e.cmdLsusb, "/usr/bin/lsusb", "/bin/lsusb")
	reg(e.cmdFdisk, "/usr/sbin/fdisk", "/sbin/fdisk")
	reg(e.cmdBlkid, "/usr/sbin/blkid", "/sbin/blkid")
	reg(e.cmdFindmnt, "/usr/bin/findmnt", "/bin/findmnt")
	reg(e.cmdSwapon, "/usr/sbin/swapon", "/sbin/swapon")
	reg(e.cmdLsmod, "/usr/sbin/lsmod", "/sbin/lsmod", "/usr/bin/lsmod", "/bin/lsmod")
	reg(e.cmdModprobe, "/usr/sbin/modprobe", "/sbin/modprobe")
	reg(e.cmdDmidecode, "/usr/sbin/dmidecode", "/sbin/dmidecode")
	reg(e.cmdSysctl, "/usr/sbin/sysctl", "/sbin/sysctl")
	reg(e.cmdFree, "/usr/bin/free")
	reg(e.cmdVmstat, "/usr/bin/vmstat")
	reg(e.cmdUptime, "/usr/bin/uptime")
	reg(e.cmdDmesg, "/usr/bin/dmesg", "/bin/dmesg")
	reg(e.cmdPs, "/usr/bin/ps", "/bin/ps")
	reg(e.cmdTop, "/usr/bin/top")
	reg(e.cmdPgrepPkill, "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall", "/usr/bin/pidof",
		"/bin/pgrep", "/bin/pkill", "/bin/killall", "/bin/pidof", "/usr/sbin/pidof", "/sbin/pidof")
	reg(e.cmdWho, "/usr/bin/who")
	reg(e.cmdW, "/usr/bin/w", "/usr/bin/w.procps")
	reg(e.cmdLast, "/usr/bin/last")
	reg(e.cmdID, "/usr/bin/id")
	reg(e.cmdDf, "/usr/bin/df", "/bin/df")
	reg(e.cmdMount, "/usr/bin/mount", "/bin/mount")

	// Linux networking commands.
	reg(e.cmdIP, "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip")
	reg(e.cmdSS, "/usr/bin/ss", "/usr/sbin/ss", "/bin/ss")
	reg(e.cmdNetstat, "/usr/bin/netstat", "/bin/netstat")
	reg(e.cmdIfconfig, "/usr/sbin/ifconfig", "/sbin/ifconfig")
	reg(e.cmdIptables, "/usr/sbin/iptables", "/sbin/iptables", "/usr/sbin/ip6tables", "/sbin/ip6tables",
		"/usr/sbin/iptables-nft", "/usr/sbin/ip6tables-nft")
	reg(e.cmdIptablesSave, "/usr/sbin/iptables-save", "/sbin/iptables-save",
		"/usr/sbin/ip6tables-save", "/sbin/ip6tables-save")
	reg(e.cmdIptablesRestore, "/usr/sbin/iptables-restore", "/sbin/iptables-restore",
		"/usr/sbin/ip6tables-restore", "/sbin/ip6tables-restore")
	reg(e.cmdNft, "/usr/sbin/nft", "/sbin/nft")
	reg(e.cmdUfw, "/usr/sbin/ufw", "/sbin/ufw")

	// Debian / systemd administration commands.
	debListeners := append([]solaris11.PortListener{
		{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 446},
	}, PortListeners(e.webSockets())...)
	reg(solaris11.NewLsofCommand(debListeners), "/usr/bin/lsof", "/usr/sbin/lsof")
	reg(solaris11.NewFuserCommand(debListeners), "/usr/bin/fuser", "/bin/fuser")
	reg(solaris11.NewPingCommand(e.Config.IPv4, "linux"), "/usr/bin/ping", "/bin/ping", "/usr/bin/ping6", "/bin/ping6")
	reg(solaris11.CmdLastlog, "/usr/bin/lastlog")
	reg(NewPython3Cmd("3.13.2"), "/usr/bin/python3", "/bin/python3")
	reg(NewPerlCmd("5.40.1"), "/usr/bin/perl", "/bin/perl")
	reg(e.cmdSystemctl, "/usr/bin/systemctl", "/bin/systemctl")
	reg(NewJournalctlCmd("/var/log/syslog"), "/usr/bin/journalctl", "/bin/journalctl")
	reg(NewHostnamectlCmd(HostIdentity{
		Hostname:     e.Config.Hostname,
		OSPrettyName: "Debian GNU/Linux 13 (trixie)",
		Kernel:       kernelRelease,
		Arch:         "riscv64",
		Chassis:      "embedded",
		Vendor:       "StarFive",
		Model:        e.Hardware.Model,
	}), "/usr/bin/hostnamectl", "/bin/hostnamectl")
	reg(CmdTimedatectl, "/usr/bin/timedatectl", "/bin/timedatectl")
	reg(CmdLoginctl, "/usr/bin/loginctl", "/bin/loginctl")
	reg(solaris11.NewSshdCommand(e.SSHBanner), "/usr/sbin/sshd", "/sbin/sshd")
	reg(solaris11.CmdCronStub, "/usr/sbin/cron", "/sbin/cron")
	reg(CmdInitStub, "/usr/sbin/init", "/sbin/init")
	reg(cmdSystemdDetectVirt, "/usr/bin/systemd-detect-virt", "/bin/systemd-detect-virt")
	reg(cmdChattr, "/usr/bin/chattr", "/bin/chattr")
	reg(e.docker.Command(), "/usr/bin/docker", "/bin/docker")
	reg(cmdChroot, "/usr/sbin/chroot", "/sbin/chroot")
	reg(cmdLsattr, "/usr/bin/lsattr", "/bin/lsattr")
	reg(e.cmdDpkg, "/usr/bin/dpkg")
	reg(e.cmdApt, "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/apt-cache")
	reg(e.cmdPasswd, "/usr/bin/passwd")
	reg(e.cmdChpasswd, "/usr/sbin/chpasswd", "/sbin/chpasswd")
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
	reg(e.cmdSu, "/usr/bin/su", "/bin/su")
	reg(e.cmdSudo, "/usr/bin/sudo")
	reg(e.cmdPower, "/usr/sbin/shutdown", "/sbin/shutdown", "/usr/sbin/reboot", "/sbin/reboot",
		"/usr/sbin/halt", "/sbin/halt", "/usr/sbin/poweroff", "/sbin/poweroff")

	// Transfer and outbound commands (shared wget/curl with Solaris).
	xferCfg := solaris11.TransferConfig{
		Fetcher:    e.Fetcher,
		OnOutbound: e.OnOutbound,
		Sites:      e.WebSites(),
		LocalHosts: []string{e.Config.Hostname, e.FQDN(), e.Config.IPv4},
		WgetUA:     "Wget/1.25.0",
		CurlUA:     "curl/8.14.1",
	}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.kestra.JavaCommand(), e.kestra.Java)
	reg(e.kestra.Command(), "/opt/kestra/kestra")
	reg(e.next.NodeCommand(), e.next.Node, e.next.NodeLink)
	reg(e.mt.HttpdCommand(), e.mt.Httpd)
	e.pgCommands(reg)
	reg(e.cmdScp, "/usr/bin/scp")
	reg(e.cmdSSH, "/usr/bin/ssh")
	reg(e.cmdRemoteStub, "/usr/bin/telnet", "/usr/bin/nc", "/usr/bin/nc.openbsd", "/usr/bin/nc.traditional")

	return cmds
}
