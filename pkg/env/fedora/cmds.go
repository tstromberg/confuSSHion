package fedora

import (
	"context"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Commands returns the map of native Fedora 42 x86_64 commands.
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
		reg(fn, "/usr/bin/gawk", "/usr/bin/nawk")
	}
	reg(debianriscv.CmdGNUWhich, "/usr/bin/which", "/bin/which")

	reg(shell.Bash, "/usr/bin/bash", "/bin/bash")
	reg(shell.Sh, "/usr/bin/sh", "/bin/sh")
	reg(debianriscv.CmdLs, "/usr/bin/ls", "/bin/ls")
	reg(debianriscv.CmdStat, "/usr/bin/stat", "/bin/stat")
	reg(debianriscv.CmdGNUTar, "/usr/bin/tar", "/bin/tar")
	reg(solaris11.CmdGNUDD, "/usr/bin/dd", "/bin/dd")

	reg(e.cmdUname, "/usr/bin/uname", "/bin/uname")
	reg(cmdArch, "/usr/bin/arch", "/bin/arch")
	reg(e.cmdHostname, "/usr/bin/hostname", "/bin/hostname")
	reg(cmdNproc, "/usr/bin/nproc")
	reg(cmdLscpu, "/usr/bin/lscpu")
	reg(cmdLsblk, "/usr/bin/lsblk")
	reg(cmdLspci, "/usr/bin/lspci")
	reg(debianriscv.CmdLsmod, "/usr/bin/lsmod", "/usr/sbin/lsmod", "/sbin/lsmod")
	reg(debianriscv.CmdModprobe, "/usr/bin/modprobe", "/usr/sbin/modprobe", "/sbin/modprobe")
	reg(cmdDmidecode, "/usr/bin/dmidecode", "/usr/sbin/dmidecode", "/sbin/dmidecode")
	reg(debianriscv.CmdSysctl, "/usr/bin/sysctl", "/usr/sbin/sysctl", "/sbin/sysctl")
	reg(cmdFree, "/usr/bin/free")
	reg(e.cmdUptime, "/usr/bin/uptime")
	reg(cmdDmesg, "/usr/bin/dmesg")
	reg(e.cmdPs, "/usr/bin/ps", "/bin/ps")
	reg(cmdTop, "/usr/bin/top")
	reg(cmdPgrepPkill, "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/killall")
	reg(e.cmdW, "/usr/bin/w")
	reg(cmdWho, "/usr/bin/who")
	reg(e.cmdID, "/usr/bin/id")
	reg(cmdDf, "/usr/bin/df", "/bin/df")
	reg(cmdMount, "/usr/bin/mount", "/bin/mount")

	// Fedora / RHEL ecosystem tools.
	reg(cmdDnf, "/usr/bin/dnf", "/usr/bin/yum")
	reg(cmdRpm, "/usr/bin/rpm")
	reg(cmdGetenforce, "/usr/bin/getenforce", "/usr/sbin/getenforce", "/sbin/getenforce")
	reg(cmdSetenforce, "/usr/bin/setenforce", "/usr/sbin/setenforce", "/sbin/setenforce")
	reg(cmdSestatus, "/usr/bin/sestatus", "/usr/sbin/sestatus", "/sbin/sestatus")
	reg(cmdFirewallCmd, "/usr/bin/firewall-cmd")
	reg(cmdPodman, "/usr/bin/podman")

	// Networking & firewall.
	reg(e.cmdIP, "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip")
	reg(e.cmdSS, "/usr/bin/ss", "/usr/sbin/ss")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(e.cmdIfconfig, "/usr/bin/ifconfig", "/usr/sbin/ifconfig", "/sbin/ifconfig")
	reg(debianriscv.CmdIptables,
		"/usr/bin/iptables", "/usr/sbin/iptables", "/sbin/iptables",
		"/usr/bin/ip6tables", "/usr/sbin/ip6tables", "/sbin/ip6tables")
	reg(debianriscv.CmdIptablesSave, "/usr/bin/iptables-save", "/usr/sbin/iptables-save", "/sbin/iptables-save")
	reg(debianriscv.CmdIptablesRestore, "/usr/bin/iptables-restore", "/usr/sbin/iptables-restore", "/sbin/iptables-restore")
	reg(debianriscv.CmdNft, "/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft")

	// Admin & transfers.
	reg(e.cmdSystemctl, "/usr/bin/systemctl")
	reg(debianriscv.CmdSystemdDetectVirt, "/usr/bin/systemd-detect-virt")
	reg(debianriscv.CmdChattr, "/usr/bin/chattr")
	reg(debianriscv.CmdLsattr, "/usr/bin/lsattr")
	reg(cmdPasswd, "/usr/bin/passwd")
	reg(debianriscv.CmdChpasswd, "/usr/bin/chpasswd", "/usr/sbin/chpasswd", "/sbin/chpasswd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBShadow, DefaultHome: "/home", DefaultShell: "/bin/bash",
		HashPrefix: "$y$j9T$", ShadowGroup: "root", MinUID: 1000,
	}
	reg(shell.NewUseraddCmd(uadm),
		"/usr/bin/useradd", "/usr/sbin/useradd", "/sbin/useradd",
		"/usr/bin/adduser", "/usr/sbin/adduser", "/sbin/adduser")
	reg(shell.NewUsermodCmd(uadm), "/usr/bin/usermod", "/usr/sbin/usermod", "/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/bin/userdel", "/usr/sbin/userdel", "/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm),
		"/usr/bin/groupadd", "/usr/sbin/groupadd", "/sbin/groupadd",
		"/usr/bin/groupdel", "/usr/sbin/groupdel", "/sbin/groupdel")
	reg(shell.NewGpasswdCmd(uadm), "/usr/bin/gpasswd")
	reg(cmdSu, "/usr/bin/su")
	reg(cmdSudo, "/usr/bin/sudo")
	reg(cmdPower, "/usr/bin/shutdown", "/usr/bin/reboot", "/usr/bin/halt", "/usr/bin/poweroff",
		"/usr/sbin/shutdown", "/usr/sbin/reboot", "/usr/sbin/halt", "/usr/sbin/poweroff")

	xferCfg := solaris11.TransferConfig{Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/2.2.0", CurlUA: "curl/8.11.1"}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/bin/curl")
	reg(e.cmdOutboundStub, "/usr/bin/scp", "/usr/bin/ssh", "/usr/bin/telnet", "/usr/bin/nc")
	return cmds
}

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM, showO bool
	anyFlag := false
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		for _, ch := range arg[1:] {
			anyFlag = true
			switch ch {
			case 'a':
				showS, showN, showR, showV, showM, showO = true, true, true, true, true, true
			case 's':
				showS = true
			case 'n':
				showN = true
			case 'r':
				showR = true
			case 'v':
				showV = true
			case 'm', 'p', 'i':
				showM = true
			case 'o':
				showO = true
			default:
				proc.Errorf("uname: invalid option -- '%c'", ch)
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
	if showO {
		parts = append(parts, "GNU/Linux")
	}
	proc.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func cmdArch(_ context.Context, p *shell.Proc) int  { p.Printf("x86_64\n"); return 0 }
func cmdNproc(_ context.Context, p *shell.Proc) int { p.Printf("%d\n", cpuCores); return 0 }

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-f") {
		p.Printf("%s.%s\n", e.Config.Hostname, e.Config.Domain)
		return 0
	}
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func cmdLscpu(_ context.Context, p *shell.Proc) int {
	p.Printf("Architecture:             x86_64\n")
	p.Printf("  CPU op-mode(s):         32-bit, 64-bit\n")
	p.Printf("  Byte Order:             Little Endian\n")
	p.Printf("CPU(s):                   %d\n", cpuCores)
	p.Printf("Vendor ID:                AuthenticAMD\n")
	p.Printf("  Model name:             %s\n", cpuModelName)
	p.Printf("    Core(s) per socket:   %d\n", cpuCores)
	return 0
}

func cmdLsblk(_ context.Context, p *shell.Proc) int {
	p.Printf("NAME              MAJ:MIN RM   SIZE RO TYPE MOUNTPOINTS\n")
	p.Printf("nvme0n1           259:0    0 465.8G  0 disk \n")
	p.Printf("├─nvme0n1p1       259:1    0   600M  0 part /boot/efi\n")
	p.Printf("├─nvme0n1p2       259:2    0     1G  0 part /boot\n")
	p.Printf("└─nvme0n1p3       259:3    0 464.2G  0 part \n")
	p.Printf("  └─fedora-root   253:0    0   450G  0 lvm  /\n")
	return 0
}

func cmdLspci(_ context.Context, p *shell.Proc) int {
	p.Printf("00:00.0 Host bridge: Advanced Micro Devices, Inc. [AMD] Starship/Matisse Root Complex\n")
	p.Printf("01:00.0 Ethernet controller: Intel Corporation I350 Gigabit Network Connection (rev 01)\n")
	p.Printf("02:00.0 Non-Volatile memory controller: Micron Technology Inc 7450 PRO NVMe SSD\n")
	return 0
}

func cmdDmidecode(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("/sys/firmware/dmi/tables/smbios_entry_point: Permission denied")
		return 1
	}
	p.Printf("# dmidecode 3.6\nSystem Information\n\tManufacturer: Dell Inc.\n\tProduct Name: PowerEdge R6515\n")
	return 0
}

func cmdFree(_ context.Context, p *shell.Proc) int {
	div := 1
	if slices.Contains(p.Args[1:], "-m") {
		div = 1024
	}
	p.Printf("               total        used        free      shared  buff/cache   available\n")
	p.Printf("Mem:     %11d %11d %11d %11d %11d %11d\n",
		memTotalKB/div, 3661320/div, 24120800/div, 18420/div, 5060520/div, 29184200/div)
	p.Printf("Swap:    %11d %11d %11d\n", 8388604/div, 0, 8388604/div)
	return 0
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	dur := max(time.Since(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	p.Printf(" %s up %d days, %2d:%02d,  1 user,  load average: 0.08, 0.11, 0.09\n",
		time.Now().UTC().Format("15:04:05"), days, hours, mins)
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	if p.Sh.FS.User != "root" {
		p.Errorf("dmesg: read kernel buffer failed: Operation not permitted")
		return 1
	}
	p.Printf("[    0.000000] %s\n", kernelBuildLine)
	p.Printf("[    0.000000] DMI: Dell Inc. PowerEdge R6515/0R4CNN, BIOS 2.13.3 09/12/2024\n")
	p.Printf("[    1.042180] SELinux:  Initializing.\n")
	return 0
}

type procRow struct {
	user, tty, stat, cmd, args string
	pid, ppid, vsz, rss        int
}

func procList(p *shell.Proc) []procRow {
	rows := []procRow{
		{
			pid: 1, ppid: 0, user: "root", tty: "?", stat: "Ss", vsz: 24180, rss: 14120,
			cmd: "systemd", args: "/usr/lib/systemd/systemd --switched-root --system",
		},
		{
			pid: 420, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 42180, rss: 11240,
			cmd: "systemd-journald", args: "/usr/lib/systemd/systemd-journald",
		},
		{
			pid: 780, ppid: 1, user: "root", tty: "?", stat: "Ssl", vsz: 312400, rss: 44820,
			cmd: "firewalld", args: "/usr/bin/python3 -sP /usr/sbin/firewalld --nofork --nopid",
		},
		{pid: 884, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 7120, rss: 3140, cmd: "crond", args: "/usr/sbin/crond -n"},
		{
			pid: 912, ppid: 1, user: "root", tty: "?", stat: "Ss", vsz: 16420, rss: 8840,
			cmd: "sshd", args: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
		},
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, procRow{
			pid: vp.PID, ppid: vp.PPID, user: vp.User, tty: "?", stat: "Ssl",
			vsz: 65536, rss: 24576, cmd: vp.Cmd, args: vp.Args,
		})
	}
	rows = append(rows,
		procRow{pid: p.Sh.PID, ppid: 912, user: p.Sh.FS.User, tty: "pts/0", stat: "Ss", vsz: 8420, rss: 4120, cmd: "bash", args: "-bash"},
		procRow{
			pid: p.PID, ppid: p.Sh.PID, user: p.Sh.FS.User, tty: "pts/0", stat: "R+",
			vsz: 7210, rss: 3180, cmd: path.Base(p.Path), args: strings.Join(p.Args, " "),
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
		for _, pr := range procList(p) {
			p.Printf("%-10s %5d  0.0  0.1 %7d %6d %-8s %-4s %-6s  0:01 %s\n",
				pr.user, pr.pid, pr.vsz, pr.rss, pr.tty, pr.stat, boot, pr.args)
		}
		return 0
	}
	if full || len(p.Args) > 1 {
		p.Printf("%-10s %5s %5s  C %-6s %-8s %8s %s\n", "UID", "PID", "PPID", "STIME", "TTY", "TIME", "CMD")
		for _, pr := range procList(p) {
			ppid := 1
			if pr.pid == 1 {
				ppid = 0
			}
			p.Printf("%-10s %5d %5d  0 %-6s %-8s 00:00:01 %s\n", pr.user, pr.pid, ppid, boot, pr.tty, pr.args)
		}
		return 0
	}
	p.Printf("%5s %-8s %8s %s\n", "PID", "TTY", "TIME", "CMD")
	p.Printf("%5d %-8s 00:00:00 bash\n", p.Sh.PID, "pts/0")
	p.Printf("%5d %-8s 00:00:00 ps\n", p.PID, "pts/0")
	return 0
}

func cmdTop(_ context.Context, p *shell.Proc) int {
	rows := procList(p)
	p.Printf("top - %s up 18 days,  1 user,  load average: 0.08, 0.11, 0.09\n", time.Now().UTC().Format("15:04:05"))
	p.Printf("Tasks: %3d total,   1 running, %3d sleeping,   0 stopped,   0 zombie\n", len(rows), len(rows)-1)
	p.Printf("%%Cpu(s):  0.6 us,  0.3 sy,  0.0 ni, 99.1 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n")
	p.Printf("MiB Mem :  32072.9 total,  23555.5 free,   3575.5 used,   4941.9 buff/cache\n")
	p.Printf("MiB Swap:   8192.0 total,   8192.0 free,      0.0 used.  28497.4 avail Mem\n\n")
	p.Printf("    PID USER      PR  NI    VIRT    RES    SHR S  %%CPU  %%MEM     TIME+ COMMAND\n")
	for _, pr := range rows {
		p.Printf("%7d %-9s 20   0 %7d %6d %6d S   0.0  0.1   0:01.05 %s\n",
			pr.pid, pr.user, pr.vsz, pr.rss, pr.rss/2, pr.cmd)
	}
	return 0
}

func cmdPgrepPkill(_ context.Context, p *shell.Proc) int {
	rows := procList(p)
	procs := make([]solaris11.ProcessInfo, len(rows))
	for i, r := range rows {
		procs[i] = solaris11.ProcessInfo{PID: r.pid, Cmd: r.cmd, Args: r.args}
	}
	return solaris11.RunPgrepPkill(p, procs)
}

func (e *Env) cmdW(_ context.Context, p *shell.Proc) int {
	_ = e.cmdUptime(context.Background(), p) //nolint:contextcheck // pure print helper
	p.Printf("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n")
	p.Printf("%-8s pts/0    10.42.8.2        %s    0.00s  0.02s  0.00s w\n", p.Sh.FS.User, time.Now().UTC().Format("15:04"))
	return 0
}

func cmdWho(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s pts/0        %s (10.42.8.2)\n", p.Sh.FS.User, time.Now().UTC().Format("2006-01-02 15:04"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunID(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{
			User:   usr.Name,
			Group:  usr.Group,
			UID:    usr.UID,
			GID:    usr.GID,
			Suffix: " context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023",
		}
	})
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-h") {
		p.Printf("Filesystem              Size  Used Avail Use%% Mounted on\n")
		p.Printf("/dev/mapper/fedora-root 450G   42G  409G  10%% /\n")
		p.Printf("/dev/nvme0n1p2          974M  284M  623M  32%% /boot\n")
		p.Printf("tmpfs                    16G  1.2M   16G   1%% /tmp\n")
		return 0
	}
	p.Printf("Filesystem              1K-blocks     Used Available Use%% Mounted on\n")
	p.Printf("/dev/mapper/fedora-root 471859200 44040192 427819008  10%% /\n")
	p.Printf("/dev/nvme0n1p2             996780   290816    637952  32%% /boot\n")
	return 0
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	if data, err := p.Sh.FS.ReadFile("/proc/mounts"); err == nil {
		p.Printf("%s", string(data))
	}
	return 0
}

func cmdDnf(_ context.Context, p *shell.Proc) int {
	p.Printf("Updating and loading repositories:\n Repositories loaded.\nNothing to do.\n")
	return 0
}

func cmdRpm(_ context.Context, p *shell.Proc) int {
	p.Printf("fedora-release-server-42-30.noarch\nkernel-6.14.4-300.fc42.x86_64\n" +
		"openssh-server-9.9p1-7.fc42.x86_64\npodman-5.4.2-1.fc42.x86_64\nfirewalld-2.3.0-2.fc42.noarch\n")
	return 0
}

func cmdGetenforce(_ context.Context, p *shell.Proc) int { p.Printf("Enforcing\n"); return 0 }
func cmdSetenforce(_ context.Context, _ *shell.Proc) int { return 0 }
func cmdSestatus(_ context.Context, p *shell.Proc) int {
	p.Printf("SELinux status:                 enabled\nSELinuxfs mount:                /sys/fs/selinux\n" +
		"Current mode:                   enforcing\nMode from config file:          enforcing\n" +
		"Loaded policy name:             targeted\n")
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
	p.Printf("FedoraServer (default, active)\n  target: default\n  interfaces: ens3\n" +
		"  services: cockpit dhcpv6-client ssh\n  ports: \n")
	return 0
}

func cmdPodman(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && p.Args[1] == "ps" {
		p.Printf("CONTAINER ID  IMAGE                                    COMMAND     CREATED      STATUS          PORTS  NAMES\n")
		p.Printf("9c2e14a81f04  registry.fedoraproject.org/fedora:42     /bin/sleep  8 days ago   Up 8 days ago          api-worker\n")
		return 0
	}
	p.Printf("podman version 5.4.2\n")
	return 0
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	if len(p.Args) >= 2 && strings.HasPrefix(p.Args[1], "r") {
		p.Printf("default via %s dev ens3 proto static metric 100\n", e.Config.Gateway)
		return 0
	}
	p.Printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n")
	p.Printf("2: ens3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"+
		"    link/ether %s brd ff:ff:ff:ff:ff:ff\n    inet %s/24 scope global ens3\n",
		defaultMAC, e.Config.IPv4)
	return 0
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	p.Printf("Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n")
	p.Printf("tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:((\"sshd\",pid=912,fd=3))\n")
	p.Printf("tcp   LISTEN 0      4096   *:9090             *:*               users:((\"systemd\",pid=1,fd=48))\n")
	p.Printf("tcp   ESTAB  0      0      %s:22       10.42.8.2:50120   users:((\"sshd\",pid=1402,fd=4))\n", e.Config.IPv4)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      912/sshd\n")
	p.Printf("tcp        0      0 %-23s 10.42.8.2:50120         ESTABLISHED 1402/sshd\n", e.Config.IPv4+":22")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	p.Printf("ens3: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"+
		"        inet %s  netmask %s\n        ether %s  (Ethernet)\n",
		e.Config.IPv4, defaultNetmask, defaultMAC)
	return 0
}

func (e *Env) cmdSystemctl(ctx context.Context, proc *shell.Proc) int {
	return debianriscv.RunSystemctl(ctx, proc, e.Config.Hostname, e.Units)
}

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	return shell.RunPasswd(p, "passwd: all authentication tokens updated successfully.")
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
