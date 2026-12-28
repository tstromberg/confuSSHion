package debianriscv

import (
	"context"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func (e *Env) cmdHostid(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Hardware.HostID)
	return 0
}

// CheckTopTTY reports whether top may run; see unixcmd.TopTTY.
func CheckTopTTY(p *shell.Proc) bool { return unixcmd.TopTTY(p) }

// PrintLscpu prints util-linux lscpu output; see unixcmd.PrintLscpu.
func PrintLscpu(p *shell.Proc, lines []string) { unixcmd.PrintLscpu(p, lines) }

func (e *Env) cmdLscpu(_ context.Context, p *shell.Proc) int {
	PrintLscpu(p, []string{
		fmt.Sprintf("Architecture:            %s", e.Hardware.Arch),
		"  Byte Order:            Little Endian",
		fmt.Sprintf("CPU(s):                  %d", e.Hardware.Cores),
		fmt.Sprintf("  On-line CPU(s) list:   0-%d", e.Hardware.Cores-1),
		"Vendor ID:               0x489",
		fmt.Sprintf("  Model name:            %s", e.Hardware.CPUModel),
		"    Thread(s) per core:  1",
		fmt.Sprintf("    Core(s) per socket:  %d", e.Hardware.Cores),
		"    Socket(s):           1",
		fmt.Sprintf("    CPU max MHz:         %d.0000", e.Hardware.ClockMHz),
		"    CPU min MHz:         375.0000",
		fmt.Sprintf("  ISA:                   %s", e.Hardware.ISA),
		fmt.Sprintf("  MMU:                   %s", e.Hardware.MMU),
		"Caches (sum of all):",
		"  L1d:                   128 KiB (4 instances)",
		"  L1i:                   128 KiB (4 instances)",
		"  L2:                    2 MiB (1 instance)",
	})
	return 0
}

func (*Env) cmdLsblk(_ context.Context, p *shell.Proc) int {
	return linuxcmd.RunLsblk(p, defaultDisks())
}

func (*Env) cmdFdisk(_ context.Context, p *shell.Proc) int {
	return linuxcmd.RunFdisk(p, defaultDisks())
}

func (*Env) cmdBlkid(_ context.Context, p *shell.Proc) int {
	return linuxcmd.RunBlkid(p, defaultDisks())
}

func (e *Env) cmdFindmnt(_ context.Context, p *shell.Proc) int {
	return linuxcmd.RunFindmnt(p, e.Mounts)
}

func (*Env) cmdSwapon(_ context.Context, p *shell.Proc) int {
	return linuxcmd.RunSwapon(p)
}

func (*Env) cmdLsusb(_ context.Context, p *shell.Proc) int {
	return linuxcmd.RunLsusb(p, defaultUSB())
}

func (e *Env) allProcesses(p *shell.Proc) []Process {
	now := time.Now().UTC()
	hidden := webapp.HiddenDaemonPIDs(e.webDaemons(), p.Sh.FS)
	out := make([]Process, 0, len(e.Processes))
	for i := range e.Processes {
		if hidden[e.Processes[i].PID] {
			continue
		}
		out = append(out, e.Processes[i])
	}
	seenPID := make(map[int]bool, len(out)+8)
	for i := range out {
		seenPID[out[i].PID] = true
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		if seenPID[vp.PID] {
			continue
		}
		seenPID[vp.PID] = true
		start := time.Unix(vp.Started, 0).UTC()
		tty := "?"
		if vp.Unit == "" {
			tty = unixcmd.SessionTTY(p)
		}
		out = append(out, Process{
			PID: vp.PID, PPID: vp.PPID, User: vp.User, TTY: tty, Stat: "Ssl", Start: start,
			VSZKB: 32768, RSSKB: 12480, Cmd: vp.Cmd, Args: vp.Args,
		})
	}
	for _, job := range p.Sh.Jobs() {
		if seenPID[job.PID] {
			continue
		}
		seenPID[job.PID] = true
		out = append(out, Process{
			PID: job.PID, PPID: p.Sh.PID, User: p.Sh.FS.User, TTY: unixcmd.SessionTTY(p), Stat: "S", Start: job.Start,
			VSZKB: 16384, RSSKB: 6144, Cmd: shell.ExtractCmdName(job.Cmd), Args: job.Cmd,
		})
	}
	out = append(out,
		Process{
			PID: p.Sh.PID, PPID: 446, User: p.Sh.FS.User, TTY: unixcmd.SessionTTY(p), Stat: "Ss", Start: p.Sh.Login,
			VSZKB: 8420, RSSKB: 4120, Cmd: "bash", Args: "-bash",
		},
		Process{
			PID: p.PID, PPID: p.Sh.PID, User: p.Sh.FS.User, TTY: unixcmd.SessionTTY(p), Stat: "R+", Start: now,
			VSZKB: 7210, RSSKB: 3180, Cmd: path.Base(p.Path), Args: strings.Join(p.Args, " "),
		},
	)
	return out
}

// procs is allProcesses as the shared process commands take it.
func (e *Env) procs(p *shell.Proc) []unixcmd.Proc {
	raw := e.allProcesses(p)
	out := make([]unixcmd.Proc, len(raw))
	for i := range raw {
		r := &raw[i]
		out[i] = unixcmd.Proc{
			Start: r.Start, User: r.User, TTY: r.TTY, Stat: r.Stat, Cmd: r.Cmd, Args: r.Args,
			CPU: r.CPUTime, PID: r.PID, PPID: r.PPID, VSZKB: r.VSZKB, RSSKB: r.RSSKB,
		}
	}
	return out
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	t1 := time.Now().UTC().Add(-27 * time.Hour)
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.24.6.2")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", p.Sh.FS.User, jumpIP, p.Sh.Login.UTC().Format("Mon Jan _2 15:04"))
	p.Printf("%-8s pts/0        %-16s %s - %s  (00:18)\n", "ops", jumpIP, t1.Format("Mon Jan _2 15:04"), t1.Add(18*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot  %-16s %s   still running\n\n", kernelRelease, e.BootTime.Format("Mon Jan _2 15:04"))
	p.Printf("wtmp begins %s\n", e.BootTime.Format("Mon Jan _2 15:04:05 2006"))
	return 0
}

func (e *Env) cmdDf(_ context.Context, p *shell.Proc) int {
	return linuxcmd.RunDf(p, e.Mounts)
}

func (e *Env) cmdMount(_ context.Context, p *shell.Proc) int {
	return linuxcmd.RunMount(p, e.Mounts)
}

func (e *Env) cmdUmount(_ context.Context, p *shell.Proc) int {
	return linuxcmd.RunUmount(p, e.Mounts)
}

func (e *Env) cmdIP(_ context.Context, p *shell.Proc) int {
	sub := "addr"
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		sub = arg
		break
	}
	switch {
	case strings.HasPrefix(sub, "r"): // route
		p.Printf("default via %s dev end0 proto dhcp src %s metric 100\n", e.Config.Gateway, e.Config.IPv4)
		p.Printf("10.24.6.0/24 dev end0 proto kernel scope link src %s metric 100\n", e.Config.IPv4)
	case strings.HasPrefix(sub, "n"): // neigh
		p.Printf("%s dev end0 lladdr 52:54:00:1a:2b:3c REACHABLE\n", e.Config.Gateway)
	case strings.HasPrefix(sub, "l"): // link
		for i, iface := range e.Interfaces {
			p.Printf("%d: %s: <%s> mtu %d qdisc mq state %s mode DEFAULT group default qlen 1000\n",
				i+1, iface.Name, iface.Flags, iface.MTU, iface.State)
			kind := "link/ether"
			if iface.Name == "lo" {
				kind = "link/loopback"
			}
			p.Printf("    %s %s brd ff:ff:ff:ff:ff:ff\n", kind, iface.MAC)
		}
	default: // addr
		for i, iface := range e.Interfaces {
			p.Printf("%d: %s: <%s> mtu %d qdisc mq state %s group default qlen 1000\n",
				i+1, iface.Name, iface.Flags, iface.MTU, iface.State)
			kind := "link/ether"
			if iface.Name == "lo" {
				kind = "link/loopback"
			}
			p.Printf("    %s %s brd ff:ff:ff:ff:ff:ff\n", kind, iface.MAC)
			p.Printf("    inet %s/%d scope global %s\n", iface.IPv4, iface.CIDR, iface.Name)
			p.Printf("       valid_lft forever preferred_lft forever\n")
			if iface.IPv6 != "" {
				p.Printf("    inet6 %s scope link\n", iface.IPv6)
				p.Printf("       valid_lft forever preferred_lft forever\n")
			}
		}
	}
	return 0
}

func (e *Env) cmdSS(_ context.Context, p *shell.Proc) int {
	p.Printf("Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n")
	p.Printf("udp   UNCONN 0      0      127.0.0.53%%lo:53    0.0.0.0:*         users:((\"systemd-resolve\",pid=344,fd=14))\n")
	p.Printf("tcp   LISTEN 0      128    0.0.0.0:22          0.0.0.0:*         users:((\"sshd\",pid=446,fd=3))\n")
	p.Printf("tcp   LISTEN 0      128    127.0.0.53%%lo:53    0.0.0.0:*         users:((\"systemd-resolve\",pid=344,fd=15))\n")
	socks := e.webSockets(p.Sh.FS)
	for i := range socks {
		p.Printf("%s", socks[i].SSLine())
	}
	p.Printf("tcp   LISTEN 0      128    [::]:22             [::]:*            users:((\"sshd\",pid=446,fd=4))\n")
	listenOnly, showAll := false, false
	for _, a := range p.Args[1:] {
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
			if strings.Contains(a, "l") {
				listenOnly = true
			}
			if strings.Contains(a, "a") {
				showAll = true
			}
		}
	}
	if !listenOnly || showAll {
		p.Printf("tcp   ESTAB  0      0      %s:22      10.24.6.2:51942   users:((\"sshd\",pid=1108,fd=4))\n", e.Config.IPv4)
	}
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") || !strings.Contains(arg, "r") {
			continue
		}
		p.Printf("Kernel IP routing table\n")
		p.Printf("Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n")
		p.Printf("0.0.0.0         %-15s 0.0.0.0         UG        0 0          0 end0\n", e.Config.Gateway)
		p.Printf("10.24.6.0       0.0.0.0         255.255.255.0   U         0 0          0 end0\n")
		return 0
	}
	p.Printf("Active Internet connections (servers and established)\n")
	p.Printf("Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n")
	p.Printf("tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      446/sshd: /usr/sbin\n")
	p.Printf("tcp        0      0 127.0.0.53:53           0.0.0.0:*               LISTEN      344/systemd-resolve\n")
	socks := e.webSockets(p.Sh.FS)
	for i := range socks {
		p.Printf("%s", socks[i].NetstatLine())
	}
	p.Printf("tcp        0      0 %-23s 10.24.6.2:51942         ESTABLISHED 1108/sshd\n", e.Config.IPv4+":22")
	p.Printf("tcp6       0      0 :::22                   :::*                    LISTEN      446/sshd: /usr/sbin\n")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	for _, iface := range e.Interfaces {
		p.Printf("%s: flags=4163<%s>  mtu %d\n", iface.Name, iface.Flags, iface.MTU)
		p.Printf("        inet %s  netmask %s\n", iface.IPv4, e.Config.Netmask)
		if iface.IPv6 != "" {
			p.Printf("        inet6 %s  prefixlen 64  scopeid 0x20<link>\n", strings.Split(iface.IPv6, "/")[0])
		}
		if iface.Name != "lo" {
			p.Printf("        ether %s  txqueuelen 1000  (Ethernet)\n", iface.MAC)
		}
		p.Printf("        RX packets 3841920  bytes 4829140212 (4.4 GiB)\n")
		p.Printf("        TX packets 2184910  bytes 1924812044 (1.7 GiB)\n\n")
	}
	return 0
}

func (e *Env) cmdDpkg(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		switch arg {
		case "--print-architecture":
			p.Printf("%s\n", e.Hardware.Arch)
			return 0
		case "--version":
			p.Printf("Debian 'dpkg' package management program version 1.22.18 (%s).\n", e.Hardware.Arch)
			p.Printf("This is free software; see the GNU General Public License version 2 or\nlater for copying conditions. There is NO warranty.\n")
			return 0
		default:
		}
	}
	raw, err := p.Sh.FS.ReadFile("/var/lib/dpkg/status")
	if err != nil {
		p.Printf("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n")
		p.Printf("+++-==============================-==============================-============-=========================================\n")
		p.Printf("ii  base-files                     13.8+deb13u8                   riscv64      Debian base system miscellaneous files\n")
		p.Printf("ii  bash                           5.2.37-2+b10                   riscv64      GNU Bourne Again SHell\n")
		p.Printf("ii  coreutils                      9.7-3                          riscv64      GNU core utilities\n")
		return 0
	}
	p.Printf("Desired=Unknown/Install/Remove/Purge/Hold\n")
	p.Printf("| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n")
	p.Printf("+++-==============================-==============================-============-=========================================\n")
	for stanza := range strings.SplitSeq(string(raw), "\n\n") {
		var pkg, ver, arch, desc string
		for line := range strings.Lines(stanza) {
			line = strings.TrimRight(line, "\r\n")
			switch {
			case strings.HasPrefix(line, "Package: "):
				pkg = strings.TrimPrefix(line, "Package: ")
			case strings.HasPrefix(line, "Version: "):
				ver = strings.TrimPrefix(line, "Version: ")
			case strings.HasPrefix(line, "Architecture: "):
				arch = strings.TrimPrefix(line, "Architecture: ")
			case strings.HasPrefix(line, "Description: "):
				desc = strings.TrimPrefix(line, "Description: ")
			default:
			}
		}
		if pkg != "" {
			p.Printf("ii  %-30s %-30s %-12s %s\n", pkg, ver, arch, desc)
		}
	}
	return 0
}

func (*Env) cmdApt(_ context.Context, p *shell.Proc) int {
	sub := ""
	simulate := false
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-v", "--version":
			p.Printf("apt 3.0.4 (riscv64)\n")
			return 0
		case "-s", "--simulate", "--just-print", "--dry-run":
			simulate = true
			continue
		default:
		}
		if !strings.HasPrefix(arg, "-") && sub == "" {
			sub = arg
		}
	}
	switch sub {
	case "list":
		p.Printf("Listing...\nbase-files/testing,now 13.8+deb13u8 riscv64 [installed]\nbash/testing,now 5.2.37-2+b10 riscv64 [installed]\ncoreutils/testing,now 9.7-3 riscv64 [installed]\n")
		return 0
	case "update":
		if p.Sh.FS.User != "root" {
			p.Errorf("E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)")
			return 100
		}
		p.Printf("Hit:1 http://deb.debian.org/debian trixie InRelease\n")
		p.Printf("Hit:2 http://deb.debian.org/debian trixie-updates InRelease\n")
		p.Printf("Hit:3 http://deb.debian.org/debian-security trixie-security InRelease\n")
		p.Printf("All packages are up to date.\n")
		return 0
	case "install", "upgrade", "dist-upgrade", "remove":
		if simulate {
			p.Printf("NOTE: This is only a simulation!\nReading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
			return 0
		}
		if p.Sh.FS.User != "root" {
			p.Errorf("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)")
			return 100
		}
		p.Printf("Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n")
		p.Errorf("E: Unable to locate package or temporary failure resolving 'deb.debian.org'")
		return 100
	default:
		p.Printf("apt 3.0.4 (riscv64)\nUsage: apt [options] command\n")
		return 0
	}
}

func (*Env) cmdSudo(ctx context.Context, p *shell.Proc) int {
	return posixcmd.RunSudo(ctx, p, "sudo")
}

func (*Env) cmdDmidecode(_ context.Context, proc *shell.Proc) int {
	if proc.Sh.FS.User != "root" {
		proc.Errorf("/sys/firmware/dmi/tables/smbios_entry_point: Permission denied")
		return 1
	}
	proc.Printf("# dmidecode 3.6\n")
	proc.Printf("Scanning /dev/mem for entry point.\n")
	proc.Printf("# No SMBIOS nor DMI entry point found, sorry.\n")
	return 0
}
