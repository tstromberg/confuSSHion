package ultrix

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

// Commands returns the map of native DEC ULTRIX V4.5 RISC commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 130)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	portable := solaris11.PortableCommands()
	for name, fn := range portable {
		reg(fn, "/bin/"+name, "/usr/bin/"+name, "/usr/ucb/"+name)
	}

	reg(shell.Sh, "/bin/sh", "/bin/sh5", "/bin/csh")
	reg(debianriscv.CmdLs, "/bin/ls")
	reg(debianriscv.CmdGNUTar, "/bin/tar")

	reg(e.cmdUname, "/bin/uname")
	reg(e.cmdHostname, "/bin/hostname")
	reg(cmdUerf, "/usr/etc/uerf")
	reg(cmdSizer, "/etc/sizer")
	reg(cmdSetld, "/etc/setld")
	reg(cmdPstat, "/etc/pstat")
	reg(cmdVmstat, "/usr/ucb/vmstat")
	reg(e.cmdUptime, "/usr/ucb/uptime")
	reg(e.cmdW, "/usr/ucb/w")
	reg(cmdWho, "/bin/who")
	reg(e.cmdID, "/bin/id")
	reg(cmdPs, "/bin/ps")
	reg(cmdDf, "/bin/df")
	reg(cmdMount, "/etc/mount")
	reg(e.cmdIfconfig, "/etc/ifconfig")
	reg(e.cmdRoute, "/etc/route")
	reg(e.cmdNetstat, "/usr/ucb/netstat")
	reg(cmdPasswd, "/bin/passwd")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBClassicPasswd, DefaultHome: "/usr/users", DefaultShell: "/bin/sh",
		DefaultGroup: "users", GroupPasswd: "*", MinUID: 101,
	}
	reg(shell.NewUseraddCmd(uadm), "/etc/adduser", "/etc/useradd")
	reg(shell.NewUsermodCmd(uadm), "/etc/usermod")
	reg(shell.NewUserdelCmd(uadm), "/etc/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/etc/groupadd")
	reg(cmdSu, "/bin/su")
	reg(cmdPower, "/etc/reboot", "/etc/halt", "/etc/shutdown")

	xferCfg := solaris11.TransferConfig{Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.9.1"}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/local/bin/wget")
	reg(e.cmdOutboundStub, "/usr/local/bin/ssh", "/usr/local/bin/scp", "/usr/ucb/telnet", "/usr/ucb/ftp")
	return cmds
}

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM bool
	anyFlag := false
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		for _, ch := range arg[1:] {
			anyFlag = true
			switch ch {
			case 'a':
				showS, showN, showR, showV, showM = true, true, true, true, true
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
			default:
				proc.Errorf("uname: illegal option -- %c\nusage: uname [-snrvma]", ch)
				return 1
			}
		}
	}
	if !anyFlag {
		showS = true
	}
	var parts []string
	if showS {
		parts = append(parts, "ULTRIX")
	}
	if showN {
		parts = append(parts, e.Config.Hostname)
	}
	if showR {
		parts = append(parts, "4.5")
	}
	if showV {
		parts = append(parts, "0")
	}
	if showM {
		parts = append(parts, "RISC")
	}
	proc.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func cmdUerf(_ context.Context, p *shell.Proc) int {
	p.Printf("uerf version 4.2-011 (123)\n\n")
	p.Printf("********************************* ENTRY     1. *********************************\n")
	p.Printf("----- EVENT INFORMATION -----\n")
	p.Printf("EVENT CLASS                             OPERATIONAL EVENT\n")
	p.Printf("OS EVENT TYPE                  300.     SYSTEM STARTUP\n")
	p.Printf("MESSAGE                                 ULTRIX V4.5 (Rev. 47) System #1\n")
	p.Printf("                                        real mem  = 67108864\n")
	p.Printf("                                        avail mem = 56844288\n")
	p.Printf("                                        DECstation 5000/240 - KN03-AA\n")
	p.Printf("                                        MIPS R3000A 40MHz (FPU R3010A)\n")
	p.Printf("                                        ln0 at ioasic0 ( %s )\n", defaultMAC)
	p.Printf("                                        asc0 at ioasic0 ( NCR 53C94 SCSI )\n")
	p.Printf("                                        rz0 at asc0 bus 0 target 0 lun 0 (DEC RZ25)\n")
	return 0
}

func cmdSizer(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-m") {
		p.Printf("64\n")
		return 0
	}
	p.Printf("cpu\t\t\"DS5000_300\"\n")
	return 0
}

func cmdSetld(_ context.Context, p *shell.Proc) int {
	p.Printf("Subset          Status          Description\n")
	p.Printf("------          ------          -----------\n")
	p.Printf("UDTBASE450      installed       Base System\n")
	p.Printf("UDTBIN450       installed       Additional Commands and Utilities\n")
	p.Printf("UDTINET450      installed       TCP/IP Networking Utilities\n")
	p.Printf("UDTDEV450       installed       Software Development Utilities\n")
	p.Printf("UDTMAN450       installed       Reference Pages\n")
	return 0
}

func cmdPstat(_ context.Context, p *shell.Proc) int {
	p.Printf("48128k allocated, 12840k used, 35288k available\n")
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf(" procs     memory              page            disk       faults      cpu\n")
	p.Printf(" r b w   avm   fre  re at  pi  po  fr  de  sr r0 r1 r2   in   sy  cs us sy id\n")
	p.Printf(" 0 0 0 14210 38420   0  0   0   0   0   0   0  1  0  0   64  112  38  1  2 97\n")
	return 0
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	dur := max(time.Since(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	p.Printf("  %s  up %d days, %2d:%02d,  1 user,  load average: 0.04, 0.03, 0.01\n",
		time.Now().UTC().Format("3:04pm"), days, hours, mins)
	return 0
}

func (e *Env) cmdW(_ context.Context, p *shell.Proc) int {
	_ = e.cmdUptime(context.Background(), p) //nolint:contextcheck // pure print helper
	p.Printf("User     tty       login@  idle   JCPU   PCPU  what\n")
	p.Printf("%-8s ttyp0     %s         0      0      0  w\n", p.Sh.FS.User, time.Now().UTC().Format("3:04pm"))
	return 0
}

func cmdWho(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s ttyp0    %s\t(10.45.0.2)\n", p.Sh.FS.User, time.Now().UTC().Format("Jan _2 15:04"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	return shell.RunIDCompact(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		return shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	})
}

func cmdPs(_ context.Context, p *shell.Proc) int {
	p.Printf("USER       PID %%CPU %%MEM   SZ  RSS TT STAT  TIME COMMAND\n")
	p.Printf("root         1  0.0  0.4  412  248 ?  I     0:04 /etc/init -\n")
	p.Printf("root        42  0.0  0.3  310  184 ?  S     0:12 /etc/update\n")
	p.Printf("root        84  0.0  0.5  512  290 ?  I     0:02 /etc/syslogd\n")
	p.Printf("root       112  0.0  0.4  480  260 ?  I     0:01 /usr/etc/inetd\n")
	p.Printf("root       140  0.0  1.2 1420  840 ?  I     0:06 /usr/local/sbin/sshd\n")
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		p.Printf("%-8s %5d  0.0  0.8 1024  512 ?  S     0:00 %s\n", vp.User, vp.PID, vp.Args)
	}
	p.Printf("%-8s %5d  0.0  0.6  640  380 p0 S     0:00 -sh\n", p.Sh.FS.User, p.Sh.PID)
	return 0
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 'i', 't':
			default:
				// Authentic ULTRIX 4.5 df rejects GNU -h!
				p.Errorf("df: illegal option -- %c\nusage: df [ -i ] [ -t type ] [ file | file_system ... ]", ch)
				return 1
			}
		}
	}
	// Classic two-line ULTRIX 4.5 df header.
	p.Printf("Filesystem      Total    kbytes  kbytes  %%\n")
	p.Printf("node            kbytes   used    free    used  Mounted on\n")
	p.Printf("/dev/rz0a        31671   18420   10084    65%%  /\n")
	p.Printf("/dev/rz0g       324180  142810  148952    49%%  /usr\n")
	return 0
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	p.Printf("/dev/rz0a on / type ufs (rw)\n")
	p.Printf("/dev/rz0g on /usr type ufs (rw)\n")
	return 0
}

func (e *Env) cmdIfconfig(_ context.Context, p *shell.Proc) int {
	target := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") {
			target = a
			break
		}
	}
	if target == "" || target == "ln0" {
		p.Printf("ln0: flags=c63<UP,BROADCAST,NOTRAILERS,RUNNING,DYNPROTO,MULTICAST>\n"+
			"\tinet %s netmask ffffff00 broadcast 10.45.0.255 ipmtu 1500\n", e.Config.IPv4)
	}
	if target == "" || target == "lo0" {
		p.Printf("lo0: flags=c49<UP,LOOPBACK,RUNNING,NOARP,DYNPROTO,MULTICAST>\n" +
			"\tinet 127.0.0.1 netmask ff000000 ipmtu 1536\n")
	}
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("default %s UG ln0\n", e.Config.Gateway)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") || !strings.Contains(a, "r") {
			continue
		}
		p.Printf("Routing tables\nDestination      Gateway            Flags     Refs     Use  Interface\n")
		p.Printf("default          %-18s UG           2    12480  ln0\n", e.Config.Gateway)
		p.Printf("10.45.0          %-18s U            4     3120  ln0\n", e.Config.IPv4)
		p.Printf("127.0.0.1        127.0.0.1          UH           1      140  lo0\n")
		return 0
	}
	p.Printf("Active Internet connections (including servers)\n")
	p.Printf("Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n")
	p.Printf("tcp        0      0  *.22                   *.*                    LISTEN\n")
	p.Printf("tcp        0      0  %-22s 10.45.0.2.48210        ESTABLISHED\n", e.Config.IPv4+".22")
	return 0
}

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	return shell.RunPasswd(p, "")
}

func cmdSu(_ context.Context, p *shell.Proc) int {
	p.Errorf("Sorry")
	return 1
}

func cmdPower(_ context.Context, p *shell.Proc) int {
	p.Sh.Exited = true
	return 0
}

func (e *Env) cmdOutboundStub(_ context.Context, p *shell.Proc) int {
	if e.OnOutbound != nil {
		e.OnOutbound(path.Base(p.Args[0]), p.Args[1:])
	}
	p.Errorf("%s: connect: Network is unreachable", path.Base(p.Args[0]))
	return 1
}
