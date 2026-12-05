package aix73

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

// Commands returns the map of native IBM AIX 7.3 commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 140)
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
		reg(fn, "/usr/bin/nawk")
	}

	reg(shell.Sh, "/usr/bin/ksh", "/usr/bin/ksh93", "/usr/bin/sh", "/bin/ksh", "/bin/sh")
	reg(debianriscv.CmdLs, "/usr/bin/ls")
	reg(debianriscv.CmdGNUTar, "/usr/bin/tar")

	reg(e.cmdUname, "/usr/bin/uname")
	reg(e.cmdHostname, "/usr/bin/hostname")
	reg(cmdOslevel, "/usr/bin/oslevel")
	reg(cmdLparstat, "/usr/bin/lparstat")
	reg(cmdPrtconf, "/usr/sbin/prtconf")
	reg(cmdLsdev, "/usr/sbin/lsdev")
	reg(cmdLsattr, "/usr/sbin/lsattr")
	reg(cmdLscfg, "/usr/sbin/lscfg")
	reg(cmdLsvg, "/usr/sbin/lsvg")
	reg(cmdLspv, "/usr/sbin/lspv")
	reg(cmdLsfs, "/usr/sbin/lsfs")
	reg(cmdLsuser, "/usr/sbin/lsuser")
	reg(cmdLsgroup, "/usr/sbin/lsgroup")
	reg(cmdBootinfo, "/usr/sbin/bootinfo")
	reg(cmdBindprocessor, "/usr/sbin/bindprocessor")
	reg(cmdSvmon, "/usr/bin/svmon")
	reg(cmdLslpp, "/usr/bin/lslpp")
	reg(cmdLssrc, "/usr/bin/lssrc")
	reg(cmdStartStopSrc, "/usr/bin/startsrc", "/usr/bin/stopsrc")
	reg(cmdErrpt, "/usr/bin/errpt")
	reg(cmdVmstat, "/usr/bin/vmstat")
	reg(e.cmdUptime, "/usr/bin/uptime")
	reg(e.cmdW, "/usr/bin/w")
	reg(cmdWho, "/usr/bin/who")
	reg(e.cmdID, "/usr/bin/id")
	reg(cmdPs, "/usr/bin/ps")
	reg(e.cmdTopas, "/usr/bin/topas")
	reg(cmdDf, "/usr/bin/df")
	reg(cmdMount, "/usr/sbin/mount")
	reg(e.cmdIfconfig, "/usr/sbin/ifconfig")
	reg(e.cmdRoute, "/usr/sbin/route")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(cmdPasswd, "/usr/bin/passwd")
	reg(debianriscv.CmdChpasswd, "/usr/bin/chpasswd", "/usr/sbin/chpasswd")
	reg(cmdSu, "/usr/bin/su")
	reg(cmdPower, "/usr/sbin/shutdown", "/usr/sbin/reboot", "/usr/sbin/halt")

	xferCfg := solaris11.TransferConfig{Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.21.3", CurlUA: "curl/8.6.0"}
	reg(solaris11.NewWgetCommand(xferCfg), "/usr/opt/freeware/bin/wget")
	reg(solaris11.NewCurlCommand(xferCfg), "/usr/opt/freeware/bin/curl")
	reg(e.cmdOutboundStub, "/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/telnet", "/usr/bin/ftp")
	return cmds
}

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	var showS, showN, showR, showV, showM, showP, showModel, showLPAR, showUUID, showWPAR bool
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
			case 'p':
				showP = true
			case 'M':
				showModel = true
			case 'L':
				showLPAR = true
			case 'u':
				showUUID = true
			case 'W':
				showWPAR = true
			default:
				proc.Errorf("uname: Not a recognized flag: %c", ch)
				return 1
			}
		}
	}
	if !anyFlag {
		showS = true
	}
	var parts []string
	if showS {
		parts = append(parts, "AIX")
	}
	if showN {
		parts = append(parts, e.Config.Hostname)
	}
	if showR {
		parts = append(parts, "3")
	}
	if showV {
		parts = append(parts, "7")
	}
	if showM {
		parts = append(parts, machineID)
	}
	if showP {
		parts = append(parts, "powerpc")
	}
	if showModel {
		parts = append(parts, "IBM,9009-42A")
	}
	if showLPAR {
		parts = append(parts, "1 "+e.Config.Hostname)
	}
	if showUUID {
		parts = append(parts, "IBM,0278A41C4")
	}
	if showWPAR {
		parts = append(parts, "0")
	}
	proc.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func cmdOslevel(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-s") {
		p.Printf("%s\n", oslevelFull)
		return 0
	}
	if slices.Contains(p.Args[1:], "-r") {
		p.Printf("7300-02\n")
		return 0
	}
	p.Printf("7.3.0.0\n")
	return 0
}

func cmdLparstat(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-i") {
		p.Printf("Node Name                                  : %s\n", defaultHostname)
		p.Printf("Partition Name                             : %s\n", defaultHostname)
		p.Printf("Type                                       : Shared-SMT-8\n")
		p.Printf("Online Virtual CPUs                        : 2\n")
		p.Printf("Online Memory                              : 32768 MB\n")
		return 0
	}
	p.Printf("System configuration: type=Shared mode=Uncapped smt=8 lcpu=16 mem=32768MB psize=16 ent=2.00\n\n")
	p.Printf("%%user  %%sys  %%wait  %%idle physc %%entc  lbusy   app  vcsw phint\n")
	p.Printf("----- ----- ------ ------ ----- ----- ------   --- ----- -----\n")
	p.Printf("  1.4   0.6    0.0   98.0  0.04   2.0    0.3 14.82   218     0\n")
	return 0
}

func cmdPrtconf(_ context.Context, p *shell.Proc) int {
	p.Printf("System Model: IBM,9009-42A\n")
	p.Printf("Machine Serial Number: 78A41C4\n")
	p.Printf("Processor Type: PowerPC_POWER9\n")
	p.Printf("Processor Implementation Mode: POWER 9\n")
	p.Printf("Number Of Processors: 4\n")
	p.Printf("Processor Clock Speed: 3800 MHz\n")
	p.Printf("CPU Type: 64-bit\n")
	p.Printf("Kernel Type: 64-bit\n")
	p.Printf("Memory Size: 32768 MB\n")
	p.Printf("Good Memory Size: 32768 MB\n")
	return 0
}

func cmdLsdev(_ context.Context, p *shell.Proc) int {
	cls := ""
	for i := 1; i < len(p.Args); i++ {
		if p.Args[i] == "-c" && i+1 < len(p.Args) {
			cls = p.Args[i+1]
			break
		}
		if strings.HasPrefix(p.Args[i], "-C") && strings.Contains(p.Args[i], "c") && i+1 < len(p.Args) {
			cls = p.Args[i+1]
			break
		}
	}
	rows := []struct{ cls, line string }{
		{"adapter", "ent0     Available  Virtual I/O Ethernet Adapter (l-lan)"},
		{"if", "en0      Available  Standard Ethernet Network Interface"},
		{"disk", "hdisk0   Available  Virtual SCSI Disk Drive"},
		{"processor", "proc0    Available  Processor"},
		{"sys", "sys0     Available  System Object"},
	}
	for _, r := range rows {
		if cls == "" || cls == r.cls {
			p.Printf("%s\n", r.line)
		}
	}
	return 0
}

func cmdLsattr(_ context.Context, p *shell.Proc) int {
	p.Printf("frequency       3800000000     Processor Speed        False\n")
	p.Printf("modelname       IBM,9009-42A   Machine name           False\n")
	p.Printf("realmem         33554432       Amount of usable physical memory in Kbytes False\n")
	p.Printf("systemid        IBM,0278A41C4  Hardware system identifier False\n")
	return 0
}

func cmdBootinfo(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-r") {
		p.Printf("33554432\n")
		return 0
	}
	p.Printf("64\n")
	return 0
}

func cmdBindprocessor(_ context.Context, p *shell.Proc) int {
	p.Printf("The available processors are:  0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15\n")
	return 0
}

func cmdSvmon(_ context.Context, p *shell.Proc) int {
	p.Printf("               size       inuse        free         pin     virtual  available   mmode\n")
	p.Printf("memory      8388608     1542810     6845798      912400     1421800    7124200     Ded\n")
	p.Printf("pg space    2097152        8420\n")
	return 0
}

func cmdLscfg(_ context.Context, p *shell.Proc) int {
	p.Printf("INSTALLED RESOURCE LIST\n\n")
	p.Printf("Model Architecture: chrp\n")
	p.Printf("Model Implementation: Multiple Processor, PCI bus\n")
	p.Printf("+ sys0             System Object\n")
	p.Printf("+ ent0             Virtual I/O Ethernet Adapter (l-lan)\n")
	p.Printf("+ hdisk0           Virtual SCSI Disk Drive\n")
	return 0
}

func cmdLsvg(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-l") {
		p.Printf("rootvg:\nLV NAME             TYPE       LPs     PPs     PVs  LV STATE      MOUNT POINT\n")
		p.Printf("hd5                 boot       1       1       1    closed/syncd  N/A\n")
		p.Printf("hd6                 paging     16      16      1    open/syncd    N/A\n")
		p.Printf("hd8                 jfs2log    1       1       1    open/syncd    N/A\n")
		p.Printf("hd4                 jfs2       40      40      1    open/syncd    /\n")
		p.Printf("hd2                 jfs2       40      40      1    open/syncd    /usr\n")
		p.Printf("hd9var              jfs2       20      20      1    open/syncd    /var\n")
		p.Printf("hd3                 jfs2       20      20      1    open/syncd    /tmp\n")
		return 0
	}
	if slices.Contains(p.Args[1:], "rootvg") {
		p.Printf("VOLUME GROUP:       rootvg                   VG IDENTIFIER:  00f8a41c00004c000000018a\n")
		p.Printf("VG STATE:           active                   PP SIZE:        256 megabyte(s)\n")
		p.Printf("VG PERMISSION:      read/write               TOTAL PPs:      399 (102144 megabytes)\n")
		p.Printf("FREE PPs:           261 (66816 megabytes)    USED PPs:       138 (35328 megabytes)\n")
		return 0
	}
	p.Printf("rootvg\ndatavg\n")
	return 0
}

func cmdLsuser(_ context.Context, p *shell.Proc) int {
	want := "ALL"
	if len(p.Args) > 1 {
		want = p.Args[len(p.Args)-1]
	}
	rows := []struct{ name, line string }{
		{"root", "root id=0 pgrp=system groups=system,bin,sys,security,cron,audit,lp home=/ shell=/usr/bin/ksh admin=true"},
		{"padmin", "padmin id=201 pgrp=staff groups=staff home=/home/padmin shell=/usr/bin/ksh admin=false"},
		{"ops", "ops id=202 pgrp=staff groups=staff home=/home/ops shell=/usr/bin/ksh admin=false"},
	}
	for _, r := range rows {
		if want == "ALL" || want == r.name {
			p.Printf("%s\n", r.line)
		}
	}
	return 0
}

func cmdLsgroup(_ context.Context, p *shell.Proc) int {
	p.Printf("system id=0 admin=true users=root\n")
	p.Printf("staff id=1 admin=false users=padmin,ops\n")
	p.Printf("security id=7 admin=true users=root\n")
	return 0
}

func cmdLspv(_ context.Context, p *shell.Proc) int {
	p.Printf("hdisk0          00f8a41c4c00a1b2                    rootvg          active\n")
	return 0
}

func cmdLsfs(_ context.Context, p *shell.Proc) int {
	p.Printf("Name            Nodename   Mount Pt               VFS   Size    Options    Auto Accounting\n")
	p.Printf("/dev/hd4        --         /                      jfs2  20971520 --         yes  no\n")
	p.Printf("/dev/hd2        --         /usr                   jfs2  20971520 --         yes  no\n")
	p.Printf("/dev/hd9var     --         /var                   jfs2  10485760 --         yes  no\n")
	p.Printf("/dev/hd3        --         /tmp                   jfs2  10485760 --         yes  no\n")
	return 0
}

func cmdLslpp(_ context.Context, p *shell.Proc) int {
	p.Printf("  Fileset                      Level  State      Description\n")
	p.Printf("  ----------------------------------------------------------------------------\n")
	p.Printf("  bos.mp64                 7.3.2.1    COMMITTED  Base Operating System 64-bit MP\n")
	p.Printf("  openssh.base.server     9.2.112.1   COMMITTED  Open Secure Shell Server\n")
	return 0
}

func cmdLssrc(_ context.Context, p *shell.Proc) int {
	p.Printf("Subsystem         Group            PID          Status\n")
	p.Printf(" syslogd          ras              2621620      active\n")
	p.Printf(" sshd             ssh              3408124      active\n")
	p.Printf(" cron             cron             3014880      active\n")
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		if vp.Unit != "" {
			p.Printf(" %-16s local            %-12d active\n", vp.Unit, vp.PID)
		}
	}
	return 0
}

func cmdStartStopSrc(_ context.Context, p *shell.Proc) int {
	sub := ""
	for i := 1; i < len(p.Args); i++ {
		if p.Args[i] == "-s" && i+1 < len(p.Args) {
			sub = p.Args[i+1]
			break
		}
	}
	if sub == "" {
		return 0
	}
	if path.Base(p.Args[0]) == "startsrc" {
		shell.RegisterProc(p.Sh.FS, shell.VirtualProc{PPID: 1, User: p.Sh.FS.User, Cmd: sub, Args: sub, Unit: sub})
		p.Printf("0513-059 The %s Subsystem has been started.\n", sub)
		return 0
	}
	shell.StopUnitProc(p.Sh.FS, sub)
	p.Printf("0513-044 The %s Subsystem was requested to stop.\n", sub)
	return 0
}

func cmdErrpt(_ context.Context, p *shell.Proc) int {
	p.Printf("IDENTIFIER TIMESTAMP  T C RESOURCE_NAME  DESCRIPTION\n")
	p.Printf("9DBCFDEE   0814091225 T O errdemon       ERROR LOGGING TURNED ON\n")
	return 0
}

func cmdVmstat(_ context.Context, p *shell.Proc) int {
	p.Printf("System configuration: lcpu=16 mem=32768MB ent=2.00\n\n")
	p.Printf("kthr    memory              page              faults              cpu\n")
	p.Printf("----- ----------- ------------------------ ------------ -----------------------\n")
	p.Printf(" r  b   avm   fre  re  pi  po  fr   sr  cy  in   sy  cs us sy id wa    pc    ec\n")
	p.Printf(" 1  0 1421800 6841200   0   0   0   0    0   0 142 1840 412  1  1 98  0  0.04   2.0\n")
	return 0
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	dur := max(time.Since(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	p.Printf("  %s   up %d days,  %2d:%02d,  1 user,  load average: 0.04, 0.06, 0.05\n",
		time.Now().UTC().Format("03:04PM"), days, hours, mins)
	return 0
}

func (e *Env) cmdW(_ context.Context, p *shell.Proc) int {
	_ = e.cmdUptime(context.Background(), p) //nolint:contextcheck // pure print helper
	p.Printf("User     tty           login@       idle      JCPU      PCPU what\n")
	p.Printf("%-8s pts/0        %s          0         0         0 w\n", p.Sh.FS.User, time.Now().UTC().Format("03:04PM"))
	return 0
}

func cmdWho(_ context.Context, p *shell.Proc) int {
	p.Printf("%-8s pts/0       %s (10.60.12.2)\n", p.Sh.FS.User, time.Now().UTC().Format("Jan 02 15:04"))
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	hasFlags := false
	target := p.Sh.FS.User
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			hasFlags = true
		} else {
			target = arg
		}
	}
	if !hasFlags {
		usr, _ := e.LookupPersonaUser(target)
		if usr.UID == 0 {
			p.Printf("uid=0(root) gid=0(system) groups=2(bin),3(sys),7(security),8(cron),10(audit),11(lp)\n")
			return 0
		}
	}
	return shell.RunID(p, func(name string) shell.IDInfo {
		usr, _ := e.LookupPersonaUser(name)
		info := shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
		if usr.UID == 0 {
			info.ExtraGroups = ",2(bin),3(sys),7(security),8(cron),10(audit),11(lp)"
			info.ExtraGIDs = "2 3 7 8 10 11"
			info.ExtraNames = "bin sys security cron audit lp"
		}
		return info
	})
}

func cmdPs(_ context.Context, p *shell.Proc) int {
	bsdAux := false
	for _, arg := range p.Args[1:] {
		clean := strings.TrimPrefix(arg, "-")
		if strings.Contains(clean, "u") && !strings.ContainsAny(clean, "ef") {
			bsdAux = true
		}
	}
	if bsdAux {
		p.Printf("USER         PID %%CPU %%MEM   SZ  RSS    TTY STAT    STIME  TIME COMMAND\n")
		p.Printf("root           1  0.0  0.0 1024  980      - A      Aug 08  0:12 /etc/init\n")
		p.Printf("root     2621620  0.0  0.0 1840 1620      - A      Aug 08  0:04 /usr/sbin/syslogd\n")
		p.Printf("root     3408124  0.0  0.0 3420 2840      - A      Aug 08  0:08 /usr/sbin/sshd -D\n")
		for _, vp := range shell.ListProcs(p.Sh.FS) {
			p.Printf("%-8s %7d  0.0  0.1 4096 2048      - A      Aug 08  0:00 %s\n", vp.User, vp.PID, vp.Args)
		}
		p.Printf("%-8s %7d  0.0  0.0 1420 1240  pts/0 A    12:00:00  0:00 -ksh\n", p.Sh.FS.User, p.Sh.PID)
		return 0
	}
	p.Printf("     UID      PID     PPID   C    STIME    TTY  TIME CMD\n")
	p.Printf("    root        1        0   0   Aug 08      -  0:12 /etc/init\n")
	p.Printf("    root  2621620        1   0   Aug 08      -  0:04 /usr/sbin/syslogd\n")
	p.Printf("    root  3014880        1   0   Aug 08      -  0:02 /usr/sbin/cron\n")
	p.Printf("    root  3408124        1   0   Aug 08      -  0:08 /usr/sbin/sshd -D\n")
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		p.Printf("%8s %8d %8d   0   Aug 08      -  0:00 %s\n", vp.User, vp.PID, vp.PPID, vp.Args)
	}
	p.Printf("%8s %8d  3408124   0 12:00:00  pts/0  0:00 -ksh\n", p.Sh.FS.User, p.Sh.PID)
	return 0
}

func (e *Env) cmdTopas(_ context.Context, p *shell.Proc) int {
	p.Printf("Topas Monitor for host:    %-20s %s\n", e.Config.Hostname, time.Now().UTC().Format("Mon Jan  2 15:04:05 2006"))
	p.Printf("Interval:  2\n\n")
	p.Printf("Kernel    0.4%%   |  MEMORY\n")
	p.Printf("User      0.8%%   |  Real,MB    32768\n")
	p.Printf("Wait      0.1%%   |  %% Comp        18\n")
	p.Printf("Idle     98.7%%   |  %% Noncomp     12\n\n")
	p.Printf("Name            PID  CPU%%  PgSp Owner\n")
	p.Printf("sshd        3408124   0.2   2.8 root\n")
	p.Printf("syslogd     2621620   0.1   1.6 root\n")
	p.Printf("cron        3014880   0.0   1.2 root\n")
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		p.Printf("%-11s %7d   0.1   2.0 %s\n", path.Base(vp.Cmd), vp.PID, vp.User)
	}
	p.Printf("%-11s %7d   0.1   1.4 %s\n", "ksh", p.Sh.PID, p.Sh.FS.User)
	return 0
}

func cmdDf(_ context.Context, p *shell.Proc) int {
	var useGB, useMB, useKB bool
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 'g':
				useGB = true
			case 'm':
				useMB = true
			case 'k':
				useKB = true
			case 'P', 'I', 'M', 'i', 't', 'v', 's':
			default:
				// Authentic IBM AIX df rejects GNU -h!
				p.Errorf("df: Not a recognized flag: %c\n"+
					"Usage: df [-P] | [-I|-M|-i|-t|-v] [-k|-m|-g] [-s] [-F FileSystem] [filesystem ...]", ch)
				return 1
			}
		}
	}
	if useGB {
		p.Printf("Filesystem    GB blocks      Free %%Used    Iused %%Iused Mounted on\n")
		p.Printf("/dev/hd4          10.00      7.42   26%%    14820     2%% /\n")
		p.Printf("/dev/hd2          10.00      5.84   42%%    62140     5%% /usr\n")
		p.Printf("/dev/hd9var        5.00      4.12   18%%     8420     1%% /var\n")
		p.Printf("/dev/hd3           5.00      4.98    1%%       84     1%% /tmp\n")
		return 0
	}
	if useMB {
		p.Printf("Filesystem    MB blocks      Free %%Used    Iused %%Iused Mounted on\n")
		p.Printf("/dev/hd4       10240.00   7598.08   26%%    14820     2%% /\n")
		p.Printf("/dev/hd2       10240.00   5980.16   42%%    62140     5%% /usr\n")
		return 0
	}
	if useKB {
		p.Printf("Filesystem    1024-blocks      Free %%Used    Iused %%Iused Mounted on\n")
		p.Printf("/dev/hd4         10485760   7780432   26%%    14820     2%% /\n")
		p.Printf("/dev/hd2         10485760   6123683   42%%    62140     5%% /usr\n")
		return 0
	}
	p.Printf("Filesystem    512-blocks      Free %%Used    Iused %%Iused Mounted on\n")
	p.Printf("/dev/hd4        20971520  15560864   26%%    14820     2%% /\n")
	p.Printf("/dev/hd2        20971520  12247367   42%%    62140     5%% /usr\n")
	return 0
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	p.Printf("  node       mounted        mounted over    vfs       date        options\n")
	p.Printf("-------- ---------------  ---------------  ------ ------------ ---------------\n")
	p.Printf("         /dev/hd4         /                jfs2   Aug 08 04:12 rw,log=/dev/hd8\n")
	p.Printf("         /dev/hd2         /usr             jfs2   Aug 08 04:12 rw,log=/dev/hd8\n")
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
	if target == "" || target == "en0" {
		p.Printf("en0: flags=1e084863,814c0<UP,BROADCAST,NOTRAILERS,RUNNING,SIMPLEX,MULTICAST>\n"+
			"\tinet %s netmask 0xffffff00 broadcast 10.60.12.255\n", e.Config.IPv4)
	}
	if target == "" || target == "lo0" {
		p.Printf("lo0: flags=e08084b,c0<UP,BROADCAST,LOOPBACK,RUNNING,SIMPLEX,MULTICAST>\n\tinet 127.0.0.1 netmask 0xff000000\n")
	}
	return 0
}

func (e *Env) cmdRoute(_ context.Context, p *shell.Proc) int {
	p.Printf("default %s UG en0\n", e.Config.Gateway)
	return 0
}

func (e *Env) cmdNetstat(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") || !strings.Contains(a, "r") {
			continue
		}
		p.Printf("Routing tables\nDestination        Gateway           Flags   Refs     Use  If   Exp  Groups\n\n")
		p.Printf("Route Tree for Protocol Family 2 (Internet):\n")
		p.Printf("default            %-17s UG        2    14820 en0      -      -\n", e.Config.Gateway)
		p.Printf("10.60.12/24        %-17s U         4     4120 en0      -      -\n", e.Config.IPv4)
		p.Printf("127/8              127.0.0.1         U         1      412 lo0      -      -\n")
		return 0
	}
	p.Printf("Active Internet connections (including servers)\n")
	p.Printf("Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n")
	p.Printf("tcp4       0      0  *.22                   *.*                    LISTEN\n")
	p.Printf("tcp4       0      0  %-22s 10.60.12.2.50114       ESTABLISHED\n", e.Config.IPv4+".22")
	return 0
}

func cmdPasswd(_ context.Context, p *shell.Proc) int {
	return shell.RunPasswd(p, "")
}

func cmdSu(_ context.Context, p *shell.Proc) int {
	p.Errorf("3004-501 Cannot su to user.")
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
