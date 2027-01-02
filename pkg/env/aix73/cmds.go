package aix73

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Commands returns the map of native IBM AIX 7.3 commands.
func (e *Env) Commands() map[string]shell.Command {
	cmds := make(map[string]shell.Command, 140)
	reg := func(fn shell.Command, paths ...string) {
		for _, p := range paths {
			cmds[p] = fn
		}
	}

	portable := posixcmd.PortableCommands()
	for name, fn := range portable {
		reg(fn, "/usr/bin/"+name, "/bin/"+name)
	}
	if fn := portable["awk"]; fn != nil {
		reg(fn, "/usr/bin/nawk")
	}

	reg(shell.Sh, "/usr/bin/ksh", "/usr/bin/ksh93", "/usr/bin/sh", "/bin/ksh", "/bin/sh")
	reg(shell.Bash, "/usr/bin/bash", "/bin/bash") // in the base system since AIX 7.3
	reg(linuxcmd.CmdLs, "/usr/bin/ls")
	reg(linuxcmd.CmdGNUTar, "/usr/bin/tar")
	reg(posixcmd.NewSshdCommand(e.Info().SSHBanner), "/usr/sbin/sshd")
	reg(posixcmd.NewPingCommand(e.Config.IPv4, e.Config.Gateway, posixcmd.PingAIX), "/usr/sbin/ping", "/etc/ping")
	reg(posixcmd.NewTracerouteCommand(e.Config.IPv4, e.Config.Gateway, "bsd"), "/usr/sbin/traceroute", "/etc/traceroute")

	reg(e.cmdUname, "/usr/bin/uname")
	reg(e.cmdHostname, "/usr/bin/hostname")
	reg(cmdOslevel, "/usr/bin/oslevel")
	reg(e.cmdLparstat, "/usr/bin/lparstat")
	reg(cmdPrtconf, "/usr/sbin/prtconf")
	reg(cmdLsdev, "/usr/sbin/lsdev")
	reg(e.cmdLsattr, "/usr/sbin/lsattr")
	reg(cmdLscfg, "/usr/sbin/lscfg")
	reg(cmdLsvg, "/usr/sbin/lsvg")
	reg(cmdLspv, "/usr/sbin/lspv")
	reg(cmdLslv, "/usr/sbin/lslv")
	reg(cmdLsps, "/usr/sbin/lsps")
	reg(cmdLspath, "/usr/sbin/lspath")
	reg(cmdLsfs, "/usr/sbin/lsfs")
	reg(cmdBootlist, "/usr/sbin/bootlist")
	reg(cmdIostat, "/usr/bin/iostat")
	reg(cmdGetconf, "/usr/bin/getconf")
	uadm := shell.UserAdmConfig{
		Style: shell.UserDBAIX, DefaultHome: "/home", DefaultShell: "/usr/bin/ksh",
		DefaultGroup: "staff", HashPrefix: "{ssha512}06$", GroupPasswd: "!", MinUID: 204,
	}
	aixUserCmd := shell.NewAIXMkuserCmd(uadm)
	reg(aixUserCmd,
		"/usr/bin/mkuser", "/usr/sbin/mkuser", "/usr/bin/chuser", "/usr/sbin/chuser",
		"/usr/bin/rmuser", "/usr/sbin/rmuser", "/usr/bin/mkgroup", "/usr/sbin/mkgroup",
		"/usr/bin/lsuser", "/usr/sbin/lsuser")
	reg(shell.NewUseraddCmd(uadm), "/usr/bin/useradd", "/usr/sbin/useradd")
	reg(shell.NewUsermodCmd(uadm), "/usr/bin/usermod", "/usr/sbin/usermod")
	reg(shell.NewUserdelCmd(uadm), "/usr/bin/userdel", "/usr/sbin/userdel")
	reg(shell.NewGroupaddCmd(uadm), "/usr/bin/groupadd", "/usr/sbin/groupadd")
	reg(cmdLsgroup, "/usr/sbin/lsgroup", "/usr/bin/lsgroup")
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
	reg(e.cmdWho, "/usr/bin/who")
	reg(e.cmdID, "/usr/bin/id")
	reg(e.cmdPs, "/usr/bin/ps")
	reg(e.cmdTopas, "/usr/bin/topas")
	reg(unixcmd.Vi(unixcmd.ViClassic), "/usr/bin/vi", "/usr/bin/view")
	reg(cmdDf, "/usr/bin/df")
	reg(e.cmdMount, "/usr/sbin/mount")
	reg(e.cmdIfconfig, "/usr/sbin/ifconfig")
	reg(e.cmdRoute, "/usr/sbin/route")
	reg(e.cmdNetstat, "/usr/bin/netstat")
	reg(unixcmd.AIXPasswd(), "/usr/bin/passwd")
	reg(linuxcmd.CmdChpasswd, "/usr/bin/chpasswd", "/usr/sbin/chpasswd")
	reg(unixcmd.Su(unixcmd.SuConfig{
		Denied: "3004-501 Cannot su to user.", Unknown: "3004-500 User \"%s\" does not exist.", Prompt: "Password: ",
	}), "/usr/bin/su")
	reg(unixcmd.RootPower("%s: Operation not permitted", ""), "/usr/sbin/shutdown", "/usr/sbin/reboot", "/usr/sbin/halt")

	xferCfg := posixcmd.TransferConfig{
		Fetcher: e.Fetcher, OnOutbound: e.OnOutbound, WgetUA: "Wget/1.21.3", CurlUA: "curl/8.6.0",
		Sites: e.WebSites(), LocalHosts: []string{e.Config.Hostname, e.Config.Hostname + "." + e.Config.Domain, e.Config.IPv4},
	}
	reg(posixcmd.NewWgetCommand(xferCfg), "/usr/opt/freeware/bin/wget")
	reg(posixcmd.NewCurlCommand(xferCfg), "/usr/opt/freeware/bin/curl")
	reg(e.mb.JavaCommand(), e.mb.Java)
	reg(e.kestra.JavaCommand(), e.kestra.Java)
	reg(e.kestra.Command(), e.kestra.Dir+"/kestra")
	reg(e.next.NodeCommand(), e.next.Node, e.next.NodeLink)
	reg(e.mt.HttpdCommand(), e.mt.Httpd)
	e.pgCommands(reg)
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

func (e *Env) cmdLparstat(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-i") {
		p.Printf("Node Name                                  : %s\n", e.Config.Hostname)
		p.Printf("Partition Name                             : %s\n", e.Config.Hostname)
		p.Printf("Type                                       : Shared-SMT-4\n")
		p.Printf("Online Virtual CPUs                        : 4\n")
		p.Printf("Online Memory                              : 32768 MB\n")
		return 0
	}
	p.Printf("System configuration: type=Shared mode=Uncapped smt=4 lcpu=16 mem=32768MB psize=16 ent=2.00\n\n")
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
	dev := ""
	for i := 1; i < len(p.Args); i++ {
		arg := p.Args[i]
		switch {
		case (arg == "-c" || (strings.HasPrefix(arg, "-C") && strings.Contains(arg, "c"))) && i+1 < len(p.Args):
			cls = p.Args[i+1]
			i++
		case (arg == "-l" || (strings.HasPrefix(arg, "-C") && strings.Contains(arg, "l"))) && i+1 < len(p.Args):
			dev = p.Args[i+1]
			i++
		default:
		}
	}
	rows := []struct{ name, cls, line string }{
		{"ent0", "adapter", "ent0     Available  Virtual I/O Ethernet Adapter (l-lan)"},
		{"vscsi0", "adapter", "vscsi0   Available  Virtual SCSI Client Adapter"},
		{"en0", "if", "en0      Available  Standard Ethernet Network Interface"},
		{"hdisk0", "disk", "hdisk0   Available  Virtual SCSI Disk Drive"},
		{"proc0", "processor", "proc0    Available  Processor"},
		{"proc2", "processor", "proc2    Available  Processor"},
		{"proc4", "processor", "proc4    Available  Processor"},
		{"proc6", "processor", "proc6    Available  Processor"},
		{"sys0", "sys", "sys0     Available  System Object"},
	}
	for _, r := range rows {
		if (cls == "" || cls == r.cls) && (dev == "" || dev == r.name) {
			p.Printf("%s\n", r.line)
		}
	}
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
	p.Printf("+ vscsi0           Virtual SCSI Client Adapter\n")
	p.Printf("+ hdisk0           Virtual SCSI Disk Drive\n")
	return 0
}

func cmdLsgroup(_ context.Context, p *shell.Proc) int {
	want := "ALL"
	if len(p.Args) > 1 {
		want = p.Args[len(p.Args)-1]
	}
	raw, err := p.Sh.FS.ReadFile("/etc/group")
	if err != nil {
		p.Printf("system id=0 admin=true users=root\nstaff id=1 admin=false users=padmin,ops\n")
		return 0
	}
	for line := range strings.Lines(string(raw)) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 4 {
			continue
		}
		if want != "ALL" && want != f[0] {
			continue
		}
		admin := "false"
		if f[0] == "system" || f[0] == "security" || f[0] == "audit" {
			admin = "true"
		}
		p.Printf("%s id=%s admin=%s users=%s\n", f[0], f[2], admin, f[3])
	}
	return 0
}

func cmdLslpp(_ context.Context, p *shell.Proc) int {
	p.Printf("  Fileset                      Level  State      Description\n")
	p.Printf("  ----------------------------------------------------------------------------\n")
	p.Printf("  bos.mp64                 7.3.2.1    COMMITTED  Base Operating System 64-bit MP\n")
	p.Printf("  openssh.base.server     9.2.112.1   COMMITTED  Open Secure Shell Server\n")
	p.Printf("  Java11_64.jre           11.0.24.0   COMMITTED  Java SDK 64-bit Java Runtime\n")
	p.Printf("  Java21_64.jre           %-11s COMMITTED  Java SDK 64-bit Java Runtime\n", semeru21)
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

func (e *Env) printUptime(p *shell.Proc, users int) {
	dur := max(time.Since(e.BootTime), time.Minute)
	days := int(dur / (24 * time.Hour))
	hours := int((dur % (24 * time.Hour)) / time.Hour)
	mins := int((dur % time.Hour) / time.Minute)
	noun := "users"
	if users == 1 {
		noun = "user"
	}
	now := time.Now().UTC()
	l := env.LoadAverages([3]float64{0.04, 0.06, 0.05}, e.BootTime, now)
	p.Printf("  %s   up %d days,  %2d:%02d,  %d %s,  load average: %.2f, %.2f, %.2f\n",
		now.Format("03:04PM"), days, hours, mins, users, noun, l[0], l[1], l[2])
}

func (e *Env) cmdUptime(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			p.Errorf("uptime: Not a recognized flag: %c\nUsage: uptime", arg[1])
			return 1
		}
	}
	e.printUptime(p, unixcmd.Users(p))
	return 0
}

func (e *Env) cmdW(_ context.Context, p *shell.Proc) int {
	users := unixcmd.Users(p)
	e.printUptime(p, users)
	p.Printf("User     tty           login@       idle      JCPU      PCPU what\n")
	if users == 0 {
		return 0
	}
	p.Printf("%-8s pts/0        %s          0         0         0 w\n", p.Sh.FS.User, time.Now().UTC().Format("03:04PM"))
	return 0
}

func (e *Env) cmdWho(_ context.Context, p *shell.Proc) int {
	if unixcmd.Users(p) == 0 {
		return 0
	}
	h := unixcmd.Host{JumpIP: env.SubnetJumpIP(e.Config.IPv4, "10.60.12.2")}
	p.Printf("%-8s pts/0       %s (%s)\n", p.Sh.FS.User, p.Sh.Login.UTC().Format("Jan 02 15:04"), h.From(p))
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

func (e *Env) cmdPs(_ context.Context, p *shell.Proc) int {
	allProcs, allUsers, noTTY, bsdAux, full := false, false, false, false, false
	for _, arg := range p.Args[1:] {
		clean := strings.TrimPrefix(arg, "-")
		if strings.Contains(clean, "u") && !strings.ContainsAny(clean, "ef") {
			bsdAux = true
		}
		for i := range len(clean) {
			switch clean[i] {
			case 'e', 'A':
				allProcs = true
			case 'a':
				allUsers = true
			case 'x':
				noTTY = true
			case 'f', 'l':
				full = true
			default:
			}
		}
	}
	type aixRow struct {
		user, tty, cmd, args string
		pid, ppid, vsz, rss  int
		started              time.Time
		cpu                  time.Duration
	}
	now := time.Now()
	curUser := p.Sh.FS.User
	sshdSessPID := max(p.Sh.PID-1, 3408125)
	all := []aixRow{
		{"root", "-", "init", "/etc/init", 1, 0, 1024, 980, e.BootTime, 12 * time.Second},
		{"root", "-", "syslogd", "/usr/sbin/syslogd", 2621620, 1, 1840, 1620, e.BootTime, 4 * time.Second},
		{"root", "-", "cron", "/usr/sbin/cron", 3014880, 1, 1280, 1100, e.BootTime, 2 * time.Second},
		{"root", "-", "sshd", "/usr/sbin/sshd -D", 3408124, 1, 3420, 2840, e.BootTime, 8 * time.Second},
	}
	ds := webapp.SelectDaemons(e.webDaemons(), p.Sh.FS)
	for i := range ds {
		d := &ds[i]
		all = append(all, aixRow{d.User, "-", d.Comm, d.Args, d.PID, d.PPID, d.VSZKB, d.RSSKB, d.Started, d.CPU})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		all = append(all, aixRow{vp.User, "-", vp.Cmd, vp.Args, vp.PID, vp.PPID, 4096, 2048, time.Unix(vp.Started, 0), 0})
	}
	all = append(all,
		aixRow{curUser, "-", "sshd", "sshd: " + curUser + "@pts/0", sshdSessPID, 3408124, 3680, 2960, p.Sh.Login, 20 * time.Millisecond},
		aixRow{curUser, "pts/0", "ksh", "-ksh", p.Sh.PID, sshdSessPID, 1420, 1240, p.Sh.Login, 10 * time.Millisecond},
		aixRow{curUser, "pts/0", "ps", strings.Join(p.Args, " "), p.PID, p.Sh.PID, 1120, 960, now, 10 * time.Millisecond},
	)
	hasScope := allUsers || noTTY
	rows := make([]aixRow, 0, len(all))
	for i := range all {
		r := &all[i]
		var keep bool
		switch {
		case allProcs || (allUsers && noTTY):
			keep = true
		case hasScope:
			userOK := allUsers || r.user == curUser
			ttyOK := noTTY || r.tty != "-"
			keep = userOK && ttyOK
		default:
			keep = r.user == curUser && r.tty == "pts/0"
		}
		if keep {
			rows = append(rows, *r)
		}
	}
	// STIME is the boot day for daemons and the clock time for anything
	// started today, as AIX ps prints it.
	switch {
	case bsdAux:
		p.Printf("USER         PID %%CPU %%MEM   SZ  RSS    TTY STAT    STIME  TIME COMMAND\n")
		for i := range rows {
			r := &rows[i]
			cpu := 100 * float64(r.cpu) / float64(max(now.Sub(r.started), time.Second))
			mem := 100 * float64(r.rss) / (32768 * 1024)
			p.Printf("%-8s %7d %4.1f %4.1f %d %d %6s A    %8s %s %s\n",
				r.user, r.pid, cpu, mem, r.vsz, r.rss, r.tty, aixSTime(r.started, now), psTime(r.cpu), r.args)
		}
	case full || allProcs:
		p.Printf("     UID      PID     PPID   C    STIME    TTY  TIME CMD\n")
		for i := range rows {
			r := &rows[i]
			p.Printf("%8s %8d %8d   0 %8s %6s %s %s\n",
				r.user, r.pid, r.ppid, aixSTime(r.started, now), r.tty, psTime(r.cpu), r.args)
		}
	default:
		p.Printf("     PID    TTY  TIME CMD\n")
		for i := range rows {
			r := &rows[i]
			cmd := r.cmd
			if noTTY || allUsers {
				cmd = r.args
			}
			p.Printf("%8d %6s %s %s\n", r.pid, r.tty, psTime(r.cpu), cmd)
		}
	}
	return 0
}

// aixSTime formats a process start time as AIX ps's STIME column does: the
// time of day within the last day, else the month and zero-padded day.
func aixSTime(t, now time.Time) string {
	if now.Sub(t) < 24*time.Hour {
		return t.UTC().Format("15:04:05")
	}
	return t.UTC().Format("Jan 02")
}

func (e *Env) cmdTopas(ctx context.Context, p *shell.Proc) int {
	interval := 2 * time.Second
	for i := 1; i < len(p.Args); i++ {
		if p.Args[i] == "-i" && i+1 < len(p.Args) {
			if n, err := strconv.Atoi(p.Args[i+1]); err == nil && n > 0 {
				interval = time.Duration(n) * time.Second
			}
			i++
		}
	}
	return unixcmd.RunMonitor(ctx, p, unixcmd.MonitorConfig{
		Interval:     interval,
		AltScreen:    true,
		HeaderMarker: "Owner",
		Render: func(st unixcmd.MonitorState) string {
			return e.renderTopasFrame(p, int(interval/time.Second), st)
		},
	})
}

func (e *Env) renderTopasFrame(p *shell.Proc, intervalSec int, st unixcmd.MonitorState) string {
	type row struct {
		comm  string
		user  string
		pid   int
		cpu   float64
		pgspM float64
	}
	baseRows := []row{
		{"sshd", "root", 3408124, 0.2, 2.8},
		{"syslogd", "root", 2621620, 0.1, 1.6},
		{"cron", "root", 3014880, 0.0, 1.2},
	}
	ds := webapp.SelectDaemons(e.webDaemons(), p.Sh.FS)
	for i := range ds {
		d := &ds[i]
		baseRows = append(baseRows, row{d.Comm, d.User, d.PID, float64(d.PID%5) / 10, float64(d.RSSKB) / 1024})
	}
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		baseRows = append(baseRows, row{path.Base(vp.Cmd), vp.User, vp.PID, 0.1, 2.0})
	}
	baseRows = append(baseRows, row{"ksh", p.Sh.FS.User, p.Sh.PID, 0.1, 1.4})

	totalCPU := 0.0
	if st.Interactive {
		for i := range baseRows {
			r := &baseRows[i]
			act := unixcmd.LiveProcSample(st, r.pid, r.comm, int(r.pgspM*1024), false)
			r.cpu = act.CPUPct
			r.pgspM = max(r.pgspM+float64(act.RSSDeltaKB)/1024, 0.4)
			totalCPU += r.cpu
		}
		slices.SortStableFunc(baseRows, func(a, b row) int {
			if b.cpu > a.cpu {
				return 1
			}
			if b.cpu < a.cpu {
				return -1
			}
			return a.pid - b.pid
		})
	}

	kern, usr, wait := 0.4, 0.8, 0.1
	if st.Interactive {
		usr = min(max(totalCPU*0.35, 0.3), 65.0)
		kern = min(max(totalCPU*0.15, 0.2), 25.0)
	}
	idle := max(100.0-kern-usr-wait, 0.0)

	var sb strings.Builder
	fmt.Fprintf(&sb, "Topas Monitor for host:    %-20s %s\n", e.Config.Hostname, time.Now().UTC().Format("Mon Jan _2 15:04:05 2006"))
	fmt.Fprintf(&sb, "Interval:  %d\n\n", max(intervalSec, 1))
	fmt.Fprintf(&sb, "Kernel %4.1f%%   |  MEMORY\n", kern)
	fmt.Fprintf(&sb, "User   %4.1f%%   |  Real,MB    32768\n", usr)
	fmt.Fprintf(&sb, "Wait   %4.1f%%   |  %% Comp        18\n", wait)
	fmt.Fprintf(&sb, "Idle   %4.1f%%   |  %% Noncomp     12\n\n", idle)
	sb.WriteString("Name            PID  CPU%  PgSp Owner\n")
	for _, r := range baseRows {
		fmt.Fprintf(&sb, "%-11s %7d  %4.1f %6.1f %s\n", r.comm, r.pid, r.cpu, r.pgspM, r.user)
	}
	return sb.String()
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
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.60.12.2")
	p.Printf("Active Internet connections (including servers)\n")
	p.Printf("Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n")
	p.Printf("tcp4       0      0  *.22                   *.*                    LISTEN\n")
	lns := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), p.Sh.FS))
	for i := range lns {
		l := &lns[i]
		p.Printf("tcp        0      0  %-22s *.*                    LISTEN\n", "*."+strconv.Itoa(l.Port))
	}
	p.Printf("tcp4       0      0  %-22s %-22s ESTABLISHED\n", e.Config.IPv4+".22", jumpIP+".50114")
	return 0
}

func (e *Env) cmdOutboundStub(ctx context.Context, p *shell.Proc) int {
	if code, ok := p.Netcat(ctx); ok {
		return code
	}
	if e.OnOutbound != nil {
		e.OnOutbound(path.Base(p.Args[0]), p.Args[1:])
	}
	p.Errorf("%s: connect: Network is unreachable", path.Base(p.Args[0]))
	return 1
}
