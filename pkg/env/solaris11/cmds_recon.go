package solaris11

import (
	"cmp"
	"context"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/posixcmd"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

func (e *Env) cmdUname(_ context.Context, proc *shell.Proc) int {
	hw := e.Hardware
	isGNU := strings.HasPrefix(proc.Path, "/usr/gnu/")
	var wantS, wantN, wantR, wantV, wantM, wantP, wantI, wantO, wantX bool
	anyFlag := false
	endOpts := false
	for _, arg := range proc.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if endOpts || arg == "-" || !strings.HasPrefix(arg, "-") {
			if isGNU {
				proc.Errorf("uname: extra operand '%s'\nTry 'uname --help' for more information.", arg)
			} else {
				proc.Errorf("usage: uname [-snrvmapiX]")
			}
			return 1
		}
		if strings.HasPrefix(arg, "--") {
			if !isGNU {
				proc.Errorf("uname: illegal option -- -\nusage: uname [-snrvmapiX]")
				return 1
			}
			anyFlag = true
			switch arg {
			case "--all":
				wantS, wantN, wantR, wantV, wantM, wantP, wantI, wantO = true, true, true, true, true, true, true, true
			case "--kernel-name":
				wantS = true
			case "--nodename":
				wantN = true
			case "--kernel-release":
				wantR = true
			case "--kernel-version":
				wantV = true
			case "--machine":
				wantM = true
			case "--processor":
				wantP = true
			case "--hardware-platform":
				wantI = true
			case "--operating-system":
				wantO = true
			case "--help":
				proc.Printf("Usage: uname [OPTION]...\nPrint certain system information.  With no OPTION, same as -s.\n")
				return 0
			case "--version":
				proc.Printf("uname (GNU coreutils) 8.21\n")
				return 0
			default:
				proc.Errorf("uname: unrecognized option '%s'\nTry 'uname --help' for more information.", arg)
				return 1
			}
			continue
		}
		anyFlag = true
		for i := 1; i < len(arg); i++ {
			switch arg[i] {
			case 'a':
				wantS, wantN, wantR, wantV, wantM, wantP, wantI = true, true, true, true, true, true, true
				if isGNU {
					wantO = true
				}
			case 's':
				wantS = true
			case 'n':
				wantN = true
			case 'r':
				wantR = true
			case 'v':
				wantV = true
			case 'm':
				wantM = true
			case 'p':
				wantP = true
			case 'i':
				wantI = true
			case 'o':
				if !isGNU {
					proc.Errorf("uname: illegal option -- o\nusage: uname [-snrvmapiX]")
					return 1
				}
				wantO = true
			case 'X':
				if isGNU {
					proc.Errorf("uname: invalid option -- 'X'\nTry 'uname --help' for more information.")
					return 1
				}
				wantX = true
			default:
				if isGNU {
					proc.Errorf("uname: invalid option -- '%c'\nTry 'uname --help' for more information.", arg[i])
				} else {
					proc.Errorf("uname: illegal option -- %c\nusage: uname [-snrvmapiX]", arg[i])
				}
				return 1
			}
		}
	}
	if !anyFlag {
		wantS = true
	}
	if wantX {
		proc.Printf("System = SunOS\nNode = %s\nRelease = 5.11\nKernelID = 11.2\nMachine = %s\n"+
			"BusType = <unknown>\nSerial = <unknown>\nUsers = <unknown>\nOEM# = 0\nOrigin# = 1\nNumCPU = %d\n",
			e.Config.Hostname, hw.Arch, hw.Strands)
		return 0
	}
	var parts []string
	if wantS {
		parts = append(parts, "SunOS")
	}
	if wantN {
		parts = append(parts, e.Config.Hostname)
	}
	if wantR {
		parts = append(parts, "5.11")
	}
	if wantV {
		parts = append(parts, "11.2")
	}
	if wantM {
		parts = append(parts, hw.Arch)
	}
	if wantP {
		parts = append(parts, "sparc")
	}
	if wantI {
		parts = append(parts, hw.Platform)
	}
	if wantO {
		parts = append(parts, "Solaris")
	}
	proc.Printf("%s\n", strings.Join(parts, " "))
	return 0
}

func (e *Env) cmdArch(_ context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 && p.Args[1] == "-k" {
		p.Printf("%s\n", e.Hardware.Arch)
		return 0
	}
	p.Printf("sun4\n")
	return 0
}

func (e *Env) cmdHostid(_ context.Context, p *shell.Proc) int {
	p.Printf("%s\n", e.Hardware.HostID)
	return 0
}

func (e *Env) cmdID(_ context.Context, p *shell.Proc) int {
	showAll := false
	onlyUID := false
	onlyGID := false
	onlyGroups := false
	asName := false
	target := p.Sh.FS.User
	for _, arg := range p.Args[1:] {
		if len(arg) > 1 && arg[0] == '-' {
			for i := 1; i < len(arg); i++ {
				switch arg[i] {
				case 'a':
					showAll = true
				case 'u':
					onlyUID = true
				case 'g':
					onlyGID = true
				case 'G':
					onlyGroups = true
				case 'n':
					asName = true
				default:
				}
			}
			continue
		}
		target = arg
	}
	var idInfo shell.IDInfo
	if fsInfo, ok := shell.ResolveIDFromFS(p.Sh.FS, target); ok {
		idInfo = fsInfo
	} else {
		usr, ok := e.LookupUser(target)
		if !ok && target != p.Sh.FS.User {
			p.Errorf("id: invalid user name: %q", target)
			return 1
		}
		idInfo = shell.IDInfo{User: usr.Name, Group: usr.Group, UID: usr.UID, GID: usr.GID}
	}
	if idInfo.UID == 0 && idInfo.ExtraGroups == "" {
		idInfo.ExtraGroups = ",1(other),2(bin),3(sys),4(adm),5(uucp),6(mail),7(tty),8(lp),9(nuucp),12(daemon)"
		idInfo.ExtraGIDs = "1 2 3 4 5 6 7 8 9 12"
		idInfo.ExtraNames = "other bin sys adm uucp mail tty lp nuucp daemon"
	}
	switch {
	case onlyUID:
		if asName {
			p.Printf("%s\n", idInfo.User)
		} else {
			p.Printf("%d\n", idInfo.UID)
		}
	case onlyGID:
		if asName {
			p.Printf("%s\n", idInfo.Group)
		} else {
			p.Printf("%d\n", idInfo.GID)
		}
	case onlyGroups:
		switch {
		case asName && idInfo.ExtraNames != "":
			p.Printf("%s %s\n", idInfo.Group, idInfo.ExtraNames)
		case asName:
			p.Printf("%s\n", idInfo.Group)
		case idInfo.ExtraGIDs != "":
			p.Printf("%d %s\n", idInfo.GID, idInfo.ExtraGIDs)
		default:
			p.Printf("%d\n", idInfo.GID)
		}
	case showAll:
		p.Printf("uid=%d(%s) gid=%d(%s) groups=%d(%s)%s\n",
			idInfo.UID, idInfo.User, idInfo.GID, idInfo.Group, idInfo.GID, idInfo.Group, idInfo.ExtraGroups)
	default:
		p.Printf("uid=%d(%s) gid=%d(%s)\n", idInfo.UID, idInfo.User, idInfo.GID, idInfo.Group)
	}
	return 0
}

func (e *Env) cmdWho(_ context.Context, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-r":
			p.Printf("   .       run-level 3  %s     3      0  S\n", e.BootTime.Format("Jan _2 15:04"))
			return 0
		case "-b":
			p.Printf("   .       system boot  %s\n", e.BootTime.Format("Jan _2 15:04"))
			return 0
		case "-q":
			p.Printf("%s\n# users=1\n", p.Sh.FS.User)
			return 0
		case "-H":
			p.Printf("NAME       LINE         TIME\n")
		default:
		}
	}
	if unixcmd.Users(p) == 0 {
		return 0
	}
	p.Printf("%-10s pts/0        %s\t(%s)\n",
		p.Sh.FS.User, e.host().Login(p).Format("Jan _2 15:04"), e.host().From(p))
	return 0
}

func (e *Env) cmdW(_ context.Context, p *shell.Proc) int {
	users := unixcmd.Users(p)
	p.Printf("%s\n", unixcmd.UptimeLineFor(e.host(), p, users))
	p.Printf("User     tty           login@  idle   JCPU   PCPU  what\n")
	if users == 0 {
		return 0
	}
	p.Printf("%-8s pts/0        %7s           0      0  w\n", p.Sh.FS.User, e.host().Login(p).Format("3:04pm"))
	return 0
}

// host describes this machine to the shared unixcmd commands.
func (e *Env) host() *unixcmd.Host {
	return &unixcmd.Host{
		Style:     unixcmd.SysV,
		RunLevel:  '3', // the multi-user-server milestone
		Hostname:  e.Config.Hostname,
		Boot:      e.BootTime,
		Load:      [3]float64{0.08, 0.11, 0.14},
		JumpIP:    env.SubnetJumpIP(e.Config.IPv4, "10.42.8.5"),
		Coreutils: "8.16",
		BadFlag:   "uptime: illegal option -- %c\nusage: uptime",
	}
}

func (e *Env) cmdPs(ctx context.Context, proc *shell.Proc) int {
	if status, delegated := delegateUnknownFlags(ctx, proc, "eAaxfluZwm", ""); delegated {
		return status
	}
	allProcs := false
	allUsers := false
	noTTY := false
	full := false
	bsdAux := false
	showZone := false
	for _, arg := range proc.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			for i := range len(arg) {
				switch arg[i] {
				case 'a':
					allUsers = true
				case 'x':
					noTTY = true
				case 'u':
					bsdAux = true
				case 'f', 'l':
					full = true
				default:
				}
			}
			continue
		}
		for i := 1; i < len(arg); i++ {
			switch arg[i] {
			case 'e', 'A':
				allProcs = true
			case 'a':
				allUsers = true
			case 'x':
				noTTY = true
			case 'f', 'l':
				full = true
			case 'u':
				bsdAux = true
			case 'Z':
				showZone = true
			default:
			}
		}
	}

	now := time.Now().UTC()
	curUser := proc.Sh.FS.User
	sshdSessPID := max(proc.Sh.PID-1, 520)
	hidden := webapp.HiddenDaemonPIDs(e.webDaemons(), proc.Sh.FS)
	candidates := make([]Process, 0, len(e.Processes)+6)
	for i := range e.Processes {
		if hidden[e.Processes[i].PID] {
			continue
		}
		candidates = append(candidates, e.Processes[i])
	}
	candidates = append(candidates,
		Process{
			PID: sshdSessPID, PPID: 519, User: curUser, TTY: "?", State: "S", Zone: "global",
			Start: proc.Sh.Login, VSZKB: 12288, RSSKB: 5120, Cmd: "sshd", Args: fmt.Sprintf("sshd: %s@pts/0", curUser),
		},
		Process{
			PID: proc.Sh.PID, PPID: sshdSessPID, User: curUser, TTY: "pts/0", State: "S", Zone: "global",
			Start: proc.Sh.Login, VSZKB: 6144, RSSKB: 3840, Cmd: "bash", Args: "-bash",
		},
		Process{
			PID: proc.PID, PPID: proc.Sh.PID, User: curUser, TTY: "pts/0", State: "O", Zone: "global",
			Start: now, VSZKB: 3584, RSSKB: 2176, Cmd: "ps", Args: strings.Join(proc.Args, " "),
		},
	)
	seenPID := make(map[int]bool, len(candidates)+8)
	for i := range candidates {
		seenPID[candidates[i].PID] = true
	}
	for _, vp := range shell.ListProcs(proc.Sh.FS) {
		if seenPID[vp.PID] {
			continue
		}
		seenPID[vp.PID] = true
		candidates = append(candidates, Process{
			PID: vp.PID, PPID: vp.PPID, User: vp.User, TTY: "?", State: cmp.Or(vp.State, "S"), Zone: "global",
			Start: time.Unix(vp.Started, 0).UTC(), VSZKB: max(vp.RSSKB*2, 8192), RSSKB: max(vp.RSSKB, 4096), Cmd: vp.Cmd, Args: vp.Args, CPUTime: vp.CPU,
		})
	}
	for _, job := range proc.Sh.Jobs() {
		if seenPID[job.PID] {
			continue
		}
		seenPID[job.PID] = true
		candidates = append(candidates, Process{
			PID: job.PID, PPID: proc.Sh.PID, User: curUser, TTY: "pts/0", State: "S", Zone: "global",
			Start: job.Start, VSZKB: 4096, RSSKB: 2048, Cmd: job.Cmd, Args: job.Cmd,
		})
	}
	hasScope := allUsers || noTTY
	list := make([]Process, 0, len(candidates))
	for i := range candidates {
		pr := &candidates[i]
		var keep bool
		switch {
		case allProcs || (allUsers && noTTY):
			keep = true
		case hasScope:
			userOK := allUsers || pr.User == curUser
			ttyOK := noTTY || pr.TTY != "?"
			keep = userOK && ttyOK
		default:
			keep = pr.User == curUser && pr.TTY == "pts/0"
		}
		if keep {
			list = append(list, *pr)
		}
	}

	switch {
	case bsdAux:
		proc.Printf("USER       PID %%CPU %%MEM   SZ  RSS TT       S    START  TIME COMMAND\n")
		for i := range list {
			pr := &list[i]
			proc.Printf("%-8s %5d  0.0  0.0 %4d %4d %-8s %s %8s %2d:%02d %s\n",
				pr.User, pr.PID, pr.VSZKB, pr.RSSKB, pr.TTY, pr.State,
				formatPsStart(pr.Start, now), int(pr.CPUTime/time.Minute), int((pr.CPUTime%time.Minute)/time.Second), pr.Args)
		}
	case full:
		if showZone {
			proc.Printf("    ZONE      UID   PID  PPID   C    STIME TTY         TIME CMD\n")
		} else {
			proc.Printf("     UID   PID  PPID   C    STIME TTY         TIME CMD\n")
		}
		for i := range list {
			pr := &list[i]
			if showZone {
				proc.Printf("%8s ", pr.Zone)
			}
			proc.Printf("%8s %5d %5d   0 %8s %-10s %2d:%02d %s\n",
				pr.User, pr.PID, pr.PPID, formatPsStart(pr.Start, now), pr.TTY,
				int(pr.CPUTime/time.Minute), int((pr.CPUTime%time.Minute)/time.Second), pr.Args)
		}
	default:
		if showZone {
			proc.Printf("    ZONE   PID TTY         TIME CMD\n")
		} else {
			proc.Printf("   PID TTY         TIME CMD\n")
		}
		for i := range list {
			pr := &list[i]
			if showZone {
				proc.Printf("%8s ", pr.Zone)
			}
			proc.Printf("%6d %-10s %2d:%02d %s\n",
				pr.PID, pr.TTY, int(pr.CPUTime/time.Minute), int((pr.CPUTime%time.Minute)/time.Second), pr.Cmd)
		}
	}
	return 0
}

func formatPsStart(t, now time.Time) string {
	if now.Sub(t) < 24*time.Hour {
		return t.Format("15:04:05")
	}
	return t.Format("Jan_02")
}

// cmdPrstat implements Solaris prstat(1M), running interactively on a PTY
// unless -c or a single-sample count (e.g. "prstat 1 1") is given.
func (e *Env) cmdPrstat(ctx context.Context, proc *shell.Proc) int {
	if status, delegated := delegateUnknownFlags(ctx, proc, "aZct", "ns"); delegated {
		return status
	}
	showUsers := false
	showZones := false
	batch := false
	limit := 15
	explicitLimit := false
	sortBy := "cpu"
	interval := 5 * time.Second
	count := 0
	var positional []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-n" && i+1 < len(proc.Args):
			i++
			numStr, _, _ := strings.Cut(proc.Args[i], ",")
			if n, err := strconv.Atoi(numStr); err == nil && n > 0 {
				limit = n
				explicitLimit = true
			}
		case arg == "-s" && i+1 < len(proc.Args):
			i++
			sortBy = proc.Args[i]
		case strings.HasPrefix(arg, "-"):
			if strings.Contains(arg, "a") {
				showUsers = true
			}
			if strings.Contains(arg, "Z") {
				showZones = true
			}
			if strings.Contains(arg, "c") {
				batch = true
			}
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) >= 1 {
		if secs, err := strconv.ParseFloat(positional[0], 64); err == nil && secs > 0 {
			interval = time.Duration(secs * float64(time.Second))
		}
	}
	if len(positional) >= 2 {
		if n, err := strconv.Atoi(positional[1]); err == nil && n > 0 {
			count = n
		}
	}

	return unixcmd.RunMonitor(ctx, proc, unixcmd.MonitorConfig{
		Interval:     interval,
		MaxFrames:    count,
		Batch:        batch,
		AltScreen:    false,
		HeaderMarker: "PROCESS/NLWP",
		Render: func(st unixcmd.MonitorState) string {
			lim := limit
			if !explicitLimit && st.Rows > 4 {
				lim = max(st.Rows-2, 5)
			}
			return e.renderPrstatFrame(proc, showUsers, showZones, lim, sortBy, st)
		},
	})
}

func (e *Env) renderPrstatFrame(proc *shell.Proc, showUsers, showZones bool, limit int, sortBy string, st unixcmd.MonitorState) string {
	type prRow struct {
		pr     Process
		cpuPct float64
		state  string
		pri    int
		nlwp   int
	}
	ncpus := max(e.Hardware.Strands, 4)
	var rows []prRow
	addProc := func(base Process, isSelf bool) {
		act := unixcmd.LiveProcSample(st, base.PID, base.Cmd, base.RSSKB, isSelf)
		pr := base
		pr.CPUTime += act.ExtraTime
		if act.RSSDeltaKB != 0 {
			pr.RSSKB = max(pr.RSSKB+act.RSSDeltaKB, 512)
			if pr.RSSKB > pr.VSZKB {
				pr.VSZKB = pr.RSSKB + 512
			}
		}
		cpuPct := act.CPUPct
		state := "sleep"
		pri := 59
		if isSelf {
			if !st.Interactive {
				cpuPct = 0.1
			}
			state = fmt.Sprintf("cpu%d", st.Tick%ncpus)
			pri = 59
		} else if act.OnCPU {
			cpuCore := 1 + (base.PID+st.Tick)%max(ncpus-1, 1)
			state = fmt.Sprintf("cpu%d", cpuCore%ncpus)
			pri = max(59-int(cpuPct*3), 48)
		} else if cpuPct >= 0.3 {
			pri = 58
		}
		nlwp := prstatNLWP(base.Cmd, base.PID)
		nlwp += unixcmd.LiveThreadDelta(st, base.PID, nlwp)
		rows = append(rows, prRow{pr: pr, cpuPct: cpuPct, state: state, pri: pri, nlwp: nlwp})
	}
	for i := range e.Processes {
		if e.Processes[i].VSZKB > 0 {
			addProc(e.Processes[i], false)
		}
	}
	workers, _, _ := proc.Sh.FS.Workload().Snapshot()
	for _, w := range workers {
		state := "sleep"
		switch {
		case w.Stopped:
			state = "stop"
		case w.CPUPct > 0:
			state = fmt.Sprintf("cpu%d", w.PID%ncpus)
		}
		rows = append(rows, prRow{pr: Process{
			PID: w.PID, PPID: w.PPID, User: w.User, Cmd: w.Cmd, Args: w.Args,
			Zone: "global", VSZKB: w.RSSKB * 2, RSSKB: w.RSSKB, CPUTime: w.CPU,
		}, cpuPct: w.CPUPct / float64(ncpus), state: state, pri: 59, nlwp: max(int(w.CPUPct/100+0.99), 1)})
	}
	addProc(Process{PID: proc.Sh.PID, User: proc.Sh.FS.User, State: "sleep", Zone: "global", VSZKB: 6144, RSSKB: 3840, Cmd: "bash"}, false)
	addProc(Process{PID: proc.PID, User: proc.Sh.FS.User, State: "cpu0", Zone: "global", VSZKB: 4608, RSSKB: 2944, Cmd: "prstat"}, true)

	slices.SortStableFunc(rows, func(a, b prRow) int {
		switch sortBy {
		case "rss":
			return b.pr.RSSKB - a.pr.RSSKB
		case "size":
			return b.pr.VSZKB - a.pr.VSZKB
		case "time":
			return int(b.pr.CPUTime - a.pr.CPUTime)
		default:
			if a.cpuPct != b.cpuPct {
				if b.cpuPct > a.cpuPct {
					return 1
				}
				return -1
			}
			if b.pr.RSSKB != a.pr.RSSKB {
				return b.pr.RSSKB - a.pr.RSSKB
			}
			return a.pr.PID - b.pr.PID
		}
	})

	totalCPU := 0.0
	totalLWPs := 0
	liveList := make([]Process, len(rows))
	userCPU := make(map[string]float64)
	for i := range rows {
		totalCPU += rows[i].cpuPct
		totalLWPs += rows[i].nlwp
		liveList[i] = rows[i].pr
		u := rows[i].pr.User
		if u == "" {
			u = "root"
		}
		userCPU[u] += rows[i].cpuPct
	}

	var sb strings.Builder
	sb.WriteString("   PID USERNAME  SIZE   RSS STATE   PRI NICE      TIME  CPU PROCESS/NLWP\n")
	for i := range min(limit, len(rows)) {
		r := &rows[i]
		hrs := int(r.pr.CPUTime / time.Hour)
		mins := int((r.pr.CPUTime % time.Hour) / time.Minute)
		secs := int((r.pr.CPUTime % time.Minute) / time.Second)
		fmt.Fprintf(&sb, "%6d %-8s %5s %5s %-7s %3d    0 %3d:%02d:%02d %3.1f%% %s/%d\n",
			r.pr.PID, r.pr.User, formatKB(r.pr.VSZKB), formatKB(r.pr.RSSKB), r.state,
			r.pri, hrs, mins, secs, r.cpuPct, r.pr.Cmd, r.nlwp)
	}
	if showUsers {
		writePrstatUsers(&sb, liveList, userCPU, e.Hardware.MemoryMB)
	}
	procDelta := unixcmd.LiveProcCountDelta(st)
	if showZones {
		zoneSec := 203 + int(st.Elapsed/time.Second)/4
		sb.WriteString("ZONEID    NPROC  SWAP   RSS MEMORY      TIME  CPU ZONE\n")
		fmt.Fprintf(&sb, "     0       %2d  164M  136M   0.4%%   0:%02d:%02d %3.1f%% global\n",
			max(len(rows)+procDelta, 1), zoneSec/60, zoneSec%60, min(totalCPU, 99.9))
		appCPU := 0.0
		if st.Interactive && st.Tick%3 == 1 {
			appCPU = 0.1
		}
		fmt.Fprintf(&sb, "     1        8   48M   34M   0.1%%   0:00:%02d %3.1f%% app01\n", 18+(st.Tick/5)%40, appCPU)
	}
	loads := e.host().LoadFor(proc.Sh.FS)
	totalProcs := max(len(e.Processes)+2+procDelta, len(rows))
	fmt.Fprintf(&sb, "Total: %d processes, %d lwps, load averages: %.2f, %.2f, %.2f\n",
		totalProcs, max(totalLWPs+procDelta, 148), loads[0], loads[1], loads[2])
	return sb.String()
}

func writePrstatUsers(sb *strings.Builder, list []Process, userCPU map[string]float64, memMB int) {
	type userAgg struct {
		user  string
		nproc int
		vszKB int
		rssKB int
		cpu   time.Duration
		pct   float64
	}
	byUser := make(map[string]*userAgg)
	var users []*userAgg
	for i := range list {
		pr := &list[i]
		u := pr.User
		if u == "" {
			u = "root"
		}
		agg := byUser[u]
		if agg == nil {
			agg = &userAgg{user: u, pct: userCPU[u]}
			byUser[u] = agg
			users = append(users, agg)
		}
		agg.nproc++
		agg.vszKB += pr.VSZKB
		agg.rssKB += pr.RSSKB
		agg.cpu += pr.CPUTime
	}
	slices.SortFunc(users, func(a, b *userAgg) int {
		if a.pct != b.pct {
			if b.pct > a.pct {
				return 1
			}
			return -1
		}
		if a.nproc != b.nproc {
			return b.nproc - a.nproc
		}
		if a.rssKB != b.rssKB {
			return b.rssKB - a.rssKB
		}
		return strings.Compare(a.user, b.user)
	})
	totalMemKB := max(memMB*1024, 1)
	sb.WriteString(" NPROC USERNAME  SWAP   RSS MEMORY      TIME  CPU\n")
	for _, agg := range users {
		hrs := int(agg.cpu / time.Hour)
		mins := int((agg.cpu % time.Hour) / time.Minute)
		secs := int((agg.cpu % time.Minute) / time.Second)
		memPct := float64(agg.rssKB) * 100.0 / float64(totalMemKB)
		fmt.Fprintf(sb, "   %3d %-8s %5s %5s  %4.1f%% %3d:%02d:%02d %3.1f%%\n",
			agg.nproc, agg.user, formatKB(agg.vszKB), formatKB(agg.rssKB),
			memPct, hrs, mins, secs, min(agg.pct, 99.9))
	}
}

func prstatNLWP(cmd string, pid int) int {
	switch cmd {
	case "java":
		return 46 + (pid % 37)
	case "node":
		return 11
	case "httpd":
		return 27
	case "redis-server":
		return 4
	case "nscd":
		return 30
	case "fmd":
		return 26
	case "svc.configd":
		return 14
	case "svc.startd":
		return 12
	case "syseventd":
		return 17
	case "zoneadmd":
		return 5
	case "picld":
		return 4
	default:
		return 1
	}
}

func formatKB(kb int) string {
	if kb >= 10000 {
		return fmt.Sprintf("%dM", (kb+512)/1024)
	}
	return fmt.Sprintf("%dK", kb)
}

func (e *Env) cmdVmstat(_ context.Context, p *shell.Proc) int {
	freeKB := (e.Hardware.MemoryMB * 1024) * 82 / 100
	p.Printf(" kthr      memory            page            disk          faults      cpu\n")
	p.Printf(" r b w   swap  free  re  mf pi po fr de sr s0 -- -- --   in   sy   cs us sy id\n")
	p.Printf(" 0 0 0 28419200 %d  2  14  0  0  0  0  0  1  0  0  0  312  842  419  0  1 99\n", freeKB)
	return 0
}

func cmdSwap(_ context.Context, p *shell.Proc) int {
	if slices.Contains(p.Args[1:], "-l") {
		p.Printf("swapfile             dev    swaplo   blocks     free\n")
		p.Printf("/dev/zvol/dsk/rpool/swap 279,2        16 16777200 16777200\n")
		return 0
	}
	p.Printf("total: 342816k bytes allocated + 128448k reserved = 471264k used, 28419200k available\n")
	return 0
}

func (e *Env) cmdHostname(_ context.Context, p *shell.Proc) int {
	if len(p.Args) > 1 && p.Args[1] == "-f" {
		p.Printf("%s\n", e.FQDN())
		return 0
	}
	p.Printf("%s\n", e.Config.Hostname)
	return 0
}

func (e *Env) cmdDf(ctx context.Context, p *shell.Proc) int {
	if status, delegated := delegateUnknownFlags(ctx, p, "hkP", ""); delegated {
		return status
	}
	human := false
	var operands []string
	endOpts := false
	for _, arg := range p.Args[1:] {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && len(arg) > 1 && arg[0] == '-' {
			for ci := 1; ci < len(arg); ci++ {
				switch arg[ci] {
				case 'h':
					human = true
				case 'k':
					human = false
				default:
				}
			}
			continue
		}
		operands = append(operands, arg)
	}
	type dfRow struct {
		fs    string
		mount string
		size  uint64
		used  uint64
		avail uint64
	}
	var rows []dfRow
	for _, ds := range e.Datasets {
		if ds.Type != "filesystem" || ds.Mountpoint == "" || ds.Mountpoint == "legacy" || ds.Mountpoint == "-" {
			continue
		}
		rows = append(rows, dfRow{
			fs:    ds.Name,
			size:  ds.UsedBytes + ds.AvailBytes,
			used:  ds.UsedBytes,
			avail: ds.AvailBytes,
			mount: ds.Mountpoint,
		})
	}
	const swapAvailBytes uint64 = 28419200 * 1024
	rows = append(rows,
		dfRow{fs: "swap", size: swapAvailBytes + 18*mib, used: 18 * mib, avail: swapAvailBytes, mount: "/system/volatile"},
		dfRow{fs: "swap", size: swapAvailBytes + 64*1024, used: 64 * 1024, avail: swapAvailBytes, mount: "/tmp"},
	)

	var selected []dfRow
	exitCode := 0
	if len(operands) > 0 {
		for _, op := range operands {
			absPath := p.Abs(op)
			if _, err := p.Sh.FS.Stat(absPath); err != nil {
				p.Errorf("df: cannot statvfs %s: No such file or directory", op)
				exitCode = 1
				continue
			}
			bestIdx := -1
			bestLen := -1
			for idx := range rows {
				mp := rows[idx].mount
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

	if human {
		p.Printf("Filesystem             Size   Used  Available Capacity  Mounted on\n")
		for _, r := range selected {
			var capPct uint64
			if r.size > 0 {
				capPct = (r.used * 100) / r.size
			}
			p.Printf("%-22s %4s %6s %10s %7d%%  %s\n",
				r.fs, posixcmd.FormatHumanBytes(r.size), posixcmd.FormatHumanBytes(r.used), posixcmd.FormatHumanBytes(r.avail), capPct, r.mount)
		}
		return exitCode
	}
	p.Printf("Filesystem            1024-blocks      Used Available Capacity  Mounted on\n")
	for _, r := range selected {
		var capPct uint64
		if r.size > 0 {
			capPct = (r.used * 100) / r.size
		}
		p.Printf("%-22s %10d %9d %9d %7d%%  %s\n",
			r.fs, r.size/1024, r.used/1024, r.avail/1024, capPct, r.mount)
	}
	return exitCode
}

func cmdMount(_ context.Context, p *shell.Proc) int {
	data, err := p.Sh.FS.ReadFile("/etc/mnttab")
	if err != nil {
		p.Errorf("mount: cannot open /etc/mnttab: %s", vfsErrMsg(err))
		return 1
	}
	portable := false
	verbose := false
	for _, arg := range p.Args[1:] {
		switch arg {
		case "-p":
			portable = true
		case "-v":
			verbose = true
		default:
		}
	}
	for line := range strings.Lines(string(data)) {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		if len(fields) < 5 {
			continue
		}
		dev, mnt, fstype, opts, tsStr := fields[0], fields[1], fields[2], fields[3], fields[4]
		sec, _ := strconv.ParseInt(tsStr, 10, 64) //nolint:errcheck // fallback to zero time
		when := time.Unix(sec, 0).UTC().Format("Mon Jan _2 15:04:05 2006")
		switch {
		case portable:
			p.Printf("%s - %s %s - no %s\n", dev, mnt, fstype, opts)
		case verbose:
			p.Printf("%s on %s type %s %s on %s\n", dev, mnt, fstype, opts, when)
		default:
			p.Printf("%s on %s %s on %s\n", mnt, dev, opts, when)
		}
	}
	return 0
}

func (e *Env) cmdIfconfig(ctx context.Context, p *shell.Proc) int {
	if status, delegated := delegateUnknownFlags(ctx, p, "a", ""); delegated {
		return status
	}
	filter := ""
	for _, arg := range p.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			filter = arg
			break
		}
	}
	matched := false
	for idx, iface := range e.Interfaces {
		if filter != "" && filter != iface.Name {
			continue
		}
		matched = true
		p.Printf("%s: flags=%s mtu %d index %d\n", iface.Name, iface.Flags, iface.MTU, idx+1)
		p.Printf("\tinet %s netmask %s", iface.IPv4, hexNetmask(iface.Netmask))
		if iface.Name != "lo0" {
			p.Printf(" broadcast %s", broadcastAddr(iface.IPv4))
		}
		p.Printf("\n")
		if iface.MAC != "" {
			p.Printf("\tether %s\n", iface.MAC)
		}
	}
	if filter != "" && !matched {
		p.Errorf("ifconfig: status: SIOCGLIFFLAGS: %s: no such interface", filter)
		return 1
	}
	return 0
}

func hexNetmask(mask string) string {
	addr, err := netip.ParseAddr(mask)
	if err != nil || !addr.Is4() {
		return "ffffff00"
	}
	b := addr.As4()
	return fmt.Sprintf("%02x%02x%02x%02x", b[0], b[1], b[2], b[3])
}

func broadcastAddr(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return "10.42.8.255"
	}
	b := addr.As4()
	return fmt.Sprintf("%d.%d.%d.255", b[0], b[1], b[2])
}

func cmdDladm(ctx context.Context, p *shell.Proc) int {
	sub := "show-link"
	if len(p.Args) > 1 {
		sub = p.Args[1]
	}
	switch sub {
	case "show-phys":
		p.Printf("LINK              MEDIA                STATE      SPEED  DUPLEX    DEVICE\n")
		p.Printf("net0              Ethernet             up         1000   full      igb0\n")
		p.Printf("net1              Ethernet             unknown    0      unknown   igb1\n")
	case "show-link":
		p.Printf("LINK                CLASS     MTU    STATE    OVER\n")
		p.Printf("net0                phys      1500   up       --\n")
		p.Printf("net1                phys      1500   unknown  --\n")
	default:
		if p.Sh.Unknown != nil {
			return p.Sh.Unknown(ctx, p)
		}
		p.Printf("LINK                CLASS     MTU    STATE    OVER\n")
		p.Printf("net0                phys      1500   up       --\n")
		p.Printf("net1                phys      1500   unknown  --\n")
	}
	return 0
}

func (e *Env) cmdIpadm(ctx context.Context, p *shell.Proc) int {
	sub := "show-addr"
	if len(p.Args) > 1 {
		sub = p.Args[1]
	}
	switch sub {
	case "show-if":
		p.Printf("IFNAME     CLASS    STATE    ACTIVE OVER\n")
		p.Printf("lo0        loopback ok       yes    --\n")
		p.Printf("net0       ip       ok       yes    --\n")
	case "show-addr":
		p.Printf("ADDROBJ           TYPE     STATE        INCIDENT ADDR\n")
		p.Printf("lo0/v4            static   ok           --       127.0.0.1/8\n")
		p.Printf("net0/v4           static   ok           --       %s/24\n", e.Config.IPv4)
		p.Printf("lo0/v6            static   ok           --       ::1/128\n")
		p.Printf("net0/v6           addrconf ok           --       %s\n", e.Config.IPv6)
	default:
		if p.Sh.Unknown != nil {
			return p.Sh.Unknown(ctx, p)
		}
		p.Printf("ADDROBJ           TYPE     STATE        INCIDENT ADDR\n")
		p.Printf("lo0/v4            static   ok           --       127.0.0.1/8\n")
		p.Printf("net0/v4           static   ok           --       %s/24\n", e.Config.IPv4)
		p.Printf("lo0/v6            static   ok           --       ::1/128\n")
		p.Printf("net0/v6           addrconf ok           --       %s\n", e.Config.IPv6)
	}
	return 0
}

func (e *Env) cmdNetstat(ctx context.Context, p *shell.Proc) int {
	// Reject non-Solaris Linux flags (e.g. `netstat -tnp`) natively with real
	// Solaris wording instead of wasting an LLM call.
	const solarisNetstatFlags = "rniaDfgIilMmnPpRrSsTuVv"
	for _, arg := range p.Args[1:] {
		if arg == "--" {
			break
		}
		if len(arg) > 1 && arg[0] == '-' {
			if arg[1] == '-' {
				p.Errorf("netstat: illegal option -- -")
				return 2
			}
			for j := 1; j < len(arg); j++ {
				if strings.IndexByte(solarisNetstatFlags, arg[j]) < 0 {
					p.Errorf("netstat: illegal option -- %c\nusage: netstat [-anvR] [-f address_family] [-P protocol]", arg[j])
					return 2
				}
			}
		}
	}
	if status, delegated := delegateUnknownFlags(ctx, p, "rnia", ""); delegated {
		return status
	}
	routes := false
	ifaces := false
	for _, arg := range p.Args[1:] {
		if strings.HasPrefix(arg, "-") {
			if strings.Contains(arg, "r") {
				routes = true
			}
			if strings.Contains(arg, "i") {
				ifaces = true
			}
		}
	}
	switch {
	case routes:
		p.Printf("\nRouting Table: IPv4\n")
		p.Printf("  Destination           Gateway           Flags  Ref     Use     Interface \n")
		p.Printf("-------------------- -------------------- ----- ----- ---------- --------- \n")
		p.Printf("default              %-20s UG        4     482910 net0      \n", e.Config.Gateway)
		p.Printf("10.42.8.0            %-20s U         3     194022 net0      \n", e.Config.IPv4)
		p.Printf("127.0.0.1            127.0.0.1            UH        2      18412 lo0       \n")
	case ifaces:
		p.Printf("Name  Mtu  Net/Dest      Address        Ipkts  Ierrs Opkts  Oerrs Collis Queue \n")
		p.Printf("lo0   8232 loopback      localhost      18412  0     18412  0     0      0     \n")
		p.Printf("net0  1500 %-13s %-14s 948210 0     712405 0     0      0     \n", "10.42.8.0", e.Config.IPv4)
	default:
		p.Printf("\nTCP: IPv4\n")
		p.Printf("   Local Address        Remote Address     Swind  Send-Q  Rwind  Recv-Q    State\n")
		p.Printf("-------------------- -------------------- ------- ------ ------- ------ -----------\n")
		ports := []int{22, 111}
		ls := webapp.Listeners(webapp.SelectDaemons(e.webDaemons(), p.Sh.FS))
		for i := range ls {
			l := &ls[i]
			ports = append(ports, l.Port)
		}
		slices.Sort(ports)
		for _, port := range slices.Compact(ports) {
			p.Printf("      %-20s *.*                  0      0  128000      0 LISTEN\n", "*."+strconv.Itoa(port))
		}
		p.Printf("127.0.0.1.25               *.*                  0      0  128000      0 LISTEN\n")
		p.Printf("%-20s %-20s  64240      0  128872      0 ESTABLISHED\n",
			e.Config.IPv4+".22", env.SubnetJumpIP(e.Config.IPv4, "10.42.8.5")+".52418")
	}
	return 0
}

func (e *Env) cmdLast(_ context.Context, p *shell.Proc) int {
	now := time.Now().UTC()
	t1 := e.BootTime.Add(29*24*time.Hour + 14*time.Hour)
	t2 := e.BootTime.Add(12*24*time.Hour + 3*time.Hour)
	jumpIP := env.SubnetJumpIP(e.Config.IPv4, "10.42.8.5")
	p.Printf("%-8s pts/0        %-16s %s   still logged in\n", p.Sh.FS.User, jumpIP, now.Add(-4*time.Minute).Format("Mon Jan _2 15:04"))
	p.Printf("root     pts/0        %-16s %s - %s  (00:18)\n", jumpIP, t1.Format("Mon Jan _2 15:04"), t1.Add(18*time.Minute).Format("15:04"))
	p.Printf("jwalsh   pts/0        %-16s %s - %s  (00:42)\n", jumpIP, t2.Format("Mon Jan _2 15:04"), t2.Add(42*time.Minute).Format("15:04"))
	p.Printf("reboot   system boot                   %s\n", e.BootTime.Format("Mon Jan _2 15:04"))
	p.Printf("\nwtmp begins %s\n", e.BootTime.Format("Mon Jan _2 15:04"))
	return 0
}

func cmdDmesg(_ context.Context, p *shell.Proc) int {
	data, err := p.Sh.FS.ReadFile("/var/adm/messages")
	if err != nil {
		p.Errorf("dmesg: cannot open /var/adm/messages: %s", vfsErrMsg(err))
		return 1
	}
	writeBytes(p.Stdout, data)
	return 0
}
