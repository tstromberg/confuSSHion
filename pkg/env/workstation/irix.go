package workstation

import (
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// irixTop is IRIX 6.5's /usr/sbin/top: unixtop 3.5 over SGI's m_irixsgi.c
// module, running interactively on a PTY unless -b, -n, or -d 1 is given.
// Without -S it hides "system" processes (uid 0 with init as parent), and it
// never reports a last pid.
func (e *Env) irixTop(ctx context.Context, proc *shell.Proc) int {
	system, idle, batch, user := false, true, false, ""
	displays := 0
	delay := 2 * time.Second
	args := proc.Args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || len(a) < 2 || a[0] != '-' {
			break
		}
		for j := 1; j < len(a); j++ {
			switch c := a[j]; c {
			case 'S':
				system = !system
			case 'I':
				idle = !idle
			case 'b', 'n':
				batch = true
			case 'i', 'q', 'T', 'u':
			case 'd', 's', 'o', 'U':
				val := a[j+1:]
				if val == "" && i+1 < len(args) {
					i++
					val = args[i]
				}
				switch c {
				case 'U':
					user = val
				case 'd':
					if n, err := strconv.Atoi(val); err == nil && n > 0 {
						displays = n
					}
				case 's':
					if secs, err := strconv.ParseFloat(val, 64); err == nil && secs > 0 {
						delay = time.Duration(secs * float64(time.Second))
					}
				}
				j = len(a)
			default:
				proc.Errorf("top: illegal option -- %c\nUsage: top [-SbiInqTu] [-d count] [-s time] [-o field] [-U username] [number]", c)
				return 1
			}
		}
	}
	def := -1
	if !proc.Terminal() {
		def = unixcmd.NominalTopN
	}
	topn := unixcmd.TopCount(args, "dsoU", def)
	return unixcmd.RunMonitor(ctx, proc, unixcmd.MonitorConfig{
		Interval:          delay,
		MaxFrames:         displays,
		Batch:             batch,
		AltScreen:         true,
		SupportKeys:       true,
		InitialIdleHidden: !idle,
		Render: func(st unixcmd.MonitorState) string {
			return e.renderIrixTopFrame(proc, system, user, topn, st)
		},
	})
}

func (e *Env) renderIrixTopFrame(proc *shell.Proc, system bool, user string, topn int, st unixcmd.MonitorState) string {
	h := e.host()
	uDelta, sDelta := unixcmd.MonitorCPUJitter(st.Tick)
	loads := h.LoadFor(proc.Sh.FS)
	load0 := max(loads[0]+unixcmd.MonitorLoadJitter(st.Tick), 0.0)
	var rows []unixcmd.TopRow
	total, running := 0, 0
	procs := e.procList(proc)
	for i := range procs {
		r := &procs[i]
		if !system && r.User == "root" && r.PPID == 1 {
			continue
		}
		total++
		state, size, res, pct := "sleep", r.VSZKB, r.RSSKB, 0.0
		if strings.HasPrefix(r.Stat, "R") {
			running++
			state, pct = "run/0", max(r.CPUPct, 0.10+uDelta*0.1, 0.0)
			if r.PID == proc.PID {
				size, res = 2912, 1456 // top itself, an n32 binary
			}
		}
		if strings.HasPrefix(r.Stat, "T") {
			state = "stop"
		}
		if st.IdleHidden && pct == 0 || user != "" && r.User != user {
			continue
		}
		pgrp := r.PID
		if r.PID == proc.PID {
			pgrp = proc.Sh.PID
		}
		rows = append(rows, unixcmd.TopRow{Key: pct, Line: fmt.Sprintf("%7d %7d %-8.8s %4.4s %6.6s %5.5s %-6.6s %6.6s %5.2f %5.2f %-.10s",
			r.PID, pgrp, r.User, "20", unixcmd.FormatK(size), unixcmd.FormatK(res), state,
			unixcmd.FormatTopTime(r.CPU), pct, pct, path.Base(r.Cmd))})
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "load averages: %5.2f, %5.2f, %5.2f    %s\n", load0, loads[1], loads[2], h.Now().Format("15:04:05"))
	// top pads the label to column 15 for up to four digits.
	fmt.Fprintf(&sb, "%d processes:%s", total, strings.Repeat(" ", max(4-len(strconv.Itoa(total)), 0)))
	var states []string
	if n := total - running; n > 0 {
		states = append(states, fmt.Sprintf("%d sleeping", n))
	}
	if running > 0 {
		states = append(states, fmt.Sprintf("%d running", running))
	}
	fmt.Fprintf(&sb, "%s\n", strings.Join(states, ", "))
	_, _, busy := proc.Sh.FS.Workload().Snapshot()
	usr := max(0.3+uDelta, busy*98)
	ker := max(0.2+sDelta, 0.0)
	wait := 0.1
	idlePct := max(100.0-usr-ker-wait, 0.0)
	fmt.Fprintf(&sb, "CPU states: %4.1f%% idle, %4.1f%% usr, %4.1f%% ker, %4.1f%% wait,  0.0%% xbrk,  0.0%% intr\n", idlePct, usr, ker, wait)
	physKB := e.Profile.MemoryMB << 10
	fmt.Fprintf(&sb, "Memory: %s max, %s avail, %s free, %s swap, %s free swap\n\n",
		unixcmd.FormatK(physKB), unixcmd.FormatK(physKB*19/20), unixcmd.FormatK(physKB*7/10),
		unixcmd.FormatK(262144), unixcmd.FormatK(258560))
	sb.WriteString("    PID    PGRP USERNAME  PRI   SIZE   RES STATE    TIME %WCPU  %CPU COMMAND\n")
	unixcmd.WriteTopRows(&sb, rows, topn)
	return sb.String()
}

// irixKernelProcs are the kernel daemons IRIX's ps -e lists with PPID 0.
var irixKernelProcs = []Process{
	{PID: 0, Command: "sched"},
	{PID: 2, Command: "vhand"},
	{PID: 3, Command: "bdflush"},
	{PID: 4, Command: "munldd"},
	{PID: 5, Command: "vfs_sync"},
	{PID: 7, Command: "shaked"},
	{PID: 8, Command: "xfsd"},
	{PID: 9, Command: "xfsd"},
	{PID: 10, Command: "xfsd"},
	{PID: 11, Command: "pdflush"},
}

// irixPS prints IRIX's System V ps(1) for its -e, -f, and plain forms.
// Full listings show the argument string with the trailing blank IRIX keeps
// after psargs, and only kernel daemons show the bare command name. Source:
// an IRIX ps -ef capture in Ian Mapleson's UNIX administration course
// (sgidepot.co.uk/admin/day2c.html).
func (e *Env) irixPS(p *shell.Proc, all, full bool) int {
	h := e.host()
	now := h.Now()
	type row struct {
		start  time.Time
		pr     Process
		cpu    time.Duration
		kernel bool
	}
	var rows []row
	if all {
		for _, k := range irixKernelProcs {
			rows = append(rows, row{
				pr:    Process{PID: k.PID, User: "root", TTY: "?", Command: k.Command},
				start: e.BootTime, cpu: time.Duration(k.PID%4) * time.Second, kernel: true,
			})
		}
	}
	for _, pr := range e.Profile.Processes {
		rows = append(rows, row{pr: pr, start: e.BootTime, cpu: time.Duration(pr.PID*7%5) * time.Second})
	}
	login := Process{PID: p.Sh.PID, PPID: 1, User: p.Sh.FS.User, TTY: h.TTY, Command: "-" + path.Base(e.Profile.Shell)}
	rows = append(rows, row{pr: login, start: p.Sh.Login})
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		rows = append(rows, row{pr: Process{PID: vp.PID, PPID: vp.PPID, User: vp.User, TTY: "?", Command: vp.Args}, start: time.Unix(vp.Started, 0), cpu: vp.CPU})
	}
	rows = append(rows, row{pr: Process{PID: p.PID, PPID: p.Sh.PID, User: p.Sh.FS.User, TTY: h.TTY, Command: strings.Join(p.Args, " ")}, start: now})

	if full {
		p.Printf("    UID   PID  PPID  C    STIME TTY     TIME CMD\n")
	} else {
		p.Printf("   PID TTY     TIME CMD\n")
	}
	for i := range rows {
		r, pr := &rows[i], &rows[i].pr
		if !all && (pr.User != p.Sh.FS.User || pr.TTY != h.TTY) {
			continue
		}
		t := fmt.Sprintf("%d:%02d", int(r.cpu.Minutes()), int(r.cpu.Seconds())%60)
		if !full {
			name, _, _ := strings.Cut(pr.Command, " ")
			p.Printf("%6d %-7s %4s %s\n", pr.PID, pr.TTY, t, strings.TrimPrefix(path.Base(name), "-"))
			continue
		}
		stime := r.start.In(now.Location()).Format("15:04:05")
		if now.Sub(r.start) >= 24*time.Hour {
			stime = r.start.In(now.Location()).Format("Jan 02")
		}
		cmd := pr.Command
		if !r.kernel {
			cmd += " "
		}
		p.Printf("%7.7s %5d %5d %2d %8s %-7s %4s %s\n", pr.User, pr.PID, pr.PPID, 0, stime, pr.TTY, t, cmd)
	}
	return 0
}
