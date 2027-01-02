package unixcmd

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Proc is one row of a Linux process table.
type Proc struct {
	Start    time.Time // zero means at boot
	User     string
	TTY      string // "?" for daemons
	Stat     string // "Ss", "R+", ...
	PR       string // top priority ("20", "rt", "15", "0"); empty defaults to "20"
	Cmd      string // comm, as top shows it
	Args     string // full command line
	Exe      string // executable path, when known
	CWD      string // working directory, when known
	CPU      time.Duration
	CPUPct   float64 // instantaneous %CPU for top; 0 defaults to a small value for R-state procs
	PID      int
	PPID     int
	NI       int
	VSZKB    int
	RSSKB    int
	resident bool // CPU time is provided by the scheduler model
	SHRKB    int  // shared memory in KiB; 0 falls back to a bounded default
}

// Procs lists the processes a session sees, its own shell included.
type Procs func(p *shell.Proc) []Proc

// SessionTTY returns the terminal of the session running p: "pts/0" for an
// interactive login, "?" for a non-interactive exec.
func SessionTTY(p *shell.Proc) string {
	if !p.Sh.OnTerminal() {
		return "?"
	}
	return "pts/0"
}

// pidWidth returns the width procps gives PID columns: the digits of the
// largest PID, from /proc/sys/kernel/pid_max.
func pidWidth(h *Host, p *shell.Proc) int {
	if b, err := p.Sh.FS.ReadFile("/proc/sys/kernel/pid_max"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 {
			return max(len(strconv.Itoa(n)), 5)
		}
	}
	if h.Style == LinuxLegacy {
		return 5 // pid_max 32768
	}
	return 7 // systemd raises pid_max to 4194304
}

// psUser shortens a long user name as procps-ng does.
func psUser(u string) string {
	if len(u) > 8 {
		return u[:7] + "+"
	}
	return u
}

// psOpts is a parsed procps ps(1) command line.
type psOpts struct {
	pids, ppids   map[int]bool
	cmds, users   map[string]bool
	bad           string // an option procps rejects
	format        []string
	sel           bool // a -p, -C, --ppid, or -u selection was given
	allProcs, bsd bool
	allUsers      bool // a / -a: include other users' processes
	noTTY         bool // x: include processes without a controlling terminal
	user, full    bool
	noHeader      bool
	forest        bool
	wide          int // how many times w was given
}

func (o *psOpts) addList(set string, list string) {
	o.sel = true
	for _, v := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		switch set {
		case "p", "ppid":
			n, err := strconv.Atoi(v)
			if err != nil {
				o.bad = "process ID list syntax error"
				return
			}
			if set == "p" {
				o.pids[n] = true
			} else {
				o.ppids[n] = true
			}
		case "C":
			o.cmds[v] = true
		default:
			o.users[v] = true
		}
	}
}

// psLongArgs maps the GNU long options that take an argument to the
// selection list they add to: "o" is a format and "" changes nothing shown.
var psLongArgs = map[string]string{
	"pid": "p", "ppid": "ppid", "user": "u", "User": "u", "format": "o",
	"sort": "", "cols": "", "columns": "", "width": "",
}

// parsePS reads UNIX (-), BSD (bare), and GNU (--) options as procps does.
func parsePS(args []string) *psOpts {
	o := &psOpts{pids: map[int]bool{}, ppids: map[int]bool{}, cmds: map[string]bool{}, users: map[string]bool{}}
	next := func(i *int) string {
		if *i+1 < len(args) {
			*i++
			return args[*i]
		}
		return ""
	}
	for i := 0; i < len(args); i++ { //nolint:intrange // next advances i past an option's argument
		arg := args[i]
		if long, ok := strings.CutPrefix(arg, "--"); ok {
			name, val, hasVal := strings.Cut(long, "=")
			set, known := psLongArgs[name]
			switch {
			case name == "no-headers" || name == "no-heading":
				o.noHeader = true
			case known:
				if !hasVal {
					val = next(&i)
				}
				switch set {
				case "o":
					o.format = append(o.format, val)
				case "":
				default:
					o.addList(set, val)
				}
			case name == "forest":
				o.forest = true
			case name == "headers":
			default:
				o.bad = "unknown gnu long option"
			}
			continue
		}
		opts, dashed := strings.CutPrefix(arg, "-")
		bsd := !dashed
		if u := strings.IndexByte(opts, 'u'); dashed && u >= 0 && u < len(opts)-1 && !strings.ContainsAny(opts[:u], "opCgGtU") {
			bsd = true // "-aux": the user list "x" names no one, so procps reads it as BSD
		}
		o.bsd = o.bsd || bsd
		for k := 0; k < len(opts); k++ {
			c := opts[k]
			rest := func() string { // the option's argument: the rest of the word, else the next
				v := opts[k+1:]
				k = len(opts)
				if v == "" {
					v = next(&i)
				}
				return v
			}
			switch {
			case c == 'e' || c == 'A':
				o.allProcs = true
			case c == 'a':
				o.allUsers = true
			case c == 'x':
				o.noTTY = true
			case c == 'u' && bsd:
				o.user = true
			case c == 'u' || c == 'U':
				o.addList("u", rest())
			case c == 'f' && bsd || c == 'H' && !bsd:
				o.forest = true
			case c == 'f' && !bsd:
				o.full = true
			case c == 'o':
				o.format = append(o.format, rest())
			case c == 'p' || c == 'q':
				o.addList("p", rest())
			case c == 'C' && !bsd:
				o.addList("C", rest())
			case c == 'h' && bsd:
				o.noHeader = true
			case c == 'w':
				o.wide++
			case c == 'g' || c == 'G' || c == 't' || c == 's' && !bsd:
				_ = rest()
			default:
			}
		}
	}
	return o
}

// PS returns procps ps(1) over procs: the default, UNIX -e/-A/-f, BSD
// a/x/u, selection by -p, -C, --ppid, and -u, and -o custom formats.
func PS(h *Host, mem Memory, procs Procs) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		o := parsePS(p.Args[1:])
		if o.bad != "" {
			p.Errorf("error: %s\n%s", o.bad, procpsUsage)
			return 1
		}
		w := pidWidth(h, p)
		var cols []psColumn
		if len(o.format) > 0 {
			var bad string
			if cols, bad = parsePSFormat(o.format, w); bad != "" {
				p.Errorf("error: unknown user-defined format specifier \"%s\"\n%s", bad, procpsUsage)
				return 1
			}
		}
		tty := SessionTTY(p)
		hasScope := o.allUsers || o.noTTY
		var rows []Proc
		for _, r := range currentProcs(p, procs) { //nolint:gocritic // rows are copied into the selection anyway
			picked := o.pids[r.PID] || o.ppids[r.PPID] || o.cmds[r.Cmd] || o.users[r.User]
			var keep bool
			switch {
			case o.allProcs || (o.allUsers && o.noTTY):
				keep = true
			case picked:
				keep = true
			case o.sel:
				keep = false
			case hasScope:
				userOK := o.allUsers || r.User == p.Sh.FS.User
				ttyOK := o.noTTY || r.TTY != "?"
				keep = userOK && ttyOK
			default:
				keep = r.User == p.Sh.FS.User && r.TTY == tty
			}
			if keep {
				rows = append(rows, r)
			}
		}
		slices.SortStableFunc(rows, func(a, b Proc) int { return cmp.Compare(a.PID, b.PID) })
		if o.forest {
			rows = processForest(rows)
		}
		if cols == nil {
			// procps's own formats, as its format names define them.
			var specs []string
			switch {
			case o.user:
				specs = []string{"user,pid,%cpu,%mem,vsz,rss,tname,stat,start_time,bsdtime", "args=COMMAND"}
			case o.bsd:
				specs = []string{"pid,tname,stat,bsdtime", "args=COMMAND"}
			case o.full:
				specs = []string{"user=UID", "pid,ppid,c,stime,tname,time", "args=CMD"}
			default:
				specs = []string{"pid,tname,time", "ucmd=CMD"}
			}
			cols, _ = parsePSFormat(specs, w)
		}
		width := 0 // unlimited, as to a pipe
		if p.Terminal() && o.wide < 2 {
			width, _ = p.Sh.WindowSize()
			if o.wide == 1 {
				width = max(width, 132)
			}
		}
		printPSFormat(p, &psCtx{h: h, now: time.Now(), mem: mem, users: psUsers(p)}, cols, rows, !o.noHeader, width)
		if o.sel && len(rows) == 0 {
			return 1
		}
		return 0
	}
}

// processForest orders each sibling list by PID and indents its descendants.
func processForest(rows []Proc) []Proc {
	children := make(map[int][]Proc)
	present := make(map[int]bool)
	for _, row := range rows {
		present[row.PID] = true
		children[row.PPID] = append(children[row.PPID], row)
	}
	ordered := make([]Proc, 0, len(rows))
	var visit func(Proc, int)
	visit = func(row Proc, depth int) {
		if !present[row.PID] {
			return
		}
		present[row.PID] = false
		if depth > 0 {
			row.Args = strings.Repeat(" ", depth*4-4) + `\_ ` + cmp.Or(row.Args, row.Cmd)
		}
		ordered = append(ordered, row)
		for _, child := range children[row.PID] {
			visit(child, depth+1)
		}
	}
	for _, row := range rows {
		if _, hasParent := present[row.PPID]; !hasParent || row.PPID == row.PID {
			visit(row, 0)
		}
	}
	for _, row := range rows {
		visit(row, 0)
	}
	return ordered
}

const metaCPUTime = "proc:cputime"

// shownCPU returns the CPU time, beyond what Procs reports, that top has
// shown processes to have used. Keeping it stops a process's total from
// falling between one run of ps or top and the next.
func shownCPU(p *shell.Proc) map[int]time.Duration {
	shown := make(map[int]time.Duration)
	if raw, ok := p.Sh.FS.Meta(metaCPUTime); ok {
		if err := json.Unmarshal([]byte(raw), &shown); err != nil {
			return make(map[int]time.Duration) // only top writes it; start over
		}
	}
	return shown
}

// currentProcs returns procs with the CPU time top has shown them to have
// used.
func currentProcs(p *shell.Proc, procs Procs) []Proc {
	rows, shown := WithWorkload(p.Sh.FS, procs(p)), shownCPU(p)
	for i := range rows {
		if !rows[i].resident {
			rows[i].CPU += shown[rows[i].PID]
		}
	}
	return rows
}

// WithWorkload fills in the resource counters of resident processes already
// present in rows and adds them where the native process table omitted them.
func WithWorkload(fsys *vfs.FS, rows []Proc) []Proc {
	workers, _, _ := fsys.Workload().Snapshot()
	for _, worker := range workers {
		stat := "S"
		switch {
		case worker.Stopped:
			stat = "T"
		case worker.CPUPct > 0:
			stat = "R"
		}
		row := Proc{PID: worker.PID, PPID: worker.PPID, User: worker.User, Cmd: worker.Cmd,
			Args: worker.Args, TTY: "?", Stat: stat, Start: worker.Started, CPU: worker.CPU,
			CPUPct: worker.CPUPct, RSSKB: worker.RSSKB, VSZKB: worker.RSSKB * 2, resident: true}
		index := slices.IndexFunc(rows, func(p Proc) bool { return p.PID == worker.PID })
		if index == -1 {
			rows = append(rows, row)
		} else {
			rows[index] = row
		}
	}
	return rows
}

// psStart formats a start time as procps does: the time of day if today,
// otherwise the date.
func (h *Host) psStart(t time.Time) string {
	if t.IsZero() {
		t = h.Boot
	}
	t, now := t.In(h.zone()), h.Now()
	if y, m, d := t.Date(); y == now.Year() && m == now.Month() && d == now.Day() {
		return t.Format("15:04")
	}
	return t.Format("Jan02")
}

func hms(d time.Duration) string {
	return fmt.Sprintf("%02d:%02d:%02d", int(d/time.Hour), int(d%time.Hour/time.Minute), int(d%time.Minute/time.Second))
}

// TopTTY reports whether top(1) may run: procps top needs a terminal unless
// -b (batch) is given, and says why not otherwise.
func TopTTY(p *shell.Proc) bool {
	for _, arg := range p.Args[1:] {
		if arg == "--batch" || len(arg) > 1 && arg[0] == '-' && arg[1] != '-' && strings.ContainsRune(arg[1:], 'b') {
			return true
		}
	}
	if p.Terminal() {
		return true
	}
	if strings.TrimSpace(p.Env["TERM"]) == "" {
		p.Errorf("TERM environment variable not set.")
	} else {
		p.Errorf("top: failed tty get")
	}
	return false
}

// Top returns procps top(1) over procs, running interactively on a PTY unless
// invoked in batch mode (-b) or with a single iteration (-n 1).
func Top(h *Host, mem Memory, procs Procs) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		if !TopTTY(p) {
			return 1
		}
		opts := ParseProcpsTopOpts(p.Args[1:], 3*time.Second)
		used := make(map[int]time.Duration) // by each process, as last drawn
		status := RunMonitor(ctx, p, MonitorConfig{
			Interval:          opts.Delay,
			MaxFrames:         opts.Iterations,
			Batch:             opts.Batch,
			AltScreen:         true,
			HighlightHeader:   h.Style != LinuxLegacy,
			HeaderMarker:      "COMMAND",
			SupportKeys:       true,
			InitialPerCPU:     opts.PerCPU,
			InitialIdleHidden: opts.IdleHidden,
			InitialShowArgs:   opts.ShowArgs,
			Render: func(st MonitorState) string {
				return renderProcpsTopFrame(h, mem.At(time.Now()), procs, p, st, used)
			},
		})
		if len(used) > 0 {
			shown := shownCPU(p)
			for pid, d := range used {
				shown[pid] += d
			}
			if raw, err := json.Marshal(shown); err == nil {
				p.Sh.FS.SetMeta(metaCPUTime, string(raw))
			}
		}
		return status
	}
}

const (
	clockTick = 10 * time.Millisecond
	// firstFrame is how long top samples before its first screen, so that a
	// single tick there reads as 8.3%.
	firstFrame = 12 * clockTick
)

// topTicks returns the clock ticks r uses during top's given frame, which
// lasts span. A process keeps the pace it has had since it started, unevenly.
func topTicks(h *Host, r *Proc, seed uint64, frame int, span time.Duration) int {
	start := r.Start
	if start.IsZero() {
		start = h.Boot
	}
	age := h.Now().Sub(start)
	if age < time.Minute || r.CPU < time.Second {
		return 0
	}
	roll := mix64(seed ^ uint64(r.PID)*0x517cc1b727220a95 ^ uint64(frame+1)*0x9e3779b97f4a7c15) //nolint:gosec // neither is negative
	burst := []float64{0.2, 0.6, 1, 2.2}[roll%4]                                                // averages 1
	want := float64(r.CPU) / float64(age) * float64(span) / float64(clockTick) * burst
	return int(want + float64(roll>>8%1000)/1000)
}

// topUsage returns r's %CPU in top's current frame and the CPU time it has
// gained since top started.
func topUsage(h *Host, r *Proc, st MonitorState, isSelf bool) (pct float64, gained time.Duration) {
	ticks, last, span := 0, 0, firstFrame
	for frame := range st.Tick + 1 {
		if frame > 0 {
			span = max(cmp.Or(st.Interval, defaultMonitorInterval), clockTick)
		}
		last = topTicks(h, r, st.Seed, frame, span)
		if isSelf && frame > 0 {
			last = 1 + frame%5/4
		}
		ticks += last
	}
	return 100 * float64(last) * float64(clockTick) / float64(span), time.Duration(ticks) * clockTick
}

// renderProcpsTopFrame draws one screen, noting in used the CPU time each
// daemon has gained since top started.
func renderProcpsTopFrame(h *Host, mem Memory, procs Procs, p *shell.Proc, st MonitorState, used map[int]time.Duration) string {
	type liveProc struct {
		Proc
		cpuPct float64
		onCPU  bool
	}
	rawRows := currentProcs(p, procs)
	rows := make([]liveProc, 0, len(rawRows))
	running, sleeping, stopped, zombie := 0, 0, 0, 0
	totalCPU := 0.0
	for i := range rawRows {
		r := rawRows[i]
		isSelf := r.PID == p.PID
		pct := topCPUPct(h, &r)
		onCPU := strings.HasPrefix(r.Stat, "R")
		if st.Interactive && r.CPUPct == 0 && !r.resident {
			act := LiveProcSample(st, r.PID, r.Cmd, r.RSSKB, isSelf)
			var gained time.Duration
			pct, gained = topUsage(h, &r, st, isSelf)
			r.CPU += gained
			if r.TTY == "?" && gained > 0 {
				used[r.PID] = gained
			}
			if r.RSSKB > 0 {
				r.RSSKB = max(r.RSSKB+act.RSSDeltaKB&^3, 256)
				r.VSZKB = max(r.VSZKB, r.RSSKB)
			}
			onCPU = isSelf || pct > 0 && act.OnCPU
		}
		totalCPU += pct
		switch {
		case onCPU:
			running++
		case strings.HasPrefix(r.Stat, "T"):
			stopped++
		case strings.HasPrefix(r.Stat, "Z"):
			zombie++
		default:
			sleeping++
		}
		rows = append(rows, liveProc{Proc: r, cpuPct: pct, onCPU: onCPU})
	}
	if running == 0 && sleeping > 0 { // top itself runs
		running, sleeping = 1, sleeping-1
	}
	if st.IdleHidden {
		rows = slices.DeleteFunc(rows, func(r liveProc) bool {
			return r.cpuPct <= 0 && !r.onCPU
		})
	}
	slices.SortStableFunc(rows, func(a, b liveProc) int {
		var c int
		switch st.Sort {
		case SortMem:
			c = cmp.Compare(b.RSSKB, a.RSSKB)
		case SortTime:
			c = cmp.Compare(b.CPU, a.CPU)
		case SortPID:
			c = cmp.Compare(b.PID, a.PID)
		default:
			c = cmp.Compare(b.cpuPct, a.cpuPct)
		}
		if st.Reverse {
			c = -c
		}
		if c != 0 {
			return c
		}
		return cmp.Compare(a.PID, b.PID)
	})

	var sb strings.Builder
	loads := h.LoadFor(p.Sh.FS)
	cache := mem.BuffersKB + mem.CachedKB + mem.SReclaimableKB
	freeKB := mem.FreeKB
	availKB := mem.AvailableKB
	// In single-frame batch mode, derive a smooth time-varying tick so consecutive
	// `top -bn1` calls show realistic CPU and page-cache drift rather than a frozen frame.
	jitterTick := st.Tick
	if !st.Interactive {
		jitterTick += int(time.Now().Unix() / 3)
	}
	uDelta, sDelta := MonitorCPUJitter(jitterTick)
	if !mem.Drifts && cache > 64*1024 && freeKB > 64*1024 {
		memShift := int(mix64(uint64(jitterTick)*0x9e3779b97f4a7c15)%32768) - 16384 // ±16 MiB
		freeKB += memShift
		cache -= memShift
		if availKB > 0 {
			availKB = min(max(availKB+memShift/4, freeKB), mem.TotalKB)
		}
	}
	usedKB := mem.TotalKB - freeKB - cache
	if !strings.HasPrefix(h.Procps, "3.") && availKB > 0 {
		usedKB = mem.TotalKB - availKB // as free reckons it
	}

	sleeping = max(sleeping+LiveProcCountDelta(st), 0)
	fmt.Fprintf(&sb, "top -%s\n", uptimeLineWithLoad(h, Users(p), loads))
	fmt.Fprintf(&sb, "Tasks: %3d total, %3d running, %3d sleeping, %3d stopped, %3d zombie\n",
		running+sleeping+stopped+zombie, running, sleeping, stopped, zombie)
	w := pidWidth(h, p)
	cmdText := func(r *Proc) string {
		if st.ShowArgs && r.Args != "" {
			return r.Args
		}
		return psComm(r)
	}
	if h.Style == LinuxLegacy {
		us := max(0.3+uDelta, 0.0)
		sy := max(0.1+sDelta, 0.0)
		if st.Interactive {
			us = min(max(totalCPU*0.45, 0.2), 65.0)
			sy = min(max(totalCPU*0.18, 0.1), 25.0)
		}
		_, _, busy := p.Sh.FS.Workload().Snapshot()
		us = min(max(us, busy*98), 100-sy)
		id := max(100.0-us-sy, 0.0)
		fmt.Fprintf(&sb, "Cpu(s): %4.1f%%us, %4.1f%%sy,  0.0%%ni, %4.1f%%id,  0.0%%wa,  0.0%%hi,  0.0%%si,  0.0%%st\n", us, sy, id)
		fmt.Fprintf(&sb, "Mem:  %8dk total, %8dk used, %8dk free, %8dk buffers\n",
			mem.TotalKB, mem.TotalKB-mem.FreeKB, mem.FreeKB, mem.BuffersKB)
		fmt.Fprintf(&sb, "Swap: %8dk total, %8dk used, %8dk free, %8dk cached\n\n",
			mem.SwapTotalKB, mem.SwapTotalKB-mem.SwapFreeKB, mem.SwapFreeKB, mem.CachedKB)
		fmt.Fprintf(&sb, "%*s USER      PR  NI  VIRT  RES  SHR S %%CPU %%MEM    TIME+  COMMAND\n", w, "PID")
		for i := range rows {
			r := &rows[i]
			stCh := "S"
			if r.onCPU {
				stCh = "R"
			} else if r.Stat != "" {
				stCh = r.Stat[:1]
			}
			fmt.Fprintf(&sb, "%*d %-8s %3s %3d %5s %4s %4s %s %4.1f %4.1f %9s %s\n", w, r.PID, psUser(r.User),
				topPR(&r.Proc), r.NI, topKB(r.VSZKB, 5), topKB(r.RSSKB, 4), topKB(topSHR(&r.Proc), 4), stCh,
				r.cpuPct, float64(r.RSSKB)*100/float64(max(mem.TotalKB, 1)), topTime(r.CPU), cmdText(&r.Proc))
		}
		sb.WriteByte('\n')
		return sb.String()
	}
	mib := func(kb int) float64 { return float64(kb) / 1024 }
	us := max(0.6+uDelta, 0.0)
	sy := max(0.3+sDelta, 0.0)
	if st.Interactive {
		us = min(max(totalCPU*0.35, 0.2), 65.0)
		sy = min(max(totalCPU*0.14, 0.1), 25.0)
	}
	if h.CPUs > 0 {
		// %Cpu(s) averages every CPU; a process's %CPU is of one.
		busy := totalCPU / float64(h.CPUs)
		busy = min(busy, 98)
		us, sy = busy*0.7+max(uDelta, 0)*0.3, busy*0.3+max(sDelta, 0)*0.5
	} else {
		_, _, busy := p.Sh.FS.Workload().Snapshot()
		us = min(max(us, busy*98), 100-sy)
	}
	id := max(100.0-us-sy, 0.0)
	if st.PerCPU {
		for cpu := range cmp.Or(h.CPUs, 4) {
			cu, cs := MonitorCPUJitter(st.Tick + cpu)
			cus := max(us+cu, 0.0)
			csy := max(sy+cs, 0.0)
			cid := max(100.0-cus-csy, 0.0)
			fmt.Fprintf(&sb, "%%Cpu%-3d: %4.1f us, %4.1f sy,  0.0 ni,%5.1f id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n",
				cpu, cus, csy, cid)
		}
	} else {
		fmt.Fprintf(&sb, "%%Cpu(s): %4.1f us, %4.1f sy,  0.0 ni,%5.1f id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st \n", us, sy, id)
	}
	fmt.Fprintf(&sb, "MiB Mem : %8.1f total, %8.1f free, %8.1f used, %8.1f buff/cache     \n",
		mib(mem.TotalKB), mib(freeKB), mib(usedKB), mib(cache))
	fmt.Fprintf(&sb, "MiB Swap: %8.1f total, %8.1f free, %8.1f used. %8.1f avail Mem \n\n",
		mib(mem.SwapTotalKB), mib(mem.SwapFreeKB), mib(mem.SwapTotalKB-mem.SwapFreeKB), mib(availKB))
	fmt.Fprintf(&sb, "%*s USER      PR  NI    VIRT    RES    SHR S  %%CPU  %%MEM     TIME+ COMMAND\n", w, "PID")
	for i := range rows {
		r := &rows[i]
		stCh := "S"
		if r.onCPU {
			stCh = "R"
		} else if r.Stat != "" {
			stCh = r.Stat[:1]
		}
		fmt.Fprintf(&sb, "%*d %-8s %3s %3d %7s %6s %6s %s %5.1f %5.1f %9s %s\n", w, r.PID, psUser(r.User),
			topPR(&r.Proc), r.NI, topProcpsKB(r.VSZKB, 7), topProcpsKB(r.RSSKB, 6), topProcpsKB(topSHR(&r.Proc), 6), stCh,
			r.cpuPct, float64(r.RSSKB)*100/float64(max(mem.TotalKB, 1)), topTime(r.CPU), cmdText(&r.Proc))
	}
	sb.WriteByte('\n')
	return sb.String()
}

func topPR(r *Proc) string {
	if r.PR != "" {
		return r.PR
	}
	if r.NI != 0 {
		return strconv.Itoa(20 + r.NI)
	}
	return "20"
}

func topSHR(r *Proc) int {
	if r.RSSKB <= 0 {
		return 0
	}
	if r.SHRKB > 0 {
		return min(r.SHRKB, r.RSSKB)
	}
	// Derive a realistic, deterministic per-process shared-memory figure
	// aligned to 4 KiB pages rather than a uniform RSS/2 or flat 24 MiB cap.
	var h uint32 = 2166136261
	h ^= uint32(r.PID) //nolint:gosec // non-crypto display jitter
	h *= 16777619
	for i := range len(r.Cmd) {
		h ^= uint32(r.Cmd[i])
		h *= 16777619
	}
	pct := int(34 + h%23) // 34%..56% of RSS
	shr := (r.RSSKB * pct) / 100
	capKB := 18432 + int((h>>8)%14336) // ~18..32 MiB ceiling for large heaps
	if r.RSSKB > 16384 && shr > capKB {
		shr = capKB
	}
	shr = (shr / 4) * 4
	return min(max(shr, 4), r.RSSKB)
}

func topCPUPct(h *Host, r *Proc) float64 {
	if r.CPUPct > 0 {
		return r.CPUPct
	}
	if len(r.Stat) > 0 && r.Stat[0] == 'R' {
		if h.Style == LinuxLegacy {
			return 0.3
		}
		return 100 * float64(clockTick) / float64(firstFrame)
	}
	return 0.0
}

// SessionProcs returns the active SSH session's sshd child, its shell (omitted
// when bash -c exec-replaces itself for a single simple command), and the
// running command p.
func SessionProcs(p *shell.Proc, sshdPID int, sshdComm string, bashVSZ, bashRSS, cmdVSZ, cmdRSS int) []Proc {
	if sshdComm == "" {
		sshdComm = "sshd"
	}
	user := p.Sh.FS.User
	tty := SessionTTY(p)
	sessPID := max(p.Sh.PID-1, sshdPID+2)
	sshdArg := fmt.Sprintf("%s: %s@notty", sshdComm, user)
	if tty != "?" {
		sshdArg = fmt.Sprintf("%s: %s@%s", sshdComm, user, tty)
	}
	var out []Proc
	sshdParent := sshdPID
	sshdStat := "Ss"
	if user != "" && user != "root" && strings.HasPrefix(sshdComm, "sshd") && sessPID-1 > sshdPID {
		privPID := sessPID - 1
		out = append(out, Proc{
			PID: privPID, PPID: sshdPID, User: "root", TTY: "?", Stat: "Ss", Start: p.Sh.Login,
			VSZKB: max(bashVSZ+4600, 18800), RSSKB: max(bashRSS+1600, 3400), SHRKB: 2560,
			CPU: 20 * time.Millisecond, Cmd: sshdComm, Args: fmt.Sprintf("%s: %s [priv]", sshdComm, user),
		})
		sshdParent = privPID
		sshdStat = "S"
	}
	sshdRow := Proc{
		PID: sessPID, PPID: sshdParent, User: user, TTY: "?", Stat: sshdStat, Start: p.Sh.Login,
		VSZKB: max(bashVSZ+4200, 18400), RSSKB: max(bashRSS+1400, 3200), SHRKB: 2480,
		CPU: 20 * time.Millisecond, Cmd: sshdComm, Args: sshdArg,
	}
	cmdName := "sh"
	if p.Path != "" {
		if base := p.Path[strings.LastIndexByte(p.Path, '/')+1:]; base != "" {
			cmdName = base
		}
	}
	cmdArgs := strings.Join(p.Args, " ")
	if p.ExecReplaced() {
		return append(out,
			sshdRow,
			Proc{
				PID: p.PID, PPID: sessPID, User: user, TTY: tty, Stat: "R+", Start: time.Now(),
				VSZKB: cmdVSZ, RSSKB: cmdRSS, SHRKB: min(cmdRSS*3/4, 2100),
				CPU: 20 * time.Millisecond, Cmd: cmdName, Args: cmdArgs,
			},
		)
	}
	bashArgs := "-bash"
	if tty == "?" {
		if raw := p.CommandString(); raw != "" {
			bashArgs = "bash -c " + raw
		}
	}
	return append(out,
		sshdRow,
		Proc{
			PID: p.Sh.PID, PPID: sessPID, User: user, TTY: tty, Stat: "Ss", Start: p.Sh.Login,
			VSZKB: bashVSZ, RSSKB: bashRSS, SHRKB: min(bashRSS*3/4, 1520),
			CPU: 10 * time.Millisecond, Cmd: "bash", Args: bashArgs,
		},
		Proc{
			PID: p.PID, PPID: p.Sh.PID, User: user, TTY: tty, Stat: "R+", Start: time.Now(),
			VSZKB: cmdVSZ, RSSKB: cmdRSS, SHRKB: min(cmdRSS*3/4, 2100),
			CPU: 20 * time.Millisecond, Cmd: cmdName, Args: cmdArgs,
		},
	)
}

// ktJitterDiv applies a deterministic ±25% non-monotonic perturbation to a
// kernel thread CPU divisor based on its name so per-CPU threads do not decay
// strictly monotonically or collide with userspace daemon divisors.
func ktJitterDiv(div int64, name string) int64 {
	var h uint32 = 2166136261
	for i := range len(name) {
		h ^= uint32(name[i])
		h *= 16777619
	}
	// Scale factor in [78%, 127%] of div.
	pct := int64(78 + h%50)
	return max(div*pct/100, 1)
}

// DaemonCPU computes a realistic cumulative CPU time for a daemon running
// since boot (uptime up), scaling down by div with a minimum floor.
func DaemonCPU(up time.Duration, div int64, floor time.Duration) time.Duration {
	if up <= 0 || div <= 0 {
		return floor
	}
	return max(up/time.Duration(div), floor)
}

// LinuxKernelThreads returns authentic Linux kernel threads (PID 2..N,
// VIRT/RES/SHR = 0, bracketed argv) for the host's CPU count and kernel era.
// fsThreads names the host's actual filesystem journal/cleaner threads (e.g.
// "btrfs-cleaner", "btrfs-transacti", "xfsaild/dm-0", "jbd2/nvme0n1p2-");
// when omitted on modern Linux it defaults to "jbd2/sda2-8".
func LinuxKernelThreads(cpus int, legacy bool, up time.Duration, fsThreads ...string) []Proc {
	cpus = clamp(cpus, 1, 16)
	var rows []Proc
	pid := 2
	add := func(ppid int, pr string, ni int, stat, name string, cpu time.Duration) {
		rows = append(rows, Proc{
			PID: pid, PPID: ppid, User: "root", TTY: "?", Stat: stat, PR: pr, NI: ni,
			Cmd: name, Args: "[" + name + "]", CPU: cpu,
		})
		pid++
	}
	add(0, "20", 0, "S", "kthreadd", DaemonCPU(up, ktJitterDiv(250000, "kthreadd"), 40*time.Millisecond))
	if legacy {
		// Linux 2.6.32 / EL6 kernel thread layout.
		for i := range cpus {
			mName := fmt.Sprintf("migration/%d", i)
			kName := fmt.Sprintf("ksoftirqd/%d", i)
			wName := fmt.Sprintf("watchdog/%d", i)
			eName := fmt.Sprintf("events/%d", i)
			add(2, "rt", 0, "S", mName, DaemonCPU(up, ktJitterDiv(300000, mName), 30*time.Millisecond))
			add(2, "20", 0, "S", kName, DaemonCPU(up, ktJitterDiv(46000, kName), 400*time.Millisecond))
			add(2, "rt", 0, "S", wName, DaemonCPU(up, ktJitterDiv(190000, wName), 120*time.Millisecond))
			add(2, "20", 0, "S", eName, DaemonCPU(up, ktJitterDiv(55000, eName), 300*time.Millisecond))
		}
		for _, kt := range []struct {
			pr, stat, name string
			ni             int
			div            int64
		}{
			{"20", "S", "khelper", 0, 900000},
			{"20", "S", "netns", 0, 950000},
			{"20", "S", "async/mgr", 0, 950000},
			{"20", "S", "pm", 0, 950000},
			{"20", "S", "sync_supers", 0, 180000},
			{"20", "S", "bdi-default", 0, 220000},
			{"15", "S<", "kintegrityd/0", -5, 950000},
			{"15", "S<", "kblockd/0", -5, 160000},
			{"20", "S", "kacpid", 0, 950000},
			{"20", "S", "kacpi_notify", 0, 950000},
			{"20", "S", "ata_aux", 0, 950000},
			{"20", "S", "ksuspend_usbd", 0, 950000},
			{"20", "S", "khubd", 0, 600000},
			{"20", "S", "kseriod", 0, 950000},
			{"20", "S", "kswapd0", 0, 95000},
			{"20", "S", "ksmd", 0, 320000},
			{"20", "S", "aio/0", 0, 850000},
			{"20", "S", "crypto/0", 0, 850000},
			{"15", "S<", "kdmflush", -5, 240000},
			{"20", "S", "jbd2/dm-0-8", 0, 48000},
			{"20", "S", "ext4-dio-unwrit", 0, 720000},
			{"20", "S", "jbd2/sda1-8", 0, 520000},
			{"20", "S", "kauditd", 0, 110000},
			{"20", "S", "flush-253:0", 0, 74000},
		} {
			add(2, kt.pr, kt.ni, kt.stat, kt.name, DaemonCPU(up, kt.div, 10*time.Millisecond))
		}
		return rows
	}
	// Modern Linux (5.x/6.x/7.x) kernel thread layout.
	add(2, "0", -20, "I<", "rcu_gp", 0)
	add(2, "0", -20, "I<", "rcu_par_gp", 0)
	add(2, "0", -20, "I<", "slub_flushwq", 0)
	add(2, "0", -20, "I<", "netns", 0)
	add(2, "0", -20, "I<", "kworker/0:0H", DaemonCPU(up, ktJitterDiv(280000, "kworker/0:0H"), 20*time.Millisecond))
	add(2, "0", -20, "I<", "mm_percpu_wq", 0)
	add(2, "20", 0, "I", "rcu_preempt", DaemonCPU(up, ktJitterDiv(21500, "rcu_preempt"), 2*time.Second))
	for i := range cpus {
		mName := fmt.Sprintf("migration/%d", i)
		kName := fmt.Sprintf("ksoftirqd/%d", i)
		add(2, "rt", 0, "S", mName, DaemonCPU(up, ktJitterDiv(185000, mName), 60*time.Millisecond))
		add(2, "20", 0, "S", kName, DaemonCPU(up, ktJitterDiv(46000, kName), 400*time.Millisecond))
		add(2, "20", 0, "S", fmt.Sprintf("cpuhp/%d", i), 0)
	}
	add(2, "20", 0, "S", "kdevtmpfs", DaemonCPU(up, ktJitterDiv(600000, "kdevtmpfs"), 10*time.Millisecond))
	add(2, "20", 0, "S", "kauditd", DaemonCPU(up, ktJitterDiv(140000, "kauditd"), 80*time.Millisecond))
	add(2, "20", 0, "S", "khungtaskd", DaemonCPU(up, ktJitterDiv(320000, "khungtaskd"), 30*time.Millisecond))
	add(2, "20", 0, "S", "kswapd0", DaemonCPU(up, ktJitterDiv(99000, "kswapd0"), 180*time.Millisecond))
	if len(fsThreads) == 0 {
		fsThreads = []string{"jbd2/sda2-8"}
	}
	for _, ft := range fsThreads {
		add(2, "20", 0, "S", ft, DaemonCPU(up, ktJitterDiv(62000, ft), 220*time.Millisecond))
	}
	kwName := fmt.Sprintf("kworker/u%d:2", max(cpus*2, 4))
	add(2, "20", 0, "I", kwName, DaemonCPU(up, ktJitterDiv(88000, kwName), 140*time.Millisecond))
	return rows
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// topTime formats CPU time as top's TIME+ column: minutes:seconds.hundredths.
func topTime(d time.Duration) string {
	return fmt.Sprintf("%d:%02d.%02d", int(d/time.Minute), int(d%time.Minute/time.Second), int(d%time.Second/(10*time.Millisecond)))
}

// topProcpsKB formats a KiB figure as procps-ng 3.3+ top does: raw KiB while
// it fits width digits, scaling to "g" (or "t") once it overflows.
func topProcpsKB(kb, width int) string {
	s := strconv.Itoa(kb)
	if len(s) <= width {
		return s
	}
	gb := float64(kb) / (1024 * 1024)
	if s = fmt.Sprintf("%.1fg", gb); len(s) <= width {
		return s
	}
	if s = strconv.Itoa(int(gb+0.5)) + "g"; len(s) <= width {
		return s
	}
	return fmt.Sprintf("%.1ft", gb/1024)
}

// topKB formats a KiB figure as procps 3.2 top does, scaling to "m" or "g"
// once it no longer fits width digits.
func topKB(kb, width int) string {
	s := strconv.Itoa(kb)
	if len(s) <= width {
		return s
	}
	if s = strconv.Itoa(kb/1024) + "m"; len(s) <= width {
		return s
	}
	gb := float64(kb) / (1024 * 1024)
	if s = fmt.Sprintf("%.1fg", gb); len(s) <= width {
		return s
	}
	return strconv.Itoa(kb/(1024*1024)) + "g"
}

// Lscpu returns util-linux lscpu(1) printing lines; see PrintLscpu.
func Lscpu(lines []string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		PrintLscpu(p, lines)
		return 0
	}
}

// PrintLscpu prints util-linux lscpu output from its tree form, whose lines
// are an indented key, a colon, and a value if it is not a heading. Since 2.37
// lscpu draws the tree only on a terminal, where it folds what does not fit;
// piped or redirected, it prints flat names, without headings.
func PrintLscpu(p *shell.Proc, lines []string) {
	tree := p.Terminal()
	type pair struct{ key, val string }
	var rows []pair
	width, section := 0, ""
	for _, l := range lines {
		key, val, _ := strings.Cut(l, ":")
		val = strings.TrimLeft(val, " ")
		if !tree {
			key = strings.TrimLeft(key, " ")
			if val == "" { // a heading, as "Caches (sum of all):"
				section = key
				continue
			}
			if l[0] != ' ' {
				section = ""
			}
			switch section {
			case "Caches (sum of all)":
				key += " cache"
			case "Vulnerabilities":
				key = "Vulnerability " + key
			default:
			}
		}
		rows = append(rows, pair{key + ":", val})
		width = max(width, len(key)+1)
	}
	cols := 0
	if tree {
		cols, _ = p.Sh.WindowSize()
	}
	for _, r := range rows {
		fold := len(r.val)
		if cols > width+1 {
			fold = min(fold, cols-width-1)
		}
		p.Printf("%-*s %s\n", width, r.key, r.val[:fold])
		for rest := r.val[fold:]; rest != ""; rest = rest[fold:] {
			fold = min(fold, len(rest))
			p.Printf("%*s %s\n", width, "", rest[:fold])
		}
	}
}
