package workstation

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// macStats are the per-process counters top reads from proc_pid_rusage and
// task_info; between samples only top and the kernel accumulate more.
type macStats struct {
	faults, cow, msgsent, msgrecv, sysbsd, sysmach, csw, pageins, idlew int
}

func (s macStats) add(d macStats, n int) macStats {
	return macStats{
		s.faults + n*d.faults, s.cow + n*d.cow, s.msgsent + n*d.msgsent, s.msgrecv + n*d.msgrecv,
		s.sysbsd + n*d.sysbsd, s.sysmach + n*d.sysmach, s.csw + n*d.csw, s.pageins + n*d.pageins, s.idlew + n*d.idlew,
	}
}

// macProc is one row of macOS top: what libtop samples for a process.
type macProc struct {
	comm, user, state  string
	pid, ppid, pgrp    int
	uid                int
	th, thRun, wq      int
	ports              int
	mem, purg, cmprs   int64 // bytes
	memGrowth          int64 // bytes gained each later sample
	asserts, boosts    int
	cpu                float64 // %CPU after the first sample
	time, timeGrowth   time.Duration
	stats, statsGrowth macStats
	donating           bool
	sample             int // which sample this row belongs to; later ones carry +/- marks
}

// macProfile holds measured-looking figures for the Monterey daemons the
// profile lists, keyed by p_comm.
var macProfile = map[string]macProc{
	"launchd": {
		th: 3, wq: 2, ports: 2851, mem: 18 << 20, cmprs: 3104 << 10, time: 18*time.Minute + 42710*time.Millisecond,
		stats: macStats{203519, 58, 9874521, 6103388, 21877456, 19301562, 5391877, 1206, 88},
	},
	"syslogd": {
		th: 4, wq: 3, ports: 41, mem: 1484 << 10, cmprs: 1012 << 10, donating: true, boosts: 1, time: 41830 * time.Millisecond,
		stats: macStats{11873, 61, 118306, 59152, 902114, 148807, 241336, 31, 2},
	},
	"opendirectoryd": {
		th: 6, wq: 5, ports: 703, mem: 8512 << 10, cmprs: 3744 << 10, donating: true, boosts: 1, time: 2*time.Minute + 6140*time.Millisecond,
		stats: macStats{61208, 97, 1688213, 1102947, 2716630, 3290018, 784125, 140, 12},
	},
	"mDNSResponder": {
		th: 3, wq: 2, ports: 104, mem: 4416 << 10, cmprs: 1688 << 10, donating: true, boosts: 1, time: 3*time.Minute + 51270*time.Millisecond,
		stats: macStats{30448, 86, 701332, 356201, 6127403, 1460227, 2911634, 47, 418},
	},
	"sshd-keygen-wrap": {
		th: 1, ports: 13, mem: 912 << 10, cmprs: 344 << 10, time: 20 * time.Millisecond,
		stats: macStats{1121, 52, 31, 14, 403, 112, 19, 4, 0},
	},
	"Finder": {
		th: 6, wq: 2, ports: 512, mem: 67 << 20, cmprs: 21 << 20, donating: true, boosts: 1, time: 1*time.Minute + 17360*time.Millisecond,
		stats: macStats{148223, 3105, 224718, 119936, 1288471, 590144, 340218, 2201, 63},
	},
}

// macStatCol is one statistic top can display. min is the curses minimum
// width for a column whose widest cell is w.
type macStatCol struct {
	cell   func(r *macProc) string
	order  func(a, b *macProc) int
	min    func(w int) int
	header string
	keys   []string // -stats and -o names, the first canonical
}

func col(header string, keys []string, cell func(*macProc) string, order func(a, b *macProc) int, minw func(int) int) macStatCol {
	return macStatCol{cell: cell, order: order, min: minw, header: header, keys: keys}
}

// macStatCols lists the statistics in top-135's default display order.
var macStatCols = []macStatCol{
	col("PID", []string{"pid"}, func(r *macProc) string { return strconv.Itoa(r.pid) + " " }, byInt(func(r *macProc) int { return r.pid }), nil),
	col("COMMAND", []string{"command"}, func(r *macProc) string { return r.comm }, func(a, b *macProc) int { return strings.Compare(a.comm, b.comm) },
		func(int) int { return 12 }),
	col("%CPU", []string{"cpu"}, func(r *macProc) string { return macPercent(r.cpuNow()) },
		func(a, b *macProc) int { return cmp.Compare(a.cpuNow(), b.cpuNow()) }, nil),
	col("TIME", []string{"time"}, func(r *macProc) string { return macTime(r.timeNow()) },
		func(a, b *macProc) int { return cmp.Compare(a.timeNow(), b.timeNow()) }, nil),
	col("#TH", []string{"threads", "th"}, func(r *macProc) string {
		if r.thRun > 0 {
			return fmt.Sprintf("%d/%d", r.th, r.thRun)
		}
		return strconv.Itoa(r.th)
	}, byInt(func(r *macProc) int { return r.th }), nil),
	col("#WQ", []string{"wq", "#wq", "workqueue"}, func(r *macProc) string { return strconv.Itoa(r.wq) },
		byInt(func(r *macProc) int { return r.wq }), nil),
	col("#PORTS", []string{"ports", "prt"}, func(r *macProc) string { return strconv.Itoa(r.ports) },
		byInt(func(r *macProc) int { return r.ports }), nil),
	col("MEM", []string{"mem", "rsize", "psize"}, func(r *macProc) string { return r.memCell(r.mem, r.memGrowth) },
		func(a, b *macProc) int { return cmp.Compare(a.memNow(), b.memNow()) }, nil),
	col("PURG", []string{"purg"}, func(r *macProc) string { return r.memCell(r.purg, 0) }, byInt64(func(r *macProc) int64 { return r.purg }), nil),
	col("CMPRS", []string{"compress", "cmprs", "compressed"}, func(r *macProc) string { return r.memCell(r.cmprs, 0) },
		byInt64(func(r *macProc) int64 { return r.cmprs }), nil),
	col("PGRP", []string{"pgrp"}, func(r *macProc) string { return strconv.Itoa(r.pgrp) }, byInt(func(r *macProc) int { return r.pgrp }), nil),
	col("PPID", []string{"ppid"}, func(r *macProc) string { return strconv.Itoa(r.ppid) }, byInt(func(r *macProc) int { return r.ppid }), nil),
	col("STATE", []string{"state", "pstate"}, func(r *macProc) string { return r.state },
		func(a, b *macProc) int { return strings.Compare(a.state, b.state) }, nil),
	col("BOOSTS", []string{"boosts"}, func(r *macProc) string {
		mark := ' '
		if r.donating {
			mark = '*'
		}
		return fmt.Sprintf("%c%d[%d]", mark, r.asserts, r.boosts)
	}, byInt(func(r *macProc) int { return r.boosts }), func(w int) int { return max(w, 4) + 4 }),
	col("%CPU_ME", []string{"cpu_me"}, func(*macProc) string { return fmt.Sprintf("%7.5f", 0.0) }, byInt(func(*macProc) int { return 0 }),
		func(int) int { return 7 }),
	col("%CPU_OTHRS", []string{"cpu_others"}, func(*macProc) string { return fmt.Sprintf("%7.5f", 0.0) }, byInt(func(*macProc) int { return 0 }),
		func(int) int { return 10 }),
	col("UID", []string{"uid"}, func(r *macProc) string { return strconv.Itoa(r.uid) }, byInt(func(r *macProc) int { return r.uid }), nil),
	macCounter("FAULTS", []string{"faults", "fault"}, func(s macStats) int { return s.faults }),
	macCounter("COW", []string{"cow", "cow_faults"}, func(s macStats) int { return s.cow }),
	macCounter("MSGSENT", []string{"msgsent"}, func(s macStats) int { return s.msgsent }),
	macCounter("MSGRECV", []string{"msgrecv"}, func(s macStats) int { return s.msgrecv }),
	macCounter("SYSBSD", []string{"sysbsd"}, func(s macStats) int { return s.sysbsd }),
	macCounter("SYSMACH", []string{"sysmach"}, func(s macStats) int { return s.sysmach }),
	macCounter("CSW", []string{"csw"}, func(s macStats) int { return s.csw }),
	macCounter("PAGEINS", []string{"pageins"}, func(s macStats) int { return s.pageins }),
	macCounter("IDLEW", []string{"idlew"}, func(s macStats) int { return s.idlew }),
	col("POWER", []string{"power"}, func(r *macProc) string { return macPercent(r.cpuNow()) },
		func(a, b *macProc) int { return cmp.Compare(a.cpuNow(), b.cpuNow()) }, nil),
	col("INSTRS", []string{"instrs"}, func(*macProc) string { return "0" }, byInt(func(*macProc) int { return 0 }), nil),
	col("CYCLES", []string{"cycles"}, func(*macProc) string { return "0" }, byInt(func(*macProc) int { return 0 }), nil),
	col("USER", []string{"user", "username"}, func(r *macProc) string { return r.user },
		func(a, b *macProc) int { return strings.Compare(a.user, b.user) }, nil),
	// Memory map reporting is off unless -r is given, so these read N/A.
	macNA("#MREGS", "mregion", "mreg", "mregs", "reg"),
	macNA("RPRVT", "rprvt"),
	macNA("VPRVT", "vprvt"),
	macNA("VSIZE", "vsize"),
	macNA("KPRVT", "kprvt"),
	macNA("KSHRD", "kshrd"),
}

func byInt(f func(*macProc) int) func(a, b *macProc) int {
	return func(a, b *macProc) int { return cmp.Compare(f(a), f(b)) }
}

func byInt64(f func(*macProc) int64) func(a, b *macProc) int {
	return func(a, b *macProc) int { return cmp.Compare(f(a), f(b)) }
}

func macCounter(header string, keys []string, f func(macStats) int) macStatCol {
	return col(header, keys, func(r *macProc) string {
		v := strconv.Itoa(f(r.statsNow()))
		if r.sample > 0 && f(r.statsGrowth) > 0 {
			v += "+"
		}
		return v
	}, func(a, b *macProc) int { return cmp.Compare(f(a.statsNow()), f(b.statsNow())) }, nil)
}

func macNA(header string, keys ...string) macStatCol {
	return col(header, keys, func(*macProc) string { return "N/A" }, byInt(func(*macProc) int { return 0 }), nil)
}

func (r *macProc) cpuNow() float64 {
	if r.sample == 0 {
		return 0 // the first sample has no interval to measure
	}
	return r.cpu
}

func (r *macProc) timeNow() time.Duration { return r.time + time.Duration(r.sample)*r.timeGrowth }
func (r *macProc) memNow() int64          { return r.mem + int64(r.sample)*r.memGrowth }
func (r *macProc) statsNow() macStats     { return r.stats.add(r.statsGrowth, r.sample) }

func (r *macProc) memCell(v, growth int64) string {
	s := macHumanize(v + int64(r.sample)*growth)
	if r.sample > 0 && growth > 0 {
		s += "+"
	}
	return s
}

// macPercent prints whole and tenths the way cpu.c's "%d.%1d" does.
func macPercent(v float64) string {
	tenths := int(v * 10)
	return fmt.Sprintf("%d.%d", tenths/10, tenths%10)
}

// macTime is timestat.c: MM:SS.hh below 100 minutes, then HH:MM:SS, then hours.
func macTime(d time.Duration) string {
	sec := int(d / time.Second)
	switch minutes, hours := sec/60, sec/3600; {
	case minutes < 100:
		return fmt.Sprintf("%02d:%02d.%02d", minutes, sec%60, int(d%time.Second/(10*time.Millisecond)))
	case hours < 100:
		return fmt.Sprintf("%02d:%02d:%02d", hours, minutes%60, sec%60)
	default:
		return fmt.Sprintf("%d hrs", hours)
	}
}

// macHumanize is humanize_number(3) as top calls it: at most four digits and
// a binary unit, no space, rounded.
func macHumanize(b int64) string {
	v, unit := float64(b), 0
	for math.Round(v) >= 10000 && unit < 6 {
		v /= 1024
		unit++
	}
	return fmt.Sprintf("%d%c", int64(math.Round(v)), "BKMGTPE"[unit])
}

// macCPUPercent prints a CPU share the way globalstats.c does: hundredths
// without zero padding, so 4.05% reads "4.5%".
func macCPUPercent(hundredths int) string {
	return fmt.Sprintf("%d.%d%%", hundredths/100, hundredths%100)
}

// macTopUsage is top-135's usage, which predates -W.
func macTopUsage(argv0 string) string {
	return argv0 + " usage: " + argv0 + `
		[-a | -d | -e | -c <mode>]
		[-F | -f]
		[-h]
		[-i <interval>]
		[-l <samples>]
		[-ncols <columns>]
		[-o <key>] [-O <secondaryKey>]
			keys: pid (default), command, cpu, cpu_me, cpu_others, csw,
				time, threads, ports, mregion, mem, rprvt, purg, vsize, vprvt,
				kprvt, kshrd, pgrp, ppid, state, uid, wq, faults, cow, user,
				msgsent, msgrecv, sysbsd, sysmach, pageins, boosts, instrs, cycles
		[-R | -r]
		[-S]
		[-s <delay>]
		[-n <nprocs>]
		[-stats <key(s)>]
		[-pid <processid>]
		[-user <username>]
		[-U <username>]
		[-u]

`
}

// macStatIndex finds a statistic by any of its names, ignoring case.
func macStatIndex(name string) int {
	return slices.IndexFunc(macStatCols, func(c macStatCol) bool {
		return slices.ContainsFunc(c.keys, func(k string) bool { return strings.EqualFold(k, name) })
	})
}

// macSortKey parses a -o or -O key: a statistic name, optionally prefixed
// with + for ascending or - for descending.
func macSortKey(key string, ascending bool) (idx int, asc, ok bool) {
	switch {
	case strings.HasPrefix(key, "+"):
		key, ascending = key[1:], true
	case strings.HasPrefix(key, "-"):
		key, ascending = key[1:], false
	default:
	}
	idx = macStatIndex(key)
	return idx, ascending, idx >= 0
}

// macInteger reports whether s is what options.c's string_is_integer accepts,
// and atoi's value.
func macInteger(s string) (int, bool) {
	t := strings.TrimLeft(s, " \t\n\v\f\r")
	digits := strings.TrimLeft(t, "+-")
	if len(t)-len(digits) > 1 || digits == "" || strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(t)
	if err != nil {
		return math.MaxInt32, true
	}
	return n, true
}

// macTopOpts are the preferences top-135's options.c sets.
type macTopOpts struct {
	user                 string
	pids                 []int
	stats                []int
	samples, nprocs      int
	ncols, sleep         int
	sortBy, secondary    int
	sortAsc, secondAsc   bool
	haveUser, haveNcols  bool
	usageToStdout, valid bool
}

// parseMacTop mirrors top_options_parse: options are matched whole, in
// table order, and a one-letter option that takes a value may carry it
// attached (-n5). It prints errors and usage itself.
func (e *Env) parseMacTop(p *shell.Proc) macTopOpts {
	opts := macTopOpts{samples: -1, nprocs: -1, sleep: 1, sortBy: macStatIndex("cpu"), secondary: macStatIndex("pid")}
	valued := []string{"-stats", "-ncols", "-pid", "-user", "-c", "-o", "-O", "-s", "-i", "-l", "-n", "-U"}
	flags := []string{"-F", "-f", "-h", "-u", "-S", "-R", "-r", "-a", "-d", "-e"}
	args := p.Args[1:]
	for i := 0; i < len(args); i++ {
		arg, opt, val, missing := args[i], "", "", false
		for _, v := range valued {
			if arg == v {
				opt, missing = v, i+1 >= len(args)
				if !missing {
					val = args[i+1]
					i++
				}
				break
			}
			if len(v) == 2 && len(arg) > 2 && arg[:2] == v {
				opt, val = v, arg[2:]
				break
			}
		}
		if missing || opt == "" && !slices.Contains(flags, arg) {
			p.Errorf("invalid option or syntax: %s\n%s", arg, strings.TrimSuffix(macTopUsage(p.Args[0]), "\n"))
			return opts
		}
		if opt == "" {
			opt = arg
		}
		if opt == "-h" {
			opts.usageToStdout = true
			return opts
		}
		if msg := e.setMacTopOpt(&opts, opt, val); msg != "" {
			p.Errorf("%s\n%s", msg, strings.TrimSuffix(macTopUsage(p.Args[0]), "\n"))
			return opts
		}
	}
	opts.valid = true
	return opts
}

// setMacTopOpt applies one option as top_options_parse's switch does, and
// returns its complaint about a bad value.
func (e *Env) setMacTopOpt(opts *macTopOpts, opt, val string) string {
	num, isInt := macInteger(val)
	switch opt {
	case "-c":
		if !slices.Contains([]string{"a", "d", "e", "n"}, val) {
			return "invalid argument for -c: " + val
		}
	case "-i":
		if !isInt {
			return "invalid interval number (not an integer): " + val
		}
		if num < 1 {
			return "invalid argument for -i: " + val
		}
	case "-l":
		if !isInt {
			return "invalid number of samples (not an integer): " + val
		}
		if num < 0 {
			return "invalid number of samples: " + strconv.Itoa(num)
		}
		opts.samples = num
	case "-ncols":
		if !isInt {
			return "invalid argument for -ncols (not an integer): " + val
		}
		if num < 1 {
			return "-ncols requires an argument > 0"
		}
		opts.ncols, opts.haveNcols = num, true
	case "-n":
		if !isInt {
			return "invalid argument for -n (not an integer): " + val
		}
		if num < 0 {
			return "-n argument may not be negative: " + val
		}
		opts.nprocs = num
	case "-o":
		idx, asc, ok := macSortKey(val, opts.sortAsc)
		if !ok {
			return "invalid argument -o: " + val
		}
		opts.sortBy, opts.sortAsc = idx, asc
	case "-O":
		idx, asc, ok := macSortKey(val, opts.secondAsc)
		if !ok {
			return "invalid argument -O: " + val
		}
		opts.secondary, opts.secondAsc = idx, asc
	case "-s":
		if !isInt {
			return "invalid argument for sleep interval (not an integer): " + val
		}
		if num < 0 {
			return "invalid argument for -s: " + val
		}
		opts.sleep = num
	case "-stats":
		opts.stats = opts.stats[:0]
		for name := range strings.SplitSeq(strings.Join(strings.Fields(val), ""), ",") {
			idx := macStatIndex(name)
			if idx < 0 {
				return "invalid stat: " + name + "\ninvalid argument for -stats: " + val
			}
			opts.stats = append(opts.stats, idx)
		}
	case "-pid":
		if !isInt {
			return "invalid -pid argument (not an integer): " + val
		}
		if num < 0 {
			return "pid arguments can not be < 0: " + val
		}
		opts.pids = append(opts.pids, num)
	case "-user", "-U":
		if !slices.ContainsFunc(e.Users, func(u env.User) bool { return u.Name == val }) {
			return "invalid user: " + val
		}
		opts.user, opts.haveUser = val, true
	case "-u":
		opts.sortBy, opts.secondary = macStatIndex("cpu"), macStatIndex("time")
	default: // -F, -f, -S, -R, -r, -a, -d, -e change nothing shown here
	}
	return ""
}

// macTop is macOS Monterey's /usr/bin/top (Apple top-135). Without a tty, or
// with -l, it logs samples: global statistics, a blank line, and columns
// as wide as their widest cell. On a tty it draws one curses screen, with
// columns at their minimum widths and those that do not fit dropped.
// Sources: top-135 log.c, logging.c, globalstats.c, layout.c, options.c,
// and the per-statistic files; logging output checked against macOS 27.
func (e *Env) macTop(ctx context.Context, p *shell.Proc) int {
	opts := e.parseMacTop(p)
	if opts.usageToStdout {
		p.Printf("%s", macTopUsage(p.Args[0]))
		return 0
	}
	if !opts.valid {
		return 1
	}
	logging := opts.samples > -1 || !p.Terminal()
	cols := opts.stats
	if cols == nil {
		cols = make([]int, len(macStatCols))
		for i := range cols {
			cols[i] = i
		}
	}
	if opts.haveNcols && opts.ncols < len(cols) {
		cols = cols[:opts.ncols]
	}
	procs := e.macProcs(p)
	if logging {
		samples := opts.samples
		if samples <= 0 {
			samples = 3 // -l 0 logs until killed; stop after a few samples
		}
		for sample := range samples {
			for i := range procs {
				procs[i].sample = sample
			}
			rows := e.macTopRows(procs, opts)
			globals := e.macGlobals(p, procs, sample, sample*opts.sleep, true)
			for _, g := range globals {
				p.Printf("%s\n", g)
			}
			p.Printf("\n%s\n", macLogTable(rows, cols))
		}
		return 0
	}
	sleepSec := max(opts.sleep, 1)
	return unixcmd.RunMonitor(ctx, p, unixcmd.MonitorConfig{
		Interval:        time.Duration(sleepSec) * time.Second,
		AltScreen:       true,
		HighlightHeader: true,
		HeaderMarker:    "PID",
		SupportKeys:     true,
		Render: func(st unixcmd.MonitorState) string {
			sample := st.Tick
			for i := range procs {
				procs[i].sample = sample
			}
			rows := e.macTopRows(procs, opts)
			globals := e.macGlobals(p, procs, sample, sample*sleepSec, false)
			screen := macScreenGlobals(globals, st.Cols)
			table := macScreenTable(rows, cols, st.Cols, max(st.Rows-len(screen)-1, 4))
			return strings.Join(screen, "\n") + "\n\n" + table + "\n"
		},
	})
}

// macTopRows sorts and filters the sample the way top_insert does.
func (e *Env) macTopRows(procs []macProc, opts macTopOpts) []*macProc {
	if opts.nprocs == 0 {
		return nil
	}
	rows := make([]*macProc, 0, len(procs))
	for i := range procs {
		rows = append(rows, &procs[i])
	}
	primary, secondary := macStatCols[opts.sortBy].order, macStatCols[opts.secondary].order
	slices.SortStableFunc(rows, func(a, b *macProc) int {
		c := primary(a, b)
		if !opts.sortAsc {
			c = -c
		}
		if c != 0 {
			return c
		}
		c = secondary(a, b)
		if !opts.secondAsc {
			c = -c
		}
		return c
	})
	uid := -1
	if opts.haveUser {
		uid = e.userID(opts.user)
	}
	var shown []*macProc
	for _, r := range rows {
		if uid >= 0 && r.uid != uid || len(opts.pids) > 0 && !slices.Contains(opts.pids, r.pid) {
			continue
		}
		shown = append(shown, r)
		if opts.nprocs > 0 && len(shown) == opts.nprocs {
			break
		}
	}
	return shown
}

// macLogTable is log.c: each column padded to its widest cell or header,
// one space apart, the last padded too. With no rows the header is blank.
func macLogTable(rows []*macProc, cols []int) string {
	if len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	cells := make([][]string, len(cols))
	widths := make([]int, len(cols))
	for i, c := range cols {
		widths[i] = len(macStatCols[c].header)
		for _, r := range rows {
			s := macStatCols[c].cell(r)
			cells[i] = append(cells[i], s)
			widths[i] = max(widths[i], len(s))
		}
	}
	line := func(cell func(i int) string) {
		for i := range cols {
			if i > 0 {
				b.WriteByte(' ')
			}
			fmt.Fprintf(&b, "%-*s", widths[i], cell(i))
		}
	}
	line(func(i int) string { return macStatCols[cols[i]].header })
	for y := range rows {
		b.WriteByte('\n')
		line(func(i int) string { return cells[i][y] })
	}
	return b.String()
}

// macScreenTable is layout.c's fit on a curses screen: each column takes
// its minimum width, one column of padding apart, and columns are dropped
// from the end until the rest fit. Cells and headers are cut to the width.
func macScreenTable(rows []*macProc, cols []int, width, height int) string {
	var widths []int
	used := 0
	for i, c := range cols {
		w := 0
		for _, r := range rows {
			w = max(w, len(macStatCols[c].cell(r)))
		}
		minw := max(w, 4)
		if f := macStatCols[c].min; f != nil {
			minw = f(w)
		}
		pad := min(i, 1)
		if used+pad+minw > width {
			break
		}
		used += pad + minw
		widths = append(widths, minw)
	}
	var b strings.Builder
	line := func(cell func(c int) string) {
		var l strings.Builder
		for i, w := range widths {
			if i > 0 {
				l.WriteByte(' ')
			}
			s := cell(cols[i])
			fmt.Fprintf(&l, "%-*s", w, s[:min(len(s), w)])
		}
		b.WriteString(strings.TrimRight(l.String(), " "))
	}
	line(func(c int) string { return macStatCols[c].header })
	for y, r := range rows {
		if y+1 >= height {
			break
		}
		b.WriteByte('\n')
		line(func(c int) string { return macStatCols[c].cell(r) })
	}
	return b.String()
}

// macScreenGlobals places the global statistics as globalstats.c's
// setup_globalstats_geometry does: Processes at the top left, the time at
// the top right, then the rest packed left to right, wrapping when one
// does not fit. globals[1] is the time.
func macScreenGlobals(globals []string, width int) []string {
	first := globals[0]
	if len(first)+len(globals[1]) <= width {
		first += strings.Repeat(" ", width-len(first)-len(globals[1])) + globals[1]
	} else {
		first += "\n" + globals[1]
	}
	lines := strings.Split(first, "\n")
	cur := ""
	for _, g := range globals[2:] {
		if cur != "" && len(cur)+len(g) > width {
			lines = append(lines, strings.TrimRight(cur, " "))
			cur = ""
		}
		cur += g
	}
	return append(lines, strings.TrimRight(cur, " "))
}

// macGlobals returns the global statistic lines in display order, with the
// time second. Sample n comes elapsed seconds after the first.
func (e *Env) macGlobals(p *shell.Proc, procs []macProc, n, elapsed int, logging bool) []string {
	h := e.host()
	states := map[string]int{}
	threads := 0
	for i := range procs {
		states[procs[i].state]++
		threads += procs[i].th
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Processes: %d total, ", len(procs))
	for _, s := range []string{"zombie", "running", "stuck", "sleeping", "idle", "stopped", "halted"} {
		if states[s] > 0 {
			fmt.Fprintf(&b, "%d %s, ", states[s], s)
		}
	}
	fmt.Fprintf(&b, "%d threads ", threads)
	clock := h.Now().Add(time.Duration(elapsed) * time.Second).Format("15:04:05")
	if logging {
		clock = h.Now().Add(time.Duration(elapsed)*time.Second).Format("2006/01/02 ") + clock
	}
	user, sys := 121, 104 // the first sample covers the whole boot
	if n > 0 {
		user, sys = 294, 405
	}
	physMB := e.Profile.MemoryMB
	loads := h.LoadFor(p.Sh.FS)
	_, _, busy := p.Sh.FS.Workload().Snapshot()
	user = min(max(user, int(busy*10000)), 10000-sys)
	return []string{
		b.String(),
		clock,
		fmt.Sprintf("Load Avg: %.2f, %.2f, %.2f ", loads[0], loads[1], loads[2]),
		fmt.Sprintf("CPU usage: %s user, %s sys, %s idle ", macCPUPercent(user), macCPUPercent(sys), macCPUPercent(10000-user-sys)),
		"SharedLibs: 287M resident, 54M data, 22M linkedit.",
		fmt.Sprintf("MemRegions: %d total, 2047M resident, 82M private, 721M shared.", 48712+n*37),
		fmt.Sprintf("PhysMem: %s used (%s wired), %s unused.",
			macHumanize(int64(physMB*852/1000)<<20), macHumanize(int64(physMB*198/1000)<<20), macHumanize(int64(physMB*148/1000)<<20)),
		"VM: 1594G vsize, 1063M framework vsize, 0(0) swapins, 0(0) swapouts.",
		fmt.Sprintf("Networks: packets: %d/37G in, %d/9134M out.", 41736291+n*11, 22184310+n*9),
		fmt.Sprintf("Disks: %d/127G read, %d/88G written.", 6729384, 3315740+n*3),
	}
}

// macProcs samples the process table ps shows, plus kernel_task, which
// ps -ax omits and top lists.
func (e *Env) macProcs(p *shell.Proc) []macProc {
	uptime := e.host().Now().Sub(e.BootTime)
	procs := []macProc{{
		comm: "kernel_task", user: "root", state: "running", th: 166, thRun: e.Profile.CPUs, mem: 512 << 20,
		time: uptime / 60, timeGrowth: 14 * time.Millisecond, cpu: 1.4,
		stats:       macStats{61213, 1170, 2846911, 2146402, 0, 0, int(uptime / (2 * time.Millisecond)), 0, 3487211},
		statsGrowth: macStats{msgsent: 7, msgrecv: 5, csw: 1611, idlew: 412},
	}}
	list := unixcmd.WithWorkload(p.Sh.FS, e.procList(p))
	for i := range list {
		r := &list[i]
		comm := r.Cmd
		if len(comm) > 16 {
			comm = comm[:16]
		}
		m, known := macProfile[comm]
		m.comm, m.user, m.state = comm, r.User, "sleeping"
		m.pid, m.ppid, m.pgrp, m.uid = r.PID, r.PPID, r.PID, e.userID(r.User)
		if !known {
			seed := r.PID % 97
			m.th, m.wq, m.ports = 1+seed%3, seed%2, 16+seed%24
			m.mem, m.cmprs = int64(1100+seed*13)<<10, int64(seed*9)<<10
			m.time = time.Duration(10+seed*3) * time.Millisecond
			m.stats = macStats{900 + seed*17, 52 + seed%30, 31 + seed, 14 + seed/2, 400 + seed*11, 110 + seed*3, 19 + seed, seed % 5, 0}
		}
		if r.PID == p.PID {
			m.comm = "top"
			m.state, m.th, m.thRun, m.wq, m.ports, m.donating, m.boosts = "running", 1, 1, 0, 16, true, 1
			m.mem, m.memGrowth, m.cmprs = 3504<<10, 8<<10, 0
			m.time, m.timeGrowth, m.cpu = 30*time.Millisecond, 29*time.Millisecond, 2.9
			m.stats = macStats{1213, 71, 612, 306, 1534, 1121, 9, 0, 0}
			m.statsGrowth = macStats{faults: 140, msgsent: 233, msgrecv: 117, sysbsd: 612, sysmach: 467, csw: 4}
			if !p.Terminal() {
				m.pgrp = p.Sh.PID // without job control top stays in the shell's group
			}
		}
		procs = append(procs, m)
	}
	return procs
}

// userID returns the persona's uid for name, or -2 (nobody) if unknown.
func (e *Env) userID(name string) int {
	for _, u := range e.Users {
		if u.Name == name {
			return u.UID
		}
	}
	return -2
}
