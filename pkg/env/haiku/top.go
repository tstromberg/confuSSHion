package haiku

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/unixcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// haikuThread is one thread's CPU use over a five-second interval, in
// microseconds, as get_thread_info reports it.
type haikuThread struct {
	team, name   string // team args as top shows them, thread name
	id           int
	user, kernel int64
}

// haikuThreads lists the threads that run while the desktop idles, then the
// web daemons' main threads, and top itself. The idle threads, one per CPU,
// are left out: top folds their time into its idle figure.
func (e *Env) haikuThreads(p *shell.Proc) []haikuThread {
	ts := []haikuThread{
		{"kernel_team", "kernel daemon", 11, 0, 1830},
		{"kernel_team", "page scrubber", 17, 0, 412},
		{"kernel_team", "cache flusher", 23, 0, 96},
		{"kernel_team", "net timer", 162, 0, 1105},
		{"registrar", "registrar", 88, 40, 95},
		{"app_server", "picasso", 118, 1460, 2210},
		{"app_server", "app_server", 112, 310, 702},
		{"app_server", "a:204:Tracker", 241, 120, 330},
		{"input_server", "_input_server_event_loop_", 152, 0, 210},
		{"net_server", "net_server", 176, 30, 71},
		{"Deskbar", "w>Deskbar", 226, 260, 410},
	}
	ds := webapp.SelectDaemons(e.webDaemons(), p.Sh.FS)
	for i := range ds {
		if ds[i].PPID > 1 {
			continue // idle workers seldom run within an interval
		}
		ts = append(ts, haikuThread{haikuTeamName(ds[i].Args), ds[i].Comm, ds[i].PID, int64(90 + ds[i].PID%60), int64(140 + ds[i].PID%90)})
	}
	return append(ts, haikuThread{haikuTeamName(strings.Join(p.Args, " ")), "top", p.PID, 1000, 6700})
}

// haikuTeamName is what top shows for a team: its args after the last
// slash, cut to 16 characters.
func haikuTeamName(args string) string {
	if i := strings.LastIndexByte(args, '/'); i >= 0 {
		args = args[i+1:]
	}
	return args[:min(len(args), 16)]
}

// cmdTop is Haiku's /bin/top (src/bin/top.cpp): it lists the threads that
// used CPU since the previous sample, busiest first, with a totals line
// that ends without a newline. It takes only -d, -i, and -n. It sets up
// the terminal with termcap whatever its output, and without -n it shows
// the first display after half a second and then one every interval.
func (e *Env) cmdTop(ctx context.Context, p *shell.Proc) int {
	usage := func() int {
		me := p.Args[0]
		p.Errorf("usage: %s [-d] [-i interval] [-n ntimes]\n"+
			" -d,          do not clear the screen between displays\n"+
			" -i interval, wait `interval' seconds before displaying\n"+
			" -n ntimes,   display `ntimes' times before exiting\n"+
			"Default is clear screen, interval=5, ntimes=infinite", me)
		return 1
	}
	iters, interval, refresh := -1, 5, true
	args := p.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-i", "-n":
			if len(args) < 2 {
				return usage()
			}
			n := atoi(args[1])
			if args[0] == "-i" {
				interval = n
			} else {
				iters = n
			}
			args = args[1:]
		case "-d":
			refresh = false
		default:
			return usage()
		}
		args = args[1:]
	}
	if len(args) > 0 {
		return usage()
	}

	// Interactive TTY without -n runs a live full-screen loop until q / Ctrl-C.
	if iters < 0 && p.Terminal() {
		delay := max(interval, 1)
		return unixcmd.RunMonitor(ctx, p, unixcmd.MonitorConfig{
			Interval:     time.Duration(delay) * time.Second,
			AltScreen:    refresh && strings.HasPrefix(p.Env["TERM"], "xterm"),
			HeaderMarker: "TEAM NAME",
			Render: func(st unixcmd.MonitorState) string {
				span := int64(5e5)
				if st.Tick > 0 {
					span = int64(delay) * 1e6
				}
				var sb strings.Builder
				e.writeHaikuTopDisplay(&sb, p, span+2111+int64(st.Tick*97), st.Cols, st.Rows, refresh)
				sb.WriteByte('\n')
				return sb.String()
			},
		})
	}

	// xterm's termcap strings; other or missing TERM entries yield none.
	var sc, ti, cl, ho, te, rc string
	if strings.HasPrefix(p.Env["TERM"], "xterm") {
		sc, ti, cl, ho, te, rc = "\x1b7", "\x1b[?1049h\x1b[22;0;0t", "\x1b[H\x1b[2J", "\x1b[H", "\x1b[?1049l\x1b[23;0;0t", "\x1b8"
	}
	columns := 0
	if p.Terminal() {
		columns = 80
		if p.Sh.Cols > 0 {
			columns = p.Sh.Cols
		}
	} else {
		refresh = false // TIOCGWINSZ fails off a terminal
	}
	displays := []int64{} // the interval each display covers, in microseconds
	if iters >= 0 {
		for range iters {
			displays = append(displays, int64(interval)*1e6)
		}
	} else {
		displays = []int64{5e5, int64(interval) * 1e6, int64(interval) * 1e6}
	}

	p.Printf("%s%s%s", sc, ti, cl)
	if iters >= 0 {
		p.Printf("Starting: %d interval%s of %d second%s each\n", iters, plural(iters), interval, plural(interval))
	}
	rows := 24
	for _, span := range displays {
		var sb strings.Builder
		e.writeHaikuTopDisplay(&sb, p, span+2111, columns, rows, refresh)
		p.Printf("%s%s%s", sb.String(), cl, ho)
	}
	p.Printf("%s%s", te, rc)
	return 0
}

// atoi is C's atoi: leading blanks, an optional sign, then digits; 0 when
// there are none.
func atoi(s string) int {
	s = strings.TrimLeft(s, " \t\n\v\f\r")
	end := 0
	if end < len(s) && (s[end] == '-' || s[end] == '+') {
		end++
	}
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	n, err := strconv.Atoi(s[:end])
	if err != nil {
		return 0
	}
	return n
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// writeHaikuTopDisplay is top.cpp's compare(): rows for threads that ran during
// the interval, then a totals line in which idle-thread time is reported
// apart and whatever no thread accounts for is "unknown".
func (e *Env) writeHaikuTopDisplay(sb *strings.Builder, p *shell.Proc, interval int64, columns, rows int, refresh bool) {
	cpus := int64(e.Cores)
	scale := func(v int64) int64 { return v * interval / 5e6 }
	pct := func(v int64) float64 { return 100 * float64(v) / float64(cpus*interval) }
	ts := e.haikuThreads(p)
	for i := range ts {
		ts[i].user, ts[i].kernel = scale(ts[i].user), scale(ts[i].kernel)
	}
	slices.SortStableFunc(ts, func(a, b haikuThread) int {
		return int((b.user + b.kernel) - (a.user + a.kernel))
	})
	fmt.Fprintf(sb, "%6s %7s %7s %7s %4s %16s %-16s \n", "THID", "TOTAL", "USER", "KERNEL", "%CPU", "TEAM NAME", "THREAD NAME")
	var gtotal, utotal, ktotal int64
	line := 1
	for _, t := range ts {
		total := t.user + t.kernel
		gtotal += total
		utotal += t.user
		ktotal += t.kernel
		if refresh && line >= rows-1 {
			continue
		}
		limit := 16 // thread names are cut to fit 80 columns
		if columns > 80 {
			limit = columns - 64
		}
		name := t.name[:min(len(t.name), limit)]
		fmt.Fprintf(sb, "%6d %7.2f %7.2f %7.2f %4.1f %16s %s \n", t.id, float64(total)/1000,
			float64(t.user/1000), float64(t.kernel/1000), pct(total), t.team, name)
		line++
	}
	unknown := cpus * 300 * interval / 5e6
	idle := cpus*interval - gtotal - unknown
	fmt.Fprintf(sb, "------ %7.2f %7.2f %7.2f %4.1f%% TOTAL (%4.1f%% idle time, %4.1f%% unknown)",
		float64(gtotal/1000), float64(utotal/1000), float64(ktotal/1000), pct(gtotal), pct(idle), pct(unknown))
}
