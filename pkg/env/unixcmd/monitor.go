package unixcmd

import (
	"bytes"
	"context"
	"math"
	"math/rand/v2"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const (
	defaultMonitorInterval = 3 * time.Second
	maxMonitorDuration     = 15 * time.Minute
	minMonitorInterval     = 200 * time.Millisecond
)

// MonitorSort selects the active sort column in an interactive process monitor.
type MonitorSort int

const (
	SortCPU MonitorSort = iota
	SortMem
	SortTime
	SortPID
)

// MonitorState is passed to a persona's frame renderer on each interactive tick.
type MonitorState struct {
	Elapsed     time.Duration
	Interval    time.Duration
	Seed        uint64
	Tick        int
	Cols        int
	Rows        int
	Sort        MonitorSort
	Interactive bool
	PerCPU      bool
	IdleHidden  bool
	ShowArgs    bool
	Reverse     bool
	Help        bool
}

// MonitorConfig configures an interactive full-screen process monitor (top,
// prstat, topas) over a persona's plain-text frame renderer.
type MonitorConfig struct {
	Render            func(st MonitorState) string
	HelpText          string
	HeaderMarker      string
	Interval          time.Duration
	MaxFrames         int
	Batch             bool
	AltScreen         bool
	HighlightHeader   bool
	SupportKeys       bool
	InitialSort       MonitorSort
	InitialPerCPU     bool
	InitialIdleHidden bool
	InitialShowArgs   bool
}

const defaultMonitorHelp = "Help for Interactive Commands:\n" +
	"\n" +
	"  q, Q, Ctrl-C   Quit\n" +
	"  Space, Enter   Update display immediately\n" +
	"  P              Sort by CPU usage\n" +
	"  M              Sort by memory usage\n" +
	"  T              Sort by CPU time\n" +
	"  N              Sort by PID\n" +
	"  R              Reverse sort order\n" +
	"  i, I           Toggle idle processes\n" +
	"  c              Toggle command line / program name\n" +
	"  1              Toggle single / per-CPU summary\n" +
	"  h, ?           Display this help screen\n" +
	"\n" +
	"Type any key to continue\n"

// RunMonitor drives a full-screen interactive process monitor when attached to
// a raw PTY, or emits a clean batch snapshot when piped/redirected or invoked
// with batch/single-frame flags.
func RunMonitor(ctx context.Context, p *shell.Proc, cfg MonitorConfig) int {
	cols, rows := p.Sh.WindowSize()
	st := MonitorState{
		Cols:       cols,
		Rows:       rows,
		Sort:       cfg.InitialSort,
		PerCPU:     cfg.InitialPerCPU,
		IdleHidden: cfg.InitialIdleHidden,
		ShowArgs:   cfg.InitialShowArgs,
	}

	if cfg.Batch || cfg.MaxFrames == 1 || !p.Terminal() {
		count := 1
		if cfg.Batch && cfg.MaxFrames > 1 {
			count = min(cfg.MaxFrames, 5)
		}
		for i := range count {
			st.Tick = i
			p.Printf("%s", cfg.Render(st))
		}
		return 0
	}

	raw, ok := p.AcquireRawTTY()
	if !ok {
		p.Printf("%s", cfg.Render(st))
		return 0
	}
	defer raw.Release()

	interval := cfg.Interval
	if interval <= 0 {
		interval = defaultMonitorInterval
	}
	if interval < minMonitorInterval {
		interval = minMonitorInterval
	}
	st.Interactive = true
	st.Seed = rand.Uint64() //nolint:gosec // non-crypto display jitter seed
	st.Interval = interval
	headerMarker := cfg.HeaderMarker
	if headerMarker == "" {
		headerMarker = "COMMAND"
	}
	helpText := cfg.HelpText
	if helpText == "" {
		helpText = defaultMonitorHelp
	}

	monCtx, cancel := context.WithTimeout(ctx, maxMonitorDuration)
	defer cancel()

	if cfg.AltScreen {
		_, _ = raw.WriteString("\x1b[?1049h\x1b[?25l\x1b[H\x1b[2J") //nolint:errcheck // best-effort TUI init
		defer func() {
			_, _ = raw.WriteString("\x1b[?25h\x1b[?1049l") //nolint:errcheck // best-effort TUI restore
		}()
	} else {
		_, _ = raw.WriteString("\x1b[?25l\x1b[H\x1b[2J") //nolint:errcheck // best-effort TUI init
		defer func() {
			_, _ = raw.WriteString("\x1b[?25h\r\n") //nolint:errcheck // best-effort cursor restore
		}()
	}

	start := time.Now()
	recorded := false
	draw := func() bool {
		st.Cols, st.Rows = raw.Size()
		var frame string
		highlight := cfg.HighlightHeader
		if st.Help {
			frame = helpText
			highlight = false
		} else {
			frame = cfg.Render(st)
			if !recorded {
				recorded = true
				p.RecordOutput(frame)
			}
		}
		return writeMonitorFrame(raw, frame, st.Cols, st.Rows, highlight, headerMarker) == nil
	}

	if !draw() {
		return 0
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-monCtx.Done():
			return 0
		case <-raw.Resize:
			if !draw() {
				return 0
			}
		case <-ticker.C:
			if st.Help {
				continue
			}
			st.Tick++
			st.Elapsed = time.Since(start)
			if !draw() {
				return 0
			}
			if cfg.MaxFrames > 0 && st.Tick+1 >= cfg.MaxFrames {
				return 0
			}
		case b, ok := <-raw.Keys:
			if !ok {
				return 0
			}
			if b == 0x03 || b == 0x04 { // Ctrl-C / Ctrl-D
				return 0
			}
			if b == 0x1b { // Escape / CSI arrow sequence
				isCSI := drainEscapeSeq(raw)
				if !isCSI && st.Help {
					st.Help = false
					if !draw() {
						return 0
					}
				}
				raw.RequestNext()
				continue
			}
			if st.Help {
				st.Help = false
				if !draw() {
					return 0
				}
				raw.RequestNext()
				continue
			}
			switch b {
			case 'q', 'Q':
				return 0
			case ' ', '\r', '\n':
				st.Tick++
				st.Elapsed = time.Since(start)
				if !draw() {
					return 0
				}
				raw.RequestNext()
			default:
				if cfg.SupportKeys && applyMonitorKey(&st, b) {
					if !draw() {
						return 0
					}
				}
				raw.RequestNext()
			}
		}
	}
}

func applyMonitorKey(st *MonitorState, b byte) bool {
	switch b {
	case 'P':
		st.Sort = SortCPU
	case 'M':
		st.Sort = SortMem
	case 'T':
		st.Sort = SortTime
	case 'N':
		st.Sort = SortPID
	case 'R':
		st.Reverse = !st.Reverse
	case 'i', 'I':
		st.IdleHidden = !st.IdleHidden
	case 'c':
		st.ShowArgs = !st.ShowArgs
	case '1':
		st.PerCPU = !st.PerCPU
	case 'h', '?':
		st.Help = true
	default:
		return false
	}
	return true
}

// drainEscapeSeq consumes trailing bytes of a VT100/CSI escape sequence (such
// as arrow keys \x1b[A) so they do not trigger single-character monitor hotkeys.
// Returns true if a multi-byte escape sequence was consumed.
func drainEscapeSeq(raw *shell.RawSession) bool {
	raw.RequestNext()
	timer := time.NewTimer(25 * time.Millisecond)
	defer timer.Stop()
	select {
	case next, ok := <-raw.Keys:
		if !ok {
			return false
		}
		if next != '[' && next != 'O' {
			return true
		}
		for range 16 {
			raw.RequestNext()
			timer.Reset(15 * time.Millisecond)
			select {
			case c, ok := <-raw.Keys:
				if !ok || (c >= 0x40 && c <= 0x7e) {
					return true
				}
			case <-timer.C:
				return true
			}
		}
		return true
	case <-timer.C:
		return false
	}
}

func writeMonitorFrame(raw *shell.RawSession, frame string, cols, rows int, highlightHeader bool, headerMarker string) error {
	if cols < 10 {
		cols = 80
	}
	if rows < 4 {
		rows = 24
	}
	frame = strings.ReplaceAll(frame, "\r\n", "\n")
	lines := strings.Split(frame, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > rows {
		lines = lines[:rows]
	}

	var buf bytes.Buffer
	buf.Grow(len(frame) + len(lines)*12 + 32)
	buf.WriteString("\x1b[H")
	highlighted := false
	for i, line := range lines {
		line = truncateRunes(line, cols)
		if highlightHeader && !highlighted && strings.Contains(line, headerMarker) {
			highlighted = true
			buf.WriteString("\x1b[7m")
			buf.WriteString(line)
			if pad := cols - utf8.RuneCountInString(line); pad > 0 {
				buf.WriteString(strings.Repeat(" ", pad))
			}
			buf.WriteString("\x1b[0m")
		} else {
			buf.WriteString(line)
			buf.WriteString("\x1b[K")
		}
		if i < len(lines)-1 {
			buf.WriteString("\r\n")
		}
	}
	if len(lines) < rows {
		buf.WriteString("\r\n\x1b[J")
	}
	_, err := raw.Write(buf.Bytes())
	return err
}

func truncateRunes(s string, maxCols int) string {
	if utf8.RuneCountInString(s) <= maxCols {
		return s
	}
	n := 0
	for idx := range s {
		if n == maxCols {
			return s[:idx]
		}
		n++
	}
	return s
}

// MonitorCPUJitter returns a small smooth (user, sys) percentage perturbation
// for interactive tick > 0 so live CPU stats feel organic while summing cleanly.
func MonitorCPUJitter(tick int) (userDelta, sysDelta float64) {
	if tick <= 0 {
		return 0, 0
	}
	userSeq := [...]float64{0.0, 0.2, -0.1, 0.3, -0.2, 0.1, 0.4, -0.1}
	sysSeq := [...]float64{0.0, 0.1, 0.0, -0.1, 0.2, 0.0, 0.1, -0.1}
	return userSeq[tick%len(userSeq)], sysSeq[tick%len(sysSeq)]
}

// MonitorLoadJitter returns a small smooth 1-minute load average wiggle for
// interactive refreshes (0 on tick 0 so batch/initial output stays deterministic).
func MonitorLoadJitter(tick int) float64 {
	if tick <= 0 {
		return 0
	}
	seq := [...]float64{0.00, 0.01, 0.02, 0.01, 0.00, -0.01, 0.01, 0.00}
	return seq[tick%len(seq)]
}

// ProcActivity holds synthesized per-tick live metrics for a process in an
// interactive monitor (top, prstat, topas) so rows reorder, CPU% fluctuates,
// TIME accumulates monotonically, and RSS breathes realistically.
type ProcActivity struct {
	ExtraTime  time.Duration
	CPUPct     float64
	RSSDeltaKB int
	OnCPU      bool
}

// LiveProcSample returns organic per-tick activity for pid/comm when st is in
// interactive mode (and a zero ProcActivity in batch mode so deterministic
// batch tests stay unchanged).
func LiveProcSample(st MonitorState, pid int, comm string, baseRSSKB int, isSelf bool) ProcActivity {
	if !st.Interactive {
		return ProcActivity{}
	}
	interval := st.Interval
	if interval <= 0 {
		interval = defaultMonitorInterval
	}
	base := path.Base(comm)
	cur := procTickCPU(st.Seed, pid, base, st.Tick, isSelf)
	// Accumulate CPU time monotonically across ticks 0..st.Tick.
	var extra time.Duration
	maxTicks := min(st.Tick, 240)
	mult := 1.0
	switch base {
	case "java", "node", "vllm":
		mult = 3.5 // multi-threaded runtimes accrue CPU faster across threads
	case "postgres", "httpd", "nginx", "redis-server":
		mult = 2.0
	default:
	}
	for t := 0; t <= maxTicks; t++ {
		pct := procTickCPU(st.Seed, pid, base, t, isSelf)
		if pct > 0 {
			extra += time.Duration(pct / 100.0 * mult * float64(interval))
		}
	}
	rssDelta := procTickRSSDelta(st.Seed, pid, base, baseRSSKB, st.Tick)
	return ProcActivity{
		CPUPct:     cur,
		ExtraTime:  extra,
		RSSDeltaKB: rssDelta,
		OnCPU:      isSelf || cur >= 0.8,
	}
}

// LiveLoadAverages derives realistic drifting 1/5/15m load averages from base
// and the current frame's aggregate process CPU percentage.
func LiveLoadAverages(st MonitorState, base [3]float64, totalCPUPct float64) [3]float64 {
	if !st.Interactive {
		return base
	}
	h := mix64(st.Seed ^ uint64(st.Tick+1)*0x9e3779b97f4a7c15)
	wiggle := (float64(h%9) - 4.0) * 0.01 // -0.04 .. +0.04
	l0 := max(base[0]+totalCPUPct*0.022+wiggle, 0.01)
	l1 := max(base[1]+(l0-base[0])*0.25, 0.01)
	l2 := max(base[2]+(l0-base[0])*0.08, 0.01)
	return [3]float64{
		math.Round(l0*100) / 100,
		math.Round(l1*100) / 100,
		math.Round(l2*100) / 100,
	}
}

// LiveProcCountDelta returns a small, gradually drifting process-count delta
// (-1..+3) in interactive mode to reflect transient forked workers and cron
// helpers, and 0 in batch mode.
func LiveProcCountDelta(st MonitorState) int {
	if !st.Interactive {
		return 0
	}
	// Smooth random walk across ticks so counts shift occasionally rather than
	// jumping erratically on every frame.
	delta := 0
	steps := min(st.Tick, 240)
	for t := 1; t <= steps; t++ {
		h := mix64(st.Seed ^ uint64(t)*0x517cc1b727220a95 ^ 0x7a2b3c4d)
		switch h % 7 {
		case 0:
			if delta < 3 {
				delta++
			}
		case 1:
			if delta > -1 {
				delta--
			}
		default:
		}
	}
	return delta
}

// LiveThreadDelta returns a small, per-process LWP/thread count variation in
// interactive mode for multi-threaded daemons (base > 1), and 0 in batch mode.
func LiveThreadDelta(st MonitorState, pid, base int) int {
	if !st.Interactive || base <= 1 {
		return 0
	}
	maxSwing := min(max(base/10, 1), 6)
	delta := 0
	steps := min(st.Tick+1, 240)
	for t := 1; t <= steps; t++ {
		h := mix64(st.Seed ^ uint64(pid)*0x94d049bb133111eb ^ uint64(t)*0xbf58476d1ce4e5b9)
		switch h % 5 {
		case 0:
			if delta < maxSwing {
				delta++
			}
		case 1:
			if delta > -maxSwing {
				delta--
			}
		default:
		}
	}
	if base+delta < 2 {
		return 2 - base
	}
	return delta
}

func mix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func procTickCPU(seed uint64, pid int, base string, tick int, isSelf bool) float64 {
	h := mix64(seed ^ uint64(pid)*0x517cc1b727220a95 ^ uint64(tick+1)*0x9e3779b97f4a7c15)
	roll := int(h % 100)
	mag := int((h >> 8) % 100)
	if isSelf {
		// Monitor process itself hovers around 0.1%..0.4%.
		return float64(1+mag%4) / 10.0
	}
	switch base {
	case "java", "node", "vllm", "python3", "python":
		switch {
		case roll < 18: // brief GC / query spike: 1.4%..3.8%
			return float64(14+mag%25) / 10.0
		case roll < 58: // steady background work: 0.3%..1.3%
			return float64(3+mag%11) / 10.0
		case roll < 85: // light polling: 0.1%..0.2%
			return float64(1+mag%2) / 10.0
		default:
			return 0.0
		}
	case "postgres", "httpd", "nginx", "apache2", "redis-server", "mysqld", "mariadbd", "caddy":
		switch {
		case roll < 14: // active request / query burst: 0.7%..2.1%
			return float64(7+mag%15) / 10.0
		case roll < 46: // light worker tick: 0.1%..0.6%
			return float64(1+mag%6) / 10.0
		default:
			return 0.0
		}
	case "sshd", "sshd-session", "nscd", "fmd", "syslogd", "rsyslogd", "systemd-journal",
		"svc.configd", "svc.startd", "cron", "crond", "ntpd", "dntpd", "dbus-broker", "picld":
		switch {
		case roll < 8:
			return float64(2+mag%3) / 10.0
		case roll < 30:
			return 0.1
		default:
			return 0.0
		}
	default:
		if roll < 6 {
			return 0.1
		}
		return 0.0
	}
}

func procTickRSSDelta(seed uint64, pid int, base string, baseRSSKB, tick int) int {
	if baseRSSKB <= 0 {
		return 0
	}
	h := mix64(seed ^ uint64(pid)*0x94d049bb133111eb ^ uint64(tick/2+1)*0x517cc1b727220a95)
	signed := int(h%201) - 100 // -100..+100
	switch base {
	case "java", "node", "vllm":
		return signed * 48 // up to ~±4.8 MiB heap breathing
	case "postgres", "httpd", "nginx", "apache2", "redis-server":
		return signed * 6 // up to ~±600 KiB buffer breathing
	case "nscd", "fmd", "svc.configd", "sshd", "sshd-session":
		return signed / 2 // ±50 KiB
	default:
		return 0
	}
}

// UnixtopOpts holds parsed display/timing flags common to BSD/unixtop
// implementations (FreeBSD, DragonFly, OpenBSD, NetBSD, IRIX, UnixWare).
type UnixtopOpts struct {
	Delay      time.Duration
	Displays   int
	Sort       MonitorSort
	Batch      bool
	IdleHidden bool
}

// ParseUnixtopOpts extracts unixtop's -b/-n (batch), -d <count> (display count),
// -s <seconds> (delay), -I (hide idle), and -o <field> (sort) from args.
// valFlags lists option letters taking a value (excluding d, s, o which are
// always handled).
func ParseUnixtopOpts(args []string, valFlags string) UnixtopOpts {
	opts := UnixtopOpts{Delay: 2 * time.Second}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if len(a) < 2 || a[0] != '-' {
			continue
		}
		for j := 1; j < len(a); j++ {
			ch := a[j]
			switch ch {
			case 'b', 'n':
				opts.Batch = true
			case 'I':
				opts.IdleHidden = !opts.IdleHidden
			case 'd', 's', 'o':
				val := a[j+1:]
				if val == "" && i+1 < len(args) {
					i++
					val = args[i]
				}
				switch ch {
				case 'd':
					if n, err := strconv.Atoi(val); err == nil && n > 0 {
						opts.Displays = n
					}
				case 's':
					if secs, err := strconv.ParseFloat(val, 64); err == nil && secs > 0 {
						opts.Delay = time.Duration(secs * float64(time.Second))
					}
				case 'o':
					opts.Sort = parseUnixtopSort(val)
				}
				j = len(a)
			default:
				if strings.ContainsRune(valFlags, rune(ch)) {
					if j+1 >= len(a) && i+1 < len(args) {
						i++
					}
					j = len(a)
				}
			}
		}
	}
	return opts
}

func parseUnixtopSort(field string) MonitorSort {
	switch strings.ToLower(field) {
	case "size", "res", "mem":
		return SortMem
	case "time":
		return SortTime
	case "pid":
		return SortPID
	default:
		return SortCPU
	}
}

// ProcpsTopOpts holds parsed flags for procps-ng and BusyBox top(1).
type ProcpsTopOpts struct {
	Delay      time.Duration
	Iterations int
	Batch      bool
	PerCPU     bool
	IdleHidden bool
	ShowArgs   bool
}

// ParseProcpsTopOpts parses -b/--batch, -n <iters>, -d <delay>, -c, -i, and -1.
func ParseProcpsTopOpts(args []string, defaultDelay time.Duration) ProcpsTopOpts {
	opts := ProcpsTopOpts{Delay: defaultDelay}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "--batch" {
			opts.Batch = true
			continue
		}
		if len(a) < 2 || a[0] != '-' || a[1] == '-' {
			continue
		}
		for j := 1; j < len(a); j++ {
			ch := a[j]
			switch ch {
			case 'b':
				opts.Batch = true
			case 'c':
				opts.ShowArgs = true
			case 'i':
				opts.IdleHidden = true
			case '1':
				opts.PerCPU = true
			case 'n', 'd':
				val := a[j+1:]
				if val == "" && i+1 < len(args) {
					i++
					val = args[i]
				}
				if ch == 'n' {
					if n, err := strconv.Atoi(val); err == nil && n > 0 {
						opts.Iterations = n
					}
				} else if secs, err := strconv.ParseFloat(val, 64); err == nil && secs > 0 {
					opts.Delay = time.Duration(secs * float64(time.Second))
				}
				j = len(a)
			default:
			}
		}
	}
	return opts
}
