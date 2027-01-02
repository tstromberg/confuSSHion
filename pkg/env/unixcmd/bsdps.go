package unixcmd

import (
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// BSDTTY is how a BSD's ps(1) and w(1) name terminals.
type BSDTTY struct {
	Header  string // ps column title: "TT" (FreeBSD, OpenBSD) or "TTY" (NetBSD)
	None    string // a process with no terminal: "-", "??", or "?"
	Session string // the login's pty: "0", "p0", or "pts/0"
}

// Of returns the terminal of the session running p: its pty when
// interactive, none for a non-interactive exec.
func (t BSDTTY) Of(p *shell.Proc) string {
	if !p.Sh.OnTerminal() {
		return t.None
	}
	return t.Session
}

// bsdKey is one BSD ps(1) keyword: its header, whether it is
// left-aligned, its least width, and its value.
type bsdKey struct {
	value  func(c *bsdCtx, r *Proc) string
	header string
	min    int
	left   bool
}

func bk(header string, left bool, least int, value func(c *bsdCtx, r *Proc) string) bsdKey {
	return bsdKey{value: value, header: header, min: least, left: left}
}

// bsdCtx is what BSD ps keyword values are computed from.
type bsdCtx struct {
	h     *Host
	users map[string]env.User
	now   time.Time
	tt    BSDTTY
	memKB int
}

func (c *bsdCtx) start(r *Proc) time.Time {
	if r.Start.IsZero() {
		return c.h.Boot.In(c.h.zone())
	}
	return r.Start.In(c.h.zone())
}

// bsdKeys is FreeBSD ps's keyword table, which the other BSDs and macOS
// share, for the keywords bots ask for; macOS renames a few headers.
func bsdKeys(darwin bool, tt BSDTTY) map[string]bsdKey {
	pid := func(f func(r *Proc) int) func(*bsdCtx, *Proc) string {
		return func(_ *bsdCtx, r *Proc) string { return strconv.Itoa(f(r)) }
	}
	user := func(_ *bsdCtx, r *Proc) string { return r.User }
	args := func(_ *bsdCtx, r *Proc) string { return r.Args }
	cpuTime := func(_ *bsdCtx, r *Proc) string { return topTime(r.CPU) }
	cpu := func(c *bsdCtx, r *Proc) string {
		return fmt.Sprintf("%.1f", 100*float64(r.CPU)/float64(max(c.now.Sub(c.start(r)), time.Second)))
	}
	mem := func(c *bsdCtx, r *Proc) string {
		return fmt.Sprintf("%.1f", float64(r.RSSKB)*100/float64(max(c.memKB, 1)))
	}
	stat := func(_ *bsdCtx, r *Proc) string { return r.Stat }
	tty := func(_ *bsdCtx, r *Proc) string { return r.TTY }
	ttHeader, ttyHeader, commHeader, argsHeader := tt.Header, tt.Header, "COMMAND", "COMMAND"
	comm := func(_ *bsdCtx, r *Proc) string { return r.Cmd }
	if darwin {
		ttHeader, ttyHeader, commHeader, argsHeader = "TT", "TTY", "COMM", "ARGS"
		comm = func(_ *bsdCtx, r *Proc) string { // the executable's path, as exec'd
			name, _, _ := strings.Cut(r.Args, " ")
			return name
		}
	}
	tt0 := tty
	if darwin { // TT drops the "tty" that TTY keeps: s000 and ttys000
		tt0 = func(_ *bsdCtx, r *Proc) string { return strings.TrimPrefix(r.TTY, "tty") }
	}
	keys := map[string]bsdKey{
		"pid":     bk("PID", false, 5, pid(func(r *Proc) int { return r.PID })),
		"ppid":    bk("PPID", false, 5, pid(func(r *Proc) int { return r.PPID })),
		"pgid":    bk("PGID", false, 5, pid(func(r *Proc) int { return r.PID })),
		"uid":     bk("UID", false, 5, func(c *bsdCtx, r *Proc) string { return strconv.Itoa(c.users[r.User].UID) }),
		"user":    bk("USER", true, 0, user),
		"ruser":   bk("RUSER", true, 0, user),
		"comm":    bk(commHeader, true, 0, comm),
		"ucomm":   bk("UCOMM", true, 0, func(_ *bsdCtx, r *Proc) string { return r.Cmd }),
		"command": bk("COMMAND", true, 0, args),
		"args":    bk(argsHeader, true, 0, args),
		"etime":   bk("ELAPSED", false, 0, func(c *bsdCtx, r *Proc) string { return psEtime(max(c.now.Sub(c.start(r)), 0)) }),
		"time":    bk("TIME", false, 0, cpuTime),
		"cputime": bk("TIME", false, 0, cpuTime),
		"%cpu":    bk("%CPU", false, 0, cpu),
		"pcpu":    bk("%CPU", false, 0, cpu),
		"%mem":    bk("%MEM", false, 0, mem),
		"pmem":    bk("%MEM", false, 0, mem),
		"rss":     bk("RSS", false, 0, func(_ *bsdCtx, r *Proc) string { return strconv.Itoa(r.RSSKB) }),
		"vsz":     bk("VSZ", false, 0, func(_ *bsdCtx, r *Proc) string { return strconv.Itoa(r.VSZKB) }),
		"tt":      bk(ttHeader, true, 0, tt0),
		"tty":     bk(ttyHeader, true, 0, tty),
		"stat":    bk("STAT", true, 0, stat),
		"state":   bk("STAT", true, 0, stat),
		"nice":    bk("NI", false, 0, func(*bsdCtx, *Proc) string { return "0" }),
		"wchan":   bk("WCHAN", true, 0, func(*bsdCtx, *Proc) string { return "-" }),
		// lstart pads to the width of its strftime buffer, even when last.
		"lstart": bk("STARTED", true, 0, func(c *bsdCtx, r *Proc) string {
			return fmt.Sprintf("%-28s", c.start(r).Format("Mon Jan _2 15:04:05 2006"))
		}),
		"start": bk("STARTED", true, 0, func(c *bsdCtx, r *Proc) string { return bsdStarted(c.start(r), c.now) }),
		"stime": bk("STIME", true, 0, func(c *bsdCtx, r *Proc) string { return bsdStarted(c.start(r), c.now) }),
		"c":     bk("C", false, 3, func(*bsdCtx, *Proc) string { return "0" }),
	}
	if darwin { // macOS sizes its terminal and CPU time columns for the widest it prints
		for name, least := range map[string]int{"tty": 8, "time": 9, "cputime": 9} {
			k := keys[name]
			k.min = least
			keys[name] = k
		}
	}
	return keys
}

// bsdOpts is a parsed BSD ps(1) command line.
type bsdOpts struct {
	pids   map[int]bool
	users  map[string]bool
	format []string
	all    bool // a: every user's processes
	noTTY  bool // x: those without a terminal too
}

// parseBSDPS reads BSD ps options, which may omit the dash. An option that
// takes an argument reads the rest of its word, else the next word.
func parseBSDPS(args []string, darwin bool) bsdOpts {
	o := bsdOpts{pids: map[int]bool{}, users: map[string]bool{}}
	var user, full bool
	var extra []string
	for i := 0; i < len(args); i++ {
		dashed := strings.HasPrefix(args[i], "-")
		opts := strings.TrimPrefix(args[i], "-")
		for k := 0; k < len(opts); k++ {
			arg := func() string {
				v := opts[k+1:]
				k = len(opts)
				if v == "" && i+1 < len(args) {
					i++
					v = args[i]
				}
				return v
			}
			switch c := opts[k]; {
			case c == 'a':
				o.all = true
			case c == 'x':
				o.noTTY = true
			case c == 'A' || c == 'e' && darwin: // macOS -e is -A
				o.all, o.noTTY = true, true
			case c == 'u' && darwin && dashed, c == 'U':
				for u := range strings.SplitSeq(arg(), ",") {
					o.users[u] = true
				}
			case c == 'u':
				user = true
			case c == 'f' && dashed:
				full = true
			case c == 'o':
				o.format = append(o.format, arg())
			case c == 'O':
				extra = append(extra, arg())
			case c == 'p':
				for v := range strings.FieldsFuncSeq(arg(), func(r rune) bool { return r == ',' || r == ' ' }) {
					if n, err := strconv.Atoi(v); err == nil {
						o.pids[n] = true
					}
				}
			case strings.IndexByte("tGMNJ", c) >= 0:
				_ = arg()
			default: // w and the rest change nothing shown here
			}
		}
	}
	if len(o.format) > 0 {
		return o
	}
	switch {
	case user:
		o.format = []string{"user,pid,%cpu,%mem,vsz,rss,tt,stat,start,time,command"}
	case darwin && full:
		o.format = []string{"uid", "pid,ppid,c,stime,tty,time", "command=CMD"}
	case darwin:
		o.format = []string{"pid", "tty,time", "command=CMD"}
	default:
		o.format = []string{"pid", "tt,stat,time", "command"}
	}
	if len(extra) > 0 { // -O adds its keywords after PID
		o.format = slices.Concat([]string{"pid"}, extra, o.format[1:])
	}
	return o
}

// BSDPS returns 4.4BSD-derived ps(1) as FreeBSD, OpenBSD, NetBSD, and macOS
// ship it. Options may omit the dash: a lists every user's processes, x
// adds those without a terminal (A is both), and u selects the user
// format. -o names the columns, -O adds them after PID, and -p selects
// processes by ID. As in BSD ps, each column is as wide as its widest value.
func BSDPS(h *Host, memKB int, tt BSDTTY, procs Procs) shell.Command {
	darwin := h.Style == Darwin
	keys := bsdKeys(darwin, tt)
	return func(_ context.Context, p *shell.Proc) int {
		o := parseBSDPS(p.Args[1:], darwin)
		type column struct {
			header string
			key    bsdKey
		}
		var cols []column
		for _, sp := range psSpecs(o.format) {
			k, ok := keys[strings.ToLower(sp.name)]
			if !ok {
				p.Errorf("ps: %s: keyword not found", sp.name)
				continue
			}
			if !sp.renamed {
				sp.header = k.header
			}
			cols = append(cols, column{sp.header, k})
		}
		if len(cols) == 0 {
			p.Errorf("ps: no valid keywords; valid keywords:\n%s", strings.Join(slices.Sorted(maps.Keys(keys)), " "))
			return 1
		}
		c := &bsdCtx{h: h, now: h.Now(), tt: tt, users: psUsers(p), memKB: memKB}
		selected := len(o.pids) > 0 || len(o.users) > 0
		var rows [][]string
		for _, r := range currentProcs(p, procs) { //nolint:gocritic // each row is read once
			if r.TTY == "?" {
				r.TTY = tt.None
			}
			switch {
			case selected && !o.pids[r.PID] && !o.users[r.User]:
				continue
			case !selected && (!o.all && r.User != p.Sh.FS.User || !o.noTTY && r.TTY == tt.None):
				continue
			default:
			}
			row := make([]string, len(cols))
			for j := range cols {
				row[j] = cols[j].key.value(c, &r)
			}
			rows = append(rows, row)
		}
		header, left, least := make([]string, len(cols)), make([]bool, len(cols)), make([]int, len(cols))
		for j := range cols {
			header[j], left[j], least[j] = cols[j].header, cols[j].key.left, cols[j].key.min
		}
		printColumns(p, header, left, least, rows)
		if selected && len(rows) == 0 {
			return 1
		}
		return 0
	}
}

// printColumns prints rows under header, each column as wide as its widest
// cell and at least its least width; a left-aligned last column is not
// padded. The header line is left out when every header is empty.
func printColumns(p *shell.Proc, header []string, left []bool, least []int, rows [][]string) {
	width := slices.Clone(least)
	if header[0] == "USER" { // the length of a traditional login name
		width[0] = max(width[0], 8)
	}
	all := rows
	if strings.Join(header, "") != "" {
		all = slices.Concat([][]string{header}, rows)
	}
	for _, row := range slices.Concat([][]string{header}, rows) {
		for i, cell := range row {
			width[i] = max(width[i], len(cell))
		}
	}
	for _, row := range all {
		var b strings.Builder
		for i, cell := range row {
			switch {
			case i == len(row)-1 && left[i]:
				b.WriteString(cell)
			case left[i]:
				fmt.Fprintf(&b, "%-*s ", width[i], cell)
			case i == len(row)-1:
				fmt.Fprintf(&b, "%*s", width[i], cell)
			default:
				fmt.Fprintf(&b, "%*s ", width[i], cell)
			}
		}
		p.Printf("%s\n", b.String())
	}
}

// bsdStarted formats a start time as BSD ps's STARTED column: the time if
// within a day, the weekday and hour within a week, else the date.
func bsdStarted(t, now time.Time) string {
	switch age := now.Sub(t); {
	case age < 24*time.Hour:
		return fmt.Sprintf("%2d:%02d%s", (t.Hour()+11)%12+1, t.Minute(), t.Format("PM"))
	case age < 7*24*time.Hour:
		return t.Format("Mon03PM")
	default:
		return fmt.Sprintf("%2d%s", t.Day(), t.Format("Jan06"))
	}
}

// BSDW returns BSD w(1): the uptime line, then the login if the session
// has a terminal. tty is how w names the pty, and fromWidth the width of
// its FROM column.
func BSDW(h *Host, tty string, fromWidth int, idle string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		users := Users(p)
		p.Printf("%s\n", UptimeLineFor(h, p, users))
		p.Printf("USER    TTY %-*s LOGIN@  IDLE WHAT\n", fromWidth, "FROM")
		if users > 0 {
			p.Printf("%-7s %-3s %-*s %s %5s w\n", p.Sh.FS.User, tty, fromWidth, h.From(p), h.Login(p).Format("3:04PM"), idle)
		}
		return 0
	}
}

// BSDHostname returns BSD hostname(1), which prints the name as set (fully
// qualified when fqdn), or with -s only its first label.
func BSDHostname(h *Host, fqdn bool) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		name := h.Hostname
		if fqdn && h.Domain != "" && !slices.Contains(p.Args[1:], "-s") {
			name += "." + h.Domain
		}
		p.Printf("%s\n", name)
		return 0
	}
}

// LoginProcs returns the session's own processes: its shell sh, shown as
// the login shell loginArgs when interactive, and the command now running.
func LoginProcs(p *shell.Proc, tt BSDTTY, sh, loginArgs string, vszKB, rssKB int) []Proc {
	tty, args, stat := tt.Of(p), sh, "R"
	if p.Sh.TTY != nil {
		args = loginArgs
	}
	if p.Sh.OnTerminal() {
		stat = "R+"
	}
	return []Proc{
		{
			Start: p.Sh.Login, User: p.Sh.FS.User, TTY: tty, Stat: "Ss", Cmd: sh, Args: args,
			CPU: 30 * time.Millisecond, PID: p.Sh.PID, VSZKB: vszKB, RSSKB: rssKB,
		},
		{
			Start: time.Now(), User: p.Sh.FS.User, TTY: tty, Stat: stat, Cmd: path.Base(p.Path), Args: strings.Join(p.Args, " "),
			PID: p.PID, PPID: p.Sh.PID, VSZKB: vszKB * 9 / 10, RSSKB: rssKB * 4 / 5,
		},
	}
}
