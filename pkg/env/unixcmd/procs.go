package unixcmd

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Proc is one row of a Linux process table.
type Proc struct {
	Start time.Time // zero means at boot
	User  string
	TTY   string // "?" for daemons
	Stat  string // "Ss", "R+", ...
	Cmd   string // comm, as top shows it
	Args  string // full command line
	CPU   time.Duration
	PID   int
	PPID  int
	VSZKB int
	RSSKB int
}

// Procs lists the processes a session sees, its own shell included.
type Procs func(p *shell.Proc) []Proc

// SessionTTY returns the terminal of the session running p: "pts/0" for an
// interactive login, "?" for a non-interactive exec.
func SessionTTY(p *shell.Proc) string {
	if p.Sh.TTY == nil {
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
	pids, ppids map[int]bool
	cmds, users map[string]bool
	bad         string // an option procps rejects
	format      []string
	sel         bool // a -p, -C, --ppid, or -u selection was given
	all, bsd    bool
	user, full  bool
	noHeader    bool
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
			case name == "forest" || name == "headers":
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
			case c == 'e' || c == 'A' || bsd && (c == 'a' || c == 'x'):
				o.all = true
			case c == 'u' && bsd:
				o.user = true
			case c == 'u' || c == 'U':
				o.addList("u", rest())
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
		var rows []Proc
		for _, r := range procs(p) { //nolint:gocritic // rows are copied into the selection anyway
			picked := o.pids[r.PID] || o.ppids[r.PPID] || o.cmds[r.Cmd] || o.users[r.User]
			if o.all || picked || !o.sel && r.User == p.Sh.FS.User && r.TTY == tty {
				rows = append(rows, r)
			}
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
		printPSFormat(p, &psCtx{h: h, now: time.Now(), mem: mem, users: psUsers(p)}, cols, rows, !o.noHeader)
		if o.sel && len(rows) == 0 {
			return 1
		}
		return 0
	}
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

// Top returns procps top(1) over procs, printing one screen.
func Top(h *Host, mem Memory, procs Procs) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		if !TopTTY(p) {
			return 1
		}
		rows := procs(p)
		cache := mem.BuffersKB + mem.CachedKB
		used := mem.TotalKB - mem.FreeKB - cache
		p.Printf("top -%s\n", UptimeLine(h, Users(p)))
		p.Printf("Tasks: %3d total,   1 running, %3d sleeping,   0 stopped,   0 zombie\n", len(rows), len(rows)-1)
		w := pidWidth(h, p)
		if h.Style == LinuxLegacy {
			p.Printf("Cpu(s):  0.3%%us,  0.1%%sy,  0.0%%ni, 99.6%%id,  0.0%%wa,  0.0%%hi,  0.0%%si,  0.0%%st\n")
			p.Printf("Mem:  %8dk total, %8dk used, %8dk free, %8dk buffers\n",
				mem.TotalKB, mem.TotalKB-mem.FreeKB, mem.FreeKB, mem.BuffersKB)
			p.Printf("Swap: %8dk total, %8dk used, %8dk free, %8dk cached\n\n",
				mem.SwapTotalKB, mem.SwapTotalKB-mem.SwapFreeKB, mem.SwapFreeKB, mem.CachedKB)
			p.Printf("%*s USER      PR  NI  VIRT  RES  SHR S %%CPU %%MEM    TIME+  COMMAND\n", w, "PID")
			for i := range rows {
				r := &rows[i]
				p.Printf("%*d %-9s 20   0 %5s %4s %4s %s %4.1f %4.1f %9s %s\n", w, r.PID, psUser(r.User),
					topKB(r.VSZKB, 5), topKB(r.RSSKB, 4), topKB(r.RSSKB/2, 4), r.Stat[:1],
					0.0, float64(r.RSSKB)*100/float64(max(mem.TotalKB, 1)), topTime(r.CPU), r.Cmd)
			}
			return 0
		}
		mib := func(kb int) float64 { return float64(kb) / 1024 }
		p.Printf("%%Cpu(s):  0.6 us,  0.3 sy,  0.0 ni, 99.1 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n")
		p.Printf("MiB Mem : %8.1f total, %8.1f free, %8.1f used, %8.1f buff/cache\n",
			mib(mem.TotalKB), mib(mem.FreeKB), mib(used), mib(cache))
		p.Printf("MiB Swap: %8.1f total, %8.1f free, %8.1f used. %8.1f avail Mem\n\n",
			mib(mem.SwapTotalKB), mib(mem.SwapFreeKB), mib(mem.SwapTotalKB-mem.SwapFreeKB), mib(mem.AvailableKB))
		p.Printf("%*s USER      PR  NI    VIRT    RES    SHR S  %%CPU  %%MEM     TIME+ COMMAND\n", w, "PID")
		for i := range rows {
			r := &rows[i]
			p.Printf("%*d %-9s 20   0 %7d %6d %6d %s   0.0 %5.1f %9s %s\n", w, r.PID, psUser(r.User),
				r.VSZKB, r.RSSKB, r.RSSKB/2, r.Stat[:1], float64(r.RSSKB)*100/float64(max(mem.TotalKB, 1)), topTime(r.CPU), r.Cmd)
		}
		return 0
	}
}

// topTime formats CPU time as top's TIME+ column: minutes:seconds.hundredths.
func topTime(d time.Duration) string {
	return fmt.Sprintf("%d:%02d.%02d", int(d/time.Minute), int(d%time.Minute/time.Second), int(d%time.Second/(10*time.Millisecond)))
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
	return strconv.Itoa(kb/(1024*1024)) + "g"
}

// Lscpu returns util-linux lscpu(1) printing lines; see PrintLscpu.
func Lscpu(lines []string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		PrintLscpu(p, lines)
		return 0
	}
}

// PrintLscpu prints util-linux lscpu output from its tree form. Since
// 2.38 lscpu draws the tree only on a terminal; piped or redirected, it
// prints flat names, without section headings, and either way pads the
// key column to two past its longest key.
func PrintLscpu(p *shell.Proc, lines []string) {
	if p.Terminal() {
		for _, l := range lines {
			p.Printf("%s\n", l)
		}
		return
	}
	type pair struct{ key, val string }
	var rows []pair
	width, section := 0, ""
	for _, l := range lines {
		key, val, _ := strings.Cut(strings.TrimLeft(l, " "), ":")
		val = strings.TrimLeft(val, " ")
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
		rows = append(rows, pair{key + ":", val})
		width = max(width, len(key)+1)
	}
	for _, r := range rows {
		p.Printf("%-*s %s\n", width+1, r.key, r.val)
	}
}
