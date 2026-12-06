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

// PS returns procps ps(1) over procs. It handles the forms bots use: the
// default, UNIX -e/-A/-f, and BSD a/x/u.
func PS(h *Host, mem Memory, procs Procs) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		var all, bsd, user, full bool
		var only string // -u USER
		args := p.Args[1:]
		for i, arg := range args {
			if i > 0 && args[i-1] == "-u" {
				continue // the user list
			}
			opts, isBSD := strings.CutPrefix(arg, "-")
			isBSD = !isBSD
			if u := strings.IndexByte(opts, 'u'); !isBSD && u >= 0 {
				if u < len(opts)-1 {
					// "-aux": the user list "x" names no one, so procps
					// reads the whole word as BSD options.
					isBSD = true
				} else if i+1 < len(args) {
					only = args[i+1]
				}
			}
			bsd = bsd || isBSD
			for _, c := range opts {
				switch {
				case c == 'e' || c == 'A' || isBSD && (c == 'a' || c == 'x'):
					all = true
				case c == 'u' && isBSD:
					user = true
				case c == 'f' && !isBSD:
					full = true
				default:
				}
			}
		}
		tty := SessionTTY(p)
		var rows []Proc
		for _, r := range procs(p) { //nolint:gocritic // rows are copied into the selection anyway
			if only != "" && r.User == only || only == "" && (all || r.User == p.Sh.FS.User && r.TTY == tty) {
				rows = append(rows, r)
			}
		}
		w := pidWidth(h, p)
		switch {
		case user:
			p.Printf("%-8s %*s %%CPU %%MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n", "USER", w, "PID")
			for i := range rows {
				r := &rows[i]
				p.Printf("%-8s %*d  0.0 %4.1f %6d %5d %-8s %-4s %-5s %6s %s\n", psUser(r.User), w, r.PID,
					float64(r.RSSKB)*100/float64(max(mem.TotalKB, 1)), r.VSZKB, r.RSSKB, r.TTY, r.Stat,
					h.psStart(r.Start), fmt.Sprintf("%d:%02d", int(r.CPU/time.Minute), int(r.CPU%time.Minute/time.Second)), r.Args)
			}
		case bsd:
			p.Printf("%*s TTY      STAT   TIME COMMAND\n", w, "PID")
			for i := range rows {
				r := &rows[i]
				p.Printf("%*d %-8s %-4s %6s %s\n", w, r.PID, r.TTY, r.Stat,
					fmt.Sprintf("%d:%02d", int(r.CPU/time.Minute), int(r.CPU%time.Minute/time.Second)), r.Args)
			}
		case full:
			p.Printf("%-8s %*s %*s  C STIME TTY          TIME CMD\n", "UID", w, "PID", w, "PPID")
			for i := range rows {
				r := &rows[i]
				p.Printf("%-8s %*d %*d  0 %-5s %-8s %s %s\n", psUser(r.User), w, r.PID, w, r.PPID,
					h.psStart(r.Start), r.TTY, hms(r.CPU), r.Args)
			}
		default:
			p.Printf("%*s TTY          TIME CMD\n", w, "PID")
			for i := range rows {
				r := &rows[i]
				p.Printf("%*d %-8s %s %s\n", w, r.PID, r.TTY, hms(r.CPU), r.Cmd)
			}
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
