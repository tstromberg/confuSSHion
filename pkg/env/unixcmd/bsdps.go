package unixcmd

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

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
	if p.Sh.TTY == nil {
		return t.None
	}
	return t.Session
}

// BSDPS returns 4.4BSD-derived ps(1) as FreeBSD, OpenBSD, and NetBSD ship
// it. Options may omit the dash: a lists every user's processes, x adds
// those without a terminal (A is both), and u selects the user format. As
// in BSD ps, each column is as wide as its widest value.
func BSDPS(h *Host, memKB int, tt BSDTTY, procs Procs) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		var all, noTTY, user bool
		for _, arg := range p.Args[1:] {
			for _, c := range strings.TrimPrefix(arg, "-") {
				switch c {
				case 'a':
					all = true
				case 'x':
					noTTY = true
				case 'A':
					all, noTTY = true, true
				case 'u':
					user = true
				default: // e, w, and the rest change nothing shown here
				}
			}
		}
		var rows [][]string
		now := h.Now()
		for _, r := range procs(p) { //nolint:gocritic // each row is read once
			if !all && r.User != p.Sh.FS.User || !noTTY && r.TTY == tt.None {
				continue
			}
			start := r.Start
			if start.IsZero() {
				start = h.Boot
			}
			cpuTime := topTime(r.CPU)
			if !user {
				rows = append(rows, []string{strconv.Itoa(r.PID), r.TTY, r.Stat, cpuTime, r.Args})
				continue
			}
			cpu := 100 * float64(r.CPU) / float64(max(now.Sub(start), time.Second))
			rows = append(rows, []string{
				r.User, strconv.Itoa(r.PID), fmt.Sprintf("%.1f", cpu),
				fmt.Sprintf("%.1f", float64(r.RSSKB)*100/float64(max(memKB, 1))),
				strconv.Itoa(r.VSZKB), strconv.Itoa(r.RSSKB), r.TTY, r.Stat,
				bsdStarted(start.In(h.zone()), now), cpuTime, r.Args,
			})
		}
		header := []string{"PID", tt.Header, "STAT", "TIME", "COMMAND"}
		left := []bool{false, true, true, false, true}
		if user {
			header = []string{"USER", "PID", "%CPU", "%MEM", "VSZ", "RSS", tt.Header, "STAT", "STARTED", "TIME", "COMMAND"}
			left = []bool{true, false, false, false, false, false, true, true, true, false, true}
		}
		printColumns(p, header, left, rows)
		return 0
	}
}

// printColumns prints rows under header, each column as wide as its widest
// cell; the last column is not padded. USER is at least eight wide, the
// length of a traditional login name.
func printColumns(p *shell.Proc, header []string, left []bool, rows [][]string) {
	width := make([]int, len(header))
	if header[0] == "USER" {
		width[0] = 8
	}
	for _, row := range slices.Concat([][]string{header}, rows) {
		for i, cell := range row {
			width[i] = max(width[i], len(cell))
		}
	}
	for _, row := range slices.Concat([][]string{header}, rows) {
		var b strings.Builder
		for i, cell := range row {
			switch {
			case i == len(row)-1:
				b.WriteString(cell)
			case left[i]:
				fmt.Fprintf(&b, "%-*s ", width[i], cell)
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
		p.Printf("%s\n", UptimeLine(h, users))
		p.Printf("USER    TTY %-*s LOGIN@  IDLE WHAT\n", fromWidth, "FROM")
		if users > 0 {
			p.Printf("%-7s %-3s %-*s %s %5s w\n", p.Sh.FS.User, tty, fromWidth, h.From(p), h.Now().Format("3:04PM"), idle)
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
		args, stat = loginArgs, "R+"
	}
	now := time.Now()
	return []Proc{
		{
			Start: now, User: p.Sh.FS.User, TTY: tty, Stat: "Ss", Cmd: sh, Args: args,
			CPU: 30 * time.Millisecond, PID: p.Sh.PID, VSZKB: vszKB, RSSKB: rssKB,
		},
		{
			Start: now, User: p.Sh.FS.User, TTY: tty, Stat: stat, Cmd: path.Base(p.Path), Args: strings.Join(p.Args, " "),
			PID: p.PID, PPID: p.Sh.PID, VSZKB: vszKB * 9 / 10, RSSKB: rssKB * 4 / 5,
		},
	}
}
