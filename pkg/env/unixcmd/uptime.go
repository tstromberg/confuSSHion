package unixcmd

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

const procpsNGUptimeUsage = `
Usage:
 uptime [options]

Options:
 -p, --pretty   show uptime in pretty format
 -h, --help     display this help and exit
 -s, --since    system up since
 -V, --version  output version information and exit

For more details see uptime(1).
`

// Uptime returns uptime(1) for h's lineage.
func Uptime(h *Host) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		switch h.Style {
		case Linux:
			return procpsNGUptime(h, p)
		case LinuxLegacy:
			// procps 3.2.x has no getopt: no arguments, -V, or usage.
			switch {
			case len(p.Args) == 1:
			case len(p.Args) == 2 && p.Args[1] == "-V":
				p.Printf("procps version %s\n", h.Procps)
				return 0
			default:
				p.Errorf("usage: uptime [-V]\n    -V    display version")
				return 1
			}
		default:
			for _, arg := range p.Args[1:] {
				if len(arg) > 1 && arg[0] == '-' {
					p.Errorf(h.BadFlag, arg[1])
					return 1
				}
			}
		}
		p.Printf("%s\n", UptimeLineFor(h, p, Users(p)))
		return 0
	}
}

// procpsNGUptime handles procps-ng uptime(1), whose options act in the
// order given, as getopt delivers them.
func procpsNGUptime(h *Host, p *shell.Proc) int {
	for _, arg := range p.Args[1:] {
		var opts []string
		switch {
		case strings.HasPrefix(arg, "--"):
			opts = []string{arg}
		case len(arg) > 1 && arg[0] == '-':
			for _, c := range arg[1:] {
				opts = append(opts, "-"+string(c))
			}
		default:
			p.Errorf("%s", strings.TrimSuffix(procpsNGUptimeUsage, "\n"))
			return 1
		}
		for _, o := range opts {
			switch o {
			case "-p", "--pretty":
				p.Printf("%s\n", PrettyUptime(h.Up()))
				return 0
			case "-s", "--since":
				p.Printf("%s\n", h.Boot.In(h.zone()).Format(time.DateTime))
				return 0
			case "-h", "--help":
				p.Printf("%s", procpsNGUptimeUsage)
				return 0
			case "-V", "--version":
				p.Printf("uptime from procps-ng %s\n", h.Procps)
				return 0
			default:
			}
			if strings.HasPrefix(o, "--") {
				p.Errorf("uptime: unrecognized option '%s'\n%s", o, strings.TrimSuffix(procpsNGUptimeUsage, "\n"))
			} else {
				p.Errorf("uptime: invalid option -- '%s'\n%s", o[1:], strings.TrimSuffix(procpsNGUptimeUsage, "\n"))
			}
			return 1
		}
	}
	p.Printf("%s\n", UptimeLineFor(h, p, Users(p)))
	return 0
}

// UptimeLine returns the first line of uptime(1) and w(1) in h's lineage,
// with users sessions logged in.
// UptimeLineFor reports the load visible to the caller.
func UptimeLineFor(h *Host, p *shell.Proc, users int) string {
	return uptimeLineWithLoad(h, users, h.LoadFor(p.Sh.FS))
}

func UptimeLine(h *Host, users int) string {
	return uptimeLineWithLoad(h, users, h.CurrentLoad())
}

func uptimeLineWithLoad(h *Host, users int, l [3]float64) string {
	now := h.Now()
	up := h.Up()
	days := int(up / (24 * time.Hour))
	hrs := int(up % (24 * time.Hour) / time.Hour)
	mins := int(up % time.Hour / time.Minute)
	var b strings.Builder
	switch h.Style {
	case Linux, LinuxLegacy:
		// procps sprint_uptime.
		fmt.Fprintf(&b, " %s up ", now.Format(time.TimeOnly))
		if days > 0 {
			fmt.Fprintf(&b, "%d %s, ", days, plural(days, "day", "days"))
		}
		if hrs > 0 {
			fmt.Fprintf(&b, "%2d:%02d, ", hrs, mins)
		} else {
			fmt.Fprintf(&b, "%d min, ", mins)
		}
		noun := plural(users, "user", "users")
		if users == 0 && h.NoUser != "" {
			noun = h.NoUser
		}
		fmt.Fprintf(&b, "%2d %s,  load average: %.2f, %.2f, %.2f", users, noun, l[0], l[1], l[2])
	case BSD, BSD43, Darwin:
		// w.c pr_header, which each BSD prints a little differently.
		switch h.Style {
		case BSD43:
			fmt.Fprintf(&b, " %s  up", clock12(now, "am", "pm"))
		case Darwin:
			fmt.Fprintf(&b, "%2d:%02d  up", now.Hour(), now.Minute()) // strftime %k:%M
		default:
			fmt.Fprintf(&b, "%s  up", clock12(now, "AM", "PM"))
		}
		if days > 0 {
			fmt.Fprintf(&b, " %d %s,", days, plural(days, "day", "days"))
		}
		switch {
		case hrs > 0 && mins > 0:
			fmt.Fprintf(&b, " %2d:%02d,", hrs, mins)
		case hrs > 0:
			fmt.Fprintf(&b, " %d %s,", hrs, plural(hrs, "hr", "hrs"))
		default:
			fmt.Fprintf(&b, " %d %s,", mins, plural(mins, "min", "mins"))
		}
		u := plural(users, "user", "users")
		switch h.Style {
		case BSD43:
			fmt.Fprintf(&b, "  %d %s,  load average: %.2f, %.2f, %.2f", users, u, l[0], l[1], l[2])
		case Darwin:
			fmt.Fprintf(&b, " %d %s, load averages: %.2f %.2f %.2f", users, u, l[0], l[1], l[2])
		default:
			fmt.Fprintf(&b, " %d %s, load averages: %.2f, %.2f, %.2f", users, u, l[0], l[1], l[2])
		}
	case SysV:
		fmt.Fprintf(&b, " %s  up", clock12(now, "am", "pm"))
		if days > 0 {
			fmt.Fprintf(&b, " %d day(s),", days)
		}
		switch {
		case hrs > 0 && mins > 0:
			fmt.Fprintf(&b, " %2d:%02d,", hrs, mins)
		case hrs > 0:
			fmt.Fprintf(&b, " %d hr(s),", hrs)
		default:
			fmt.Fprintf(&b, " %d min(s),", mins)
		}
		fmt.Fprintf(&b, "  %d %s,  load average: %.2f, %.2f, %.2f", users, plural(users, "user", "users"), l[0], l[1], l[2])
	default:
	}
	return b.String()
}

// PrettyUptime formats d as procps-ng uptime -p does, such as
// "up 3 weeks, 6 days, 9 hours, 3 minutes".
func PrettyUptime(d time.Duration) string {
	d = max(d, time.Minute)
	totalDays := int(d / (24 * time.Hour))
	weeks, days := totalDays/7, totalDays%7
	hrs := int(d % (24 * time.Hour) / time.Hour)
	mins := int(d % time.Hour / time.Minute)
	var parts []string
	for _, u := range []struct {
		one, other string
		n          int
	}{{"week", "weeks", weeks}, {"day", "days", days}, {"hour", "hours", hrs}} {
		if u.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", u.n, plural(u.n, u.one, u.other)))
		}
	}
	if mins > 0 || len(parts) == 0 {
		parts = append(parts, fmt.Sprintf("%d %s", mins, plural(mins, "minute", "minutes")))
	}
	return "up " + strings.Join(parts, ", ")
}

// W returns GNU/Linux procps w(1).
func W(h *Host) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		// -i/--ip-addr also turns FROM on; From always reports an address.
		showFrom, header, short := true, true, false
		for _, arg := range p.Args[1:] {
			switch arg {
			case "--ip-addr":
				showFrom = true
				continue
			case "--from":
				showFrom = !showFrom
				continue
			case "--no-header":
				header = false
				continue
			case "--short":
				short = true
				continue
			default:
			}
			if len(arg) < 2 || arg[0] != '-' || arg[1] == '-' {
				continue // a user name to filter by; ours is the only session
			}
			for _, c := range arg[1:] {
				switch c {
				case 'f':
					showFrom = !showFrom
				case 'i':
					showFrom = true
				case 'h':
					header = false
				case 's':
					short = true
				default:
				}
			}
		}
		users := Users(p)
		if header {
			p.Printf("%s\n", UptimeLineFor(h, p, users))
			cols := "USER     TTY      "
			if showFrom {
				cols += "FROM             "
			}
			if h.Style == LinuxLegacy && showFrom {
				cols += " "
			}
			switch {
			case short:
				cols += " IDLE WHAT"
			case h.Style == Linux && !strings.HasPrefix(h.Procps, "3."):
				cols += " LOGIN@   IDLE   JCPU   PCPU  WHAT"
			default:
				cols += " LOGIN@   IDLE   JCPU   PCPU WHAT"
			}
			p.Printf("%s\n", cols)
		}
		if users == 0 {
			return 0
		}
		line := fmt.Sprintf("%-8s %-8s ", p.Sh.LoginUser, h.tty())
		if showFrom {
			line += fmt.Sprintf("%-16s ", h.From(p))
		}
		if short {
			p.Printf("%s  0.00s w\n", line)
			return 0
		}
		p.Printf("%s%s    0.00s  0.01s  0.00s w\n", line, h.Login(p).Format("15:04"))
		return 0
	}
}

// Who returns who(1) for h's lineage.
func Who(h *Host) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		boot := false
		for _, a := range p.Args[1:] {
			boot = boot || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a, 'b') || a == "--boot"
		}
		if h.Style == SysV {
			if h.sysvWho(p) {
				return 0
			}
		}
		bsd := h.Style == BSD || h.Style == Darwin
		if boot && bsd && h.Who == Who44BSD {
			p.Errorf("who: illegal option -- b\nusage: who [file]\n       who am i")
			return 1
		}
		if boot && h.Style != BSD43 { // 4.3BSD's who reads its argument as a utmp file
			// The utmp boot record is written moments after the kernel starts.
			t := h.Boot.Add(17 * time.Second).In(h.zone())
			switch {
			case bsd && h.Who == WhoFreeBSD:
				p.Printf("%-16s %-12s %-12s \n", "", "system boot", t.Format("Jan _2 15:04"))
			case bsd:
				p.Printf("%-8s %-8s %s \n", "reboot", "~", t.Format("Jan _2 15:04"))
			case h.Style == SysV:
				p.Printf("   .       system boot  %s\n", t.Format("Jan _2 15:04"))
			default:
				p.Printf("         system boot  %s\n", t.Format("2006-01-02 15:04"))
			}
			return 0
		}
		if Users(p) == 0 {
			return 0
		}
		login := h.Login(p)
		switch {
		case h.Style == BSD43:
			p.Printf("%-8s %-8s %s\t(%s)\n", p.Sh.LoginUser, h.tty(), login.Format("Jan _2 15:04"), h.From(p))
		case bsd && h.Who == WhoFreeBSD:
			p.Printf("%-16s %-12s %-12s (%s)\n", p.Sh.LoginUser, h.tty(), login.Format("Jan _2 15:04"), h.From(p))
		case bsd && h.Who == WhoNetBSD:
			p.Printf("%-8s %-8s %s \t(%s)\n", p.Sh.LoginUser, h.tty(), login.Format("Jan _2 15:04"), h.From(p))
		case bsd:
			p.Printf("%-8s %-8s %s (%s)\n", p.Sh.LoginUser, h.tty(), login.Format("Jan _2 15:04"), h.From(p))
		default:
			p.Printf("%-8s %-12s %s (%s)\n", p.Sh.LoginUser, h.tty(), login.Format("2006-01-02 15:04"), h.From(p))
		}
		return 0
	}
}

// sysvWho answers the SVR4 who options that list utmp's non-login records:
// -r (run level), -q (names and a count) and -a (everything). It reports
// whether the arguments asked for any of them.
func (h *Host) sysvWho(p *shell.Proc) bool {
	var all, quick, run bool
	for _, a := range p.Args[1:] {
		if len(a) > 1 && a[0] == '-' {
			all = all || strings.ContainsRune(a, 'a')
			quick = quick || strings.ContainsRune(a, 'q')
			run = run || strings.ContainsRune(a, 'r')
		}
	}
	boot := h.Boot.In(h.zone())
	switch {
	case quick:
		names := ""
		if Users(p) > 0 {
			names = p.Sh.FS.User
		}
		p.Printf("%s\n# users=%d\n", names, Users(p))
	case all:
		p.Printf("   .       system boot  %s\n", boot.Add(17*time.Second).Format("Jan _2 15:04"))
		h.runLevel(p, boot)
		if Users(p) > 0 {
			p.Printf("%-8s   %-12s %s   .  %5d  (%s)\n", p.Sh.LoginUser, h.tty(), h.Login(p).Format("Jan _2 15:04"), p.Sh.PID, h.From(p))
		}
	case run:
		h.runLevel(p, boot)
	default:
		return false
	}
	return true
}

// runLevel prints utmp's run-level record: the state init entered at boot,
// how many times it has entered it, and the state before (S, single user).
func (h *Host) runLevel(p *shell.Proc, boot time.Time) {
	if h.RunLevel != 0 {
		p.Printf("   .       run-level %c  %s     %c      0  S\n", h.RunLevel, boot.Add(40*time.Second).Format("Jan _2 15:04"), h.RunLevel)
	}
}

// clock12 formats t as a space-padded 12-hour clock, like strftime's %l:%M%p.
func clock12(t time.Time, am, pm string) string {
	h, suffix := t.Hour()%12, am
	if t.Hour() >= 12 {
		suffix = pm
	}
	if h == 0 {
		h = 12
	}
	return fmt.Sprintf("%2d:%02d%s", h, t.Minute(), suffix)
}

func plural(n int, one, other string) string {
	if n == 1 {
		return one
	}
	return other
}
