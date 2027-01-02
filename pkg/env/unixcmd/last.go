package unixcmd

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// Last returns util-linux last(1): the sessions made from the client's
// address, the host's earlier ones that prior reports as of now, and the boot.
func Last(h *Host, prior func(now time.Time) []env.LoginRecord) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		limit, fullTimes, noHost := 0, false, false
		var names []string
		for i := 1; i < len(p.Args); i++ { // -n consumes the argument after it
			arg := p.Args[i]
			count, isCount := strings.CutPrefix(arg, "-")
			switch {
			case arg == "-n" || arg == "--limit":
				if i+1 >= len(p.Args) {
					p.Errorf("last: option requires an argument -- 'n'\nTry 'last --help' for more information.")
					return 1
				}
				i++
				count, isCount = p.Args[i], true
			case strings.HasPrefix(arg, "-n"):
				count = arg[2:]
			case !isCount:
				names = append(names, arg)
				continue
			case arg == "-F" || arg == "--fulltimes":
				fullTimes = true
				continue
			case arg == "-R" || arg == "--nohostname":
				noHost = true
				continue
			case count == "" || count[0] < '0' || count[0] > '9':
				continue // such as -i, -a, -w, and -x, which change little here
			default:
			}
			n, err := strconv.Atoi(count)
			if isCount && (err != nil || n < 0) {
				p.Errorf("last: failed to parse number: '%s'", count)
				return 1
			}
			limit = n
		}

		recs := slices.Concat(prior(h.Now()), env.Logins(p.Sh.FS))
		if p.Sh.OnTerminal() && !slices.ContainsFunc(recs, func(r env.LoginRecord) bool { return r.End.IsZero() }) {
			recs = append(recs, env.LoginRecord{User: p.Sh.LoginUser, From: h.From(p), Start: h.Login(p)})
		}
		slices.SortStableFunc(recs, func(a, b env.LoginRecord) int { return b.Start.Compare(a.Start) })

		layout, endLayout := "Mon Jan _2 15:04", "15:04"
		if fullTimes {
			layout, endLayout = "Mon Jan _2 15:04:05 2006", "Mon Jan _2 15:04:05 2006"
		}
		printed := 0
		row := func(user, line, from, rest string) {
			wanted := len(names) == 0 || slices.Contains(names, user) || slices.Contains(names, line)
			if !wanted || limit > 0 && printed >= limit {
				return
			}
			printed++
			if noHost {
				p.Printf("%-8.8s %-12.12s %s\n", user, line, rest)
				return
			}
			p.Printf("%-8.8s %-12.12s %-16.16s %s\n", user, line, from, rest)
		}
		for _, r := range recs {
			line := r.Line
			if line == "" {
				line = h.tty()
			}
			rest := r.Start.In(h.zone()).Format(layout)
			if r.End.IsZero() {
				rest += "   still logged in"
			} else {
				rest += " - " + r.End.In(h.zone()).Format(endLayout) + "  " + lastDuration(r.End.Sub(r.Start))
			}
			row(r.User, line, r.From, rest)
		}
		row("reboot", "system boot", h.Kernel.Release, h.Boot.In(h.zone()).Format(layout)+"   still running")
		p.Printf("\nwtmp begins %s\n", h.Boot.In(h.zone()).Format("Mon Jan _2 15:04:05 2006"))
		return 0
	}
}

// lastDuration formats a session's length as last does: (hh:mm) or
// (days+hh:mm).
func lastDuration(d time.Duration) string {
	mins := int(d / time.Minute)
	if days := mins / (24 * 60); days > 0 {
		return fmt.Sprintf("(%d+%02d:%02d)", days, mins/60%24, mins%60)
	}
	return fmt.Sprintf("(%02d:%02d)", mins/60, mins%60)
}

// Lastlog returns shadow's lastlog(8) over the same logins as Last.
func Lastlog(h *Host, prior func(now time.Time) []env.LoginRecord) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		want := ""
		for i := 1; i < len(p.Args)-1; i++ {
			if p.Args[i] == "-u" || p.Args[i] == "--user" {
				want = p.Args[i+1]
			}
		}
		recs := slices.Concat(prior(h.Now()), env.Logins(p.Sh.FS))
		if p.Sh.OnTerminal() {
			recs = append(recs, env.LoginRecord{User: p.Sh.LoginUser, From: h.From(p), Start: h.Login(p)})
		}
		latest := make(map[string]env.LoginRecord)
		for _, r := range recs {
			if r.Start.After(latest[r.User].Start) {
				latest[r.User] = r
			}
		}
		passwd, err := p.Sh.FS.ReadFile("/etc/passwd")
		if err != nil {
			return 1
		}
		p.Printf("%-16s %-8s %-16s %s\n", "Username", "Port", "From", "Latest")
		for line := range strings.Lines(string(passwd)) {
			name, _, _ := strings.Cut(strings.TrimSpace(line), ":")
			if name == "" || want != "" && name != want {
				continue
			}
			r, ok := latest[name]
			if !ok {
				p.Printf("%-16s                            **Never logged in**\n", name)
				continue
			}
			if r.Line == "" {
				r.Line = h.tty()
			}
			p.Printf("%-16s %-8s %-16s %s\n", name, r.Line, r.From, r.Start.In(h.zone()).Format("Mon Jan _2 15:04:05 -0700 2006"))
		}
		return 0
	}
}

// SimpleLast returns a compact util-linux last(1) command that lists the
// current session, one prior administrative login, and the boot record in
// h's time zone.
func SimpleLast(h *Host, defaultUser, priorUser string, priorAgo, priorDur time.Duration) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		user := p.Sh.FS.User
		if user == "" {
			user = defaultUser
		}
		if user == "" {
			user = "root"
		}
		zone := h.zone()
		now := time.Now().In(zone)
		priorStart := now.Add(-priorAgo)
		priorEnd := priorStart.Add(priorDur)
		p.Printf("%-8s pts/0        %-16s %s   still logged in\n", user, h.From(p), p.Sh.Login.In(zone).Format("Mon Jan _2 15:04"))
		p.Printf("%-8s pts/1        %-16s %s - %s  %s\n",
			priorUser, h.JumpIP, priorStart.Format("Mon Jan _2 15:04"), priorEnd.Format("15:04"), lastDuration(priorDur))
		p.Printf("reboot   system boot  %-16s %s   still running\n\nwtmp begins %s\n",
			h.Kernel.Release, h.Boot.In(zone).Format("Mon Jan _2 15:04"), h.Boot.In(zone).Format("Mon Jan _2 15:04:05 2006"))
		return 0
	}
}
