package unixcmd

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// psKey is one procps-ng output format specifier: its default header, its
// width, and whether it is right-aligned. A width of -1 means the PID width.
type psKey struct {
	value  func(c *psCtx, r *Proc) string
	header string
	width  int
	right  bool
}

func pk(header string, width int, right bool, value func(c *psCtx, r *Proc) string) psKey {
	return psKey{value: value, header: header, width: width, right: right}
}

// psCtx is what custom-format values are computed from.
type psCtx struct {
	h     *Host
	users map[string]env.User
	now   time.Time
	mem   Memory
}

func (c *psCtx) elapsed(r *Proc) time.Duration {
	start := r.Start
	if start.IsZero() {
		start = c.h.Boot
	}
	return max(c.now.Sub(start), 0)
}

func (c *psCtx) start(r *Proc) time.Time {
	if r.Start.IsZero() {
		return c.h.Boot.In(c.h.zone())
	}
	return r.Start.In(c.h.zone())
}

// psKeys is procps-ng 4's format table, for the specifiers bots ask for.
var psKeys = map[string]psKey{
	"pid":     pk("PID", -1, true, func(_ *psCtx, r *Proc) string { return strconv.Itoa(r.PID) }),
	"ppid":    pk("PPID", -1, true, func(_ *psCtx, r *Proc) string { return strconv.Itoa(r.PPID) }),
	"pgid":    pk("PGID", -1, true, func(_ *psCtx, r *Proc) string { return strconv.Itoa(r.PID) }),
	"sid":     pk("SID", -1, true, func(_ *psCtx, r *Proc) string { return strconv.Itoa(r.PID) }),
	"lwp":     pk("LWP", -1, true, func(_ *psCtx, r *Proc) string { return strconv.Itoa(r.PID) }),
	"user":    pk("USER", 8, false, func(_ *psCtx, r *Proc) string { return psUser(r.User) }),
	"euser":   pk("EUSER", 8, false, func(_ *psCtx, r *Proc) string { return psUser(r.User) }),
	"ruser":   pk("RUSER", 8, false, func(_ *psCtx, r *Proc) string { return psUser(r.User) }),
	"uid":     pk("UID", 5, true, func(c *psCtx, r *Proc) string { return strconv.Itoa(c.users[r.User].UID) }),
	"gid":     pk("GID", 5, true, func(c *psCtx, r *Proc) string { return strconv.Itoa(c.users[r.User].GID) }),
	"group":   pk("GROUP", 8, false, func(c *psCtx, r *Proc) string { return psUser(cmpOr(c.users[r.User].Group, r.User)) }),
	"comm":    pk("COMMAND", 15, false, func(_ *psCtx, r *Proc) string { return psComm(r) }),
	"ucomm":   pk("COMMAND", 15, false, func(_ *psCtx, r *Proc) string { return psComm(r) }),
	"ucmd":    pk("CMD", 15, false, func(_ *psCtx, r *Proc) string { return psComm(r) }),
	"fname":   pk("COMMAND", 8, false, func(_ *psCtx, r *Proc) string { return truncate(psComm(r), 8) }),
	"args":    pk("COMMAND", 27, false, func(_ *psCtx, r *Proc) string { return r.Args }),
	"command": pk("COMMAND", 27, false, func(_ *psCtx, r *Proc) string { return r.Args }),
	"cmd":     pk("CMD", 27, false, func(_ *psCtx, r *Proc) string { return r.Args }),
	"etime":   pk("ELAPSED", 11, true, func(c *psCtx, r *Proc) string { return psEtime(c.elapsed(r)) }),
	"etimes":  pk("ELAPSED", 7, true, func(c *psCtx, r *Proc) string { return strconv.Itoa(int(c.elapsed(r) / time.Second)) }),
	"lstart": pk("STARTED", 24, true, func(c *psCtx, r *Proc) string {
		return c.start(r).Format("Mon Jan _2 15:04:05 2006")
	}),
	"stime":      pk("STIME", 5, false, func(c *psCtx, r *Proc) string { return c.h.psStart(r.Start) }),
	"start_time": pk("START", 5, false, func(c *psCtx, r *Proc) string { return c.h.psStart(r.Start) }),
	"start": pk("STARTED", 8, true, func(c *psCtx, r *Proc) string {
		if c.elapsed(r) < 24*time.Hour {
			return c.start(r).Format("15:04:05")
		}
		return c.start(r).Format("Jan 02")
	}),
	"bsdstart": pk("START", 6, true, func(c *psCtx, r *Proc) string {
		if c.elapsed(r) < 24*time.Hour {
			return c.start(r).Format("15:04")
		}
		return c.start(r).Format("Jan 02")
	}),
	"time":    pk("TIME", 8, true, func(_ *psCtx, r *Proc) string { return hms(r.CPU) }),
	"cputime": pk("TIME", 8, true, func(_ *psCtx, r *Proc) string { return hms(r.CPU) }),
	"bsdtime": pk("TIME", 6, true, func(_ *psCtx, r *Proc) string {
		return fmt.Sprintf("%d:%02d", int(r.CPU/time.Minute), int(r.CPU%time.Minute/time.Second))
	}),
	"%cpu":  pk("%CPU", 4, true, psPCPU),
	"pcpu":  pk("%CPU", 4, true, psPCPU),
	"%mem":  pk("%MEM", 4, true, psPMem),
	"pmem":  pk("%MEM", 4, true, psPMem),
	"rss":   pk("RSS", 5, true, func(_ *psCtx, r *Proc) string { return strconv.Itoa(r.RSSKB) }),
	"rsz":   pk("RSZ", 5, true, func(_ *psCtx, r *Proc) string { return strconv.Itoa(r.RSSKB) }),
	"vsz":   pk("VSZ", 6, true, func(_ *psCtx, r *Proc) string { return strconv.Itoa(r.VSZKB) }),
	"vsize": pk("VSZ", 6, true, func(_ *psCtx, r *Proc) string { return strconv.Itoa(r.VSZKB) }),
	"sz":    pk("SZ", 5, true, func(_ *psCtx, r *Proc) string { return strconv.Itoa(r.VSZKB / 4) }),
	"tty":   pk("TT", 8, false, func(_ *psCtx, r *Proc) string { return r.TTY }),
	"tt":    pk("TT", 8, false, func(_ *psCtx, r *Proc) string { return r.TTY }),
	"tname": pk("TTY", 8, false, func(_ *psCtx, r *Proc) string { return r.TTY }),
	"stat":  pk("STAT", 4, false, func(_ *psCtx, r *Proc) string { return r.Stat }),
	"state": pk("S", 1, false, func(_ *psCtx, r *Proc) string { return truncate(r.Stat, 1) }),
	"s":     pk("S", 1, false, func(_ *psCtx, r *Proc) string { return truncate(r.Stat, 1) }),
	"nlwp":  pk("NLWP", 4, true, func(_ *psCtx, _ *Proc) string { return "1" }),
	"ni":    pk("NI", 3, true, func(_ *psCtx, r *Proc) string { return strconv.Itoa(r.NI) }),
	"nice":  pk("NI", 3, true, func(_ *psCtx, r *Proc) string { return strconv.Itoa(r.NI) }),
	"pri":   pk("PRI", 3, true, func(_ *psCtx, _ *Proc) string { return "19" }),
	"psr":   pk("PSR", 3, true, func(_ *psCtx, _ *Proc) string { return "0" }),
	"c":     pk("C", 2, true, func(_ *psCtx, _ *Proc) string { return "0" }),
	"cls":   pk("CLS", 3, true, func(_ *psCtx, _ *Proc) string { return "TS" }),
	"wchan": pk("WCHAN", 6, false, func(_ *psCtx, _ *Proc) string { return "-" }),
	"f": pk("F", 1, true, func(_ *psCtx, r *Proc) string {
		if r.User == "root" {
			return "4" // used superuser privileges
		}
		return "0"
	}),
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// psComm is the kernel's comm: the program name cut to 15 bytes, or a kernel
// thread's whole name.
func psComm(r *Proc) string {
	if r.PID == 2 || r.PPID == 2 {
		return r.Cmd
	}
	return truncate(r.Cmd, 15)
}

func psPCPU(c *psCtx, r *Proc) string {
	return fmt.Sprintf("%.1f", 100*r.CPU.Seconds()/max(c.elapsed(r).Seconds(), 1))
}

func psPMem(c *psCtx, r *Proc) string {
	return fmt.Sprintf("%.1f", float64(r.RSSKB)*100/float64(max(c.mem.TotalKB, 1)))
}

// psEtime formats elapsed time as procps etime: [[dd-]hh:]mm:ss.
func psEtime(d time.Duration) string {
	s := int(d / time.Second)
	days, hours, mins, secs := s/86400, s%86400/3600, s%3600/60, s%60
	switch {
	case days > 0:
		return fmt.Sprintf("%02d-%02d:%02d:%02d", days, hours, mins, secs)
	case hours > 0:
		return fmt.Sprintf("%02d:%02d:%02d", hours, mins, secs)
	default:
		return fmt.Sprintf("%02d:%02d", mins, secs)
	}
}

// psColumn is one column of a user-defined format.
type psColumn struct {
	header string
	key    psKey
	width  int
}

// psSpec is one keyword of a -o list: its name and any =HEADER.
type psSpec struct {
	name, header string
	renamed      bool // a =HEADER was given, perhaps empty
}

// psSpecs splits -o arguments, which may be comma- or space-separated, into
// keywords. A =HEADER runs to the end of its argument, commas included, as
// in procps and FreeBSD ps, unless it is empty: "pid=,comm=" is two.
func psSpecs(args []string) []psSpec {
	var specs []psSpec
	for _, arg := range args {
		for arg != "" {
			sp := psSpec{}
			var rest string
			sp.name, rest, _ = strings.Cut(arg, ",")
			if i := strings.IndexByte(sp.name, '='); i >= 0 {
				sp.name, sp.header, sp.renamed = sp.name[:i], arg[i+1:], true
				rest = ""
				if after, ok := strings.CutPrefix(sp.header, ","); ok {
					sp.header, rest = "", after
				}
			}
			arg = rest
			names := strings.Fields(sp.name)
			for i, name := range names {
				if i < len(names)-1 { // "pid comm=X": only the last is renamed
					specs = append(specs, psSpec{name: name})
					continue
				}
				sp.name = name
				specs = append(specs, sp)
			}
		}
	}
	return specs
}

// parsePSFormat parses procps -o specifiers, which may carry a :WIDTH,
// returning the name of the first one procps does not know.
func parsePSFormat(specs []string, pidW int) (cols []psColumn, bad string) {
	for _, sp := range psSpecs(specs) {
		name, w, _ := strings.Cut(sp.name, ":")
		width, _ := strconv.Atoi(w) //nolint:errcheck // a missing or bad width is the default
		key, ok := psKeys[strings.ToLower(name)]
		if !ok {
			return nil, name
		}
		if width <= 0 {
			width = key.width
			if width < 0 {
				width = pidW
			}
		}
		if !sp.renamed {
			sp.header = key.header
		}
		cols = append(cols, psColumn{key: key, header: sp.header, width: width})
	}
	return cols, ""
}

// printPSFormat prints rows in a user-defined format, as procps does: the
// last column unpadded when it is left-aligned, and no header line when
// every header is empty. Lines are cut to width, if it is positive.
func printPSFormat(p *shell.Proc, c *psCtx, cols []psColumn, rows []Proc, headers bool, width int) {
	line := func(cell func(col *psColumn) string) {
		var b strings.Builder
		for i := range cols {
			col := &cols[i]
			v := cell(col)
			if i > 0 {
				b.WriteByte(' ')
			}
			switch {
			case col.key.right:
				fmt.Fprintf(&b, "%*s", col.width, v)
			case i == len(cols)-1:
				b.WriteString(v)
			default:
				fmt.Fprintf(&b, "%-*s", col.width, v)
			}
		}
		text := b.String()
		if width > 0 && len(text) > width {
			text = text[:width]
		}
		p.Printf("%s\n", text)
	}
	if headers && strings.Join(headersOf(cols), "") != "" {
		line(func(col *psColumn) string { return col.header })
	}
	for i := range rows {
		r := &rows[i]
		line(func(col *psColumn) string { return col.key.value(c, r) })
	}
}

func headersOf(cols []psColumn) []string {
	hs := make([]string, len(cols))
	for i := range cols {
		hs[i] = cols[i].header
	}
	return hs
}

// psUsers maps account names to their /etc/passwd entries.
func psUsers(p *shell.Proc) map[string]env.User {
	passwd, _ := p.Sh.FS.ReadFile("/etc/passwd") //nolint:errcheck // no file means no names
	group, _ := p.Sh.FS.ReadFile("/etc/group")   //nolint:errcheck // as above
	m := make(map[string]env.User)
	for _, u := range env.ParsePasswdUsers(string(passwd), string(group)) {
		m[u.Name] = u
	}
	return m
}

// procpsUsage is procps-ng's reply to an option or format it rejects.
const procpsUsage = "\nUsage:\n ps [options]\n\n Try 'ps --help <simple|list|output|threads|misc|all>'\n" +
	"  or 'ps --help <s|l|o|t|m|a>'\n for additional help text.\n\nFor more details see ps(1)."
