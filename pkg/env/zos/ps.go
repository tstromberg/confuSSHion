package zos

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// process is a z/OS UNIX process as ps reports it.
type process struct {
	start                time.Time
	user, job, tty, args string
	pid, ppid            int
	cpu                  time.Duration
}

// processes returns every process of the system: the daemons, the
// caller's session, its background jobs, and the ps itself.
func (e *Env) processes(p *shell.Proc) []process {
	var out []process
	for _, d := range daemons() {
		out = append(out, process{
			user: d.user, job: d.job, tty: "?", args: d.cmd,
			start: e.BootTime.Add(d.start), pid: d.pid, ppid: d.ppid, cpu: d.cpu,
		})
	}
	login := mvsUser(p.Sh.FS)
	me := strings.ToUpper(p.Sh.FS.User)
	job := login[:min(7, len(login))]
	monitor, shPID := sessionPIDs(p)
	parent := monitor
	if viaTelnet(p.Sh.FS) {
		out = append(out, process{
			user: "OMVSKERN", job: "INETD3", tty: "?", args: otelnetdCmd,
			start: p.Sh.Login, pid: monitor, ppid: zosPID(2),
		})
	} else {
		// OpenSSH's privileged monitor and the unprivileged child that
		// runs as the user.
		parent = zosPID(80+p.Sh.PID%20) + 2
		out = append(out,
			process{
				user: "OMVSKERN", job: "SSHD5", tty: "?", args: "sshd: " + login + " [priv]",
				start: p.Sh.Login, pid: monitor, ppid: zosPID(4),
			},
			process{
				user: login, job: job + "1", tty: "?", args: "sshd: " + login + "@ttyp0000",
				start: p.Sh.Login, pid: parent, ppid: monitor,
			})
	}
	out = append(out, process{user: me, job: job + "2", tty: "ttyp0000", args: "-sh", start: p.Sh.Login, pid: shPID, ppid: parent})
	for _, vp := range shell.ListProcs(p.Sh.FS) {
		if vp.State != "" {
			out = append(out, process{user: strings.ToUpper(vp.User), job: vp.Cmd, tty: "?", args: vp.Args,
				pid: vp.PID, ppid: vp.PPID, start: time.Unix(vp.Started, 0), cpu: vp.CPU})
			continue
		}
		out = append(out, process{
			user: strings.ToUpper(vp.User), job: job + "4", tty: "ttyp0000", args: vp.Args,
			start: time.Unix(vp.Started, 0), pid: zosPID(40 + vp.PID%20), ppid: shPID,
		})
	}
	return append(out, process{
		user: me, job: job + "3", tty: "ttyp0000", args: strings.Join(p.Args, " "),
		start: time.Now(), pid: zosPID(100+p.Sh.PID%20) + 4, ppid: shPID,
	})
}

// psColumn is a field of ps -o: its default heading, whether it is
// right-aligned, and its value.
type psColumn struct {
	value  func(e *Env, r *process) string
	header string
	right  bool
}

func psNum(n int) string { return strconv.Itoa(n) }

var psColumns = map[string]psColumn{
	"pid":     {header: "PID", right: true, value: func(_ *Env, r *process) string { return psNum(r.pid) }},
	"ppid":    {header: "PPID", right: true, value: func(_ *Env, r *process) string { return psNum(r.ppid) }},
	"pgid":    {header: "PGID", right: true, value: func(_ *Env, r *process) string { return psNum(r.pid) }},
	"sid":     {header: "SID", right: true, value: func(_ *Env, r *process) string { return psNum(r.pid) }},
	"user":    {header: "USER", right: true, value: func(_ *Env, r *process) string { return r.user }},
	"ruser":   {header: "RUSER", right: true, value: func(_ *Env, r *process) string { return r.user }},
	"uid":     {header: "UID", right: true, value: func(e *Env, r *process) string { return psNum(e.racfLookup(r.user).uid) }},
	"ruid":    {header: "RUID", right: true, value: func(e *Env, r *process) string { return psNum(e.racfLookup(r.user).uid) }},
	"group":   {header: "GROUP", right: true, value: func(e *Env, r *process) string { return e.racfLookup(r.user).group }},
	"rgroup":  {header: "RGROUP", right: true, value: func(e *Env, r *process) string { return e.racfLookup(r.user).group }},
	"gid":     {header: "GID", right: true, value: func(e *Env, r *process) string { return psNum(e.racfLookup(r.user).gid) }},
	"rgid":    {header: "RGID", right: true, value: func(e *Env, r *process) string { return psNum(e.racfLookup(r.user).gid) }},
	"jobname": {header: "JOBNAME", value: func(_ *Env, r *process) string { return r.job }},
	"tty":     {header: "TT", value: func(_ *Env, r *process) string { return r.tty }},
	"time":    {header: "TIME", right: true, value: func(_ *Env, r *process) string { return cpuTime(r.cpu) }},
	"atime":   {header: "TIME", right: true, value: func(_ *Env, r *process) string { return cpuTime(r.cpu) }},
	"etime":   {header: "ELAPSED", right: true, value: func(_ *Env, r *process) string { return elapsed(time.Since(r.start)) }},
	"stime":   {header: "STIME", right: true, value: func(e *Env, r *process) string { return e.stime(r.start) }},
	"pcpu":    {header: "%CPU", right: true, value: func(*Env, *process) string { return "-" }},
	"nice":    {header: "NI", right: true, value: func(*Env, *process) string { return "20" }},
	"pri":     {header: "PRI", right: true, value: func(*Env, *process) string { return "-" }},
	"thdcnt":  {header: "THCNT", right: true, value: func(*Env, *process) string { return "1" }},
	"xasid":   {header: "ASID", value: func(_ *Env, r *process) string { return fmt.Sprintf("%04x", 0x30+r.pid>>24) }},
	"vsz":     {header: "VSZ", right: true, value: func(_ *Env, r *process) string { return psNum(4096 + (r.pid>>24)*1536) }},
	"comm": {header: "COMMAND", value: func(_ *Env, r *process) string {
		c, _, _ := strings.Cut(r.args, " ")
		return strings.TrimSuffix(c, ":") // sshd: retitles itself
	}},
	"args": {header: "COMMAND", value: func(_ *Env, r *process) string { return r.args }},
}

// elapsed formats d as ps etime does: [[dd-]hh:]mm:ss.
func elapsed(d time.Duration) string {
	s := int(d.Seconds())
	switch days, h, m := s/86400, s/3600%24, s/60%60; {
	case days > 0:
		return fmt.Sprintf("%d-%02d:%02d:%02d", days, h, m, s%60)
	case h > 0:
		return fmt.Sprintf("%02d:%02d:%02d", h, m, s%60)
	default:
		return fmt.Sprintf("%02d:%02d", m, s%60)
	}
}

// stime formats a start time as ps does: the time today, else the date.
func (e *Env) stime(start time.Time) string {
	if time.Since(start) < 24*time.Hour {
		return e.localTime(start, "15:04:05")
	}
	return e.localTime(start, "Jan 02")
}

// cmdPs is the z/OS UNIX ps(1), a POSIX ps over z/OS-sized process IDs.
// Like the w_getpsent service it calls, it shows other users' processes
// only to a superuser.
func (e *Env) cmdPs(_ context.Context, proc *shell.Proc) int {
	var all, full, ttyOnly, bsdAllUsers, bsdNoTTY bool
	var users, format []string
	var pids []int
	args := proc.Args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			// BSD-style options: a = all users, x = include no-TTY, u = full format.
			bsdAllUsers = bsdAllUsers || strings.Contains(a, "a")
			bsdNoTTY = bsdNoTTY || strings.Contains(a, "x")
			full = full || strings.Contains(a, "u")
			continue
		}
		for j := 1; j < len(a); j++ {
			c := a[j]
			if strings.IndexByte("ouUpgGt", c) >= 0 {
				val := a[j+1:]
				if val == "" && i+1 < len(args) {
					i++
					val = args[i]
				}
				if val == "" {
					proc.Errorf("ps: Missing argument for option -%c", c)
					return 1
				}
				for f := range strings.FieldsFuncSeq(val, func(r rune) bool { return r == ',' || r == ' ' }) {
					switch c {
					case 'o':
						format = append(format, f)
					case 'u', 'U':
						users = append(users, strings.ToUpper(f))
					case 'p':
						n, err := strconv.Atoi(f)
						if err != nil {
							proc.Errorf("ps: Process ID %s is not valid", f)
							return 1
						}
						pids = append(pids, n)
					default: // group and terminal lists: the caller's own processes
						ttyOnly = true
					}
				}
				break
			}
			switch c {
			case 'e', 'A':
				all = true
			case 'a':
				ttyOnly = true
			case 'f', 'l':
				full = true
			case 'm', 'M', 'w', 'j': // accepted, without effect here
			default:
				proc.Errorf("ps: Unknown option -%c\nUsage: ps [-aAefjlMmw] [-g grouplist] [-G grouplist] [-o format]... "+
					"[-p proclist] [-t termlist] [-u userlist] [-U userlist]", c)
				return 1
			}
		}
	}

	me := strings.ToUpper(proc.Sh.FS.User)
	seeAll := proc.Sh.FS.Superuser()
	var rows []process
	hasBSDScope := bsdAllUsers || bsdNoTTY
	for _, r := range e.processes(proc) {
		if !seeAll && r.user != me {
			continue
		}
		selected := all
		switch {
		case all || (bsdAllUsers && bsdNoTTY): // every process
			selected = true
		case len(users) > 0 || len(pids) > 0 || ttyOnly:
			selected = slices.Contains(users, r.user) || slices.Contains(users, psNum(e.racfLookup(r.user).uid)) ||
				slices.Contains(pids, r.pid) || ttyOnly && r.tty != "?"
		case hasBSDScope:
			userOK := bsdAllUsers || r.user == me
			ttyOK := bsdNoTTY || r.tty != "?"
			selected = userOK && ttyOK
		default: // the processes of the caller's terminal
			selected = r.user == me && r.tty != "?"
		}
		if !selected {
			continue
		}
		rows = append(rows, r)
	}

	switch {
	case len(format) > 0:
		return e.psFormat(proc, rows, format)
	case full:
		proc.Printf("     UID      PID     PPID   C    STIME TTY       TIME CMD\n")
		for i := range rows {
			r := &rows[i]
			proc.Printf("%8s %8d %8d   - %8s %-8s %6s %s\n", r.user, r.pid, r.ppid, e.stime(r.start), r.tty, cpuTime(r.cpu), r.args)
		}
	default:
		proc.Printf("      PID TTY       TIME COMMAND\n")
		for i := range rows {
			r := &rows[i]
			cmd, _, _ := strings.Cut(r.args, " ")
			proc.Printf("%9d %-8s %6s %s\n", r.pid, r.tty, cpuTime(r.cpu), strings.TrimSuffix(cmd, ":"))
		}
	}
	return 0
}

// psFormat prints rows in the columns of ps -o, each spec a field name
// with an optional =heading.
func (e *Env) psFormat(p *shell.Proc, rows []process, specs []string) int {
	type col struct {
		psColumn

		width int
	}
	var cols []col
	for _, s := range specs {
		name, header, named := strings.Cut(s, "=")
		c, ok := psColumns[strings.ToLower(name)]
		if !ok {
			p.Errorf("ps: Format specification %s is not valid", name)
			return 1
		}
		if named {
			c.header = header
		}
		cols = append(cols, col{c, len(c.header)})
	}
	cells := make([][]string, len(rows))
	for i := range rows {
		for j := range cols {
			v := cols[j].value(e, &rows[i])
			cells[i] = append(cells[i], v)
			cols[j].width = max(cols[j].width, len(v))
		}
	}
	line := func(vals []string) {
		var b strings.Builder
		for j, v := range vals {
			if j > 0 {
				b.WriteByte(' ')
			}
			switch {
			case cols[j].right:
				fmt.Fprintf(&b, "%*s", cols[j].width, v)
			case j == len(vals)-1:
				b.WriteString(v)
			default:
				fmt.Fprintf(&b, "%-*s", cols[j].width, v)
			}
		}
		p.Printf("%s\n", b.String())
	}
	heads := make([]string, len(cols))
	for j := range cols {
		heads[j] = cols[j].header
	}
	if strings.Join(heads, "") != "" { // all headings empty: no heading line
		line(heads)
	}
	for _, c := range cells {
		line(c)
	}
	return 0
}

func cpuTime(d time.Duration) string {
	return fmt.Sprintf("%d:%02d", int(d.Minutes()), int(d.Seconds())%60)
}
