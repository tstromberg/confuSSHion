package unicos

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

// cmdAdmin returns an administrative program only root may run: anyone
// else is refused with denied, formatted with the program's name, and root
// gets a quiet success.
func cmdAdmin(denied string) shell.Command {
	return func(_ context.Context, p *shell.Proc) int {
		if !p.Sh.FS.Superuser() {
			p.Errorf(denied, path.Base(p.Args[0]))
			return 1
		}
		return 0
	}
}

// cmdInetdServer answers a network server that inetd starts on a socket,
// run from a terminal instead.
func cmdInetdServer(_ context.Context, p *shell.Proc) int {
	p.Errorf("%s: getpeername: Socket operation on non-socket", path.Base(p.Args[0]))
	return 1
}

// manSections are the /usr/man/cat? directories man searches, in order.
var manSections = []string{"1", "1b", "8", "5", "2", "3", "4", "7"}

// cmdMan is man(1), with apropos and whatis: it pages the preformatted
// manuals under /usr/man/cat? and searches /usr/man/whatis.
func cmdMan(_ context.Context, p *shell.Proc) int {
	search := map[string]string{"apropos": "-k", "whatis": "-f"}[path.Base(p.Args[0])]
	section := ""
	var titles []string
	for i := 1; i < len(p.Args); i++ {
		switch a := p.Args[i]; {
		case a == "-k" || a == "-f":
			search = a
		case a == "-s" && i+1 < len(p.Args):
			i++
			section = p.Args[i]
		case strings.HasPrefix(a, "-"):
		default:
			titles = append(titles, a)
		}
	}
	if section == "" && len(titles) > 1 && slices.Contains(manSections, titles[0]) {
		section, titles = titles[0], titles[1:]
	}
	if len(titles) == 0 {
		p.Errorf("What manual page do you want?")
		return 1
	}
	if search != "" {
		data, _ := p.Sh.FS.ReadFile("/usr/man/whatis") //nolint:errcheck // a missing database finds nothing
		rc := 0
		for _, t := range titles {
			found := false
			for line := range strings.SplitSeq(string(data), "\n") {
				name, _, _ := strings.Cut(line, " ")
				if search == "-f" && name == path.Base(t) || search == "-k" && strings.Contains(strings.ToLower(line), strings.ToLower(t)) {
					p.Printf("%s\n", line)
					found = true
				}
			}
			if !found {
				p.Printf("%s: nothing appropriate\n", t)
				rc = 1
			}
		}
		return rc
	}
	sections := manSections
	if section != "" {
		sections = []string{strings.ToLower(section)}
	}
	rc := 0
	for _, t := range titles {
		found := false
		for _, s := range sections {
			if data, err := p.Sh.FS.ReadFile("/usr/man/cat" + s + "/" + t + "." + s); err == nil {
				p.Printf("%s", data)
				found = true
				break
			}
		}
		if !found {
			p.Errorf("No manual entry for %s.", t)
			rc = 1
		}
	}
	return rc
}

// cmdVi is vi(1) over a line-at-a-time connection: it paints the screen
// once, then reads commands until one ends the edit. Text typed in insert
// mode is discarded, so files are never changed, though :w on a new file
// creates it empty.
func cmdVi(_ context.Context, p *shell.Proc) int {
	file := ""
	for _, a := range p.Args[1:] {
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") {
			file = a
			break
		}
	}
	rows := 23
	var status string
	var lines []string
	exists := false
	if file != "" {
		data, err := p.Sh.FS.ReadFileLimit(p.Abs(file), 1<<20)
		_, statErr := p.Sh.FS.Stat(p.Abs(file))
		exists = statErr == nil
		switch {
		case err == nil:
			lines = strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			if len(data) == 0 {
				lines = nil
			}
			status = fmt.Sprintf("%q %d lines, %d characters", file, len(lines), len(data))
			if path.Base(p.Args[0]) == "view" {
				status = fmt.Sprintf("%q [Read only] %d lines, %d characters", file, len(lines), len(data))
			}
		case exists:
			status = fmt.Sprintf("%q Permission denied", file)
		default:
			status = fmt.Sprintf("%q [New file]", file)
		}
	}
	for i := range rows {
		if i < len(lines) {
			p.Printf("%s\n", lines[i])
			continue
		}
		p.Printf("~\n")
	}
	p.Printf("%s\n", status)

	var read func() (string, bool)
	if tty := p.Sh.TTY; tty != nil && p.Stdin == p.Sh.Stdin {
		tty.SetPrompt("")
		read = func() (string, bool) {
			line, err := tty.ReadLine()
			return line, err == nil || line != ""
		}
	} else {
		in := bufio.NewReader(io.LimitReader(p.Stdin, 64<<10))
		read = func() (string, bool) {
			line, err := in.ReadString('\n')
			return strings.TrimSuffix(line, "\n"), err == nil || line != ""
		}
	}
	for range 1000 {
		line, ok := read()
		if !ok {
			return 0
		}
		cmd := strings.TrimSpace(strings.Trim(line, "\x1b"))
		write := cmd == ":w" || cmd == ":wq" || cmd == ":x" || cmd == "ZZ" || cmd == ":w!" || cmd == ":wq!"
		if write && file != "" {
			switch {
			case !exists:
				if err := p.Sh.FS.WriteFile(p.Abs(file), nil, 0o644, false); err != nil {
					p.Printf("%q Permission denied\n", file)
					continue
				}
				exists = true
				p.Printf("%q [New file] 0 lines, 0 characters\n", file)
			case p.Sh.FS.Access(p.Abs(file), 0o2) != nil:
				p.Printf("%q Permission denied\n", file)
				continue
			default:
			}
		}
		switch cmd {
		case ":q", ":q!", ":wq", ":wq!", ":x", "ZZ":
			return 0
		default:
		}
	}
	return 0
}

// errRecord is one entry in /usr/adm/errfile.
type errRecord struct {
	kind   string // device type, as errpt -q totals them
	title  string
	detail string
	d      time.Duration // how long before the persona started
}

// errRecords are the hardware errors errdemon has logged, oldest first: CPU
// 5's vector register parity errors, and the tape read error that downed
// A00417.
var errRecords = []errRecord{
	{"cpu", "VECTOR REGISTER PARITY ERROR", "CPU 5   register V3   element 041   process 28817 (ccm3.x) killed", 37 * 24 * time.Hour},
	{"cpu", "VECTOR REGISTER PARITY ERROR", "CPU 5   register V3   element 017   process 29944 (ccm3.x) killed", 16*24*time.Hour + 4*time.Hour},
	{"cpu", "VECTOR REGISTER PARITY ERROR", "CPU 5   register V6   element 102   process 30105 (ccm3.x) killed", 12*24*time.Hour + 9*time.Hour},
	{"cpu", "VECTOR REGISTER PARITY ERROR", "CPU 5   register V3   element 041   process 30437 (ccm3.x) killed", 9*24*time.Hour + 5*time.Hour},
	{"tape", "UNRECOVERED READ ERROR", "tp2   VSN A00417   block 18322   volume marked DOWN", 9 * 24 * time.Hour},
	{"cpu", "VECTOR REGISTER PARITY ERROR", "CPU 5   register V3   element 088   process 30912 (ccm3.x) killed", 33*time.Hour + 12*time.Minute},
}

// cmdErrpt is /etc/errpt (errpt(8)): the error log, as a detailed report,
// one line per error (-o) or totals by device type (-q), always followed by
// the summary of what limited the report and the earliest and latest errors.
func (e *Env) cmdErrpt(_ context.Context, p *shell.Proc) int {
	quick, oneLine := false, false
	for _, a := range p.Args[1:] {
		if strings.HasPrefix(a, "-") {
			quick = quick || strings.Contains(a, "q")
			oneLine = oneLine || strings.Contains(a, "o")
		}
	}
	if _, err := p.Sh.FS.ReadFileLimit("/usr/adm/errfile", 8); err != nil {
		p.Errorf("errpt: cannot open /usr/adm/errfile: Permission denied")
		return 1
	}
	zone := e.TimeZone()
	stamp := func(r errRecord) string { return e.ago(r.d).In(zone).Format("Mon Jan _2 15:04:05 2006") }
	recs := slices.Clone(errRecords)
	p.Printf("\n             ERROR REPORT   %s %s %s %s %s\n\n", sysname, e.Config.Hostname, release, version, machine)
	switch {
	case quick:
		counts := map[string]int{}
		for _, r := range recs {
			counts[r.kind]++
		}
		p.Printf("Quick Summary Report\n\n    Memory errors          %4d\n    CPU errors             %4d\n"+
			"    Disk errors            %4d\n    Tape errors            %4d   (%d unrecovered)\n\n",
			counts["mem"], counts["cpu"], counts["dsk"], counts["tape"], counts["tape"])
	case oneLine:
		slices.SortStableFunc(recs, func(a, b errRecord) int { return strings.Compare(a.kind, b.kind) })
		for _, r := range recs {
			p.Printf("%-24s %-5s %s\n", stamp(r), r.kind, r.title)
		}
		p.Printf("\n")
	default:
		for _, r := range recs {
			p.Printf("%s\n%-36s %s\n    %s\n\n", strings.Repeat("-", 72), r.title, stamp(r), r.detail)
		}
	}
	p.Printf("Error Summary\n    Limitations:    none\n    Earliest error: %s\n    Latest error:   %s\n",
		stamp(errRecords[0]), stamp(errRecords[len(errRecords)-1]))
	return 0
}

// cmdTpstat is tpstat(1): the four StorageTek drives, idle with AVR on.
func cmdTpstat(_ context.Context, p *shell.Proc) int {
	for _, a := range p.Args[1:] {
		switch a {
		case "-a", "-l":
		default:
			p.Errorf("usage: tpstat [-a] [-l]")
			return 1
		}
	}
	p.Printf("userid jobid  dgn  a stat dvn       bx i rl ivsn   evsn   blks NQSid\n")
	for i := range 4 {
		p.Printf("%-6s %-6s %-4s %c %-4s %-9s %02d %d\n", "", "", "CART", '+', "idle", fmt.Sprintf("tp%d", i), i, 0)
	}
	return 0
}

// cmdLocale is locale(1). Nothing on the machine sets a locale, so every
// category is the C locale.
func cmdLocale(_ context.Context, p *shell.Proc) int {
	categories := []string{"LC_CTYPE", "LC_COLLATE", "LC_TIME", "LC_NUMERIC", "LC_MONETARY", "LC_MESSAGES"}
	var names []string
	showCat, showKey := false, false
	for _, a := range p.Args[1:] {
		switch {
		case a == "-a":
			p.Printf("C\nPOSIX\n")
			return 0
		case a == "-m":
			return 0
		case strings.HasPrefix(a, "-") && strings.Trim(a[1:], "ck") == "":
			showCat = showCat || strings.Contains(a, "c")
			showKey = showKey || strings.Contains(a, "k")
		case strings.HasPrefix(a, "-"):
			p.Errorf("usage: locale [-a | -m]\n       locale [-c] [-k] name ...")
			return 1
		default:
			names = append(names, a)
		}
	}
	if len(names) == 0 {
		lang := p.Env["LANG"]
		p.Printf("LANG=%s\n", lang)
		for _, c := range categories {
			if v, ok := p.Env[c]; ok {
				p.Printf("%s=%s\n", c, v)
				continue
			}
			def := "C"
			if all := p.Env["LC_ALL"]; all != "" {
				def = all
			} else if lang != "" {
				def = lang
			}
			p.Printf("%s=%q\n", c, def)
		}
		p.Printf("LC_ALL=%s\n", p.Env["LC_ALL"])
		return 0
	}
	keywords := map[string][2]string{
		"decimal_point": {"LC_NUMERIC", "."}, "thousands_sep": {"LC_NUMERIC", ""},
		"yesexpr": {"LC_MESSAGES", "^[yY]"}, "noexpr": {"LC_MESSAGES", "^[nN]"},
		"d_t_fmt": {"LC_TIME", "%a %b %e %H:%M:%S %Y"}, "d_fmt": {"LC_TIME", "%m/%d/%y"},
		"t_fmt": {"LC_TIME", "%H:%M:%S"}, "currency_symbol": {"LC_MONETARY", ""},
	}
	rc := 0
	for _, n := range names {
		kw, ok := keywords[n]
		switch {
		case ok:
			if showCat {
				p.Printf("%s\n", kw[0])
			}
			if showKey {
				p.Printf("%s=%q\n", n, kw[1])
			} else {
				p.Printf("%s\n", kw[1])
			}
		case slices.Contains(categories, n):
			if showCat {
				p.Printf("%s\n", n)
			}
			for _, k := range slices.Sorted(maps.Keys(keywords)) {
				if v := keywords[k]; v[0] == n && showKey {
					p.Printf("%s=%q\n", k, v[1])
				}
			}
		default:
			p.Errorf("locale: unknown name \"%s\"", n)
			rc = 1
		}
	}
	return rc
}
