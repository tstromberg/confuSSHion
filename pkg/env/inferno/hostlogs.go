package inferno

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The host programs that look through its files: what an intruder reads to
// learn who uses the node and what it runs.

// read reads the host file p, reporting a failure as name does.
func (h *hostProc) read(name, p string) ([]byte, bool) {
	data, err := h.s.fsys.ReadFile(hostPath(h.abs(p)))
	if err != nil {
		wprintf(h.err, "%s: %s: %s\n", name, p, hostErr(err))
		return nil, false
	}
	return data, true
}

func (h *hostProc) crontab(args []string) int {
	if slices.Contains(args, "-l") {
		if data, err := h.s.fsys.ReadFile(hostPath("/var/spool/cron/crontabs/" + h.user)); err == nil {
			_, _ = h.out.Write(data) //nolint:errcheck // best-effort terminal output
			return 0
		}
	}
	wprintf(h.err, "no crontab for %s\n", h.user)
	return 1
}

func (h *hostProc) grep(args []string) int {
	var set strings.Builder
	var rest []string
	for _, a := range args {
		if len(a) > 1 && a[0] == '-' && len(rest) == 0 {
			set.WriteString(a[1:])
			continue
		}
		rest = append(rest, a)
	}
	flags := set.String()
	if len(rest) == 0 {
		wprint(h.err, "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n")
		return 2
	}
	pat := rest[0]
	if strings.Contains(flags, "i") {
		pat = "(?i)" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		wprint(h.err, "grep: Invalid regular expression\n")
		return 2
	}
	code := 1
	search := func(data []byte, prefix string) {
		for line := range strings.Lines(string(data)) {
			if re.MatchString(strings.TrimSuffix(line, "\n")) != strings.Contains(flags, "v") {
				wprint(h.out, prefix+line)
				code = 0
			}
		}
	}
	for _, f := range rest[1:] {
		if data, ok := h.read("grep", f); ok {
			prefix := ""
			if len(rest) > 2 {
				prefix = f + ":"
			}
			search(data, prefix)
		}
	}
	return code
}

func (h *hostProc) tail(args []string) int {
	n, code := 10, 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-n" && i+1 < len(args) {
			i++
			a = "-" + args[i]
		}
		if strings.HasPrefix(a, "-") {
			if v, err := strconv.Atoi(strings.TrimLeft(a, "-n")); err == nil {
				n = v
			}
			continue
		}
		data, ok := h.read("tail", a)
		if !ok {
			code = 1
			continue
		}
		lines := slices.Collect(strings.Lines(string(data)))
		wprint(h.out, strings.Join(lines[max(0, len(lines)-max(n, 0)):], ""))
	}
	return code
}

// maxFound bounds find's output.
const maxFound = 500

func (h *hostProc) find(args []string) int {
	root, pattern := ".", ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		root = args[0]
	}
	if i := slices.Index(args, "-name"); i >= 0 && i+1 < len(args) {
		pattern = args[i+1]
	}
	if _, err := h.s.fsys.Stat(hostPath(h.abs(root))); err != nil {
		wprintf(h.err, "find: '%s': %s\n", root, hostErr(err))
		return 1
	}
	found := 0
	var walk func(shown string)
	walk = func(shown string) {
		if found >= maxFound {
			return
		}
		ok, err := path.Match(pattern, path.Base(shown))
		if pattern == "" || err == nil && ok {
			wprint(h.out, shown+"\n")
			found++
		}
		names, err := h.s.fsys.ReadDir(hostPath(h.abs(shown)))
		if err != nil {
			return
		}
		for _, n := range names {
			walk(strings.TrimSuffix(shown, "/") + "/" + n)
		}
	}
	walk(root)
	return 0
}

// accepted matches sshd's record of a login.
var accepted = regexp.MustCompile(`(?m)^(\S+) \S+ sshd(?:-session)?\[\d+\]: Accepted \S+ for (\S+) from (\S+) port`)

// last lists the logins auth.log and its rotation record, newest first, so
// that it never contradicts them.
func (h *hostProc) last() {
	var rows []string
	var oldest time.Time
	for _, f := range []string{"/var/log/auth.log.1", "/var/log/auth.log"} {
		data, err := h.s.fsys.ReadFile(hostPath(f))
		if err != nil {
			continue
		}
		for _, m := range accepted.FindAllStringSubmatch(string(data), -1) {
			t, err := time.Parse(time.RFC3339, m[1])
			if err != nil {
				continue
			}
			if oldest.IsZero() || t.Before(oldest) {
				oldest = t
			}
			rows = append(rows, m[1]+"\x00"+strings.TrimRight(
				strings.Join([]string{pad(m[2], 8), pad("pts/0", 12), pad(m[3], 16), t.UTC().Format("Mon Jan _2 15:04")}, " "), " "))
		}
	}
	slices.Sort(rows)
	for _, r := range slices.Backward(rows) {
		_, line, _ := strings.Cut(r, "\x00")
		wprint(h.out, line+"\n")
	}
	if !oldest.IsZero() {
		wprint(h.out, "\nwtmp begins "+oldest.UTC().Format("Mon Jan _2 15:04:05 2006")+"\n")
	}
}

func pad(s string, n int) string {
	return s + strings.Repeat(" ", max(0, n-len(s)))
}

// units are the services an intruder asks systemctl about.
var units = []struct {
	name, desc string
	pid        int
}{
	{"cron.service", "Regular background program processing daemon", 603},
	{"inferno-collect.service", "Inferno gateway log collector", 731},
	{"inferno-styx.service", "Inferno Styx export", 702},
	{"rsyslog.service", "System Logging Service", 560},
	{"ssh.service", "OpenBSD Secure Shell server", 640},
}

func (h *hostProc) systemctl(args []string) int {
	words := slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "-") })
	verb := "list-units"
	if len(words) > 0 {
		verb = words[0]
	}
	switch verb {
	case "list-units":
		wprintf(h.out, "  %-28s %-6s %-6s %-7s %s\n", "UNIT", "LOAD", "ACTIVE", "SUB", "DESCRIPTION")
		for _, u := range units {
			wprintf(h.out, "  %-28s %-6s %-6s %-7s %s\n", u.name, "loaded", "active", "running", u.desc)
		}
		return 0
	case "status", "is-active":
		if len(words) < 2 {
			return 0
		}
		want := strings.TrimSuffix(words[1], ".service") + ".service"
		for _, u := range units {
			if u.name != want {
				continue
			}
			if verb == "is-active" {
				wprint(h.out, "active\n")
				return 0
			}
			boot := h.s.env.BootTime
			wprintf(h.out, "● %s - %s\n     Loaded: loaded (/etc/systemd/system/%s; enabled; preset: enabled)\n"+
				"     Active: active (running) since %s; %dw %dd ago\n   Main PID: %d\n", u.name, u.desc, u.name,
				boot.Format("Mon 2006-01-02 15:04:05 UTC"), int(time.Since(boot).Hours())/168, int(time.Since(boot).Hours())/24%7, u.pid)
			return 0
		}
		wprintf(h.err, "Unit %s could not be found.\n", want)
		return 4
	default:
		wprint(h.err, "Failed to "+verb+" unit: Interactive authentication required.\n")
		return 1
	}
}

// journal shows the syslog lines of a unit; only root and the adm group see
// the journal itself.
func (h *hostProc) journal(args []string) int {
	data, err := h.s.fsys.ReadFile(hostPath("/var/log/syslog"))
	if err != nil {
		wprint(h.err, "No journal files were opened due to insufficient permissions.\n")
		return 1
	}
	unit := ""
	if i := slices.Index(args, "-u"); i >= 0 && i+1 < len(args) {
		unit = strings.TrimSuffix(args[i+1], ".service")
	}
	for line := range strings.Lines(string(data)) {
		if strings.Contains(line, unit) {
			wprint(h.out, line)
		}
	}
	return 0
}
