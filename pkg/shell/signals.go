package shell

import (
	"fmt"
	"strconv"
	"strings"
)

// bsdSignals are the signals of 4.4BSD and its descendants, numbered from 1.
var bsdSignals = []string{
	"HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "EMT", "FPE", "KILL", "BUS", "SEGV",
	"SYS", "PIPE", "ALRM", "TERM", "URG", "STOP", "TSTP", "CONT", "CHLD", "TTIN",
	"TTOU", "IO", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "INFO", "USR1", "USR2",
}

// realtime appends the names bash gives the real-time signals first..last.
func realtime(names []string, first, last int) []string {
	half := (last - first) / 2
	for n := first; n <= last; n++ {
		switch {
		case n == first:
			names = append(names, "RTMIN")
		case n == last:
			names = append(names, "RTMAX")
		case n-first <= half:
			names = append(names, "RTMIN+"+strconv.Itoa(n-first))
		default:
			names = append(names, "RTMAX-"+strconv.Itoa(last-n))
		}
	}
	return names
}

// signalNames returns the persona's signal names without "SIG", indexed by
// number; an empty name is a number the system leaves unnamed.
func (s *Shell) signalNames() []string {
	names := []string{""}
	mt := s.Bash.MachType
	switch {
	case s.uxLabels:
		return append(names, "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "EMT", "FPE",
			"KILL", "BUS", "SEGV", "SYS", "PIPE", "ALRM", "TERM", "USR1", "USR2", "CHLD",
			"PWR", "WINCH", "URG", "POLL", "STOP", "TSTP", "CONT", "TTIN", "TTOU", "VTALRM",
			"PROF", "XCPU", "XFSZ")
	case s.bourne():
		return append(names, bsdSignals...)
	case strings.Contains(mt, "-linux"):
		names = append(names, "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE",
			"KILL", "USR1", "SEGV", "USR2", "PIPE", "ALRM", "TERM", "STKFLT", "CHLD", "CONT",
			"STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH",
			"IO", "PWR", "SYS", "", "") // glibc reserves 32 and 33 for its threads
		return realtime(names, 34, 64)
	case strings.Contains(mt, "solaris"): // from Solaris 11.2's bash
		names = append(names, "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "EMT", "FPE",
			"KILL", "BUS", "SEGV", "SYS", "PIPE", "ALRM", "TERM", "USR1", "USR2", "CHLD",
			"PWR", "WINCH", "URG", "IO", "STOP", "TSTP", "CONT", "TTIN", "TTOU", "VTALRM",
			"PROF", "XCPU", "XFSZ", "WAITING", "LWP", "FREEZE", "THAW", "CANCEL", "LOST",
			"XRES", "JVM1", "JVM2")
		return realtime(names, 41, 72)
	case strings.HasSuffix(mt, "-gnu"): // GNU/Hurd
		return append(append(names, bsdSignals...), "LOST")
	case s.Bash.apple(), strings.Contains(mt, "bsd"), strings.Contains(mt, "dragonfly"):
		return append(names, bsdSignals...)
	default: // the signals every system numbers alike
		return []string{
			"", "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "", "", "KILL",
			"", "", "", "", "", "TERM",
		}
	}
}

// signalList is kill -l's output in the active shell.
func (s *Shell) signalList() string {
	names := s.signalNames()
	var b strings.Builder
	switch {
	case s.netbsd:
		return s.netbsdSignals("")
	case s.Dialect == DialectAsh:
		// kill(1)'s printsignals: two lines, split at NSIG/2.
		for n := 1; n < len(names); n++ {
			b.WriteString(names[n])
			if n == len(names)/2 || n == len(names)-1 {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
		}
	case s.Dialect == DialectDash:
		// dash lists signal 0 and numbers the signals it has no name for,
		// including Linux's STKFLT.
		b.WriteString("0\n")
		for n, name := range names[1:] {
			if name == "" || name == "STKFLT" {
				name = strconv.Itoa(n + 1)
			}
			b.WriteString(name + "\n")
		}
	case s.posixMode():
		// POSIX bash lists the names on one line, as kill(1) does.
		var list []string
		for _, name := range names[1:] {
			if name != "" {
				list = append(list, name)
			}
		}
		b.WriteString(strings.Join(list, " ") + "\n")
	default:
		perLine := 5
		if !s.Bash.atLeast(4, 0) {
			perLine = 4
		}
		col := 0
		for n, name := range names {
			if name == "" {
				continue
			}
			fmt.Fprintf(&b, "%2d) SIG%s", n, name)
			col++
			if col < perLine {
				b.WriteByte('\t')
			} else {
				b.WriteByte('\n')
				col = 0
			}
		}
		if col != 0 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}
