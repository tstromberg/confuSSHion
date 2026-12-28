package shell

import (
	"context"
	"path"
	"slices"
	"strconv"
	"strings"
)

// maxHistory bounds the interactive history list, as HISTSIZE does, and
// maxHistoryFile the lines kept in the history file, as HISTFILESIZE does.
const (
	maxHistory     = 500
	maxHistoryFile = 2000
)

// history file access is the shell's own, not something the user did, so it
// must not be captured as a sample.
func (s *Shell) readHistoryFile(file string) []string {
	quiet := *s.FS
	quiet.SkipSampleHooks = true
	data, err := quiet.ReadFile(s.abs(file))
	if err != nil {
		return nil
	}
	return historyFileLines(string(data))
}

func historyFileLines(data string) []string {
	if strings.HasPrefix(data, "\x81\x01") {
		// AT&T ksh records are NUL-terminated and start on even offsets.
		var lines []string
		for records := data[2:]; len(records) > 0; {
			switch {
			case strings.HasPrefix(records, "\x81\x00"):
				if len(lines) > 0 {
					lines = lines[:len(lines)-1]
				}
				records = records[2:]
			case strings.HasPrefix(records, "\x82\x00") && len(records) >= 6:
				records = records[6:]
			default:
				command, rest, ok := strings.Cut(records, "\x00")
				if !ok {
					return lines
				}
				lines = append(lines, strings.TrimSuffix(command, "\n"))
				if len(command)%2 == 0 {
					rest = strings.TrimPrefix(rest, "\x00")
				}
				records = rest
			}
		}
		return lines
	}
	if strings.HasPrefix(data, "\xab\xcd") {
		var lines []string
		for records := data[2:]; len(records) >= 6 && records[0] == 0xff; {
			command, rest, ok := strings.Cut(records[5:], "\x00")
			if !ok {
				break
			}
			lines = append(lines, command)
			records = rest
		}
		return lines
	}
	data = strings.TrimPrefix(data, "_HiStOrY_V2_\n")
	var lines []string
	for line := range strings.Lines(data) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func (s *Shell) writeHistoryFile(file string, lines []string) {
	if len(lines) > maxHistoryFile {
		lines = lines[len(lines)-maxHistoryFile:]
	}
	quiet := *s.FS
	quiet.SkipSampleHooks = true
	// Like bash, stay silent if the file cannot be written.
	_ = quiet.WriteFile(s.abs(file), []byte(strings.Join(lines, "\n")+"\n"), 0o600, false) //nolint:errcheck // see above
}

// historyPath resolves the history used by an interactive shell.
func (s *Shell) historyPath() string {
	if file, set := s.Vars["HISTFILE"]; set {
		return file
	}
	home := s.Vars["HOME"]
	switch {
	case s.korn || path.Base(s.Vars["SHELL"]) == "ksh":
		if file := path.Join(home, ".ksh_history"); hasFile(s.FS, file) {
			return file
		}
		return path.Join(home, ".sh_history")
	case s.Dialect == DialectBash:
		return path.Join(home, ".bash_history")
	case s.Dialect == DialectBusyBox:
		return path.Join(home, ".ash_history")
	case s.Dialect == DialectCsh:
		return path.Join(home, ".history")
	case s.Dialect == DialectAsh && freeBSDFamily(s.FS):
		return path.Join(home, ".sh_history")
	default:
		return ""
	}
}

// loadHistory starts an interactive shell's history from its history file.
func (s *Shell) loadHistory() {
	if len(s.History) > 0 || s.FS == nil || s.Vars["HOME"] == "" {
		return
	}
	file := s.historyPath()
	if file == "" || file == "/dev/null" {
		return
	}
	if s.Dialect == DialectBash {
		s.Vars["HISTFILE"] = file
		// Debian and Ubuntu's stock ~/.bashrc files set HISTCONTROL.
		rc := *s.FS
		rc.SkipSampleHooks = true
		if data, err := rc.ReadFile(path.Join(s.Vars["HOME"], ".bashrc")); err == nil && s.Vars["HISTCONTROL"] == "" {
			for line := range strings.Lines(string(data)) {
				if val, ok := strings.CutPrefix(line, "HISTCONTROL="); ok {
					s.Vars["HISTCONTROL"] = strings.TrimSpace(val)
				}
			}
		}
	}
	for _, line := range s.readHistoryFile(file) {
		s.recordHistory(line)
	}
	s.historyNew = 0
}

// saveHistory appends the session's commands to $HISTFILE as bash does when
// an interactive shell exits or is hung up on. Unsetting HISTFILE or zeroing
// HISTSIZE, as intruders do, leaves the file alone.
func (s *Shell) saveHistory() {
	file := s.Vars["HISTFILE"]
	if s.Dialect != DialectBash || s.FS == nil || file == "" || file == "/dev/null" || s.Vars["HISTSIZE"] == "0" || s.historyNew == 0 {
		return
	}
	added := s.History[len(s.History)-min(s.historyNew, len(s.History)):]
	s.historyNew = 0
	s.writeHistoryFile(file, slices.Concat(s.readHistoryFile(file), added))
}

// addHistory records an input line the user typed, honoring HISTCONTROL.
func (s *Shell) addHistory(line string) {
	control := s.Vars["HISTCONTROL"]
	both := strings.Contains(control, "ignoreboth")
	if s.Dialect == DialectBash {
		if s.Vars["HISTSIZE"] == "0" {
			return
		}
		if (both || strings.Contains(control, "ignorespace")) && strings.HasPrefix(line, " ") {
			return
		}
		if (both || strings.Contains(control, "ignoredups")) && len(s.History) > 0 &&
			s.History[len(s.History)-1] == strings.TrimSpace(line) {
			return
		}
	}
	s.recordHistory(strings.TrimSpace(line))
}

func (s *Shell) recordHistory(cmd string) {
	s.History = append(s.History, cmd)
	s.historyNew++
	if len(s.History) > maxHistory {
		s.History = s.History[len(s.History)-maxHistory:]
	}
}

func historyBuiltin(_ context.Context, p *Proc) int {
	s := p.Sh
	args := p.Args[1:]
	if len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' {
		return historyOption(p, args[0], args[1:])
	}
	start := 0
	if len(args) > 0 {
		n, err := strconv.Atoi(args[0])
		if err != nil {
			s.errorf(p.Stderr, "history: %s: numeric argument required", args[0])
			return 1
		}
		start = max(len(s.History)-max(n, 0), 0)
	}
	for i := start; i < len(s.History); i++ {
		printf(p.Stdout, "%5d  %s\n", i+1, s.History[i])
	}
	return 0
}

// historyOption handles history -c, -d offset, and -a, -n, -r, and -w
// [filename].
func historyOption(p *Proc, opts string, rest []string) int {
	s := p.Sh
	file := s.Vars["HISTFILE"]
	for _, c := range opts[1:] {
		switch c {
		case 'c':
			s.History, s.historyNew = nil, 0
		case 'd':
			if len(rest) == 0 {
				s.errorf(p.Stderr, "history: -d: option requires an argument")
				return 2
			}
			n, err := strconv.Atoi(rest[0])
			if err == nil && n < 0 {
				n += len(s.History) + 1
			}
			if err != nil || n < 1 || n > len(s.History) {
				s.errorf(p.Stderr, "history: %s: history position out of range", rest[0])
				return 1
			}
			if n > len(s.History)-s.historyNew {
				s.historyNew--
			}
			s.History = slices.Delete(slices.Clone(s.History), n-1, n)
			return 0
		case 'n': // reads lines other sessions added, of which there are none
		case 'a', 'w', 'r':
			if len(rest) > 0 {
				file = rest[0]
			}
			if file == "" {
				return 0
			}
			switch c {
			case 'a':
				added := s.History[len(s.History)-min(s.historyNew, len(s.History)):]
				if len(added) > 0 {
					s.writeHistoryFile(file, slices.Concat(s.readHistoryFile(file), added))
				}
				s.historyNew = 0
			case 'w':
				s.writeHistoryFile(file, s.History)
				s.historyNew = 0
			case 'r':
				added := s.historyNew
				for _, line := range s.readHistoryFile(file) {
					s.recordHistory(line)
				}
				s.historyNew = added
			default:
			}
			return 0
		default:
			s.errorf(p.Stderr, "history: -%c: invalid option\nhistory: usage: history [-c] [-d offset] [n] or "+
				"history -anrw [filename] or history -ps arg [arg...]", c)
			return 2
		}
	}
	return 0
}
