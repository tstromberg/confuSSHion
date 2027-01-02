package shell

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// dynamic returns the value of a variable that the shell works out each time.
func (s *Shell) dynamic(name string) (string, bool) {
	switch name {
	case "PPID":
	case "LINENO":
		if s.Dialect == DialectDash { // as Debian builds it
			return "", false
		}
	case "RANDOM", "SECONDS":
		if s.Dialect != DialectBash && !s.korn && !s.pdksh && s.Dialect != DialectBusyBox {
			return "", false
		}
	default:
		if s.Dialect != DialectBash {
			return "", false
		}
	}
	if a := s.array(name); a != nil {
		val, ok := a.elems["0"]
		return val, ok
	}
	random := func() uint32 {
		var b [4]byte
		_, _ = rand.Read(b[:])
		return binary.LittleEndian.Uint32(b[:])
	}
	now := time.Now()
	switch name {
	case "LINENO":
		if s.Dialect == DialectAsh && len(s.calls) > 0 { // from the start of the function
			return strconv.Itoa(max(s.lineno-s.funcLine+1, 1)), true
		}
		return strconv.Itoa(max(s.lineno, 0)), true
	case "PPID":
		ppid := 1
		if n := len(s.ancestors); n > 0 {
			ppid = s.ancestors[n-1].PID
		} else if s.FS != nil && s.FS.ShellParentPID > 0 {
			ppid = s.FS.ShellParentPID
		}
		return strconv.Itoa(ppid), true
	case "RANDOM":
		return strconv.Itoa(int(random() & 32767)), true
	case "SECONDS":
		return strconv.Itoa(int(now.Sub(s.Login).Seconds())), true
	case "SRANDOM":
		return strconv.FormatUint(uint64(random()), 10), s.Bash.atLeast(5, 1)
	case "EPOCHSECONDS":
		return strconv.FormatInt(now.Unix(), 10), s.Bash.atLeast(5, 0)
	case "EPOCHREALTIME":
		return fmt.Sprintf("%d.%06d", now.Unix(), now.Nanosecond()/1000), s.Bash.atLeast(5, 0)
	case "BASHPID":
		if s.forked && s.forkPID == 0 {
			s.forkPID = s.fork()
		}
		return strconv.Itoa(max(s.forkPID, s.PID)), s.Bash.atLeast(4, 0)
	case "BASH_SUBSHELL":
		return strconv.Itoa(s.subshells), true
	case "BASH_EXECUTION_STRING":
		return s.cmdLine, s.cmdString
	case "BASH_COMMAND":
		return "", true
	case "UID", "EUID":
		id, ok := ResolveIDFromFS(s.FS, s.FS.User)
		return strconv.Itoa(id.UID), ok
	case "HOSTNAME":
		for _, file := range []string{"/proc/sys/kernel/hostname", "/etc/hostname", "/etc/myname", "/etc/nodename"} {
			if data, err := s.FS.ReadFile(file); err == nil {
				return strings.TrimSpace(string(data)), true
			}
		}
		return "", false
	case "SHELLOPTS":
		var on []string
		for _, o := range bashOptions {
			if s.option(o.name, o.on) {
				on = append(on, o.name)
			}
		}
		return strings.Join(on, ":"), true
	case "BASHOPTS":
		// What POSIX mode turned on shows once shopt has been used.
		unseen := ""
		if s.posixMode() && len(s.shopts) == 0 {
			unseen = "expand_aliases inherit_errexit shift_verbose"
		}
		var on []string
		for _, o := range shopts {
			if s.Bash.atLeast(o.major, o.minor) && s.shopt(o.name) && !strings.Contains(unseen, o.name) {
				on = append(on, o.name)
			}
		}
		return strings.Join(on, ":"), s.Bash.atLeast(4, 1)
	case "OPTIND":
		return "1", true
	case "PS4":
		return "+ ", true
	case "COLUMNS", "LINES":
		if !s.interactive {
			return "", false
		}
		n := s.Cols
		if name == "LINES" {
			n = s.Rows
		}
		return strconv.Itoa(n), n > 0
	default:
		return "", false
	}
}

// array returns the array name, which may be one the shell makes up.
func (s *Shell) array(name string) *array {
	if a := s.arrays[name]; a != nil || s.Dialect != DialectBash {
		return a
	}
	calls := slices.Clone(s.calls)
	slices.Reverse(calls)
	if len(calls) > 0 && s.script {
		calls = append(calls, "main")
	}
	switch name {
	case "PIPESTATUS":
		vals := make([]string, len(s.pipeStatus))
		for i, status := range s.pipeStatus {
			vals[i] = strconv.Itoa(status)
		}
		if len(vals) == 0 {
			vals = []string{"0"}
		}
		return newArray(false, vals...)
	case "FUNCNAME":
		return newArray(false, calls...)
	case "BASH_SOURCE":
		from := s.Params[0]
		if s.sourceFile != "" {
			from = s.sourceFile
		}
		n := len(calls)
		if s.script || s.sourceFile != "" {
			n = max(n, 1)
		}
		return newArray(false, slices.Repeat([]string{from}, n)...)
	case "DIRSTACK":
		vals := []string{s.tildeDir(s.Dir)}
		for _, d := range s.dirStack {
			vals = append(vals, s.tildeDir(d))
		}
		return newArray(false, vals...)
	case "GROUPS":
		id, ok := ResolveIDFromFS(s.FS, s.FS.User)
		if !ok {
			return nil
		}
		return newArray(false, append([]string{strconv.Itoa(id.GID)}, strings.Fields(id.ExtraGIDs)...)...)
	default:
		return nil
	}
}
