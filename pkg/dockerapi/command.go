package dockerapi

import (
	"encoding/binary"
	"encoding/json"
	"path"
	"strings"
)

// strslice is a JSON string or array of strings, as the API takes Cmd and
// Entrypoint. A string is one element, not split.
type strslice []string

// UnmarshalJSON implements json.Unmarshaler.
func (s *strslice) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*s = strslice{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

// createConfig is the part of a container create request that matters here.
type createConfig struct {
	Image      string
	Hostname   string
	User       string
	WorkingDir string
	Cmd        strslice
	Entrypoint strslice
	Env        []string
	HostConfig hostConfig
	Tty        bool
}

type hostConfig struct {
	NetworkMode string
	PidMode     string
	Binds       []string
	Mounts      []struct {
		Type, Source, Target string
		ReadOnly             bool
	}
	CapAdd         []string
	DeviceRequests []deviceRequest
	Privileged     bool
}

// execConfig is an exec create request.
type execConfig struct {
	User         string
	WorkingDir   string
	Cmd          strslice
	Env          []string
	AttachStdin  bool
	AttachStdout bool
	AttachStderr bool
	Detach       bool
	Privileged   bool
	Tty          bool
}

// nsenterValueOpts are nsenter's options that take a separate value.
var nsenterValueOpts = map[string]bool{"-t": true, "--target": true, "-S": true, "--setuid": true, "-G": true, "--setgid": true}

// ShellCommand returns the shell command that runs argv with the
// environment env, or "" if argv runs nothing, such as a shell without
// input. Commands run on the host's filesystem, so a leading chroot or
// nsenter, which escapes to the host through a bind mount of / or the host's
// PID namespace, is dropped.
func ShellCommand(argv, env []string) string {
	return shellCommandForOS(argv, env, false)
}

func shellCommandForOS(argv, env []string, windows bool) string {
	argv = StripEscapes(argv)
	if len(argv) == 0 {
		return ""
	}
	if windows {
		return windowsShellCommand(argv, env)
	}
	var script string
	switch base := path.Base(argv[0]); {
	case isShell(base) && len(argv) > 3 && isDashC(argv[1]):
		// The operands following the command string define $0, $1, etc.
		// Run a simulated subshell so they are not lost during replay.
		args := []string{Quote(argv[0])}
		if opts := strings.TrimSuffix(strings.TrimPrefix(argv[1], "-"), "c"); opts != "" {
			args = append(args, "-"+opts)
		}
		args = append(args, "-c")
		for _, arg := range argv[2:] {
			args = append(args, Quote(arg))
		}
		script = strings.Join(args, " ")
	case isShell(base) && len(argv) >= 3 && isDashC(argv[1]):
		script = argv[2]
	case isShell(base) && len(argv) == 1:
		return ""
	default:
		quoted := make([]string, len(argv))
		for i, arg := range argv {
			quoted[i] = Quote(arg)
		}
		script = strings.Join(quoted, " ")
	}
	var b strings.Builder
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && isName(k) {
			b.WriteString("export " + k + "=" + Quote(v) + "; ")
		}
	}
	return b.String() + script
}

func windowsShellCommand(argv, env []string) string {
	base := strings.ToLower(path.Base(strings.ReplaceAll(argv[0], `\`, "/")))
	var script string
	switch {
	case base == "cmd" || base == "cmd.exe":
		i := 1
		for i < len(argv) && (strings.EqualFold(argv[i], "/s") || strings.EqualFold(argv[i], "/q") || strings.EqualFold(argv[i], "/d")) {
			i++
		}
		if i+1 < len(argv) && (strings.EqualFold(argv[i], "/c") || strings.EqualFold(argv[i], "/k")) {
			script = strings.Join(argv[i+1:], " ")
		} else if len(argv) == 1 {
			return ""
		} else {
			script = joinWinArgs(argv)
		}
	case isShell(base) && len(argv) >= 3 && isDashC(argv[1]):
		script = argv[2]
	case isShell(base) && len(argv) == 1:
		return ""
	default:
		script = joinWinArgs(argv)
	}
	var b strings.Builder
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && isName(k) {
			b.WriteString("set " + k + "=" + v + " && ")
		}
	}
	return b.String() + script
}

func joinWinArgs(argv []string) string {
	out := make([]string, len(argv))
	for i, arg := range argv {
		if arg == "" || strings.ContainsAny(arg, " \t") {
			out[i] = `"` + strings.ReplaceAll(arg, `"`, `\"`) + `"`
		} else {
			out[i] = arg
		}
	}
	return strings.Join(out, " ")
}

// StripEscapes drops leading chroot NEWROOT and nsenter commands from argv.
func StripEscapes(argv []string) []string {
	for len(argv) > 0 {
		switch path.Base(argv[0]) {
		case "chroot":
			rest := skipOptions(argv[1:], nil) // chroot's options take their values after "="
			if len(rest) == 0 {
				return nil
			}
			argv = rest[1:]
		case "nsenter":
			argv = skipOptions(argv[1:], nsenterValueOpts)
		default:
			return argv
		}
	}
	return argv
}

// skipOptions returns args after their leading options, skipping the
// values of those in withValue.
func skipOptions(args []string, withValue map[string]bool) []string {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--":
			return args[i+1:]
		case a == "-" || !strings.HasPrefix(a, "-"):
			return args[i:]
		case withValue[a]:
			i++
		default:
		}
	}
	return nil
}

func isShell(name string) bool {
	switch name {
	case "sh", "bash", "ash", "dash", "zsh", "ksh":
		return true
	default:
		return false
	}
}

// isDashC reports whether arg is a shell's option cluster ending in c, such
// as -c or -ec.
func isDashC(arg string) bool {
	if len(arg) < 2 || arg[0] != '-' || arg[len(arg)-1] != 'c' {
		return false
	}
	for _, r := range arg[1:] {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}

// isName reports whether s is a valid shell variable name.
func isName(s string) bool {
	for i, r := range s {
		if r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (i == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return s != ""
}

// Quote returns s quoted for a POSIX shell.
func Quote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@%+=:,./-_") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// frames returns output as an attach or logs stream carries it: as is for
// a TTY, otherwise multiplexed, each stream's bytes behind an eight-byte
// header naming it and their length.
func frames(stdout, stderr string, tty bool) []byte {
	if tty {
		return []byte(stdout + stderr)
	}
	var b []byte
	for fd, data := range [...]string{1: stdout, 2: stderr} {
		if data == "" {
			continue
		}
		b = append(b, byte(fd), 0, 0, 0)
		b = binary.BigEndian.AppendUint32(b, uint32(len(data))) //nolint:gosec // output is capped far below 4 GiB
		b = append(b, data...)
	}
	return b
}
