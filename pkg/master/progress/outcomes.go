package progress

import (
	"bytes"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"golang.org/x/crypto/ssh"
)

var idOutput = regexp.MustCompile(`(?:^|\s)uid=([0-9]+)(?:\(|\s|$)`)
var keyInput = regexp.MustCompile(`\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-(?:nistp256|nistp384|nistp521))[ \t]+[A-Za-z0-9+/=]+`)

func sameLogin(a, b ingest.Event, singleLogin bool) bool {
	if a.LoginSID != "" || b.LoginSID != "" {
		return a.LoginSID != "" && a.LoginSID == b.LoginSID
	}
	return singleLogin
}

func successfulCommand(ev ingest.Event) bool {
	return ev.Kind == "cmd" && ev.ExitCode == 0 && strings.TrimSpace(ev.Input) != ""
}

func identity(ev ingest.Event) (int, bool) {
	if !successfulCommand(ev) {
		return 0, false
	}
	input := strings.TrimSpace(ev.Input)
	var raw string
	switch input {
	case "id", "/usr/bin/id", "/bin/id":
		m := idOutput.FindStringSubmatch(ev.Output)
		if len(m) != 2 {
			return 0, false
		}
		raw = m[1]
	case "id -u", "/usr/bin/id -u", "/bin/id -u":
		raw = strings.TrimSpace(ev.Output)
	default:
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	return n, err == nil && n >= 0
}

func observedPrivilegeChange(events []ingest.Event, singleLogin bool) []Evidence {
	for i, before := range events {
		uid, ok := identity(before)
		if !ok || uid == 0 {
			continue
		}
		for j := i + 1; j < len(events); j++ {
			afterUID, ok := identity(events[j])
			if ok && afterUID == 0 && sameLogin(before, events[j], singleLogin) {
				return []Evidence{{Kind: "event", Index: i}, {Kind: "event", Index: j}}
			}
		}
	}
	return nil
}

func observedSSHKey(events []ingest.Event, samples []ingest.Sample, singleLogin bool) []Evidence {
	for i, sample := range samples {
		if sample.Op != "write" || sample.TS.IsZero() || path.Base(sample.Path) != "authorized_keys" || !strings.Contains(sample.Path, ".ssh/") {
			continue
		}
		keyText := keyInput.FindString(sample.Command)
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyText))
		if err != nil {
			continue
		}
		for j, write := range events {
			if !successfulCommand(write) || strings.TrimSpace(write.Input) != strings.TrimSpace(sample.Command) {
				continue
			}
			for k := j + 1; k < len(events); k++ {
				read := events[k]
				if !successfulCommand(read) || catPath(read) != path.Clean(sample.Path) || read.TS.Before(sample.TS) || !sameLogin(write, read, singleLogin) {
					continue
				}
				for _, line := range strings.Split(read.Output, "\n") {
					got, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
					if err == nil && bytes.Equal(key.Marshal(), got.Marshal()) {
						return []Evidence{{Kind: "event", Index: j}, {Kind: "sample", Index: i}, {Kind: "event", Index: k}}
					}
				}
			}
		}
	}
	return nil
}

func systemctlCommand(ev ingest.Event, operation string) (string, bool) {
	fields := strings.Fields(ev.Input)
	if ev.Kind != "cmd" || len(fields) != 3 || path.Base(fields[0]) != "systemctl" || fields[1] != operation || strings.ContainsAny(fields[2], ";|&$`<>()") {
		return "", false
	}
	return fields[2], true
}

func observedServicePersistence(events []ingest.Event, singleLogin bool) []Evidence {
	for i, before := range events {
		service, ok := systemctlCommand(before, "is-enabled")
		if !ok || strings.TrimSpace(before.Output) != "disabled" {
			continue
		}
		for j := i + 1; j < len(events); j++ {
			name, ok := systemctlCommand(events[j], "enable")
			if !ok || name != service || !successfulCommand(events[j]) || !sameLogin(before, events[j], singleLogin) {
				continue
			}
			for k := j + 1; k < len(events); k++ {
				name, ok := systemctlCommand(events[k], "is-enabled")
				if ok && name == service && successfulCommand(events[k]) && strings.TrimSpace(events[k].Output) == "enabled" && sameLogin(before, events[k], singleLogin) {
					return []Evidence{{Kind: "event", Index: i}, {Kind: "event", Index: j}, {Kind: "event", Index: k}}
				}
			}
		}
	}
	return nil
}

func catPath(ev ingest.Event) string {
	fields := strings.Fields(ev.Input)
	if ev.Kind != "cmd" || len(fields) != 2 || (fields[0] != "cat" && fields[0] != "/bin/cat" && fields[0] != "/usr/bin/cat") || !strings.HasPrefix(fields[1], "/") || strings.ContainsAny(fields[1], ";|&$`<>()*?[]{}\"'") {
		return ""
	}
	return path.Clean(fields[1])
}

func observedDestruction(events []ingest.Event, singleLogin bool) []Evidence {
	for i, before := range events {
		file := catPath(before)
		if file == "" || strings.HasPrefix(file, "/tmp/") || strings.HasPrefix(file, "/var/tmp/") || strings.HasPrefix(file, "/dev/shm/") || !successfulCommand(before) || strings.TrimSpace(before.Output) == "" {
			continue
		}
		for j := i + 1; j < len(events); j++ {
			remove := events[j]
			fields := strings.Fields(remove.Input)
			if !successfulCommand(remove) || !sameLogin(before, remove, singleLogin) || len(fields) < 2 || len(fields) > 3 || (fields[0] != "rm" && fields[0] != "/bin/rm" && fields[0] != "/usr/bin/rm") {
				continue
			}
			if len(fields) == 3 && fields[1] != "-f" && fields[1] != "--" {
				continue
			}
			if path.Clean(fields[len(fields)-1]) != file {
				continue
			}
			for k := j + 1; k < len(events); k++ {
				after := events[k]
				if catPath(after) == file && after.ExitCode != 0 && sameLogin(before, after, singleLogin) && strings.Contains(strings.ToLower(after.Output), "no such file or directory") {
					return []Evidence{{Kind: "event", Index: i}, {Kind: "event", Index: j}, {Kind: "event", Index: k}}
				}
			}
		}
	}
	return nil
}

func passwdEntries(ev ingest.Event) map[string]string {
	if !successfulCommand(ev) {
		return nil
	}
	f := strings.Fields(ev.Input)
	if !(len(f) == 2 && (f[0] == "cat" || f[0] == "/bin/cat") && f[1] == "/etc/passwd") &&
		!(len(f) >= 2 && len(f) <= 3 && (f[0] == "getent" || f[0] == "/usr/bin/getent") && f[1] == "passwd") {
		return nil
	}
	if len(f) == 3 && strings.ContainsAny(f[2], ";|&$`<>()*?[]{}\"'") {
		return nil
	}
	out := make(map[string]string)
	for _, line := range strings.Split(ev.Output, "\n") {
		parts := strings.Split(line, ":")
		if len(parts) == 7 && parts[0] != "" && strings.HasPrefix(parts[6], "/") {
			out[parts[0]] = path.Clean(parts[6])
		}
	}
	return out
}

func disabledShell(shell string) bool {
	return shell == "/bin/false" || strings.HasSuffix(shell, "/nologin")
}

func observedLockout(events []ingest.Event, singleLogin bool, currentUser string) []Evidence {
	if currentUser == "" {
		return nil
	}
	for i, before := range events {
		entries := passwdEntries(before)
		for name, shell := range entries {
			if name == currentUser || disabledShell(shell) {
				continue
			}
			for j := i + 1; j < len(events); j++ {
				change := events[j]
				fields := strings.Fields(change.Input)
				if !successfulCommand(change) || !sameLogin(before, change, singleLogin) || len(fields) < 3 || (fields[0] != "usermod" && fields[0] != "/usr/sbin/usermod" && fields[0] != "chsh" && fields[0] != "/usr/bin/chsh") {
					continue
				}
				foundName, foundDisabledShell := false, false
				for _, field := range fields[1:] {
					foundName = foundName || field == name
					foundDisabledShell = foundDisabledShell || disabledShell(field)
				}
				if !foundName || !foundDisabledShell {
					continue
				}
				for k := j + 1; k < len(events); k++ {
					after := events[k]
					if sameLogin(before, after, singleLogin) && disabledShell(passwdEntries(after)[name]) {
						return []Evidence{{Kind: "event", Index: i}, {Kind: "event", Index: j}, {Kind: "event", Index: k}}
					}
				}
			}
		}
	}
	return nil
}
