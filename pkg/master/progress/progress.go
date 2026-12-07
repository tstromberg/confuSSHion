// Package progress scores observed activity in the simulated environment.
package progress

import (
	"fmt"
	"path"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

// Evidence identifies a zero-based event or sample in the session record.
type Evidence struct {
	Kind  string `json:"kind"`
	Index int    `json:"index"`
}

// Award records one independently supported part of the score.
type Award struct {
	Category string     `json:"category"`
	Points   int        `json:"points"`
	Evidence []Evidence `json:"evidence"`
}

// Flag is an LLM-assisted indication, not a confirmed outcome.
type Flag struct {
	Label    string     `json:"label"`
	Evidence []Evidence `json:"evidence"`
}

// Assessment is a lower bound on progress within the honeypot only.
type Assessment struct {
	Score         int      `json:"score"`
	Awards        []Award  `json:"awards"`
	Flags         []Flag   `json:"flags"`
	Unknown       []string `json:"unknown"`
	FlagsAssessed bool     `json:"flags_assessed"`
}

// Claims is the model's proposed list of observed behavior flags.
type Claims struct {
	Flags []Flag `json:"flags"`
}

func supportsFlag(label string, refs []Evidence, events []ingest.Event) bool {
	markers := map[string][]string{
		"suspected_ransomware":           {"ransom", "readme_to_recover", "encrypt", "decrypt", "vssadmin", "wbadmin", ".locked"},
		"environment_checks":             {"detect-virt", "virt-what", "hypervisor", "dmidecode", "/sys/class/dmi", ".dockerenv", "/proc/1/cgroup", "vmware", "qemu", "sandbox", "honeypot"},
		"suspected_ssh_key_persistence":  {"authorized_keys", "ssh-keygen"},
		"suspected_account_lockout":      {"usermod", "passwd -l", "passwd --lock", "chsh", "nologin", "hosts.deny"},
		"suspected_privilege_escalation": {"sudo", "su ", "doas", "pkexec", "setuid", "u+s"},
		"suspected_data_destruction":     {"rm ", "shred", "wipe", "drop database", "drop table", "truncate", "encrypt"},
		"suspected_other_persistence":    {"crontab", "systemctl enable", ".service", "rc.local", "launchctl", ".bashrc", "/etc/init"},
	}
	for _, ref := range refs {
		input := strings.ToLower(events[ref.Index].Input)
		for _, marker := range markers[label] {
			if strings.Contains(input, marker) {
				return true
			}
		}
	}
	return false
}

// Assess calculates points from recorded telemetry, not model assertions.
// A command exit status describes the simulated environment; it is not proof
// of real-world access. Unconfirmed high-impact actions are never scored.
func Assess(events []ingest.Event, samples []ingest.Sample, claims Claims, commandStatusReliable, singleLogin bool, currentUser string) Assessment {
	a := Assessment{Awards: []Award{}, Flags: []Flag{}, Unknown: []string{}}
	var successful []Evidence
	seen := make(map[string]bool)
	hasAction := false
	for i, ev := range events {
		input := strings.TrimSpace(ev.Input)
		if ev.Kind != "login" && (input != "" || (ev.OutputEvidence() == ingest.OutputClientRequest && strings.TrimSpace(ev.Output) != "")) {
			hasAction = true
		}
		// Synthetic exec/login events do not reliably carry an execution result.
		if commandStatusReliable && ev.Kind == "cmd" && input != "" && ev.ExitCode == 0 && !seen[input] {
			seen[input] = true
			successful = append(successful, Evidence{Kind: "event", Index: i})
		}
	}
	if hasAction && !commandStatusReliable {
		a.Unknown = append(a.Unknown, "action_outcomes")
	}
	if len(successful) > 0 {
		a.Awards = append(a.Awards, Award{Category: "first_command", Points: 1, Evidence: successful[:1]})
	}
	if len(successful) > 1 {
		a.Awards = append(a.Awards, Award{Category: "second_command", Points: 1, Evidence: successful[1:2]})
	}
	confirmed := make(map[string]bool)
	// Detailed transition checks compare sequences of events. Bound their work
	// on unusually large captures and report that those checks were skipped.
	if commandStatusReliable && (len(events) > 256 || len(samples) > 64) {
		a.Unknown = append(a.Unknown, "detailed_outcomes")
	} else if commandStatusReliable {
		for _, outcome := range []struct {
			category string
			points   int
			evidence []Evidence
		}{
			{"ssh_key_persistence", 1, observedSSHKey(events, samples, singleLogin)},
			{"account_lockout", 1, observedLockout(events, singleLogin, currentUser)},
			{"privilege_escalation", 1, observedPrivilegeChange(events, singleLogin)},
			{"data_destruction", 1, observedDestruction(events, singleLogin)},
			{"other_persistence", 4, observedServicePersistence(events, singleLogin)},
		} {
			if len(outcome.evidence) > 0 {
				confirmed[outcome.category] = true
				a.Awards = append(a.Awards, Award{Category: outcome.category, Points: outcome.points, Evidence: outcome.evidence})
			}
		}
	}
	// A file hash alone does not prove which key was written or that it can be
	// used to log in; leave unverified writes explicitly unresolved.
	for _, sample := range samples {
		if !confirmed["ssh_key_persistence"] && sample.Op == "write" && path.Base(sample.Path) == "authorized_keys" && strings.Contains(sample.Path, ".ssh/") {
			a.Unknown = append(a.Unknown, "ssh_key_persistence")
			break
		}
	}
	for _, award := range a.Awards {
		a.Score += award.Points
	}
	seenFlags := make(map[string]bool)
	allowed := map[string]bool{
		"suspected_ransomware": true, "environment_checks": true,
		"suspected_ssh_key_persistence": true, "suspected_account_lockout": true,
		"suspected_privilege_escalation": true, "suspected_data_destruction": true,
		"suspected_other_persistence": true,
	}
	for _, flag := range claims.Flags {
		if !allowed[flag.Label] || seenFlags[flag.Label] || len(flag.Evidence) == 0 {
			continue
		}
		valid := true
		for _, ref := range flag.Evidence {
			if ref.Kind != "event" || ref.Index < 0 || ref.Index >= len(events) || events[ref.Index].Kind == "login" || strings.TrimSpace(events[ref.Index].Input) == "" {
				valid = false
				break
			}
		}
		if valid && supportsFlag(flag.Label, flag.Evidence, events) {
			category := strings.TrimPrefix(flag.Label, "suspected_")
			if confirmed[category] {
				continue
			}
			seenFlags[flag.Label] = true
			a.Flags = append(a.Flags, flag)
			if flag.Label != "suspected_ransomware" && flag.Label != "environment_checks" {
				found := false
				for _, existing := range a.Unknown {
					if existing == category {
						found = true
					}
				}
				if !found {
					a.Unknown = append(a.Unknown, category)
				}
			}
		}
	}
	return a
}

// Validate checks that persisted assessments cannot contain arbitrary points.
func Validate(a Assessment) error {
	if a.Score < 0 || a.Score > 10 {
		return fmt.Errorf("progress score out of range: %d", a.Score)
	}
	return nil
}
