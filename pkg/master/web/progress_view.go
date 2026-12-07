package web

import (
	"fmt"
	"slices"

	"github.com/tstromberg/confuSSHion/pkg/master/progress"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

type progressItemView struct {
	Label    string
	Points   int
	Evidence []int
	Samples  []string
}

type progressEventView struct {
	Number int
	Input  string
	Status string
}

type progressView struct {
	Score         int
	Awards        []progressItemView
	Flags         []progressItemView
	Unknown       []string
	Evidence      []progressEventView
	FlagsAssessed bool
}

func makeProgressView(a *progress.Assessment, sess *store.Session) *progressView {
	if a == nil {
		return nil
	}
	v := &progressView{Score: a.Score, FlagsAssessed: a.FlagsAssessed}
	labels := map[string]string{
		"first_command": "First command reported successful", "second_command": "Second distinct command reported successful",
		"suspected_ransomware": "Possible ransomware behavior", "environment_checks": "Possible environment checks",
		"suspected_ssh_key_persistence": "Possible SSH key persistence", "suspected_account_lockout": "Possible account lockout",
		"suspected_privilege_escalation": "Possible privilege escalation", "suspected_data_destruction": "Possible data destruction",
		"suspected_other_persistence": "Possible other persistence", "ssh_key_persistence": "SSH key persistence",
		"account_lockout": "Account lockout", "privilege_escalation": "Privilege escalation", "data_destruction": "Data destruction",
		"other_persistence": "Other persistence", "action_outcomes": "Action outcomes", "detailed_outcomes": "Detailed outcome checks skipped for large session",
	}
	evidence := make(map[int]bool)
	refs := func(in []progress.Evidence) ([]int, []string) {
		var out []int
		var samples []string
		for _, ref := range in {
			if ref.Kind == "event" && ref.Index >= 0 && ref.Index < len(sess.Events) {
				number := ref.Index + 1
				out = append(out, number)
				evidence[number] = true
			} else if ref.Kind == "sample" && ref.Index >= 0 && ref.Index < len(sess.Samples) {
				samples = append(samples, sess.Samples[ref.Index].SHA256)
			}
		}
		return out, samples
	}
	awardLabels := map[string]string{
		"first_command": "First command reported successful", "second_command": "Second distinct command reported successful",
		"ssh_key_persistence":  "Written SSH key verified in file (login not tested)",
		"account_lockout":      "Another account's interactive shell disabled",
		"privilege_escalation": "Effective user changed to root",
		"data_destruction":     "Previously readable file removed",
		"other_persistence":    "Service changed from disabled to enabled (reboot not tested)",
	}
	for _, award := range a.Awards {
		events, samples := refs(award.Evidence)
		v.Awards = append(v.Awards, progressItemView{Label: awardLabels[award.Category], Points: award.Points, Evidence: events, Samples: samples})
	}
	for _, flag := range a.Flags {
		events, samples := refs(flag.Evidence)
		v.Flags = append(v.Flags, progressItemView{Label: labels[flag.Label], Evidence: events, Samples: samples})
	}
	for _, category := range a.Unknown {
		if label := labels[category]; label != "" {
			v.Unknown = append(v.Unknown, label)
		}
	}
	var numbers []int
	for number := range evidence {
		numbers = append(numbers, number)
	}
	slices.Sort(numbers)
	for _, number := range numbers {
		ev := sess.Events[number-1]
		status := ""
		proto := store.SessionProto(sess.AuthMethod)
		if ev.Kind == "cmd" && !slices.Contains(a.Unknown, "action_outcomes") && (proto == "ssh" || proto == "telnet") {
			status = fmt.Sprintf("recorded exit %d", ev.ExitCode)
		}
		v.Evidence = append(v.Evidence, progressEventView{Number: number, Input: ev.Input, Status: status})
	}
	return v
}
