package progress

import (
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

func TestAssessCommandsAndUnverifiedPersistence(t *testing.T) {
	events := []ingest.Event{
		{Kind: "login"},
		{Kind: "cmd", Input: "uname -a", ExitCode: 0},
		{Kind: "cmd", Input: "uname -a", ExitCode: 0},
		{Kind: "cmd", Input: "false", ExitCode: 1},
		{Kind: "exec", Input: "not known to run"},
		{Kind: "cmd", Input: "id", ExitCode: 0},
	}
	samples := []ingest.Sample{{Op: "write", Path: "/root/.ssh/authorized_keys"}}
	a := Assess(events, samples, Claims{}, true, true, "root")
	if a.Score != 2 || len(a.Awards) != 2 || a.Awards[0].Evidence[0].Index != 1 || a.Awards[1].Evidence[0].Index != 5 {
		t.Fatalf("unexpected scoring: %+v", a)
	}
	if len(a.Unknown) != 1 || a.Unknown[0] != "ssh_key_persistence" {
		t.Fatalf("key-file write should remain unconfirmed: %+v", a)
	}
	if zero := Assess(events[:1], nil, Claims{}, true, true, "root"); zero.Score != 0 {
		t.Fatalf("login-only score = %d, want zero", zero.Score)
	}
	if unknown := Assess(events, nil, Claims{}, false, true, "root"); unknown.Score != 0 || len(unknown.Unknown) != 1 || unknown.Unknown[0] != "action_outcomes" {
		t.Fatalf("unreliable exit codes were scored: %+v", unknown)
	}
}

func TestAssessRejectsInvalidAndDuplicateFlags(t *testing.T) {
	events := []ingest.Event{{Kind: "cmd", Input: "systemd-detect-virt"}, {Kind: "login"}, {Kind: "cmd", Input: "uname -a"}}
	valid := Flag{Label: "environment_checks", Evidence: []Evidence{{Kind: "event", Index: 0}}}
	a := Assess(events, nil, Claims{Flags: []Flag{
		valid, valid,
		{Label: "suspected_ransomware", Evidence: []Evidence{{Kind: "event", Index: 99}}},
		{Label: "suspected_ransomware", Evidence: []Evidence{{Kind: "event", Index: 1}}},
		{Label: "invented", Evidence: []Evidence{{Kind: "event", Index: 0}}},
	}}, true, true, "root")
	if len(a.Flags) != 1 || a.Flags[0].Label != valid.Label {
		t.Fatalf("unexpected flags: %+v", a.Flags)
	}
	if a := Assess(events, nil, Claims{Flags: []Flag{{Label: "environment_checks", Evidence: []Evidence{{Kind: "event", Index: 2}}}}}, true, true, "root"); len(a.Flags) != 0 {
		t.Fatalf("generic uname misclassified as detection: %+v", a.Flags)
	}
}
