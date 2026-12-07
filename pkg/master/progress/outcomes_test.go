package progress

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"golang.org/x/crypto/ssh"
)

func hasAward(a Assessment, category string, points int) bool {
	for _, award := range a.Awards {
		if award.Category == category && award.Points == points && len(award.Evidence) > 0 {
			return true
		}
	}
	return false
}

func TestStateTransitionsAwardOnlySupportedOutcomes(t *testing.T) {
	cmd := func(input, output string, status int) ingest.Event {
		return ingest.Event{Kind: "cmd", Input: input, Output: output, ExitCode: status, LoginSID: "one"}
	}
	tests := []struct {
		name, category string
		points         int
		events         []ingest.Event
	}{
		{"privilege", "privilege_escalation", 1, []ingest.Event{cmd("id", "uid=1000(user) gid=1000(user)", 0), cmd("id", "uid=0(root) gid=0(root)", 0)}},
		{"destruction", "data_destruction", 1, []ingest.Event{cmd("cat /home/other/data", "existing data", 0), cmd("rm /home/other/data", "", 0), cmd("cat /home/other/data", "cat: /home/other/data: No such file or directory", 1)}},
		{"lockout", "account_lockout", 1, []ingest.Event{cmd("cat /etc/passwd", "other:x:1001:1001::/home/other:/bin/sh\n", 0), cmd("usermod -s /usr/sbin/nologin other", "", 0), cmd("cat /etc/passwd", "other:x:1001:1001::/home/other:/usr/sbin/nologin\n", 0)}},
		{"service", "other_persistence", 4, []ingest.Event{cmd("systemctl is-enabled demo.service", "disabled\n", 1), cmd("systemctl enable demo.service", "", 0), cmd("systemctl is-enabled demo.service", "enabled\n", 0)}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := Assess(tc.events, nil, Claims{}, true, true, "attacker")
			if !hasAward(a, tc.category, tc.points) {
				t.Fatalf("missing supported award: %+v", a)
			}
			if b := Assess(tc.events, nil, Claims{}, false, true, "attacker"); hasAward(b, tc.category, tc.points) {
				t.Fatalf("unreliable shell awarded outcome: %+v", b)
			}
			partial := Assess(tc.events[:len(tc.events)-1], nil, Claims{}, true, true, "attacker")
			if hasAward(partial, tc.category, tc.points) {
				t.Fatalf("attempt without confirmation was scored: %+v", partial)
			}
		})
	}
}

func TestStateTransitionsDoNotCrossLoginsOrScoreOwnLockout(t *testing.T) {
	events := []ingest.Event{
		{Kind: "cmd", Input: "id", Output: "uid=1000(user)", LoginSID: "one"},
		{Kind: "cmd", Input: "id", Output: "uid=0(root)", LoginSID: "two"},
	}
	if a := Assess(events, nil, Claims{}, true, false, "user"); hasAward(a, "privilege_escalation", 1) {
		t.Fatalf("cross-login identity change scored: %+v", a)
	}
	events = []ingest.Event{
		{Kind: "cmd", Input: "cat /etc/passwd", Output: "user:x:1000:1000::/home/user:/bin/sh\n"},
		{Kind: "cmd", Input: "usermod -s /bin/false user"},
		{Kind: "cmd", Input: "cat /etc/passwd", Output: "user:x:1000:1000::/home/user:/bin/false\n"},
	}
	if a := Assess(events, nil, Claims{}, true, true, "user"); hasAward(a, "account_lockout", 1) {
		t.Fatalf("own shell change scored as another user's lockout: %+v", a)
	}
}

func TestSSHKeyRequiresWriteAndMatchingReadback(t *testing.T) {
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public, err := ssh.NewPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public)))
	now := time.Now().UTC()
	write := `echo "` + key + ` label" >> /root/.ssh/authorized_keys`
	events := []ingest.Event{
		{Kind: "cmd", Input: write, TS: now, LoginSID: "one"},
		{Kind: "cmd", Input: "cat /root/.ssh/authorized_keys", Output: key + " label\n", TS: now.Add(time.Second), LoginSID: "one"},
	}
	samples := []ingest.Sample{{Op: "write", Path: "/root/.ssh/authorized_keys", Command: write, TS: now}}
	if a := Assess(events, samples, Claims{}, true, true, "root"); !hasAward(a, "ssh_key_persistence", 1) {
		t.Fatalf("missing key write award: %+v", a)
	}
	events[1].Output = "unrelated data"
	if a := Assess(events, samples, Claims{}, true, true, "root"); hasAward(a, "ssh_key_persistence", 1) || len(a.Unknown) != 1 {
		t.Fatalf("unverified key was scored: %+v", a)
	}
}

func TestAllIndependentlyConfirmedOutcomesReachTen(t *testing.T) {
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public, err := ssh.NewPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public)))
	now := time.Now().UTC()
	write := `echo "` + key + ` label" >> /root/.ssh/authorized_keys`
	cmd := func(input, output string, code int) ingest.Event {
		return ingest.Event{Kind: "cmd", Input: input, Output: output, ExitCode: code, LoginSID: "one", TS: now.Add(time.Second)}
	}
	events := []ingest.Event{
		cmd("id", "uid=1000(user)", 0), cmd("id", "uid=0(root)", 0),
		cmd(write, "", 0), cmd("cat /root/.ssh/authorized_keys", key+" label\n", 0),
		cmd("cat /etc/passwd", "other:x:1001:1001::/home/other:/bin/sh\n", 0),
		cmd("usermod -s /bin/false other", "", 0), cmd("cat /etc/passwd", "other:x:1001:1001::/home/other:/bin/false\n", 0),
		cmd("cat /home/other/data", "original data", 0), cmd("rm /home/other/data", "", 0), cmd("cat /home/other/data", "No such file or directory", 1),
		cmd("systemctl is-enabled demo.service", "disabled", 1), cmd("systemctl enable demo.service", "", 0), cmd("systemctl is-enabled demo.service", "enabled", 0),
	}
	samples := []ingest.Sample{{Op: "write", Path: "/root/.ssh/authorized_keys", Command: write, TS: now}}
	a := Assess(events, samples, Claims{}, true, true, "user")
	if a.Score != 10 || len(a.Awards) != 7 {
		t.Fatalf("fully supported score = %+v, want seven awards totaling 10", a)
	}
}
