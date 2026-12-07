package store

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

func TestDistinctiveCommandsUseGlobalFrequencyAndLatestOrder(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	ingestCommands := func(id string, offset time.Duration, commands ...string) string {
		t.Helper()
		bundle := &ingest.SessionBundle{Sensor: id, SID: id, AuthMethod: "password", User: "root", RemoteIP: id, StartTime: now.Add(offset), EndTime: now.Add(offset + time.Second)}
		for i, cmd := range commands {
			bundle.Events = append(bundle.Events, ingest.Event{TS: now.Add(offset + time.Duration(i)*time.Millisecond), Kind: "cmd", Input: cmd})
		}
		sid, _, err := st.IngestSession(ctx, bundle)
		if err != nil {
			t.Fatal(err)
		}
		session, err := st.GetSession(ctx, sid)
		if err != nil {
			t.Fatal(err)
		}
		return session.PersonalityHash
	}
	first := ingestCommands("first", 0, "uname -a", "id", "pwd", "cat /etc/issue", "hostname")
	second := ingestCommands("second", time.Minute, "uname -a", "id")
	ingestCommands("third", 2*time.Minute, "pwd", "ls -l")
	latest := ingestCommands("latest", 3*time.Minute, "id", "hostname", "uname -a", "cat /etc/issue", "pwd")
	if first != latest {
		t.Fatalf("reordered commands should have same personality: %s != %s", first, latest)
	}
	page, err := st.ListPersonalitiesPage(ctx, "newest", 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string][]string)
	firstIndex := -1
	for i, bot := range page {
		got[bot.Hash] = bot.DistinctiveCommands
		if bot.Hash == first {
			firstIndex = i
		}
	}
	for hash, want := range map[string][]string{
		first:  {"id", "hostname", "cat /etc/issue"},
		second: {"uname -a", "id"},
	} {
		if !slices.Equal(got[hash], want) {
			t.Errorf("%s commands = %s, want %s", hash, fmt.Sprint(got[hash]), fmt.Sprint(want))
		}
	}
	if firstIndex < 0 {
		t.Fatal("first personality missing")
	}
	limited, err := st.ListPersonalitiesPage(ctx, "newest", 1, firstIndex)
	if err != nil || len(limited) != 1 || !slices.Equal(limited[0].DistinctiveCommands, got[first]) {
		t.Fatalf("ranking changed on a one-item page: %v, %v", limited, err)
	}
}

func TestDistinctiveCommandsIncludeActionEvenWhenCommon(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	var firstID string
	for i, commands := range [][]string{
		{"uname -a", "echo key >> ~/.ssh/authorized_keys", "pwd", "whoami"},
		{"echo key >> ~/.ssh/authorized_keys", "hostname"},
	} {
		id := []string{"action-a", "action-b"}[i]
		bundle := &ingest.SessionBundle{SID: id, Sensor: id, User: "root", AuthMethod: "password", RemoteIP: id, StartTime: now.Add(time.Duration(i) * time.Minute), EndTime: now.Add(time.Duration(i)*time.Minute + time.Second)}
		for j, command := range commands {
			bundle.Events = append(bundle.Events, ingest.Event{Kind: "cmd", Input: command, TS: now.Add(time.Duration(j) * time.Millisecond)})
		}
		sid, _, err := st.IngestSession(ctx, bundle)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			firstID = sid
		}
	}
	session, err := st.GetSession(ctx, firstID)
	if err != nil {
		t.Fatal(err)
	}
	bots, err := st.ListPersonalitiesPage(ctx, "newest", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, bot := range bots {
		if bot.Hash == session.PersonalityHash {
			want := []string{"uname -a", "echo key >> ~/.ssh/authorized_keys", "pwd"}
			if !slices.Equal(bot.DistinctiveCommands, want) {
				t.Fatalf("selected %v, want %v", bot.DistinctiveCommands, want)
			}
			return
		}
	}
	t.Fatal("personality missing")
}
