package store

import (
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

func TestPersonalityRecentSightingsCountsAndSort(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	for i, tc := range []struct {
		id, command string
		ago         time.Duration
	}{
		{"a-old", "uname -a", 48 * time.Hour},
		{"a-new", "uname -a", time.Hour},
		{"b-one", "whoami", 2 * time.Hour},
		{"b-two", "whoami", 3 * time.Hour},
	} {
		start := now.Add(-tc.ago)
		bundle := &ingest.SessionBundle{SID: tc.id, Sensor: tc.id, RemoteIP: tc.id, AuthMethod: "password", StartTime: start, EndTime: start.Add(time.Second), Events: []ingest.Event{{Kind: "cmd", Input: tc.command, TS: start}}}
		if _, _, err := st.IngestSession(ctx, bundle); err != nil {
			t.Fatalf("ingest %d: %v", i, err)
		}
	}
	bots, err := st.ListPersonalitiesPage(ctx, "recent", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(bots) != 2 || bots[0].CanonicalText != "whoami" || bots[0].RecentSightings != 2 || bots[0].Sightings != 2 || bots[1].CanonicalText != "uname -a" || bots[1].RecentSightings != 1 || bots[1].Sightings != 2 {
		t.Fatalf("unexpected recent ordering or counts: %+v", bots)
	}
}
