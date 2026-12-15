package store

import (
	"strconv"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

// TestListSessionsDedupe checks that a replayed attack lists once per
// honeypot, whoever sends it, and that sessions recorded without a hash get one.
func TestListSessionsDedupe(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck // in-memory store
	start := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	for i, in := range []struct{ host, user, cmd string }{
		{"a", "root", "id"}, {"a", "admin", "id"}, {"a", "pi", "id"}, {"b", "root", "id"}, {"a", "root", "uname"},
	} {
		n := strconv.Itoa(i)
		ts := start.Add(time.Duration(i) * time.Hour)
		if _, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
			Sensor: "s", SID: "sid" + n, Env: "e", Hostname: in.host, User: in.user, AuthMethod: "password",
			RemoteIP: "10.0.0." + n, StartTime: ts, EndTime: ts, Events: []ingest.Event{{TS: ts, Kind: "exec", Input: in.cmd}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	check := func() {
		t.Helper()
		got, err := st.ListSessions(ctx, &SessionFilter{Dedupe: true})
		if err != nil || len(got) != 3 {
			t.Fatalf("deduped = %d, %v; want 3", len(got), err)
		}
		if got[2].Hostname != "a" || got[2].User != "pi" || got[2].Repeats != 3 {
			t.Errorf("replayed attack = %s %s ×%d, want the newest, pi on a, ×3", got[2].Hostname, got[2].User, got[2].Repeats)
		}
		if one, err := st.ListSessions(ctx, &SessionFilter{Dedupe: true, User: "root", Limit: 1, Offset: 2}); err != nil || len(one) != 1 || one[0].Repeats != 1 {
			t.Errorf("filtered page = %v, %v", one, err)
		}
		if all, err := st.ListSessions(ctx, &SessionFilter{}); err != nil || len(all) != 5 {
			t.Errorf("all = %d, %v", len(all), err)
		}
	}
	check()
	if _, err := st.db.ExecContext(ctx, `UPDATE sessions SET interaction_hash = ''`); err != nil {
		t.Fatal(err)
	}
	if err := st.backfillInteractions(ctx); err != nil {
		t.Fatal(err)
	}
	check()

	// Simulate an upgrade from an older DB whose interaction_hash values were computed before hex normalization.
	if _, err := st.db.ExecContext(ctx, `UPDATE sessions SET interaction_hash = 'stale-' || id`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `DELETE FROM master_meta WHERE key = ?`, interactionHashVersionKey); err != nil {
		t.Fatal(err)
	}
	if err := st.backfillInteractions(ctx); err != nil {
		t.Fatal(err)
	}
	check()

	// DedupeInputs collapses identical inputs even across distinct honeypots.
	byInputs, err := st.ListSessions(ctx, &SessionFilter{DedupeInputs: true})
	if err != nil {
		t.Fatalf("DedupeInputs: %v", err)
	}
	if len(byInputs) != 2 {
		t.Fatalf("DedupeInputs len = %d, want 2 (id and uname)", len(byInputs))
	}
	if byInputs[0].Hostname != "a" || byInputs[0].Repeats != 1 {
		t.Errorf("newest input bucket = %s ×%d, want a ×1", byInputs[0].Hostname, byInputs[0].Repeats)
	}
	if byInputs[1].Hostname != "b" || byInputs[1].Repeats != 4 {
		t.Errorf("replayed input bucket = %s ×%d, want b ×4 across honeypots a and b", byInputs[1].Hostname, byInputs[1].Repeats)
	}
}
