package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

func TestIdentityBackfillQueuesOnceAndKeepsPublishedText(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "master.db")
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if st == nil {
			return
		}
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	now := time.Now().UTC()
	sid, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "fixture", SID: "pg-1", Env: "test-env", Hostname: "test-host", AuthMethod: "pgsql/reporting",
		StartTime: now, EndTime: now, Events: []ingest.Event{{TS: now, Kind: "sql", Input: "SELECT 1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := st.GetSession(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	hash := sess.PersonalityHash
	if err := st.SaveRoast(ctx, &Personality{Hash: hash, Name: "Old Name", Roast: "Old species roast", LLMOSCount: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnvRoast(ctx, hash, "test-env", "Old Encounter", "Old encounter roast"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO personalities
		(hash, name, llm_status, llm_attempts, llm_next_retry, first_seen, last_seen)
		VALUES ('static', 'Static Identity', 'static', 0, 0, 1, 1), ('failed', 'Failed Identity', 'failed', 8, 9999999999, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	species, encounters, err := st.QueueIdentityBackfill(ctx)
	if err != nil || species != 3 || encounters != 1 {
		t.Fatalf("backfill counts = %d, %d, err = %v", species, encounters, err)
	}
	pending, err := st.ListPendingRoasts(ctx, 10)
	if err != nil || len(pending) != 3 {
		t.Fatalf("pending species = %d, err = %v", len(pending), err)
	}
	sess, err = st.GetSession(ctx, sid)
	if err != nil || sess.PersonalityName != "Old Name" || sess.SessionTitle != "Old Encounter" || sess.PersonalityRoast != "Old encounter roast" {
		t.Fatalf("old text was not kept visible: %+v, %v", sess, err)
	}
	if got, err := st.ListPendingEnvRoastsSettled(ctx, 10, 0); err != nil || len(got) != 0 {
		t.Fatalf("encounter queued before species refresh: %+v, %v", got, err)
	}
	if err := st.SaveRoast(ctx, &Personality{Hash: hash, Name: "New Name", Roast: "New roast", LLMOSCount: 1}); err != nil {
		t.Fatal(err)
	}
	if got, err := st.ListPendingEnvRoastsSettled(ctx, 10, 0); err != nil || len(got) != 1 || got[0].PersonalityName != "New Name" {
		t.Fatalf("encounter was not queued with refreshed species name: %+v, %v", got, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if species, encounters, err := st.QueueIdentityBackfill(ctx); err != nil || species != 0 || encounters != 0 {
		t.Fatalf("restart requeued the backfill: %d, %d, %v", species, encounters, err)
	}
	if p, err := st.GetPersonality(ctx, hash); err != nil || p.Name != "New Name" || p.LLMStatus != "done" {
		t.Fatalf("restart changed refreshed identity: %+v, %v", p, err)
	}
}
