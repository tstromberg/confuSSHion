package store

import (
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

func TestDedupePersonalitiesOnStartup(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	now := time.Now().UTC().Truncate(time.Second)

	// Seed two sessions of the same password-changing bot and one unrelated bot.
	s1ID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "s1", SID: "pw-1", Env: "dragonflybsd", Hostname: "dfly-01",
		OS: "DragonFly 6.4", Arch: "amd64", User: "macuser", AuthMethod: "password",
		RemoteIP: "198.51.100.10", StartTime: now.Add(-2 * time.Hour), EndTime: now.Add(-2*time.Hour + time.Second),
		Events: []ingest.Event{{TS: now.Add(-2 * time.Hour), Kind: "cmd", Input: `echo -e "macuser\n94FLIF4KgH0H\n94FLIF4KgH0H"|passwd|bash`}},
	})
	if err != nil {
		t.Fatalf("ingest s1: %v", err)
	}
	s2ID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "s1", SID: "pw-2", Env: "macos", Hostname: "studio-mini",
		OS: "macOS 15", Arch: "arm64", User: "composer", AuthMethod: "password",
		RemoteIP: "198.51.100.11", StartTime: now.Add(-time.Hour), EndTime: now.Add(-time.Hour + time.Second),
		Events: []ingest.Event{{TS: now.Add(-time.Hour), Kind: "cmd", Input: `echo -e "composer\nzVCXnO0Fvwxd\nzVCXnO0Fvwxd"|passwd|bash`}},
	})
	if err != nil {
		t.Fatalf("ingest s2: %v", err)
	}
	otherID, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "s1", SID: "other-1", Env: "solaris11", Hostname: "sparky-t4",
		OS: "Oracle Solaris 11.2", Arch: "sparc64", User: "root", AuthMethod: "password",
		RemoteIP: "198.51.100.12", StartTime: now, EndTime: now.Add(time.Second),
		Events: []ingest.Event{{TS: now, Kind: "cmd", Input: "uname -a"}},
	})
	if err != nil {
		t.Fatalf("ingest other: %v", err)
	}

	s1, err := st.GetSession(ctx, s1ID)
	if err != nil {
		t.Fatalf("get s1: %v", err)
	}
	other, err := st.GetSession(ctx, otherID)
	if err != nil {
		t.Fatalf("get other: %v", err)
	}
	targetHash := s1.PersonalityHash
	otherHash := other.PersonalityHash

	// Simulate an older DB where s1 and s2 had split legacy personality hashes.
	const legacyA = "legacyaaaaaa"
	const legacyB = "legacybbbbbb"
	if _, err := st.db.ExecContext(ctx, `DELETE FROM personalities WHERE hash = ?`, targetHash); err != nil {
		t.Fatalf("delete unified personality: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `
		INSERT INTO personalities (hash, canonical_text, name, latin_name, archetype, roast, dignity_score, signature_move, llm_status, llm_os_count, first_seen, last_seen, sightings, best_session_id)
		VALUES
			(?, 'old-a', 'The Password Flipper', 'Passwdus rapidus', 'Account Hijacker', 'Tries to change your password via bash.', '1/10', 'passwd|bash', 'done', 1, ?, ?, 5, ?),
			(?, 'old-b', 'The Fallback Tourist', 'Botulus fallbackus', 'SSH Opportunist', 'Fallback roast.', '3/10', '', 'pending', 0, ?, ?, 1, ?)`,
		legacyA, now.Add(-2*time.Hour).Unix(), now.Add(-2*time.Hour).Unix(), s1ID,
		legacyB, now.Add(-time.Hour).Unix(), now.Add(-time.Hour).Unix(), s2ID,
	); err != nil {
		t.Fatalf("insert legacy personalities: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE sessions SET personality_hash = ? WHERE id = ?`, legacyA, s1ID); err != nil {
		t.Fatalf("assign legacyA: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE sessions SET personality_hash = ? WHERE id = ?`, legacyB, s2ID); err != nil {
		t.Fatalf("assign legacyB: %v", err)
	}
	if err := st.SaveEnvRoast(ctx, legacyA, "dragonflybsd", "The Password Flipper meets DragonFly", "Piped passwd into bash."); err != nil {
		t.Fatalf("save legacyA env roast: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `
		INSERT INTO personality_links (hash_a, hash_b, reason, evidence, first_seen, last_seen, count)
		VALUES
			(?, ?, 'shared_c2', 'c2.example', ?, ?, 2),
			(?, ?, 'shared_c2', 'c2.example', ?, ?, 1)`,
		legacyA, legacyB, now.Unix(), now.Unix(),
		min(legacyA, otherHash), max(legacyA, otherHash), now.Unix(), now.Unix(),
	); err != nil {
		t.Fatalf("insert legacy links: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `DELETE FROM master_meta WHERE key = ?`, personalityDedupeKey); err != nil {
		t.Fatalf("clear dedupe marker: %v", err)
	}

	// Run startup dedupe migration.
	if err := st.dedupePersonalities(ctx); err != nil {
		t.Fatalf("dedupePersonalities: %v", err)
	}

	// Legacy split bots collapsed into targetHash with combined sightings and inherited LLM identity.
	merged, err := st.GetPersonality(ctx, targetHash)
	if err != nil {
		t.Fatalf("get merged personality: %v", err)
	}
	if merged.Name != "The Password Flipper" || merged.LLMStatus != "done" || merged.Sightings != 2 || merged.UniqueIPs != 2 {
		t.Fatalf("unexpected merged personality: %+v", merged)
	}
	if len(merged.AlterEgos) != 1 || merged.AlterEgos[0].OtherHash != otherHash {
		t.Fatalf("expected remapped alter-ego link to %s (and self-link dropped), got %+v", otherHash, merged.AlterEgos)
	}

	// Migrated env roast is intact on the merged species.
	s1After, err := st.GetSession(ctx, s1ID)
	if err != nil {
		t.Fatalf("get s1 after dedupe: %v", err)
	}
	s2After, err := st.GetSession(ctx, s2ID)
	if err != nil {
		t.Fatalf("get s2 after dedupe: %v", err)
	}
	if s1After.PersonalityHash != targetHash || s2After.PersonalityHash != targetHash {
		t.Fatalf("sessions not unified: s1=%s s2=%s want=%s", s1After.PersonalityHash, s2After.PersonalityHash, targetHash)
	}
	if s1After.SessionTitle != "The Password Flipper meets DragonFly" {
		t.Fatalf("expected migrated env roast title on s1, got %q", s1After.SessionTitle)
	}

	// Orphan legacy personalities were pruned.
	all, err := st.ListPersonalities(ctx, "sightings", 50)
	if err != nil {
		t.Fatalf("list personalities: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 total species after dedupe (merged + other), got %d", len(all))
	}
}
