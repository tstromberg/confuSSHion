package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

func makeSupersessionBundle(sid string, start time.Time, dur time.Duration, cmd, out string) *ingest.SessionBundle {
	return &ingest.SessionBundle{
		Sensor:        "s-ubu",
		SID:           sid,
		Env:           "ubuntu-amd64",
		Hostname:      "ml-node-01",
		OS:            "Ubuntu 24.04.5 LTS x86_64",
		Arch:          "x86_64",
		User:          "root",
		AuthUser:      "root",
		AuthMethod:    "password",
		Password:      "gpu123",
		ClientVersion: "SSH-2.0-Go",
		RemoteAddr:    "198.51.100.20:41000",
		RemoteIP:      "198.51.100.20",
		LocalAddr:     "10.0.0.1:22",
		StartTime:     start,
		EndTime:       start.Add(dur),
		RXBytes:       100,
		TXBytes:       250,
		LLMCalls:      1,
		Events: []ingest.Event{
			{TS: start, Kind: "exec", Input: cmd, Output: out, ExitCode: 0},
		},
	}
}

func TestSupersessionLiveMerge(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	base := time.Now().UTC().Truncate(time.Second).Add(-12 * time.Hour)

	// Three consecutive 1-command SSH sessions within 4h gaps merge into one supersession.
	id1, new1, err := st.IngestSession(ctx, makeSupersessionBundle("sid-1", base, 2*time.Second, "uname -m", "x86_64\n"))
	if err != nil || !new1 {
		t.Fatalf("ingest sid-1: id=%s new=%v err=%v", id1, new1, err)
	}
	s1Initial, err := st.GetSession(ctx, id1)
	if err != nil {
		t.Fatalf("get initial s1: %v", err)
	}
	initialHash := s1Initial.PersonalityHash

	second := makeSupersessionBundle("sid-2", base.Add(2*time.Minute), 3*time.Second, "nproc", "16\n")
	second.Samples = []ingest.Sample{
		{TS: second.StartTime, SHA256: strings.Repeat("a", 64), Op: "read", Path: "/tmp/sample", LoginSID: second.SID},
	}
	id2, _, err := st.IngestSession(ctx, second)
	if err != nil || id2 != id1 {
		t.Fatalf("expected sid-2 to merge into %s, got %s err=%v", id1, id2, err)
	}

	// Third login arrives 3h59m after login #2 ended (within 4h idle window).
	t3 := base.Add(2*time.Minute + 3*time.Second + 3*time.Hour + 59*time.Minute)
	id3, _, err := st.IngestSession(ctx, makeSupersessionBundle("sid-3", t3, 4*time.Second, "nvidia-smi --query-gpu=name --format=csv,noheader", "NVIDIA GeForce RTX 4090\n"))
	if err != nil || id3 != id1 {
		t.Fatalf("expected sid-3 to merge into %s, got %s err=%v", id1, id3, err)
	}

	// Re-ingesting already-merged sid-2 must be an idempotent no-op.
	dupID, dupNew, err := st.IngestSession(ctx, makeSupersessionBundle("sid-2", base.Add(2*time.Minute), 3*time.Second, "nproc", "16\n"))
	if err != nil || dupID != id1 || dupNew {
		t.Fatalf("duplicate merged sid-2 mismatch: id=%s new=%v err=%v", dupID, dupNew, err)
	}

	// Verify combined supersession state.
	got, err := st.GetSession(ctx, id1)
	if err != nil {
		t.Fatalf("get merged session: %v", err)
	}
	if got.LoginCount != 3 || len(got.Logins) != 3 || got.DurationMS != 9000 {
		t.Fatalf("unexpected merged login/dur: count=%d len=%d dur=%dms", got.LoginCount, len(got.Logins), got.DurationMS)
	}
	if got.CommandCount != 3 || got.LLMCalls != 3 || got.RXBytes != 300 || got.TXBytes != 750 {
		t.Fatalf("unexpected combined aggregates: cmds=%d llm=%d rx=%d tx=%d", got.CommandCount, got.LLMCalls, got.RXBytes, got.TXBytes)
	}
	if len(got.Events) != 3 || got.Events[0].LoginSID != "sid-1" || got.Events[1].LoginSID != "sid-2" || got.Events[2].LoginSID != "sid-3" {
		t.Fatalf("unexpected merged events: %+v", got.Events)
	}
	if len(got.Samples) != 1 || got.Samples[0].LoginSID != "sid-2" {
		t.Fatalf("merged sample lost its original login: %+v", got.Samples)
	}
	if got.PersonalityHash == initialHash {
		t.Fatalf("expected personality hash to update after merging new commands, still %s", initialHash)
	}
	if _, err := st.GetPersonality(ctx, initialHash); err == nil {
		t.Fatalf("expected orphaned initial personality %s to be deleted", initialHash)
	}
	mergedP, err := st.GetPersonality(ctx, got.PersonalityHash)
	if err != nil || mergedP.Sightings != 1 || mergedP.TotalCommands != 3 {
		t.Fatalf("unexpected merged personality: %+v err=%v", mergedP, err)
	}

	// Legacy child session ID lookup resolves to the canonical supersession.
	resolved, err := st.GetSession(ctx, MakeSessionID("s-ubu", "sid-2"))
	if err != nil || resolved.ID != id1 {
		t.Fatalf("expected legacy ID to resolve to %s, got %+v err=%v", id1, resolved, err)
	}

	// FTS search finds commands from all merged logins under the supersession ID.
	for _, term := range []string{"x86_64", "nproc", "4090"} {
		hits, fErr := st.ListSessions(ctx, &SessionFilter{Query: term})
		if fErr != nil || len(hits) != 1 || hits[0].ID != id1 {
			t.Fatalf("FTS query %q: hits=%d err=%v", term, len(hits), fErr)
		}
	}
}

func TestSupersessionBoundaries(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	base := time.Now().UTC().Truncate(time.Second).Add(-12 * time.Hour)
	id1, _, err := st.IngestSession(ctx, makeSupersessionBundle("sid-1", base, 2*time.Second, "uname -m", "x86_64\n"))
	if err != nil {
		t.Fatalf("ingest sid-1: %v", err)
	}

	// Gap > 4h starts a new supersession.
	tAfterGap := base.Add(2*time.Second + SupersessionGap + time.Second)
	if id, _, err := st.IngestSession(ctx, makeSupersessionBundle("sid-gap", tAfterGap, time.Second, "whoami", "root\n")); err != nil || id == id1 {
		t.Fatalf("expected >4h gap to create new session, got id=%s err=%v", id, err)
	}

	// Different password within 4h starts a new supersession.
	diffPass := makeSupersessionBundle("sid-pass", base.Add(5*time.Minute), time.Second, "id", "uid=0\n")
	diffPass.Password = "otherpass"
	if id, _, err := st.IngestSession(ctx, diffPass); err != nil || id == id1 {
		t.Fatalf("expected different password to create new session, got id=%s err=%v", id, err)
	}

	// Different OS persona (rotation) within 4h starts a new supersession.
	diffEnv := makeSupersessionBundle("sid-env", base.Add(6*time.Minute), time.Second, "uname -a", "SunOS\n")
	diffEnv.Env = "solaris11"
	diffEnv.Hostname = "sparky-t4"
	if id, _, err := st.IngestSession(ctx, diffEnv); err != nil || id == id1 {
		t.Fatalf("expected different env to create new session, got id=%s err=%v", id, err)
	}

	// Public key sessions merge on same pubkey and split on different pubkey.
	pk1 := makeSupersessionBundle("pk-a", base.Add(10*time.Minute), time.Second, "uname -m", "x86_64\n")
	pk1.AuthMethod = "publickey"
	pk1.Password = ""
	pk1.PublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeyOne test1"
	pk1ID, _, err := st.IngestSession(ctx, pk1)
	if err != nil {
		t.Fatalf("ingest pk-a: %v", err)
	}
	pk2 := makeSupersessionBundle("pk-b", base.Add(12*time.Minute), time.Second, "nproc", "16\n")
	pk2.AuthMethod = "publickey"
	pk2.Password = ""
	pk2.PublicKey = pk1.PublicKey
	if id, _, err := st.IngestSession(ctx, pk2); err != nil || id != pk1ID {
		t.Fatalf("expected same pubkey to merge into %s, got %s err=%v", pk1ID, id, err)
	}
	pk3 := makeSupersessionBundle("pk-c", base.Add(13*time.Minute), time.Second, "whoami", "root\n")
	pk3.AuthMethod = "publickey"
	pk3.Password = ""
	pk3.PublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeyTwo test2"
	if id, _, err := st.IngestSession(ctx, pk3); err != nil || id == pk1ID {
		t.Fatalf("expected different pubkey to create separate session, got %s err=%v", id, err)
	}
}

func TestSupersessionBackfillCompactionOnOpen(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "master.db")

	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("initial open: %v", err)
	}

	// Simulate pre-supersession legacy data: 3 separate sessions within 4h + 1 session 5h later.
	base := time.Now().UTC().Truncate(time.Second).Add(-24 * time.Hour)
	insertLegacy := func(sid string, start time.Time, durMS int64, cmd, out, pHash string) string {
		id := MakeSessionID("sensor-1", sid)
		end := start.Add(time.Duration(durMS) * time.Millisecond)
		if _, err := st.db.ExecContext(ctx, `
			INSERT OR IGNORE INTO personalities (
				hash, canonical_text, name, llm_status, first_seen, last_seen,
				sightings, total_commands, total_errors, total_duration_ms, best_session_id, best_score
			) VALUES (?, ?, 'Legacy Bot', 'pending', ?, ?, 1, 1, 0, ?, ?, 10)`,
			pHash, cmd, start.Unix(), start.Unix(), durMS, id,
		); err != nil {
			t.Fatalf("insert legacy personality %s: %v", pHash, err)
		}
		if _, err := st.db.ExecContext(ctx, `
			INSERT INTO sessions (
				id, sensor, sid, env, hostname, os, arch, user, auth_user, auth_method,
				password, public_key, client_version, remote_addr, remote_ip, local_addr,
				login_command, start_time, end_time, duration_ms, llm_calls, rx_bytes, tx_bytes,
				command_count, error_count, comedy_score, personality_hash, exact_hash, opening_hash,
				is_new_species, ingested_at, login_count
			) VALUES (?, 'sensor-1', ?, 'freebsd-amd64', 'beastie-01', 'FreeBSD 15.1', 'amd64',
			          'root', 'root', 'password', 'toor', '', 'SSH-2.0-libssh2', '203.0.113.88:5000',
			          '203.0.113.88', '10.0.0.1:22', ?, ?, ?, ?, 0, 50, 80, 1, 0, 10, ?, ?, ?, 1, ?, 1)`,
			id, sid, cmd, start.Unix(), end.Unix(), durMS, pHash, pHash, pHash, start.Unix(),
		); err != nil {
			t.Fatalf("insert legacy session %s: %v", sid, err)
		}
		if _, err := st.db.ExecContext(ctx,
			`INSERT INTO events (session_id, ts, kind, input, output, exit_code, login_sid) VALUES (?, ?, 'exec', ?, ?, 0, '')`,
			id, start.Unix(), cmd, out,
		); err != nil {
			t.Fatalf("insert legacy event %s: %v", sid, err)
		}
		if _, err := st.db.ExecContext(ctx,
			`INSERT INTO events_fts (session_id, input, output) VALUES (?, ?, ?)`,
			id, cmd, out,
		); err != nil {
			t.Fatalf("insert legacy fts %s: %v", sid, err)
		}
		return id
	}

	id1 := insertLegacy("old-1", base, 1000, "uname -m", "amd64\n", "legacyhash111")
	id2 := insertLegacy("old-2", base.Add(30*time.Second), 2000, "nvidia-smi -L", "GPU 0: NVIDIA L4\n", "legacyhash222")
	id3 := insertLegacy("old-3", base.Add(2*time.Hour), 3000, "sysctl -n kern.vm_guest", "none\n", "legacyhash333")
	id4 := insertLegacy("old-4", base.Add(7*time.Hour), 1500, "whoami", "root\n", "legacyhash444")

	// Clear the migration marker so reopening runs the backfill automatically.
	if _, err := st.db.ExecContext(ctx, `DELETE FROM master_meta WHERE key = ?`, supersessionMigrationKey); err != nil {
		t.Fatalf("clear meta: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close initial db: %v", err)
	}

	// Re-open triggers automatic historical compaction.
	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	t.Cleanup(func() {
		if err := st2.Close(); err != nil {
			t.Errorf("close reopened db: %v", err)
		}
	})

	stats, err := st2.GetStats(ctx)
	if err != nil {
		t.Fatalf("get stats: %v", err)
	}
	if stats.TotalSessions != 2 {
		t.Fatalf("expected 2 compacted sessions (3 merged + 1 after 5h gap), got %d", stats.TotalSessions)
	}

	merged, err := st2.GetSession(ctx, id1)
	if err != nil {
		t.Fatalf("get compacted lead %s: %v", id1, err)
	}
	if merged.LoginCount != 3 || len(merged.Logins) != 3 || merged.CommandCount != 3 || merged.DurationMS != 6000 {
		t.Fatalf("unexpected compacted session: logins=%d/%d cmds=%d dur=%d",
			merged.LoginCount, len(merged.Logins), merged.CommandCount, merged.DurationMS)
	}

	// Legacy child IDs resolve to lead.
	for _, legacyID := range []string{id2, id3} {
		resolved, rErr := st2.GetSession(ctx, legacyID)
		if rErr != nil || resolved.ID != id1 {
			t.Fatalf("legacy %s => got %+v err=%v, want %s", legacyID, resolved, rErr, id1)
		}
	}

	// Orphan legacy personalities were removed.
	for _, oldHash := range []string{"legacyhash111", "legacyhash222", "legacyhash333"} {
		if _, pErr := st2.GetPersonality(ctx, oldHash); pErr == nil {
			t.Fatalf("expected orphaned legacy personality %s to be deleted", oldHash)
		}
	}

	// Session 4 stayed separate.
	s4, err := st2.GetSession(ctx, id4)
	if err != nil || s4.LoginCount != 1 {
		t.Fatalf("unexpected s4: %+v err=%v", s4, err)
	}

	// FTS search finds compacted events under lead ID.
	hits, err := st2.ListSessions(ctx, &SessionFilter{Query: "kern.vm_guest"})
	if err != nil || len(hits) != 1 || hits[0].ID != id1 {
		t.Fatalf("expected FTS hit on %s after backfill, got %d err=%v", id1, len(hits), err)
	}

	// Running CompactSessions a second time is an idempotent no-op.
	n, err := st2.CompactSessions(ctx)
	if err != nil || n != 0 {
		t.Fatalf("expected second CompactSessions to merge 0, got %d err=%v", n, err)
	}
}

func TestListPendingRoastsSettled(t *testing.T) {
	ctx := context.Background()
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
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:    "s1",
		SID:       "settle-1",
		Env:       "solaris11",
		Hostname:  "sparky-t4",
		OS:        "Oracle Solaris 11.2",
		Arch:      "sparc64",
		User:      "root",
		Password:  "123456",
		RemoteIP:  "203.0.113.5",
		StartTime: now,
		EndTime:   now.Add(2 * time.Second),
		Events: []ingest.Event{
			{TS: now, Kind: "exec", Input: "apt-get update", Output: "not found\n", ExitCode: 127},
		},
	})
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}

	// With a 2-minute settle delay, a freshly ingested session is not yet ready.
	pending, err := st.ListPendingRoastsSettled(ctx, 5, 2*time.Minute)
	if err != nil || len(pending) != 0 {
		t.Fatalf("expected 0 settled roasts immediately after ingest, got %d err=%v", len(pending), err)
	}

	// Once ingested_at is older than the settle delay, it becomes eligible.
	if _, err := st.db.ExecContext(ctx, `UPDATE sessions SET ingested_at = ? WHERE id = ?`, now.Add(-3*time.Minute).Unix(), id); err != nil {
		t.Fatalf("backdate ingested_at: %v", err)
	}
	pending, err = st.ListPendingRoastsSettled(ctx, 5, 2*time.Minute)
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected 1 settled roast after quiet period, got %d err=%v", len(pending), err)
	}
}

func TestSupersessionOverlappingDurationUsesUnion(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	base := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	// Login #1: [0s, 150s], Login #2: [50s, 200s] -> union is 200s (not 300s).
	// Login #3: [300s, 450s] -> disjoint 150s -> total active duration = 350s (350000ms).
	id1, _, err := st.IngestSession(ctx, makeSupersessionBundle("ov-1", base, 150*time.Second, "sh", ""))
	if err != nil {
		t.Fatalf("ingest ov-1: %v", err)
	}
	id2, _, err := st.IngestSession(ctx, makeSupersessionBundle("ov-2", base.Add(50*time.Second), 150*time.Second, "sh", ""))
	if err != nil || id2 != id1 {
		t.Fatalf("ingest ov-2: id=%s want=%s err=%v", id2, id1, err)
	}
	id3, _, err := st.IngestSession(ctx, makeSupersessionBundle("ov-3", base.Add(300*time.Second), 150*time.Second, "sh", ""))
	if err != nil || id3 != id1 {
		t.Fatalf("ingest ov-3: id=%s want=%s err=%v", id3, id1, err)
	}

	got, err := st.GetSession(ctx, id1)
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	if got.DurationMS != 350000 {
		t.Fatalf("DurationMS = %d, want 350000 (union of overlapping intervals)", got.DurationMS)
	}
}
