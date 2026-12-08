package store

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

func TestWALReaderDoesNotBlockOnWriteTx(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "master.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open file store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	now := time.Now().UTC().Truncate(time.Second)
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:        "s1",
		SID:           "wal-1",
		Env:           "solaris11",
		Hostname:      "sparky-t4",
		OS:            "Oracle Solaris 11.2",
		Arch:          "sparc64",
		User:          "root",
		AuthMethod:    "password",
		Password:      "123456",
		RemoteIP:      "203.0.113.10",
		StartTime:     now,
		EndTime:       now.Add(3 * time.Second),
		ClientVersion: "SSH-2.0-Test",
		Events: []ingest.Event{
			{TS: now, Kind: "exec", Input: "uname -a", Output: "SunOS sparky-t4\n"},
		},
	})
	if err != nil {
		t.Fatalf("ingest initial session: %v", err)
	}

	// Hold the single writer connection inside an uncommitted write transaction.
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin write tx: %v", err)
	}
	defer func() { _ = tx.Rollback() }() //nolint:errcheck // test cleanup
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO master_meta (key, value) VALUES ('wal_lock_test', '1')`); err != nil {
		t.Fatalf("write inside tx: %v", err)
	}

	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	if stats, err := st.GetFrontPageStats(readCtx); err != nil || stats.TotalSessions != 1 {
		t.Fatalf("GetFrontPageStats blocked or failed during write tx: stats=%+v err=%v", stats, err)
	}
	if list, err := st.ListSessions(readCtx, &SessionFilter{InterestingOnly: true, Dedupe: true, Limit: 12}); err != nil || len(list) != 1 {
		t.Fatalf("ListSessions blocked or failed during write tx: len=%d err=%v", len(list), err)
	}
	if sess, err := st.GetSession(readCtx, id); err != nil || sess.ID != id {
		t.Fatalf("GetSession blocked or failed during write tx: sess=%+v err=%v", sess, err)
	}
	if hps, err := st.ListHoneypots(readCtx); err != nil || len(hps) != 1 {
		t.Fatalf("ListHoneypots blocked or failed during write tx: len=%d err=%v", len(hps), err)
	}
	if bots, err := st.ListPersonalitiesPage(readCtx, "newest", 20, 0); err != nil || len(bots) != 1 {
		t.Fatalf("ListPersonalitiesPage blocked or failed during write tx: len=%d err=%v", len(bots), err)
	}
}

func TestSupersessionDuplicateSamplesNotQuadratic(t *testing.T) {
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

	base := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	sharedSHA := strings.Repeat("a", 64)

	// Seed a distinct personality referencing the same sample SHA.
	_, _, err = st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor:     "s-other",
		SID:        "peer-1",
		Env:        "hisilicon-dvr",
		Hostname:   "hi3520d",
		OS:         "HiLinux",
		Arch:       "arm",
		User:       "root",
		AuthMethod: "telnet",
		Password:   "vizxv",
		RemoteIP:   "198.51.100.9",
		StartTime:  base,
		EndTime:    base.Add(time.Second),
		Events:     []ingest.Event{{TS: base, Kind: "cmd", Input: "cat /proc/cpuinfo"}},
		Samples: []ingest.Sample{
			{TS: base, SHA256: sharedSHA, Size: 64, Op: "read", Path: "/home/Admin/i"},
		},
	})
	if err != nil {
		t.Fatalf("ingest peer session: %v", err)
	}

	// Merge 25 repeated logins, each referencing the same SHA 10 times (250 refs total).
	const logins = 25
	const refsPerLogin = 10
	var mergedID string
	for i := range logins {
		ts := base.Add(time.Duration(i+1) * time.Minute)
		samples := make([]ingest.Sample, refsPerLogin)
		for j := range refsPerLogin {
			samples[j] = ingest.Sample{TS: ts, SHA256: sharedSHA, Size: 64, Op: "read", Path: "/home/Admin/i"}
		}
		id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
			Sensor:     "s-dvr",
			SID:        "loop-" + strconv.Itoa(i),
			Env:        "hisilicon-dvr",
			Hostname:   "hi3520d",
			OS:         "HiLinux",
			Arch:       "arm",
			User:       "root",
			AuthMethod: "telnet",
			Password:   "xc3511",
			RemoteIP:   "198.51.100.55",
			StartTime:  ts,
			EndTime:    ts.Add(2 * time.Second),
			Events:     []ingest.Event{{TS: ts, Kind: "cmd", Input: "enable"}},
			Samples:    samples,
		})
		if err != nil {
			t.Fatalf("ingest login %d: %v", i, err)
		}
		if mergedID == "" {
			mergedID = id
		} else if id != mergedID {
			t.Fatalf("login %d got id=%s, want merged %s", i, id, mergedID)
		}
	}

	var linkCount int
	if err := st.rdb.QueryRowContext(ctx, `SELECT count FROM personality_links WHERE reason = 'shared_sample' LIMIT 1`).Scan(&linkCount); err != nil {
		t.Fatalf("query shared_sample link: %v", err)
	}
	// With SHA deduplication, each merged login increments the link at most once
	// rather than once per accumulated sample_ref (which would be 3,250 here).
	if linkCount > logins {
		t.Fatalf("shared_sample link count = %d, want <= %d (quadratic sample_refs scan regression)", linkCount, logins)
	}
}

func TestListSessionAuthUsesIndexes(t *testing.T) {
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

	rows, err := st.rdb.QueryContext(ctx, `
		EXPLAIN QUERY PLAN
		SELECT local_id, ts, sid, remote_ip, user, method, secret, client_version, accepted
		FROM (
			SELECT id, local_id, ts, sid, remote_ip, user, method, secret, client_version, accepted
			FROM auth_attempts
			WHERE session_id = ?
			UNION
			SELECT id, local_id, ts, sid, remote_ip, user, method, secret, client_version, accepted
			FROM auth_attempts
			WHERE ? != '' AND sensor = ? AND hostname = ? AND sid = ?
			UNION
			SELECT id, local_id, ts, sid, remote_ip, user, method, secret, client_version, accepted
			FROM auth_attempts
			WHERE ? != '' AND remote_ip = ? AND ts BETWEEN ? AND ? AND hostname = ?
		)
		ORDER BY ts ASC, id ASC
		LIMIT 100`,
		"s1", "c1", "sensor1", "host1", "c1", "1.2.3.4", "1.2.3.4", 100, 200, "host1",
	)
	if err != nil {
		t.Fatalf("explain query plan: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		if strings.Contains(detail, "SCAN auth_attempts") {
			t.Fatalf("listSessionAuth fell back to full table scan: %s", detail)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate plan: %v", err)
	}
}
