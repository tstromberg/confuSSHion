package store

import (
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

func TestRedisAuditCountsBatchedRequestsAndErrors(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck // in-memory store

	const transcript = "PING\n-- PONG\nINFO\n-- \"# Server\\r\\nredis_version:5.0.14\\r\\n\"\n" +
		"NOTACOMMAND\n-- (error) ERR unknown command\nQUIT\n-- OK\n"
	now := time.Now().UTC()
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "test", SID: "redis-test", AuthMethod: "redis/default", LoginCommand: "PING", StartTime: now,
		Events: []ingest.Event{
			{TS: now, Kind: "redis", Input: "PING", Output: transcript, ExitCode: 1},
			{TS: now, Kind: "redis-payload", Input: "captured-value.txt", Output: "capture metadata"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	summary, err := st.GetSessionSummary(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if summary.CommandCount != 4 || summary.ErrorCount != 1 {
		t.Fatalf("stored counts = %d commands and %d errors, want 4 and 1", summary.CommandCount, summary.ErrorCount)
	}
	// Older sensors used exit code 0 and older masters included capture events.
	if _, err := st.db.ExecContext(ctx, "UPDATE events SET exit_code = 0 WHERE session_id = ?", id); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, "UPDATE sessions SET command_count = 5, error_count = 0 WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	report, err := st.AuditSession(ctx, id, "")
	if err != nil {
		t.Fatal(err)
	}
	if report.Session.CommandCount != 4 || report.Session.ErrorCount != 1 {
		t.Errorf("historical audit counts = %d commands and %d errors, want 4 and 1", report.Session.CommandCount, report.Session.ErrorCount)
	}
	if len(report.Events) != 2 || report.Events[0].Output != transcript || report.Events[1].Kind != "redis-payload" {
		t.Error("historical audit did not preserve the recorded transcript")
	}
}

func TestRedisAuditCorrectsHistoricalCountsForSilentConnections(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck // in-memory store

	const (
		get     = "GET / HTTP/1.1"
		guarded = get + "\n-- (reply discarded before write) (error) ERR wrong number of arguments\n" +
			"Host: example.test\n-- (connection closed: possible security attack)\n"
		incomplete = "(binary inline input)\n-- (no reply: NUL byte before the line terminator)\n"
	)
	now := time.Now().UTC()
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "test", SID: "redis-silent", AuthMethod: "redis/default", ClientVersion: "redis 5.0.14",
		LoginCommand: get, StartTime: now,
		Events: []ingest.Event{
			{TS: now, Kind: "redis", Input: get, Output: guarded},
			{TS: now, Kind: "redis", Input: get, Output: guarded},
			{TS: now, Kind: "redis", Input: "(binary inline input)", Output: incomplete},
			{TS: now, Kind: "redis", Input: "(binary inline input)", Output: incomplete},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, "UPDATE sessions SET command_count = 6 WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	report, err := st.AuditSession(ctx, id, "")
	if err != nil {
		t.Fatal(err)
	}
	want := ingest.RedisTranscriptStats{Commands: 2, ConnectionEvents: 4, DiscardedReplies: 2}
	if report.Redis == nil || *report.Redis != want {
		t.Errorf("Redis summary = %+v, want %+v", report.Redis, want)
	}
	if report.Session.CommandCount != 2 || report.Session.ErrorCount != 0 {
		t.Errorf("audit counts = %d commands and %d errors, want 2 and 0", report.Session.CommandCount, report.Session.ErrorCount)
	}
	if report.Session.ServerVersion != "redis 5.0.14" || report.Session.ClientVersion != "" {
		t.Errorf("server version = %q, client version = %q", report.Session.ServerVersion, report.Session.ClientVersion)
	}
}
