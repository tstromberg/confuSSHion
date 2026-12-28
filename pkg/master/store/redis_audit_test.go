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
		Events: []ingest.Event{{TS: now, Kind: "redis", Input: "PING", Output: transcript, ExitCode: 1}},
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
	// Older sensors used exit code 0 and older masters counted only the batch.
	if _, err := st.db.ExecContext(ctx, "UPDATE events SET exit_code = 0 WHERE session_id = ?", id); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, "UPDATE sessions SET command_count = 1, error_count = 0 WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	report, err := st.AuditSession(ctx, id, "")
	if err != nil {
		t.Fatal(err)
	}
	if report.Session.CommandCount != 4 || report.Session.ErrorCount != 1 {
		t.Errorf("historical audit counts = %d commands and %d errors, want 4 and 1", report.Session.CommandCount, report.Session.ErrorCount)
	}
	if len(report.Events) != 1 || report.Events[0].Output != transcript {
		t.Error("historical audit did not preserve the recorded transcript")
	}
}
