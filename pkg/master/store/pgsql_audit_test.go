package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

func TestPostgresAuditRolePasswordAndErrorCount(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck // in-memory store

	const first = "test-secret-one"
	const second = "test-secret-two"
	const input = "ALTER ROLE demo PASSWORD '" + first + "'"
	const login = "-- database: \"demo\"\n" + input
	const transcript = input + ";\n-- ERROR:  role missing (42704)\n" +
		"ALTER USER another WITH PASSWORD $$" + second + "$$;\n-- ERROR:  role missing (42704)\n" +
		"SELECT 'one;two',\n  2;\n-- one;two | 2\n-- SELECT 1\n" +
		"SELECT $$three;four$$;\n-- three;four\n-- SELECT 1\n" +
		"SELECT 5;\n-- 5\n-- SELECT 1\n" +
		"DROP ROLE other;\n-- ERROR:  role missing (42704)\n"
	now := time.Now().UTC()
	const method = "pgsql/postgres"
	bundle := &ingest.SessionBundle{
		Sensor: "test", SID: "pgsql-test", AuthMethod: method,
		LoginCommand: login, StartTime: now,
		Events: []ingest.Event{{TS: now, Kind: "sql", Input: input, Output: transcript, ExitCode: 1}},
	}
	id, _, err := st.IngestSession(ctx, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Events[0].Output != transcript || bundle.LoginCommand != login {
		t.Fatal("ingest modified the caller's bundle")
	}
	checkRedacted := func(label string, data any) {
		t.Helper()
		encoded, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		value := string(encoded)
		if strings.Contains(value, first) || strings.Contains(value, second) || !strings.Contains(value, "[redacted]") {
			t.Errorf("%s did not redact role passwords", label)
		}
	}
	var persistedCount, persistedCommands int
	var storedInput, storedOutput, storedLogin, storedLoginDetail string
	err = st.db.QueryRowContext(ctx, `SELECT s.error_count, s.command_count, e.input, e.output, s.login_command, lg.login_command
		FROM sessions s JOIN events e ON e.session_id = s.id JOIN session_logins lg ON lg.session_id = s.id
		WHERE s.id = ? AND e.kind = 'sql'`, id).Scan(&persistedCount, &persistedCommands, &storedInput, &storedOutput, &storedLogin, &storedLoginDetail)
	if err != nil || persistedCount != 3 || persistedCommands != 6 {
		t.Fatalf("persisted counts = %d commands and %d errors, err = %v", persistedCommands, persistedCount, err)
	}
	for _, field := range []string{storedInput, storedOutput, storedLogin, storedLoginDetail} {
		checkRedacted("persisted field", field)
	}

	// Restore raw fields and the undercount as they appear on older masters.
	for _, update := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE sessions SET login_command = ?, command_count = 2, error_count = 1 WHERE id = ?`, []any{login, id}},
		{`UPDATE session_logins SET login_command = ? WHERE session_id = ?`, []any{login, id}},
		{`UPDATE events SET input = ?, output = ? WHERE session_id = ?`, []any{input, transcript, id}},
	} {
		if _, err := st.db.ExecContext(ctx, update.sql, update.args...); err != nil {
			t.Fatal(err)
		}
	}
	report, err := st.AuditSession(ctx, id, "")
	if err != nil {
		t.Fatal(err)
	}
	if report.Session.CommandCount != 6 || report.Session.ErrorCount != 3 || len(report.Logins) != 1 || len(report.Events) != 1 {
		t.Fatalf("historical audit counts = %d commands, %d errors, %d logins, %d events",
			report.Session.CommandCount, report.Session.ErrorCount, len(report.Logins), len(report.Events))
	}
	checkRedacted("historical session login", report.Session.LoginCommand)
	checkRedacted("historical individual login", report.Logins[0].LoginCommand)
	checkRedacted("historical SQL", report.Events[0])
	previews, err := st.SessionPreviews(ctx, []string{id}, 1)
	if err != nil {
		t.Fatal(err)
	}
	checkRedacted("historical preview", previews[id])
	live := LiveEventsFromSessionEvent(&LiveSessionEventInput{
		Kind: "sql", AuthMethod: method, Input: input, Output: transcript,
	})
	checkRedacted("live SQL", live)
}
