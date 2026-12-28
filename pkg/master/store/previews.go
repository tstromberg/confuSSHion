package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

// SessionPreviews returns up to perSession of the latest command events
// (events with input) for each session in ids, in execution order, keyed by session ID. Gallery
// thumbnails use it to show what a bot typed without loading whole transcripts.
func (s *Store) SessionPreviews(ctx context.Context, ids []string, perSession int) (map[string][]ingest.Event, error) {
	out := make(map[string][]ingest.Event, len(ids))
	if perSession <= 0 {
		return out, nil
	}
	// One query per session lets each stop after perSession index entries;
	// ranking them all together reads every event of every session.
	for _, id := range ids {
		events, err := s.latestInputs(ctx, id, perSession)
		if err != nil {
			return nil, fmt.Errorf("session previews: %w", err)
		}
		if len(events) > 0 {
			out[id] = events
		}
	}
	return out, nil
}

// latestInputs returns the last limit recorded events with input, oldest first.
func (s *Store) latestInputs(ctx context.Context, sessionID string, limit int) ([]ingest.Event, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT e.ts, e.kind, e.input, e.output, e.exit_code, e.login_sid, s.auth_method
		FROM (
			SELECT id, ts, kind, input, output, exit_code, login_sid, session_id FROM events
			WHERE session_id = ? AND input != ''
			ORDER BY id DESC LIMIT ?
		) e JOIN sessions s ON s.id = e.session_id ORDER BY e.ts, e.id`, sessionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []ingest.Event
	for rows.Next() {
		var ts int64
		var ev ingest.Event
		var method string
		if err := rows.Scan(&ts, &ev.Kind, &ev.Input, &ev.Output, &ev.ExitCode, &ev.LoginSID, &method); err != nil {
			return nil, err
		}
		if SessionProto(method) == "postgres" {
			ev.Input, ev.Output = auditPGEvent(ev.Kind, ev.Input, ev.Output)
		}
		ev.TS = time.Unix(ts, 0).UTC()
		out = append(out, ev)
	}
	return out, rows.Err()
}

// DroppedFileCounts returns, for each session in ids that wrote any, how
// many distinct files (by SHA-256) it dropped. Files a session only read, and
// files under minListedSampleSize bytes, are not counted.
func (s *Store) DroppedFileCounts(ctx context.Context, ids []string) (map[string]int, error) {
	out := make(map[string]int, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	args := make([]any, 0, len(ids)+1)
	for _, id := range ids {
		args = append(args, id)
	}
	args = append(args, minListedSampleSize)
	//nolint:gosec // the IN list is built from "?" placeholders only
	query := `
		SELECT r.session_id, COUNT(DISTINCT r.sha256) FROM sample_refs r
		JOIN samples sm ON sm.sha256 = r.sha256
		WHERE r.session_id IN (` + strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",") + `)
		  AND r.op != 'read' AND sm.size >= ?
		GROUP BY r.session_id`
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("dropped file counts: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, fmt.Errorf("scan dropped file count: %w", err)
		}
		out[id] = n
	}
	return out, rows.Err()
}

// HoneypotBanner returns the most recent login banner (MOTD) a honeypot
// personality showed, searching its 20 most recent sessions. It returns ""
// when none of them recorded one.
func (s *Store) HoneypotBanner(ctx context.Context, hostname, env string) (string, error) {
	var banner string
	err := s.rdb.QueryRowContext(ctx, `
		SELECT output FROM events
		WHERE kind = 'login' AND output != '' AND session_id IN (
			SELECT id FROM sessions WHERE hostname = ? AND env = ?
			ORDER BY start_time DESC LIMIT 20
		)
		ORDER BY id DESC LIMIT 1`, hostname, env).Scan(&banner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("honeypot banner %s/%s: %w", hostname, env, err)
	}
	return banner, nil
}
