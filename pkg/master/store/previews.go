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
	if len(ids) == 0 || perSession <= 0 {
		return out, nil
	}
	args := make([]any, 0, len(ids)+1)
	for _, id := range ids {
		args = append(args, id)
	}
	args = append(args, perSession)
	//nolint:gosec // the IN list is built from "?" placeholders only
	query := `
		SELECT session_id, ts, kind, input, output, exit_code, login_sid FROM (
			SELECT session_id, ts, kind, input, output, exit_code, login_sid,
			       ROW_NUMBER() OVER (PARTITION BY session_id ORDER BY ts DESC, id DESC) AS rn
			FROM events
			WHERE session_id IN (` + strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",") + `)
			  AND input != ''
		) WHERE rn <= ? ORDER BY session_id, rn DESC`
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("session previews: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	for rows.Next() {
		var id string
		var ts int64
		var ev ingest.Event
		if err := rows.Scan(&id, &ts, &ev.Kind, &ev.Input, &ev.Output, &ev.ExitCode, &ev.LoginSID); err != nil {
			return nil, fmt.Errorf("scan preview: %w", err)
		}
		ev.TS = time.Unix(ts, 0).UTC()
		out[id] = append(out[id], ev)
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
