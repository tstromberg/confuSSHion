package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/master/progress"
)

// progressRevisionSQL changes when a session receives additional evidence.
// It is used both to reject stale model replies and hide stale assessments.
const progressRevisionSQL = `printf('v1:%d:%d:%d:%d:%d:%d', s.ingested_at, s.login_count, s.llm_calls,
 COALESCE((SELECT MAX(e.id) FROM events e WHERE e.session_id = s.id), 0),
 COALESCE((SELECT MAX(r.id) FROM sample_refs r WHERE r.session_id = s.id), 0),
 COALESCE((SELECT MAX(f.id) FROM llm_fallbacks f WHERE f.session_id = s.id), 0))`

type PendingProgress struct {
	SessionID string
	Revision  string
	Attempts  int
}

// ListPendingProgress discovers existing sessions as well as newly ingested ones.
func (s *Store) ListPendingProgress(ctx context.Context, limit int, settle time.Duration) ([]PendingProgress, error) {
	if limit <= 0 {
		limit = 1
	}
	now := time.Now().UTC()
	rows, err := s.rdb.QueryContext(ctx, `SELECT s.id, `+progressRevisionSQL+`, 0
		FROM sessions s LEFT JOIN session_progress p ON p.session_id = s.id
		WHERE s.ingested_at <= ? AND (p.session_id IS NULL OR p.revision != `+progressRevisionSQL+`)
		ORDER BY s.ingested_at ASC, s.id ASC LIMIT ?`, now.Add(-settle).Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("list pending session progress: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []PendingProgress
	for rows.Next() {
		var item PendingProgress
		if err := rows.Scan(&item.SessionID, &item.Revision, &item.Attempts); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ListPendingProgressFlags returns locally scored sessions awaiting model flags.
func (s *Store) ListPendingProgressFlags(ctx context.Context, limit int, settle time.Duration) ([]PendingProgress, error) {
	if limit <= 0 {
		limit = 1
	}
	now := time.Now().UTC()
	rows, err := s.rdb.QueryContext(ctx, `SELECT s.id, p.revision, p.attempts
		FROM session_progress p JOIN sessions s ON s.id = p.session_id
		WHERE s.ingested_at <= ? AND p.revision = `+progressRevisionSQL+`
		 AND (p.status = 'local' OR (p.status = 'pending' AND p.next_retry <= ?))
		ORDER BY s.ingested_at ASC, s.id ASC LIMIT ?`, now.Add(-settle).Unix(), now.Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("list pending progress flags: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []PendingProgress
	for rows.Next() {
		var item PendingProgress
		if err := rows.Scan(&item.SessionID, &item.Revision, &item.Attempts); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// SaveSessionProgress recomputes points from recorded events and rejects a
// response when the underlying session has changed while the model was running.
func (s *Store) SaveSessionProgress(ctx context.Context, id, revision string, claims progress.Claims) (bool, error) {
	return s.saveSessionProgress(ctx, id, revision, claims, true)
}

// SaveLocalSessionProgress records points without marking behavior flags assessed.
func (s *Store) SaveLocalSessionProgress(ctx context.Context, id, revision string) (bool, error) {
	return s.saveSessionProgress(ctx, id, revision, progress.Claims{}, false)
}

func (s *Store) saveSessionProgress(ctx context.Context, id, revision string, claims progress.Claims, flagsAssessed bool) (bool, error) {
	sess, err := s.GetSessionSummary(ctx, id)
	if err != nil {
		return false, err
	}
	if sess.Events, err = s.listSessionEvents(ctx, sess.ID); err != nil {
		return false, err
	}
	if sess.Samples, err = s.listSessionSamples(ctx, sess.ID); err != nil {
		return false, err
	}
	proto := SessionProto(sess.AuthMethod)
	// Legacy LLM shell sessions record a zero exit code regardless of the
	// generated response. Cached fallbacks can occur with zero live LLM calls.
	var hasFallback bool
	if err := s.rdb.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM llm_fallbacks WHERE session_id = ?)`, id).Scan(&hasFallback); err != nil {
		return false, fmt.Errorf("check session fallbacks %s: %w", id, err)
	}
	reliable := sess.LLMCalls == 0 && !hasFallback && (proto == "ssh" || proto == "telnet")
	currentUser := sess.AuthUser
	if currentUser == "" {
		currentUser = sess.User
	}
	assessment := progress.Assess(sess.Events, sess.Samples, claims, reliable, sess.LoginCount <= 1, currentUser)
	assessment.FlagsAssessed = flagsAssessed
	data, err := json.Marshal(assessment)
	if err != nil {
		return false, err
	}
	status := "local"
	conflictGuard := " WHERE session_progress.revision != excluded.revision"
	if flagsAssessed {
		status, conflictGuard = "done", ""
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO session_progress (session_id, revision, status, score, report, attempts, next_retry)
		SELECT s.id, ?, ?, ?, ?, 0, 0 FROM sessions s WHERE s.id = ? AND `+progressRevisionSQL+` = ?
		ON CONFLICT(session_id) DO UPDATE SET revision = excluded.revision, status = excluded.status, score = excluded.score,
		 report = excluded.report, attempts = 0, next_retry = 0`+conflictGuard, revision, status, assessment.Score, string(data), id, revision)
	if err != nil {
		return false, fmt.Errorf("save progress %s: %w", id, err)
	}
	n, err := result.RowsAffected()
	return n > 0, err
}

// RecordProgressFailure schedules a retry for the same session revision.
func (s *Store) RecordProgressFailure(ctx context.Context, item PendingProgress, retryAt time.Time, maxAttempts int) error {
	status := "pending"
	if item.Attempts+1 >= maxAttempts {
		status = "failed"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO session_progress (session_id, revision, status, attempts, next_retry)
		SELECT s.id, ?, ?, ?, ? FROM sessions s WHERE s.id = ? AND `+progressRevisionSQL+` = ?
		ON CONFLICT(session_id) DO UPDATE SET status = excluded.status,
		 attempts = excluded.attempts, next_retry = excluded.next_retry
		WHERE session_progress.revision = excluded.revision`,
		item.Revision, status, item.Attempts+1, retryAt.Unix(), item.SessionID, item.Revision)
	return err
}

// GetSessionProgress returns only an assessment matching current evidence.
func (s *Store) GetSessionProgress(ctx context.Context, id string) (*progress.Assessment, error) {
	var raw string
	err := s.rdb.QueryRowContext(ctx, `SELECT p.report FROM session_progress p JOIN sessions s ON s.id = p.session_id
		WHERE s.id = ? AND p.score IS NOT NULL AND p.report != '' AND p.revision = `+progressRevisionSQL, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var result progress.Assessment
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		return nil, fmt.Errorf("decode progress %s: %w", id, err)
	}
	return &result, nil
}

func (s *Store) loadPersonalityProgress(ctx context.Context, bots []*Personality) error {
	if len(bots) == 0 {
		return nil
	}
	byHash := make(map[string]*Personality, len(bots))
	marks, args := make([]string, 0, len(bots)), make([]any, 0, len(bots))
	for _, bot := range bots {
		byHash[bot.Hash] = bot
		marks, args = append(marks, "?"), append(args, bot.Hash)
	}
	//nolint:gosec // marks contains only "?" placeholders
	rows, err := s.rdb.QueryContext(ctx, `SELECT s.personality_hash, s.id, p.score
		FROM sessions s JOIN session_progress p ON p.session_id = s.id
		WHERE s.personality_hash IN (`+strings.Join(marks, ",")+`)
		 AND p.score IS NOT NULL AND p.revision = `+progressRevisionSQL+`
		ORDER BY s.personality_hash, p.score DESC, s.start_time DESC, s.id ASC`, args...)
	if err != nil {
		return fmt.Errorf("list personality progress: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	for rows.Next() {
		var hash, id string
		var score int
		if err := rows.Scan(&hash, &id, &score); err != nil {
			return err
		}
		bot := byHash[hash]
		if bot.ProgressScore == nil {
			bot.ProgressScore = &score
			bot.ProgressSessionID = id
		}
	}
	return rows.Err()
}

// PopulatePersonalityProgress attaches the highest current session assessment.
func (s *Store) PopulatePersonalityProgress(ctx context.Context, bot *Personality) error {
	return s.loadPersonalityProgress(ctx, []*Personality{bot})
}
