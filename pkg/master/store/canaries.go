package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// CanaryHit represents one fired Canarytokens.org webhook event stored for
// display on bots.atomdrift.org/canaries. Secret fields such as manage_url are
// intentionally excluded.
type CanaryHit struct {
	ReceivedAt     time.Time
	EventTime      string
	Channel        string
	TokenType      string
	Token          string
	Memo           string
	SrcIP          string
	UserAgent      string
	GeoSummary     string
	AdditionalJSON string
	ID             int64
	KnownSuspect   bool
}

// InsertCanaryHit persists a fired Canarytoken event and returns its row ID.
func (s *Store) InsertCanaryHit(ctx context.Context, h *CanaryHit) (int64, error) {
	ts := h.ReceivedAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO canary_hits (
			received_at, event_time, channel, token_type, token, memo,
			src_ip, user_agent, geo_summary, additional_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		ts.UTC().UnixNano(),
		strings.TrimSpace(h.EventTime),
		strings.TrimSpace(h.Channel),
		strings.TrimSpace(h.TokenType),
		strings.TrimSpace(h.Token),
		strings.TrimSpace(h.Memo),
		strings.TrimSpace(h.SrcIP),
		strings.TrimSpace(h.UserAgent),
		strings.TrimSpace(h.GeoSummary),
		strings.TrimSpace(h.AdditionalJSON),
	)
	if err != nil {
		return 0, fmt.Errorf("insert canary hit: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("canary hit last insert id: %w", err)
	}
	return id, nil
}

// ListCanaryHits returns fired Canarytoken hits ordered newest first, flagging
// any SrcIP that has also appeared in honeypot sessions or auth attempts.
func (s *Store) ListCanaryHits(ctx context.Context, limit, offset int) ([]CanaryHit, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT
			c.id, c.received_at, c.event_time, c.channel, c.token_type, c.token,
			c.memo, c.src_ip, c.user_agent, c.geo_summary, c.additional_json,
			(c.src_ip != '' AND (
				EXISTS(SELECT 1 FROM sessions s WHERE s.remote_ip = c.src_ip)
				OR EXISTS(SELECT 1 FROM auth_attempts a WHERE a.remote_ip = c.src_ip)
			)) AS known_suspect
		FROM canary_hits c
		ORDER BY c.received_at DESC, c.id DESC
		LIMIT ? OFFSET ?
	`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list canary hits: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []CanaryHit
	for rows.Next() {
		var h CanaryHit
		var receivedNS int64
		var known int
		err := rows.Scan(
			&h.ID, &receivedNS, &h.EventTime, &h.Channel, &h.TokenType, &h.Token,
			&h.Memo, &h.SrcIP, &h.UserAgent, &h.GeoSummary, &h.AdditionalJSON, &known,
		)
		if err != nil {
			return nil, fmt.Errorf("scan canary hit: %w", err)
		}
		h.ReceivedAt = time.Unix(0, receivedNS).UTC()
		h.KnownSuspect = known != 0
		out = append(out, h)
	}
	return out, rows.Err()
}

// CountCanaryHits returns the total number of stored Canarytoken hits.
func (s *Store) CountCanaryHits(ctx context.Context) (int, error) {
	var n int
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM canary_hits`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count canary hits: %w", err)
	}
	return n, nil
}
