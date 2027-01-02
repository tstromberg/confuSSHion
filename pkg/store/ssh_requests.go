package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

// SSHRequest is a channel request (env, exec, pty-req, subsystem, ...) a
// client sent on one SSH connection.
type SSHRequest struct {
	TS                   time.Time
	Type, Value, Payload string // Payload is the raw request payload, hex-encoded
	WantReply            bool
}

// LinkSessionConnection records that session sid ran on the SSH connection
// connectionID, so the connection's requests can be shown with the session.
func (s *Store) LinkSessionConnection(ctx context.Context, sid, connectionID string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO session_connections (sid, connection_id) VALUES (?, ?)`, sid, connectionID)
	return err
}

// RecordSSHRequest stores a channel request received on connectionID.
func (s *Store) RecordSSHRequest(ctx context.Context, connectionID, typ, value string, payload []byte, wantReply bool) error {
	if payload == nil {
		payload = []byte{}
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO ssh_requests (ts, connection_id, type, value, payload, want_reply) VALUES (?, ?, ?, ?, ?, ?)`,
		time.Now().UTC().Unix(), connectionID, typ, value, payload, wantReply)
	return err
}

// SessionConnection returns the SSH connection session sid ran on, or "" if
// none was linked.
func (s *Store) SessionConnection(ctx context.Context, sid string) (string, error) {
	var connectionID string
	err := s.db.QueryRowContext(ctx, `SELECT connection_id FROM session_connections WHERE sid = ?`, sid).Scan(&connectionID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return connectionID, err
}

// SSHRequestBytes returns the total size of the values and hex-encoded
// payloads of the requests received on connectionID, without reading them.
func (s *Store) SSHRequestBytes(ctx context.Context, connectionID string) (int64, error) {
	var total int64
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(octet_length(value) + 2 * octet_length(payload)), 0)
		FROM ssh_requests WHERE connection_id = ?`, connectionID).Scan(&total)
	return total, err
}

// ListSSHRequestEnds returns the first and last n channel requests received on
// connectionID in arrival order. Values are cut to maxValue characters and
// payloads to maxPayload bytes before they are read into memory.
func (s *Store) ListSSHRequestEnds(ctx context.Context, connectionID string, n, maxValue, maxPayload int) ([]SSHRequest, error) {
	return s.querySSHRequests(ctx, `
		SELECT ts, type, substr(value, 1, ?2), substr(payload, 1, ?3), want_reply FROM ssh_requests
		WHERE id IN (SELECT id FROM (SELECT id FROM ssh_requests WHERE connection_id = ?1 ORDER BY id LIMIT ?4))
		   OR id IN (SELECT id FROM (SELECT id FROM ssh_requests WHERE connection_id = ?1 ORDER BY id DESC LIMIT ?4))
		ORDER BY id`, connectionID, maxValue, maxPayload, n)
}

// ListSSHRequests returns the channel requests received on connectionID in
// arrival order.
func (s *Store) ListSSHRequests(ctx context.Context, connectionID string) ([]SSHRequest, error) {
	return s.querySSHRequests(ctx,
		`SELECT ts, type, value, payload, want_reply FROM ssh_requests WHERE connection_id = ? ORDER BY id`, connectionID)
}

func (s *Store) querySSHRequests(ctx context.Context, query string, args ...any) (out []SSHRequest, err error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var req SSHRequest
		var ts int64
		var payload []byte
		if err := rows.Scan(&ts, &req.Type, &req.Value, &payload, &req.WantReply); err != nil {
			return nil, err
		}
		req.TS = time.Unix(ts, 0).UTC()
		req.Payload = hex.EncodeToString(payload)
		out = append(out, req)
	}
	return out, rows.Err()
}
