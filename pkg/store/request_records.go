package store

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// RequestRecord is one handled HTTP or Docker API request, stored outside the
// intrusion-session tables so probes and ordinary enumeration remain visible.
type RequestRecord struct {
	TS              time.Time
	Headers         map[string][]string
	Target          string
	Method          string
	Hostname        string
	OS              string
	Arch            string
	RemoteAddr      string
	RemoteIP        string
	UserAgent       string
	Host            string
	ResponseHeaders string
	Env             string
	SessionSID      string
	LocalAddr       string
	Protocol        string
	ResponsePreview string
	Disposition     string
	Body            []byte
	Port            int
	ResponseBytes   int64
	Status          int
	BodyBytes       int64
	ID              int64
	BodyComplete    bool
}

// AppendRequestRecord durably stores a request independently of session state.
func (s *Store) AppendRequestRecord(ctx context.Context, rec *RequestRecord) error {
	if rec.TS.IsZero() {
		rec.TS = time.Now().UTC()
	}
	if rec.RemoteIP == "" {
		rec.RemoteIP = rec.RemoteAddr
		if host, _, err := net.SplitHostPort(rec.RemoteAddr); err == nil {
			rec.RemoteIP = host
		}
	}
	headers, err := json.Marshal(rec.Headers)
	if err != nil {
		return fmt.Errorf("encode request headers: %w", err)
	}
	body := rec.Body
	if body == nil {
		body = []byte{}
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO request_records (
			ts, protocol, env, hostname, os, arch, remote_addr, remote_ip,
			local_addr, port, method, target, host, user_agent, headers_json,
			body, body_bytes, body_complete, status, response_bytes,
			response_headers, response_preview, disposition, session_sid
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.TS.UTC().UnixNano(), rec.Protocol, rec.Env, rec.Hostname, rec.OS, rec.Arch,
		rec.RemoteAddr, rec.RemoteIP, rec.LocalAddr, rec.Port, rec.Method, rec.Target,
		rec.Host, rec.UserAgent, string(headers), body, rec.BodyBytes, rec.BodyComplete,
		rec.Status, rec.ResponseBytes, rec.ResponseHeaders, rec.ResponsePreview, rec.Disposition, rec.SessionSID,
	)
	if err != nil {
		return fmt.Errorf("append request record: %w", err)
	}
	if id, idErr := res.LastInsertId(); idErr == nil {
		rec.ID = id
	}
	return nil
}

// ListUnsyncedRequestRecords returns request records in insertion order.
func (s *Store) ListUnsyncedRequestRecords(ctx context.Context, limit int) ([]RequestRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, ts, protocol, env, hostname, os, arch, remote_addr, remote_ip,
		       local_addr, port, method, target, host, user_agent, headers_json,
		       body, body_bytes, body_complete, status, response_bytes,
		       response_headers, response_preview, disposition, session_sid
		FROM request_records WHERE synced_at = 0 ORDER BY id ASC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list unsynced request records: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []RequestRecord
	for rows.Next() {
		var rec RequestRecord
		var ts int64
		var headers string
		var complete int
		err := rows.Scan(&rec.ID, &ts, &rec.Protocol, &rec.Env, &rec.Hostname, &rec.OS,
			&rec.Arch, &rec.RemoteAddr, &rec.RemoteIP, &rec.LocalAddr, &rec.Port,
			&rec.Method, &rec.Target, &rec.Host, &rec.UserAgent, &headers, &rec.Body,
			&rec.BodyBytes, &complete, &rec.Status, &rec.ResponseBytes,
			&rec.ResponseHeaders, &rec.ResponsePreview, &rec.Disposition, &rec.SessionSID)
		if err != nil {
			return nil, fmt.Errorf("scan request record: %w", err)
		}
		rec.TS = time.Unix(0, ts).UTC()
		rec.BodyComplete = complete != 0
		if err := json.Unmarshal([]byte(headers), &rec.Headers); err != nil {
			return nil, fmt.Errorf("decode request headers for %d: %w", rec.ID, err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate request records: %w", err)
	}
	return out, nil
}

// MarkRequestRecordSynced marks a master-accepted request record as shipped.
func (s *Store) MarkRequestRecordSynced(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE request_records SET synced_at = ? WHERE id = ?`, at.UTC().Unix(), id)
	if err != nil {
		return fmt.Errorf("mark request record %d synced: %w", id, err)
	}
	return nil
}
