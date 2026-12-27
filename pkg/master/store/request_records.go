package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/openwebui"
)

// RequestAuditFilter limits an independent request-record audit query.
type RequestAuditFilter struct {
	Since       time.Time
	Until       time.Time
	Protocol    string
	Sensor      string
	RemoteIP    string
	Method      string
	Disposition string
	Status      *int
	Query       string
	Limit       int
	Offset      int
}

// RequestAuditReport is a page of request records, including requests without
// a corresponding intrusion session.
type RequestAuditReport struct {
	GeneratedAt time.Time              `json:"generated_at"`
	Since       time.Time              `json:"since"`
	Until       time.Time              `json:"until"`
	Requests    []ingest.RequestRecord `json:"requests"`
	Total       int                    `json:"total"`
	Limit       int                    `json:"limit"`
	Offset      int                    `json:"offset"`
}

// IngestRequestBatch stores requests with sensor-local IDs for replay-safe
// shipping. Request records are deliberately not attached to sessions.
func (s *Store) IngestRequestBatch(ctx context.Context, batch *ingest.RequestBatch) error {
	if batch == nil || len(batch.Records) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin request batch: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // transaction commits on success
	for i := range batch.Records {
		if batch.Records[i].Sensor == "" {
			batch.Records[i].Sensor = batch.Sensor
		}
		rec := batch.Records[i]
		if rec.Sensor == "" || rec.LocalID <= 0 || rec.TS.IsZero() || strings.TrimSpace(rec.Protocol) == "" {
			return fmt.Errorf("request record %d missing sensor, local ID, timestamp, or protocol", i)
		}
		redactOpenWebUIRequest(&rec)
		headers, err := json.Marshal(rec.Headers)
		if err != nil {
			return fmt.Errorf("encode request record %d headers: %w", rec.LocalID, err)
		}
		body := rec.Body
		if body == nil {
			body = []byte{}
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO request_records (
				sensor, local_id, ts, protocol, env, hostname, os, arch,
				remote_addr, remote_ip, local_addr, port, method, target, host,
				user_agent, headers_json, body, body_bytes, body_complete, status,
				response_bytes, response_headers, response_preview, disposition, session_sid
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(sensor, local_id) DO NOTHING`,
			rec.Sensor, rec.LocalID, rec.TS.UTC().UnixNano(), rec.Protocol, rec.Env,
			rec.Hostname, rec.OS, rec.Arch, rec.RemoteAddr, rec.RemoteIP, rec.LocalAddr,
			rec.Port, rec.Method, rec.Target, rec.Host, rec.UserAgent, string(headers),
			body, rec.BodyBytes, rec.BodyComplete, rec.Status, rec.ResponseBytes,
			rec.ResponseHeaders, rec.ResponsePreview, rec.Disposition, rec.SessionSID,
		)
		if err != nil {
			return fmt.Errorf("insert request record %s/%d: %w", rec.Sensor, rec.LocalID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit request batch: %w", err)
	}
	return nil
}

// AuditRequests lists records independently of sessions, newest first.
func (s *Store) AuditRequests(ctx context.Context, filter RequestAuditFilter) (*RequestAuditReport, error) {
	if filter.Limit <= 0 || filter.Limit > 200 {
		filter.Limit = 100
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	where := []string{"ts >= ?", "ts <= ?"}
	args := []any{filter.Since.UTC().UnixNano(), filter.Until.UTC().UnixNano()}
	add := func(clause string, value any) {
		where = append(where, clause)
		args = append(args, value)
	}
	if v := strings.TrimSpace(filter.Protocol); v != "" {
		add("protocol = ?", v)
	}
	if v := strings.TrimSpace(filter.Sensor); v != "" {
		add("sensor = ?", v)
	}
	if v := strings.TrimSpace(filter.RemoteIP); v != "" {
		add("remote_ip = ?", v)
	}
	if v := strings.TrimSpace(filter.Method); v != "" {
		add("method = ?", v)
	}
	if v := strings.TrimSpace(filter.Disposition); v != "" {
		add("disposition = ?", v)
	}
	if filter.Status != nil {
		add("status = ?", *filter.Status)
	}
	if v := strings.TrimSpace(filter.Query); v != "" {
		like := "%" + v + "%"
		add("(target LIKE ? OR host LIKE ? OR user_agent LIKE ? OR headers_json LIKE ? OR "+
			"CAST(body AS TEXT) LIKE ? OR response_headers LIKE ? OR response_preview LIKE ?)", like)
		args = append(args, like, like, like, like, like, like)
	}
	clause := strings.Join(where, " AND ")
	var total int
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM request_records WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, fmt.Errorf("count request records: %w", err)
	}
	pageArgs := append(append([]any(nil), args...), filter.Limit, filter.Offset)
	//nolint:gosec // G202: clause joins fixed fragments; values are bound parameters
	pageQ := `
		SELECT local_id, ts, sensor, protocol, env, hostname, os, arch,
		       remote_addr, remote_ip, local_addr, port, method, target, host,
		       user_agent, headers_json, body, body_bytes, body_complete, status,
		       response_bytes, response_headers, response_preview, disposition, session_sid
		FROM request_records WHERE ` + clause + ` ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`
	rows, err := s.rdb.QueryContext(ctx, pageQ, pageArgs...)
	if err != nil {
		return nil, fmt.Errorf("query request records: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	report := &RequestAuditReport{
		GeneratedAt: time.Now().UTC(), Since: filter.Since.UTC(), Until: filter.Until.UTC(),
		Total: total, Limit: filter.Limit, Offset: filter.Offset,
		Requests: make([]ingest.RequestRecord, 0),
	}
	for rows.Next() {
		var rec ingest.RequestRecord
		var ts int64
		var headers string
		var complete int
		err := rows.Scan(&rec.LocalID, &ts, &rec.Sensor, &rec.Protocol, &rec.Env,
			&rec.Hostname, &rec.OS, &rec.Arch, &rec.RemoteAddr, &rec.RemoteIP,
			&rec.LocalAddr, &rec.Port, &rec.Method, &rec.Target, &rec.Host,
			&rec.UserAgent, &headers, &rec.Body, &rec.BodyBytes, &complete,
			&rec.Status, &rec.ResponseBytes, &rec.ResponseHeaders, &rec.ResponsePreview, &rec.Disposition,
			&rec.SessionSID)
		if err != nil {
			return nil, fmt.Errorf("scan request record: %w", err)
		}
		rec.TS = time.Unix(0, ts).UTC()
		rec.BodyComplete = complete != 0
		if err := json.Unmarshal([]byte(headers), &rec.Headers); err != nil {
			return nil, fmt.Errorf("decode request record %d headers: %w", rec.LocalID, err)
		}
		redactOpenWebUIRequest(&rec)
		report.Requests = append(report.Requests, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate request records: %w", err)
	}
	return report, nil
}

func redactOpenWebUIRequest(rec *ingest.RequestRecord) {
	auth, protected := openwebui.AuditRoute(rec.Target)
	if !protected {
		return
	}
	headers := make(map[string][]string, len(rec.Headers))
	for name, values := range rec.Headers {
		for _, value := range values {
			headers[name] = append(headers[name], openwebui.AuditHeader(name, value))
		}
	}
	rec.Headers = headers
	rec.ResponseHeaders = openwebui.AuditHeaderBlock(rec.ResponseHeaders)
	if auth {
		rec.Body = nil
		rec.ResponsePreview = openwebui.AuditAuthResponse(rec.ResponsePreview)
	}
}
