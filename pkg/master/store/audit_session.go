package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

// SessionAuditMeta holds top-level metadata for a JSON session export.
type SessionAuditMeta struct {
	StartTime      time.Time `json:"start_time"`
	EndTime        time.Time `json:"end_time,omitzero"`
	ID             string    `json:"id"`
	URL            string    `json:"url"`
	Sensor         string    `json:"sensor"`
	Env            string    `json:"env"`
	OS             string    `json:"os"`
	Arch           string    `json:"arch"`
	Hostname       string    `json:"hostname"`
	User           string    `json:"user"`
	AuthMethod     string    `json:"auth_method,omitempty"`
	RemoteIP       string    `json:"remote_ip"`
	ClientVersion  string    `json:"client_version,omitempty"`
	ServerVersion  string    `json:"server_version,omitempty"`
	LoginCommand   string    `json:"login_command,omitempty"`
	Badges         []string  `json:"badges,omitempty"`
	DurationMS     int64     `json:"duration_ms"`
	RXBytes        int64     `json:"rx_bytes"`
	TXBytes        int64     `json:"tx_bytes"`
	ByteCountBasis string    `json:"byte_count_basis,omitempty"`
	LoginCount     int       `json:"login_count"`
	RequestCount   *int      `json:"request_count,omitempty"` // HTTP only. LoginCount retains the legacy value.
	CommandCount   int       `json:"command_count"`
	// CommandEventCount excludes request and login inputs counted by the fingerprint.
	CommandEventCount int `json:"command_event_count"`
	ErrorCount        int `json:"error_count"`
	LLMCalls          int `json:"llm_calls"`
}

// SessionAuditLogin describes one SSH login/reconnect inside a session JSON export.
type SessionAuditLogin struct {
	StartTime     time.Time `json:"start_time"`
	EndTime       time.Time `json:"end_time,omitzero"`
	SID           string    `json:"sid"`
	ClientVersion string    `json:"client_version,omitempty"`
	ServerVersion string    `json:"server_version,omitempty"`
	LoginCommand  string    `json:"login_command,omitempty"`
	DurationMS    int64     `json:"duration_ms"`
	RXBytes       int64     `json:"rx_bytes"`
	TXBytes       int64     `json:"tx_bytes"`
	LLMCalls      int       `json:"llm_calls"`
}

// SessionAuditHTTPHeader describes a client-supplied HTTP header recorded
// during a web decoy session.
type SessionAuditHTTPHeader struct {
	TS    time.Time `json:"ts"`
	Name  string    `json:"name"`
	Value string    `json:"value"`
}

// SessionAuditReport is returned by GET /s/{id}.json and GET /api/v1/audit/sessions/{id}.
type SessionAuditReport struct {
	GeneratedAt           time.Time                    `json:"generated_at"`
	Logins                []SessionAuditLogin          `json:"logins"`
	Events                []ingest.Event               `json:"events"`
	HTTPHeaders           []SessionAuditHTTPHeader     `json:"http_headers,omitempty"`
	SSHRequests           []ingest.SSHRequest          `json:"ssh_requests,omitempty"`
	LLMFallbacks          []LLMFallbackEvent           `json:"llm_fallbacks"`
	UnsupportedConstructs []AuditUnsupportedEvent      `json:"unsupported_constructs"`
	Samples               []ingest.Sample              `json:"samples"`
	Session               SessionAuditMeta             `json:"session"`
	Redis                 *ingest.RedisTranscriptStats `json:"redis,omitempty"`
}

// AuditSession builds a structured JSON audit view of a single session,
// including merged SSH logins, events, LLM fallbacks, unsupported shell
// constructs, and captured sample metadata.
func (s *Store) AuditSession(ctx context.Context, id, publicURL string) (*SessionAuditReport, error) {
	sess, err := s.GetSession(ctx, id)
	if err != nil {
		return nil, err
	}
	sessionURL := makeSessionURLFunc(publicURL)

	logins := make([]SessionAuditLogin, 0, len(sess.Logins))
	for i := range sess.Logins {
		lg := &sess.Logins[i]
		login := SessionAuditLogin{
			StartTime:     lg.StartTime,
			EndTime:       lg.EndTime,
			SID:           lg.SID,
			ClientVersion: lg.ClientVersion,
			LoginCommand:  lg.LoginCommand,
			DurationMS:    lg.DurationMS,
			RXBytes:       lg.RXBytes,
			TXBytes:       lg.TXBytes,
			LLMCalls:      lg.LLMCalls,
		}
		if sess.Redis != nil {
			login.ServerVersion, login.ClientVersion = login.ClientVersion, ""
		}
		logins = append(logins, login)
	}

	events := sess.Events
	if events == nil {
		events = []ingest.Event{}
	}
	var commandEventCount int
	for _, ev := range events {
		if ev.Kind == "cmd" {
			commandEventCount++
		}
	}
	samples := sess.Samples
	if samples == nil {
		samples = []ingest.Sample{}
	}

	llmFBs, err := s.listSessionLLMFallbacks(ctx, sess.ID, sessionURL)
	if err != nil {
		return nil, err
	}
	unsup, err := s.listSessionUnsupported(ctx, sess.ID, sessionURL)
	if err != nil {
		return nil, err
	}

	var httpHeaders []SessionAuditHTTPHeader
	var sshReqs []ingest.SSHRequest
	for i := range sess.SSHRequests {
		req := sess.SSHRequests[i]
		if req.Type == "http-header" {
			name, val, _ := strings.Cut(req.Value, ": ")
			httpHeaders = append(httpHeaders, SessionAuditHTTPHeader{
				TS:    req.TS,
				Name:  name,
				Value: val,
			})
			continue
		}
		sshReqs = append(sshReqs, req)
	}

	report := &SessionAuditReport{
		GeneratedAt: time.Now().UTC(),
		Redis:       sess.Redis,
		Session: SessionAuditMeta{
			StartTime:         sess.StartTime,
			EndTime:           sess.EndTime,
			ID:                sess.ID,
			URL:               sessionURL(sess.ID),
			Sensor:            sess.Sensor,
			Env:               sess.Env,
			OS:                sess.OS,
			Arch:              sess.Arch,
			Hostname:          sess.Hostname,
			User:              sess.User,
			AuthMethod:        sess.AuthMethod,
			RemoteIP:          sess.RemoteIP,
			ClientVersion:     sess.ClientVersion,
			LoginCommand:      sess.LoginCommand,
			Badges:            sess.Badges,
			DurationMS:        sess.DurationMS,
			RXBytes:           sess.RXBytes,
			TXBytes:           sess.TXBytes,
			LoginCount:        sess.LoginCount,
			CommandCount:      sess.CommandCount,
			CommandEventCount: commandEventCount,
			ErrorCount:        sess.ErrorCount,
			LLMCalls:          sess.LLMCalls,
		},
		Logins:                logins,
		Events:                events,
		HTTPHeaders:           httpHeaders,
		SSHRequests:           sshReqs,
		LLMFallbacks:          llmFBs,
		UnsupportedConstructs: unsup,
		Samples:               samples,
	}
	if sess.Redis != nil {
		report.Session.ServerVersion, report.Session.ClientVersion = report.Session.ClientVersion, ""
	}
	if sess.IsHTTP() {
		report.Session.RequestCount = &sess.LoginCount
		report.Session.CommandCount = commandEventCount
	}
	if sess.CountsHTTPBodyBytes() {
		report.Session.ByteCountBasis = "http_body"
	}
	return report, nil
}

// CountSessionLLMFallbackErrors counts failures in the simulator itself. A
// simulated program can return nonzero without the fallback having failed.
func (s *Store) CountSessionLLMFallbackErrors(ctx context.Context, sessionID string) (int, error) {
	var count int
	err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM llm_fallbacks
		WHERE session_id = ? AND error <> ''
	`, sessionID).Scan(&count)
	return count, err
}

func (s *Store) listSessionLLMFallbacks(ctx context.Context, sessionID string, sessionURL func(string) string) ([]LLMFallbackEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT ts, session_id, env, os, path, args, command,
		       is_base_binary, cached, elapsed_ms, exit_code, stdout, stderr, error
		FROM llm_fallbacks
		WHERE session_id = ?
		ORDER BY ts ASC, id ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("list session llm fallbacks %s: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	out := []LLMFallbackEvent{}
	for rows.Next() {
		var ev LLMFallbackEvent
		var tsUnix int64
		var isBase, cached int
		scanErr := rows.Scan(
			&tsUnix, &ev.SessionID, &ev.Env, &ev.OS, &ev.Path, &ev.Args, &ev.Command,
			&isBase, &cached, &ev.ElapsedMS, &ev.ExitCode, &ev.Stdout, &ev.Stderr, &ev.Error,
		)
		if scanErr != nil {
			return nil, fmt.Errorf("scan session llm fallback: %w", scanErr)
		}
		ev.TS = time.Unix(tsUnix, 0).UTC()
		ev.URL = sessionURL(ev.SessionID)
		ev.IsBaseBinary = isBase != 0
		ev.Cached = cached != 0
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) listSessionUnsupported(ctx context.Context, sessionID string, sessionURL func(string) string) ([]AuditUnsupportedEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT ts, session_id, env, os, kind, detail, command
		FROM shell_unsupported
		WHERE session_id = ?
		ORDER BY ts ASC, id ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("list session shell unsupported %s: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	out := []AuditUnsupportedEvent{}
	for rows.Next() {
		var ev AuditUnsupportedEvent
		var tsUnix int64
		scanErr := rows.Scan(&tsUnix, &ev.SessionID, &ev.Env, &ev.OS, &ev.Kind, &ev.Detail, &ev.Command)
		if scanErr != nil {
			return nil, fmt.Errorf("scan session shell unsupported: %w", scanErr)
		}
		ev.TS = time.Unix(tsUnix, 0).UTC()
		ev.URL = sessionURL(ev.SessionID)
		out = append(out, ev)
	}
	return out, rows.Err()
}
