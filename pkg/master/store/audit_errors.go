package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ErrorAuditFilter controls filtering for AuditErrors.
type ErrorAuditFilter struct {
	ExitCode *int   `json:"exit_code,omitempty"`
	Env      string `json:"env,omitempty"`
	Days     int    `json:"days"`
	Limit    int    `json:"limit"`
}

// ErrorAuditSummary summarizes failure and gap counts.
type ErrorAuditSummary struct {
	TotalErrorEvents        int `json:"total_error_events"`
	DistinctErrorCommands   int `json:"distinct_error_commands"`
	DistinctMissingCommands int `json:"distinct_missing_commands"`
	UnsupportedHits         int `json:"unsupported_hits"`
}

// AuditMissingCommandStat mirrors missing_cmd_stats for JSON output.
type AuditMissingCommandStat struct {
	OS      string `json:"os"`
	Command string `json:"command"`
	Count   int    `json:"count"`
}

// AuditFailedCommandStat aggregates non-zero exit commands per persona.
type AuditFailedCommandStat struct {
	LastSeen        time.Time            `json:"last_seen"`
	Env             string               `json:"env"`
	OS              string               `json:"os"`
	Input           string               `json:"input"`
	SampleOutput    string               `json:"sample_output,omitempty"`
	ExampleSessions []LLMAuditSessionRef `json:"example_sessions,omitempty"`
	ExitCode        int                  `json:"exit_code"`
	Count           int                  `json:"count"`
}

// AuditUnsupportedStat aggregates shell OnUnsupported observations per persona.
type AuditUnsupportedStat struct {
	LastSeen        time.Time            `json:"last_seen"`
	Env             string               `json:"env"`
	OS              string               `json:"os"`
	Kind            string               `json:"kind"`
	SampleDetail    string               `json:"sample_detail,omitempty"`
	SampleCommand   string               `json:"sample_command,omitempty"`
	ExampleSessions []LLMAuditSessionRef `json:"example_sessions,omitempty"`
	Count           int                  `json:"count"`
}

// AuditUnsupportedEvent is one individual unsupported shell construct record.
type AuditUnsupportedEvent struct {
	TS        time.Time `json:"ts"`
	SessionID string    `json:"session_id"`
	URL       string    `json:"url"`
	Env       string    `json:"env"`
	OS        string    `json:"os"`
	Kind      string    `json:"kind"`
	Detail    string    `json:"detail,omitempty"`
	Command   string    `json:"command,omitempty"`
}

// ErrorAuditReport is returned by GET /api/v1/audit/errors.
type ErrorAuditReport struct {
	GeneratedAt           time.Time                 `json:"generated_at"`
	MissingCommands       []AuditMissingCommandStat `json:"missing_commands"`
	FailedCommands        []AuditFailedCommandStat  `json:"failed_commands"`
	UnsupportedConstructs []AuditUnsupportedStat    `json:"unsupported_constructs"`
	Filters               ErrorAuditFilter          `json:"filters"`
	Summary               ErrorAuditSummary         `json:"summary"`
}

// UnsupportedAuditFilter controls filtering for AuditUnsupported.
type UnsupportedAuditFilter struct {
	Env   string `json:"env,omitempty"`
	Kind  string `json:"kind,omitempty"`
	Days  int    `json:"days"`
	Limit int    `json:"limit"`
}

// UnsupportedAuditSummary summarizes shell_unsupported counts.
type UnsupportedAuditSummary struct {
	TotalHits     int `json:"total_hits"`
	DistinctKinds int `json:"distinct_kinds"`
}

// UnsupportedAuditReport is returned by GET /api/v1/audit/unsupported.
type UnsupportedAuditReport struct {
	GeneratedAt time.Time               `json:"generated_at"`
	Constructs  []AuditUnsupportedStat  `json:"constructs"`
	Recent      []AuditUnsupportedEvent `json:"recent"`
	Filters     UnsupportedAuditFilter  `json:"filters"`
	Summary     UnsupportedAuditSummary `json:"summary"`
}

// AuditErrors aggregates missing commands, ranked non-zero command failures,
// and unsupported shell constructs per OS persona.
func (s *Store) AuditErrors(ctx context.Context, filter ErrorAuditFilter, publicURL string) (*ErrorAuditReport, error) {
	var cutoff int64
	filter.Days, filter.Limit, cutoff = normalizeAuditWindow(filter.Days, filter.Limit)
	filter.Env = strings.TrimSpace(filter.Env)
	sessionURL := makeSessionURLFunc(publicURL)

	hasExit, exitVal := 0, 0
	if filter.ExitCode != nil {
		hasExit, exitVal = 1, *filter.ExitCode
	}

	report := &ErrorAuditReport{
		GeneratedAt:           time.Now().UTC(),
		Filters:               filter,
		MissingCommands:       []AuditMissingCommandStat{},
		FailedCommands:        []AuditFailedCommandStat{},
		UnsupportedConstructs: []AuditUnsupportedStat{},
	}

	err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(*), COUNT(DISTINCT s.env || char(0) || e.input || char(0) || e.exit_code)
		FROM events e
		JOIN sessions s ON s.id = e.session_id
		WHERE e.kind IN ('cmd', 'exec')
		  AND e.input != ''
		  AND e.exit_code != 0
		  AND (? = '' OR s.env = ?)
		  AND (? = 0 OR e.ts >= ?)
		  AND (? = 0 OR e.exit_code = ?)`,
		filter.Env, filter.Env, cutoff, cutoff, hasExit, exitVal,
	).Scan(&report.Summary.TotalErrorEvents, &report.Summary.DistinctErrorCommands)
	if err != nil {
		return nil, fmt.Errorf("query audit error summary: %w", err)
	}

	missing, totalMissing, err := s.queryAuditMissingCommands(ctx, filter.Env, filter.Limit)
	if err != nil {
		return nil, err
	}
	report.MissingCommands = missing
	report.Summary.DistinctMissingCommands = totalMissing

	failed, err := s.queryAuditFailedCommands(ctx, filter.Env, cutoff, hasExit, exitVal, filter.Limit, sessionURL)
	if err != nil {
		return nil, err
	}
	report.FailedCommands = failed

	unsup, totalUnsup, err := s.queryAuditUnsupportedStats(ctx, filter.Env, "", cutoff, filter.Limit, sessionURL)
	if err != nil {
		return nil, err
	}
	report.UnsupportedConstructs = unsup
	report.Summary.UnsupportedHits = totalUnsup

	return report, nil
}

func (s *Store) queryAuditMissingCommands(ctx context.Context, env string, limit int) ([]AuditMissingCommandStat, int, error) {
	var total int
	err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM missing_cmd_stats m
		WHERE (? = '' OR m.os = ? OR EXISTS (SELECT 1 FROM sessions s WHERE s.env = ? AND s.os = m.os))`,
		env, env, env,
	).Scan(&total)
	if err != nil {
		return nil, 0, fmt.Errorf("count missing commands: %w", err)
	}

	rows, err := s.rdb.QueryContext(ctx, `
		SELECT m.os, m.command, m.count
		FROM missing_cmd_stats m
		WHERE (? = '' OR m.os = ? OR EXISTS (SELECT 1 FROM sessions s WHERE s.env = ? AND s.os = m.os))
		ORDER BY m.count DESC, m.command ASC
		LIMIT ?`,
		env, env, env, limit,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("query missing commands: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	out := []AuditMissingCommandStat{}
	for rows.Next() {
		var row AuditMissingCommandStat
		if err := rows.Scan(&row.OS, &row.Command, &row.Count); err != nil {
			return nil, 0, fmt.Errorf("scan missing command: %w", err)
		}
		out = append(out, row)
	}
	return out, total, rows.Err()
}

func (s *Store) queryAuditFailedCommands(
	ctx context.Context, env string, cutoff int64, hasExit, exitVal, limit int, sessionURL func(string) string,
) ([]AuditFailedCommandStat, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		WITH grouped AS (
			SELECT s.env AS env, e.input AS input, e.exit_code AS exit_code,
			       COUNT(*) AS cnt,
			       MAX(e.ts) AS last_ts,
			       MAX(e.id) AS latest_id
			FROM events e
			JOIN sessions s ON s.id = e.session_id
			WHERE e.kind IN ('cmd', 'exec')
			  AND e.input != ''
			  AND e.exit_code != 0
			  AND (? = '' OR s.env = ?)
			  AND (? = 0 OR e.ts >= ?)
			  AND (? = 0 OR e.exit_code = ?)
			GROUP BY s.env, e.input, e.exit_code
		)
		SELECT g.env, s.os, g.input, g.exit_code, g.cnt, g.last_ts, e.output, s.auth_method
		FROM grouped g
		JOIN events e ON e.id = g.latest_id
		JOIN sessions s ON s.id = e.session_id
		ORDER BY g.cnt DESC, g.last_ts DESC
		LIMIT ?`,
		env, env, cutoff, cutoff, hasExit, exitVal, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("query failed commands: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	out := []AuditFailedCommandStat{}
	var rawInputs []string
	for rows.Next() {
		var row AuditFailedCommandStat
		var lastTS int64
		var method string
		scanErr := rows.Scan(&row.Env, &row.OS, &row.Input, &row.ExitCode, &row.Count, &lastTS, &row.SampleOutput, &method)
		if scanErr != nil {
			return nil, fmt.Errorf("scan failed command: %w", scanErr)
		}
		row.LastSeen = time.Unix(lastTS, 0).UTC()
		rawInputs = append(rawInputs, row.Input)
		if SessionProto(method) == "postgres" {
			row.Input, row.SampleOutput = auditPGEvent("exec", row.Input, row.SampleOutput)
		}
		row.SampleOutput = clampAuditText(row.SampleOutput, maxAuditOutputBytes)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range out {
		refs, refErr := s.queryFailedCommandSessions(ctx, out[i].Env, rawInputs[i], out[i].ExitCode, sessionURL)
		if refErr != nil {
			return nil, refErr
		}
		out[i].ExampleSessions = refs
	}
	return out, nil
}

func (s *Store) queryFailedCommandSessions(
	ctx context.Context, env, input string, exitCode int, sessionURL func(string) string,
) ([]LLMAuditSessionRef, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT DISTINCT e.session_id
		FROM events e
		JOIN sessions s ON s.id = e.session_id
		WHERE s.env = ? AND e.input = ? AND e.exit_code = ?
		ORDER BY e.ts DESC, e.id DESC
		LIMIT 3`, env, input, exitCode)
	if err != nil {
		return nil, fmt.Errorf("query failed command sessions: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var refs []LLMAuditSessionRef
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return nil, fmt.Errorf("scan failed command session id: %w", err)
		}
		if sid != "" {
			refs = append(refs, LLMAuditSessionRef{SessionID: sid, URL: sessionURL(sid)})
		}
	}
	return refs, rows.Err()
}

// AuditUnsupported returns ranked and recent shell OnUnsupported construct hits.
func (s *Store) AuditUnsupported(ctx context.Context, filter UnsupportedAuditFilter, publicURL string) (*UnsupportedAuditReport, error) {
	var cutoff int64
	filter.Days, filter.Limit, cutoff = normalizeAuditWindow(filter.Days, filter.Limit)
	filter.Env = strings.TrimSpace(filter.Env)
	filter.Kind = strings.TrimSpace(filter.Kind)
	sessionURL := makeSessionURLFunc(publicURL)

	report := &UnsupportedAuditReport{
		GeneratedAt: time.Now().UTC(),
		Filters:     filter,
		Constructs:  []AuditUnsupportedStat{},
		Recent:      []AuditUnsupportedEvent{},
	}

	err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(*), COUNT(DISTINCT env || char(0) || kind)
		FROM shell_unsupported
		WHERE (? = '' OR env = ?)
		  AND (? = '' OR kind = ?)
		  AND (? = 0 OR ts >= ?)`,
		filter.Env, filter.Env, filter.Kind, filter.Kind, cutoff, cutoff,
	).Scan(&report.Summary.TotalHits, &report.Summary.DistinctKinds)
	if err != nil {
		return nil, fmt.Errorf("query unsupported summary: %w", err)
	}

	constructs, _, err := s.queryAuditUnsupportedStats(ctx, filter.Env, filter.Kind, cutoff, filter.Limit, sessionURL)
	if err != nil {
		return nil, err
	}
	report.Constructs = constructs

	recent, err := s.queryAuditUnsupportedRecent(ctx, filter.Env, filter.Kind, cutoff, filter.Limit, sessionURL)
	if err != nil {
		return nil, err
	}
	report.Recent = recent
	return report, nil
}

func (s *Store) queryAuditUnsupportedStats(
	ctx context.Context, env, kind string, cutoff int64, limit int, sessionURL func(string) string,
) ([]AuditUnsupportedStat, int, error) {
	var total int
	err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM shell_unsupported
		WHERE (? = '' OR env = ?)
		  AND (? = '' OR kind = ?)
		  AND (? = 0 OR ts >= ?)`,
		env, env, kind, kind, cutoff, cutoff,
	).Scan(&total)
	if err != nil {
		return nil, 0, fmt.Errorf("count shell unsupported: %w", err)
	}

	rows, err := s.rdb.QueryContext(ctx, `
		WITH grouped AS (
			SELECT env, kind, COUNT(*) AS cnt, MAX(ts) AS last_ts, MAX(id) AS latest_id
			FROM shell_unsupported
			WHERE (? = '' OR env = ?)
			  AND (? = '' OR kind = ?)
			  AND (? = 0 OR ts >= ?)
			GROUP BY env, kind
		)
		SELECT g.env, u.os, g.kind, g.cnt, g.last_ts, u.detail, u.command
		FROM grouped g
		JOIN shell_unsupported u ON u.id = g.latest_id
		ORDER BY g.cnt DESC, g.last_ts DESC
		LIMIT ?`,
		env, env, kind, kind, cutoff, cutoff, limit,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("query shell unsupported stats: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	out := []AuditUnsupportedStat{}
	for rows.Next() {
		var row AuditUnsupportedStat
		var lastTS int64
		scanErr := rows.Scan(&row.Env, &row.OS, &row.Kind, &row.Count, &lastTS, &row.SampleDetail, &row.SampleCommand)
		if scanErr != nil {
			return nil, 0, fmt.Errorf("scan shell unsupported stat: %w", scanErr)
		}
		row.LastSeen = time.Unix(lastTS, 0).UTC()
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	for i := range out {
		refs, refErr := s.queryUnsupportedExampleSessions(ctx, out[i].Env, out[i].Kind, sessionURL)
		if refErr != nil {
			return nil, 0, refErr
		}
		out[i].ExampleSessions = refs
	}
	return out, total, nil
}

func (s *Store) queryUnsupportedExampleSessions(
	ctx context.Context, env, kind string, sessionURL func(string) string,
) ([]LLMAuditSessionRef, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT DISTINCT session_id
		FROM shell_unsupported
		WHERE env = ? AND kind = ?
		ORDER BY ts DESC, id DESC
		LIMIT 3`, env, kind)
	if err != nil {
		return nil, fmt.Errorf("query unsupported example sessions: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var refs []LLMAuditSessionRef
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return nil, fmt.Errorf("scan unsupported session id: %w", err)
		}
		if sid != "" {
			refs = append(refs, LLMAuditSessionRef{SessionID: sid, URL: sessionURL(sid)})
		}
	}
	return refs, rows.Err()
}

func (s *Store) queryAuditUnsupportedRecent(
	ctx context.Context, env, kind string, cutoff int64, limit int, sessionURL func(string) string,
) ([]AuditUnsupportedEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT ts, session_id, env, os, kind, detail, command
		FROM shell_unsupported
		WHERE (? = '' OR env = ?)
		  AND (? = '' OR kind = ?)
		  AND (? = 0 OR ts >= ?)
		ORDER BY ts DESC, id DESC
		LIMIT ?`,
		env, env, kind, kind, cutoff, cutoff, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("query recent shell unsupported: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	out := []AuditUnsupportedEvent{}
	for rows.Next() {
		var ev AuditUnsupportedEvent
		var tsUnix int64
		scanErr := rows.Scan(&tsUnix, &ev.SessionID, &ev.Env, &ev.OS, &ev.Kind, &ev.Detail, &ev.Command)
		if scanErr != nil {
			return nil, fmt.Errorf("scan recent shell unsupported: %w", scanErr)
		}
		ev.TS = time.Unix(tsUnix, 0).UTC()
		ev.URL = sessionURL(ev.SessionID)
		out = append(out, ev)
	}
	return out, rows.Err()
}
