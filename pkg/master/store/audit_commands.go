package store

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const maxAuditOutputBytes = 2048

// CommandAuditFilter controls filtering for AuditCommands.
type CommandAuditFilter struct {
	ExitCode   *int   `json:"exit_code,omitempty"`
	Env        string `json:"env,omitempty"`
	Query      string `json:"q,omitempty"`
	Days       int    `json:"days"`
	Limit      int    `json:"limit"`
	Dedupe     bool   `json:"dedupe,omitempty"`
	ErrorsOnly bool   `json:"errors_only,omitempty"`
}

// CommandAuditSummary summarizes command counts for the selected window/filters.
type CommandAuditSummary struct {
	TotalCommands    int `json:"total_commands"`
	ErrorCommands    int `json:"error_commands"`
	DistinctCommands int `json:"distinct_commands"`
}

// AuditCommandRow represents one recent or deduplicated command with platform
// context and captured output.
type AuditCommandRow struct {
	TS        time.Time `json:"ts"`
	SessionID string    `json:"session_id"`
	URL       string    `json:"url"`
	Env       string    `json:"env"`
	OS        string    `json:"os"`
	Arch      string    `json:"arch"`
	Hostname  string    `json:"hostname"`
	Input     string    `json:"input"`
	Output    string    `json:"output,omitempty"`
	ExitCode  int       `json:"exit_code"`
	Count     int       `json:"count"`
}

// CommandAuditReport is returned by GET /api/v1/audit/commands.
type CommandAuditReport struct {
	GeneratedAt time.Time           `json:"generated_at"`
	Commands    []AuditCommandRow   `json:"commands"`
	Filters     CommandAuditFilter  `json:"filters"`
	Summary     CommandAuditSummary `json:"summary"`
}

type cmdQueryParams struct {
	env        string
	likePat    string
	cutoff     int64
	errorsOnly int
	hasExit    int
	exitVal    int
	limit      int
}

func normalizeAuditWindow(days, limit int) (normDays, normLimit int, cutoff int64) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if days < 0 {
		days = 0
	}
	if days > 0 {
		cutoff = time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour).Unix()
	}
	return days, limit, cutoff
}

func makeSessionURLFunc(publicURL string) func(string) string {
	base := strings.TrimRight(publicURL, "/")
	return func(id string) string {
		if base == "" {
			return "/s/" + id
		}
		return base + "/s/" + id
	}
}

func clampAuditText(src string, maxBytes int) string {
	if len(src) <= maxBytes {
		return src
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(src[cut]) {
		cut--
	}
	return src[:cut] + "..."
}

// AuditCommands returns recent or deduplicated commands with platform metadata
// and captured output for simulation fidelity triage.
func (s *Store) AuditCommands(ctx context.Context, filter CommandAuditFilter, publicURL string) (*CommandAuditReport, error) {
	var cutoff int64
	filter.Days, filter.Limit, cutoff = normalizeAuditWindow(filter.Days, filter.Limit)
	filter.Env = strings.TrimSpace(filter.Env)
	filter.Query = strings.TrimSpace(filter.Query)
	sessionURL := makeSessionURLFunc(publicURL)

	params := cmdQueryParams{
		env:    filter.Env,
		cutoff: cutoff,
		limit:  filter.Limit,
	}
	if filter.ExitCode != nil {
		params.hasExit, params.exitVal = 1, *filter.ExitCode
	}
	if filter.ErrorsOnly {
		params.errorsOnly = 1
	}
	if filter.Query != "" {
		params.likePat = "%" + filter.Query + "%"
	}

	report := &CommandAuditReport{
		GeneratedAt: time.Now().UTC(),
		Filters:     filter,
		Commands:    []AuditCommandRow{},
	}

	err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(CASE WHEN e.exit_code != 0 THEN 1 ELSE 0 END), 0),
		       COUNT(DISTINCT s.env || char(0) || e.input)
		FROM events e
		JOIN sessions s ON s.id = e.session_id
		WHERE e.kind IN ('cmd', 'exec')
		  AND e.input != ''
		  AND (? = '' OR s.env = ?)
		  AND (? = 0 OR e.ts >= ?)
		  AND (? = 0 OR e.exit_code != 0)
		  AND (? = 0 OR e.exit_code = ?)
		  AND (? = '' OR e.input LIKE ? OR e.output LIKE ?)`,
		params.env, params.env,
		params.cutoff, params.cutoff,
		params.errorsOnly,
		params.hasExit, params.exitVal,
		params.likePat, params.likePat, params.likePat,
	).Scan(&report.Summary.TotalCommands, &report.Summary.ErrorCommands, &report.Summary.DistinctCommands)
	if err != nil {
		return nil, fmt.Errorf("query audit commands summary: %w", err)
	}

	if filter.Dedupe {
		cmds, qErr := s.queryAuditCommandsDeduped(ctx, &params, sessionURL)
		if qErr != nil {
			return nil, qErr
		}
		report.Commands = cmds
		return report, nil
	}

	rows, err := s.rdb.QueryContext(ctx, `
		SELECT e.ts, e.session_id, s.env, s.os, s.arch, s.hostname, e.input, e.output, e.exit_code, s.auth_method
		FROM events e
		JOIN sessions s ON s.id = e.session_id
		WHERE e.kind IN ('cmd', 'exec')
		  AND e.input != ''
		  AND (? = '' OR s.env = ?)
		  AND (? = 0 OR e.ts >= ?)
		  AND (? = 0 OR e.exit_code != 0)
		  AND (? = 0 OR e.exit_code = ?)
		  AND (? = '' OR e.input LIKE ? OR e.output LIKE ?)
		ORDER BY e.ts DESC, e.id DESC
		LIMIT ?`,
		params.env, params.env,
		params.cutoff, params.cutoff,
		params.errorsOnly,
		params.hasExit, params.exitVal,
		params.likePat, params.likePat, params.likePat,
		params.limit,
	)
	if err != nil {
		return nil, fmt.Errorf("query audit commands: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	for rows.Next() {
		var row AuditCommandRow
		var tsUnix int64
		var method string
		scanErr := rows.Scan(
			&tsUnix, &row.SessionID, &row.Env, &row.OS, &row.Arch, &row.Hostname,
			&row.Input, &row.Output, &row.ExitCode, &method,
		)
		if scanErr != nil {
			return nil, fmt.Errorf("scan audit command: %w", scanErr)
		}
		row.TS = time.Unix(tsUnix, 0).UTC()
		row.URL = sessionURL(row.SessionID)
		if SessionProto(method) == "postgres" {
			row.Input, row.Output = auditPGEvent("exec", row.Input, row.Output)
		}
		row.Output = clampAuditText(row.Output, maxAuditOutputBytes)
		row.Count = 1
		report.Commands = append(report.Commands, row)
	}
	return report, rows.Err()
}

func (s *Store) queryAuditCommandsDeduped(
	ctx context.Context, params *cmdQueryParams, sessionURL func(string) string,
) ([]AuditCommandRow, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		WITH grouped AS (
			SELECT s.env AS env, e.input AS input,
			       COUNT(*) AS cnt,
			       MAX(e.id) AS latest_id
			FROM events e
			JOIN sessions s ON s.id = e.session_id
			WHERE e.kind IN ('cmd', 'exec')
			  AND e.input != ''
			  AND (? = '' OR s.env = ?)
			  AND (? = 0 OR e.ts >= ?)
			  AND (? = 0 OR e.exit_code != 0)
			  AND (? = 0 OR e.exit_code = ?)
			  AND (? = '' OR e.input LIKE ? OR e.output LIKE ?)
			GROUP BY s.env, e.input
		)
		SELECT e.ts, e.session_id, s.env, s.os, s.arch, s.hostname, e.input, e.output, e.exit_code, g.cnt, s.auth_method
		FROM grouped g
		JOIN events e ON e.id = g.latest_id
		JOIN sessions s ON s.id = e.session_id
		ORDER BY g.cnt DESC, e.ts DESC
		LIMIT ?`,
		params.env, params.env,
		params.cutoff, params.cutoff,
		params.errorsOnly,
		params.hasExit, params.exitVal,
		params.likePat, params.likePat, params.likePat,
		params.limit,
	)
	if err != nil {
		return nil, fmt.Errorf("query deduped audit commands: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	out := []AuditCommandRow{}
	for rows.Next() {
		var row AuditCommandRow
		var tsUnix int64
		var method string
		scanErr := rows.Scan(
			&tsUnix, &row.SessionID, &row.Env, &row.OS, &row.Arch, &row.Hostname,
			&row.Input, &row.Output, &row.ExitCode, &row.Count, &method,
		)
		if scanErr != nil {
			return nil, fmt.Errorf("scan deduped audit command: %w", scanErr)
		}
		row.TS = time.Unix(tsUnix, 0).UTC()
		row.URL = sessionURL(row.SessionID)
		if SessionProto(method) == "postgres" {
			row.Input, row.Output = auditPGEvent("exec", row.Input, row.Output)
		}
		row.Output = clampAuditText(row.Output, maxAuditOutputBytes)
		out = append(out, row)
	}
	return out, rows.Err()
}
