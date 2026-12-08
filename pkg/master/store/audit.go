package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// LLMAuditFilter controls filtering for AuditLLMFallbacks.
type LLMAuditFilter struct {
	Env      string `json:"env,omitempty"`
	Days     int    `json:"days"`
	Limit    int    `json:"limit"`
	BaseOnly bool   `json:"base_only,omitempty"`
}

// LLMAuditReport is the structured payload returned by the master LLM fallback
// audit endpoint so operators can rank missing/incomplete native simulations.
type LLMAuditReport struct {
	GeneratedAt               time.Time                 `json:"generated_at"`
	Programs                  []LLMFallbackProgramStat  `json:"programs"`
	Recent                    []LLMFallbackEvent        `json:"recent"`
	LegacyExecCommands        []LegacyLLMExecStat       `json:"legacy_exec_commands"`
	LegacyInteractiveSessions []LegacyLLMInteractiveRow `json:"legacy_interactive_sessions"`
	Filters                   LLMAuditFilter            `json:"filters"`
	Summary                   LLMAuditSummary           `json:"summary"`
}

// LLMAuditSummary summarizes fallback counts across structured and legacy rows.
type LLMAuditSummary struct {
	TotalFallbacks            int `json:"total_fallbacks"`
	LiveCalls                 int `json:"live_calls"`
	CacheHits                 int `json:"cache_hits"`
	ErrorCount                int `json:"error_count"`
	BaseBinaryCalls           int `json:"base_binary_calls"`
	DistinctPrograms          int `json:"distinct_programs"`
	LegacyExecLogins          int `json:"legacy_exec_logins"`
	LegacyInteractiveSessions int `json:"legacy_interactive_sessions"`
}

// LLMAuditSessionRef links an audit item back to a master showcase session.
type LLMAuditSessionRef struct {
	SessionID string `json:"session_id"`
	URL       string `json:"url"`
}

// LLMFallbackProgramStat aggregates per-program LLM fallback invocations.
type LLMFallbackProgramStat struct {
	LastSeen        time.Time            `json:"last_seen"`
	Env             string               `json:"env"`
	OS              string               `json:"os"`
	Path            string               `json:"path"`
	SampleArgs      string               `json:"sample_args,omitempty"`
	SampleCommand   string               `json:"sample_command,omitempty"`
	ExampleSessions []LLMAuditSessionRef `json:"example_sessions,omitempty"`
	Count           int                  `json:"count"`
	LiveCalls       int                  `json:"live_calls"`
	CacheHits       int                  `json:"cache_hits"`
	Errors          int                  `json:"errors"`
	AvgElapsedMS    int64                `json:"avg_elapsed_ms"`
	IsBaseBinary    bool                 `json:"is_base_binary"`
}

// LLMFallbackEvent is one recent per-program LLM fallback invocation.
type LLMFallbackEvent struct {
	TS           time.Time `json:"ts"`
	SessionID    string    `json:"session_id"`
	URL          string    `json:"url"`
	Env          string    `json:"env"`
	OS           string    `json:"os"`
	Path         string    `json:"path"`
	Args         string    `json:"args,omitempty"`
	Command      string    `json:"command,omitempty"`
	Stdout       string    `json:"stdout,omitempty"`
	Stderr       string    `json:"stderr,omitempty"`
	Error        string    `json:"error,omitempty"`
	ElapsedMS    int64     `json:"elapsed_ms"`
	ExitCode     int       `json:"exit_code"`
	IsBaseBinary bool      `json:"is_base_binary"`
	Cached       bool      `json:"cached"`
}

// LegacyLLMExecStat aggregates historical SSH exec logins with llm_calls > 0
// that predate per-program llm_fallbacks tracking.
type LegacyLLMExecStat struct {
	LastSeen        time.Time            `json:"last_seen"`
	Env             string               `json:"env"`
	OS              string               `json:"os"`
	Command         string               `json:"command"`
	ExampleSessions []LLMAuditSessionRef `json:"example_sessions,omitempty"`
	Count           int                  `json:"count"`
	TotalLLMCalls   int                  `json:"total_llm_calls"`
}

// LegacyLLMInteractiveRow lists historical interactive sessions with
// llm_calls > 0 that predate per-program llm_fallbacks tracking.
type LegacyLLMInteractiveRow struct {
	StartTime    time.Time `json:"start_time"`
	SessionID    string    `json:"session_id"`
	URL          string    `json:"url"`
	Env          string    `json:"env"`
	OS           string    `json:"os"`
	LLMCalls     int       `json:"llm_calls"`
	CommandCount int       `json:"command_count"`
}

// AuditLLMFallbacks builds a prioritized JSON-ready audit report of commands
// and binaries that required LLM fallback across personas.
func (s *Store) AuditLLMFallbacks(ctx context.Context, filter LLMAuditFilter, publicURL string) (*LLMAuditReport, error) {
	if filter.Limit <= 0 {
		filter.Limit = 50
	}
	if filter.Limit > 200 {
		filter.Limit = 200
	}
	if filter.Days < 0 {
		filter.Days = 0
	}
	filter.Env = strings.TrimSpace(filter.Env)
	baseURL := strings.TrimRight(publicURL, "/")
	sessionURL := func(id string) string {
		if baseURL == "" {
			return "/s/" + id
		}
		return baseURL + "/s/" + id
	}

	var cutoff int64
	if filter.Days > 0 {
		cutoff = time.Now().UTC().Add(-time.Duration(filter.Days) * 24 * time.Hour).Unix()
	}
	baseOnly := 0
	if filter.BaseOnly {
		baseOnly = 1
	}

	report := &LLMAuditReport{
		GeneratedAt:               time.Now().UTC(),
		Filters:                   filter,
		Programs:                  []LLMFallbackProgramStat{},
		Recent:                    []LLMFallbackEvent{},
		LegacyExecCommands:        []LegacyLLMExecStat{},
		LegacyInteractiveSessions: []LegacyLLMInteractiveRow{},
	}

	err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(CASE WHEN cached = 0 THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN cached = 1 THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN error != '' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN is_base_binary = 1 THEN 1 ELSE 0 END), 0),
		       COUNT(DISTINCT env || char(0) || path)
		FROM llm_fallbacks
		WHERE (? = '' OR env = ?)
		  AND (? = 0 OR ts >= ?)
		  AND (? = 0 OR is_base_binary = 1)`,
		filter.Env, filter.Env, cutoff, cutoff, baseOnly,
	).Scan(
		&report.Summary.TotalFallbacks,
		&report.Summary.LiveCalls,
		&report.Summary.CacheHits,
		&report.Summary.ErrorCount,
		&report.Summary.BaseBinaryCalls,
		&report.Summary.DistinctPrograms,
	)
	if err != nil {
		return nil, fmt.Errorf("query llm fallback summary: %w", err)
	}

	programs, err := s.queryLLMPrograms(ctx, filter.Env, cutoff, baseOnly, filter.Limit, sessionURL)
	if err != nil {
		return nil, err
	}
	report.Programs = programs

	recent, err := s.queryLLMRecent(ctx, filter.Env, cutoff, baseOnly, filter.Limit, sessionURL)
	if err != nil {
		return nil, err
	}
	report.Recent = recent

	legacyExec, legacyExecCount, err := s.queryLegacyLLMExec(ctx, filter.Env, cutoff, filter.Limit, sessionURL)
	if err != nil {
		return nil, err
	}
	report.LegacyExecCommands = legacyExec
	report.Summary.LegacyExecLogins = legacyExecCount

	legacyInteractive, legacyIntCount, err := s.queryLegacyLLMInteractive(ctx, filter.Env, cutoff, filter.Limit, sessionURL)
	if err != nil {
		return nil, err
	}
	report.LegacyInteractiveSessions = legacyInteractive
	report.Summary.LegacyInteractiveSessions = legacyIntCount

	return report, nil
}

func (s *Store) queryLLMPrograms(
	ctx context.Context, env string, cutoff int64, baseOnly, limit int, sessionURL func(string) string,
) ([]LLMFallbackProgramStat, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT env, os, path, is_base_binary,
		       COUNT(*) AS cnt,
		       SUM(CASE WHEN cached = 0 THEN 1 ELSE 0 END) AS live_calls,
		       SUM(CASE WHEN cached = 1 THEN 1 ELSE 0 END) AS cache_hits,
		       SUM(CASE WHEN error != '' THEN 1 ELSE 0 END) AS err_cnt,
		       CAST(COALESCE(AVG(CASE WHEN cached = 0 THEN elapsed_ms END), 0) AS INTEGER) AS avg_ms,
		       MAX(ts) AS last_ts
		FROM llm_fallbacks
		WHERE (? = '' OR env = ?)
		  AND (? = 0 OR ts >= ?)
		  AND (? = 0 OR is_base_binary = 1)
		GROUP BY env, path, is_base_binary
		ORDER BY cnt DESC, last_ts DESC
		LIMIT ?`,
		env, env, cutoff, cutoff, baseOnly, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("query llm fallback programs: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	out := []LLMFallbackProgramStat{}
	for rows.Next() {
		var row LLMFallbackProgramStat
		var isBase int
		var lastTS int64
		scanErr := rows.Scan(
			&row.Env, &row.OS, &row.Path, &isBase,
			&row.Count, &row.LiveCalls, &row.CacheHits, &row.Errors, &row.AvgElapsedMS, &lastTS,
		)
		if scanErr != nil {
			return nil, fmt.Errorf("scan llm fallback program: %w", scanErr)
		}
		row.IsBaseBinary = isBase != 0
		row.LastSeen = time.Unix(lastTS, 0).UTC()
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range out {
		isBase := 0
		if out[i].IsBaseBinary {
			isBase = 1
		}
		sampleErr := s.rdb.QueryRowContext(ctx, `
			SELECT args, command
			FROM llm_fallbacks
			WHERE env = ? AND path = ? AND is_base_binary = ?
			ORDER BY ts DESC, id DESC
			LIMIT 1`, out[i].Env, out[i].Path, isBase,
		).Scan(&out[i].SampleArgs, &out[i].SampleCommand)
		if sampleErr != nil {
			out[i].SampleArgs, out[i].SampleCommand = "", ""
		}
		refs, refErr := s.queryProgramExampleSessions(ctx, out[i].Env, out[i].Path, isBase, sessionURL)
		if refErr != nil {
			return nil, refErr
		}
		out[i].ExampleSessions = refs
	}
	return out, nil
}

func (s *Store) queryProgramExampleSessions(
	ctx context.Context, env, binPath string, isBase int, sessionURL func(string) string,
) ([]LLMAuditSessionRef, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT DISTINCT session_id
		FROM llm_fallbacks
		WHERE env = ? AND path = ? AND is_base_binary = ?
		ORDER BY ts DESC, id DESC
		LIMIT 3`, env, binPath, isBase)
	if err != nil {
		return nil, fmt.Errorf("query program example sessions: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var refs []LLMAuditSessionRef
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return nil, fmt.Errorf("scan program session id: %w", err)
		}
		if sid != "" {
			refs = append(refs, LLMAuditSessionRef{SessionID: sid, URL: sessionURL(sid)})
		}
	}
	return refs, rows.Err()
}

func (s *Store) queryLLMRecent(
	ctx context.Context, env string, cutoff int64, baseOnly, limit int, sessionURL func(string) string,
) ([]LLMFallbackEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT ts, session_id, env, os, path, args, command,
		       is_base_binary, cached, elapsed_ms, exit_code, stdout, stderr, error
		FROM llm_fallbacks
		WHERE (? = '' OR env = ?)
		  AND (? = 0 OR ts >= ?)
		  AND (? = 0 OR is_base_binary = 1)
		ORDER BY ts DESC, id DESC
		LIMIT ?`,
		env, env, cutoff, cutoff, baseOnly, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("query recent llm fallbacks: %w", err)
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
			return nil, fmt.Errorf("scan recent llm fallback: %w", scanErr)
		}
		ev.TS = time.Unix(tsUnix, 0).UTC()
		ev.URL = sessionURL(ev.SessionID)
		ev.IsBaseBinary = isBase != 0
		ev.Cached = cached != 0
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) queryLegacyLLMExec(
	ctx context.Context, env string, cutoff int64, limit int, sessionURL func(string) string,
) ([]LegacyLLMExecStat, int, error) {
	var totalLogins int
	err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM session_logins sl
		JOIN sessions s ON s.id = sl.session_id
		WHERE sl.llm_calls > 0
		  AND sl.login_command != ''
		  AND NOT EXISTS (SELECT 1 FROM llm_fallbacks f WHERE f.session_id = sl.session_id AND f.login_sid = sl.sid)
		  AND (? = '' OR s.env = ?)
		  AND (? = 0 OR sl.start_time >= ?)`,
		env, env, cutoff, cutoff,
	).Scan(&totalLogins)
	if err != nil {
		return nil, 0, fmt.Errorf("count legacy llm exec logins: %w", err)
	}

	rows, err := s.rdb.QueryContext(ctx, `
		SELECT s.env, s.os, sl.login_command,
		       COUNT(*) AS cnt,
		       SUM(sl.llm_calls) AS total_llm,
		       MAX(sl.start_time) AS last_ts
		FROM session_logins sl
		JOIN sessions s ON s.id = sl.session_id
		WHERE sl.llm_calls > 0
		  AND sl.login_command != ''
		  AND NOT EXISTS (SELECT 1 FROM llm_fallbacks f WHERE f.session_id = sl.session_id AND f.login_sid = sl.sid)
		  AND (? = '' OR s.env = ?)
		  AND (? = 0 OR sl.start_time >= ?)
		GROUP BY s.env, sl.login_command
		ORDER BY cnt DESC, last_ts DESC
		LIMIT ?`,
		env, env, cutoff, cutoff, limit,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("query legacy llm exec commands: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	out := []LegacyLLMExecStat{}
	for rows.Next() {
		var row LegacyLLMExecStat
		var lastTS int64
		if err := rows.Scan(&row.Env, &row.OS, &row.Command, &row.Count, &row.TotalLLMCalls, &lastTS); err != nil {
			return nil, 0, fmt.Errorf("scan legacy llm exec command: %w", err)
		}
		row.LastSeen = time.Unix(lastTS, 0).UTC()
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	for i := range out {
		refs, refErr := s.queryLegacyExecExampleSessions(ctx, out[i].Env, out[i].Command, sessionURL)
		if refErr != nil {
			return nil, 0, refErr
		}
		out[i].ExampleSessions = refs
	}
	return out, totalLogins, nil
}

func (s *Store) queryLegacyExecExampleSessions(
	ctx context.Context, env, cmd string, sessionURL func(string) string,
) ([]LLMAuditSessionRef, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT DISTINCT sl.session_id
		FROM session_logins sl
		JOIN sessions s ON s.id = sl.session_id
		WHERE s.env = ? AND sl.login_command = ? AND sl.llm_calls > 0
		ORDER BY sl.start_time DESC
		LIMIT 3`, env, cmd)
	if err != nil {
		return nil, fmt.Errorf("query legacy exec example sessions: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var refs []LLMAuditSessionRef
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return nil, fmt.Errorf("scan legacy exec session id: %w", err)
		}
		if sid != "" {
			refs = append(refs, LLMAuditSessionRef{SessionID: sid, URL: sessionURL(sid)})
		}
	}
	return refs, rows.Err()
}

func (s *Store) queryLegacyLLMInteractive(
	ctx context.Context, env string, cutoff int64, limit int, sessionURL func(string) string,
) ([]LegacyLLMInteractiveRow, int, error) {
	var total int
	err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM sessions s
		WHERE s.llm_calls > 0
		  AND s.login_command = ''
		  AND NOT EXISTS (SELECT 1 FROM llm_fallbacks f WHERE f.session_id = s.id)
		  AND NOT EXISTS (SELECT 1 FROM session_logins sl WHERE sl.session_id = s.id AND sl.llm_calls > 0 AND sl.login_command != '')
		  AND (? = '' OR s.env = ?)
		  AND (? = 0 OR s.start_time >= ?)`,
		env, env, cutoff, cutoff,
	).Scan(&total)
	if err != nil {
		return nil, 0, fmt.Errorf("count legacy interactive llm sessions: %w", err)
	}

	rows, err := s.rdb.QueryContext(ctx, `
		SELECT s.id, s.env, s.os, s.llm_calls, s.command_count, s.start_time
		FROM sessions s
		WHERE s.llm_calls > 0
		  AND s.login_command = ''
		  AND NOT EXISTS (SELECT 1 FROM llm_fallbacks f WHERE f.session_id = s.id)
		  AND NOT EXISTS (SELECT 1 FROM session_logins sl WHERE sl.session_id = s.id AND sl.llm_calls > 0 AND sl.login_command != '')
		  AND (? = '' OR s.env = ?)
		  AND (? = 0 OR s.start_time >= ?)
		ORDER BY s.start_time DESC
		LIMIT ?`,
		env, env, cutoff, cutoff, limit,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("query legacy interactive llm sessions: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	out := []LegacyLLMInteractiveRow{}
	for rows.Next() {
		var row LegacyLLMInteractiveRow
		var startTS int64
		if err := rows.Scan(&row.SessionID, &row.Env, &row.OS, &row.LLMCalls, &row.CommandCount, &startTS); err != nil {
			return nil, 0, fmt.Errorf("scan legacy interactive llm session: %w", err)
		}
		row.StartTime = time.Unix(startTS, 0).UTC()
		row.URL = sessionURL(row.SessionID)
		out = append(out, row)
	}
	return out, total, rows.Err()
}
