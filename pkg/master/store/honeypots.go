package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ListHoneypots returns one summary row per distinct (hostname, env) virtual
// honeypot personality across all physical nodes, ordered by session count and
// recency. Physical nodes can rotate personalities without splitting a
// personality's virtual hostname into duplicate entries.
func (s *Store) ListHoneypots(ctx context.Context) ([]StatsSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT hostname, env,
		       MAX(os), MAX(arch),
		       COUNT(*),
		       COUNT(DISTINCT remote_ip),
		       COUNT(DISTINCT personality_hash),
		       COALESCE(SUM(command_count), 0),
		       COALESCE(SUM(error_count), 0),
		       COALESCE(SUM(duration_ms), 0),
		       MAX(start_time)
		FROM sessions
		GROUP BY hostname, env
		ORDER BY COUNT(*) DESC, MAX(start_time) DESC`)
	if err != nil {
		return nil, fmt.Errorf("list honeypots: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []StatsSummary
	for rows.Next() {
		var hp StatsSummary
		var totalMS, lastSec int64
		scanErr := rows.Scan(
			&hp.Hostname, &hp.Env,
			&hp.OS, &hp.Arch,
			&hp.TotalSessions, &hp.UniqueIPs, &hp.TotalSpecies,
			&hp.TotalCommands, &hp.TotalErrors, &totalMS, &lastSec,
		)
		if scanErr != nil {
			return nil, fmt.Errorf("scan honeypot: %w", scanErr)
		}
		hp.TotalWastedSec = totalMS / 1000
		if lastSec > 0 {
			hp.LastSeen = time.Unix(lastSec, 0).UTC()
		}
		out = append(out, hp)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		const authCountQ = `SELECT COUNT(*) FROM auth_attempts WHERE hostname = ? AND (? = '' OR os = '' OR os = ?)`
		_ = s.db.QueryRowContext(ctx, authCountQ, out[i].Hostname, out[i].OS, out[i].OS).Scan(&out[i].TotalAuthAttempts) //nolint:errcheck // zero ok
	}
	return out, nil
}

// GetHoneypotStats computes the per-honeypot dossier for a given
// (sensor, hostname, env). When sensor is empty (the default per-personality
// view), metrics aggregate across all physical nodes that hosted (hostname, env).
func (s *Store) GetHoneypotStats(ctx context.Context, sensor, hostname, env string) (*StatsSummary, error) {
	hp := &StatsSummary{
		Sensor:   sensor,
		Hostname: hostname,
		Env:      env,
	}

	whereSQL, args := buildHoneypotWhere("s.", sensor, hostname, env)
	var osVal, archVal, envVal sql.NullString
	var totalMS, lastSec int64
	summaryQ := `SELECT MAX(s.os), MAX(s.arch), MAX(s.env),
		COUNT(*), COUNT(DISTINCT s.remote_ip), COUNT(DISTINCT s.personality_hash),
		COALESCE(SUM(s.command_count), 0), COALESCE(SUM(s.error_count), 0),
		COALESCE(SUM(s.duration_ms), 0), COALESCE(MAX(s.start_time), 0)
		FROM sessions s WHERE ` + whereSQL
	err := s.db.QueryRowContext(ctx, summaryQ, args...).Scan(
		&osVal, &archVal, &envVal,
		&hp.TotalSessions, &hp.UniqueIPs, &hp.TotalSpecies,
		&hp.TotalCommands, &hp.TotalErrors, &totalMS, &lastSec,
	)
	if err != nil {
		return nil, fmt.Errorf("honeypot summary: %w", err)
	}
	hp.OS = osVal.String
	hp.Arch = archVal.String
	if hp.Env == "" {
		hp.Env = envVal.String
	}
	hp.TotalWastedSec = totalMS / 1000
	if lastSec > 0 {
		hp.LastSeen = time.Unix(lastSec, 0).UTC()
	}

	// Auth attempts targeting this honeypot.
	authWhere, authArgs := buildAuthWhere(sensor, hostname, hp.OS)
	authCntQ := `SELECT COUNT(*) FROM auth_attempts WHERE ` + authWhere
	_ = s.db.QueryRowContext(ctx, authCntQ, authArgs...).Scan(&hp.TotalAuthAttempts) //nolint:errcheck // zero ok

	// Top bot species that hit this honeypot.
	speciesQ := `SELECT COALESCE(p.name, s.personality_hash), COALESCE(p.archetype, ''), s.personality_hash, COUNT(*)
		FROM sessions s LEFT JOIN personalities p ON p.hash = s.personality_hash
		WHERE ` + whereSQL + `
		GROUP BY s.personality_hash ORDER BY COUNT(*) DESC LIMIT 10`
	if v, qErr := s.queryStatRows(ctx, speciesQ, args...); qErr == nil {
		hp.TopSpecies = v
		fillMaxPercents(hp.TopSpecies)
	}

	// Top credentials tried against this honeypot.
	credQ := `SELECT user || ':' || secret, user, secret, COUNT(*)
		FROM auth_attempts
		WHERE ` + authWhere + ` AND method IN ('password', 'keyboard-interactive', '')
		GROUP BY user, secret ORDER BY COUNT(*) DESC LIMIT 10`
	if v, qErr := s.queryStatRows(ctx, credQ, authArgs...); qErr == nil {
		hp.TopCreds = v
		fillMaxPercents(hp.TopCreds)
	}

	// Top suspect IPs visiting this honeypot.
	ipQ := `SELECT s.remote_ip, '', '', COUNT(*) FROM sessions s
		WHERE ` + whereSQL + ` GROUP BY s.remote_ip ORDER BY COUNT(*) DESC LIMIT 10`
	if v, qErr := s.queryStatRows(ctx, ipQ, args...); qErr == nil {
		hp.TopIPs = v
		fillMaxPercents(hp.TopIPs)
	}

	// Top badges earned on this honeypot.
	badgeQ := `SELECT b.badge, '', '', COUNT(*)
		FROM session_badges b JOIN sessions s ON s.id = b.session_id
		WHERE ` + whereSQL + ` GROUP BY b.badge ORDER BY COUNT(*) DESC LIMIT 10`
	if v, qErr := s.queryStatRows(ctx, badgeQ, args...); qErr == nil {
		hp.TopBadges = v
		fillMaxPercents(hp.TopBadges)
	}

	// Top missing commands for this honeypot's OS.
	if hp.OS != "" {
		const missingQ = `SELECT command, os, '', count FROM missing_cmd_stats WHERE os = ? ORDER BY count DESC LIMIT 10`
		if v, qErr := s.queryStatRows(ctx, missingQ, hp.OS); qErr == nil {
			hp.TopMissingCmds = v
			fillMaxPercents(hp.TopMissingCmds)
		}
	}

	// Files dropped on this honeypot.
	if samples, sErr := s.ListSamplesByHoneypot(ctx, sensor, hostname, env, 30); sErr == nil {
		hp.Samples = samples
	}

	return hp, nil
}

func buildHoneypotWhere(prefix, sensor, hostname, env string) (sqlFrag string, args []any) {
	var parts []string
	if sensor != "" {
		parts = append(parts, prefix+"sensor = ?")
		args = append(args, sensor)
	}
	if hostname != "" {
		parts = append(parts, prefix+"hostname = ?")
		args = append(args, hostname)
	}
	if env != "" {
		parts = append(parts, prefix+"env = ?")
		args = append(args, env)
	}
	if len(parts) == 0 {
		return "1=1", nil
	}
	return strings.Join(parts, " AND "), args
}

func buildAuthWhere(sensor, hostname, osName string) (sqlFrag string, args []any) {
	var parts []string
	if sensor != "" {
		parts = append(parts, "sensor = ?")
		args = append(args, sensor)
	}
	if hostname != "" {
		parts = append(parts, "hostname = ?")
		args = append(args, hostname)
	}
	if osName != "" {
		parts = append(parts, "(os = '' OR os = ?)")
		args = append(args, osName)
	}
	if len(parts) == 0 {
		return "1=1", nil
	}
	return strings.Join(parts, " AND "), args
}
