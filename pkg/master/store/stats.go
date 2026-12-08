package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

// GetSuspect builds a per-IP rap sheet with passport stamps, OS mood swings,
// credential preferences, and badges.
func (s *Store) GetSuspect(ctx context.Context, ip string) (*SuspectSummary, error) {
	sum := &SuspectSummary{IP: ip}

	var firstSec, lastSec sql.NullInt64
	const sessQ = `SELECT MIN(start_time), MAX(start_time), COUNT(*),
		COALESCE(SUM(command_count), 0), COALESCE(SUM(error_count), 0)
		FROM sessions WHERE remote_ip = ?`
	err := s.rdb.QueryRowContext(ctx, sessQ, ip).Scan(
		&firstSec, &lastSec, &sum.TotalSessions, &sum.TotalCommands, &sum.TotalErrors,
	)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("suspect sessions %s: %w", ip, err)
	}

	var authFirst, authLast sql.NullInt64
	const authQ = `SELECT MIN(ts), MAX(ts), COUNT(*),
		COALESCE(SUM(CASE WHEN accepted = 0 THEN 1 ELSE 0 END), 0)
		FROM auth_attempts WHERE remote_ip = ?`
	err = s.rdb.QueryRowContext(ctx, authQ, ip).Scan(
		&authFirst, &authLast, &sum.TotalAuthTries, &sum.RejectedAuth,
	)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("suspect auth %s: %w", ip, err)
	}

	first := minPositive(firstSec.Int64, authFirst.Int64)
	last := max(lastSec.Int64, authLast.Int64)
	if first > 0 {
		sum.FirstSeen = time.Unix(first, 0).UTC()
	}
	if last > 0 {
		sum.LastSeen = time.Unix(last, 0).UTC()
	}

	if v, qErr := s.listDistinctStrings(ctx, `SELECT DISTINCT os FROM sessions WHERE remote_ip = ? ORDER BY os ASC`, ip); qErr == nil {
		sum.PassportOSes = v
	}
	const badgeQ = `SELECT DISTINCT b.badge FROM session_badges b
		JOIN sessions s ON s.id = b.session_id WHERE s.remote_ip = ? ORDER BY b.badge ASC`
	if v, qErr := s.listDistinctStrings(ctx, badgeQ, ip); qErr == nil {
		sum.Badges = v
	}
	const clientQ = `SELECT DISTINCT client_version FROM (
		SELECT client_version FROM sessions WHERE remote_ip = ? AND client_version != ''
		UNION
		SELECT client_version FROM auth_attempts WHERE remote_ip = ? AND client_version != ''
	) ORDER BY client_version ASC`
	if v, qErr := s.listDistinctStrings(ctx, clientQ, ip, ip); qErr == nil {
		sum.Clients = v
	}
	const moodQ = `SELECT s.hostname || ' (' || s.os || ')', COALESCE(p.name, s.personality_hash), s.personality_hash, COUNT(*)
		FROM sessions s LEFT JOIN personalities p ON p.hash = s.personality_hash
		WHERE s.remote_ip = ?
		GROUP BY s.hostname, s.os, s.personality_hash
		ORDER BY COUNT(*) DESC, s.hostname ASC LIMIT 20`
	if v, qErr := s.queryStatRows(ctx, moodQ, ip); qErr == nil {
		sum.MoodSwings = v
	}
	const passQ = `SELECT secret, '', '', COUNT(*) FROM auth_attempts
		WHERE remote_ip = ? AND method IN ('password', 'keyboard-interactive', '') AND secret != ''
		GROUP BY secret ORDER BY COUNT(*) DESC LIMIT 12`
	if v, qErr := s.queryStatRows(ctx, passQ, ip); qErr == nil {
		sum.TopPasswords = v
	}
	const userQ = `SELECT user, '', '', COUNT(*) FROM auth_attempts
		WHERE remote_ip = ? AND user != '' GROUP BY user ORDER BY COUNT(*) DESC LIMIT 12`
	if v, qErr := s.queryStatRows(ctx, userQ, ip); qErr == nil {
		sum.TopUsers = v
	}
	if recent, rErr := s.listIPAuthAttempts(ctx, ip, 50); rErr == nil {
		sum.RecentAuth = recent
	}

	return sum, nil
}

func (s *Store) listIPAuthAttempts(ctx context.Context, ip string, limit int) ([]ingest.AuthAttempt, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT local_id, ts, sid, remote_ip, user, method, secret, client_version, accepted
		FROM auth_attempts
		WHERE remote_ip = ?
		ORDER BY ts DESC, id DESC
		LIMIT ?`, ip, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []ingest.AuthAttempt
	for rows.Next() {
		var att ingest.AuthAttempt
		var ts int64
		var acc int
		if err := rows.Scan(&att.LocalID, &ts, &att.SID, &att.RemoteIP, &att.User, &att.Method, &att.Secret, &att.ClientVersion, &acc); err != nil {
			return nil, err
		}
		att.TS = time.Unix(ts, 0).UTC()
		att.Accepted = acc != 0
		out = append(out, att)
	}
	return out, rows.Err()
}

// GetFrontPageStats returns only the headline totals displayed on / without
// scanning auth_attempts or leaderboard tables.
func (s *Store) GetFrontPageStats(ctx context.Context) (*StatsSummary, error) {
	st := &StatsSummary{}
	var totalMS int64
	const q = `SELECT COUNT(*), COALESCE(SUM(duration_ms), 0) FROM sessions`
	if err := s.rdb.QueryRowContext(ctx, q).Scan(&st.TotalSessions, &totalMS); err != nil {
		return nil, fmt.Errorf("front page session stats: %w", err)
	}
	st.TotalWastedSec = totalMS / 1000
	_ = s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM personalities`).Scan(&st.TotalSpecies) //nolint:errcheck // zero default ok
	return st, nil
}

// GetGlobalCounters returns the headline counters and all-time missing commands
// shown on /stats and /stats.txt without recomputing unused leaderboards that
// Intel already provides.
func (s *Store) GetGlobalCounters(ctx context.Context) (*StatsSummary, error) {
	st := &StatsSummary{}

	var totalMS int64
	const sessStatsQ = `SELECT COUNT(*), COALESCE(SUM(duration_ms), 0),
		COALESCE(SUM(command_count), 0), COALESCE(SUM(error_count), 0) FROM sessions`
	if err := s.rdb.QueryRowContext(ctx, sessStatsQ).Scan(&st.TotalSessions, &totalMS, &st.TotalCommands, &st.TotalErrors); err != nil {
		return nil, fmt.Errorf("stats sessions: %w", err)
	}
	st.TotalWastedSec = totalMS / 1000

	_ = s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_attempts`).Scan(&st.TotalAuthAttempts) //nolint:errcheck // zero default ok
	_ = s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM samples`).Scan(&st.TotalSamples)            //nolint:errcheck // zero default ok
	_ = s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM personalities`).Scan(&st.TotalSpecies)      //nolint:errcheck // zero default ok
	const uniqueIPsQ = `SELECT COUNT(*) FROM (SELECT remote_ip FROM sessions UNION SELECT remote_ip FROM auth_attempts)`
	if err := s.rdb.QueryRowContext(ctx, uniqueIPsQ).Scan(&st.UniqueIPs); err != nil {
		return nil, fmt.Errorf("stats unique ips: %w", err)
	}

	const missingQ = `SELECT command, os, '', count FROM missing_cmd_stats ORDER BY count DESC LIMIT 15`
	if v, err := s.queryStatRows(ctx, missingQ); err == nil {
		st.TopMissingCmds = v
		fillMaxPercents(st.TopMissingCmds)
	}
	return st, nil
}

// GetStats returns global comedy counters and leaderboards for /stats.
func (s *Store) GetStats(ctx context.Context) (*StatsSummary, error) {
	st, err := s.GetGlobalCounters(ctx)
	if err != nil {
		return nil, err
	}

	const topPairsQ = `SELECT user || ':' || password, user, password, (accepted_count + rejected_count) AS total
		FROM cred_stats ORDER BY total DESC LIMIT 20`
	if v, err := s.queryStatRows(ctx, topPairsQ); err == nil {
		st.TopCreds = v
		fillPercents(st.TopCreds, st.TotalAuthAttempts)
	}
	const usersQ = `SELECT user, '', '', SUM(accepted_count + rejected_count) AS total
		FROM cred_stats WHERE user != '' GROUP BY user ORDER BY total DESC LIMIT 15`
	if v, err := s.queryStatRows(ctx, usersQ); err == nil {
		st.TopUsers = v
		fillPercents(st.TopUsers, st.TotalAuthAttempts)
	}
	const passQ = `SELECT password, '', '', SUM(accepted_count + rejected_count) AS total
		FROM cred_stats WHERE password != '' GROUP BY password ORDER BY total DESC LIMIT 15`
	if v, err := s.queryStatRows(ctx, passQ); err == nil {
		st.TopPasswords = v
		fillPercents(st.TopPasswords, st.TotalAuthAttempts)
	}
	const artisanalQ = `SELECT password, user, '', 1 FROM cred_stats
		WHERE (accepted_count + rejected_count) = 1 AND length(password) >= 5 AND length(password) <= 48
		ORDER BY last_seen DESC LIMIT 15`
	if v, err := s.queryStatRows(ctx, artisanalQ); err == nil {
		st.ArtisanalPasswords = v
	}
	const clientQ = `SELECT client_version, '', '', COUNT(*) FROM sessions
		WHERE client_version != '' GROUP BY client_version ORDER BY COUNT(*) DESC LIMIT 12`
	if v, err := s.queryStatRows(ctx, clientQ); err == nil {
		st.TopClients = v
		fillMaxPercents(st.TopClients)
	}
	const ipQ = `SELECT remote_ip, '', '', COUNT(*) FROM auth_attempts
		WHERE remote_ip != '' GROUP BY remote_ip ORDER BY COUNT(*) DESC LIMIT 15`
	if v, err := s.queryStatRows(ctx, ipQ); err == nil {
		st.TopIPs = v
		fillMaxPercents(st.TopIPs)
	}
	const badgeQ = `SELECT badge, '', '', COUNT(*) FROM session_badges GROUP BY badge ORDER BY COUNT(*) DESC LIMIT 15`
	if v, err := s.queryStatRows(ctx, badgeQ); err == nil {
		st.TopBadges = v
		fillMaxPercents(st.TopBadges)
	}

	return st, nil
}

// GetAwards computes the Hall of Shame superlatives.
func (s *Store) GetAwards(ctx context.Context) ([]Award, error) {
	var awards []Award

	type sessionAwardSpec struct {
		metricFn func(val int64) string
		title    string
		subtitle string
		query    string
	}
	const awardSelect = `SELECT s.id, COALESCE(p.name, s.personality_hash), s.remote_ip || ' on ' || s.hostname, `
	const awardFrom = ` FROM sessions s LEFT JOIN personalities p ON p.hash = s.personality_hash `
	specs := []sessionAwardSpec{
		{
			title:    "Longest Wild Goose Chase",
			subtitle: "Most time wasted exploring a fake machine",
			query:    awardSelect + `s.duration_ms` + awardFrom + `WHERE s.duration_ms > 0 ORDER BY s.duration_ms DESC LIMIT 1`,
			metricFn: func(ms int64) string { return (time.Duration(ms) * time.Millisecond).Round(time.Second).String() },
		},
		{
			title:    "Most `command not found`s in One Sitting",
			subtitle: "Refused to read stderr and kept swinging",
			query:    awardSelect + `s.error_count` + awardFrom + `WHERE s.error_count > 0 ORDER BY s.error_count DESC, s.start_time DESC LIMIT 1`,
			metricFn: func(n int64) string { return fmt.Sprintf("%d failed cmds", n) },
		},
		{
			title:    "Best Bot-vs-LLM Fever Dream",
			subtitle: "Argued with our hallucination engine and lost",
			query:    awardSelect + `s.llm_calls` + awardFrom + `WHERE s.llm_calls > 0 ORDER BY s.llm_calls DESC, s.start_time DESC LIMIT 1`,
			metricFn: func(n int64) string { return fmt.Sprintf("%d LLM hallucinations", n) },
		},
		{
			title:    "Peak Comedy Achievement",
			subtitle: "Highest overall embarrassment score",
			query: awardSelect + `s.comedy_score` + awardFrom +
				`WHERE s.command_count > 0 ORDER BY s.comedy_score DESC, s.start_time DESC LIMIT 1`,
			metricFn: func(n int64) string { return fmt.Sprintf("score %d", n) },
		},
	}

	for _, sp := range specs {
		var sid, pname, winner string
		var metric int64
		err := s.rdb.QueryRowContext(ctx, sp.query).Scan(&sid, &pname, &winner, &metric)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, fmt.Errorf("award %s: %w", sp.title, err)
		}
		awards = append(awards, Award{
			Title:       sp.title,
			Subtitle:    sp.subtitle,
			Winner:      winner,
			Metric:      sp.metricFn(metric),
			SessionID:   sid,
			Personality: pname,
			Link:        "/s/" + sid,
		})
	}

	var stubIP string
	var stubCount int64
	stubErr := s.rdb.QueryRowContext(ctx, `
		SELECT remote_ip, COUNT(*) FROM auth_attempts
		WHERE accepted = 0 AND remote_ip != ''
		GROUP BY remote_ip ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&stubIP, &stubCount)
	if stubErr == nil && stubCount > 0 {
		awards = append(awards, Award{
			Title:    "Most Stubborn Brute-Forcer",
			Subtitle: "Wouldn't take no for an answer",
			Winner:   stubIP,
			Metric:   fmt.Sprintf("%d rejected logins", stubCount),
			Link:     "/ip/" + stubIP,
		})
	}

	var pHash, pName string
	var pSight int64
	pErr := s.rdb.QueryRowContext(ctx, `
		SELECT hash, name, sightings FROM personalities
		WHERE total_commands > 0
		ORDER BY sightings DESC LIMIT 1`).Scan(&pHash, &pName, &pSight)
	if pErr == nil && pSight > 0 {
		awards = append(awards, Award{
			Title:       "Most Invasive Bot Species",
			Subtitle:    "Everywhere on the internet, never learning",
			Winner:      pName,
			Metric:      fmt.Sprintf("%d sightings", pSight),
			Personality: pHash,
			Link:        "/bot/" + pHash,
		})
	}

	return awards, nil
}

func fillPercents(rows []StatRow, total int64) {
	if total <= 0 {
		fillMaxPercents(rows)
		return
	}
	for i := range rows {
		rows[i].Percent = float64(rows[i].Count) * 100.0 / float64(total)
	}
}

func fillMaxPercents(rows []StatRow) {
	var top int64
	for i := range rows {
		if rows[i].Count > top {
			top = rows[i].Count
		}
	}
	if top <= 0 {
		return
	}
	for i := range rows {
		rows[i].Percent = float64(rows[i].Count) * 100.0 / float64(top)
	}
}

func minPositive(a, b int64) int64 {
	switch {
	case a <= 0:
		return b
	case b <= 0:
		return a
	case a < b:
		return a
	default:
		return b
	}
}
