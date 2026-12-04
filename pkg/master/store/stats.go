package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
)

// GetSuspect builds a per-IP rap sheet with passport stamps, OS mood swings,
// credential preferences, and badges.
func (s *Store) GetSuspect(ctx context.Context, ip string) (*SuspectSummary, error) {
	sum := &SuspectSummary{IP: ip}

	var firstSec, lastSec sql.NullInt64
	_ = s.db.QueryRowContext(ctx, `
		SELECT MIN(start_time), MAX(start_time), COUNT(*),
		       COALESCE(SUM(command_count), 0), COALESCE(SUM(error_count), 0)
		FROM sessions WHERE remote_ip = ?`, ip).Scan(
		&firstSec, &lastSec, &sum.TotalSessions, &sum.TotalCommands, &sum.TotalErrors,
	) //nolint:errcheck // empty IP simply yields zero counts

	var authFirst, authLast sql.NullInt64
	_ = s.db.QueryRowContext(ctx, `
		SELECT MIN(ts), MAX(ts), COUNT(*), COALESCE(SUM(CASE WHEN accepted = 0 THEN 1 ELSE 0 END), 0)
		FROM auth_attempts WHERE remote_ip = ?`, ip).Scan(
		&authFirst, &authLast, &sum.TotalAuthTries, &sum.RejectedAuth,
	) //nolint:errcheck // empty IP simply yields zero counts

	first := minPositive(firstSec.Int64, authFirst.Int64)
	last := max(lastSec.Int64, authLast.Int64)
	if first > 0 {
		sum.FirstSeen = time.Unix(first, 0).UTC()
	}
	if last > 0 {
		sum.LastSeen = time.Unix(last, 0).UTC()
	}

	sum.PassportOSes, _ = s.listDistinctStrings(ctx, `SELECT DISTINCT os FROM sessions WHERE remote_ip = ? ORDER BY os ASC`, ip) //nolint:errcheck // non-fatal
	sum.Badges, _ = s.listDistinctStrings(ctx, `
		SELECT DISTINCT b.badge
		FROM session_badges b
		JOIN sessions s ON s.id = b.session_id
		WHERE s.remote_ip = ? ORDER BY b.badge ASC`, ip) //nolint:errcheck // non-fatal
	sum.Clients, _ = s.listDistinctStrings(ctx, `
		SELECT DISTINCT client_version FROM (
			SELECT client_version FROM sessions WHERE remote_ip = ? AND client_version != ''
			UNION
			SELECT client_version FROM auth_attempts WHERE remote_ip = ? AND client_version != ''
		) ORDER BY client_version ASC`, ip, ip) //nolint:errcheck // non-fatal

	// Mood Swings by OS: what personality/playbook this IP runs on each target OS.
	sum.MoodSwings, _ = s.queryStatRows(ctx, `
		SELECT s.hostname || ' (' || s.os || ')', COALESCE(p.name, s.personality_hash), s.personality_hash, COUNT(*)
		FROM sessions s
		LEFT JOIN personalities p ON p.hash = s.personality_hash
		WHERE s.remote_ip = ?
		GROUP BY s.hostname, s.os, s.personality_hash
		ORDER BY COUNT(*) DESC, s.hostname ASC
		LIMIT 20`, ip) //nolint:errcheck // non-fatal

	sum.TopPasswords, _ = s.queryStatRows(ctx, `
		SELECT secret, '', '', COUNT(*)
		FROM auth_attempts
		WHERE remote_ip = ? AND method IN ('password', 'keyboard-interactive', '') AND secret != ''
		GROUP BY secret ORDER BY COUNT(*) DESC LIMIT 12`, ip) //nolint:errcheck // non-fatal

	sum.TopUsers, _ = s.queryStatRows(ctx, `
		SELECT user, '', '', COUNT(*)
		FROM auth_attempts
		WHERE remote_ip = ? AND user != ''
		GROUP BY user ORDER BY COUNT(*) DESC LIMIT 12`, ip) //nolint:errcheck // non-fatal

	return sum, nil
}

// GetStats returns global comedy counters and leaderboards for /stats.
func (s *Store) GetStats(ctx context.Context) (*StatsSummary, error) {
	st := &StatsSummary{}

	var totalMS int64
	_ = s.db.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(SUM(duration_ms), 0), COALESCE(SUM(command_count), 0), COALESCE(SUM(error_count), 0)
		FROM sessions`).Scan(&st.TotalSessions, &totalMS, &st.TotalCommands, &st.TotalErrors) //nolint:errcheck // zero defaults ok
	st.TotalWastedSec = totalMS / 1000

	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_attempts`).Scan(&st.TotalAuthAttempts) //nolint:errcheck // zero default ok
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM samples`).Scan(&st.TotalSamples)            //nolint:errcheck // zero default ok
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM personalities`).Scan(&st.TotalSpecies)      //nolint:errcheck // zero default ok
	_ = s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM (
			SELECT remote_ip FROM sessions
			UNION
			SELECT remote_ip FROM auth_attempts
		)`).Scan(&st.UniqueIPs) //nolint:errcheck // zero default ok

	st.TopCreds, _ = s.queryStatRows(ctx, `
		SELECT user || ':' || password, user, password, (accepted_count + rejected_count) AS total
		FROM cred_stats
		ORDER BY total DESC LIMIT 20`) //nolint:errcheck // non-fatal
	fillPercents(st.TopCreds, st.TotalAuthAttempts)

	st.TopUsers, _ = s.queryStatRows(ctx, `
		SELECT user, '', '', SUM(accepted_count + rejected_count) AS total
		FROM cred_stats WHERE user != ''
		GROUP BY user ORDER BY total DESC LIMIT 15`) //nolint:errcheck // non-fatal
	fillPercents(st.TopUsers, st.TotalAuthAttempts)

	st.TopPasswords, _ = s.queryStatRows(ctx, `
		SELECT password, '', '', SUM(accepted_count + rejected_count) AS total
		FROM cred_stats WHERE password != ''
		GROUP BY password ORDER BY total DESC LIMIT 15`) //nolint:errcheck // non-fatal
	fillPercents(st.TopPasswords, st.TotalAuthAttempts)

	// Artisanal 1-of-1 passwords: seen exactly once, at least 5 chars long, newest first.
	st.ArtisanalPasswords, _ = s.queryStatRows(ctx, `
		SELECT password, user, '', 1
		FROM cred_stats
		WHERE (accepted_count + rejected_count) = 1 AND length(password) >= 5 AND length(password) <= 48
		ORDER BY last_seen DESC LIMIT 15`) //nolint:errcheck // non-fatal

	st.TopMissingCmds, _ = s.queryStatRows(ctx, `
		SELECT command, os, '', count
		FROM missing_cmd_stats
		ORDER BY count DESC LIMIT 15`) //nolint:errcheck // non-fatal
	fillMaxPercents(st.TopMissingCmds)

	st.VictimLeaderboard, _ = s.queryStatRows(ctx, `
		SELECT hostname, os || ' (' || arch || ')', CAST(COALESCE(SUM(duration_ms)/1000, 0) AS TEXT) || 's wasted', COUNT(*)
		FROM sessions
		GROUP BY hostname, os, arch
		ORDER BY COUNT(*) DESC LIMIT 15`) //nolint:errcheck // non-fatal
	fillMaxPercents(st.VictimLeaderboard)

	st.TopClients, _ = s.queryStatRows(ctx, `
		SELECT client_version, '', '', COUNT(*)
		FROM sessions WHERE client_version != ''
		GROUP BY client_version ORDER BY COUNT(*) DESC LIMIT 12`) //nolint:errcheck // non-fatal
	fillMaxPercents(st.TopClients)

	st.TopIPs, _ = s.queryStatRows(ctx, `
		SELECT remote_ip, '', '', COUNT(*)
		FROM auth_attempts WHERE remote_ip != ''
		GROUP BY remote_ip ORDER BY COUNT(*) DESC LIMIT 15`) //nolint:errcheck // non-fatal
	fillMaxPercents(st.TopIPs)

	st.TopBadges, _ = s.queryStatRows(ctx, `
		SELECT badge, '', '', COUNT(*)
		FROM session_badges
		GROUP BY badge ORDER BY COUNT(*) DESC LIMIT 15`) //nolint:errcheck // non-fatal
	fillMaxPercents(st.TopBadges)

	return st, nil
}

// GetAwards computes the Hall of Shame superlatives.
func (s *Store) GetAwards(ctx context.Context) ([]Award, error) {
	var awards []Award

	type sessionAwardSpec struct {
		title    string
		subtitle string
		query    string
		metricFn func(val int64) string
	}
	specs := []sessionAwardSpec{
		{
			title:    "Longest Wild Goose Chase",
			subtitle: "Most time wasted exploring a fake machine",
			query:    `SELECT s.id, COALESCE(p.name, s.personality_hash), s.remote_ip || ' on ' || s.hostname, s.duration_ms FROM sessions s LEFT JOIN personalities p ON p.hash = s.personality_hash WHERE s.duration_ms > 0 ORDER BY s.duration_ms DESC LIMIT 1`,
			metricFn: func(ms int64) string { return (time.Duration(ms) * time.Millisecond).Round(time.Second).String() },
		},
		{
			title:    "Most `command not found`s in One Sitting",
			subtitle: "Refused to read stderr and kept swinging",
			query:    `SELECT s.id, COALESCE(p.name, s.personality_hash), s.remote_ip || ' on ' || s.hostname, s.error_count FROM sessions s LEFT JOIN personalities p ON p.hash = s.personality_hash WHERE s.error_count > 0 ORDER BY s.error_count DESC, s.start_time DESC LIMIT 1`,
			metricFn: func(n int64) string { return fmt.Sprintf("%d failed cmds", n) },
		},
		{
			title:    "Best Bot-vs-LLM Fever Dream",
			subtitle: "Argued with our hallucination engine and lost",
			query:    `SELECT s.id, COALESCE(p.name, s.personality_hash), s.remote_ip || ' on ' || s.hostname, s.llm_calls FROM sessions s LEFT JOIN personalities p ON p.hash = s.personality_hash WHERE s.llm_calls > 0 ORDER BY s.llm_calls DESC, s.start_time DESC LIMIT 1`,
			metricFn: func(n int64) string { return fmt.Sprintf("%d LLM hallucinations", n) },
		},
		{
			title:    "Peak Comedy Achievement",
			subtitle: "Highest overall embarrassment score",
			query:    `SELECT s.id, COALESCE(p.name, s.personality_hash), s.remote_ip || ' on ' || s.hostname, s.comedy_score FROM sessions s LEFT JOIN personalities p ON p.hash = s.personality_hash WHERE s.command_count > 0 ORDER BY s.comedy_score DESC, s.start_time DESC LIMIT 1`,
			metricFn: func(n int64) string { return fmt.Sprintf("score %d", n) },
		},
	}

	for _, sp := range specs {
		var sid, pname, winner string
		var metric int64
		err := s.db.QueryRowContext(ctx, sp.query).Scan(&sid, &pname, &winner, &metric)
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

	// Most Stubborn Brute-Forcer (IP with most rejected attempts).
	var stubIP string
	var stubCount int64
	if err := s.db.QueryRowContext(ctx, `
		SELECT remote_ip, COUNT(*) FROM auth_attempts
		WHERE accepted = 0 AND remote_ip != ''
		GROUP BY remote_ip ORDER BY COUNT(*) DESC LIMIT 1`).Scan(&stubIP, &stubCount); err == nil && stubCount > 0 {
		awards = append(awards, Award{
			Title:    "Most Stubborn Brute-Forcer",
			Subtitle: "Wouldn't take no for an answer",
			Winner:   stubIP,
			Metric:   fmt.Sprintf("%d rejected logins", stubCount),
			Link:     "/ip/" + stubIP,
		})
	}

	// Most Prolific Bot Species.
	var pHash, pName string
	var pSight int64
	if err := s.db.QueryRowContext(ctx, `
		SELECT hash, name, sightings FROM personalities
		WHERE total_commands > 0
		ORDER BY sightings DESC LIMIT 1`).Scan(&pHash, &pName, &pSight); err == nil && pSight > 0 {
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

// ListSamples returns captured samples ordered newest first with referencing
// sessions and parsed Atomdrift Beamline verdicts.
func (s *Store) ListSamples(ctx context.Context, limit int) ([]SampleView, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT sm.sha256, sm.size, sm.first_seen, sm.verdict, COUNT(r.id)
		FROM samples sm
		LEFT JOIN sample_refs r ON r.sha256 = sm.sha256
		GROUP BY sm.sha256
		ORDER BY sm.first_seen DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list samples: %w", err)
	}
	var out []SampleView
	for rows.Next() {
		var sv SampleView
		var firstSec int64
		if err := rows.Scan(&sv.SHA256, &sv.Size, &firstSec, &sv.Verdict, &sv.RefCount); err != nil {
			_ = rows.Close() //nolint:errcheck // best-effort close
			return nil, err
		}
		sv.FirstSeen = time.Unix(firstSec, 0).UTC()
		if v := atomdrift.ParseVerdict(sv.Verdict); v != nil {
			sv.Outcome = v.Outcome()
			sv.Reason = v.ReasonText()
		}
		out = append(out, sv)
	}
	_ = rows.Close() //nolint:errcheck // release conn before loading refs
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Refs, _ = s.queryStatRows(ctx, `
			SELECT r.op || ' ' || r.path, r.session_id, r.command, 1
			FROM sample_refs r WHERE r.sha256 = ? ORDER BY r.id DESC LIMIT 6`, out[i].SHA256) //nolint:errcheck // non-fatal
	}
	return out, nil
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
