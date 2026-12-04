package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/badges"
	"github.com/tstromberg/confuSSHion/pkg/master/fingerprint"
)

// IngestSession stores a completed honeypot session, updates its canonical
// personality, detects cross-OS alter-egos, computes Shame Badges, and updates
// FTS5 and pre-aggregated stats. Re-ingesting an existing (sensor, sid) is a
// safe no-op that returns its existing ID.
func (s *Store) IngestSession(ctx context.Context, bundle *ingest.SessionBundle) (sessionID, personalityHash string, isNewSpecies bool, err error) {
	if bundle == nil || strings.TrimSpace(bundle.SID) == "" {
		return "", "", false, errors.New("session bundle missing sid")
	}

	sessionID = MakeSessionID(bundle.Sensor, bundle.SID)
	fp := fingerprint.Compute(bundle)
	assess := badges.Evaluate(bundle, fp.CommandCount)
	now := time.Now().UTC()

	startTS := bundle.StartTime.UTC()
	if startTS.IsZero() {
		startTS = now
	}
	endTS := bundle.EndTime.UTC()
	if endTS.IsZero() {
		endTS = startTS
	}
	durMS := max(endTS.Sub(startTS).Milliseconds(), 0)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", false, fmt.Errorf("begin ingest session tx: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback() //nolint:errcheck // best-effort rollback on error
		}
	}()

	var existingHash string
	checkErr := tx.QueryRowContext(ctx, `SELECT personality_hash FROM sessions WHERE id = ?`, sessionID).Scan(&existingHash)
	if checkErr == nil {
		if commitErr := tx.Commit(); commitErr != nil {
			return "", "", false, fmt.Errorf("commit duplicate check: %w", commitErr)
		}
		return sessionID, existingHash, false, nil
	}
	if !errors.Is(checkErr, sql.ErrNoRows) {
		return "", "", false, fmt.Errorf("check existing session %s: %w", sessionID, checkErr)
	}

	isNewSpecies, err = upsertPersonalityTx(ctx, tx, &fp, &assess, sessionID, startTS, durMS)
	if err != nil {
		return "", "", false, err
	}

	isNewInt := 0
	if isNewSpecies {
		isNewInt = 1
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO sessions (
			id, sensor, sid, connection_id, env, hostname, os, arch, user, auth_user,
			auth_method, password, public_key, client_version, remote_addr, remote_ip,
			local_addr, login_command, start_time, end_time, duration_ms, llm_calls,
			rx_bytes, tx_bytes, command_count, error_count, comedy_score,
			personality_hash, exact_hash, opening_hash, is_new_species, ingested_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sessionID, bundle.Sensor, bundle.SID, bundle.ConnectionID, bundle.Env, bundle.Hostname,
		bundle.OS, bundle.Arch, bundle.User, bundle.AuthUser, bundle.AuthMethod, bundle.Password,
		bundle.PublicKey, bundle.ClientVersion, bundle.RemoteAddr, bundle.RemoteIP,
		bundle.LocalAddr, bundle.LoginCommand, startTS.Unix(), endTS.Unix(), durMS,
		bundle.LLMCalls, bundle.RXBytes, bundle.TXBytes, fp.CommandCount, assess.ErrorCount,
		assess.ComedyScore, fp.PersonalityHash, fp.ExactHash, fp.OpeningHash, isNewInt, now.Unix(),
	)
	if err != nil {
		return "", "", false, fmt.Errorf("insert session %s: %w", sessionID, err)
	}

	if err = insertSessionChildrenTx(ctx, tx, sessionID, bundle, &fp, &assess, now); err != nil {
		return "", "", false, err
	}

	extraBadges, err := detectAlterEgosAndTouristsTx(ctx, tx, sessionID, bundle, &fp, now)
	if err != nil {
		return "", "", false, err
	}
	allBadges := append(append([]string(nil), assess.Badges...), extraBadges...)
	slices.Sort(allBadges)
	allBadges = slices.Compact(allBadges)
	for _, badge := range allBadges {
		if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO session_badges (session_id, badge) VALUES (?, ?)`, sessionID, badge); err != nil {
			return "", "", false, fmt.Errorf("insert badge %s: %w", badge, err)
		}
	}

	if err = maybeTriggerEvolutionTx(ctx, tx, fp.PersonalityHash); err != nil {
		return "", "", false, err
	}

	if err = tx.Commit(); err != nil {
		return "", "", false, fmt.Errorf("commit ingest session %s: %w", sessionID, err)
	}
	return sessionID, fp.PersonalityHash, isNewSpecies, nil
}

// IngestAuthBatch stores a batch of raw auth attempts idempotently and updates
// pre-aggregated credential stats.
func (s *Store) IngestAuthBatch(ctx context.Context, batch *ingest.AuthBatch) (int, error) {
	if batch == nil || len(batch.Attempts) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin auth batch tx: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback() //nolint:errcheck // best-effort rollback on error
		}
	}()

	inserted := 0
	for i := range batch.Attempts {
		att := batch.Attempts[i]
		added, insErr := insertAuthAttemptTx(ctx, tx, batch.Sensor, "", batch.Hostname, batch.OS, &att)
		if insErr != nil {
			err = insErr
			return 0, err
		}
		if added {
			inserted++
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit auth batch: %w", err)
	}
	return inserted, nil
}

// UpdateVerdict retroactively stores an Atomdrift Beamline verdict for sha256Hex.
func (s *Store) UpdateVerdict(ctx context.Context, sha256Hex, verdict string) error {
	sha256Hex = strings.ToLower(strings.TrimSpace(sha256Hex))
	if sha256Hex == "" || verdict == "" {
		return nil
	}
	now := time.Now().UTC().Unix()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO samples (sha256, size, first_seen, verdict) VALUES (?, 0, ?, ?)
		ON CONFLICT(sha256) DO UPDATE SET verdict = excluded.verdict`,
		sha256Hex, now, verdict,
	)
	if err != nil {
		return fmt.Errorf("update verdict %s: %w", sha256Hex, err)
	}
	return nil
}

func upsertPersonalityTx(ctx context.Context, tx *sql.Tx, fp *fingerprint.Result, assess *badges.Assessment, sessionID string, ts time.Time, durMS int64) (bool, error) {
	var existing string
	err := tx.QueryRowContext(ctx, `SELECT hash FROM personalities WHERE hash = ?`, fp.PersonalityHash).Scan(&existing)
	if errors.Is(err, sql.ErrNoRows) {
		name := assess.FallbackName
		latin := assess.FallbackLatin
		archetype := assess.FallbackArchetype
		roast := assess.FallbackRoast
		dignity := assess.FallbackDignity
		status := "pending"
		if !fp.NeedsLLMRoast {
			name = fp.StaticName
			latin = fp.StaticLatin
			archetype = fp.StaticArchetype
			roast = fp.StaticRoast
			dignity = fp.StaticDignity
			status = "static"
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO personalities (
				hash, canonical_text, name, latin_name, archetype, roast, dignity_score,
				signature_move, llm_status, llm_os_count, first_seen, last_seen,
				sightings, total_commands, total_errors, total_duration_ms,
				best_session_id, best_score
			) VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, 0, ?, ?, 1, ?, ?, ?, ?, ?)`,
			fp.PersonalityHash, fp.CanonicalText, name, latin, archetype, roast, dignity,
			status, ts.Unix(), ts.Unix(), fp.CommandCount, assess.ErrorCount, durMS,
			sessionID, assess.ComedyScore,
		)
		if err != nil {
			return false, fmt.Errorf("insert personality %s: %w", fp.PersonalityHash, err)
		}
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("lookup personality %s: %w", fp.PersonalityHash, err)
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE personalities SET
			last_seen = MAX(last_seen, ?),
			sightings = sightings + 1,
			total_commands = total_commands + ?,
			total_errors = total_errors + ?,
			total_duration_ms = total_duration_ms + ?,
			best_session_id = CASE WHEN ? > best_score THEN ? ELSE best_session_id END,
			best_score = CASE WHEN ? > best_score THEN ? ELSE best_score END
		WHERE hash = ?`,
		ts.Unix(), fp.CommandCount, assess.ErrorCount, durMS,
		assess.ComedyScore, sessionID, assess.ComedyScore, assess.ComedyScore,
		fp.PersonalityHash,
	)
	if err != nil {
		return false, fmt.Errorf("update personality %s: %w", fp.PersonalityHash, err)
	}
	return false, nil
}

func insertSessionChildrenTx(ctx context.Context, tx *sql.Tx, sessionID string, bundle *ingest.SessionBundle, fp *fingerprint.Result, assess *badges.Assessment, now time.Time) error {
	for i := range bundle.Events {
		ev := bundle.Events[i]
		ts := ev.TS.UTC()
		if ts.IsZero() {
			ts = now
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO events (session_id, ts, kind, input, output, exit_code)
			VALUES (?, ?, ?, ?, ?, ?)`,
			sessionID, ts.Unix(), ev.Kind, ev.Input, ev.Output, ev.ExitCode,
		); err != nil {
			return fmt.Errorf("insert event: %w", err)
		}
		if ev.Input != "" || ev.Output != "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO events_fts (session_id, input, output) VALUES (?, ?, ?)`, sessionID, ev.Input, ev.Output); err != nil {
				return fmt.Errorf("insert events_fts: %w", err)
			}
		}
	}

	for i := range bundle.AuthAttempts {
		att := bundle.AuthAttempts[i]
		if _, err := insertAuthAttemptTx(ctx, tx, bundle.Sensor, sessionID, bundle.Hostname, bundle.OS, &att); err != nil {
			return err
		}
	}
	// If the session carried credentials without a matching auth_attempts entry, ensure cred_stats counts it.
	if len(bundle.AuthAttempts) == 0 && (bundle.User != "" || bundle.Password != "") {
		fallbackAtt := &ingest.AuthAttempt{
			TS:            bundle.StartTime,
			SID:           bundle.SID,
			RemoteIP:      bundle.RemoteIP,
			User:          bundle.User,
			Method:        bundle.AuthMethod,
			Secret:        bundle.Password,
			ClientVersion: bundle.ClientVersion,
			Accepted:      true,
		}
		if _, err := insertAuthAttemptTx(ctx, tx, bundle.Sensor, sessionID, bundle.Hostname, bundle.OS, fallbackAtt); err != nil {
			return err
		}
	}

	for i := range bundle.SSHRequests {
		req := bundle.SSHRequests[i]
		want := 0
		if req.WantReply {
			want = 1
		}
		ts := req.TS.UTC()
		if ts.IsZero() {
			ts = now
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO ssh_requests (session_id, ts, type, value, payload, want_reply)
			VALUES (?, ?, ?, ?, ?, ?)`,
			sessionID, ts.Unix(), req.Type, req.Value, req.Payload, want,
		); err != nil {
			return fmt.Errorf("insert ssh request: %w", err)
		}
	}

	for i := range bundle.Samples {
		sm := bundle.Samples[i]
		sha := strings.ToLower(strings.TrimSpace(sm.SHA256))
		if sha == "" {
			continue
		}
		ts := sm.TS.UTC()
		if ts.IsZero() {
			ts = now
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO samples (sha256, size, first_seen, verdict) VALUES (?, ?, ?, ?)
			ON CONFLICT(sha256) DO UPDATE SET
				size = CASE WHEN excluded.size > samples.size THEN excluded.size ELSE samples.size END,
				verdict = CASE WHEN excluded.verdict != '' THEN excluded.verdict ELSE samples.verdict END`,
			sha, sm.Size, ts.Unix(), sm.Verdict,
		); err != nil {
			return fmt.Errorf("upsert sample %s: %w", sha, err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO sample_refs (sha256, session_id, ts, op, path, command)
			VALUES (?, ?, ?, ?, ?, ?)`,
			sha, sessionID, ts.Unix(), sm.Op, sm.Path, sm.Command,
		); err != nil {
			return fmt.Errorf("insert sample ref %s: %w", sha, err)
		}
	}

	for _, host := range fp.C2Hosts {
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO session_c2 (session_id, host, personality_hash) VALUES (?, ?, ?)`,
			sessionID, host, fp.PersonalityHash,
		); err != nil {
			return fmt.Errorf("insert c2 host %s: %w", host, err)
		}
	}

	osLabel := bundle.OS
	if osLabel == "" {
		osLabel = bundle.Env
	}
	for _, cmd := range assess.MissingCommands {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO missing_cmd_stats (os, command, count) VALUES (?, ?, 1)
			ON CONFLICT(os, command) DO UPDATE SET count = count + 1`,
			osLabel, cmd,
		); err != nil {
			return fmt.Errorf("upsert missing cmd %s: %w", cmd, err)
		}
	}
	return nil
}

func insertAuthAttemptTx(ctx context.Context, tx *sql.Tx, sensor, sessionID, hostname, osName string, att *ingest.AuthAttempt) (bool, error) {
	ts := att.TS.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	acc := 0
	if att.Accepted {
		acc = 1
	}
	res, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO auth_attempts (
			sensor, local_id, ts, session_id, sid, hostname, os,
			remote_ip, user, method, secret, client_version, accepted
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sensor, att.LocalID, ts.Unix(), sessionID, att.SID, hostname, osName,
		att.RemoteIP, att.User, att.Method, att.Secret, att.ClientVersion, acc,
	)
	if err != nil {
		return false, fmt.Errorf("insert auth attempt: %w", err)
	}
	rows, _ := res.RowsAffected() //nolint:errcheck // sqlite always supports RowsAffected
	if rows == 0 {
		// If this attempt arrived earlier via batch, link it to session_id now if present.
		if sessionID != "" && att.LocalID > 0 {
			_, _ = tx.ExecContext(ctx, `UPDATE auth_attempts SET session_id = ? WHERE sensor = ? AND local_id = ? AND session_id = ''`, sessionID, sensor, att.LocalID) //nolint:errcheck // best-effort backfill
		}
		return false, nil
	}

	if att.Method == "password" || att.Method == "keyboard-interactive" || att.Method == "" {
		accInc, rejInc := 0, 1
		if att.Accepted {
			accInc, rejInc = 1, 0
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO cred_stats (user, password, accepted_count, rejected_count, last_seen)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(user, password) DO UPDATE SET
				accepted_count = accepted_count + excluded.accepted_count,
				rejected_count = rejected_count + excluded.rejected_count,
				last_seen = MAX(last_seen, excluded.last_seen)`,
			att.User, att.Secret, accInc, rejInc, ts.Unix(),
		)
		if err != nil {
			return true, fmt.Errorf("upsert cred_stats: %w", err)
		}
	}
	return true, nil
}

// detectAlterEgosAndTouristsTx finds cross-OS alter-ego links for the incoming
// session and returns any cross-session badges (CHAMELEON, OS-SNOB, WORLD-TOURIST).
func detectAlterEgosAndTouristsTx(ctx context.Context, tx *sql.Tx, sessionID string, bundle *ingest.SessionBundle, fp *fingerprint.Result, now time.Time) ([]string, error) {
	var extra []string

	// 1. Check WORLD-TOURIST: IP visited 3+ distinct OS environments.
	var distinctOS int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(DISTINCT env) FROM sessions WHERE remote_ip = ?`, bundle.RemoteIP).Scan(&distinctOS); err != nil {
		return nil, fmt.Errorf("count ip oses: %w", err)
	}
	if distinctOS >= 3 {
		extra = append(extra, "WORLD-TOURIST")
	}

	// 2. Check cross-OS sessions from the same (remote_ip, client_version) within 24h.
	windowStart := now.Add(-24 * time.Hour).Unix()
	rows, err := tx.QueryContext(ctx, `
		SELECT personality_hash, env, os, opening_hash, command_count
		FROM sessions
		WHERE remote_ip = ? AND client_version = ? AND env != ? AND personality_hash != ?
		  AND start_time >= ? AND id != ?
		LIMIT 20`,
		bundle.RemoteIP, bundle.ClientVersion, bundle.Env, fp.PersonalityHash, windowStart, sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("find cross-os siblings: %w", err)
	}
	type sibling struct {
		hash    string
		env     string
		osName  string
		opening string
		cmds    int
	}
	var siblings []sibling
	for rows.Next() {
		var sib sibling
		if scanErr := rows.Scan(&sib.hash, &sib.env, &sib.osName, &sib.opening, &sib.cmds); scanErr != nil {
			_ = rows.Close() //nolint:errcheck // best-effort close
			return nil, fmt.Errorf("scan sibling: %w", scanErr)
		}
		siblings = append(siblings, sib)
	}
	_ = rows.Close() //nolint:errcheck // release conn before writes
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate siblings: %w", err)
	}

	chameleon := false
	osSnob := false
	curLinux := isLinuxEnv(bundle.Env, bundle.OS)
	for _, sib := range siblings {
		reason := "same_ip_client_cross_os"
		evidence := fmt.Sprintf("%s (%s) on %s vs %s", bundle.RemoteIP, bundle.ClientVersion, bundle.Env, sib.env)
		if fp.OpeningHash != "" && fp.OpeningHash == sib.opening {
			reason = "same_opening_cross_os"
		}
		if err := linkPersonalitiesTx(ctx, tx, fp.PersonalityHash, sib.hash, reason, evidence, now); err != nil {
			return nil, err
		}
		chameleon = true
		sibLinux := isLinuxEnv(sib.env, sib.osName)
		if (curLinux && fp.CommandCount >= 3 && !sibLinux && sib.cmds <= 1) ||
			(!curLinux && fp.CommandCount <= 1 && sibLinux && sib.cmds >= 3) {
			osSnob = true
		}
	}

	// 3. Link via shared C2 host across different personalities.
	for _, host := range fp.C2Hosts {
		c2Rows, c2Err := tx.QueryContext(ctx, `
			SELECT DISTINCT personality_hash FROM session_c2
			WHERE host = ? AND personality_hash != ? LIMIT 10`,
			host, fp.PersonalityHash,
		)
		if c2Err != nil {
			return nil, fmt.Errorf("find c2 siblings: %w", c2Err)
		}
		var peers []string
		for c2Rows.Next() {
			var peer string
			if scanErr := c2Rows.Scan(&peer); scanErr == nil {
				peers = append(peers, peer)
			}
		}
		_ = c2Rows.Close() //nolint:errcheck // release conn before writes
		for _, peer := range peers {
			if err := linkPersonalitiesTx(ctx, tx, fp.PersonalityHash, peer, "shared_c2", host, now); err != nil {
				return nil, err
			}
		}
	}

	// 4. Link via shared dropped sample SHA-256 across different personalities.
	for i := range bundle.Samples {
		sha := strings.ToLower(strings.TrimSpace(bundle.Samples[i].SHA256))
		if sha == "" {
			continue
		}
		sRows, sErr := tx.QueryContext(ctx, `
			SELECT DISTINCT s.personality_hash
			FROM sample_refs r
			JOIN sessions s ON s.id = r.session_id
			WHERE r.sha256 = ? AND s.personality_hash != ? LIMIT 10`,
			sha, fp.PersonalityHash,
		)
		if sErr != nil {
			return nil, fmt.Errorf("find sample siblings: %w", sErr)
		}
		var peers []string
		for sRows.Next() {
			var peer string
			if scanErr := sRows.Scan(&peer); scanErr == nil {
				peers = append(peers, peer)
			}
		}
		_ = sRows.Close() //nolint:errcheck // release conn before writes
		for _, peer := range peers {
			if err := linkPersonalitiesTx(ctx, tx, fp.PersonalityHash, peer, "shared_sample", sha[:min(12, len(sha))], now); err != nil {
				return nil, err
			}
		}
	}

	if chameleon {
		extra = append(extra, "CHAMELEON")
	}
	if osSnob {
		extra = append(extra, "OS-SNOB")
	}
	return extra, nil
}

func linkPersonalitiesTx(ctx context.Context, tx *sql.Tx, hash1, hash2, reason, evidence string, now time.Time) error {
	if hash1 == "" || hash2 == "" || hash1 == hash2 {
		return nil
	}
	if hash1 > hash2 {
		hash1, hash2 = hash2, hash1
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO personality_links (hash_a, hash_b, reason, evidence, first_seen, last_seen, count)
		VALUES (?, ?, ?, ?, ?, ?, 1)
		ON CONFLICT(hash_a, hash_b, reason) DO UPDATE SET
			last_seen = MAX(last_seen, excluded.last_seen),
			evidence = excluded.evidence,
			count = count + 1`,
		hash1, hash2, reason, evidence, now.Unix(), now.Unix(),
	)
	if err != nil {
		return fmt.Errorf("link personalities %s<->%s: %w", hash1, hash2, err)
	}
	return nil
}

func maybeTriggerEvolutionTx(ctx context.Context, tx *sql.Tx, hash string) error {
	var status string
	var llmOSCount int
	if err := tx.QueryRowContext(ctx, `SELECT llm_status, llm_os_count FROM personalities WHERE hash = ?`, hash).Scan(&status, &llmOSCount); err != nil {
		return nil //nolint:nilerr // non-fatal lookup
	}
	if status != "done" || llmOSCount >= 3 {
		return nil
	}
	var distinctOS int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(DISTINCT env) FROM sessions WHERE personality_hash = ?`, hash).Scan(&distinctOS); err != nil {
		return nil //nolint:nilerr // non-fatal count
	}
	if distinctOS >= 3 {
		_, err := tx.ExecContext(ctx, `UPDATE personalities SET llm_status = 'pending' WHERE hash = ?`, hash)
		return err
	}
	return nil
}

func isLinuxEnv(env, osName string) bool {
	combined := strings.ToLower(env + " " + osName)
	return strings.Contains(combined, "linux") || strings.Contains(combined, "debian") ||
		strings.Contains(combined, "ubuntu") || strings.Contains(combined, "rhel") ||
		strings.Contains(combined, "fedora") || strings.Contains(combined, "gentoo") ||
		strings.Contains(combined, "wolfi")
}
