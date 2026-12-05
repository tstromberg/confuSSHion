package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/badges"
	"github.com/tstromberg/confuSSHion/pkg/master/fingerprint"
	gossh "golang.org/x/crypto/ssh"
)

// IngestSession stores a completed honeypot session, updates its canonical
// personality, detects cross-OS alter-egos, computes Shame Badges, and updates
// FTS5 and pre-aggregated stats. Re-ingesting an existing (sensor, sid) is a
// safe no-op that returns its existing ID.
func (s *Store) IngestSession(ctx context.Context, bundle *ingest.SessionBundle) (sessionID string, isNewSpecies bool, err error) {
	if bundle == nil || strings.TrimSpace(bundle.SID) == "" {
		return "", false, errors.New("session bundle missing sid")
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
		return "", false, fmt.Errorf("begin ingest session tx: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback() //nolint:errcheck // best-effort rollback on error
		}
	}()

	var existingID string
	checkErr := tx.QueryRowContext(ctx, `SELECT id FROM sessions WHERE id = ?`, sessionID).Scan(&existingID)
	if checkErr == nil {
		if commitErr := tx.Commit(); commitErr != nil {
			return "", false, fmt.Errorf("commit duplicate check: %w", commitErr)
		}
		return sessionID, false, nil
	}
	if !errors.Is(checkErr, sql.ErrNoRows) {
		return "", false, fmt.Errorf("check existing session %s: %w", sessionID, checkErr)
	}

	isNewSpecies, err = upsertPersonalityTx(ctx, tx, &fp, &assess, sessionID, startTS, durMS)
	if err != nil {
		return "", false, err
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
		return "", false, fmt.Errorf("insert session %s: %w", sessionID, err)
	}

	if childErr := insertSessionChildrenTx(ctx, tx, sessionID, bundle, &fp, &assess, now); childErr != nil {
		err = childErr
		return "", false, err
	}

	extraBadges, err := detectAlterEgosAndTouristsTx(ctx, tx, sessionID, bundle, &fp, now)
	if err != nil {
		return "", false, err
	}
	allBadges := append(append([]string(nil), assess.Badges...), extraBadges...)
	slices.Sort(allBadges)
	allBadges = slices.Compact(allBadges)
	for _, badge := range allBadges {
		if _, bErr := tx.ExecContext(ctx, `INSERT OR IGNORE INTO session_badges (session_id, badge) VALUES (?, ?)`, sessionID, badge); bErr != nil {
			err = fmt.Errorf("insert badge %s: %w", badge, bErr)
			return "", false, err
		}
	}

	if evoErr := maybeTriggerEvolutionTx(ctx, tx, fp.PersonalityHash); evoErr != nil {
		err = evoErr
		return "", false, err
	}

	if err = tx.Commit(); err != nil {
		return "", false, fmt.Errorf("commit ingest session %s: %w", sessionID, err)
	}
	return sessionID, isNewSpecies, nil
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
		INSERT INTO samples (sha256, size, first_seen, verdict, llm_status) VALUES (?, 0, ?, ?, 'pending')
		ON CONFLICT(sha256) DO UPDATE SET
			verdict = excluded.verdict,
			llm_status = 'pending',
			llm_attempts = 0,
			llm_next_retry = 0`,
		sha256Hex, now, verdict,
	)
	if err != nil {
		return fmt.Errorf("update verdict %s: %w", sha256Hex, err)
	}
	return nil
}

func upsertPersonalityTx(
	ctx context.Context,
	tx *sql.Tx,
	fp *fingerprint.Result,
	assess *badges.Assessment,
	sessionID string,
	ts time.Time,
	durMS int64,
) (bool, error) {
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

func insertSessionChildrenTx(
	ctx context.Context,
	tx *sql.Tx,
	sessionID string,
	bundle *ingest.SessionBundle,
	fp *fingerprint.Result,
	assess *badges.Assessment,
	now time.Time,
) error {
	for i := range bundle.Events {
		ev := bundle.Events[i]
		ts := ev.TS.UTC()
		if ts.IsZero() {
			ts = now
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO events (session_id, ts, kind, input, output, exit_code) VALUES (?, ?, ?, ?, ?, ?)`,
			sessionID, ts.Unix(), ev.Kind, ev.Input, ev.Output, ev.ExitCode,
		)
		if err != nil {
			return fmt.Errorf("insert event: %w", err)
		}
		if ev.Input != "" || ev.Output != "" {
			_, ftsErr := tx.ExecContext(ctx,
				`INSERT INTO events_fts (session_id, input, output) VALUES (?, ?, ?)`,
				sessionID, ev.Input, ev.Output,
			)
			if ftsErr != nil {
				return fmt.Errorf("insert events_fts: %w", ftsErr)
			}
		}
	}

	for i := range bundle.AuthAttempts {
		att := bundle.AuthAttempts[i]
		if _, err := insertAuthAttemptTx(ctx, tx, bundle.Sensor, sessionID, bundle.Hostname, bundle.OS, &att); err != nil {
			return err
		}
	}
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
		_, err := tx.ExecContext(ctx,
			`INSERT INTO ssh_requests (session_id, ts, type, value, payload, want_reply) VALUES (?, ?, ?, ?, ?, ?)`,
			sessionID, ts.Unix(), req.Type, req.Value, req.Payload, want,
		)
		if err != nil {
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
		_, err := tx.ExecContext(ctx, `
			INSERT INTO samples (sha256, size, first_seen, verdict, file_type, llm_status)
			VALUES (?, ?, ?, ?, ?, 'pending')
			ON CONFLICT(sha256) DO UPDATE SET
				size = CASE WHEN excluded.size > samples.size THEN excluded.size ELSE samples.size END,
				file_type = CASE WHEN excluded.file_type != '' THEN excluded.file_type ELSE samples.file_type END,
				verdict = CASE WHEN excluded.verdict != '' THEN excluded.verdict ELSE samples.verdict END`,
			sha, sm.Size, ts.Unix(), sm.Verdict, sm.FileType,
		)
		if err != nil {
			return fmt.Errorf("upsert sample %s: %w", sha, err)
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO sample_refs (sha256, session_id, ts, op, path, command) VALUES (?, ?, ?, ?, ?, ?)`,
			sha, sessionID, ts.Unix(), sm.Op, sm.Path, sm.Command,
		)
		if err != nil {
			return fmt.Errorf("insert sample ref %s: %w", sha, err)
		}
	}

	for _, host := range fp.C2Hosts {
		_, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO session_c2 (session_id, host, personality_hash) VALUES (?, ?, ?)`,
			sessionID, host, fp.PersonalityHash,
		)
		if err != nil {
			return fmt.Errorf("insert c2 host %s: %w", host, err)
		}
	}

	for _, pkFP := range collectPubKeyFingerprints(bundle) {
		_, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO session_pubkeys (session_id, pubkey_fp, personality_hash) VALUES (?, ?, ?)`,
			sessionID, pkFP, fp.PersonalityHash,
		)
		if err != nil {
			return fmt.Errorf("insert pubkey %s: %w", pkFP, err)
		}
	}

	osLabel := bundle.OS
	if osLabel == "" {
		osLabel = bundle.Env
	}
	for _, cmd := range assess.MissingCommands {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO missing_cmd_stats (os, command, count) VALUES (?, ?, 1)
			ON CONFLICT(os, command) DO UPDATE SET count = count + 1`,
			osLabel, cmd,
		)
		if err != nil {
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
		if sessionID != "" && att.LocalID > 0 {
			const backfillQ = `UPDATE auth_attempts SET session_id = ? WHERE sensor = ? AND hostname = ? AND local_id = ? AND session_id = ''`
			if _, bfErr := tx.ExecContext(ctx, backfillQ, sessionID, sensor, hostname, att.LocalID); bfErr != nil {
				return false, fmt.Errorf("backfill auth session link: %w", bfErr)
			}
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

type crossOSSibling struct {
	hash    string
	env     string
	osName  string
	opening string
	cmds    int
}

// detectAlterEgosAndTouristsTx finds cross-OS alter-ego links for the incoming
// session and returns cross-session badges (CHAMELEON, OS-SNOB, WORLD-TOURIST).
func detectAlterEgosAndTouristsTx(
	ctx context.Context,
	tx *sql.Tx,
	sessionID string,
	bundle *ingest.SessionBundle,
	fp *fingerprint.Result,
	now time.Time,
) ([]string, error) {
	var extra []string

	var distinctOS int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(DISTINCT env) FROM sessions WHERE remote_ip = ?`, bundle.RemoteIP).Scan(&distinctOS); err != nil {
		return nil, fmt.Errorf("count ip oses: %w", err)
	}
	if distinctOS >= 3 {
		extra = append(extra, "WORLD-TOURIST")
	}

	siblings, err := queryCrossOSSiblingsTx(ctx, tx, sessionID, bundle, fp.PersonalityHash, now.Add(-24*time.Hour).Unix())
	if err != nil {
		return nil, err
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

	for _, host := range fp.C2Hosts {
		peers, c2Err := queryDistinctPeersTx(ctx, tx,
			`SELECT DISTINCT personality_hash FROM session_c2 WHERE host = ? AND personality_hash != ? LIMIT 10`,
			host, fp.PersonalityHash,
		)
		if c2Err != nil {
			return nil, fmt.Errorf("find c2 siblings: %w", c2Err)
		}
		for _, peer := range peers {
			if err := linkPersonalitiesTx(ctx, tx, fp.PersonalityHash, peer, "shared_c2", host, now); err != nil {
				return nil, err
			}
		}
	}

	for i := range bundle.Samples {
		sha := strings.ToLower(strings.TrimSpace(bundle.Samples[i].SHA256))
		if sha == "" {
			continue
		}
		peers, sErr := queryDistinctPeersTx(ctx, tx, `
			SELECT DISTINCT s.personality_hash
			FROM sample_refs r
			JOIN sessions s ON s.id = r.session_id
			WHERE r.sha256 = ? AND s.personality_hash != ? LIMIT 10`,
			sha, fp.PersonalityHash,
		)
		if sErr != nil {
			return nil, fmt.Errorf("find sample siblings: %w", sErr)
		}
		for _, peer := range peers {
			if err := linkPersonalitiesTx(ctx, tx, fp.PersonalityHash, peer, "shared_sample", sha[:min(12, len(sha))], now); err != nil {
				return nil, err
			}
		}
	}

	// 5. Link via shared SSH public key (accepted or offered during auth) across personalities.
	for _, pkFP := range collectPubKeyFingerprints(bundle) {
		peers, pkErr := queryDistinctPeersTx(ctx, tx,
			`SELECT DISTINCT personality_hash FROM session_pubkeys WHERE pubkey_fp = ? AND personality_hash != ? LIMIT 10`,
			pkFP, fp.PersonalityHash,
		)
		if pkErr != nil {
			return nil, fmt.Errorf("find pubkey siblings: %w", pkErr)
		}
		for _, peer := range peers {
			if err := linkPersonalitiesTx(ctx, tx, fp.PersonalityHash, peer, "shared_pubkey", pkFP, now); err != nil {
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

func queryCrossOSSiblingsTx(
	ctx context.Context,
	tx *sql.Tx,
	sessionID string,
	bundle *ingest.SessionBundle,
	personalityHash string,
	windowStart int64,
) ([]crossOSSibling, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT personality_hash, env, os, opening_hash, command_count
		FROM sessions
		WHERE remote_ip = ? AND client_version = ? AND env != ? AND personality_hash != ?
		  AND start_time >= ? AND id != ?
		LIMIT 20`,
		bundle.RemoteIP, bundle.ClientVersion, bundle.Env, personalityHash, windowStart, sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("find cross-os siblings: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var siblings []crossOSSibling
	for rows.Next() {
		var sib crossOSSibling
		if scanErr := rows.Scan(&sib.hash, &sib.env, &sib.osName, &sib.opening, &sib.cmds); scanErr != nil {
			return nil, fmt.Errorf("scan sibling: %w", scanErr)
		}
		siblings = append(siblings, sib)
	}
	return siblings, rows.Err()
}

func queryDistinctPeersTx(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var peers []string
	for rows.Next() {
		var peer string
		if scanErr := rows.Scan(&peer); scanErr != nil {
			return nil, scanErr
		}
		peers = append(peers, peer)
	}
	return peers, rows.Err()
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
	err := tx.QueryRowContext(ctx, `SELECT llm_status, llm_os_count FROM personalities WHERE hash = ?`, hash).Scan(&status, &llmOSCount)
	if err != nil {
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
		_, err := tx.ExecContext(ctx, `UPDATE personalities SET llm_status = 'pending', llm_attempts = 0, llm_next_retry = 0 WHERE hash = ?`, hash)
		return err
	}
	return nil
}

func collectPubKeyFingerprints(bundle *ingest.SessionBundle) []string {
	if bundle == nil {
		return nil
	}
	seen := make(map[string]bool)
	addRaw := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		fp := pubKeyFingerprint(trimmed)
		if fp != "" {
			seen[fp] = true
		}
	}
	addRaw(bundle.PublicKey)
	for i := range bundle.AuthAttempts {
		if bundle.AuthAttempts[i].Method == "publickey" {
			addRaw(bundle.AuthAttempts[i].Secret)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for fp := range seen {
		out = append(out, fp)
	}
	slices.Sort(out)
	return out
}

func pubKeyFingerprint(raw string) string {
	if key, _, _, _, err := gossh.ParseAuthorizedKey([]byte(raw)); err == nil {
		return gossh.FingerprintSHA256(key)
	}
	sum := sha256.Sum256([]byte(raw))
	return "raw:" + hex.EncodeToString(sum[:])[:16]
}

func isLinuxEnv(env, osName string) bool {
	combined := strings.ToLower(env + " " + osName)
	return strings.Contains(combined, "linux") || strings.Contains(combined, "debian") ||
		strings.Contains(combined, "ubuntu") || strings.Contains(combined, "rhel") ||
		strings.Contains(combined, "fedora") || strings.Contains(combined, "gentoo") ||
		strings.Contains(combined, "wolfi")
}
