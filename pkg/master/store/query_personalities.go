package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/humanoid"
	"strings"
	"time"
)

// ResolvePersonalityAlias finds the current hash for a retired personality URL.
func (s *Store) ResolvePersonalityAlias(ctx context.Context, hash string) (string, error) {
	var current string
	err := s.rdb.QueryRowContext(
		ctx,
		`SELECT a.new_hash FROM personality_aliases a JOIN personalities p ON p.hash = a.new_hash WHERE a.old_hash = ?`,
		hash,
	).Scan(&current)
	if err != nil {
		return "", fmt.Errorf("resolve personality alias %s: %w", hash, err)
	}
	return current, nil
}

// GetPersonality loads a single bot Field Guide dossier including victim OSes,
// top credentials, unique IP count, and cross-OS alter-egos.
func (s *Store) GetPersonality(ctx context.Context, hash string) (*Personality, error) {
	var p Personality
	var firstSec, lastSec int64
	err := s.rdb.QueryRowContext(ctx, `
		SELECT hash, canonical_text, name, latin_name, archetype, roast, dignity_score,
		       signature_move, llm_status, llm_os_count, llm_attempts, llm_hint, llm_session_id,
		       first_seen, last_seen,
		       sightings, total_commands, total_errors, total_duration_ms,
		       best_session_id, best_score
		FROM personalities WHERE hash = ?`, hash).Scan(
		&p.Hash, &p.CanonicalText, &p.Name, &p.LatinName, &p.Archetype, &p.Roast, &p.DignityScore,
		&p.SignatureMove, &p.LLMStatus, &p.LLMOSCount, &p.LLMAttempts, &p.LLMHint, &p.LLMSessionID,
		&firstSec, &lastSec,
		&p.Sightings, &p.TotalCommands, &p.TotalErrors, &p.TotalDurationMS,
		&p.BestSessionID, &p.BestScore,
	)
	if err != nil {
		return nil, fmt.Errorf("get personality %s: %w", hash, err)
	}
	p.FirstSeen = time.Unix(firstSec, 0).UTC()
	p.LastSeen = time.Unix(lastSec, 0).UTC()

	s.enrichPersonality(ctx, &p, true)
	return &p, nil
}

func (s *Store) enrichPersonality(ctx context.Context, p *Personality, includeCreds bool) {
	var ips int
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(DISTINCT remote_ip) FROM sessions WHERE personality_hash = ?`, p.Hash).Scan(&ips); err == nil {
		p.UniqueIPs = ips
	}
	if targets, err := s.listDistinctStrings(ctx, `SELECT DISTINCT os FROM sessions WHERE personality_hash = ? ORDER BY os ASC`, p.Hash); err == nil {
		p.Targets = targets
	}
	if alterEgos, err := s.listAlterEgos(ctx, p.Hash); err == nil {
		p.AlterEgos = alterEgos
	}
	if includeCreds {
		creds, err := s.queryStatRows(ctx, `
			SELECT user || ':' || password, user, password, COUNT(*)
			FROM sessions
			WHERE personality_hash = ?
			  AND (password != '' OR (user != '' AND auth_method NOT LIKE 'http%' AND auth_method NOT LIKE 'docker%'))
			GROUP BY user, password ORDER BY COUNT(*) DESC LIMIT 8`, p.Hash)
		if err == nil {
			fillMaxPercents(creds)
			p.TopCreds = creds
		}
	}
}

// ListPersonalities returns Field Guide entries ordered by sightings, newest,
// or score.
func (s *Store) ListPersonalities(ctx context.Context, sortBy string, limit int) ([]*Personality, error) {
	return s.ListPersonalitiesPage(ctx, sortBy, limit, 0)
}

// ListPersonalitiesPage returns one ordered page of bots with their dropped files.
func (s *Store) ListPersonalitiesPage(ctx context.Context, sortBy string, limit, offset int) ([]*Personality, error) {
	return s.ListPersonalitiesFiltered(ctx, &PersonalityFilter{
		Sort:   sortBy,
		Limit:  limit,
		Offset: offset,
	})
}

// ListPersonalitiesFiltered returns one ordered page of personalities matching
// filter, enriched with unique IPs, targets, files, protocols, distinctive
// commands, and progress scores.
func (s *Store) ListPersonalitiesFiltered(ctx context.Context, filter *PersonalityFilter) ([]*Personality, error) {
	if filter == nil {
		filter = &PersonalityFilter{}
	}
	out, err := s.queryPersonalityRows(ctx, filter)
	if err != nil {
		return nil, err
	}
	if err := s.enrichPersonalitiesBatch(ctx, out); err != nil {
		return nil, err
	}
	if err := s.loadPersonalityFiles(ctx, out); err != nil {
		return nil, err
	}
	if err := s.loadPersonalityProtocols(ctx, out); err != nil {
		return nil, err
	}
	if err := s.loadDistinctiveCommands(ctx, out); err != nil {
		return nil, err
	}
	if err := s.loadPersonalityProgress(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// LoadPersonalitySessions returns one representative session per personality
// hash for rendering terminal window thumbnails on /bots.
func (s *Store) LoadPersonalitySessions(ctx context.Context, bots []*Personality, proto string, botsOnly bool) (map[string]*Session, error) {
	out := make(map[string]*Session, len(bots))
	if len(bots) == 0 {
		return out, nil
	}

	protoClause := protoWhereClause("s", proto)
	repIDs := make([]string, 0, len(bots))
	seenID := make(map[string]struct{}, len(bots))
	addID := func(id string) {
		if id == "" {
			return
		}
		if _, dup := seenID[id]; dup {
			return
		}
		seenID[id] = struct{}{}
		repIDs = append(repIDs, id)
	}

	// Fast path: when no protocol filter is active, batch-load every bot's
	// precomputed BestSessionID first, then only fall back for any missing or
	// humanoid-only best session.
	if protoClause == "" {
		for _, bot := range bots {
			addID(bot.BestSessionID)
		}
		loaded, err := s.loadSessionsByIDs(ctx, repIDs)
		if err != nil {
			return nil, err
		}
		for _, bot := range bots {
			if sess := loaded[bot.BestSessionID]; sess != nil && (!botsOnly || !sess.IsHumanoid) {
				out[bot.Hash] = sess
			}
		}
	}

	// Load fallback representative sessions for filtered protocols or bots whose
	// BestSessionID was missing or filtered out.
	var fallbackIDs []string
	seenFB := make(map[string]struct{})
	for _, bot := range bots {
		if _, ok := out[bot.Hash]; ok {
			continue
		}
		var conds []string
		args := []any{bot.Hash}
		conds = append(conds, "s.personality_hash = ?")
		if botsOnly {
			conds = append(conds, "s.humanoid_score < ?")
			args = append(args, humanoid.Threshold)
		}
		if protoClause != "" {
			conds = append(conds, protoClause)
		}
		var id string
		err := s.rdb.QueryRowContext(ctx, `
			SELECT s.id FROM sessions s
			WHERE `+strings.Join(conds, " AND ")+`
			ORDER BY s.comedy_score DESC, s.start_time DESC, s.id ASC
			LIMIT 1`, args...).Scan(&id)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, fmt.Errorf("find representative session for %s: %w", bot.Hash, err)
		}
		if id != "" {
			if _, dup := seenFB[id]; !dup {
				seenFB[id] = struct{}{}
				fallbackIDs = append(fallbackIDs, id)
			}
		}
	}
	if len(fallbackIDs) > 0 {
		loaded, err := s.loadSessionsByIDs(ctx, fallbackIDs)
		if err != nil {
			return nil, err
		}
		for _, sess := range loaded {
			if _, ok := out[sess.PersonalityHash]; !ok {
				out[sess.PersonalityHash] = sess
			}
		}
	}
	return out, nil
}

func (s *Store) loadSessionsByIDs(ctx context.Context, ids []string) (map[string]*Session, error) {
	out := make(map[string]*Session, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	marks := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		marks[i] = "?"
		args[i] = id
	}
	//nolint:gosec // marks contains only "?" placeholders
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT s.id, s.sensor, s.sid, s.env, s.hostname, s.os, s.arch,
		       s.user, s.auth_method, s.password, s.client_version,
		       s.remote_ip, s.login_command, s.start_time, s.end_time,
		       s.duration_ms, s.llm_calls, s.login_count, s.command_count, s.error_count,
		       s.comedy_score, s.personality_hash, s.is_new_species,
		       s.humanoid_score, s.humanoid_signals,
		       COALESCE(p.name, ''), COALESCE(NULLIF(er.roast, ''), p.roast, ''),
		       COALESCE(p.sightings, 0), COALESCE(er.title, ''), 1
		FROM sessions s
		LEFT JOIN personalities p ON p.hash = s.personality_hash
		LEFT JOIN personality_env_roasts er ON er.personality_hash = s.personality_hash AND er.env = s.env
		WHERE s.id IN (`+strings.Join(marks, ",")+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("load sessions by ids: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	loaded, err := scanSessionListRows(rows)
	if err != nil {
		return nil, err
	}
	for _, sess := range loaded {
		out[sess.ID] = sess
	}
	return out, nil
}

func (s *Store) enrichPersonalitiesBatch(ctx context.Context, bots []*Personality) error {
	if len(bots) == 0 {
		return nil
	}
	byHash := make(map[string]*Personality, len(bots))
	marks := make([]string, 0, len(bots))
	args := make([]any, 0, len(bots))
	for _, bot := range bots {
		byHash[bot.Hash] = bot
		marks = append(marks, "?")
		args = append(args, bot.Hash)
	}
	inList := strings.Join(marks, ",")

	if err := s.loadPersonalityUniqueIPs(ctx, byHash, inList, args); err != nil {
		return err
	}
	return s.loadPersonalityTargets(ctx, byHash, inList, args)
}

func (s *Store) loadPersonalityUniqueIPs(ctx context.Context, byHash map[string]*Personality, inList string, args []any) error {
	//nolint:gosec // inList contains only "?" placeholders
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT personality_hash, COUNT(DISTINCT remote_ip)
		FROM sessions
		WHERE personality_hash IN (`+inList+`)
		GROUP BY personality_hash`, args...)
	if err != nil {
		return fmt.Errorf("count personality unique ips: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	for rows.Next() {
		var hash string
		var ips int
		if scanErr := rows.Scan(&hash, &ips); scanErr != nil {
			return scanErr
		}
		if bot := byHash[hash]; bot != nil {
			bot.UniqueIPs = ips
		}
	}
	return rows.Err()
}

func (s *Store) loadPersonalityTargets(ctx context.Context, byHash map[string]*Personality, inList string, args []any) error {
	//nolint:gosec // inList contains only "?" placeholders
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT DISTINCT personality_hash, os
		FROM sessions
		WHERE personality_hash IN (`+inList+`) AND os != ''
		ORDER BY personality_hash ASC, os ASC`, args...)
	if err != nil {
		return fmt.Errorf("list personality targets: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	for rows.Next() {
		var hash, osName string
		if scanErr := rows.Scan(&hash, &osName); scanErr != nil {
			return scanErr
		}
		if bot := byHash[hash]; bot != nil {
			bot.Targets = append(bot.Targets, osName)
		}
	}
	return rows.Err()
}

func (s *Store) queryPersonalityRows(ctx context.Context, filter *PersonalityFilter) ([]*Personality, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	offset := max(filter.Offset, 0)
	order := "sightings DESC, last_seen DESC"
	switch filter.Sort {
	case "newest":
		order = "first_seen DESC"
	case "funny", "score":
		order = "best_score DESC, sightings DESC"
	case "duration":
		order = "total_duration_ms DESC"
	case "recent":
		order = "recent_sightings DESC, first_seen DESC"
	default:
	}
	now := time.Now().UTC()
	args := []any{now.Add(-24 * time.Hour).Unix(), now.Unix()}
	var where string
	var sessConds []string
	if filter.BotsOnly {
		sessConds = append(sessConds, "s.humanoid_score < ?")
		args = append(args, humanoid.Threshold)
	}
	if clause := protoWhereClause("s", filter.Proto); clause != "" {
		sessConds = append(sessConds, clause)
	}
	if len(sessConds) > 0 {
		where = " WHERE EXISTS (SELECT 1 FROM sessions s WHERE s.personality_hash = p.hash AND " + strings.Join(sessConds, " AND ") + ")"
	}
	args = append(args, limit, offset)
	//nolint:gosec // order and sessConds are built from allowlisted SQL fragments
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT hash, canonical_text, name, latin_name, archetype, roast, dignity_score,
		       signature_move, llm_status, llm_os_count, llm_attempts, first_seen, last_seen,
		       sightings, total_commands, total_errors, total_duration_ms,
		       best_session_id, best_score,
		       (SELECT COUNT(*) FROM sessions s WHERE s.personality_hash = p.hash
		          AND s.start_time >= ? AND s.start_time <= ?) AS recent_sightings
		FROM personalities p`+where+`
		ORDER BY `+order+`, hash ASC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("list personalities: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []*Personality
	for rows.Next() {
		var p Personality
		var firstSec, lastSec int64
		scanErr := rows.Scan(
			&p.Hash, &p.CanonicalText, &p.Name, &p.LatinName, &p.Archetype, &p.Roast, &p.DignityScore,
			&p.SignatureMove, &p.LLMStatus, &p.LLMOSCount, &p.LLMAttempts, &firstSec, &lastSec,
			&p.Sightings, &p.TotalCommands, &p.TotalErrors, &p.TotalDurationMS,
			&p.BestSessionID, &p.BestScore, &p.RecentSightings,
		)
		if scanErr != nil {
			return nil, scanErr
		}
		p.FirstSeen = time.Unix(firstSec, 0).UTC()
		p.LastSeen = time.Unix(lastSec, 0).UTC()
		out = append(out, &p)
	}
	return out, rows.Err()
}

func (s *Store) loadPersonalityFiles(ctx context.Context, bots []*Personality) error {
	if len(bots) == 0 {
		return nil
	}
	byHash := make(map[string]*Personality, len(bots))
	args := make([]any, 0, len(bots)+1)
	marks := make([]string, 0, len(bots))
	for _, bot := range bots {
		byHash[bot.Hash] = bot
		args = append(args, bot.Hash)
		marks = append(marks, "?")
	}
	args = append(args, minListedSampleSize)
	//nolint:gosec // marks contains only "?" placeholders
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT d.personality_hash, d.sha256, d.path
		FROM (
			SELECT s.personality_hash, r.sha256, MIN(r.path) AS path, MAX(r.ts) AS last_ts
			FROM sessions s JOIN sample_refs r ON r.session_id = s.id
			WHERE s.personality_hash IN (`+strings.Join(marks, ",")+`)
			  AND r.op != 'read'
			GROUP BY s.personality_hash, r.sha256
		) d
		JOIN samples sm ON sm.sha256 = d.sha256
		WHERE sm.size >= ?
		ORDER BY d.last_ts DESC, d.sha256 ASC`, args...)
	if err != nil {
		return fmt.Errorf("list personality files: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	for rows.Next() {
		var hash string
		var file PersonalityFile
		if err := rows.Scan(&hash, &file.SHA256, &file.Path); err != nil {
			return fmt.Errorf("scan personality file: %w", err)
		}
		byHash[hash].DroppedFiles = append(byHash[hash].DroppedFiles, file)
	}
	return rows.Err()
}

// ListPendingRoasts returns up to limit personalities ready for an LLM roast
// (whose retry backoff window has elapsed).
func (s *Store) ListPendingRoasts(ctx context.Context, limit int) ([]*Personality, error) {
	return s.ListPendingRoastsSettled(ctx, limit, 0)
}

// ListPendingRoastsSettled returns up to limit pending personalities whose
// retry backoff has elapsed and whose sessions have been quiet (no new logins
// ingested) for at least settleDelay.
func (s *Store) ListPendingRoastsSettled(ctx context.Context, limit int, settleDelay time.Duration) ([]*Personality, error) {
	if limit <= 0 {
		limit = 10
	}
	nowSec := time.Now().UTC().Unix()
	var hashes []string
	var err error
	if settleDelay > 0 {
		cutoff := nowSec - int64(settleDelay.Seconds())
		hashes, err = s.listDistinctStrings(ctx, `
			SELECT p.hash FROM personalities p
			WHERE p.llm_status = 'pending' AND p.llm_next_retry <= ?
			  AND (
				p.llm_session_id != '' OR p.llm_hint != '' OR
				NOT EXISTS (
					SELECT 1 FROM sessions s
					WHERE s.personality_hash = p.hash AND s.ingested_at > ?
				)
			  )
			ORDER BY CASE WHEN p.llm_session_id != '' OR p.llm_hint != '' THEN 0 ELSE 1 END,
			         p.llm_next_retry ASC, p.first_seen ASC LIMIT ?`, nowSec, cutoff, limit)
	} else {
		hashes, err = s.listDistinctStrings(ctx, `
			SELECT hash FROM personalities
			WHERE llm_status = 'pending' AND llm_next_retry <= ?
			ORDER BY CASE WHEN llm_session_id != '' OR llm_hint != '' THEN 0 ELSE 1 END,
			         llm_next_retry ASC, first_seen ASC LIMIT ?`, nowSec, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list pending roasts: %w", err)
	}
	out := make([]*Personality, 0, len(hashes))
	for _, h := range hashes {
		if p, pErr := s.GetPersonality(ctx, h); pErr == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

// SaveRoast updates a personality with LLM-generated roast metadata.
func (s *Store) SaveRoast(ctx context.Context, p *Personality) error {
	if p == nil || p.Hash == "" {
		return errors.New("save roast: empty personality")
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE personalities SET
			name = ?, latin_name = ?, archetype = ?, roast = ?,
			dignity_score = ?, signature_move = ?, llm_status = 'done',
			llm_os_count = ?, llm_attempts = 0, llm_next_retry = 0,
			llm_hint = '', llm_session_id = ''
		WHERE hash = ?`,
		p.Name, p.LatinName, p.Archetype, p.Roast, p.DignityScore, p.SignatureMove, p.LLMOSCount, p.Hash,
	)
	if err != nil {
		return fmt.Errorf("save roast %s: %w", p.Hash, err)
	}
	return nil
}

// RenamePersonality updates a bot species' display name, marks non-static
// species as done so the background roaster does not overwrite the manual name,
// and refreshes per-OS encounter titles for that species.
func (s *Store) RenamePersonality(ctx context.Context, hash, name string) (string, error) {
	hash = strings.TrimSpace(hash)
	name = strings.TrimSpace(name)
	if hash == "" || name == "" {
		return "", errors.New("rename personality: empty hash or name")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin rename personality %s: %w", hash, err)
	}
	defer func() { _ = tx.Rollback() }() //nolint:errcheck // no-op after commit

	var oldName string
	err = tx.QueryRowContext(ctx, `SELECT name FROM personalities WHERE hash = ?`, hash).Scan(&oldName)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", sql.ErrNoRows
		}
		return "", fmt.Errorf("lookup personality %s: %w", hash, err)
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE personalities SET
			name = ?,
			llm_status = CASE WHEN llm_status = 'static' THEN 'static' ELSE 'done' END,
			llm_attempts = 0,
			llm_next_retry = 0,
			llm_hint = '',
			llm_session_id = ''
		WHERE hash = ?`,
		name, hash,
	)
	if err != nil {
		return "", fmt.Errorf("rename personality %s: %w", hash, err)
	}

	if oldName != name {
		if err := refreshEnvRoastTitlesTx(ctx, tx, hash, oldName, name); err != nil {
			return "", err
		}
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit rename personality %s: %w", hash, err)
	}
	return oldName, nil
}

type envRoastTitle struct {
	env   string
	title string
}

func refreshEnvRoastTitlesTx(ctx context.Context, tx *sql.Tx, hash, oldName, newName string) error {
	existing, err := listEnvRoastTitlesTx(ctx, tx, hash)
	if err != nil {
		return err
	}
	for _, row := range existing {
		updatedTitle := rewriteEncounterTitle(row.title, oldName, newName)
		_, err := tx.ExecContext(ctx, `
			UPDATE personality_env_roasts SET
				title = ?,
				llm_status = 'pending',
				llm_attempts = 0,
				llm_next_retry = 0
			WHERE personality_hash = ? AND env = ?`,
			updatedTitle, hash, row.env,
		)
		if err != nil {
			return fmt.Errorf("refresh env roast %s/%s: %w", hash, row.env, err)
		}
	}
	return nil
}

func listEnvRoastTitlesTx(ctx context.Context, tx *sql.Tx, hash string) ([]envRoastTitle, error) {
	rows, err := tx.QueryContext(ctx, `SELECT env, title FROM personality_env_roasts WHERE personality_hash = ?`, hash)
	if err != nil {
		return nil, fmt.Errorf("list env roasts for %s: %w", hash, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var existing []envRoastTitle
	for rows.Next() {
		var row envRoastTitle
		if scanErr := rows.Scan(&row.env, &row.title); scanErr != nil {
			return nil, fmt.Errorf("scan env roast for %s: %w", hash, scanErr)
		}
		existing = append(existing, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate env roasts for %s: %w", hash, err)
	}
	return existing, nil
}

func rewriteEncounterTitle(title, oldName, newName string) string {
	if oldName == "" || !strings.HasPrefix(title, oldName) {
		return title
	}
	rest := title[len(oldName):]
	if rest == "" || rest[0] == ' ' {
		return newName + rest
	}
	return title
}

// RequeueRoast schedules a bot species to be re-named and re-roasted by the
// LLM worker using its most recent session (or sessionID when explicitly
// provided) and an optional operator hint. Existing public fields remain
// visible until the LLM writes the new roast.
func (s *Store) RequeueRoast(ctx context.Context, hash, hint, sessionID string) (string, error) {
	hash = strings.TrimSpace(hash)
	hint = strings.TrimSpace(hint)
	sessionID = strings.TrimSpace(sessionID)
	if hash == "" {
		return "", errors.New("requeue roast: empty hash")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin requeue roast %s: %w", hash, err)
	}
	defer func() { _ = tx.Rollback() }() //nolint:errcheck // no-op after commit

	var exists string
	err = tx.QueryRowContext(ctx, `SELECT hash FROM personalities WHERE hash = ?`, hash).Scan(&exists)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", sql.ErrNoRows
		}
		return "", fmt.Errorf("lookup personality %s: %w", hash, err)
	}

	if sessionID != "" {
		var matched string
		err = tx.QueryRowContext(ctx, `SELECT id FROM sessions WHERE id = ? AND personality_hash = ?`, sessionID, hash).Scan(&matched)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrSessionNotFound
		}
		if err != nil {
			return "", fmt.Errorf("verify session %s for %s: %w", sessionID, hash, err)
		}
	} else {
		var latest string
		err = tx.QueryRowContext(ctx, `
			SELECT id FROM sessions
			WHERE personality_hash = ?
			ORDER BY start_time DESC, ingested_at DESC
			LIMIT 1`, hash).Scan(&latest)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("find latest session for %s: %w", hash, err)
		}
		sessionID = latest
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE personalities SET
			llm_status = 'pending',
			llm_attempts = 0,
			llm_next_retry = 0,
			llm_hint = ?,
			llm_session_id = ?
		WHERE hash = ?`,
		hint, sessionID, hash,
	)
	if err != nil {
		return "", fmt.Errorf("requeue personality %s: %w", hash, err)
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE personality_env_roasts SET
			llm_status = 'pending',
			llm_attempts = 0,
			llm_next_retry = 0
		WHERE personality_hash = ?`, hash)
	if err != nil {
		return "", fmt.Errorf("requeue env roasts for %s: %w", hash, err)
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit requeue roast %s: %w", hash, err)
	}
	return sessionID, nil
}

// RecordRoastFailure increments llm_attempts and schedules nextRetry, flipping
// llm_status to 'failed' once maxAttempts is reached.
func (s *Store) RecordRoastFailure(ctx context.Context, hash string, nextRetry time.Time, maxAttempts int) error {
	if maxAttempts <= 0 {
		maxAttempts = 8
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE personalities SET
			llm_attempts = llm_attempts + 1,
			llm_next_retry = ?,
			llm_status = CASE WHEN llm_attempts + 1 >= ? THEN 'failed' ELSE 'pending' END
		WHERE hash = ?`,
		nextRetry.UTC().Unix(), maxAttempts, hash,
	)
	if err != nil {
		return fmt.Errorf("record roast failure %s: %w", hash, err)
	}
	return nil
}

func (s *Store) listAlterEgos(ctx context.Context, hash string) ([]PersonalityLink, error) {
	out, err := s.queryAlterEgoRows(ctx, hash)
	if err != nil {
		return nil, err
	}
	for i := range out {
		oses, osErr := s.listDistinctStrings(ctx,
			`SELECT DISTINCT os FROM sessions WHERE personality_hash = ? ORDER BY os ASC`,
			out[i].OtherHash,
		)
		if osErr == nil {
			out[i].OtherOSes = oses
		}
	}
	return out, nil
}

func (s *Store) queryAlterEgoRows(ctx context.Context, hash string) ([]PersonalityLink, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT CASE WHEN l.hash_a = ? THEN l.hash_b ELSE l.hash_a END AS other_hash,
		       COALESCE(p.name, ''), COALESCE(p.archetype, ''),
		       l.reason, l.evidence, l.first_seen, l.last_seen, l.count
		FROM personality_links l
		LEFT JOIN personalities p ON p.hash = CASE WHEN l.hash_a = ? THEN l.hash_b ELSE l.hash_a END
		WHERE l.hash_a = ? OR l.hash_b = ?
		ORDER BY l.count DESC, l.last_seen DESC
		LIMIT 12`, hash, hash, hash, hash)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []PersonalityLink
	for rows.Next() {
		var lnk PersonalityLink
		var firstSec, lastSec int64
		scanErr := rows.Scan(
			&lnk.OtherHash, &lnk.OtherName, &lnk.OtherArche,
			&lnk.Reason, &lnk.Evidence, &firstSec, &lastSec, &lnk.Count,
		)
		if scanErr != nil {
			return nil, scanErr
		}
		lnk.FirstSeen = time.Unix(firstSec, 0).UTC()
		lnk.LastSeen = time.Unix(lastSec, 0).UTC()
		out = append(out, lnk)
	}
	return out, rows.Err()
}

func (s *Store) listDistinctStrings(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []string
	for rows.Next() {
		var val string
		if err := rows.Scan(&val); err != nil {
			return nil, err
		}
		if val != "" {
			out = append(out, val)
		}
	}
	return out, rows.Err()
}

func (s *Store) queryStatRows(ctx context.Context, query string, args ...any) ([]StatRow, error) {
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []StatRow
	for rows.Next() {
		var row StatRow
		if err := rows.Scan(&row.Label, &row.Sublabel, &row.Extra, &row.Count); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// sanitizeFTSQuery wraps user search text as safe FTS5 phrase/token matching so
// punctuation like quotes or operators never triggers SQLite FTS syntax errors.
func sanitizeFTSQuery(raw string) string {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return ""
	}
	parts := make([]string, 0, len(fields))
	for _, tok := range fields {
		clean := strings.ReplaceAll(tok, `"`, "")
		if clean == "" {
			continue
		}
		parts = append(parts, `"`+clean+`"`)
	}
	return strings.Join(parts, " AND ")
}
