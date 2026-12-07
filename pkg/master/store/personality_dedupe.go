package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/tstromberg/confuSSHion/pkg/master/badges"
	"github.com/tstromberg/confuSSHion/pkg/master/fingerprint"
	"k8s.io/klog/v2"
)

const personalityDedupeKey = "personality_dedupe_v2"

type personalitySnapshot struct {
	hash          string
	name          string
	latinName     string
	archetype     string
	roast         string
	dignityScore  string
	signatureMove string
	llmStatus     string
	llmHint       string
	llmSessionID  string
	llmOSCount    int
	llmAttempts   int
	llmNextRetry  int64
	sightings     int
}

type sessionHashRow struct {
	id      string
	oldHash string
}

type envRoastRow struct {
	env          string
	title        string
	roast        string
	llmStatus    string
	llmAttempts  int
	llmNextRetry int64
}

type linkRow struct {
	hashA     string
	hashB     string
	reason    string
	evidence  string
	firstSeen int64
	lastSeen  int64
	count     int
}

// dedupePersonalities recomputes personality hashes once per database so
// previously split bots (for example differing only by username, hex canary,
// or random password) merge into unified species while preserving the best
// existing LLM name, roast, and per-OS encounter entries.
func (s *Store) dedupePersonalities(ctx context.Context) error {
	var done string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM master_meta WHERE key = ?`, personalityDedupeKey).Scan(&done)
	if err == nil && done == "done" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check %s migration: %w", personalityDedupeKey, err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin %s migration: %w", personalityDedupeKey, err)
	}
	defer func() { _ = tx.Rollback() }() //nolint:errcheck // no-op after commit

	existing, err := loadPersonalitySnapshotsTx(ctx, tx)
	if err != nil {
		return err
	}
	sessions, err := listSessionHashesTx(ctx, tx)
	if err != nil {
		return err
	}

	donorsByNew := make(map[string]map[string]bool)
	oldToNewCounts := make(map[string]map[string]int)
	seeds := make(map[string]struct {
		fp     fingerprint.Result
		assess badges.Assessment
	})
	touchedOld := make(map[string]bool)
	movedSessions := 0

	for _, sess := range sessions {
		bundle, loadErr := loadCombinedBundleTx(ctx, tx, sess.id)
		if loadErr != nil {
			return loadErr
		}
		fp := fingerprint.Compute(bundle)
		newHash := fp.PersonalityHash
		if newHash == "" || newHash == sess.oldHash {
			continue
		}
		movedSessions++
		if donorsByNew[newHash] == nil {
			donorsByNew[newHash] = make(map[string]bool)
		}
		if sess.oldHash != "" {
			donorsByNew[newHash][sess.oldHash] = true
			touchedOld[sess.oldHash] = true
			if oldToNewCounts[sess.oldHash] == nil {
				oldToNewCounts[sess.oldHash] = make(map[string]int)
			}
			oldToNewCounts[sess.oldHash][newHash]++
		}
		if _, hasSeed := seeds[newHash]; !hasSeed {
			seeds[newHash] = struct {
				fp     fingerprint.Result
				assess badges.Assessment
			}{
				fp:     fp,
				assess: badges.Evaluate(bundle, fp.CommandCount),
			}
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE sessions SET personality_hash = ?, opening_hash = ? WHERE id = ?`,
			newHash, fp.OpeningHash, sess.id,
		)
		if err != nil {
			return fmt.Errorf("update session %s personality: %w", sess.id, err)
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE session_c2 SET personality_hash = ? WHERE session_id = ?`,
			newHash, sess.id,
		)
		if err != nil {
			return fmt.Errorf("update session_c2 %s personality: %w", sess.id, err)
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE session_pubkeys SET personality_hash = ? WHERE session_id = ?`,
			newHash, sess.id,
		)
		if err != nil {
			return fmt.Errorf("update session_pubkeys %s personality: %w", sess.id, err)
		}
	}

	if movedSessions > 0 {
		if err := applyPersonalityMergesTx(ctx, tx, existing, donorsByNew, seeds, touchedOld, oldToNewCounts); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO master_meta (key, value) VALUES (?, 'done')`, personalityDedupeKey); err != nil {
		return fmt.Errorf("mark %s migration done: %w", personalityDedupeKey, err)
	}

	var afterSpecies int
	if movedSessions > 0 {
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM personalities`).Scan(&afterSpecies); err != nil {
			return fmt.Errorf("count deduplicated personalities: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit %s migration: %w", personalityDedupeKey, err)
	}
	if movedSessions > 0 {
		klog.Infof("deduped personalities on startup: %d sessions rehashed, %d -> %d species", movedSessions, len(existing), afterSpecies)
	}
	return nil
}

func applyPersonalityMergesTx(
	ctx context.Context,
	tx *sql.Tx,
	existing map[string]personalitySnapshot,
	donorsByNew map[string]map[string]bool,
	seeds map[string]struct {
		fp     fingerprint.Result
		assess badges.Assessment
	},
	touchedOld map[string]bool,
	oldToNewCounts map[string]map[string]int,
) error {
	newHashes := make([]string, 0, len(donorsByNew))
	for h := range donorsByNew {
		newHashes = append(newHashes, h)
	}
	slices.Sort(newHashes)

	for _, newHash := range newHashes {
		seed := seeds[newHash]
		candidates := make([]string, 0, len(donorsByNew[newHash])+1)
		for oldHash := range donorsByNew[newHash] {
			candidates = append(candidates, oldHash)
		}
		if _, already := existing[newHash]; already {
			candidates = append(candidates, newHash)
		}
		ranked := rankPersonalityDonors(candidates, newHash, existing)
		if err := upsertMergedPersonalityTx(ctx, tx, newHash, &seed.fp, &seed.assess, ranked, existing); err != nil {
			return err
		}
		if err := migrateEnvRoastsTx(ctx, tx, newHash, ranked, existing); err != nil {
			return err
		}
		if _, err := reconcilePersonalityTx(ctx, tx, newHash, &seed.fp, &seed.assess); err != nil {
			return err
		}
	}

	if err := remapPersonalityLinksTx(ctx, tx, oldToNewCounts); err != nil {
		return err
	}

	for oldHash := range touchedOld {
		if _, isTarget := donorsByNew[oldHash]; isTarget {
			continue
		}
		if _, err := reconcilePersonalityTx(ctx, tx, oldHash, nil, nil); err != nil {
			return err
		}
	}

	_, err := tx.ExecContext(ctx, `
		DELETE FROM personality_env_roasts
		WHERE NOT EXISTS (SELECT 1 FROM sessions WHERE personality_hash = personality_env_roasts.personality_hash)`)
	if err != nil {
		return fmt.Errorf("prune orphan personality_env_roasts: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
		DELETE FROM personality_links
		WHERE NOT EXISTS (SELECT 1 FROM sessions WHERE personality_hash = personality_links.hash_a)
		   OR NOT EXISTS (SELECT 1 FROM sessions WHERE personality_hash = personality_links.hash_b)`)
	if err != nil {
		return fmt.Errorf("prune orphan personality_links: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
		DELETE FROM personalities
		WHERE NOT EXISTS (SELECT 1 FROM sessions WHERE personality_hash = personalities.hash)`)
	if err != nil {
		return fmt.Errorf("prune orphan personalities: %w", err)
	}
	for oldHash, targets := range oldToNewCounts {
		best, count := "", 0
		for candidate, n := range targets {
			if n > count || (n == count && (best == "" || candidate < best)) {
				best, count = candidate, n
			}
		}
		if best == "" || best == oldHash {
			continue
		}
		var stillExists int
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM personalities WHERE hash = ?)`, oldHash).Scan(&stillExists); err != nil {
			return fmt.Errorf("check former personality %s: %w", oldHash, err)
		}
		if stillExists != 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE personality_aliases SET new_hash = ? WHERE new_hash = ?`, best, oldHash); err != nil {
			return fmt.Errorf("retarget personality aliases: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO personality_aliases (old_hash, new_hash) VALUES (?, ?) ON CONFLICT(old_hash) DO UPDATE SET new_hash = excluded.new_hash`, oldHash, best); err != nil {
			return fmt.Errorf("save personality alias: %w", err)
		}
	}
	return nil
}

func upsertMergedPersonalityTx(
	ctx context.Context,
	tx *sql.Tx,
	newHash string,
	fp *fingerprint.Result,
	assess *badges.Assessment,
	rankedDonors []string,
	existing map[string]personalitySnapshot,
) error {
	_, targetExists := existing[newHash]
	var winner *personalitySnapshot
	for _, donorHash := range rankedDonors {
		if snap, ok := existing[donorHash]; ok {
			winner = &snap
			break
		}
	}

	if !targetExists {
		if winner != nil {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO personalities (
					hash, canonical_text, name, latin_name, archetype, roast, dignity_score,
					signature_move, llm_status, llm_os_count, llm_attempts, llm_next_retry,
					llm_hint, llm_session_id, first_seen, last_seen, sightings,
					total_commands, total_errors, total_duration_ms, best_session_id, best_score
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, '', 0)`,
				newHash, fp.CanonicalText, winner.name, winner.latinName, winner.archetype,
				winner.roast, winner.dignityScore, winner.signatureMove, winner.llmStatus,
				winner.llmOSCount, winner.llmAttempts, winner.llmNextRetry,
				winner.llmHint, winner.llmSessionID,
			)
			if err != nil {
				return fmt.Errorf("insert merged personality %s: %w", newHash, err)
			}
			return nil
		}
		_, err := reconcilePersonalityTx(ctx, tx, newHash, fp, assess)
		return err
	}

	if winner != nil && winner.hash != newHash {
		_, err := tx.ExecContext(ctx, `
			UPDATE personalities SET
				canonical_text = ?, name = ?, latin_name = ?, archetype = ?, roast = ?,
				dignity_score = ?, signature_move = ?, llm_status = ?, llm_os_count = ?,
				llm_attempts = ?, llm_next_retry = ?, llm_hint = ?, llm_session_id = ?
			WHERE hash = ?`,
			fp.CanonicalText, winner.name, winner.latinName, winner.archetype, winner.roast,
			winner.dignityScore, winner.signatureMove, winner.llmStatus, winner.llmOSCount,
			winner.llmAttempts, winner.llmNextRetry, winner.llmHint, winner.llmSessionID, newHash,
		)
		if err != nil {
			return fmt.Errorf("upgrade merged personality %s: %w", newHash, err)
		}
		return nil
	}

	_, err := tx.ExecContext(ctx, `UPDATE personalities SET canonical_text = ? WHERE hash = ?`, fp.CanonicalText, newHash)
	if err != nil {
		return fmt.Errorf("update canonical_text for %s: %w", newHash, err)
	}
	return nil
}

func migrateEnvRoastsTx(
	ctx context.Context,
	tx *sql.Tx,
	newHash string,
	rankedDonors []string,
	existing map[string]personalitySnapshot,
) error {
	winnerName := ""
	if len(rankedDonors) > 0 {
		if snap, ok := existing[rankedDonors[0]]; ok {
			winnerName = snap.name
		}
	}
	for idx, donorHash := range rankedDonors {
		if donorHash == newHash {
			continue
		}
		rows, err := listEnvRoastRowsTx(ctx, tx, donorHash)
		if err != nil {
			return err
		}
		donorName := ""
		if snap, ok := existing[donorHash]; ok {
			donorName = snap.name
		}
		for _, row := range rows {
			title := row.title
			status := row.llmStatus
			attempts := row.llmAttempts
			nextRetry := row.llmNextRetry
			if idx > 0 && winnerName != "" && donorName != winnerName {
				title = rewriteEncounterTitle(title, donorName, winnerName)
				status = "pending"
				attempts = 0
				nextRetry = 0
			}
			_, err := tx.ExecContext(ctx, `
				INSERT OR IGNORE INTO personality_env_roasts (
					personality_hash, env, title, roast, llm_status, llm_attempts, llm_next_retry
				) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				newHash, row.env, title, row.roast, status, attempts, nextRetry,
			)
			if err != nil {
				return fmt.Errorf("migrate env roast %s->%s/%s: %w", donorHash, newHash, row.env, err)
			}
		}
	}
	return nil
}

func remapPersonalityLinksTx(ctx context.Context, tx *sql.Tx, oldToNewCounts map[string]map[string]int) error {
	dominant := make(map[string]string, len(oldToNewCounts))
	for oldHash, targets := range oldToNewCounts {
		bestHash := ""
		bestCount := 0
		for newHash, count := range targets {
			if count > bestCount || (count == bestCount && (bestHash == "" || newHash < bestHash)) {
				bestHash = newHash
				bestCount = count
			}
		}
		if bestHash != "" {
			dominant[oldHash] = bestHash
		}
	}

	links, err := listAllPersonalityLinksTx(ctx, tx)
	if err != nil {
		return err
	}
	if len(links) == 0 {
		return nil
	}

	type linkKey struct {
		hashA  string
		hashB  string
		reason string
	}
	merged := make(map[linkKey]linkRow, len(links))
	changed := false
	for _, lk := range links {
		na := lk.hashA
		if mapped, ok := dominant[na]; ok {
			na = mapped
		}
		nb := lk.hashB
		if mapped, ok := dominant[nb]; ok {
			nb = mapped
		}
		if na != lk.hashA || nb != lk.hashB {
			changed = true
		}
		if na == nb {
			changed = true
			continue
		}
		if na > nb {
			na, nb = nb, na
		}
		key := linkKey{hashA: na, hashB: nb, reason: lk.reason}
		if prev, ok := merged[key]; ok {
			prev.count += lk.count
			if lk.firstSeen < prev.firstSeen {
				prev.firstSeen = lk.firstSeen
			}
			if lk.lastSeen > prev.lastSeen {
				prev.lastSeen = lk.lastSeen
				prev.evidence = lk.evidence
			}
			merged[key] = prev
			changed = true
			continue
		}
		merged[key] = linkRow{
			hashA:     na,
			hashB:     nb,
			reason:    lk.reason,
			evidence:  lk.evidence,
			firstSeen: lk.firstSeen,
			lastSeen:  lk.lastSeen,
			count:     lk.count,
		}
	}
	if !changed {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM personality_links`); err != nil {
		return fmt.Errorf("clear personality_links for remap: %w", err)
	}
	for _, lk := range merged {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO personality_links (hash_a, hash_b, reason, evidence, first_seen, last_seen, count)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			lk.hashA, lk.hashB, lk.reason, lk.evidence, lk.firstSeen, lk.lastSeen, lk.count,
		)
		if err != nil {
			return fmt.Errorf("reinsert personality link %s<->%s: %w", lk.hashA, lk.hashB, err)
		}
	}
	return nil
}

func rankPersonalityDonors(candidates []string, targetHash string, existing map[string]personalitySnapshot) []string {
	out := slices.Clone(candidates)
	slices.Sort(out)
	out = slices.Compact(out)
	statusRank := func(status string) int {
		switch status {
		case "done":
			return 3
		case "static":
			return 2
		default:
			return 1
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		sa, okA := existing[a]
		sb, okB := existing[b]
		if okA != okB {
			if okA {
				return -1
			}
			return 1
		}
		if !okA {
			return compareStrings(a, b)
		}
		if ra, rb := statusRank(sa.llmStatus), statusRank(sb.llmStatus); ra != rb {
			return rb - ra
		}
		if sa.sightings != sb.sightings {
			return sb.sightings - sa.sightings
		}
		if (a == targetHash) != (b == targetHash) {
			if a == targetHash {
				return -1
			}
			return 1
		}
		return compareStrings(a, b)
	})
	return out
}

func compareStrings(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func loadPersonalitySnapshotsTx(ctx context.Context, tx *sql.Tx) (map[string]personalitySnapshot, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT hash, name, latin_name, archetype, roast, dignity_score, signature_move,
		       llm_status, llm_os_count, llm_attempts, llm_next_retry, llm_hint, llm_session_id, sightings
		FROM personalities`)
	if err != nil {
		return nil, fmt.Errorf("load personalities for dedupe: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	out := make(map[string]personalitySnapshot)
	for rows.Next() {
		var snap personalitySnapshot
		scanErr := rows.Scan(
			&snap.hash, &snap.name, &snap.latinName, &snap.archetype, &snap.roast,
			&snap.dignityScore, &snap.signatureMove, &snap.llmStatus, &snap.llmOSCount,
			&snap.llmAttempts, &snap.llmNextRetry, &snap.llmHint, &snap.llmSessionID, &snap.sightings,
		)
		if scanErr != nil {
			return nil, fmt.Errorf("scan personality snapshot: %w", scanErr)
		}
		out[snap.hash] = snap
	}
	return out, rows.Err()
}

func listSessionHashesTx(ctx context.Context, tx *sql.Tx) ([]sessionHashRow, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, personality_hash FROM sessions ORDER BY start_time ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("list sessions for personality dedupe: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []sessionHashRow
	for rows.Next() {
		var row sessionHashRow
		if scanErr := rows.Scan(&row.id, &row.oldHash); scanErr != nil {
			return nil, fmt.Errorf("scan session hash: %w", scanErr)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func listEnvRoastRowsTx(ctx context.Context, tx *sql.Tx, hash string) ([]envRoastRow, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT env, title, roast, llm_status, llm_attempts, llm_next_retry
		FROM personality_env_roasts WHERE personality_hash = ?`, hash)
	if err != nil {
		return nil, fmt.Errorf("list env roasts for %s: %w", hash, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []envRoastRow
	for rows.Next() {
		var row envRoastRow
		if scanErr := rows.Scan(&row.env, &row.title, &row.roast, &row.llmStatus, &row.llmAttempts, &row.llmNextRetry); scanErr != nil {
			return nil, fmt.Errorf("scan env roast for %s: %w", hash, scanErr)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func listAllPersonalityLinksTx(ctx context.Context, tx *sql.Tx) ([]linkRow, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT hash_a, hash_b, reason, evidence, first_seen, last_seen, count
		FROM personality_links`)
	if err != nil {
		return nil, fmt.Errorf("list personality_links: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []linkRow
	for rows.Next() {
		var row linkRow
		if scanErr := rows.Scan(&row.hashA, &row.hashB, &row.reason, &row.evidence, &row.firstSeen, &row.lastSeen, &row.count); scanErr != nil {
			return nil, fmt.Errorf("scan personality_link: %w", scanErr)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
