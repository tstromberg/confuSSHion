package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// EnvRoast represents a per-(species, OS) encounter title and roast queued for
// or returned by the LLM roaster.
type EnvRoast struct {
	PersonalityHash string
	Env             string
	PersonalityName string
	BestSessionID   string
	Title           string
	Roast           string
	LLMAttempts     int
}

// ListPendingEnvRoastsSettled returns up to limit (personality_hash, env) pairs
// whose species has already been named (llm_status = 'done'), whose per-OS
// encounter roast is not yet done/failed (and retry backoff has elapsed), and
// whose sessions on that OS have been quiet for at least settleDelay.
func (s *Store) ListPendingEnvRoastsSettled(ctx context.Context, limit int, settleDelay time.Duration) ([]EnvRoast, error) {
	if limit <= 0 {
		limit = 10
	}
	nowSec := time.Now().UTC().Unix()
	cutoff := nowSec - int64(max(settleDelay, 0).Seconds())

	const q = `
		SELECT s.personality_hash, s.env, p.name, COALESCE(er.llm_attempts, 0)
		FROM sessions s
		JOIN personalities p ON p.hash = s.personality_hash
		LEFT JOIN personality_env_roasts er ON er.personality_hash = s.personality_hash AND er.env = s.env
		WHERE p.llm_status = 'done'
		  AND (er.personality_hash IS NULL OR (er.llm_status = 'pending' AND er.llm_next_retry <= ?))
		GROUP BY s.personality_hash, s.env
		HAVING (? = 0 OR MAX(s.ingested_at) <= ?)
		ORDER BY COALESCE(er.llm_next_retry, 0) ASC, MIN(s.start_time) ASC
		LIMIT ?`

	settleFlag := 0
	if settleDelay > 0 {
		settleFlag = 1
	}
	rows, err := s.rdb.QueryContext(ctx, q, nowSec, settleFlag, cutoff, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending env roasts: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []EnvRoast
	for rows.Next() {
		var er EnvRoast
		if scanErr := rows.Scan(&er.PersonalityHash, &er.Env, &er.PersonalityName, &er.LLMAttempts); scanErr != nil {
			return nil, fmt.Errorf("scan pending env roast: %w", scanErr)
		}
		out = append(out, er)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range out {
		var bestID string
		err := s.rdb.QueryRowContext(ctx, `
			SELECT id FROM sessions
			WHERE personality_hash = ? AND env = ?
			ORDER BY comedy_score DESC, start_time DESC
			LIMIT 1`, out[i].PersonalityHash, out[i].Env).Scan(&bestID)
		if err == nil {
			out[i].BestSessionID = bestID
		}
	}
	return out, nil
}

// SaveEnvRoast stores the LLM-generated encounter title and roast for a
// (personality_hash, env) pair.
func (s *Store) SaveEnvRoast(ctx context.Context, hash, env, title, roast string) error {
	if hash == "" || env == "" {
		return errors.New("save env roast: empty hash or env")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO personality_env_roasts (personality_hash, env, title, roast, llm_status, llm_attempts, llm_next_retry)
		VALUES (?, ?, ?, ?, 'done', 0, 0)
		ON CONFLICT(personality_hash, env) DO UPDATE SET
			title = excluded.title,
			roast = excluded.roast,
			llm_status = 'done',
			llm_attempts = 0,
			llm_next_retry = 0`,
		hash, env, title, roast,
	)
	if err != nil {
		return fmt.Errorf("save env roast %s/%s: %w", hash, env, err)
	}
	return nil
}

// RecordEnvRoastFailure increments llm_attempts and schedules the next retry
// for a (personality_hash, env) encounter roast.
func (s *Store) RecordEnvRoastFailure(ctx context.Context, hash, env string, nextRetry time.Time, maxAttempts int) error {
	if hash == "" || env == "" {
		return nil
	}
	if maxAttempts <= 0 {
		maxAttempts = 8
	}
	status := "pending"
	if maxAttempts == 1 {
		status = "failed"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO personality_env_roasts (personality_hash, env, llm_status, llm_attempts, llm_next_retry)
		VALUES (?, ?, ?, 1, ?)
		ON CONFLICT(personality_hash, env) DO UPDATE SET
			llm_attempts = llm_attempts + 1,
			llm_next_retry = excluded.llm_next_retry,
			llm_status = CASE WHEN llm_attempts + 1 >= ? THEN 'failed' ELSE 'pending' END`,
		hash, env, status, nextRetry.UTC().Unix(), maxAttempts,
	)
	if err != nil {
		return fmt.Errorf("record env roast failure %s/%s: %w", hash, env, err)
	}
	return nil
}

const osAgnosticSpeciesMigrationKey = "os_agnostic_species_v1"

// victimOSMentionRe matches honeypot OS/arch names that should never appear in
// an OS-agnostic species name, roast, dignity score, or signature move.
var victimOSMentionRe = regexp.MustCompile(
	`(?i)\b(` +
		`solaris|sunos|haiku|beos|debian|ubuntu|raspios|raspbian|raspberry|fedora|openbsd|freebsd|netbsd|dragonfly|` +
		`aix|irix|hp-ux|hpux|ultrix|unixware|unicos|cray|macos|darwin|rhapsody|nextstep|openstep|plan\s*9|9front|` +
		`inferno|openvms|vms|windows|powershell|winnt|arcaos|os/2|hurd|openwrt|netlink|gpon|hisilicon|hilinux|` +
		`openeuler|loongarch|opensuse|almalinux|astra|red\s*star|redstar|rhel|` +
		`red\s*hat|gentoo|wolfi|endeavouros|endeavour|archlinux|nixos|sparc|sparc64|sun4v|riscv|riscv64|vaxstation|vax` +
		`)\b`,
)

// requeueOSPollutedPersonalities runs once per database to detect species rows
// that were named or roasted with a specific past victim OS or hostname baked
// in, resets them to pending so the input-only species roaster regenerates
// them cleanly, and clears their dependent per-OS encounter titles/roasts.
func (s *Store) requeueOSPollutedPersonalities(ctx context.Context) error {
	var done string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM master_meta WHERE key = ?`, osAgnosticSpeciesMigrationKey).Scan(&done)
	if err == nil && done == "done" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check %s migration: %w", osAgnosticSpeciesMigrationKey, err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin %s migration: %w", osAgnosticSpeciesMigrationKey, err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback() //nolint:errcheck // best-effort rollback on error
		}
	}()

	hostRe, err := buildVictimHostRegexTx(ctx, tx)
	if err != nil {
		return err
	}

	polluted, err := findOSPollutedPersonalitiesTx(ctx, tx, hostRe)
	if err != nil {
		return err
	}
	for _, hash := range polluted {
		const resetQ = `
			UPDATE personalities
			SET roast = '', dignity_score = '', signature_move = '',
			    llm_status = 'pending', llm_attempts = 0, llm_next_retry = 0
			WHERE hash = ?`
		if _, err = tx.ExecContext(ctx, resetQ, hash); err != nil {
			return fmt.Errorf("requeue polluted personality %s: %w", hash, err)
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM personality_env_roasts WHERE personality_hash = ?`, hash); err != nil {
			return fmt.Errorf("clear stale env roasts for %s: %w", hash, err)
		}
	}

	if _, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO master_meta (key, value) VALUES (?, 'done')`, osAgnosticSpeciesMigrationKey); err != nil {
		return fmt.Errorf("mark %s migration done: %w", osAgnosticSpeciesMigrationKey, err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit %s migration: %w", osAgnosticSpeciesMigrationKey, err)
	}
	return nil
}

func buildVictimHostRegexTx(ctx context.Context, tx *sql.Tx) (*regexp.Regexp, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT hostname FROM sessions WHERE LENGTH(hostname) >= 3`)
	if err != nil {
		return nil, fmt.Errorf("list victim hostnames: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var quoted []string
	for rows.Next() {
		var host string
		if scanErr := rows.Scan(&host); scanErr != nil {
			return nil, scanErr
		}
		host = strings.TrimSpace(host)
		if len(host) >= 3 {
			quoted = append(quoted, regexp.QuoteMeta(host))
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(quoted) == 0 {
		return nil, nil //nolint:nilnil // no hostnames recorded yet
	}
	return regexp.Compile(`(?i)\b(` + strings.Join(quoted, "|") + `)\b`)
}

func findOSPollutedPersonalitiesTx(ctx context.Context, tx *sql.Tx, hostRe *regexp.Regexp) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT hash, name, latin_name, archetype, roast, dignity_score, signature_move
		FROM personalities
		WHERE llm_status != 'static'`)
	if err != nil {
		return nil, fmt.Errorf("scan personalities for victim OS leaks: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var polluted []string
	for rows.Next() {
		var hash, name, latin, arch, roast, dignity, move string
		if scanErr := rows.Scan(&hash, &name, &latin, &arch, &roast, &dignity, &move); scanErr != nil {
			return nil, scanErr
		}
		combined := strings.Join([]string{name, latin, arch, roast, dignity, move}, " ")
		if victimOSMentionRe.MatchString(combined) || (hostRe != nil && hostRe.MatchString(combined)) {
			polluted = append(polluted, hash)
		}
	}
	return polluted, rows.Err()
}
