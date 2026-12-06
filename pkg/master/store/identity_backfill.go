package store

import (
	"context"
	"fmt"
)

const fullEvidenceIdentityBackfillKey = "full_evidence_identity_backfill_v1"

// QueueIdentityBackfill requeues all known species and encounter descriptions
// once per database. Their public fields stay visible until a new roast is
// saved. The worker only regenerates encounters after the species is ready.
func (s *Store) QueueIdentityBackfill(ctx context.Context) (species, encounters int64, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("begin identity backfill: %w", err)
	}
	defer func() { _ = tx.Rollback() }() //nolint:errcheck // no-op after commit

	marker, err := tx.ExecContext(ctx, `
		INSERT INTO master_meta (key, value) VALUES (?, 'queued')
		ON CONFLICT (key) DO NOTHING`, fullEvidenceIdentityBackfillKey)
	if err != nil {
		return 0, 0, fmt.Errorf("mark identity backfill: %w", err)
	}
	inserted, err := marker.RowsAffected()
	if err != nil {
		return 0, 0, fmt.Errorf("check identity backfill marker: %w", err)
	}
	if inserted == 0 {
		return 0, 0, nil
	}
	queuedSpecies, err := tx.ExecContext(ctx, `UPDATE personalities
		SET llm_status = 'pending', llm_attempts = 0, llm_next_retry = 0`)
	if err != nil {
		return 0, 0, fmt.Errorf("requeue species identities: %w", err)
	}
	queuedEncounters, err := tx.ExecContext(ctx, `UPDATE personality_env_roasts
		SET llm_status = 'pending', llm_attempts = 0, llm_next_retry = 0`)
	if err != nil {
		return 0, 0, fmt.Errorf("requeue encounter identities: %w", err)
	}
	species, err = queuedSpecies.RowsAffected()
	if err != nil {
		return 0, 0, fmt.Errorf("count queued species identities: %w", err)
	}
	encounters, err = queuedEncounters.RowsAffected()
	if err != nil {
		return 0, 0, fmt.Errorf("count queued encounter identities: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("commit identity backfill: %w", err)
	}
	return species, encounters, nil
}
