package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/humanoid"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/badges"
	"k8s.io/klog/v2"
)

const humanoidBackfillVersionKey = "humanoid_v1"

func ensureHumanoidColumns(ctx context.Context, db *sql.DB) error {
	cols, err := listTableColumns(ctx, db, "sessions")
	if err != nil {
		return err
	}
	for _, col := range []struct {
		name string
		ddl  string
	}{
		{"keystrokes_json", `ALTER TABLE sessions ADD COLUMN keystrokes_json TEXT NOT NULL DEFAULT ''`},
		{"humanoid_score", `ALTER TABLE sessions ADD COLUMN humanoid_score INTEGER NOT NULL DEFAULT 0`},
		{"humanoid_signals", `ALTER TABLE sessions ADD COLUMN humanoid_signals TEXT NOT NULL DEFAULT ''`},
	} {
		if !cols[col.name] {
			if _, err := db.ExecContext(ctx, col.ddl); err != nil {
				return fmt.Errorf("migrate sessions.%s: %w", col.name, err)
			}
		}
	}
	return nil
}

func marshalKeystrokes(ks *ingest.KeystrokeStats) string {
	if ks == nil {
		return ""
	}
	raw, err := json.Marshal(ks)
	if err != nil {
		return ""
	}
	return string(raw)
}

func unmarshalKeystrokes(raw string) *ingest.KeystrokeStats {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var ks ingest.KeystrokeStats
	if err := json.Unmarshal([]byte(raw), &ks); err != nil {
		return nil
	}
	return &ks
}

func marshalHumanoidSignals(signals []string) string {
	if len(signals) == 0 {
		return ""
	}
	raw, err := json.Marshal(signals)
	if err != nil {
		return ""
	}
	return string(raw)
}

func unmarshalHumanoidSignals(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var signals []string
	if err := json.Unmarshal([]byte(raw), &signals); err != nil {
		return nil
	}
	return signals
}

// backfillHumanoid evaluates existing interactive sessions once when the
// humanoid classifier version advances so historical human sessions receive
// scores, signals, and the HUMANOID badge.
func (s *Store) backfillHumanoid(ctx context.Context) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin humanoid backfill: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback() //nolint:errcheck // best-effort rollback on error
		}
	}()

	var marker string
	err = tx.QueryRowContext(ctx, `SELECT value FROM master_meta WHERE key = ?`, humanoidBackfillVersionKey).Scan(&marker)
	if err == nil {
		return tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check humanoid backfill marker: %w", err)
	}
	err = nil

	ids, err := listSessionIDsTx(ctx, tx, `
		SELECT id FROM sessions
		WHERE command_count > 0
		  AND login_command = ''
		  AND auth_method NOT LIKE 'http%'
		  AND auth_method NOT LIKE 'https%'
		  AND auth_method NOT LIKE 'postgres%'
		  AND auth_method NOT LIKE 'pgsql%'
		  AND auth_method NOT LIKE 'docker%'
		  AND auth_method NOT LIKE 'styx%'`)
	if err != nil {
		return fmt.Errorf("list sessions for humanoid backfill: %w", err)
	}

	flagged := 0
	for _, id := range ids {
		bundle, loadErr := loadCombinedBundleTx(ctx, tx, id)
		if loadErr != nil {
			return loadErr
		}
		res := humanoid.Evaluate(bundle)
		if res.Score == 0 && len(res.Signals) == 0 {
			continue
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE sessions SET humanoid_score = ?, humanoid_signals = ? WHERE id = ?`,
			res.Score, marshalHumanoidSignals(res.Signals), id,
		)
		if err != nil {
			return fmt.Errorf("update humanoid session %s: %w", id, err)
		}
		if res.IsHumanoid {
			flagged++
			_, err = tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO session_badges (session_id, badge) VALUES (?, ?)`,
				id, badges.BadgeHumanoid,
			)
			if err != nil {
				return fmt.Errorf("insert humanoid badge %s: %w", id, err)
			}
		}
	}

	if _, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO master_meta (key, value) VALUES (?, 'done')`, humanoidBackfillVersionKey); err != nil {
		return fmt.Errorf("mark humanoid backfill done: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit humanoid backfill: %w", err)
	}
	if flagged > 0 {
		klog.Infof("humanoid backfill flagged %d of %d earlier interactive sessions", flagged, len(ids))
	}
	return nil
}

// SessionDroppedFilesBatch returns dropped non-read files (sha256 + path) for
// each session ID, used to enrich the /humans listing just like /bots.
func (s *Store) SessionDroppedFilesBatch(ctx context.Context, ids []string) (map[string][]PersonalityFile, error) {
	out := make(map[string][]PersonalityFile, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	marks := make([]string, len(ids))
	args := make([]any, 0, len(ids)+1)
	for i, id := range ids {
		marks[i] = "?"
		args = append(args, id)
	}
	args = append(args, minListedSampleSize)
	//nolint:gosec // marks contains only "?" placeholders
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT r.session_id, sm.sha256, MIN(r.path)
		FROM sample_refs r
		JOIN samples sm ON sm.sha256 = r.sha256
		WHERE r.session_id IN (`+strings.Join(marks, ",")+`)
		  AND r.op != 'read' AND sm.size >= ?
		GROUP BY r.session_id, sm.sha256
		ORDER BY MAX(r.ts) DESC, sm.sha256 ASC`, args...)
	if err != nil {
		return nil, fmt.Errorf("list session dropped files: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	for rows.Next() {
		var sid string
		var file PersonalityFile
		if err := rows.Scan(&sid, &file.SHA256, &file.Path); err != nil {
			return nil, fmt.Errorf("scan session dropped file: %w", err)
		}
		out[sid] = append(out[sid], file)
	}
	return out, rows.Err()
}
