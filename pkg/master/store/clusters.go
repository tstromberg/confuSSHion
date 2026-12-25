package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"k8s.io/klog/v2"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
)

// SampleCluster is the dropped files that share a malecule shape: they do the
// same kinds of things, however their bytes differ.
type SampleCluster struct {
	Newest   time.Time // when the latest file was first seen
	Oldest   time.Time
	Shape    string
	Outcomes []OutcomeCount // most common first
	Latest   SampleView
	MinSize  int64
	MaxSize  int64
	Files    int
}

// OutcomeCount is how many files have a verdict outcome.
type OutcomeCount struct {
	Outcome string
	Count   int
}

// ListSampleClusters groups the files f selects by malecule shape, those with
// the newest file first or, with largest, those with the most files. f's Limit
// and Offset count clusters. unshaped is how many of the files have no
// malecule and so are in no cluster.
func (s *Store) ListSampleClusters(ctx context.Context, f SampleFilter, largest bool) (page []SampleCluster, unshaped int, err error) {
	clusters, unshaped, err := s.clusterSamples(ctx, f)
	if err != nil {
		return nil, 0, err
	}
	if largest {
		slices.SortStableFunc(clusters, func(a, b SampleCluster) int { return cmp.Compare(b.Files, a.Files) })
	}
	clusters = clusters[min(max(f.Offset, 0), len(clusters)):]
	if f.Limit > 0 && len(clusters) > f.Limit {
		clusters = clusters[:f.Limit]
	}

	latest := make([]SampleView, len(clusters))
	for i := range clusters {
		latest[i] = clusters[i].Latest
	}
	if err := s.loadSampleReports(ctx, latest); err != nil {
		return nil, 0, err
	}
	if err := s.loadSamplePaths(ctx, latest); err != nil {
		return nil, 0, err
	}
	for i := range clusters {
		clusters[i].Latest = latest[i]
	}
	return clusters, unshaped, nil
}

// clusterSamples returns every cluster of the files f selects, newest first.
// Latest holds only the file's digest.
func (s *Store) clusterSamples(ctx context.Context, f SampleFilter) (clusters []SampleCluster, unshaped int, err error) {
	where, args := f.where()
	//nolint:gosec // where holds fixed SQL fragments
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sm.shape, sm.sha256, sm.size, sm.first_seen, sm.verdict
		FROM samples sm
		WHERE `+where+`
		ORDER BY sm.first_seen DESC, sm.sha256`, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("cluster samples: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	byShape := map[string]int{}
	for rows.Next() {
		var shape, sha string
		var size, firstSec int64
		var verdict sql.RawBytes
		if err := rows.Scan(&shape, &sha, &size, &firstSec, &verdict); err != nil {
			return nil, 0, fmt.Errorf("scan clustered sample: %w", err)
		}
		if shape == "" {
			unshaped++
			continue
		}
		seen := time.Unix(firstSec, 0).UTC()
		i, ok := byShape[shape]
		if !ok {
			i = len(clusters)
			byShape[shape] = i
			clusters = append(clusters, SampleCluster{
				Shape: shape, Latest: SampleView{SHA256: sha}, Newest: seen, MinSize: size,
			})
		}
		c := &clusters[i]
		c.Files++
		c.Oldest = seen
		c.MinSize, c.MaxSize = min(c.MinSize, size), max(c.MaxSize, size)

		outcome := "pending"
		if v := atomdrift.ParseVerdict(string(verdict)); v != nil {
			outcome = v.Outcome()
		}
		if o := slices.IndexFunc(c.Outcomes, func(o OutcomeCount) bool { return o.Outcome == outcome }); o >= 0 {
			c.Outcomes[o].Count++
		} else {
			c.Outcomes = append(c.Outcomes, OutcomeCount{Outcome: outcome, Count: 1})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("cluster samples: %w", err)
	}
	for i := range clusters {
		slices.SortStableFunc(clusters[i].Outcomes, func(a, b OutcomeCount) int { return cmp.Compare(b.Count, a.Count) })
	}
	return clusters, unshaped, nil
}

// loadSampleReports fills in the file, verdict and report of each view.
func (s *Store) loadSampleReports(ctx context.Context, views []SampleView) error {
	byHash, hashes, err := indexSamples(views)
	if err != nil {
		return err
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sm.sha256, sm.size, sm.first_seen, sm.verdict, sm.file_type,
		       sm.llm_desc, sm.llm_status, sm.llm_attempts, 0,
		       sm.report_json, sm.report_fetched_at
		FROM samples sm WHERE sm.sha256 IN (SELECT value FROM json_each(?))`, hashes)
	if err != nil {
		return fmt.Errorf("load sample reports: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	loaded, err := scanSampleViews(rows)
	if err != nil {
		return fmt.Errorf("load sample reports: %w", err)
	}
	for i := range loaded {
		views[byHash[loaded[i].SHA256]] = loaded[i]
	}
	return nil
}

// addSampleShapes adds samples.shape and fills it in from the reports held.
func addSampleShapes(ctx context.Context, db *sql.DB) error {
	started := time.Now()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("migrate samples.shape: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // a no-op once committed
	if _, err := tx.ExecContext(ctx, `ALTER TABLE samples ADD COLUMN shape TEXT NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("migrate samples.shape: %w", err)
	}
	shapes, err := reportedShapes(ctx, tx)
	if err != nil {
		return fmt.Errorf("migrate samples.shape: %w", err)
	}
	for shape, hashes := range shapes {
		list, err := json.Marshal(hashes)
		if err != nil {
			return fmt.Errorf("migrate samples.shape: %w", err)
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE samples SET shape = ? WHERE sha256 IN (SELECT value FROM json_each(?))`, shape, string(list))
		if err != nil {
			return fmt.Errorf("migrate samples.shape: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("migrate samples.shape: %w", err)
	}
	klog.Infof("migrated samples.shape: %d shapes in %s", len(shapes), time.Since(started).Round(time.Millisecond))
	return nil
}

// reportedShapes maps each malecule shape in the cached reports to its files.
func reportedShapes(ctx context.Context, tx *sql.Tx) (map[string][]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT sha256, report_json FROM samples WHERE report_json != ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only query
	shapes := map[string][]string{}
	for rows.Next() {
		var sha, raw string
		if err := rows.Scan(&sha, &raw); err != nil {
			return nil, err
		}
		report := atomdrift.ParseReportSummary(raw)
		if report == nil {
			continue
		}
		if shape := atomdrift.MoleculeShape(report.Molecule); shape != "" {
			shapes[shape] = append(shapes[shape], sha)
		}
	}
	return shapes, rows.Err()
}
