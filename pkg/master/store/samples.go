package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
)

// minListedSampleSize is the smallest file, in bytes, that file listings and
// dropped-file counts include. Smaller files are empty touches or one-line
// echoes, not payloads.
const minListedSampleSize = 16

// SampleHoneypot records how many distinct sessions dropped a sample on one
// virtual honeypot.
type SampleHoneypot struct {
	Hostname string
	Env      string
	OS       string
	Count    int
}

// ListSamples returns up to limit captured samples ordered newest first.
func (s *Store) ListSamples(ctx context.Context, limit int) ([]SampleView, error) {
	return s.ListSamplesFiltered(ctx, SampleFilter{Limit: limit})
}

// NoShape is the SampleFilter.Shape of files without a malecule.
const NoShape = "none"

// SampleFilter selects dropped files. The zero value selects every one.
type SampleFilter struct {
	Since   time.Time // first seen at or after
	Outcome string    // "hostile", "suspicious", "benign" or "pending"
	Query   string    // text in the hash, file type, path, command, verdict or report
	Shape   string    // the malecule's atomdrift.MoleculeShape, or NoShape
	Limit   int
	Offset  int
}

// ListSamplesFiltered lists the unique captured files f selects, newest first.
func (s *Store) ListSamplesFiltered(ctx context.Context, f SampleFilter) ([]SampleView, error) {
	out, err := s.queryFilteredSampleRows(ctx, f)
	if err != nil {
		return nil, err
	}
	if err := s.loadSampleSources(ctx, out); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].RefCount = out[i].TotalDrops
	}
	return out, nil
}

// where returns the conditions f puts on samples sm, and their arguments.
func (f *SampleFilter) where() (conds string, args []any) {
	where := []string{"sm.size >= ?", "EXISTS (SELECT 1 FROM sample_refs r WHERE r.sha256 = sm.sha256 AND r.op != 'read')"}
	args = []any{minListedSampleSize}

	if !f.Since.IsZero() {
		where = append(where, "sm.first_seen >= ?")
		args = append(args, f.Since.Unix())
	}
	switch f.Shape {
	case "":
	case NoShape:
		where = append(where, "sm.shape = ''")
	default:
		where = append(where, "sm.shape = ?")
		args = append(args, f.Shape)
	}

	switch strings.ToLower(strings.TrimSpace(f.Outcome)) {
	case "hostile":
		where = append(where, `(sm.verdict LIKE '%"severity":"hostile"%' OR sm.verdict LIKE '%"label":"bad"%')`)
	case "suspicious":
		where = append(where, `(sm.verdict LIKE '%"severity":"suspicious"%' OR sm.verdict LIKE '%"severity":"dual-use"%')`)
	case "benign":
		where = append(where, `(sm.verdict LIKE '%"severity":"benign"%' OR sm.verdict LIKE '%"label":"good"%')`)
	case "pending":
		where = append(where, `(sm.verdict = '' OR sm.verdict LIKE '%"status":"unanalyzed"%' OR sm.verdict LIKE '%"status":"unavailable"%')`)
	default:
	}

	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		where = append(where, `(sm.sha256 LIKE ? OR sm.file_type LIKE ? OR sm.verdict LIKE ? OR sm.report_json LIKE ? OR sm.sha256 IN (
			SELECT r.sha256 FROM sample_refs r WHERE r.op != 'read' AND (r.path LIKE ? OR r.command LIKE ?)
		))`)
		args = append(args, like, like, like, like, like, like)
	}
	return strings.Join(where, " AND "), args
}

func (s *Store) queryFilteredSampleRows(ctx context.Context, f SampleFilter) ([]SampleView, error) {
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where, args := f.where()

	// Walking idx_samples_first_seen lets SQLite stop after one page. Reference
	// counts are left to loadSampleSources, which needs them only for that page.
	//nolint:gosec // where holds fixed SQL fragments
	listSQL := `
		SELECT sm.sha256, sm.size, sm.first_seen, sm.verdict, sm.file_type,
		       sm.llm_desc, sm.llm_status, sm.llm_attempts, 0,
		       sm.report_json, sm.report_fetched_at
		FROM samples sm
		WHERE ` + where + `
		ORDER BY sm.first_seen DESC, sm.sha256 LIMIT ? OFFSET ?`
	args = append(args, limit, max(f.Offset, 0))

	rows, err := s.rdb.QueryContext(ctx, listSQL, args...)
	if err != nil {
		return nil, fmt.Errorf("list samples: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	return scanSampleViews(rows)
}

// GetSample loads one full dropped-file dossier by SHA-256 hex digest.
func (s *Store) GetSample(ctx context.Context, sha256Hex string) (*SampleView, error) {
	sha := strings.ToLower(strings.TrimSpace(sha256Hex))
	var sv SampleView
	var firstSec, reportSec int64
	var reportJSON string
	err := s.rdb.QueryRowContext(ctx, `
		SELECT sm.sha256, sm.size, sm.first_seen, sm.verdict, sm.file_type,
		       sm.llm_desc, sm.llm_status, sm.llm_attempts, COUNT(DISTINCT r.session_id),
		       sm.report_json, sm.report_fetched_at
		FROM samples sm
		LEFT JOIN sample_refs r ON r.sha256 = sm.sha256 AND r.op != 'read'
		WHERE sm.sha256 = ?
		GROUP BY sm.sha256`, sha).Scan(
		&sv.SHA256, &sv.Size, &firstSec, &sv.Verdict, &sv.FileType,
		&sv.LLMDesc, &sv.LLMStatus, &sv.LLMAttempts, &sv.RefCount,
		&reportJSON, &reportSec,
	)
	if err != nil {
		return nil, fmt.Errorf("get sample %s: %w", sha, err)
	}
	sv.FirstSeen = time.Unix(firstSec, 0).UTC()
	if reportSec > 0 {
		sv.ReportFetchedAt = time.Unix(reportSec, 0).UTC()
	}
	sv.Report = atomdrift.ParseReportSummary(reportJSON)
	populateVerdictFields(&sv)
	return s.enrichSampleView(ctx, &sv, 100)
}

// SaveSampleReport caches a distilled Atomdrift report (or records a checked
// timestamp when report is nil) for sha256Hex.
func (s *Store) SaveSampleReport(ctx context.Context, sha256Hex string, report *atomdrift.ReportSummary, fetchedAt time.Time) error {
	sha := strings.ToLower(strings.TrimSpace(sha256Hex))
	if sha == "" {
		return nil
	}
	raw, shape := "", ""
	if report != nil {
		b, err := json.Marshal(report)
		if err != nil {
			return fmt.Errorf("marshal sample report %s: %w", sha, err)
		}
		raw, shape = string(b), atomdrift.MoleculeShape(report.Molecule)
	}
	if fetchedAt.IsZero() {
		fetchedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE samples SET report_json = ?, report_fetched_at = ?, shape = ?
		WHERE sha256 = ?`, raw, fetchedAt.UTC().Unix(), shape, sha)
	if err != nil {
		return fmt.Errorf("save sample report %s: %w", sha, err)
	}
	return nil
}

// RecordSampleReportAttempt notes a failed report fetch so that the sample
// waits its turn again instead of being retried ahead of every other one. Any
// report cached earlier is kept.
func (s *Store) RecordSampleReportAttempt(ctx context.Context, sha256Hex string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE samples SET report_fetched_at = ? WHERE sha256 = ?`,
		at.UTC().Unix(), strings.ToLower(strings.TrimSpace(sha256Hex)))
	if err != nil {
		return fmt.Errorf("record sample report attempt %s: %w", sha256Hex, err)
	}
	return nil
}

// ListSamplesNeedingReport returns SHA-256 digests of listed samples whose
// cached Atomdrift report is missing or older than reportTTL (or missTTL for
// prior 404 misses), prioritizing never-fetched samples newest first.
func (s *Store) ListSamplesNeedingReport(ctx context.Context, reportTTL, missTTL time.Duration, limit int) ([]string, error) {
	if limit <= 0 || limit > 100 {
		limit = 5
	}
	now := time.Now().UTC()
	hitCutoff := now.Add(-reportTTL).Unix()
	missCutoff := now.Add(-missTTL).Unix()
	return s.listDistinctStrings(ctx, `
		SELECT sm.sha256
		FROM samples sm
		WHERE sm.size >= ?
		  AND sm.report_fetched_at <= ?
		  AND (
		    sm.report_fetched_at = 0
		    OR (sm.report_json != '' AND sm.report_fetched_at <= ?)
		    OR (sm.report_json = '' AND sm.report_fetched_at <= ?)
		  )
		ORDER BY sm.report_fetched_at ASC, sm.first_seen DESC
		LIMIT ?`, minListedSampleSize, max(hitCutoff, missCutoff), hitCutoff, missCutoff, limit)
}

// ListSamplesByHoneypot returns unique files dropped on a specific honeypot.
func (s *Store) ListSamplesByHoneypot(ctx context.Context, sensor, hostname, env string, limit int) ([]SampleView, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	out, err := s.queryHoneypotSampleRows(ctx, sensor, hostname, env, limit)
	if err != nil {
		return nil, err
	}
	if err := s.loadSampleSources(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) queryHoneypotSampleRows(ctx context.Context, sensor, hostname, env string, limit int) ([]SampleView, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sm.sha256, sm.size, sm.first_seen, sm.verdict, sm.file_type,
		       sm.llm_desc, sm.llm_status, sm.llm_attempts, d.sessions,
		       sm.report_json, sm.report_fetched_at
		FROM (
			SELECT r.sha256, COUNT(DISTINCT r.session_id) AS sessions, MAX(r.ts) AS last_ts
			FROM sessions s
			JOIN sample_refs r ON r.session_id = s.id
			WHERE (? = '' OR s.sensor = ?)
			  AND s.hostname = ?
			  AND (? = '' OR s.env = ?)
			  AND r.op != 'read'
			GROUP BY r.sha256
		) d
		JOIN samples sm ON sm.sha256 = d.sha256
		WHERE sm.size >= ?
		ORDER BY d.last_ts DESC, sm.sha256
		LIMIT ?`, sensor, sensor, hostname, env, env, minListedSampleSize, limit)
	if err != nil {
		return nil, fmt.Errorf("list honeypot samples: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	return scanSampleViews(rows)
}

// ListSamplesBySession returns enriched metadata for unique files dropped
// during one session (excluding read-only accesses and deduplicating repeated
// writes of the same SHA-256).
func (s *Store) ListSamplesBySession(ctx context.Context, sessionID string) ([]SampleView, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sm.sha256, sm.size, r.ts, sm.verdict, sm.file_type,
		       sm.llm_desc, sm.llm_status, sm.llm_attempts,
		       sm.report_json, sm.report_fetched_at,
		       r.op, r.path, r.command
		FROM sample_refs r
		JOIN samples sm ON sm.sha256 = r.sha256
		WHERE r.session_id = ? AND r.op != 'read'
		ORDER BY r.id ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("list session sample views %s: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []SampleView
	bySHA := make(map[string]int)
	seenPath := make(map[string]map[string]bool)
	seenCmd := make(map[string]map[string]bool)
	for rows.Next() {
		var sv SampleView
		var tsSec, reportSec int64
		var reportJSON, op, p, cmd string
		scanErr := rows.Scan(
			&sv.SHA256, &sv.Size, &tsSec, &sv.Verdict, &sv.FileType,
			&sv.LLMDesc, &sv.LLMStatus, &sv.LLMAttempts,
			&reportJSON, &reportSec,
			&op, &p, &cmd,
		)
		if scanErr != nil {
			return nil, scanErr
		}
		idx, exists := bySHA[sv.SHA256]
		if !exists {
			sv.FirstSeen = time.Unix(tsSec, 0).UTC()
			if reportSec > 0 {
				sv.ReportFetchedAt = time.Unix(reportSec, 0).UTC()
			}
			sv.Report = atomdrift.ParseReportSummary(reportJSON)
			sv.RefCount = 1
			populateVerdictFields(&sv)
			idx = len(out)
			bySHA[sv.SHA256] = idx
			seenPath[sv.SHA256] = make(map[string]bool)
			seenCmd[sv.SHA256] = make(map[string]bool)
			out = append(out, sv)
		} else {
			out[idx].RefCount++
		}
		if p != "" && !seenPath[sv.SHA256][p] {
			seenPath[sv.SHA256][p] = true
			out[idx].Paths = append(out[idx].Paths, p)
			out[idx].Refs = append(out[idx].Refs, StatRow{Label: p, Sublabel: sessionID, Extra: cmd, Count: 1})
		}
		if cmd != "" && !seenCmd[sv.SHA256][cmd] {
			seenCmd[sv.SHA256][cmd] = true
			out[idx].Commands = append(out[idx].Commands, cmd)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.loadSampleHoneypots(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// maxSamplePaths bounds the drop paths shown for one sample.
const maxSamplePaths = 8

// loadSampleSources fills in where each sample was dropped, for a whole page
// of samples at once.
func (s *Store) loadSampleSources(ctx context.Context, views []SampleView) error {
	if err := s.loadSampleHoneypots(ctx, views); err != nil {
		return err
	}
	return s.loadSamplePaths(ctx, views)
}

// indexSamples maps each view's digest to its position and encodes the digests
// as a JSON array for json_each.
func indexSamples(views []SampleView) (byHash map[string]int, hashes string, err error) {
	byHash = make(map[string]int, len(views))
	list := make([]string, len(views))
	for i := range views {
		byHash[views[i].SHA256] = i
		list[i] = views[i].SHA256
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return nil, "", fmt.Errorf("encode sample hashes: %w", err)
	}
	return byHash, string(raw), nil
}

func (s *Store) loadSampleHoneypots(ctx context.Context, views []SampleView) error {
	byHash, hashes, err := indexSamples(views)
	if err != nil {
		return err
	}
	// Reducing references to distinct sessions first matters: one looping bot
	// can record tens of thousands of references to a sample in one session.
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT r.sha256, s.hostname, s.env, MAX(s.os), COUNT(*)
		FROM (
			SELECT DISTINCT sha256, session_id FROM sample_refs
			WHERE sha256 IN (SELECT value FROM json_each(?)) AND op != 'read'
		) r
		JOIN sessions s ON s.id = r.session_id
		GROUP BY r.sha256, s.hostname, s.env
		ORDER BY r.sha256, COUNT(*) DESC, s.hostname ASC`, hashes)
	if err != nil {
		return fmt.Errorf("list sample honeypots: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	for rows.Next() {
		var sha string
		var hp SampleHoneypot
		if err := rows.Scan(&sha, &hp.Hostname, &hp.Env, &hp.OS, &hp.Count); err != nil {
			return fmt.Errorf("scan sample honeypot: %w", err)
		}
		label := hp.Hostname
		if hp.OS != "" {
			label = hp.Hostname + " (" + hp.OS + ")"
		}
		sv := &views[byHash[sha]]
		sv.HoneypotCounts = append(sv.HoneypotCounts, hp)
		sv.Honeypots = append(sv.Honeypots, label)
		sv.TotalDrops += hp.Count
	}
	return rows.Err()
}

func (s *Store) loadSamplePaths(ctx context.Context, views []SampleView) error {
	byHash, hashes, err := indexSamples(views)
	if err != nil {
		return err
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT DISTINCT sha256, path FROM sample_refs
		WHERE sha256 IN (SELECT value FROM json_each(?)) AND op != 'read' AND path != ''`, hashes)
	if err != nil {
		return fmt.Errorf("list sample paths: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	for rows.Next() {
		var sha, p string
		if err := rows.Scan(&sha, &p); err != nil {
			return fmt.Errorf("scan sample path: %w", err)
		}
		if sv := &views[byHash[sha]]; len(sv.Paths) < maxSamplePaths {
			sv.Paths = append(sv.Paths, p)
		}
	}
	return rows.Err()
}

// enrichSampleView returns sv with its sources, latest references, and commands.
func (s *Store) enrichSampleView(ctx context.Context, sv *SampleView, maxRefs int) (*SampleView, error) {
	views := []SampleView{*sv}
	if err := s.loadSampleSources(ctx, views); err != nil {
		return nil, err
	}
	out := &views[0]
	const refQ = `
		SELECT COALESCE(NULLIF(r.path, ''), r.op), r.session_id,
		       COALESCE(s.hostname || ' (' || s.os || ') · ' || s.remote_ip, ''), r.n
		FROM (
			SELECT session_id, path, MIN(op) AS op, COUNT(*) AS n, MAX(id) AS last_id
			FROM sample_refs
			WHERE sha256 = ? AND op != 'read'
			GROUP BY session_id, path
			ORDER BY last_id DESC LIMIT ?
		) r
		LEFT JOIN sessions s ON s.id = r.session_id
		ORDER BY r.last_id DESC`
	if refs, err := s.queryStatRows(ctx, refQ, sv.SHA256, maxRefs); err == nil {
		out.Refs = refs
	}
	const cmdQ = `SELECT DISTINCT command FROM sample_refs WHERE sha256 = ? AND op != 'read' AND command != '' LIMIT 6`
	if cmds, err := s.listDistinctStrings(ctx, cmdQ, sv.SHA256); err == nil {
		out.Commands = cmds
	}
	return out, nil
}

func scanSampleViews(rows *sql.Rows) ([]SampleView, error) {
	var out []SampleView
	for rows.Next() {
		var sv SampleView
		var firstSec, reportSec int64
		var reportJSON string
		scanErr := rows.Scan(
			&sv.SHA256, &sv.Size, &firstSec, &sv.Verdict, &sv.FileType,
			&sv.LLMDesc, &sv.LLMStatus, &sv.LLMAttempts, &sv.RefCount,
			&reportJSON, &reportSec,
		)
		if scanErr != nil {
			return nil, scanErr
		}
		sv.FirstSeen = time.Unix(firstSec, 0).UTC()
		if reportSec > 0 {
			sv.ReportFetchedAt = time.Unix(reportSec, 0).UTC()
		}
		sv.Report = atomdrift.ParseReportSummary(reportJSON)
		populateVerdictFields(&sv)
		out = append(out, sv)
	}
	return out, rows.Err()
}

func populateVerdictFields(sv *SampleView) {
	v := atomdrift.ParseVerdict(sv.Verdict)
	if v == nil {
		sv.Outcome = "pending"
	} else {
		sv.Outcome = v.Outcome()
		sv.Reason = v.Description()
		sv.Findings = v.Findings
		if d := strings.TrimSpace(v.Desc); d != "" {
			sv.AtomdriftReason = d
		} else if r := strings.TrimSpace(v.Reason); r != "" {
			sv.AtomdriftReason = r
		}
	}
	if sv.Report != nil && strings.TrimSpace(sv.Report.LLMReason) != "" {
		sv.AtomdriftReason = strings.TrimSpace(sv.Report.LLMReason)
		if v == nil || strings.TrimSpace(v.Reason) == "" {
			sv.Reason = sv.AtomdriftReason
		}
	}
	var combined []atomdrift.Trait
	if sv.Report != nil && len(sv.Report.TopTraits) > 0 {
		combined = append(combined, sv.Report.TopTraits...)
	}
	for _, f := range sv.Findings {
		combined = append(combined, atomdrift.Trait{
			ID:   f.ID,
			Desc: f.Desc,
			Crit: f.Crit,
		})
	}
	sv.SummaryTraits = atomdrift.RankTraits(combined, 3)
}
