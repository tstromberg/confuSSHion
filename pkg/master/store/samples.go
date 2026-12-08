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
	return s.ListSamplesFiltered(ctx, "", "", limit, 0)
}

// ListSamplesFiltered lists unique captured files filtered by verdict outcome
// ("hostile", "suspicious", "benign", "pending") and optional search query
// matching hash, file type, path, or Beamline verdict text.
func (s *Store) ListSamplesFiltered(ctx context.Context, outcomeFilter, query string, limit, offset int) ([]SampleView, error) {
	out, err := s.queryFilteredSampleRows(ctx, outcomeFilter, query, limit, offset)
	if err != nil {
		return nil, err
	}
	for i := range out {
		s.enrichSampleView(ctx, &out[i], 6)
	}
	return out, nil
}

func (s *Store) queryFilteredSampleRows(ctx context.Context, outcomeFilter, query string, limit, offset int) ([]SampleView, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset = max(offset, 0)

	where := []string{"sm.size >= ?"}
	args := []any{minListedSampleSize}

	switch strings.ToLower(strings.TrimSpace(outcomeFilter)) {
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

	if q := strings.TrimSpace(query); q != "" {
		like := "%" + q + "%"
		where = append(where, `(sm.sha256 LIKE ? OR sm.file_type LIKE ? OR sm.verdict LIKE ? OR sm.report_json LIKE ? OR EXISTS (
			SELECT 1 FROM sample_refs r WHERE r.sha256 = sm.sha256 AND r.op != 'read' AND (r.path LIKE ? OR r.command LIKE ?)
		))`)
		args = append(args, like, like, like, like, like, like)
	}

	var sb strings.Builder
	sb.WriteString(`
		SELECT sm.sha256, sm.size, sm.first_seen, sm.verdict, sm.file_type,
		       sm.llm_desc, sm.llm_status, sm.llm_attempts, COUNT(DISTINCT r.session_id),
		       sm.report_json, sm.report_fetched_at
		FROM samples sm
		JOIN sample_refs r ON r.sha256 = sm.sha256 AND r.op != 'read'`)
	if len(where) > 0 {
		sb.WriteString(" WHERE ")
		sb.WriteString(strings.Join(where, " AND "))
	}
	sb.WriteString(" GROUP BY sm.sha256 ORDER BY sm.first_seen DESC LIMIT ? OFFSET ?")
	args = append(args, limit, offset)

	rows, err := s.rdb.QueryContext(ctx, sb.String(), args...)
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
	s.enrichSampleView(ctx, &sv, 100)
	return &sv, nil
}

// SaveSampleReport caches a distilled Atomdrift report (or records a checked
// timestamp when report is nil) for sha256Hex.
func (s *Store) SaveSampleReport(ctx context.Context, sha256Hex string, report *atomdrift.ReportSummary, fetchedAt time.Time) error {
	sha := strings.ToLower(strings.TrimSpace(sha256Hex))
	if sha == "" {
		return nil
	}
	raw := ""
	if report != nil {
		b, err := json.Marshal(report)
		if err != nil {
			return fmt.Errorf("marshal sample report %s: %w", sha, err)
		}
		raw = string(b)
	}
	if fetchedAt.IsZero() {
		fetchedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE samples SET report_json = ?, report_fetched_at = ?
		WHERE sha256 = ?`, raw, fetchedAt.UTC().Unix(), sha)
	if err != nil {
		return fmt.Errorf("save sample report %s: %w", sha, err)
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
		  AND (
		    sm.report_fetched_at = 0
		    OR (sm.report_json != '' AND sm.report_fetched_at <= ?)
		    OR (sm.report_json = '' AND sm.report_fetched_at <= ?)
		  )
		ORDER BY sm.report_fetched_at ASC, sm.first_seen DESC
		LIMIT ?`, minListedSampleSize, hitCutoff, missCutoff, limit)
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
	for i := range out {
		s.enrichSampleView(ctx, &out[i], 4)
	}
	return out, nil
}

func (s *Store) queryHoneypotSampleRows(ctx context.Context, sensor, hostname, env string, limit int) ([]SampleView, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sm.sha256, sm.size, sm.first_seen, sm.verdict, sm.file_type,
		       sm.llm_desc, sm.llm_status, sm.llm_attempts, COUNT(DISTINCT r.session_id),
		       sm.report_json, sm.report_fetched_at
		FROM sample_refs r
		JOIN sessions s ON s.id = r.session_id
		JOIN samples sm ON sm.sha256 = r.sha256
		WHERE (? = '' OR s.sensor = ?)
		  AND s.hostname = ?
		  AND (? = '' OR s.env = ?)
		  AND r.op != 'read'
		  AND sm.size >= ?
		GROUP BY sm.sha256
		ORDER BY MAX(r.ts) DESC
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
	for i := range out {
		s.loadSampleHoneypots(ctx, &out[i])
	}
	return out, nil
}

func (s *Store) loadSampleHoneypots(ctx context.Context, sv *SampleView) {
	const hpQ = `
		SELECT s.hostname, s.env, MAX(s.os), COUNT(DISTINCT r.session_id)
		FROM sample_refs r
		JOIN sessions s ON s.id = r.session_id
		WHERE r.sha256 = ? AND r.op != 'read'
		GROUP BY s.hostname, s.env
		ORDER BY COUNT(DISTINCT r.session_id) DESC, s.hostname ASC`
	rows, err := s.rdb.QueryContext(ctx, hpQ, sv.SHA256)
	if err != nil {
		return
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var counts []SampleHoneypot
	var labels []string
	total := 0
	for rows.Next() {
		var hp SampleHoneypot
		if scanErr := rows.Scan(&hp.Hostname, &hp.Env, &hp.OS, &hp.Count); scanErr != nil {
			continue
		}
		total += hp.Count
		counts = append(counts, hp)
		label := hp.Hostname
		if hp.OS != "" {
			label = hp.Hostname + " (" + hp.OS + ")"
		}
		labels = append(labels, label)
	}
	if err := rows.Err(); err != nil {
		return
	}
	sv.HoneypotCounts = counts
	sv.Honeypots = labels
	sv.TotalDrops = total
}

func (s *Store) enrichSampleView(ctx context.Context, sv *SampleView, maxRefs int) {
	const refQ = `
		SELECT COALESCE(NULLIF(r.path, ''), r.op), r.session_id,
		       COALESCE(s.hostname || ' (' || s.os || ') · ' || s.remote_ip, ''), COUNT(*)
		FROM sample_refs r
		LEFT JOIN sessions s ON s.id = r.session_id
		WHERE r.sha256 = ? AND r.op != 'read'
		GROUP BY r.session_id, r.path
		ORDER BY MAX(r.id) DESC LIMIT ?`
	if refs, err := s.queryStatRows(ctx, refQ, sv.SHA256, maxRefs); err == nil {
		sv.Refs = refs
	}
	s.loadSampleHoneypots(ctx, sv)
	if paths, err := s.listDistinctStrings(ctx,
		`SELECT DISTINCT path FROM sample_refs WHERE sha256 = ? AND op != 'read' AND path != '' LIMIT 8`,
		sv.SHA256); err == nil {
		sv.Paths = paths
	}
	const cmdQ = `SELECT DISTINCT command FROM sample_refs WHERE sha256 = ? AND op != 'read' AND command != '' LIMIT 6`
	if cmds, err := s.listDistinctStrings(ctx, cmdQ, sv.SHA256); err == nil {
		sv.Commands = cmds
	}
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
