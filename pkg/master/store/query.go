package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/humanoid"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/badges"
	"github.com/tstromberg/confuSSHion/pkg/master/fingerprint"
	"github.com/tstromberg/confuSSHion/pkg/openwebui"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
)

// GetSessionSummary returns the top-level session row and personality metadata
// without loading events, auth attempts, requests, samples, or badges.
func (s *Store) GetSessionSummary(ctx context.Context, id string) (*Session, error) {
	sess, err := s.getSessionByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		var canonicalID string
		lookupErr := s.rdb.QueryRowContext(ctx, `SELECT session_id FROM session_logins WHERE login_id = ? LIMIT 1`, id).Scan(&canonicalID)
		if lookupErr == nil && canonicalID != "" && canonicalID != id {
			sess, err = s.getSessionByID(ctx, canonicalID)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("get session %s: %w", id, err)
	}
	return sess, nil
}

// GetSession returns one session with all events, auth attempts, requests,
// samples, badges, merged SSH logins, and personality metadata. If id belongs
// to a login that was absorbed into a supersession, it resolves and returns the
// canonical supersession.
func (s *Store) GetSession(ctx context.Context, id string) (*Session, error) {
	sess, err := s.GetSessionSummary(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.loadSessionDetails(ctx, sess); err != nil {
		return nil, err
	}
	return sess, nil
}

func (s *Store) getSessionByID(ctx context.Context, id string) (*Session, error) {
	var sess Session
	var startSec, endSec int64
	var isNew int
	var keystrokesJSON, signalsJSON string
	err := s.rdb.QueryRowContext(ctx, `
		SELECT s.id, s.sensor, s.sid, s.connection_id, s.env, s.hostname, s.os, s.arch,
		       s.user, s.auth_user, s.auth_method, s.password, s.public_key, s.client_version,
		       s.remote_addr, s.remote_ip, s.local_addr, s.login_command,
		       s.start_time, s.end_time, s.duration_ms, s.llm_calls, s.login_count, s.rx_bytes, s.tx_bytes,
		       s.command_count, s.error_count, s.comedy_score,
		       s.personality_hash, s.exact_hash, s.opening_hash, s.is_new_species,
		       s.keystrokes_json, s.humanoid_score, s.humanoid_signals,
		       COALESCE(p.name, ''), COALESCE(p.latin_name, ''),
		       COALESCE(NULLIF(er.roast, ''), p.roast, ''),
		       COALESCE(p.dignity_score, ''), COALESCE(p.sightings, 0),
		       COALESCE(er.title, '')
		FROM sessions s
		LEFT JOIN personalities p ON p.hash = s.personality_hash
		LEFT JOIN personality_env_roasts er ON er.personality_hash = s.personality_hash AND er.env = s.env
		WHERE s.id = ?`, id).Scan(
		&sess.ID, &sess.Sensor, &sess.SID, &sess.ConnectionID, &sess.Env, &sess.Hostname, &sess.OS, &sess.Arch,
		&sess.User, &sess.AuthUser, &sess.AuthMethod, &sess.Password, &sess.PublicKey, &sess.ClientVersion,
		&sess.RemoteAddr, &sess.RemoteIP, &sess.LocalAddr, &sess.LoginCommand,
		&startSec, &endSec, &sess.DurationMS, &sess.LLMCalls, &sess.LoginCount, &sess.RXBytes, &sess.TXBytes,
		&sess.CommandCount, &sess.ErrorCount, &sess.ComedyScore,
		&sess.PersonalityHash, &sess.ExactHash, &sess.OpeningHash, &isNew,
		&keystrokesJSON, &sess.HumanoidScore, &signalsJSON,
		&sess.PersonalityName, &sess.PersonalityLatin, &sess.PersonalityRoast,
		&sess.PersonalityDignity, &sess.PersonalityCount, &sess.SessionTitle,
	)
	if err != nil {
		return nil, err
	}
	sess.StartTime = time.Unix(startSec, 0).UTC()
	if endSec > 0 {
		sess.EndTime = time.Unix(endSec, 0).UTC()
	}
	sess.IsNewSpecies = isNew != 0
	sess.Keystrokes = unmarshalKeystrokes(keystrokesJSON)
	sess.HumanoidSignals = unmarshalHumanoidSignals(signalsJSON)
	sess.IsHumanoid = sess.HumanoidScore >= humanoid.Threshold
	if sess.LoginCount <= 0 {
		sess.LoginCount = 1
	}
	if SessionProto(sess.AuthMethod) == "postgres" {
		sess.LoginCommand = pgsql.RedactRolePasswords(sess.LoginCommand)
	}
	return &sess, nil
}

func (s *Store) loadSessionDetails(ctx context.Context, sess *Session) error {
	var err error
	if sess.Events, err = s.listSessionEvents(ctx, sess.ID); err != nil {
		return err
	}
	if sess.Badges, err = s.listSessionBadges(ctx, sess.ID); err != nil {
		return err
	}
	if sess.AuthAttempts, err = s.listSessionAuth(ctx, sess); err != nil {
		return err
	}
	if sess.SSHRequests, err = s.listSessionRequests(ctx, sess.ID); err != nil {
		return err
	}
	if _, protected := openwebui.AuditSessionKind(sess.AuthMethod); protected {
		for i := range sess.Events {
			ev := &sess.Events[i]
			ev.Output = openwebui.AuditEvent(sess.AuthMethod, ev.Kind, ev.Output)
		}
		for i := range sess.SSHRequests {
			req := &sess.SSHRequests[i]
			if req.Type == "http-header" {
				req.Value = openwebui.AuditHeaderBlock(req.Value)
			}
		}
	}
	if sess.Samples, err = s.listSessionSamples(ctx, sess.ID); err != nil {
		return err
	}
	if views, vErr := s.ListSamplesBySession(ctx, sess.ID); vErr == nil {
		sess.SampleViews = views
	}
	if logins, lErr := s.listSessionLogins(ctx, sess.ID); lErr == nil {
		sess.Logins = logins
	}
	proto := SessionProto(sess.AuthMethod)
	if proto == "postgres" {
		for i := range sess.Events {
			ev := &sess.Events[i]
			ev.Input, ev.Output = auditPGEvent(ev.Kind, ev.Input, ev.Output)
		}
		for i := range sess.Logins {
			lg := &sess.Logins[i]
			lg.LoginCommand = pgsql.RedactRolePasswords(lg.LoginCommand)
		}
	}
	if proto == "postgres" || proto == "redis" {
		if proto == "redis" {
			sess.Redis = &ingest.RedisTranscriptStats{}
		}
		var errorCount int
		for _, ev := range sess.Events {
			if sess.Redis != nil && ev.Kind == "redis" {
				sess.Redis.Add(ev.Output)
			} else {
				errorCount += badges.EventErrorCount(ev)
			}
		}
		sess.CommandCount = fingerprint.CountCommands(&ingest.SessionBundle{
			SID: sess.SID, AuthMethod: sess.AuthMethod, LoginCommand: sess.LoginCommand, Events: sess.Events,
		})
		if sess.Redis != nil {
			sess.ErrorCount = errorCount + sess.Redis.ErrorReplies
		} else {
			sess.ErrorCount = max(sess.ErrorCount, errorCount)
		}
	}
	return nil
}

// auditPGEvent protects both SQL batches and login commands preserved as events.
func auditPGEvent(kind, input, output string) (string, string) {
	switch kind {
	case "sql", "exec", "login":
		return pgsql.RedactRolePasswords(input), pgsql.RedactRolePasswords(output)
	default:
		return input, output
	}
}

func (s *Store) listSessionLogins(ctx context.Context, sessionID string) ([]SessionLogin, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sensor, sid, login_id, connection_id, remote_addr, client_version,
		       login_command, start_time, end_time, duration_ms, rx_bytes, tx_bytes, llm_calls
		FROM session_logins
		WHERE session_id = ?
		ORDER BY start_time ASC, sid ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("list session logins %s: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []SessionLogin
	for rows.Next() {
		var lg SessionLogin
		var startSec, endSec int64
		scanErr := rows.Scan(
			&lg.Sensor, &lg.SID, &lg.LoginID, &lg.ConnectionID, &lg.RemoteAddr,
			&lg.ClientVersion, &lg.LoginCommand, &startSec, &endSec,
			&lg.DurationMS, &lg.RXBytes, &lg.TXBytes, &lg.LLMCalls,
		)
		if scanErr != nil {
			return nil, fmt.Errorf("scan session login: %w", scanErr)
		}
		lg.StartTime = time.Unix(startSec, 0).UTC()
		if endSec > 0 {
			lg.EndTime = time.Unix(endSec, 0).UTC()
		}
		out = append(out, lg)
	}
	return out, rows.Err()
}

func (s *Store) listSessionEvents(ctx context.Context, sessionID string) ([]ingest.Event, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT ts, kind, input, output, exit_code, login_sid
		FROM events WHERE session_id = ? ORDER BY ts ASC, id ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("list events %s: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []ingest.Event
	for rows.Next() {
		var ev ingest.Event
		var ts int64
		if err := rows.Scan(&ts, &ev.Kind, &ev.Input, &ev.Output, &ev.ExitCode, &ev.LoginSID); err != nil {
			return nil, fmt.Errorf("scan event: %w", err)
		}
		ev.TS = time.Unix(ts, 0).UTC()
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) listSessionBadges(ctx context.Context, sessionID string) ([]string, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT badge FROM session_badges WHERE session_id = ? ORDER BY badge ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("list badges %s: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []string
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) listSessionAuth(ctx context.Context, sess *Session) ([]ingest.AuthAttempt, error) {
	endSec := sess.EndTime.Unix()
	if endSec < sess.StartTime.Unix() {
		endSec = sess.StartTime.Unix()
	}
	winStart := sess.StartTime.Unix() - 15*60
	winEnd := endSec + 15*60

	rows, err := s.rdb.QueryContext(ctx, `
		SELECT local_id, ts, sid, remote_ip, user, method, secret, client_version, accepted
		FROM (
			SELECT id, local_id, ts, sid, remote_ip, user, method, secret, client_version, accepted
			FROM auth_attempts
			WHERE session_id = ?
			UNION
			SELECT id, local_id, ts, sid, remote_ip, user, method, secret, client_version, accepted
			FROM auth_attempts
			WHERE ? != '' AND sensor = ? AND hostname = ? AND sid = ?
			UNION
			SELECT id, local_id, ts, sid, remote_ip, user, method, secret, client_version, accepted
			FROM auth_attempts
			WHERE ? != '' AND remote_ip = ? AND ts BETWEEN ? AND ? AND hostname = ?
		)
		ORDER BY ts ASC, id ASC
		LIMIT 100`,
		sess.ID,
		sess.ConnectionID, sess.Sensor, sess.Hostname, sess.ConnectionID,
		sess.RemoteIP, sess.RemoteIP, winStart, winEnd, sess.Hostname,
	)
	if err != nil {
		return nil, fmt.Errorf("list session auth %s: %w", sess.ID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []ingest.AuthAttempt
	for rows.Next() {
		var att ingest.AuthAttempt
		var ts int64
		var acc int
		if err := rows.Scan(&att.LocalID, &ts, &att.SID, &att.RemoteIP, &att.User, &att.Method, &att.Secret, &att.ClientVersion, &acc); err != nil {
			return nil, err
		}
		att.TS = time.Unix(ts, 0).UTC()
		att.Accepted = acc != 0
		out = append(out, att)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 && (sess.User != "" || sess.Password != "" || sess.PublicKey != "") {
		secret := sess.Password
		if secret == "" && sess.PublicKey != "" {
			secret = sess.PublicKey
		}
		method := sess.AuthMethod
		if method == "" {
			method = "password"
		}
		out = append(out, ingest.AuthAttempt{
			TS:            sess.StartTime,
			SID:           sess.SID,
			RemoteIP:      sess.RemoteIP,
			User:          sess.User,
			Method:        method,
			Secret:        secret,
			ClientVersion: sess.ClientVersion,
			Accepted:      true,
		})
	}
	return out, nil
}

func (s *Store) listSessionRequests(ctx context.Context, sessionID string) ([]ingest.SSHRequest, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT ts, type, value, payload, want_reply
		FROM ssh_requests WHERE session_id = ? ORDER BY id ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("list ssh requests %s: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []ingest.SSHRequest
	for rows.Next() {
		var req ingest.SSHRequest
		var ts int64
		var want int
		if err := rows.Scan(&ts, &req.Type, &req.Value, &req.Payload, &want); err != nil {
			return nil, err
		}
		req.TS = time.Unix(ts, 0).UTC()
		req.WantReply = want != 0
		out = append(out, req)
	}
	return out, rows.Err()
}

func (s *Store) listSessionSamples(ctx context.Context, sessionID string) ([]ingest.Sample, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT r.ts, r.sha256, sm.size, r.op, r.path, r.command, sm.file_type, sm.verdict, r.login_sid
		FROM sample_refs r
		JOIN samples sm ON sm.sha256 = r.sha256
		WHERE r.session_id = ?
		ORDER BY r.id ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("list session samples %s: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []ingest.Sample
	for rows.Next() {
		var sm ingest.Sample
		var ts int64
		if err := rows.Scan(&ts, &sm.SHA256, &sm.Size, &sm.Op, &sm.Path, &sm.Command, &sm.FileType, &sm.Verdict, &sm.LoginSID); err != nil {
			return nil, err
		}
		sm.TS = time.Unix(ts, 0).UTC()
		out = append(out, sm)
	}
	return out, rows.Err()
}

// ListSessions returns sessions matching filter along with their badges and
// personality names (events are not loaded for list rows).
func (s *Store) ListSessions(ctx context.Context, filter *SessionFilter) ([]*Session, error) {
	if filter == nil {
		filter = &SessionFilter{}
	}
	out, err := s.querySessionRows(ctx, filter)
	if err != nil {
		return nil, err
	}
	if err := s.loadSessionBadgesBatch(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) loadSessionBadgesBatch(ctx context.Context, sessions []*Session) error {
	if len(sessions) == 0 {
		return nil
	}
	byID := make(map[string]*Session, len(sessions))
	marks := make([]string, 0, len(sessions))
	args := make([]any, 0, len(sessions))
	for _, sess := range sessions {
		byID[sess.ID] = sess
		marks = append(marks, "?")
		args = append(args, sess.ID)
	}
	//nolint:gosec // marks contains only "?" placeholders
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT session_id, badge FROM session_badges
		WHERE session_id IN (`+strings.Join(marks, ",")+`)
		ORDER BY session_id ASC, badge ASC`, args...)
	if err != nil {
		return fmt.Errorf("list session badges batch: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	for rows.Next() {
		var sid, badge string
		if err := rows.Scan(&sid, &badge); err != nil {
			return err
		}
		if sess := byID[sid]; sess != nil {
			sess.Badges = append(sess.Badges, badge)
		}
	}
	return rows.Err()
}

func (s *Store) querySessionRows(ctx context.Context, filter *SessionFilter) ([]*Session, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := max(filter.Offset, 0)

	var where []string
	var args []any

	if filter.Sensor != "" {
		where = append(where, "s.sensor = ?")
		args = append(args, filter.Sensor)
	}
	if clause := protoWhereClause("s", filter.Proto); clause != "" {
		where = append(where, clause)
	}
	if filter.IP != "" {
		where = append(where, "s.remote_ip = ?")
		args = append(args, filter.IP)
	}
	if filter.User != "" {
		where = append(where, "s.user = ?")
		args = append(args, filter.User)
	}
	if filter.Password != "" {
		where = append(where, "s.password = ?")
		args = append(args, filter.Password)
	}
	if filter.Cred != "" {
		u, p, ok := strings.Cut(filter.Cred, ":")
		if ok {
			where = append(where, "s.user = ? AND s.password = ?")
			args = append(args, u, p)
		}
	}
	if filter.Hostname != "" {
		where = append(where, "s.hostname = ?")
		args = append(args, filter.Hostname)
	}
	if filter.OS != "" {
		where = append(where, "(s.env = ? OR s.os = ?)")
		args = append(args, filter.OS, filter.OS)
	}
	if filter.Client != "" {
		where = append(where, "s.client_version = ?")
		args = append(args, filter.Client)
	}
	if filter.PersonalityHash != "" {
		where = append(where, "s.personality_hash = ?")
		args = append(args, filter.PersonalityHash)
	}
	if filter.Badge != "" {
		where = append(where, "EXISTS (SELECT 1 FROM session_badges b WHERE b.session_id = s.id AND b.badge = ?)")
		args = append(args, filter.Badge)
	}
	if filter.InterestingOnly {
		where = append(where, "(s.command_count > 0 OR EXISTS (SELECT 1 FROM sample_refs r WHERE r.session_id = s.id))")
	}
	if filter.UniqueSpecies {
		where = append(where, "s.id = p.best_session_id")
	}
	if filter.HumanoidOnly {
		where = append(where, "s.humanoid_score >= ?")
		args = append(args, humanoid.Threshold)
	}
	if q := sanitizeFTSQuery(filter.Query); q != "" {
		// Resolve the search once: the conditions below are evaluated again for
		// each listed row when counting repeats, and a match can span hundreds
		// of thousands of events.
		ids, err := s.listDistinctStrings(ctx, `SELECT DISTINCT session_id FROM events_fts WHERE events_fts MATCH ?`, q)
		if err != nil {
			return nil, fmt.Errorf("search events: %w", err)
		}
		if len(ids) == 0 {
			return nil, nil
		}
		matched, err := json.Marshal(ids)
		if err != nil {
			return nil, fmt.Errorf("encode search matches: %w", err)
		}
		where = append(where, "s.id IN (SELECT value FROM json_each(?))")
		args = append(args, string(matched))
	}

	var cond string
	if len(where) > 0 {
		cond = " WHERE " + strings.Join(where, " AND ")
	}
	dedupeMode := filter.Dedupe || filter.DedupeInputs
	byInputOnly := filter.DedupeInputs
	if dedupeMode &&
		filter.Sort != "funny" && filter.Sort != "score" &&
		filter.Sort != "duration" && filter.Sort != "errors" && filter.Sort != "human" {
		return s.querySessionRowsDedupeLatest(ctx, where, args, filter.UniqueSpecies, byInputOnly, limit, offset)
	}
	var sb strings.Builder
	repeats, dedupe := "1", ""
	if dedupeMode {
		pJoin := ""
		if filter.UniqueSpecies {
			pJoin = "\n\t\t\tLEFT JOIN personalities p ON p.hash = s.personality_hash"
		}
		partBy := "s.hostname, s.env, s.interaction_hash"
		partOrder := "s.start_time DESC, s.id"
		if byInputOnly {
			partBy = "CASE WHEN s.interaction_hash != '' THEN s.interaction_hash ELSE s.id END"
			switch filter.Sort {
			case "funny", "score":
				partOrder = "s.comedy_score DESC, s.start_time DESC, s.id"
			case "duration":
				partOrder = "s.duration_ms DESC, s.start_time DESC, s.id"
			case "errors":
				partOrder = "s.error_count DESC, s.start_time DESC, s.id"
			case "human":
				partOrder = "s.humanoid_score DESC, s.start_time DESC, s.id"
			default:
			}
		}
		sb.WriteString(`
		WITH matched AS (
			SELECT s.id AS id,
			       ROW_NUMBER() OVER (PARTITION BY ` + partBy + ` ORDER BY ` + partOrder + `) AS rn,
			       COUNT(*) OVER (PARTITION BY ` + partBy + `) AS repeats
			FROM sessions s` + pJoin + cond + `
		)`)
		repeats, dedupe, cond = "matched.repeats", " JOIN matched ON matched.id = s.id AND matched.rn = 1", ""
	}
	sb.WriteString(`
		SELECT s.id, s.sensor, s.sid, s.env, s.hostname, s.os, s.arch,
		       s.user, s.auth_method, s.password, s.client_version,
		       s.remote_ip, s.login_command, s.start_time, s.end_time,
		       s.duration_ms, s.llm_calls, s.login_count, s.command_count, s.error_count,
		       s.comedy_score, s.personality_hash, s.is_new_species,
		       s.humanoid_score, s.humanoid_signals,
		       COALESCE(p.name, ''), COALESCE(NULLIF(er.roast, ''), p.roast, ''),
		       COALESCE(p.sightings, 0), COALESCE(er.title, ''), ` + repeats + `
		FROM sessions s` + dedupe + `
		LEFT JOIN personalities p ON p.hash = s.personality_hash
		LEFT JOIN personality_env_roasts er ON er.personality_hash = s.personality_hash AND er.env = s.env` + cond)
	switch filter.Sort {
	case "funny", "score":
		sb.WriteString(" ORDER BY s.comedy_score DESC, s.start_time DESC")
	case "duration":
		sb.WriteString(" ORDER BY s.duration_ms DESC, s.start_time DESC")
	case "errors":
		sb.WriteString(" ORDER BY s.error_count DESC, s.start_time DESC")
	case "human":
		sb.WriteString(" ORDER BY s.humanoid_score DESC, s.start_time DESC")
	default:
		sb.WriteString(" ORDER BY s.start_time DESC")
	}
	sb.WriteString(" LIMIT ? OFFSET ?")
	args = append(args, limit, offset)

	rows, err := s.rdb.QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	return scanSessionListRows(rows)
}

func protoWhereClause(alias, rawProto string) string {
	col := alias + ".auth_method"
	switch NormalizeProto(rawProto) {
	case "ssh":
		return col + " != 'telnet' AND " + col + " NOT LIKE 'telnet/%' " +
			"AND " + col + " != 'http' AND " + col + " NOT LIKE 'http/%' " +
			"AND " + col + " != 'https' AND " + col + " NOT LIKE 'https/%' " +
			"AND " + col + " != 'postgres' AND " + col + " NOT LIKE 'postgres/%' " +
			"AND " + col + " != 'postgresql' AND " + col + " NOT LIKE 'postgresql/%' " +
			"AND " + col + " != 'pgsql' AND " + col + " NOT LIKE 'pgsql/%' " +
			"AND " + col + " != 'docker' AND " + col + " NOT LIKE 'docker/%' " +
			"AND " + col + " != 'styx' AND " + col + " NOT LIKE 'styx/%' " +
			"AND " + col + " != 'redis' AND " + col + " NOT LIKE 'redis/%'"
	case "telnet":
		return "(" + col + " = 'telnet' OR " + col + " LIKE 'telnet/%')"
	case "http":
		return "((" + col + " = 'http' OR " + col + " LIKE 'http/%') AND " + col + " NOT LIKE 'http/docker%')"
	case "https":
		return "((" + col + " = 'https' OR " + col + " LIKE 'https/%') AND " + col + " NOT LIKE 'https/docker%')"
	case "postgres":
		return "(" + col + " = 'postgres' OR " + col + " LIKE 'postgres/%' " +
			"OR " + col + " = 'postgresql' OR " + col + " LIKE 'postgresql/%' " +
			"OR " + col + " = 'pgsql' OR " + col + " LIKE 'pgsql/%')"
	case "docker":
		return "(" + col + " = 'docker' OR " + col + " LIKE 'docker/%' " +
			"OR " + col + " LIKE 'http/docker%' OR " + col + " LIKE 'https/docker%')"
	case "styx":
		return "(" + col + " = 'styx' OR " + col + " LIKE 'styx/%')"
	case "redis":
		return "(" + col + " = 'redis' OR " + col + " LIKE 'redis/%')"
	default:
		return ""
	}
}

type sessionDedupeKey struct {
	hostname        string
	env             string
	interactionHash string
}

type dedupeWinner struct {
	id           string
	key          sessionDedupeKey
	hasExactHash bool
}

func (s *Store) collectDedupeWinners(
	ctx context.Context,
	scanSQL string,
	args []any,
	byInputOnly bool,
	limit, offset int,
) ([]dedupeWinner, error) {
	rows, err := s.rdb.QueryContext(ctx, scanSQL, args...)
	if err != nil {
		return nil, fmt.Errorf("list deduped sessions: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	seen := make(map[sessionDedupeKey]struct{}, offset+limit)
	winners := make([]dedupeWinner, 0, limit)
	for rows.Next() {
		var id string
		var key sessionDedupeKey
		if scanErr := rows.Scan(&id, &key.hostname, &key.env, &key.interactionHash); scanErr != nil {
			return nil, fmt.Errorf("scan dedupe key: %w", scanErr)
		}
		hasExactHash := key.interactionHash != ""
		if byInputOnly {
			key.hostname, key.env = "", ""
			if !hasExactHash {
				key.interactionHash = id
			}
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if len(seen) <= offset {
			continue
		}
		winners = append(winners, dedupeWinner{id: id, key: key, hasExactHash: hasExactHash})
		if len(winners) >= limit {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate deduped sessions: %w", err)
	}
	return winners, nil
}

// querySessionRowsDedupeLatest streams matching sessions in start_time DESC
// order and stops as soon as offset+limit distinct buckets are collected,
// avoiding a full-table window sort.
func (s *Store) querySessionRowsDedupeLatest(
	ctx context.Context,
	where []string,
	args []any,
	uniqueSpecies, byInputOnly bool,
	limit, offset int,
) ([]*Session, error) {
	pJoin := ""
	if uniqueSpecies {
		pJoin = " LEFT JOIN personalities p ON p.hash = s.personality_hash"
	}
	cond := ""
	if len(where) > 0 {
		cond = " WHERE " + strings.Join(where, " AND ")
	}
	scanSQL := `SELECT s.id, s.hostname, s.env, s.interaction_hash FROM sessions s` + pJoin + cond + ` ORDER BY s.start_time DESC, s.id ASC`
	winners, err := s.collectDedupeWinners(ctx, scanSQL, args, byInputOnly, limit, offset)
	if err != nil || len(winners) == 0 {
		return nil, err
	}

	marks := make([]string, len(winners))
	idArgs := make([]any, len(winners))
	for i, w := range winners {
		marks[i] = "?"
		idArgs[i] = w.id
	}
	//nolint:gosec // marks contains only "?" placeholders
	detailRows, err := s.rdb.QueryContext(ctx, `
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
		WHERE s.id IN (`+strings.Join(marks, ",")+`)`, idArgs...)
	if err != nil {
		return nil, fmt.Errorf("load deduped session details: %w", err)
	}
	defer detailRows.Close() //nolint:errcheck // read-only query

	loaded, err := scanSessionListRows(detailRows)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]*Session, len(loaded))
	for _, sess := range loaded {
		byID[sess.ID] = sess
	}

	repeatSQL := `SELECT COUNT(*) FROM sessions s` + pJoin + ` WHERE s.hostname = ? AND s.env = ? AND s.interaction_hash = ?`
	prefixArgs := 3
	if byInputOnly {
		repeatSQL = `SELECT COUNT(*) FROM sessions s` + pJoin + ` WHERE s.interaction_hash = ?`
		prefixArgs = 1
	}
	if len(where) > 0 {
		repeatSQL += " AND " + strings.Join(where, " AND ")
	}
	repeatArgs := make([]any, prefixArgs+len(args))
	copy(repeatArgs[prefixArgs:], args)

	out := make([]*Session, 0, len(winners))
	for _, w := range winners {
		sess := byID[w.id]
		if sess == nil {
			continue
		}
		if byInputOnly {
			if !w.hasExactHash {
				out = append(out, sess)
				continue
			}
			repeatArgs[0] = w.key.interactionHash
		} else {
			repeatArgs[0], repeatArgs[1], repeatArgs[2] = w.key.hostname, w.key.env, w.key.interactionHash
		}
		var rep int
		if err := s.rdb.QueryRowContext(ctx, repeatSQL, repeatArgs...).Scan(&rep); err == nil && rep > 0 {
			sess.Repeats = rep
		}
		out = append(out, sess)
	}
	return out, nil
}

func scanSessionListRows(rows *sql.Rows) ([]*Session, error) {
	var out []*Session
	for rows.Next() {
		var sess Session
		var startSec, endSec int64
		var isNew int
		var signalsJSON string
		err := rows.Scan(
			&sess.ID, &sess.Sensor, &sess.SID, &sess.Env, &sess.Hostname, &sess.OS, &sess.Arch,
			&sess.User, &sess.AuthMethod, &sess.Password, &sess.ClientVersion,
			&sess.RemoteIP, &sess.LoginCommand, &startSec, &endSec,
			&sess.DurationMS, &sess.LLMCalls, &sess.LoginCount, &sess.CommandCount, &sess.ErrorCount,
			&sess.ComedyScore, &sess.PersonalityHash, &isNew,
			&sess.HumanoidScore, &signalsJSON,
			&sess.PersonalityName, &sess.PersonalityRoast, &sess.PersonalityCount, &sess.SessionTitle,
			&sess.Repeats,
		)
		if err != nil {
			return nil, fmt.Errorf("scan session row: %w", err)
		}
		sess.StartTime = time.Unix(startSec, 0).UTC()
		if endSec > 0 {
			sess.EndTime = time.Unix(endSec, 0).UTC()
		}
		sess.IsNewSpecies = isNew != 0
		sess.HumanoidSignals = unmarshalHumanoidSignals(signalsJSON)
		sess.IsHumanoid = sess.HumanoidScore >= humanoid.Threshold
		if sess.LoginCount <= 0 {
			sess.LoginCount = 1
		}
		if SessionProto(sess.AuthMethod) == "postgres" {
			sess.LoginCommand = pgsql.RedactRolePasswords(sess.LoginCommand)
		}
		out = append(out, &sess)
	}
	return out, rows.Err()
}

// ErrSessionNotFound indicates an explicitly requested session does not belong
// to the target bot personality.
var ErrSessionNotFound = errors.New("session not found for personality")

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
