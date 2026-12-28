package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/tstromberg/confuSSHion/pkg/humanoid"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/badges"
	"github.com/tstromberg/confuSSHion/pkg/master/fingerprint"
	"github.com/tstromberg/confuSSHion/pkg/openwebui"
	"github.com/tstromberg/confuSSHion/pkg/pgsql"
	"strings"
	"time"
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
