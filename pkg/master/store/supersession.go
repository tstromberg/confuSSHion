package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/badges"
	"github.com/tstromberg/confuSSHion/pkg/master/fingerprint"
	"github.com/tstromberg/confuSSHion/pkg/openwebui"
	"k8s.io/klog/v2"
)

// SessionLogin records one underlying raw SSH session merged into a supersession.
type SessionLogin struct {
	StartTime     time.Time
	EndTime       time.Time
	Sensor        string
	SID           string
	LoginID       string
	ConnectionID  string
	RemoteAddr    string
	ClientVersion string
	LoginCommand  string
	DurationMS    int64
	RXBytes       int64
	TXBytes       int64
	LLMCalls      int
}

type mergeLoginInput struct {
	target         *supersessionRow
	bundle         *ingest.SessionBundle
	incomingAssess *badges.Assessment
	startTS        time.Time
	endTS          time.Time
	now            time.Time
	loginID        string
	durMS          int64
}

type supersessionRow struct {
	id              string
	sensor          string
	sid             string
	env             string
	hostname        string
	osName          string
	arch            string
	user            string
	authUser        string
	authMethod      string
	password        string
	publicKey       string
	clientVersion   string
	remoteIP        string
	loginCommand    string
	personalityHash string
	keystrokesJSON  string
	startTime       int64
	endTime         int64
	durationMS      int64
	rxBytes         int64
	txBytes         int64
	ingestedAt      int64
	llmCalls        int
	loginCount      int
}

type supersessionKey struct {
	sensor     string
	env        string
	hostname   string
	remoteIP   string
	user       string
	authUser   string
	authMethod string
	password   string
	publicKey  string
}

func (r *supersessionRow) key() supersessionKey {
	return supersessionKey{
		sensor:     r.sensor,
		env:        r.env,
		hostname:   r.hostname,
		remoteIP:   r.remoteIP,
		user:       r.user,
		authUser:   r.authUser,
		authMethod: r.authMethod,
		password:   r.password,
		publicKey:  r.publicKey,
	}
}

func findExistingLoginSessionTx(ctx context.Context, tx *sql.Tx, sensor, sid, fallbackID string) (sessionID string, exists bool, err error) {
	err = tx.QueryRowContext(ctx,
		`SELECT session_id FROM session_logins WHERE sensor = ? AND sid = ?`,
		sensor, sid,
	).Scan(&sessionID)
	if err == nil {
		return sessionID, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", false, fmt.Errorf("check session_logins %s/%s: %w", sensor, sid, err)
	}
	err = tx.QueryRowContext(ctx, `SELECT id FROM sessions WHERE id = ?`, fallbackID).Scan(&sessionID)
	if err == nil {
		return sessionID, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", false, fmt.Errorf("check existing session %s: %w", fallbackID, err)
	}
	return "", false, nil
}

func insertSessionLoginTx(
	ctx context.Context,
	tx *sql.Tx,
	sessionID string,
	loginID string,
	bundle *ingest.SessionBundle,
	startTS time.Time,
	endTS time.Time,
	durMS int64,
) error {
	_, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO session_logins (
			sensor, sid, login_id, session_id, connection_id, remote_addr,
			client_version, login_command, start_time, end_time, duration_ms,
			rx_bytes, tx_bytes, llm_calls
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		bundle.Sensor, bundle.SID, loginID, sessionID, bundle.ConnectionID, bundle.RemoteAddr,
		bundle.ClientVersion, bundle.LoginCommand, startTS.Unix(), endTS.Unix(), durMS,
		bundle.RXBytes, bundle.TXBytes, bundle.LLMCalls,
	)
	if err != nil {
		return fmt.Errorf("insert session_login %s/%s: %w", bundle.Sensor, bundle.SID, err)
	}
	return nil
}

func findSupersessionTargetTx(
	ctx context.Context,
	tx *sql.Tx,
	bundle *ingest.SessionBundle,
	startTS time.Time,
	endTS time.Time,
) (*supersessionRow, bool, error) {
	if strings.TrimSpace(bundle.RemoteIP) == "" {
		return nil, false, nil
	}
	gapSec := int64(SupersessionGap.Seconds())
	var row supersessionRow
	err := tx.QueryRowContext(ctx, `
		SELECT id, sensor, sid, env, hostname, os, arch, user, auth_user,
		       auth_method, password, public_key, client_version, remote_ip,
		       login_command, start_time, end_time, duration_ms, llm_calls,
		       rx_bytes, tx_bytes, login_count, personality_hash, ingested_at, keystrokes_json
		FROM sessions
		WHERE sensor = ? AND env = ? AND hostname = ? AND remote_ip = ?
		  AND user = ? AND auth_user = ? AND auth_method = ?
		  AND password = ? AND public_key = ?
		  AND end_time >= ? AND start_time <= ?
		  AND login_count < ? AND command_count < ?
		ORDER BY end_time DESC, start_time DESC
		LIMIT 1`,
		bundle.Sensor, bundle.Env, bundle.Hostname, bundle.RemoteIP,
		bundle.User, bundle.AuthUser, bundle.AuthMethod,
		bundle.Password, bundle.PublicKey,
		startTS.Unix()-gapSec, endTS.Unix()+gapSec,
		maxMergedLogins, maxMergedCommands,
	).Scan(
		&row.id, &row.sensor, &row.sid, &row.env, &row.hostname, &row.osName, &row.arch,
		&row.user, &row.authUser, &row.authMethod, &row.password, &row.publicKey,
		&row.clientVersion, &row.remoteIP, &row.loginCommand,
		&row.startTime, &row.endTime, &row.durationMS, &row.llmCalls,
		&row.rxBytes, &row.txBytes, &row.loginCount, &row.personalityHash, &row.ingestedAt, &row.keystrokesJSON,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("find supersession target: %w", err)
	}
	return &row, true, nil
}

func mergeIntoSupersessionTx(ctx context.Context, tx *sql.Tx, in *mergeLoginInput) (isNewSpecies bool, err error) {
	target := in.target
	bundle := in.bundle
	if err := insertSessionLoginTx(ctx, tx, target.id, in.loginID, bundle, in.startTS, in.endTS, in.durMS); err != nil {
		return false, err
	}

	// Preserve a LoginCommand that has no corresponding event entry on this login.
	appendBundle := bundle
	if lc := strings.TrimSpace(bundle.LoginCommand); lc != "" && !bundleHasCommandEvent(bundle, lc) {
		cp := *bundle
		cp.Events = append(slices.Clone(bundle.Events), ingest.Event{
			TS:       in.startTS,
			Kind:     "exec",
			Input:    lc,
			LoginSID: bundle.SID,
		})
		appendBundle = &cp
	}

	if err := appendBundleChildrenTx(ctx, tx, target.id, appendBundle, in.incomingAssess, in.now); err != nil {
		return false, err
	}

	newStart := min(target.startTime, in.startTS.Unix())
	newEnd := max(target.endTime, in.endTS.Unix())
	newDurMS, err := mergedDurationMSTx(ctx, tx, target.id)
	if err != nil {
		return false, err
	}
	if newDurMS == 0 {
		newDurMS = target.durationMS + in.durMS
	}
	newLLMCalls := target.llmCalls + bundle.LLMCalls
	newRX := target.rxBytes + bundle.RXBytes
	newTX := target.txBytes + bundle.TXBytes
	newLoginCount := max(target.loginCount, 1) + 1
	clientVersion := target.clientVersion
	if clientVersion == "" {
		clientVersion = bundle.ClientVersion
	}
	loginCmd := target.loginCommand
	if loginCmd == "" {
		loginCmd = bundle.LoginCommand
	}
	mergedKS := marshalKeystrokes(ingest.MergeKeystrokeStats(unmarshalKeystrokes(target.keystrokesJSON), bundle.Keystrokes))

	_, err = tx.ExecContext(ctx, `
		UPDATE sessions SET
			start_time = ?,
			end_time = ?,
			duration_ms = ?,
			llm_calls = ?,
			rx_bytes = ?,
			tx_bytes = ?,
			login_count = ?,
			client_version = ?,
			login_command = ?,
			keystrokes_json = ?,
			ingested_at = ?
		WHERE id = ?`,
		newStart, newEnd, newDurMS, newLLMCalls, newRX, newTX, newLoginCount,
		clientVersion, loginCmd, mergedKS, in.now.Unix(), target.id,
	)
	if err != nil {
		return false, fmt.Errorf("update supersession %s aggregates: %w", target.id, err)
	}

	fp, assess, err := recomputeSessionTx(ctx, tx, target.id, in.now)
	if err != nil {
		return false, err
	}

	oldHash := target.personalityHash
	newHash := fp.PersonalityHash
	if oldHash != "" && oldHash != newHash {
		if _, rErr := reconcilePersonalityTx(ctx, tx, oldHash, nil, nil); rErr != nil {
			return false, rErr
		}
	}
	isNewSpecies, err = reconcilePersonalityTx(ctx, tx, newHash, fp, assess)
	if err != nil {
		return false, err
	}
	if oldHash != newHash {
		isNewInt := 0
		if isNewSpecies {
			isNewInt = 1
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET is_new_species = ? WHERE id = ?`, isNewInt, target.id); err != nil {
			return false, fmt.Errorf("update supersession %s is_new_species: %w", target.id, err)
		}
	}
	return isNewSpecies, nil
}

func bundleHasCommandEvent(bundle *ingest.SessionBundle, lc string) bool {
	for i := range bundle.Events {
		if bundle.Events[i].Kind == "login" {
			continue
		}
		if strings.TrimSpace(bundle.Events[i].Input) == lc {
			return true
		}
	}
	return false
}

func appendBundleChildrenTx(
	ctx context.Context,
	tx *sql.Tx,
	sessionID string,
	bundle *ingest.SessionBundle,
	assess *badges.Assessment,
	now time.Time,
) error {
	for i := range bundle.Events {
		ev := bundle.Events[i]
		ev.Output = openwebui.AuditEvent(bundle.AuthMethod, ev.Kind, ev.Output)
		ts := ev.TS.UTC()
		if ts.IsZero() {
			ts = now
		}
		loginSID := ev.LoginSID
		if loginSID == "" {
			loginSID = bundle.SID
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO events (session_id, ts, kind, input, output, exit_code, login_sid) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			sessionID, ts.Unix(), ev.Kind, ev.Input, ev.Output, ev.ExitCode, loginSID,
		)
		if err != nil {
			return fmt.Errorf("insert event: %w", err)
		}
		if ev.Input != "" || ev.Output != "" {
			_, ftsErr := tx.ExecContext(ctx,
				`INSERT INTO events_fts (session_id, input, output) VALUES (?, ?, ?)`,
				sessionID, ev.Input, ev.Output,
			)
			if ftsErr != nil {
				return fmt.Errorf("insert events_fts: %w", ftsErr)
			}
		}
	}

	for i := range bundle.AuthAttempts {
		att := bundle.AuthAttempts[i]
		if _, err := insertAuthAttemptTx(ctx, tx, bundle.Sensor, sessionID, bundle.Hostname, bundle.OS, &att); err != nil {
			return err
		}
	}
	if len(bundle.AuthAttempts) == 0 && (bundle.User != "" || bundle.Password != "") {
		fallbackAtt := &ingest.AuthAttempt{
			TS:            bundle.StartTime,
			SID:           bundle.SID,
			RemoteIP:      bundle.RemoteIP,
			User:          bundle.User,
			Method:        bundle.AuthMethod,
			Secret:        bundle.Password,
			ClientVersion: bundle.ClientVersion,
			Accepted:      true,
		}
		if _, err := insertAuthAttemptTx(ctx, tx, bundle.Sensor, sessionID, bundle.Hostname, bundle.OS, fallbackAtt); err != nil {
			return err
		}
	}

	if len(bundle.SSHRequests) > 0 {
		type reqKey struct {
			ts        int64
			typ       string
			val       string
			payload   string
			wantReply int
		}
		existing := make(map[reqKey]int)
		rows, qErr := tx.QueryContext(ctx,
			`SELECT ts, type, value, payload, want_reply FROM ssh_requests WHERE session_id = ?`, sessionID)
		if qErr != nil {
			return fmt.Errorf("load existing ssh requests: %w", qErr)
		}
		for rows.Next() {
			var k reqKey
			if err := rows.Scan(&k.ts, &k.typ, &k.val, &k.payload, &k.wantReply); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan existing ssh request: %w", err)
			}
			existing[k]++
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close existing ssh requests: %w", err)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate existing ssh requests: %w", err)
		}
		seen := make(map[reqKey]int, len(bundle.SSHRequests))
		for i := range bundle.SSHRequests {
			req := bundle.SSHRequests[i]
			if _, protected := openwebui.AuditSessionKind(bundle.AuthMethod); protected && req.Type == "http-header" {
				req.Value = openwebui.AuditHeaderBlock(req.Value)
			}
			want := 0
			if req.WantReply {
				want = 1
			}
			ts := req.TS.UTC()
			if ts.IsZero() {
				ts = now
			}
			k := reqKey{ts: ts.Unix(), typ: req.Type, val: req.Value, payload: req.Payload, wantReply: want}
			seen[k]++
			if seen[k] <= existing[k] {
				continue
			}
			_, err := tx.ExecContext(ctx,
				`INSERT INTO ssh_requests (session_id, ts, type, value, payload, want_reply) VALUES (?, ?, ?, ?, ?, ?)`,
				sessionID, k.ts, k.typ, k.val, k.payload, k.wantReply,
			)
			if err != nil {
				return fmt.Errorf("insert ssh request: %w", err)
			}
		}
	}

	for i := range bundle.Samples {
		sm := bundle.Samples[i]
		sha := strings.ToLower(strings.TrimSpace(sm.SHA256))
		if sha == "" {
			continue
		}
		ts := sm.TS.UTC()
		if ts.IsZero() {
			ts = now
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO samples (sha256, size, first_seen, verdict, file_type, llm_status)
			VALUES (?, ?, ?, ?, ?, 'done')
			ON CONFLICT(sha256) DO UPDATE SET
				size = CASE WHEN excluded.size > samples.size THEN excluded.size ELSE samples.size END,
				file_type = CASE WHEN excluded.file_type != '' THEN excluded.file_type ELSE samples.file_type END,
				verdict = CASE WHEN excluded.verdict != '' THEN excluded.verdict ELSE samples.verdict END`,
			sha, sm.Size, ts.Unix(), sm.Verdict, sm.FileType,
		)
		if err != nil {
			return fmt.Errorf("upsert sample %s: %w", sha, err)
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO sample_refs (sha256, session_id, ts, op, path, command, login_sid) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			sha, sessionID, ts.Unix(), sm.Op, sm.Path, sm.Command, sm.LoginSID,
		)
		if err != nil {
			return fmt.Errorf("insert sample ref %s: %w", sha, err)
		}
	}

	osLabel := bundle.OS
	if osLabel == "" {
		osLabel = bundle.Env
	}
	if err := appendBundleAuditTelemetryTx(ctx, tx, sessionID, bundle, osLabel, now); err != nil {
		return err
	}
	if assess != nil {
		for _, cmd := range assess.MissingCommands {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO missing_cmd_stats (os, command, count) VALUES (?, ?, 1)
				ON CONFLICT(os, command) DO UPDATE SET count = count + 1`,
				osLabel, cmd,
			)
			if err != nil {
				return fmt.Errorf("upsert missing cmd %s: %w", cmd, err)
			}
		}
	}
	return nil
}

func appendBundleAuditTelemetryTx(
	ctx context.Context, tx *sql.Tx, sessionID string, bundle *ingest.SessionBundle, osLabel string, now time.Time,
) error {
	for i := range bundle.LLMFallbacks {
		fb := &bundle.LLMFallbacks[i]
		if strings.TrimSpace(fb.Path) == "" {
			continue
		}
		ts := fb.TS.UTC()
		if ts.IsZero() {
			ts = now
		}
		isBase, cached := 0, 0
		if fb.IsBaseBinary {
			isBase = 1
		}
		if fb.Cached {
			cached = 1
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO llm_fallbacks (
				session_id, login_sid, ts, env, os, path, args, command,
				is_base_binary, cached, elapsed_ms, exit_code, stdout, stderr, error
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			sessionID, bundle.SID, ts.Unix(), bundle.Env, osLabel,
			fb.Path, fb.Args, fb.Command, isBase, cached,
			fb.ElapsedMS, fb.ExitCode, fb.Stdout, fb.Stderr, fb.Error,
		)
		if err != nil {
			return fmt.Errorf("insert llm fallback %s: %w", fb.Path, err)
		}
	}
	for i := range bundle.Unsupported {
		u := &bundle.Unsupported[i]
		if strings.TrimSpace(u.Kind) == "" {
			continue
		}
		ts := u.TS.UTC()
		if ts.IsZero() {
			ts = now
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO shell_unsupported (session_id, login_sid, ts, env, os, kind, detail, command)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			sessionID, bundle.SID, ts.Unix(), bundle.Env, osLabel, u.Kind, u.Detail, u.Command,
		)
		if err != nil {
			return fmt.Errorf("insert shell unsupported %s: %w", u.Kind, err)
		}
	}
	return nil
}

func loadCombinedBundleTx(ctx context.Context, tx *sql.Tx, sessionID string) (*ingest.SessionBundle, error) {
	var bundle ingest.SessionBundle
	var startSec, endSec int64
	var keystrokesJSON string
	err := tx.QueryRowContext(ctx, `
		SELECT sensor, sid, connection_id, env, hostname, os, arch, user, auth_user,
		       auth_method, password, public_key, client_version, remote_addr, remote_ip,
		       local_addr, login_command, start_time, end_time, llm_calls, rx_bytes, tx_bytes, keystrokes_json
		FROM sessions WHERE id = ?`, sessionID).Scan(
		&bundle.Sensor, &bundle.SID, &bundle.ConnectionID, &bundle.Env, &bundle.Hostname, &bundle.OS, &bundle.Arch,
		&bundle.User, &bundle.AuthUser, &bundle.AuthMethod, &bundle.Password, &bundle.PublicKey,
		&bundle.ClientVersion, &bundle.RemoteAddr, &bundle.RemoteIP, &bundle.LocalAddr, &bundle.LoginCommand,
		&startSec, &endSec, &bundle.LLMCalls, &bundle.RXBytes, &bundle.TXBytes, &keystrokesJSON,
	)
	if err != nil {
		return nil, fmt.Errorf("load session %s header: %w", sessionID, err)
	}
	bundle.StartTime = time.Unix(startSec, 0).UTC()
	bundle.EndTime = time.Unix(endSec, 0).UTC()
	bundle.Keystrokes = unmarshalKeystrokes(keystrokesJSON)

	if bundle.Events, err = loadSessionEventsTx(ctx, tx, sessionID); err != nil {
		return nil, err
	}
	if bundle.AuthAttempts, err = loadSessionAuthTx(ctx, tx, sessionID); err != nil {
		return nil, err
	}
	if bundle.SSHRequests, err = loadSessionSSHRequestsTx(ctx, tx, sessionID); err != nil {
		return nil, err
	}
	if bundle.Samples, err = loadSessionSamplesTx(ctx, tx, sessionID); err != nil {
		return nil, err
	}
	return &bundle, nil
}

func loadSessionSSHRequestsTx(ctx context.Context, tx *sql.Tx, sessionID string) ([]ingest.SSHRequest, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT ts, type, value, payload, want_reply FROM ssh_requests WHERE session_id = ? ORDER BY id ASC`,
		sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("load session %s ssh requests: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []ingest.SSHRequest
	for rows.Next() {
		var req ingest.SSHRequest
		var ts int64
		var want int
		if scanErr := rows.Scan(&ts, &req.Type, &req.Value, &req.Payload, &want); scanErr != nil {
			return nil, scanErr
		}
		req.TS = time.Unix(ts, 0).UTC()
		req.WantReply = want != 0
		out = append(out, req)
	}
	return out, rows.Err()
}

func loadSessionEventsTx(ctx context.Context, tx *sql.Tx, sessionID string) ([]ingest.Event, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT ts, kind, input, output, exit_code, login_sid FROM events WHERE session_id = ? ORDER BY ts ASC, id ASC`,
		sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("load session %s events: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []ingest.Event
	for rows.Next() {
		var ev ingest.Event
		var ts int64
		if scanErr := rows.Scan(&ts, &ev.Kind, &ev.Input, &ev.Output, &ev.ExitCode, &ev.LoginSID); scanErr != nil {
			return nil, scanErr
		}
		ev.TS = time.Unix(ts, 0).UTC()
		out = append(out, ev)
	}
	return out, rows.Err()
}

func loadSessionAuthTx(ctx context.Context, tx *sql.Tx, sessionID string) ([]ingest.AuthAttempt, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT local_id, ts, sid, remote_ip, user, method, secret, client_version, accepted
		FROM auth_attempts WHERE session_id = ? ORDER BY ts ASC, id ASC`,
		sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("load session %s auth: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []ingest.AuthAttempt
	for rows.Next() {
		var att ingest.AuthAttempt
		var ts int64
		var acc int
		scanErr := rows.Scan(
			&att.LocalID, &ts, &att.SID, &att.RemoteIP, &att.User,
			&att.Method, &att.Secret, &att.ClientVersion, &acc,
		)
		if scanErr != nil {
			return nil, scanErr
		}
		att.TS = time.Unix(ts, 0).UTC()
		att.Accepted = acc != 0
		out = append(out, att)
	}
	return out, rows.Err()
}

func loadSessionSamplesTx(ctx context.Context, tx *sql.Tx, sessionID string) ([]ingest.Sample, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT r.ts, r.sha256, sm.size, r.op, r.path, r.command, sm.file_type, sm.verdict, r.login_sid
		FROM sample_refs r
		JOIN samples sm ON sm.sha256 = r.sha256
		WHERE r.session_id = ?
		ORDER BY r.ts ASC, r.id ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("load session %s samples: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var out []ingest.Sample
	for rows.Next() {
		var sm ingest.Sample
		var ts int64
		scanErr := rows.Scan(&ts, &sm.SHA256, &sm.Size, &sm.Op, &sm.Path, &sm.Command, &sm.FileType, &sm.Verdict, &sm.LoginSID)
		if scanErr != nil {
			return nil, scanErr
		}
		sm.TS = time.Unix(ts, 0).UTC()
		out = append(out, sm)
	}
	return out, rows.Err()
}

func recomputeSessionTx(
	ctx context.Context,
	tx *sql.Tx,
	sessionID string,
	refTime time.Time,
) (*fingerprint.Result, *badges.Assessment, error) {
	combined, err := loadCombinedBundleTx(ctx, tx, sessionID)
	if err != nil {
		return nil, nil, err
	}
	fp := fingerprint.Compute(combined)
	assess := badges.Evaluate(combined, fp.CommandCount)

	_, err = tx.ExecContext(ctx, `
		UPDATE sessions SET
			command_count = ?,
			error_count = ?,
			comedy_score = ?,
			personality_hash = ?,
			exact_hash = ?,
			opening_hash = ?,
			interaction_hash = ?,
			humanoid_score = ?,
			humanoid_signals = ?
		WHERE id = ?`,
		fp.CommandCount, assess.ErrorCount, assess.ComedyScore,
		fp.PersonalityHash, fp.ExactHash, fp.OpeningHash, fingerprint.Interaction(combined),
		assess.HumanoidScore, marshalHumanoidSignals(assess.HumanoidSignals), sessionID,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("update recomputed session %s: %w", sessionID, err)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM session_c2 WHERE session_id = ?`, sessionID); err != nil {
		return nil, nil, fmt.Errorf("clear session_c2 %s: %w", sessionID, err)
	}
	for _, host := range fp.C2Hosts {
		_, c2Err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO session_c2 (session_id, host, personality_hash) VALUES (?, ?, ?)`,
			sessionID, host, fp.PersonalityHash,
		)
		if c2Err != nil {
			return nil, nil, fmt.Errorf("insert c2 host %s: %w", host, c2Err)
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM session_pubkeys WHERE session_id = ?`, sessionID); err != nil {
		return nil, nil, fmt.Errorf("clear session_pubkeys %s: %w", sessionID, err)
	}
	for _, pkFP := range collectPubKeyFingerprints(combined) {
		_, pkErr := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO session_pubkeys (session_id, pubkey_fp, personality_hash) VALUES (?, ?, ?)`,
			sessionID, pkFP, fp.PersonalityHash,
		)
		if pkErr != nil {
			return nil, nil, fmt.Errorf("insert pubkey %s: %w", pkFP, pkErr)
		}
	}

	extraBadges, err := detectAlterEgosAndTouristsTx(ctx, tx, sessionID, combined, &fp, refTime)
	if err != nil {
		return nil, nil, err
	}
	allBadges := append(append([]string(nil), assess.Badges...), extraBadges...)
	slices.Sort(allBadges)
	allBadges = slices.Compact(allBadges)

	if _, err := tx.ExecContext(ctx, `DELETE FROM session_badges WHERE session_id = ?`, sessionID); err != nil {
		return nil, nil, fmt.Errorf("clear session_badges %s: %w", sessionID, err)
	}
	for _, badge := range allBadges {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO session_badges (session_id, badge) VALUES (?, ?)`, sessionID, badge); err != nil {
			return nil, nil, fmt.Errorf("insert badge %s: %w", badge, err)
		}
	}
	return &fp, &assess, nil
}

const interactionHashVersionKey = "interaction_hash_v5"

// backfillInteractions hashes sessions recorded before interaction hashes were
// introduced and rehashes existing sessions once when the interaction
// canonicalization version advances.
func (s *Store) backfillInteractions(ctx context.Context) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin interaction backfill: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback() //nolint:errcheck // best-effort rollback on error
		}
	}()

	var marker string
	err = tx.QueryRowContext(ctx, `SELECT value FROM master_meta WHERE key = ?`, interactionHashVersionKey).Scan(&marker)
	rehashAll := errors.Is(err, sql.ErrNoRows)
	if err != nil && !rehashAll {
		return fmt.Errorf("check interaction backfill marker: %w", err)
	}
	err = nil

	query := `SELECT id FROM sessions WHERE interaction_hash = ''`
	if rehashAll {
		query = `SELECT id FROM sessions`
	}
	ids, err := listSessionIDsTx(ctx, tx, query)
	if err != nil {
		return fmt.Errorf("find unhashed sessions: %w", err)
	}
	for _, id := range ids {
		bundle, loadErr := loadCombinedBundleTx(ctx, tx, id)
		if loadErr != nil {
			return loadErr
		}
		if _, err = tx.ExecContext(ctx, `UPDATE sessions SET interaction_hash = ? WHERE id = ?`, fingerprint.Interaction(bundle), id); err != nil {
			return fmt.Errorf("hash session %s: %w", id, err)
		}
	}
	if rehashAll {
		if _, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO master_meta (key, value) VALUES (?, 'done')`, interactionHashVersionKey); err != nil {
			return fmt.Errorf("mark interaction backfill done: %w", err)
		}
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit interaction backfill: %w", err)
	}
	if len(ids) > 0 {
		klog.Infof("hashed the interactions of %d earlier sessions", len(ids))
	}
	return nil
}

func listSessionIDsTx(ctx context.Context, tx *sql.Tx, query string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var ids []string
	for rows.Next() {
		var id string
		if scanErr := rows.Scan(&id); scanErr != nil {
			return nil, scanErr
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// reconcilePersonalityTx recalculates aggregate counters for hash from sessions,
// inserting the personality if new (when fp/assess are provided) or deleting it
// along with dangling alter-ego links if no sessions still reference it.
func reconcilePersonalityTx(
	ctx context.Context,
	tx *sql.Tx,
	hash string,
	fp *fingerprint.Result,
	assess *badges.Assessment,
) (isNew bool, err error) {
	if hash == "" {
		return false, nil
	}
	var count, totalCmds, totalErrs int
	var firstSec, lastSec, totalDurMS int64
	err = tx.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(MIN(start_time), 0), COALESCE(MAX(start_time), 0),
		       COALESCE(SUM(command_count), 0), COALESCE(SUM(error_count), 0),
		       COALESCE(SUM(duration_ms), 0)
		FROM sessions WHERE personality_hash = ?`, hash).Scan(
		&count, &firstSec, &lastSec, &totalCmds, &totalErrs, &totalDurMS,
	)
	if err != nil {
		return false, fmt.Errorf("aggregate personality %s: %w", hash, err)
	}
	if count == 0 {
		if _, delErr := tx.ExecContext(ctx, `DELETE FROM personality_links WHERE hash_a = ? OR hash_b = ?`, hash, hash); delErr != nil {
			return false, fmt.Errorf("delete orphan personality links %s: %w", hash, delErr)
		}
		if _, delErr := tx.ExecContext(ctx, `DELETE FROM personalities WHERE hash = ?`, hash); delErr != nil {
			return false, fmt.Errorf("delete orphan personality %s: %w", hash, delErr)
		}
		return false, nil
	}

	var bestID string
	var bestScore int
	err = tx.QueryRowContext(ctx, `
		SELECT id, comedy_score FROM sessions
		WHERE personality_hash = ?
		ORDER BY comedy_score DESC, start_time DESC
		LIMIT 1`, hash).Scan(&bestID, &bestScore)
	if err != nil {
		return false, fmt.Errorf("find best session for %s: %w", hash, err)
	}

	var existing string
	err = tx.QueryRowContext(ctx, `SELECT hash FROM personalities WHERE hash = ?`, hash).Scan(&existing)
	if errors.Is(err, sql.ErrNoRows) {
		if fp == nil || assess == nil {
			return false, nil
		}
		name := assess.FallbackName
		latin := assess.FallbackLatin
		archetype := assess.FallbackArchetype
		roast := assess.FallbackRoast
		dignity := assess.FallbackDignity
		status := "pending"
		if !fp.NeedsLLMRoast {
			name = fp.StaticName
			latin = fp.StaticLatin
			archetype = fp.StaticArchetype
			roast = fp.StaticRoast
			dignity = fp.StaticDignity
			status = "static"
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO personalities (
				hash, canonical_text, name, latin_name, archetype, roast, dignity_score,
				signature_move, llm_status, llm_os_count, first_seen, last_seen,
				sightings, total_commands, total_errors, total_duration_ms,
				best_session_id, best_score
			) VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)`,
			hash, fp.CanonicalText, name, latin, archetype, roast, dignity,
			status, firstSec, lastSec, count, totalCmds, totalErrs, totalDurMS,
			bestID, bestScore,
		)
		if err != nil {
			return false, fmt.Errorf("insert personality %s: %w", hash, err)
		}
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("lookup personality %s: %w", hash, err)
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE personalities SET
			first_seen = ?,
			last_seen = ?,
			sightings = ?,
			total_commands = ?,
			total_errors = ?,
			total_duration_ms = ?,
			best_session_id = ?,
			best_score = ?
		WHERE hash = ?`,
		firstSec, lastSec, count, totalCmds, totalErrs, totalDurMS, bestID, bestScore, hash,
	)
	if err != nil {
		return false, fmt.Errorf("update personality %s: %w", hash, err)
	}
	return false, nil
}

func (s *Store) maybeCompactSessions(ctx context.Context) error {
	var done string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM master_meta WHERE key = ?`, supersessionMigrationKey).Scan(&done)
	if err == nil && done == "done" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check supersession migration state: %w", err)
	}
	_, err = s.CompactSessions(ctx)
	return err
}

// CompactSessions backfills session_logins and merges historical sessions from
// the same (sensor, env, hostname, remote_ip, credentials) whose consecutive
// idle gap is within SupersessionGap, recomputing fingerprints, badges, FTS5,
// and personality counters. It returns the number of sessions absorbed.
func (s *Store) CompactSessions(ctx context.Context) (mergedCount int, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin compact sessions tx: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback() //nolint:errcheck // best-effort rollback on error
		}
	}()

	if bfErr := backfillSessionLoginsTx(ctx, tx); bfErr != nil {
		err = bfErr
		return 0, err
	}

	rows, err := loadSessionsForCompactionTx(ctx, tx)
	if err != nil {
		return 0, err
	}

	groups := groupSessionsForCompaction(rows)
	type fpSeed struct {
		fp     *fingerprint.Result
		assess *badges.Assessment
	}
	touched := make(map[string]fpSeed)

	for _, group := range groups {
		if len(group) <= 1 {
			continue
		}
		lead := &group[0]
		absorbed := group[1:]
		mergedCount += len(absorbed)

		for i := range group {
			if h := group[i].personalityHash; h != "" {
				if _, ok := touched[h]; !ok {
					touched[h] = fpSeed{}
				}
			}
		}

		fp, assess, mErr := compactGroupTx(ctx, tx, lead, absorbed)
		if mErr != nil {
			err = mErr
			return 0, err
		}
		touched[fp.PersonalityHash] = fpSeed{fp: fp, assess: assess}
	}

	for hash, seed := range touched {
		if _, rErr := reconcilePersonalityTx(ctx, tx, hash, seed.fp, seed.assess); rErr != nil {
			err = rErr
			return 0, err
		}
	}

	if pruneErr := pruneOrphanPersonalitiesTx(ctx, tx); pruneErr != nil {
		err = pruneErr
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO master_meta (key, value) VALUES (?, 'done')`, supersessionMigrationKey); err != nil {
		return 0, fmt.Errorf("mark supersession migration done: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit compact sessions: %w", err)
	}
	return mergedCount, nil
}

func backfillSessionLoginsTx(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO session_logins (
			sensor, sid, login_id, session_id, connection_id, remote_addr,
			client_version, login_command, start_time, end_time, duration_ms,
			rx_bytes, tx_bytes, llm_calls
		)
		SELECT sensor, sid, id, id, connection_id, remote_addr,
		       client_version, login_command, start_time, end_time, duration_ms,
		       rx_bytes, tx_bytes, llm_calls
		FROM sessions`)
	if err != nil {
		return fmt.Errorf("backfill session_logins: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE events SET login_sid = COALESCE(
			(SELECT sid FROM sessions WHERE sessions.id = events.session_id), ''
		)
		WHERE login_sid = ''`)
	if err != nil {
		return fmt.Errorf("backfill events.login_sid: %w", err)
	}
	return nil
}

func loadSessionsForCompactionTx(ctx context.Context, tx *sql.Tx) ([]supersessionRow, error) {
	qRows, err := tx.QueryContext(ctx, `
		SELECT id, sensor, sid, env, hostname, os, arch, user, auth_user,
		       auth_method, password, public_key, client_version, remote_ip,
		       login_command, start_time, end_time, duration_ms, llm_calls,
		       rx_bytes, tx_bytes, login_count, personality_hash, ingested_at
		FROM sessions
		ORDER BY sensor, env, hostname, remote_ip, user, auth_user, auth_method, password, public_key, start_time ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("load sessions for compaction: %w", err)
	}
	defer qRows.Close() //nolint:errcheck // read-only query

	var out []supersessionRow
	for qRows.Next() {
		var r supersessionRow
		scanErr := qRows.Scan(
			&r.id, &r.sensor, &r.sid, &r.env, &r.hostname, &r.osName, &r.arch,
			&r.user, &r.authUser, &r.authMethod, &r.password, &r.publicKey,
			&r.clientVersion, &r.remoteIP, &r.loginCommand,
			&r.startTime, &r.endTime, &r.durationMS, &r.llmCalls,
			&r.rxBytes, &r.txBytes, &r.loginCount, &r.personalityHash, &r.ingestedAt,
		)
		if scanErr != nil {
			return nil, fmt.Errorf("scan compaction session: %w", scanErr)
		}
		if r.endTime < r.startTime {
			r.endTime = r.startTime
		}
		out = append(out, r)
	}
	return out, qRows.Err()
}

func groupSessionsForCompaction(rows []supersessionRow) [][]supersessionRow {
	if len(rows) == 0 {
		return nil
	}
	gapSec := int64(SupersessionGap.Seconds())
	var groups [][]supersessionRow
	cur := []supersessionRow{rows[0]}
	curKey := rows[0].key()
	curEnd := rows[0].endTime

	for i := 1; i < len(rows); i++ {
		r := rows[i]
		if strings.TrimSpace(r.remoteIP) != "" && r.key() == curKey && r.startTime-curEnd <= gapSec {
			cur = append(cur, r)
			if r.endTime > curEnd {
				curEnd = r.endTime
			}
			continue
		}
		groups = append(groups, cur)
		cur = []supersessionRow{r}
		curKey = r.key()
		curEnd = r.endTime
	}
	groups = append(groups, cur)
	return groups
}

func compactGroupTx(
	ctx context.Context,
	tx *sql.Tx,
	lead *supersessionRow,
	absorbed []supersessionRow,
) (*fingerprint.Result, *badges.Assessment, error) {
	newStart := lead.startTime
	newEnd := lead.endTime
	newDurMS := lead.durationMS
	newLLMCalls := lead.llmCalls
	newRX := lead.rxBytes
	newTX := lead.txBytes
	newLoginCount := max(lead.loginCount, 1)
	clientVersion := lead.clientVersion
	loginCmd := lead.loginCommand
	maxIngested := lead.ingestedAt

	for i := range absorbed {
		abs := &absorbed[i]
		if abs.startTime < newStart {
			newStart = abs.startTime
		}
		if abs.endTime > newEnd {
			newEnd = abs.endTime
		}
		newDurMS += abs.durationMS
		newLLMCalls += abs.llmCalls
		newRX += abs.rxBytes
		newTX += abs.txBytes
		newLoginCount += max(abs.loginCount, 1)
		if clientVersion == "" {
			clientVersion = abs.clientVersion
		}
		if loginCmd == "" {
			loginCmd = abs.loginCommand
		}
		if abs.ingestedAt > maxIngested {
			maxIngested = abs.ingestedAt
		}

		// Preserve LoginCommand from absorbed session if it had no event carrying it.
		if lc := strings.TrimSpace(abs.loginCommand); lc != "" {
			var hasEv int
			checkErr := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM events WHERE session_id = ? AND kind != 'login' AND trim(input) = ?`,
				abs.id, lc,
			).Scan(&hasEv)
			if checkErr != nil {
				return nil, nil, fmt.Errorf("check absorbed login_command %s: %w", abs.id, checkErr)
			}
			if hasEv == 0 {
				_, synErr := tx.ExecContext(ctx,
					`INSERT INTO events (session_id, ts, kind, input, output, exit_code, login_sid) VALUES (?, ?, 'exec', ?, '', 0, ?)`,
					abs.id, abs.startTime, lc, abs.sid,
				)
				if synErr != nil {
					return nil, nil, fmt.Errorf("synthesize login_command event %s: %w", abs.id, synErr)
				}
			}
		}

		for _, q := range []string{
			`UPDATE session_logins SET session_id = ? WHERE session_id = ?`,
			`UPDATE events SET session_id = ? WHERE session_id = ?`,
			`UPDATE ssh_requests SET session_id = ? WHERE session_id = ?`,
			`UPDATE sample_refs SET session_id = ? WHERE session_id = ?`,
			`UPDATE auth_attempts SET session_id = ? WHERE session_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, lead.id, abs.id); err != nil {
				return nil, nil, fmt.Errorf("reparent %s -> %s: %w", abs.id, lead.id, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM events_fts WHERE session_id = ?`, abs.id); err != nil {
			return nil, nil, fmt.Errorf("delete absorbed events_fts %s: %w", abs.id, err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, abs.id); err != nil {
			return nil, nil, fmt.Errorf("delete absorbed session %s: %w", abs.id, err)
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM events_fts WHERE session_id = ?`, lead.id); err != nil {
		return nil, nil, fmt.Errorf("clear lead events_fts %s: %w", lead.id, err)
	}
	_, ftsErr := tx.ExecContext(ctx, `
		INSERT INTO events_fts (session_id, input, output)
		SELECT session_id, input, output FROM events
		WHERE session_id = ? AND (input != '' OR output != '')
		ORDER BY ts ASC, id ASC`, lead.id)
	if ftsErr != nil {
		return nil, nil, fmt.Errorf("rebuild events_fts %s: %w", lead.id, ftsErr)
	}

	if mergedDur, durErr := mergedDurationMSTx(ctx, tx, lead.id); durErr == nil && mergedDur > 0 {
		newDurMS = mergedDur
	}

	_, err := tx.ExecContext(ctx, `
		UPDATE sessions SET
			start_time = ?,
			end_time = ?,
			duration_ms = ?,
			llm_calls = ?,
			rx_bytes = ?,
			tx_bytes = ?,
			login_count = ?,
			client_version = ?,
			login_command = ?,
			ingested_at = ?
		WHERE id = ?`,
		newStart, newEnd, newDurMS, newLLMCalls, newRX, newTX, newLoginCount,
		clientVersion, loginCmd, maxIngested, lead.id,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("update compacted lead session %s: %w", lead.id, err)
	}

	refTime := time.Unix(newEnd, 0).UTC()
	return recomputeSessionTx(ctx, tx, lead.id, refTime)
}

func pruneOrphanPersonalitiesTx(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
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
	return nil
}

// mergedDurationMSTx returns the union of [start_time, end_time] intervals
// across all logins belonging to sessionID, so non-overlapping logins sum
// cleanly while concurrent/overlapping connections never exceed wall time.
func mergedDurationMSTx(ctx context.Context, tx *sql.Tx, sessionID string) (int64, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT start_time, end_time, duration_ms
		FROM session_logins
		WHERE session_id = ?
		ORDER BY start_time ASC, end_time ASC`, sessionID)
	if err != nil {
		return 0, fmt.Errorf("query session_logins duration %s: %w", sessionID, err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	var total int64
	var curStart, curEnd int64
	have := false
	for rows.Next() {
		var startSec, endSec, durMS int64
		if err := rows.Scan(&startSec, &endSec, &durMS); err != nil {
			return 0, fmt.Errorf("scan session_logins duration: %w", err)
		}
		sMS := startSec * 1000
		eMS := endSec * 1000
		if durMS > 0 {
			eMS = max(eMS, sMS+durMS)
		}
		if eMS < sMS {
			eMS = sMS
		}
		if !have {
			curStart, curEnd, have = sMS, eMS, true
			continue
		}
		if sMS <= curEnd {
			curEnd = max(curEnd, eMS)
		} else {
			total += curEnd - curStart
			curStart, curEnd = sMS, eMS
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if have {
		total += curEnd - curStart
	}
	return total, nil
}
