package store

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/openwebui"
)

const (
	maxLiveRespLen  = 160
	maxLiveSQLBatch = 6
	liveDirIn       = "in"
	liveDirOut      = "out"
	liveScopeNet    = "net"
	liveScopeAuth   = "auth"
	liveScopeCmds   = "cmds"
)

var (
	liveANSIOSCRe = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	liveANSICSIRe = regexp.MustCompile(`\x1b\[[0-9;?]*[\x20-\x2f]*[\x40-\x7e]`)
	liveANSIEscRe = regexp.MustCompile(`\x1b[\x40-\x5f]`)
)

// LiveEvent represents one normalized real-time telemetry line for the /live
// scanner and SSE stream across all honeypot protocols.
type LiveEvent struct {
	TS       time.Time `json:"ts"`
	Kind     string    `json:"kind"`            // conn, req, login, reject, cmd, sql, styx, resp, file, sess, canary
	Proto    string    `json:"proto"`           // TCP, SSH, TELNET, HTTP, HTTPS, DOCKER, PGSQL, STYX, CANARY
	Dir      string    `json:"dir,omitempty"`   // "in" (client -> honeypot), "out" (honeypot -> client), "" (neutral)
	RemoteIP string    `json:"ip,omitempty"`    // source IP address
	Host     string    `json:"host,omitempty"`  // target honeypot hostname
	OS       string    `json:"os,omitempty"`    // target OS or persona name
	Summary  string    `json:"summary"`         // compact one-line event summary
	Href     string    `json:"href,omitempty"`  // optional UI detail URL (/s/<id>, /file/<sha>, /canaries)
	Scope    string    `json:"scope,omitempty"` // filter group for resp rows: net, auth, cmds
	Alert    bool      `json:"alert,omitempty"` // highlights logins, new species, files, canaries
}

// LiveRequestInput carries the fields needed to render one request_records row
// (or live RequestRecord) into normalized /live telemetry lines.
type LiveRequestInput struct {
	TS              time.Time
	Protocol        string
	RemoteIP        string
	Host            string
	OS              string
	Method          string
	Target          string
	Disposition     string
	UserAgent       string
	ResponsePreview string
	Href            string
	ResponseBytes   int64
	Port            int
	Status          int
}

// LiveSessionEventInput carries the fields needed to render one session event
// (command, login MOTD, SQL batch, Styx exchange, or HTTP response) into
// normalized /live telemetry lines.
type LiveSessionEventInput struct {
	TS            time.Time
	Kind          string
	Input         string
	Output        string
	RemoteIP      string
	Host          string
	OS            string
	AuthMethod    string
	ClientVersion string
	LocalAddr     string
	Href          string
	ExitCode      int
}

// LiveAuthInput carries the fields needed to render one authentication attempt
// into a normalized /live telemetry line.
type LiveAuthInput struct {
	TS            time.Time
	Host          string
	OS            string
	RemoteIP      string
	User          string
	Method        string
	Secret        string
	ClientVersion string
	Href          string
	Accepted      bool
}

// OnlineSensorCount returns the number of honeypot sensors seen within OnlineWindow.
func (s *Store) OnlineSensorCount(ctx context.Context) int {
	cutoff := time.Now().UTC().Add(-OnlineWindow).Unix()
	var n int
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM sensor_checkins WHERE last_seen >= ?`, cutoff).Scan(&n); err != nil {
		return 0
	}
	return n
}

// HasHTTPResponseEvent reports whether sessionID already has a recorded
// http-response event, preventing duplicate HTTP response lines when both
// session bundles and request records are ingested for a tripped HTTP session.
func (s *Store) HasHTTPResponseEvent(ctx context.Context, sessionID string) bool {
	if s == nil || sessionID == "" {
		return false
	}
	var one int
	err := s.rdb.QueryRowContext(ctx,
		`SELECT 1 FROM events WHERE session_id = ? AND kind = 'http-response' LIMIT 1`,
		sessionID,
	).Scan(&one)
	return err == nil
}

// RecentLiveEvents returns up to limit recent telemetry events merged across
// requests (HTTP/HTTPS/Docker + SSH/Telnet banners), auth attempts,
// commands/SQL/Styx/response events, connections/sessions, captured files, and
// canary hits in chronological order (oldest first, newest last) for initial
// /live backfill.
func (s *Store) RecentLiveEvents(ctx context.Context, limit int) ([]LiveEvent, error) {
	if limit <= 0 || limit > 250 {
		limit = 80
	}
	perSource := max(limit/2, 20)
	var all []LiveEvent

	evts, httpRespSessions, err := s.recentSessionEventLiveEvents(ctx, perSource)
	if err != nil {
		return nil, err
	}

	reqs, err := s.recentRequestLiveEvents(ctx, perSource, httpRespSessions)
	if err != nil {
		return nil, err
	}
	all = append(all, reqs...)

	auths, err := s.recentAuthLiveEvents(ctx, perSource)
	if err != nil {
		return nil, err
	}
	all = append(all, auths...)

	all = append(all, evts...)

	conns, err := s.recentSessionConnLiveEvents(ctx, perSource)
	if err != nil {
		return nil, err
	}
	all = append(all, conns...)

	files, err := s.recentSampleLiveEvents(ctx, max(limit/4, 10))
	if err != nil {
		return nil, err
	}
	all = append(all, files...)

	canaries, err := s.recentCanaryLiveEvents(ctx, max(limit/4, 10))
	if err != nil {
		return nil, err
	}
	all = append(all, canaries...)

	slices.SortStableFunc(all, func(a, b LiveEvent) int {
		return a.TS.Compare(b.TS)
	})
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all, nil
}

// LiveEventsFromRequest normalizes one request record (HTTP, HTTPS, Docker, or
// SSH/Telnet pre-auth banner) into live request and/or response telemetry rows.
// HTTP/HTTPS/Docker responses include only the body preview, never headers.
func LiveEventsFromRequest(in *LiveRequestInput, includeResp bool) []LiveEvent {
	if in == nil {
		return nil
	}
	ts := in.TS.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	pLabel := NormalizeLiveProto(in.Protocol, in.Port)
	if strings.EqualFold(strings.TrimSpace(in.Method), "BANNER") {
		banner := CompactLiveResponse(in.Target, maxLiveRespLen, 0)
		if banner == "" {
			return nil
		}
		summary := banner
		if in.Port > 0 {
			summary = fmt.Sprintf(":%d %s", in.Port, banner)
		}
		return []LiveEvent{{
			TS:       ts,
			Kind:     "resp",
			Proto:    pLabel,
			Dir:      liveDirOut,
			RemoteIP: in.RemoteIP,
			Host:     in.Host,
			OS:       in.OS,
			Summary:  summary,
			Href:     in.Href,
			Scope:    liveScopeNet,
		}}
	}

	summary := fmt.Sprintf("%s %s -> %d", strings.ToUpper(strings.TrimSpace(in.Method)), compactLiveText(in.Target, 76), in.Status)
	if in.Port > 0 {
		summary = fmt.Sprintf(":%d %s", in.Port, summary)
	}
	if in.Disposition != "" {
		summary += " [" + compactLiveText(in.Disposition, 24) + "]"
	} else if in.UserAgent != "" {
		summary += " (" + compactLiveText(in.UserAgent, 32) + ")"
	}

	out := []LiveEvent{{
		TS:       ts,
		Kind:     "req",
		Proto:    pLabel,
		Dir:      liveDirIn,
		RemoteIP: in.RemoteIP,
		Host:     in.Host,
		OS:       in.OS,
		Summary:  summary,
		Href:     in.Href,
	}}
	if includeResp {
		preview := in.ResponsePreview
		if auth, _ := openwebui.AuditRoute(in.Target); auth {
			preview = openwebui.AuditAuthResponse(preview)
		}
		if body := CompactLiveResponse(preview, maxLiveRespLen, in.ResponseBytes); body != "" {
			respSummary := body
			if in.Status > 0 {
				respSummary = fmt.Sprintf("%d %s", in.Status, body)
			}
			out = append(out, LiveEvent{
				TS:       ts,
				Kind:     "resp",
				Proto:    pLabel,
				Dir:      liveDirOut,
				RemoteIP: in.RemoteIP,
				Host:     in.Host,
				OS:       in.OS,
				Summary:  respSummary,
				Href:     in.Href,
				Scope:    liveScopeNet,
			})
		}
	}
	return out
}

// LiveEventFromAuth normalizes one auth attempt into a /live telemetry row.
func LiveEventFromAuth(in *LiveAuthInput) LiveEvent {
	ts := in.TS.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	kind := "reject"
	if in.Accepted {
		kind = "login"
	}
	sec := compactLiveText(in.Secret, 26)
	if strings.EqualFold(in.Method, "publickey") && len(sec) > 20 {
		sec = sec[:20] + "..."
	}
	return LiveEvent{
		TS:       ts,
		Kind:     kind,
		Proto:    AuthProtoLabel(in.Method, in.ClientVersion),
		Dir:      liveDirIn,
		RemoteIP: in.RemoteIP,
		Host:     in.Host,
		OS:       in.OS,
		Summary:  fmt.Sprintf("%s:%s [%s]", compactLiveText(in.User, 22), sec, compactLiveText(in.Method, 14)),
		Href:     in.Href,
		Alert:    in.Accepted,
	}
}

// LiveEventsFromSessionEvent normalizes one recorded session event into one or
// more /live telemetry rows (request/command plus its consistent server
// response row when present).
func LiveEventsFromSessionEvent(in *LiveSessionEventInput) []LiveEvent {
	if in == nil {
		return nil
	}
	ts := in.TS.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	if in.Kind == "sql" || SessionProto(in.AuthMethod) == "postgres" {
		sanitized := *in
		sanitized.Input, sanitized.Output = auditPGEvent(in.Kind, in.Input, in.Output)
		in = &sanitized
	}
	proto := SessionProtoLabel(in.AuthMethod, in.ClientVersion, in.LocalAddr)
	makeEv := func(kind, p, dir, scope, summary string) LiveEvent {
		return LiveEvent{
			TS:       ts,
			Kind:     kind,
			Proto:    p,
			Dir:      dir,
			RemoteIP: in.RemoteIP,
			Host:     in.Host,
			OS:       in.OS,
			Summary:  summary,
			Href:     in.Href,
			Scope:    scope,
		}
	}

	switch in.Kind {
	case "http-response":
		output := openwebui.AuditEvent(in.AuthMethod, in.Kind, in.Output)
		status, rawBody := extractHTTPResponseBody(output)
		body := CompactLiveResponse(rawBody, maxLiveRespLen, int64(len(rawBody)))
		if body == "" {
			return nil
		}
		summary := body
		if status > 0 {
			summary = fmt.Sprintf("%d %s", status, body)
		}
		return []LiveEvent{makeEv("resp", httpResponseProto(proto), liveDirOut, liveScopeNet, summary)}

	case "login":
		var out []LiveEvent
		if inp := compactLiveText(in.Input, 108); inp != "" {
			out = append(out, makeEv("cmd", proto, liveDirIn, "", "$ "+inp))
		}
		if motd := CompactLiveResponse(in.Output, maxLiveRespLen, 0); motd != "" {
			out = append(out, makeEv("resp", proto, liveDirOut, liveScopeAuth, motd))
		}
		return out

	case "sql", "redis":
		// Both transcripts hold what was sent, with "-- " outcome lines.
		kind, label := "sql", "PGSQL"
		if in.Kind == "redis" {
			kind, label = "redis", "REDIS"
		}
		pairs := extractSQLPairs(in.Input, in.Output)
		if len(pairs) > maxLiveSQLBatch {
			pairs = pairs[:maxLiveSQLBatch]
		}
		var out []LiveEvent
		for _, pair := range pairs {
			if stmt := compactLiveText(pair.stmt, 108); stmt != "" {
				out = append(out, makeEv(kind, label, liveDirIn, "", stmt))
			}
			if resp := CompactLiveResponse(pair.outcome, maxLiveRespLen, 0); resp != "" {
				out = append(out, makeEv("resp", label, liveDirOut, liveScopeCmds, resp))
			}
		}
		return out

	case "styx":
		var out []LiveEvent
		if inp := compactLiveText(in.Input, 108); inp != "" {
			out = append(out, makeEv("styx", "STYX", liveDirIn, "", inp))
		}
		if replies := extractStyxReplies(in.Output); replies != "" {
			if resp := CompactLiveResponse(replies, maxLiveRespLen, 0); resp != "" {
				out = append(out, makeEv("resp", "STYX", liveDirOut, liveScopeCmds, resp))
			}
		}
		return out

	case "xfer":
		return nil

	case "http", "http-submission", "http-upload":
		inp := compactLiveText(in.Input, 108)
		if inp == "" {
			return nil
		}
		return []LiveEvent{makeEv("req", httpResponseProto(proto), liveDirIn, "", inp)}

	default:
		var out []LiveEvent
		if inp := compactLiveText(in.Input, 108); inp != "" {
			summary := "$ " + inp
			if in.ExitCode != 0 {
				summary = fmt.Sprintf("$ %s [rc=%d]", inp, in.ExitCode)
			}
			out = append(out, makeEv("cmd", proto, liveDirIn, "", summary))
		}
		if resp := CompactLiveResponse(in.Output, maxLiveRespLen, 0); resp != "" {
			out = append(out, makeEv("resp", proto, liveDirOut, liveScopeCmds, resp))
		}
		return out
	}
}

func (s *Store) recentRequestLiveEvents(ctx context.Context, limit int, skipRespSessions map[string]bool) ([]LiveEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT ts, sensor, protocol, hostname, os, remote_ip, port, method, target, status,
		       disposition, user_agent, response_bytes, response_preview, session_sid
		FROM request_records
		ORDER BY ts DESC, id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent request live events: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	type reqRow struct {
		in          LiveRequestInput
		includeResp bool
	}
	var scanned []reqRow
	for rows.Next() {
		var (
			ts, respBytes                                                           int64
			sensor, proto, host, osName, ip, method, target, disp, ua, preview, sid string
			port, status                                                            int
		)
		if err := rows.Scan(&ts, &sensor, &proto, &host, &osName, &ip, &port, &method, &target, &status,
			&disp, &ua, &respBytes, &preview, &sid); err != nil {
			return nil, fmt.Errorf("scan request live event: %w", err)
		}
		href := ""
		includeResp := true
		if sid != "" {
			sessID := MakeSessionID(sensor, sid)
			href = "/s/" + sessID
			if skipRespSessions[sessID] {
				includeResp = false
			}
		}
		scanned = append(scanned, reqRow{
			in: LiveRequestInput{
				TS:              time.Unix(0, ts).UTC(),
				Protocol:        proto,
				RemoteIP:        ip,
				Host:            host,
				OS:              osName,
				Method:          method,
				Target:          target,
				Disposition:     disp,
				UserAgent:       ua,
				ResponsePreview: preview,
				Href:            href,
				ResponseBytes:   respBytes,
				Port:            port,
				Status:          status,
			},
			includeResp: includeResp,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Reverse(scanned)
	var out []LiveEvent
	for i := range scanned {
		out = append(out, LiveEventsFromRequest(&scanned[i].in, scanned[i].includeResp)...)
	}
	return out, nil
}

func (s *Store) recentAuthLiveEvents(ctx context.Context, limit int) ([]LiveEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT ts, hostname, os, remote_ip, user, method, secret, client_version, accepted, session_id
		FROM auth_attempts
		ORDER BY ts DESC, id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent auth live events: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []LiveEvent
	for rows.Next() {
		var (
			ts                                                     int64
			host, osName, ip, user, method, secret, client, sessID string
			accepted                                               int
		)
		if err := rows.Scan(&ts, &host, &osName, &ip, &user, &method, &secret, &client, &accepted, &sessID); err != nil {
			return nil, fmt.Errorf("scan auth live event: %w", err)
		}
		href := ""
		if sessID != "" {
			href = "/s/" + sessID
		}
		out = append(out, LiveEventFromAuth(&LiveAuthInput{
			TS:            time.Unix(ts, 0).UTC(),
			Host:          host,
			OS:            osName,
			RemoteIP:      ip,
			User:          user,
			Method:        method,
			Secret:        secret,
			ClientVersion: client,
			Href:          href,
			Accepted:      accepted != 0,
		}))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}

func (s *Store) recentSessionEventLiveEvents(ctx context.Context, limit int) ([]LiveEvent, map[string]bool, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT e.ts, e.kind, e.input, e.output, e.exit_code, e.session_id,
		       s.remote_ip, s.hostname, s.os, s.auth_method, s.client_version, s.local_addr
		FROM events e
		JOIN sessions s ON s.id = e.session_id
		ORDER BY e.ts DESC, e.id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, nil, fmt.Errorf("recent session event live events: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query

	type sessEvRow struct {
		sessID string
		in     LiveSessionEventInput
	}
	var scanned []sessEvRow
	for rows.Next() {
		var (
			ts                                                                 int64
			evKind, input, output, sessID, ip, host, osName, authM, cli, laddr string
			exitCode                                                           int
		)
		if err := rows.Scan(&ts, &evKind, &input, &output, &exitCode, &sessID, &ip, &host, &osName, &authM, &cli, &laddr); err != nil {
			return nil, nil, fmt.Errorf("scan session event live event: %w", err)
		}
		scanned = append(scanned, sessEvRow{
			sessID: sessID,
			in: LiveSessionEventInput{
				TS:            time.Unix(ts, 0).UTC(),
				Kind:          evKind,
				Input:         input,
				Output:        output,
				RemoteIP:      ip,
				Host:          host,
				OS:            osName,
				AuthMethod:    authM,
				ClientVersion: cli,
				LocalAddr:     laddr,
				Href:          "/s/" + sessID,
				ExitCode:      exitCode,
			},
		})
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	slices.Reverse(scanned)
	var out []LiveEvent
	httpRespSessions := make(map[string]bool)
	for i := range scanned {
		emitted := LiveEventsFromSessionEvent(&scanned[i].in)
		if scanned[i].in.Kind == "http-response" && len(emitted) > 0 {
			httpRespSessions[scanned[i].sessID] = true
		}
		out = append(out, emitted...)
	}
	return out, httpRespSessions, nil
}

func (s *Store) recentSessionConnLiveEvents(ctx context.Context, limit int) ([]LiveEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT s.id, s.start_time, s.remote_addr, s.remote_ip, s.local_addr,
		       s.hostname, s.os, s.user, s.auth_method, s.client_version,
		       s.command_count, s.is_new_species, COALESCE(p.name, '')
		FROM sessions s
		LEFT JOIN personalities p ON p.hash = s.personality_hash
		ORDER BY s.start_time DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent session conn live events: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []LiveEvent
	for rows.Next() {
		var (
			id, raddr, ip, laddr, host, osName, user, authM, cli, pName string
			startSec                                                    int64
			cmdCount, isNew                                             int
		)
		if err := rows.Scan(&id, &startSec, &raddr, &ip, &laddr, &host, &osName, &user, &authM, &cli, &cmdCount, &isNew, &pName); err != nil {
			return nil, fmt.Errorf("scan session conn live event: %w", err)
		}
		proto := SessionProtoLabel(authM, cli, laddr)
		target := laddr
		if target == "" {
			target = host
		}
		summary := fmt.Sprintf("TCP %s -> %s", raddr, target)
		if cli != "" {
			summary += " [" + compactLiveText(cli, 34) + "]"
		}
		if pName != "" {
			summary += fmt.Sprintf(" (%s, %d cmds)", compactLiveText(pName, 28), cmdCount)
		}
		kind := "conn"
		dir := liveDirIn
		if isNew != 0 {
			kind = "sess"
			dir = ""
		}
		out = append(out, LiveEvent{
			TS:       time.Unix(startSec, 0).UTC(),
			Kind:     kind,
			Proto:    proto,
			Dir:      dir,
			RemoteIP: ip,
			Host:     host,
			OS:       osName,
			Summary:  summary,
			Href:     "/s/" + id,
			Alert:    isNew != 0,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}

func (s *Store) recentSampleLiveEvents(ctx context.Context, limit int) ([]LiveEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT r.ts, r.session_id, r.sha256, r.op, r.path, sm.size, s.remote_ip, s.hostname, s.os
		FROM sample_refs r
		JOIN sessions s ON s.id = r.session_id
		LEFT JOIN samples sm ON sm.sha256 = r.sha256
		ORDER BY r.ts DESC, r.id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent sample live events: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []LiveEvent
	for rows.Next() {
		var (
			ts, size                             int64
			sessID, sha, op, p, ip, host, osName string
		)
		if err := rows.Scan(&ts, &sessID, &sha, &op, &p, &size, &ip, &host, &osName); err != nil {
			return nil, fmt.Errorf("scan sample live event: %w", err)
		}
		summary := fmt.Sprintf("%s %s (%d B) [%s]", op, compactLiveText(p, 56), size, sha[:min(12, len(sha))])
		out = append(out, LiveEvent{
			TS:       time.Unix(ts, 0).UTC(),
			Kind:     "file",
			Proto:    "FILE",
			Dir:      liveDirIn,
			RemoteIP: ip,
			Host:     host,
			OS:       osName,
			Summary:  summary,
			Href:     "/s/" + sessID,
			Alert:    true,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}

func (s *Store) recentCanaryLiveEvents(ctx context.Context, limit int) ([]LiveEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT received_at, channel, token_type, memo, src_ip
		FROM canary_hits
		ORDER BY received_at DESC, id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent canary live events: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []LiveEvent
	for rows.Next() {
		var (
			ts                         int64
			channel, tokType, memo, ip string
		)
		if err := rows.Scan(&ts, &channel, &tokType, &memo, &ip); err != nil {
			return nil, fmt.Errorf("scan canary live event: %w", err)
		}
		out = append(out, LiveEvent{
			TS:       time.Unix(0, ts).UTC(),
			Kind:     "canary",
			Proto:    "CANARY",
			Dir:      liveDirIn,
			RemoteIP: ip,
			Summary:  fmt.Sprintf("[%s/%s] %q", tokType, channel, compactLiveText(memo, 64)),
			Href:     "/canaries",
			Alert:    true,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}

// NormalizeLiveProto maps a raw request protocol and port into a canonical /live label.
func NormalizeLiveProto(raw string, port int) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(low, "docker"):
		return "DOCKER"
	case strings.Contains(low, "postgres"), strings.Contains(low, "pgsql"), strings.Contains(low, "sql"):
		return "PGSQL"
	case strings.Contains(low, "redis"):
		return "REDIS"
	case strings.Contains(low, "styx"), strings.Contains(low, "9p"):
		return "STYX"
	case strings.Contains(low, "https") || port == 443 || port == 8443:
		return "HTTPS"
	case strings.Contains(low, "http"):
		return "HTTP"
	case strings.Contains(low, "telnet"):
		return "TELNET"
	case strings.Contains(low, "ssh"):
		return "SSH"
	case low != "":
		return strings.ToUpper(low)
	default:
		return "TCP"
	}
}

// AuthProtoLabel maps an auth attempt's method and client string to a /live protocol label.
func AuthProtoLabel(method, client string) string {
	lowM := strings.ToLower(method)
	lowC := strings.ToLower(client)
	switch {
	case strings.Contains(lowM, "telnet") || strings.Contains(lowC, "telnet"):
		return "TELNET"
	case strings.Contains(lowM, "postgres") || strings.Contains(lowM, "pgsql") || strings.Contains(lowC, "postgres"):
		return "PGSQL"
	case strings.HasPrefix(lowM, "redis"):
		return "REDIS"
	case strings.Contains(lowM, "http"):
		return "HTTP"
	default:
		return "SSH"
	}
}

// SessionProtoLabel maps a session's auth method, client version, and local address to a /live protocol label.
func SessionProtoLabel(authMethod, client, localAddr string) string {
	lowA := strings.ToLower(authMethod)
	lowC := strings.ToLower(client)
	switch {
	case strings.Contains(lowA, "docker") || strings.HasSuffix(localAddr, ":2375") || strings.HasSuffix(localAddr, ":2376"):
		return "DOCKER"
	case strings.Contains(lowA, "postgres") || strings.Contains(lowA, "pgsql") || strings.HasSuffix(localAddr, ":5432"):
		return "PGSQL"
	case strings.HasPrefix(lowA, "redis") || strings.HasSuffix(localAddr, ":6379"):
		return "REDIS"
	case strings.Contains(lowA, "styx") || strings.Contains(lowC, "9p") || strings.HasSuffix(localAddr, ":564"):
		return "STYX"
	case strings.Contains(lowA, "https") || strings.HasSuffix(localAddr, ":443"):
		return "HTTPS"
	case strings.Contains(lowA, "http") || strings.HasSuffix(localAddr, ":80") || strings.HasSuffix(localAddr, ":8080"):
		return "HTTP"
	case strings.Contains(lowA, "telnet") || strings.Contains(lowC, "telnet") || strings.HasSuffix(localAddr, ":23"):
		return "TELNET"
	default:
		return "SSH"
	}
}

func httpResponseProto(proto string) string {
	if proto == "HTTPS" || proto == "DOCKER" {
		return proto
	}
	return "HTTP"
}

type liveSQLPair struct {
	stmt    string
	outcome string
}

func extractSQLPairs(input, output string) []liveSQLPair {
	raw := strings.TrimRight(stripLiveANSI(output), "\n")
	if raw == "" {
		in := strings.TrimSpace(stripLiveANSI(input))
		if in == "" {
			return nil
		}
		return []liveSQLPair{{stmt: in}}
	}
	var pairs []liveSQLPair
	var curStmt []string
	var curOut []string
	flush := func() {
		if len(curStmt) == 0 && len(curOut) == 0 {
			return
		}
		pairs = append(pairs, liveSQLPair{
			stmt:    strings.Join(curStmt, " "),
			outcome: strings.Join(curOut, " | "),
		})
		curStmt = nil
		curOut = nil
	}
	for line := range strings.SplitSeq(raw, "\n") {
		if rest, ok := strings.CutPrefix(line, "-- "); ok {
			if trimmed := strings.TrimSpace(rest); trimmed != "" {
				curOut = append(curOut, trimmed)
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if len(curOut) > 0 {
			flush()
		}
		curStmt = append(curStmt, trimmed)
	}
	flush()
	if len(pairs) == 0 {
		if in := strings.TrimSpace(stripLiveANSI(input)); in != "" {
			return []liveSQLPair{{stmt: in}}
		}
	}
	return pairs
}

func extractStyxReplies(transcript string) string {
	var replies []string
	for line := range strings.SplitSeq(transcript, "\n") {
		trimmed := strings.TrimSpace(line)
		if len(trimmed) < 2 || trimmed[0] != 'R' || trimmed[1] < 'a' || trimmed[1] > 'z' {
			continue
		}
		replies = append(replies, trimmed)
		if len(replies) >= 6 {
			break
		}
	}
	return strings.Join(replies, " | ")
}

// extractHTTPResponseBody extracts status and response body from a recorded
// http-response event transcript, discarding all HTTP response headers.
func extractHTTPResponseBody(transcript string) (status int, body string) {
	trimmed := strings.TrimSpace(transcript)
	if trimmed == "" {
		return 0, ""
	}
	firstLine, rest, hasRest := strings.Cut(trimmed, "\n")
	field, _, _ := strings.Cut(firstLine, " ")
	val, hasStatus := strings.CutPrefix(field, "status=")
	if !hasStatus {
		return 0, trimmed
	}
	if n, err := strconv.Atoi(val); err == nil && n >= 100 && n <= 599 {
		status = n
	}
	if !hasRest {
		return status, ""
	}
	for {
		line, after, more := strings.Cut(rest, "\n")
		if rawVal, ok := strings.CutPrefix(line, "body="); ok {
			candidate := rawVal
			if more && after != "" {
				candidate = rawVal + "\n" + after
			}
			candidate = strings.TrimSpace(candidate)
			if unquoted, err := strconv.Unquote(candidate); err == nil {
				return status, unquoted
			}
			return status, strings.Trim(candidate, `"`)
		}
		if !more {
			break
		}
		rest = after
	}
	return status, ""
}

// CompactLiveResponse strips terminal escape codes, detects binary payloads,
// and collapses a protocol response into a single bounded line for /live.
func CompactLiveResponse(raw string, maxLen int, byteLen int64) string {
	if raw == "" {
		return ""
	}
	cleaned := stripLiveANSI(raw)
	if isBinaryResponse(cleaned) {
		size := byteLen
		if size <= 0 {
			size = int64(len(raw))
		}
		if size > 0 {
			return fmt.Sprintf("[binary %d B]", size)
		}
		return "[binary]"
	}
	return compactLiveTextEllipsis(cleaned, maxLen)
}

func isBinaryResponse(s string) bool {
	sample := s
	if len(sample) > 512 {
		sample = sample[:512]
	}
	if strings.IndexByte(sample, 0) >= 0 {
		return true
	}
	total, bad := 0, 0
	for len(sample) > 0 {
		r, sz := utf8.DecodeRuneInString(sample)
		sample = sample[sz:]
		total++
		if r == utf8.RuneError && sz == 1 {
			bad++
			continue
		}
		if r == '\r' || r == '\n' || r == '\t' {
			continue
		}
		if !unicode.IsPrint(r) {
			bad++
		}
	}
	return total > 0 && bad*5 > total
}

func stripLiveANSI(src string) string {
	if !strings.ContainsRune(src, '\x1b') {
		return src
	}
	s := liveANSIOSCRe.ReplaceAllString(src, "")
	s = liveANSICSIRe.ReplaceAllString(s, "")
	return liveANSIEscRe.ReplaceAllString(s, "")
}

func compactLiveText(raw string, maxLen int) string {
	return compactLiveTextImpl(stripLiveANSI(raw), maxLen, false)
}

func compactLiveTextEllipsis(raw string, maxLen int) string {
	return compactLiveTextImpl(raw, maxLen, true)
}

func compactLiveTextImpl(raw string, maxLen int, ellipsis bool) string {
	var b strings.Builder
	prevSpace := false
	truncated := false
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if r == ' ' && prevSpace {
			continue
		}
		if maxLen > 0 && b.Len() >= maxLen {
			truncated = true
			break
		}
		b.WriteRune(r)
		prevSpace = r == ' '
	}
	out := strings.TrimSpace(b.String())
	if truncated && ellipsis && out != "" {
		out += "..."
	}
	return out
}
