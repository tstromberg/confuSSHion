package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// LiveEvent represents one normalized real-time telemetry line for the /live
// scanner and SSE stream across all honeypot protocols.
type LiveEvent struct {
	TS       time.Time `json:"ts"`
	Kind     string    `json:"kind"`            // conn, req, login, reject, cmd, sql, styx, file, sess, canary
	Proto    string    `json:"proto"`           // TCP, SSH, TELNET, HTTP, HTTPS, DOCKER, PGSQL, STYX, CANARY
	RemoteIP string    `json:"ip,omitempty"`    // source IP address
	Host     string    `json:"host,omitempty"`  // target honeypot hostname
	OS       string    `json:"os,omitempty"`    // target OS or persona name
	Summary  string    `json:"summary"`         // compact one-line event summary
	Href     string    `json:"href,omitempty"`  // optional UI detail URL (/s/<id>, /file/<sha>, /canaries)
	Alert    bool      `json:"alert,omitempty"` // highlights logins, new species, files, canaries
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

// RecentLiveEvents returns up to limit recent telemetry events merged across
// requests (HTTP/HTTPS/Docker), auth attempts, commands/SQL/Styx events,
// connections/sessions, captured files, and canary hits in chronological order
// (oldest first, newest last) for initial /live backfill.
func (s *Store) RecentLiveEvents(ctx context.Context, limit int) ([]LiveEvent, error) {
	if limit <= 0 || limit > 250 {
		limit = 80
	}
	perSource := max(limit/2, 20)
	var all []LiveEvent

	reqs, err := s.recentRequestLiveEvents(ctx, perSource)
	if err != nil {
		return nil, err
	}
	all = append(all, reqs...)

	auths, err := s.recentAuthLiveEvents(ctx, perSource)
	if err != nil {
		return nil, err
	}
	all = append(all, auths...)

	evts, err := s.recentSessionEventLiveEvents(ctx, perSource)
	if err != nil {
		return nil, err
	}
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

func (s *Store) recentRequestLiveEvents(ctx context.Context, limit int) ([]LiveEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT ts, sensor, protocol, hostname, os, remote_ip, port, method, target, status, disposition, user_agent, session_sid
		FROM request_records
		ORDER BY ts DESC, id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent request live events: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []LiveEvent
	for rows.Next() {
		var (
			ts                                                             int64
			sensor, proto, host, osName, ip, method, target, disp, ua, sid string
			port, status                                                   int
		)
		if err := rows.Scan(&ts, &sensor, &proto, &host, &osName, &ip, &port, &method, &target, &status, &disp, &ua, &sid); err != nil {
			return nil, fmt.Errorf("scan request live event: %w", err)
		}
		pLabel := normalizeLiveProto(proto, port)
		kind := "req"
		var summary string
		if pLabel == "SSH" && strings.EqualFold(strings.TrimSpace(method), "BANNER") {
			kind = "conn"
			summary = fmt.Sprintf("BANNER -> %s", compactLiveText(target, 96))
			if port > 0 {
				summary = fmt.Sprintf(":%d %s", port, summary)
			}
		} else {
			summary = fmt.Sprintf("%s %s -> %d", strings.ToUpper(strings.TrimSpace(method)), compactLiveText(target, 76), status)
			if port > 0 {
				summary = fmt.Sprintf(":%d %s", port, summary)
			}
			if ua != "" && disp != "" {
				summary += " [" + compactLiveText(disp, 24) + "]"
			} else if ua != "" {
				summary += " (" + compactLiveText(ua, 32) + ")"
			}
		}
		href := ""
		if sid != "" {
			href = "/s/" + MakeSessionID(sensor, sid)
		}
		out = append(out, LiveEvent{
			TS:       time.Unix(0, ts).UTC(),
			Kind:     kind,
			Proto:    pLabel,
			RemoteIP: ip,
			Host:     host,
			OS:       osName,
			Summary:  summary,
			Href:     href,
		})
	}
	return out, rows.Err()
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
		kind := "reject"
		if accepted != 0 {
			kind = "login"
		}
		proto := authProtoLabel(method, client)
		sec := compactLiveText(secret, 26)
		if strings.EqualFold(method, "publickey") && len(sec) > 20 {
			sec = sec[:20] + "..."
		}
		summary := fmt.Sprintf("%s:%s [%s]", compactLiveText(user, 22), sec, compactLiveText(method, 14))
		href := ""
		if sessID != "" {
			href = "/s/" + sessID
		}
		out = append(out, LiveEvent{
			TS:       time.Unix(ts, 0).UTC(),
			Kind:     kind,
			Proto:    proto,
			RemoteIP: ip,
			Host:     host,
			OS:       osName,
			Summary:  summary,
			Href:     href,
			Alert:    accepted != 0,
		})
	}
	return out, rows.Err()
}

func (s *Store) recentSessionEventLiveEvents(ctx context.Context, limit int) ([]LiveEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT e.ts, e.kind, e.input, e.exit_code, e.session_id,
		       s.remote_ip, s.hostname, s.os, s.auth_method, s.client_version, s.local_addr
		FROM events e
		JOIN sessions s ON s.id = e.session_id
		WHERE e.kind NOT IN ('http-response')
		ORDER BY e.ts DESC, e.id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent session event live events: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	var out []LiveEvent
	for rows.Next() {
		var (
			ts                                                         int64
			evKind, input, sessID, ip, host, osName, authM, cli, laddr string
			exitCode                                                   int
		)
		if err := rows.Scan(&ts, &evKind, &input, &exitCode, &sessID, &ip, &host, &osName, &authM, &cli, &laddr); err != nil {
			return nil, fmt.Errorf("scan session event live event: %w", err)
		}
		trimmed := compactLiveText(input, 108)
		if trimmed == "" {
			continue
		}
		kind, proto, summary := classifySessionEvent(evKind, trimmed, exitCode, authM, cli, laddr)
		out = append(out, LiveEvent{
			TS:       time.Unix(ts, 0).UTC(),
			Kind:     kind,
			Proto:    proto,
			RemoteIP: ip,
			Host:     host,
			OS:       osName,
			Summary:  summary,
			Href:     "/s/" + sessID,
		})
	}
	return out, rows.Err()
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
		proto := sessionProtoLabel(authM, cli, laddr)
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
		if isNew != 0 {
			kind = "sess"
		}
		out = append(out, LiveEvent{
			TS:       time.Unix(startSec, 0).UTC(),
			Kind:     kind,
			Proto:    proto,
			RemoteIP: ip,
			Host:     host,
			OS:       osName,
			Summary:  summary,
			Href:     "/s/" + id,
			Alert:    isNew != 0,
		})
	}
	return out, rows.Err()
}

func (s *Store) recentSampleLiveEvents(ctx context.Context, limit int) ([]LiveEvent, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT r.ts, r.sha256, r.op, r.path, sm.size, s.remote_ip, s.hostname, s.os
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
			ts, size                     int64
			sha, op, p, ip, host, osName string
		)
		if err := rows.Scan(&ts, &sha, &op, &p, &size, &ip, &host, &osName); err != nil {
			return nil, fmt.Errorf("scan sample live event: %w", err)
		}
		summary := fmt.Sprintf("%s %s (%d B) [%s]", op, compactLiveText(p, 56), size, sha[:min(12, len(sha))])
		out = append(out, LiveEvent{
			TS:       time.Unix(ts, 0).UTC(),
			Kind:     "file",
			Proto:    "FILE",
			RemoteIP: ip,
			Host:     host,
			OS:       osName,
			Summary:  summary,
			Href:     "/file/" + sha,
			Alert:    true,
		})
	}
	return out, rows.Err()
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
			RemoteIP: ip,
			Summary:  fmt.Sprintf("[%s/%s] %q", tokType, channel, compactLiveText(memo, 64)),
			Href:     "/canaries",
			Alert:    true,
		})
	}
	return out, rows.Err()
}

func normalizeLiveProto(raw string, port int) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(low, "docker"):
		return "DOCKER"
	case strings.Contains(low, "postgres"), strings.Contains(low, "pgsql"), strings.Contains(low, "sql"):
		return "PGSQL"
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

func authProtoLabel(method, client string) string {
	lowM := strings.ToLower(method)
	lowC := strings.ToLower(client)
	switch {
	case strings.Contains(lowM, "telnet") || strings.Contains(lowC, "telnet"):
		return "TELNET"
	case strings.Contains(lowM, "postgres") || strings.Contains(lowM, "pgsql") || strings.Contains(lowC, "postgres"):
		return "PGSQL"
	case strings.Contains(lowM, "http"):
		return "HTTP"
	default:
		return "SSH"
	}
}

func sessionProtoLabel(authMethod, client, localAddr string) string {
	lowA := strings.ToLower(authMethod)
	lowC := strings.ToLower(client)
	switch {
	case strings.Contains(lowA, "docker") || strings.HasSuffix(localAddr, ":2375") || strings.HasSuffix(localAddr, ":2376"):
		return "DOCKER"
	case strings.Contains(lowA, "postgres") || strings.Contains(lowA, "pgsql") || strings.HasSuffix(localAddr, ":5432"):
		return "PGSQL"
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

func classifySessionEvent(evKind, input string, exitCode int, authM, cli, laddr string) (kind, proto, summary string) {
	switch evKind {
	case "sql":
		return "sql", "PGSQL", input
	case "styx":
		return "styx", "STYX", input
	case "http", "http-submission", "http-upload":
		p := sessionProtoLabel(authM, cli, laddr)
		if p != "HTTPS" && p != "DOCKER" {
			p = "HTTP"
		}
		return "req", p, input
	default:
		p := sessionProtoLabel(authM, cli, laddr)
		if exitCode != 0 {
			return "cmd", p, fmt.Sprintf("$ %s [rc=%d]", input, exitCode)
		}
		return "cmd", p, "$ " + input
	}
}

func compactLiveText(raw string, maxLen int) string {
	var b strings.Builder
	prevSpace := false
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = r == ' '
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}
