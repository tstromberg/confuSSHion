package web

import (
	"fmt"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

func (s *Server) broadcastSessionLive(bundle *ingest.SessionBundle, sess *store.Session, isNew bool) {
	if s.hub == nil || bundle == nil || sess == nil {
		return
	}
	proto := liveProtoFromSession(bundle.AuthMethod, bundle.ClientVersion, bundle.LocalAddr)
	target := bundle.LocalAddr
	if target == "" {
		target = sess.Hostname
	}
	connTS := bundle.StartTime.UTC()
	if connTS.IsZero() {
		connTS = time.Now().UTC()
	}

	// 1. Incoming TCP connection.
	connSummary := fmt.Sprintf("TCP %s -> %s", bundle.RemoteAddr, target)
	if bundle.ClientVersion != "" {
		connSummary += " [" + sanitizeOneLine(bundle.ClientVersion, 36) + "]"
	}
	s.hub.broadcastEvent(store.LiveEvent{
		TS:       connTS,
		Kind:     "conn",
		Proto:    proto,
		RemoteIP: sess.RemoteIP,
		Host:     sess.Hostname,
		OS:       sess.OS,
		Summary:  connSummary,
		Href:     "/s/" + sess.ID,
	})

	// 2. Non-header SSH channel / port-forwarding requests.
	for i := range bundle.SSHRequests {
		req := &bundle.SSHRequests[i]
		if strings.EqualFold(req.Type, "http-header") || req.Type == "" {
			continue
		}
		ts := req.TS.UTC()
		if ts.IsZero() {
			ts = connTS
		}
		sum := req.Type
		if req.Value != "" {
			sum += " " + sanitizeOneLine(req.Value, 80)
		}
		s.hub.broadcastEvent(store.LiveEvent{
			TS:       ts,
			Kind:     "conn",
			Proto:    proto,
			RemoteIP: sess.RemoteIP,
			Host:     sess.Hostname,
			OS:       sess.OS,
			Summary:  sum,
			Href:     "/s/" + sess.ID,
		})
	}

	// 3. Commands, SQL queries, Styx ops, and HTTP session actions (capped to keep feed readable).
	emitted := 0
	for i := range bundle.Events {
		ev := &bundle.Events[i]
		if ev.Kind == "http-response" {
			continue
		}
		inp := sanitizeOneLine(ev.Input, 110)
		if inp == "" {
			continue
		}
		if emitted >= 25 {
			break
		}
		emitted++
		ts := ev.TS.UTC()
		if ts.IsZero() {
			ts = connTS
		}
		kind, evProto, summary := classifyLiveBundleEvent(ev.Kind, inp, ev.ExitCode, proto)
		s.hub.broadcastEvent(store.LiveEvent{
			TS:       ts,
			Kind:     kind,
			Proto:    evProto,
			RemoteIP: sess.RemoteIP,
			Host:     sess.Hostname,
			OS:       sess.OS,
			Summary:  summary,
			Href:     "/s/" + sess.ID,
		})
	}

	// 4. Captured files / dropped payloads.
	for i := range bundle.Samples {
		sm := &bundle.Samples[i]
		ts := sm.TS.UTC()
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		shaShort := sm.SHA256[:min(12, len(sm.SHA256))]
		s.hub.broadcastEvent(store.LiveEvent{
			TS:       ts,
			Kind:     "file",
			Proto:    "FILE",
			RemoteIP: sess.RemoteIP,
			Host:     sess.Hostname,
			OS:       sess.OS,
			Summary:  fmt.Sprintf("%s %s (%d B) [%s]", sm.Op, sanitizeOneLine(sm.Path, 56), sm.Size, shaShort),
			Href:     "/file/" + sm.SHA256,
			Alert:    true,
		})
	}

	// 5. Session summary / new bot species alert.
	dur := (time.Duration(sess.DurationMS) * time.Millisecond).Round(100 * time.Millisecond)
	tag := "CLOSED"
	if isNew {
		tag = "NEW-BOT"
	}
	s.hub.broadcastEvent(store.LiveEvent{
		TS:       time.Now().UTC(),
		Kind:     "sess",
		Proto:    proto,
		RemoteIP: sess.RemoteIP,
		Host:     sess.Hostname,
		OS:       sess.OS,
		Summary: fmt.Sprintf("%s %s:%s %q (%s, %d cmds, %d errs)",
			tag, sanitizeOneLine(sess.User, 20), sanitizeOneLine(sess.Password, 20),
			sanitizeOneLine(sess.PersonalityName, 36), dur, sess.CommandCount, sess.ErrorCount),
		Href:  "/s/" + sess.ID,
		Alert: isNew,
	})
}

func (s *Server) broadcastRequestsLive(batch *ingest.RequestBatch) {
	if s.hub == nil || batch == nil {
		return
	}
	startIdx := max(len(batch.Records)-40, 0)
	for i := startIdx; i < len(batch.Records); i++ {
		rec := &batch.Records[i]
		ts := rec.TS.UTC()
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		pLabel := liveProtoFromRequest(rec.Protocol, rec.Port)
		kind := "req"
		var summary string
		if pLabel == "SSH" && strings.EqualFold(strings.TrimSpace(rec.Method), "BANNER") {
			kind = "conn"
			summary = fmt.Sprintf("BANNER -> %s", sanitizeOneLine(rec.Target, 96))
			if rec.Port > 0 {
				summary = fmt.Sprintf(":%d %s", rec.Port, summary)
			}
		} else {
			summary = fmt.Sprintf("%s %s -> %d",
				strings.ToUpper(strings.TrimSpace(rec.Method)),
				sanitizeOneLine(rec.Target, 76), rec.Status)
			if rec.Port > 0 {
				summary = fmt.Sprintf(":%d %s", rec.Port, summary)
			}
			if rec.Disposition != "" {
				summary += " [" + sanitizeOneLine(rec.Disposition, 24) + "]"
			} else if rec.UserAgent != "" {
				summary += " (" + sanitizeOneLine(rec.UserAgent, 32) + ")"
			}
		}
		href := ""
		if rec.SessionSID != "" {
			href = "/s/" + store.MakeSessionID(rec.Sensor, rec.SessionSID)
		}
		s.hub.broadcastEvent(store.LiveEvent{
			TS:       ts,
			Kind:     kind,
			Proto:    pLabel,
			RemoteIP: rec.RemoteIP,
			Host:     rec.Hostname,
			OS:       rec.OS,
			Summary:  summary,
			Href:     href,
		})
	}
}

func (s *Server) broadcastAuthLive(batch *ingest.AuthBatch) {
	if s.hub == nil || batch == nil {
		return
	}
	startIdx := max(len(batch.Attempts)-25, 0)
	for i := startIdx; i < len(batch.Attempts); i++ {
		att := &batch.Attempts[i]
		ts := att.TS.UTC()
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		kind := "reject"
		if att.Accepted {
			kind = "login"
		}
		proto := liveProtoFromAuth(att.Method, att.ClientVersion)
		secret := sanitizeOneLine(att.Secret, 26)
		if strings.EqualFold(att.Method, "publickey") && len(secret) > 20 {
			secret = secret[:20] + "..."
		}
		s.hub.broadcastEvent(store.LiveEvent{
			TS:       ts,
			Kind:     kind,
			Proto:    proto,
			RemoteIP: att.RemoteIP,
			Host:     batch.Hostname,
			OS:       batch.OS,
			Summary:  fmt.Sprintf("%s:%s [%s]", sanitizeOneLine(att.User, 22), secret, sanitizeOneLine(att.Method, 14)),
			Alert:    att.Accepted,
		})
	}
}

func liveProtoFromRequest(raw string, port int) string {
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
	case low != "":
		return strings.ToUpper(low)
	default:
		return "TCP"
	}
}

func liveProtoFromAuth(method, client string) string {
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

func liveProtoFromSession(authMethod, client, localAddr string) string {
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

func classifyLiveBundleEvent(evKind, input string, exitCode int, sessProto string) (kind, proto, summary string) {
	switch evKind {
	case "sql":
		return "sql", "PGSQL", input
	case "styx":
		return "styx", "STYX", input
	case "http", "http-submission", "http-upload":
		p := sessProto
		if p != "HTTPS" && p != "DOCKER" {
			p = "HTTP"
		}
		return "req", p, input
	default:
		if exitCode != 0 {
			return "cmd", sessProto, fmt.Sprintf("$ %s [rc=%d]", input, exitCode)
		}
		return "cmd", sessProto, "$ " + input
	}
}
