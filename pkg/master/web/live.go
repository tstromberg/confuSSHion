package web

import (
	"context"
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
	proto := store.SessionProtoLabel(bundle.AuthMethod, bundle.ClientVersion, bundle.LocalAddr)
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
		Dir:      "in",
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
			Dir:      "in",
			RemoteIP: sess.RemoteIP,
			Host:     sess.Hostname,
			OS:       sess.OS,
			Summary:  sum,
			Href:     "/s/" + sess.ID,
		})
	}

	// 3. Commands, login MOTDs, SQL queries, Styx ops, HTTP responses, and their
	// server responses (capped to keep feed readable).
	emittedEvents := 0
	for i := range bundle.Events {
		ev := &bundle.Events[i]
		if emittedEvents >= 25 {
			break
		}
		ts := ev.TS.UTC()
		if ts.IsZero() {
			ts = connTS
		}
		liveEvts := store.LiveEventsFromSessionEvent(&store.LiveSessionEventInput{
			TS:            ts,
			Kind:          ev.Kind,
			Input:         ev.Input,
			Output:        ev.Output,
			RemoteIP:      sess.RemoteIP,
			Host:          sess.Hostname,
			OS:            sess.OS,
			AuthMethod:    bundle.AuthMethod,
			ClientVersion: bundle.ClientVersion,
			LocalAddr:     bundle.LocalAddr,
			Href:          "/s/" + sess.ID,
			ExitCode:      ev.ExitCode,
		})
		if len(liveEvts) == 0 {
			continue
		}
		emittedEvents++
		for j := range liveEvts {
			s.hub.broadcastEvent(liveEvts[j])
		}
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
			Dir:      "in",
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

func (s *Server) broadcastRequestsLive(ctx context.Context, batch *ingest.RequestBatch) {
	if s.hub == nil || batch == nil {
		return
	}
	startIdx := max(len(batch.Records)-40, 0)
	for i := startIdx; i < len(batch.Records); i++ {
		rec := &batch.Records[i]
		href := ""
		includeResp := true
		if rec.SessionSID != "" {
			sessID := store.MakeSessionID(rec.Sensor, rec.SessionSID)
			href = "/s/" + sessID
			if s.store != nil && s.store.HasHTTPResponseEvent(ctx, sessID) {
				includeResp = false
			}
		}
		liveEvts := store.LiveEventsFromRequest(&store.LiveRequestInput{
			TS:              rec.TS,
			Protocol:        rec.Protocol,
			RemoteIP:        rec.RemoteIP,
			Host:            rec.Hostname,
			OS:              rec.OS,
			Method:          rec.Method,
			Target:          rec.Target,
			Disposition:     rec.Disposition,
			UserAgent:       rec.UserAgent,
			ResponsePreview: rec.ResponsePreview,
			Href:            href,
			ResponseBytes:   rec.ResponseBytes,
			Port:            rec.Port,
			Status:          rec.Status,
		}, includeResp)
		for j := range liveEvts {
			s.hub.broadcastEvent(liveEvts[j])
		}
	}
}

func (s *Server) broadcastAuthLive(batch *ingest.AuthBatch) {
	if s.hub == nil || batch == nil {
		return
	}
	startIdx := max(len(batch.Attempts)-25, 0)
	for i := startIdx; i < len(batch.Attempts); i++ {
		att := &batch.Attempts[i]
		s.hub.broadcastEvent(store.LiveEventFromAuth(&store.LiveAuthInput{
			TS:            att.TS,
			Host:          batch.Hostname,
			OS:            batch.OS,
			RemoteIP:      att.RemoteIP,
			User:          att.User,
			Method:        att.Method,
			Secret:        att.Secret,
			ClientVersion: att.ClientVersion,
			Accepted:      att.Accepted,
		}))
	}
}
