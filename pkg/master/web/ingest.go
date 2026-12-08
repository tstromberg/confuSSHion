package web

import (
	"compress/gzip"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"k8s.io/klog/v2"
)

func (s *Server) authenticateToken(r *http.Request) (sensorOverride string, ok bool) {
	if len(s.tokens) == 0 {
		return "", false
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(authz, "Bearer ") {
		return "", false
	}
	provided := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	if provided == "" {
		return "", false
	}
	for tok, sensorName := range s.tokens {
		if subtle.ConstantTimeCompare([]byte(provided), []byte(tok)) == 1 {
			return sensorName, true
		}
	}
	return "", false
}

func (s *Server) authenticateIngest(r *http.Request) (sensorOverride string, ok bool) {
	if len(s.tokens) == 0 {
		return "", s.allowUnauthIngest
	}
	return s.authenticateToken(r)
}

func decodeIngestJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, ingest.MaxPayloadBytes)
	var reader io.Reader = r.Body
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		gzr, err := gzip.NewReader(r.Body)
		if err != nil {
			return fmt.Errorf("open gzip body: %w", err)
		}
		defer gzr.Close() //nolint:errcheck // read-only body
		reader = io.LimitReader(gzr, ingest.MaxPayloadBytes+1)
	}
	dec := json.NewDecoder(reader)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("decode json: %w", err)
	}
	return nil
}

func (s *Server) handleIngestSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tokenSensor, ok := s.authenticateIngest(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var bundle ingest.SessionBundle
	if err := decodeIngestJSON(w, r, &bundle); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if bundle.Sensor == "" {
		bundle.Sensor = tokenSensor
	}
	if bundle.Sensor == "" {
		bundle.Sensor = "default"
	}
	if strings.TrimSpace(bundle.SID) == "" {
		http.Error(w, "missing sid", http.StatusBadRequest)
		return
	}

	id, isNew, err := s.store.IngestSession(r.Context(), &bundle)
	if err != nil {
		klog.Errorf("ingest session %s/%s: %v", bundle.Sensor, bundle.SID, err)
		http.Error(w, "ingest failed", http.StatusInternalServerError)
		return
	}
	if err := s.store.TouchSensorFromSession(r.Context(), &bundle, requestClientIP(r), time.Now().UTC()); err != nil {
		klog.Warningf("touch sensor %s from session: %v", bundle.Sensor, err)
	}

	if s.roaster != nil {
		s.roaster.Trigger()
	}
	if len(bundle.Samples) > 0 {
		s.triggerReportBackfill()
	}

	hash := ""
	if sess, err := s.store.GetSessionSummary(r.Context(), id); err == nil {
		hash = sess.PersonalityHash
		tag := "CLOSED"
		if isNew {
			tag = "NEW-BOT"
		}
		dur := (time.Duration(sess.DurationMS) * time.Millisecond).Round(100 * time.Millisecond)
		line := fmt.Sprintf("%s  %-7s  %-15s  %s:%s -> %s (%s)  %q (%s, %d cmds, %d errs)  /s/%s",
			time.Now().UTC().Format(time.RFC3339), tag, sess.RemoteIP,
			sanitizeOneLine(sess.User, 24), sanitizeOneLine(sess.Password, 24),
			sess.Hostname, sess.OS, sanitizeOneLine(sess.PersonalityName, 40),
			dur, sess.CommandCount, sess.ErrorCount, sess.ID)
		s.hub.broadcast(line)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	type ingestResp struct {
		ID              string `json:"id"`
		PersonalityHash string `json:"personality_hash"`
		NewSpecies      bool   `json:"new_species"`
	}
	resp := ingestResp{
		ID:              id,
		PersonalityHash: hash,
		NewSpecies:      isNew,
	}
	if encErr := json.NewEncoder(w).Encode(resp); encErr != nil {
		klog.Warningf("encode ingest session response: %v", encErr)
	}
}

func (s *Server) handleIngestRequests(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tokenSensor, ok := s.authenticateIngest(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var batch ingest.RequestBatch
	if err := decodeIngestJSON(w, r, &batch); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if batch.Sensor == "" {
		batch.Sensor = tokenSensor
	}
	if batch.Sensor == "" {
		batch.Sensor = "default"
	}
	if len(batch.Records) == 0 || len(batch.Records) > 100 {
		http.Error(w, "records must contain between 1 and 100 requests", http.StatusBadRequest)
		return
	}
	for i := range batch.Records {
		if batch.Records[i].Sensor == "" {
			batch.Records[i].Sensor = batch.Sensor
		}
	}
	if err := s.store.IngestRequestBatch(r.Context(), &batch); err != nil {
		klog.Errorf("ingest request batch sensor=%s count=%d: %v", batch.Sensor, len(batch.Records), err)
		http.Error(w, "ingest failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte("{\"accepted\":true}\n")) //nolint:errcheck // best-effort response
}

func (s *Server) handleIngestAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tokenSensor, ok := s.authenticateIngest(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var batch ingest.AuthBatch
	if err := decodeIngestJSON(w, r, &batch); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if batch.Sensor == "" {
		batch.Sensor = tokenSensor
	}
	if batch.Sensor == "" {
		batch.Sensor = "default"
	}

	inserted, err := s.store.IngestAuthBatch(r.Context(), &batch)
	if err != nil {
		klog.Errorf("ingest auth batch %s: %v", batch.Sensor, err)
		http.Error(w, "ingest auth failed", http.StatusInternalServerError)
		return
	}
	if err := s.store.TouchSensorFromAuth(r.Context(), &batch, requestClientIP(r), time.Now().UTC()); err != nil {
		klog.Warningf("touch sensor %s from auth: %v", batch.Sensor, err)
	}

	// Broadcast up to 5 recent attempts to the /live scanner so it stays readable.
	startIdx := max(len(batch.Attempts)-5, 0)
	for i := startIdx; i < len(batch.Attempts); i++ {
		att := &batch.Attempts[i]
		status := "REJECT"
		if att.Accepted {
			status = "LOGIN "
		}
		secret := sanitizeOneLine(att.Secret, 28)
		if att.Method == "publickey" && len(secret) > 20 {
			secret = secret[:20] + "..."
		}
		line := fmt.Sprintf("%s  %-7s  %-15s  %s:%s -> %s (%s)",
			att.TS.UTC().Format(time.RFC3339), status, att.RemoteIP,
			sanitizeOneLine(att.User, 24), secret, batch.Hostname, batch.OS)
		s.hub.broadcast(line)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	type authResp struct {
		Inserted int `json:"inserted"`
	}
	if encErr := json.NewEncoder(w).Encode(authResp{Inserted: inserted}); encErr != nil {
		klog.Warningf("encode ingest auth response: %v", encErr)
	}
}

func (s *Server) handleIngestVerdict(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := s.authenticateIngest(r); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var upd ingest.VerdictUpdate
	if err := decodeIngestJSON(w, r, &upd); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if upd.SHA256 == "" || upd.Verdict == "" {
		http.Error(w, errors.New("missing sha256 or verdict").Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.UpdateVerdict(r.Context(), upd.SHA256, upd.Verdict); err != nil {
		klog.Errorf("ingest verdict %s: %v", upd.SHA256, err)
		http.Error(w, "update verdict failed", http.StatusInternalServerError)
		return
	}
	s.triggerReportBackfill()
	s.pageCache.flush()
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) handleIngestCheckin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tokenSensor, ok := s.authenticateIngest(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var checkin ingest.Checkin
	if err := decodeIngestJSON(w, r, &checkin); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if checkin.Sensor == "" {
		checkin.Sensor = tokenSensor
	}
	if checkin.Sensor == "" {
		checkin.Sensor = "default"
	}
	if checkin.Env == "" && checkin.Hostname == "" {
		http.Error(w, "missing env or hostname", http.StatusBadRequest)
		return
	}

	checkin.PublicHost = sanitizePublicHost(checkin.PublicHost)
	if checkin.PublicHost == "" {
		checkin.PublicHost = requestClientIP(r)
	}

	if err := s.store.RecordCheckin(r.Context(), &checkin, time.Now().UTC()); err != nil {
		klog.Errorf("ingest checkin %s: %v", checkin.Sensor, err)
		http.Error(w, "checkin failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	type checkinResp struct {
		PublicHost string `json:"public_host,omitempty"`
		OK         bool   `json:"ok"`
	}
	if encErr := json.NewEncoder(w).Encode(checkinResp{OK: true, PublicHost: checkin.PublicHost}); encErr != nil {
		klog.Warningf("encode ingest checkin response: %v", encErr)
	}
}

// requestClientIP extracts the sensor's connecting IP address, honoring reverse
// proxy headers only when the immediate TCP peer is loopback, private, or
// link-local (such as a local nginx/caddy/haproxy frontend).
func requestClientIP(r *http.Request) string {
	peer, hasPeer := parseIPString(r.RemoteAddr)
	if hasPeer && isPublicIP(peer) {
		return peer.String()
	}

	var fallback netip.Addr
	checkCandidate := func(raw string) (netip.Addr, bool) {
		addr, ok := parseIPString(raw)
		if !ok || addr.IsUnspecified() {
			return netip.Addr{}, false
		}
		if isPublicIP(addr) {
			return addr, true
		}
		if !fallback.IsValid() {
			fallback = addr
		}
		return netip.Addr{}, false
	}

	for _, hdr := range []string{"CF-Connecting-IP", "X-Real-IP"} {
		if val := strings.TrimSpace(r.Header.Get(hdr)); val != "" {
			if addr, ok := checkCandidate(val); ok {
				return addr.String()
			}
		}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		for part := range strings.SplitSeq(xff, ",") {
			if addr, ok := checkCandidate(part); ok {
				return addr.String()
			}
		}
	}
	if fallback.IsValid() {
		return fallback.String()
	}
	if hasPeer && !peer.IsUnspecified() {
		return peer.String()
	}
	return ""
}

func parseIPString(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isPublicIP(addr netip.Addr) bool {
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() && !addr.IsLoopback()
}

// sanitizePublicHost validates an IP address or RFC 1123 DNS hostname suitable
// for embedding in ssh:// and telnet:// URIs.
func sanitizePublicHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 253 {
		return ""
	}
	trimmed := strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() {
			return ""
		}
		return addr.String()
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return ""
	}
	hasAlpha := false
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for i := range len(label) {
			c := label[i]
			switch {
			case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
				hasAlpha = true
			case (c >= '0' && c <= '9') || c == '-':
			default:
				return ""
			}
		}
	}
	if !hasAlpha {
		return ""
	}
	return s
}
