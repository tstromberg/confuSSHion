package web

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/master/store"
	"github.com/tstromberg/confuSSHion/pkg/notify"
	"k8s.io/klog/v2"
)

const (
	canaryWebhookPrefix = "/api/v1/webhooks/canarytokens/"
	maxCanaryBodyBytes  = 256 << 10
	maxCanaryExtraBytes = 16 << 10
)

type canaryWebhookPayload struct {
	Channel        string          `json:"channel"`
	TokenType      string          `json:"token_type"`
	Token          string          `json:"token"`
	Canarytoken    string          `json:"canarytoken"`
	Memo           string          `json:"memo"`
	Reminder       string          `json:"reminder"`
	Time           string          `json:"time"`
	Timestamp      string          `json:"timestamp"`
	TimestampCap   string          `json:"Timestamp"`
	SrcIP          string          `json:"src_ip"`
	SourceIP       string          `json:"source_ip"`
	ManageURL      string          `json:"manage_url"`
	Message        string          `json:"message"`
	Text           string          `json:"text"`
	CanaryName     string          `json:"CanaryName"`
	AdditionalData json.RawMessage `json:"additional_data"`
}

func (p *canaryWebhookPayload) normalizedToken() string {
	if s := strings.TrimSpace(p.Token); s != "" {
		return s
	}
	return strings.TrimSpace(p.Canarytoken)
}

func (p *canaryWebhookPayload) normalizedMemo() string {
	if s := strings.TrimSpace(p.Memo); s != "" {
		return s
	}
	return strings.TrimSpace(p.Reminder)
}

func (p *canaryWebhookPayload) normalizedTime() string {
	for _, s := range []string{p.Time, p.Timestamp, p.TimestampCap} {
		if t := strings.TrimSpace(s); t != "" {
			return t
		}
	}
	return ""
}

func (p *canaryWebhookPayload) normalizedSrcIP() string {
	if s := strings.TrimSpace(p.SrcIP); s != "" {
		return s
	}
	return strings.TrimSpace(p.SourceIP)
}

func (p *canaryWebhookPayload) isValidationProbe() bool {
	if strings.EqualFold(strings.TrimSpace(p.CanaryName), "DummyDevice") {
		return true
	}
	tok := p.normalizedToken()
	memo := p.normalizedMemo()
	srcIP := p.normalizedSrcIP()
	if strings.EqualFold(tok, "example-canary-token-id") {
		return true
	}
	if strings.EqualFold(memo, "test webhook payload") {
		return true
	}
	if strings.Contains(strings.ToLower(p.ManageURL), "example.com") {
		return true
	}
	for _, msg := range []string{p.Message, p.Text, memo} {
		if strings.Contains(strings.ToLower(msg), "congratulations") {
			return true
		}
	}
	return tok == "" && srcIP == "" && strings.TrimSpace(p.TokenType) == ""
}

func (s *Server) handleCanaryWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.canaryWebhookSecret == "" {
		http.NotFound(w, r)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, canaryWebhookPrefix)
	provided, purpose, _ := strings.Cut(rest, "/")
	purpose = strings.Trim(strings.TrimSpace(purpose), "/")
	if provided == "" ||
		subtle.ConstantTimeCompare([]byte(provided), []byte(s.canaryWebhookSecret)) != 1 {
		klog.Warningf("canarytokens webhook unauthorized from=%s purpose=%q", r.RemoteAddr, sanitizeOneLine(purpose, 64))
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCanaryBodyBytes)
	var payload canaryWebhookPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		klog.Warningf("canarytokens webhook bad json from=%s purpose=%q: %v", r.RemoteAddr, sanitizeOneLine(purpose, 64), err)
		http.Error(w, fmt.Sprintf("decode json: %v", err), http.StatusBadRequest)
		return
	}

	if payload.isValidationProbe() {
		klog.Infof("canarytokens webhook validation probe accepted from=%s purpose=%q", r.RemoteAddr, sanitizeOneLine(purpose, 64))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","test":true}` + "\n")) //nolint:errcheck // best-effort response
		return
	}

	userAgent, geoSummary, extraJSON := parseCanaryAdditional(payload.AdditionalData)
	tokenType := sanitizeOneLine(payload.TokenType, 64)
	memo := sanitizeOneLine(payload.normalizedMemo(), 256)
	if purpose != "" {
		cleanPurpose := sanitizeOneLine(purpose, 64)
		if tokenType == "" {
			tokenType = cleanPurpose
		}
		if memo == "" {
			memo = cleanPurpose
		} else if !strings.Contains(strings.ToLower(memo), strings.ToLower(cleanPurpose)) {
			memo = sanitizeOneLine("["+cleanPurpose+"] "+memo, 256)
		}
	}
	hit := &store.CanaryHit{
		ReceivedAt:     time.Now().UTC(),
		EventTime:      sanitizeOneLine(payload.normalizedTime(), 64),
		Channel:        sanitizeOneLine(payload.Channel, 32),
		TokenType:      tokenType,
		Token:          sanitizeOneLine(payload.normalizedToken(), 128),
		Memo:           memo,
		SrcIP:          sanitizeOneLine(payload.normalizedSrcIP(), 64),
		UserAgent:      sanitizeOneLine(userAgent, 200),
		GeoSummary:     sanitizeOneLine(geoSummary, 160),
		AdditionalJSON: extraJSON,
	}

	id, err := s.store.InsertCanaryHit(r.Context(), hit)
	if err != nil {
		klog.Errorf("insert canary hit: %v", err)
		http.Error(w, "store canary hit failed", http.StatusInternalServerError)
		return
	}
	hit.ID = id
	s.pageCache.flush()

	klog.Warningf("canarytoken TRIPPED id=%d type=%q channel=%q src_ip=%q memo=%q token=%q",
		id, hit.TokenType, hit.Channel, hit.SrcIP, hit.Memo, hit.Token)

	s.hub.broadcastEvent(store.LiveEvent{
		TS:       hit.ReceivedAt.UTC(),
		Kind:     "canary",
		Proto:    "CANARY",
		Dir:      "in",
		RemoteIP: hit.SrcIP,
		Summary:  fmt.Sprintf("[%s/%s] %q", hit.TokenType, hit.Channel, sanitizeOneLine(hit.Memo, 64)),
		Href:     "/canaries",
		Alert:    true,
	})

	s.notifyCanaryHit(hit)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	resp := struct {
		Status string `json:"status"`
		ID     int64  `json:"id"`
	}{Status: "ok", ID: id}
	if encErr := json.NewEncoder(w).Encode(resp); encErr != nil {
		klog.Warningf("encode canary webhook response: %v", encErr)
	}
}

func (s *Server) notifyCanaryHit(hit *store.CanaryHit) {
	if s.notifier == nil || hit == nil {
		return
	}
	label := hit.Memo
	if label == "" {
		label = hit.TokenType
	}
	if label == "" {
		label = hit.Token
	}
	if label == "" {
		label = "unknown token"
	}

	var body strings.Builder
	if hit.TokenType != "" || hit.Channel != "" {
		fmt.Fprintf(&body, "type: %s", hit.TokenType)
		if hit.Channel != "" {
			fmt.Fprintf(&body, " (%s)", hit.Channel)
		}
		body.WriteByte('\n')
	}
	if hit.SrcIP != "" {
		fmt.Fprintf(&body, "src_ip: %s\n", hit.SrcIP)
	}
	if hit.GeoSummary != "" {
		fmt.Fprintf(&body, "geo: %s\n", hit.GeoSummary)
	}
	if hit.UserAgent != "" {
		fmt.Fprintf(&body, "ua: %s\n", hit.UserAgent)
	}
	if hit.EventTime != "" {
		fmt.Fprintf(&body, "time: %s\n", hit.EventTime)
	}
	click := ""
	if s.publicURL != "" {
		click = s.publicURL + "/canaries"
		body.WriteString(click)
	}
	s.notifier.Send(notify.Message{
		Title:    fmt.Sprintf("Canarytoken tripped: %s", label),
		Body:     strings.TrimSpace(body.String()),
		Click:    click,
		Priority: "high",
		Tags:     "bird,rotating_light",
	})
}

func parseCanaryAdditional(raw json.RawMessage) (userAgent, geoSummary, cleanedJSON string) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", "", ""
	}
	var m map[string]any
	if err := json.Unmarshal(trimmed, &m); err != nil {
		if len(trimmed) > maxCanaryExtraBytes {
			trimmed = trimmed[:maxCanaryExtraBytes]
		}
		return "", "", string(trimmed)
	}
	// Strip any accidentally nested secret URLs before storing/rendering.
	delete(m, "manage_url")

	if ua, ok := m["useragent"].(string); ok && strings.TrimSpace(ua) != "" {
		userAgent = ua
	} else if ua, ok := m["user_agent"].(string); ok && strings.TrimSpace(ua) != "" {
		userAgent = ua
	}

	if geo, ok := m["geo_info"].(map[string]any); ok {
		var parts []string
		for _, k := range []string{"city", "region", "country"} {
			if v, ok := geo[k].(string); ok && strings.TrimSpace(v) != "" {
				parts = append(parts, strings.TrimSpace(v))
			}
		}
		geoSummary = strings.Join(parts, ", ")
		if org, ok := geo["org"].(string); ok && strings.TrimSpace(org) != "" {
			if geoSummary != "" {
				geoSummary += " (" + strings.TrimSpace(org) + ")"
			} else {
				geoSummary = strings.TrimSpace(org)
			}
		}
	}

	compacted, err := json.Marshal(m)
	if err != nil {
		return userAgent, geoSummary, ""
	}
	if len(compacted) > maxCanaryExtraBytes {
		compacted = compacted[:maxCanaryExtraBytes]
	}
	return userAgent, geoSummary, string(compacted)
}

func (s *Server) handleCanaries(w http.ResponseWriter, r *http.Request) {
	const pageSize = 50
	page := 1
	if p, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && p > 1 {
		page = p
	}
	offset := (page - 1) * pageSize
	hits, err := s.store.ListCanaryHits(r.Context(), pageSize+1, offset)
	if err != nil {
		http.Error(w, "error loading canary hits", http.StatusInternalServerError)
		return
	}
	hasNext := len(hits) > pageSize
	if hasNext {
		hits = hits[:pageSize]
	}
	total, _ := s.store.CountCanaryHits(r.Context()) //nolint:errcheck // best-effort count

	var prevURL, nextURL string
	if page > 1 {
		prevURL = fmt.Sprintf("/canaries?page=%d", page-1)
	}
	if hasNext {
		nextURL = fmt.Sprintf("/canaries?page=%d", page+1)
	}

	bp := s.base("Canarytokens", "canaries", "")
	bp.OGTitle = "Tripped Canarytokens :: " + s.siteTitle
	bp.OGDesc = "Live feed of Canarytokens exfiltrated from confuSSHion honeypots and detonated in the wild."

	s.render(w, http.StatusOK, "canaries.html", struct {
		basePage

		PrevURL    string
		NextURL    string
		Hits       []store.CanaryHit
		TotalCount int
		PageNum    int
	}{
		basePage:   bp,
		PrevURL:    prevURL,
		NextURL:    nextURL,
		Hits:       hits,
		TotalCount: total,
		PageNum:    page,
	})
}
