package web

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	mstore "github.com/tstromberg/confuSSHion/pkg/master/store"
	"k8s.io/klog/v2"
)

func parseAuditBool(q url.Values, key string) bool {
	v := strings.ToLower(strings.TrimSpace(q.Get(key)))
	return v == "1" || v == "true" || v == "yes"
}

func parseAuditIntDefault(q url.Values, key string, def int, allowZero bool) int {
	raw := strings.TrimSpace(q.Get(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if allowZero && n >= 0 {
		return n
	}
	if !allowZero && n > 0 {
		return n
	}
	return def
}

func parseAuditOptionalInt(q url.Values, key string) *int {
	raw := strings.TrimSpace(q.Get(key))
	if raw == "" {
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return nil
	}
	return &n
}

func writeAuditJSON(w http.ResponseWriter, r *http.Request, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		return
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(payload); err != nil {
		klog.Warningf("encode audit json %s: %v", r.URL.Path, err)
	}
}

func requireReadOnlyMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

func parseRequestAuditTime(raw string, fallback, now time.Time, relative bool) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	if relative {
		if d, err := time.ParseDuration(raw); err == nil && d >= 0 {
			return now.Add(-d), nil
		}
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

// handleAuditRequests serves GET /api/v1/audit/requests with request records
// independent of attack sessions. since accepts a duration such as 45m or an
// RFC3339 timestamp; until accepts an RFC3339 timestamp.
func (s *Server) handleAuditRequests(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}
	q := r.URL.Query()
	now := time.Now().UTC()
	since, err := parseRequestAuditTime(q.Get("since"), now.Add(-24*time.Hour), now, true)
	if err != nil {
		http.Error(w, "since must be a duration (for example 45m) or RFC3339 timestamp", http.StatusBadRequest)
		return
	}
	until, err := parseRequestAuditTime(q.Get("until"), now, now, false)
	if err != nil {
		http.Error(w, "until must be an RFC3339 timestamp", http.StatusBadRequest)
		return
	}
	if since.After(until) {
		http.Error(w, "since must not be after until", http.StatusBadRequest)
		return
	}
	filter := mstore.RequestAuditFilter{
		Since: since, Until: until,
		Protocol: strings.ToLower(strings.TrimSpace(q.Get("protocol"))),
		Sensor:   strings.TrimSpace(q.Get("sensor")), RemoteIP: strings.TrimSpace(q.Get("remote_ip")),
		Method:      strings.ToUpper(strings.TrimSpace(q.Get("method"))),
		Disposition: strings.TrimSpace(q.Get("disposition")),
		Query:       strings.TrimSpace(q.Get("q")),
		Limit:       parseAuditIntDefault(q, "limit", 100, false),
		Offset:      parseAuditIntDefault(q, "offset", 0, true),
	}
	if raw := strings.TrimSpace(q.Get("status")); raw != "" {
		status, parseErr := strconv.Atoi(raw)
		if parseErr != nil || status < 100 || status > 599 {
			http.Error(w, "status must be an HTTP status code", http.StatusBadRequest)
			return
		}
		filter.Status = &status
	}
	report, err := s.store.AuditRequests(r.Context(), filter)
	if err != nil {
		klog.Errorf("audit requests: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeAuditJSON(w, r, report)
}

// handleAuditLLM serves GET /api/v1/audit/llm with a JSON report of commands
// and binaries that required LLM fallback across personas, plus legacy
// historical exec/interactive sessions that predated per-program tracking.
//
// Query parameters: env, days (default 30; 0 = all), limit (default 50; max 200), base_only.
func (s *Server) handleAuditLLM(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}
	q := r.URL.Query()
	filter := mstore.LLMAuditFilter{
		Env:      strings.TrimSpace(q.Get("env")),
		Days:     parseAuditIntDefault(q, "days", 30, true),
		Limit:    parseAuditIntDefault(q, "limit", 50, false),
		BaseOnly: parseAuditBool(q, "base_only"),
	}
	report, err := s.store.AuditLLMFallbacks(r.Context(), filter, s.publicURL)
	if err != nil {
		klog.Errorf("audit llm fallbacks: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeAuditJSON(w, r, report)
}

// handleAuditCommands serves GET /api/v1/audit/commands with recent or
// deduplicated commands, platform metadata, exit codes, and captured output.
//
// Query parameters: env, days (default 30; 0 = all), limit (default 50; max 200),
// dedupe, errors_only, exit_code, q.
func (s *Server) handleAuditCommands(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}
	q := r.URL.Query()
	filter := mstore.CommandAuditFilter{
		Env:        strings.TrimSpace(q.Get("env")),
		Query:      strings.TrimSpace(q.Get("q")),
		Days:       parseAuditIntDefault(q, "days", 30, true),
		Limit:      parseAuditIntDefault(q, "limit", 50, false),
		Dedupe:     parseAuditBool(q, "dedupe"),
		ErrorsOnly: parseAuditBool(q, "errors_only"),
		ExitCode:   parseAuditOptionalInt(q, "exit_code"),
	}
	report, err := s.store.AuditCommands(r.Context(), filter, s.publicURL)
	if err != nil {
		klog.Errorf("audit commands: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeAuditJSON(w, r, report)
}

// handleAuditErrors serves GET /api/v1/audit/errors with ranked missing
// commands, non-zero exit command failures, and unsupported shell constructs.
//
// Query parameters: env, days (default 30; 0 = all), limit (default 50; max 200), exit_code.
func (s *Server) handleAuditErrors(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}
	q := r.URL.Query()
	filter := mstore.ErrorAuditFilter{
		Env:      strings.TrimSpace(q.Get("env")),
		Days:     parseAuditIntDefault(q, "days", 30, true),
		Limit:    parseAuditIntDefault(q, "limit", 50, false),
		ExitCode: parseAuditOptionalInt(q, "exit_code"),
	}
	report, err := s.store.AuditErrors(r.Context(), filter, s.publicURL)
	if err != nil {
		klog.Errorf("audit errors: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeAuditJSON(w, r, report)
}

// handleAuditUnsupported serves GET /api/v1/audit/unsupported with ranked and
// recent shell OnUnsupported construct observations.
//
// Query parameters: env, kind, days (default 30; 0 = all), limit (default 50; max 200).
func (s *Server) handleAuditUnsupported(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}
	q := r.URL.Query()
	filter := mstore.UnsupportedAuditFilter{
		Env:   strings.TrimSpace(q.Get("env")),
		Kind:  strings.TrimSpace(q.Get("kind")),
		Days:  parseAuditIntDefault(q, "days", 30, true),
		Limit: parseAuditIntDefault(q, "limit", 50, false),
	}
	report, err := s.store.AuditUnsupported(r.Context(), filter, s.publicURL)
	if err != nil {
		klog.Errorf("audit unsupported: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeAuditJSON(w, r, report)
}

// handleAuditSessionRoute serves GET /api/v1/audit/sessions/{id}.
func (s *Server) handleAuditSessionRoute(w http.ResponseWriter, r *http.Request) {
	if !requireReadOnlyMethod(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/audit/sessions/")
	id = strings.TrimSuffix(strings.TrimSpace(id), ".json")
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	s.handleSessionJSON(w, r, id)
}

// handleSessionJSON serves GET /s/{id}.json, Accept: application/json on
// /s/{id}, and GET /api/v1/audit/sessions/{id}.
func (s *Server) handleSessionJSON(w http.ResponseWriter, r *http.Request, id string) {
	if !requireReadOnlyMethod(w, r) {
		return
	}
	report, err := s.store.AuditSession(r.Context(), id, s.publicURL)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, `{"error":"session not found"}`, http.StatusNotFound)
			return
		}
		klog.Errorf("audit session %s: %v", id, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeAuditJSON(w, r, report)
}

func wantsJSON(r *http.Request) bool {
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html")
}
