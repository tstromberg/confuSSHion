package web

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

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
