package web

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tstromberg/confuSSHion/pkg/master/store"
	"k8s.io/klog/v2"
)

const (
	maxBotNameRunes = 100
	maxBotHintRunes = 300
)

// handleBotAPI serves authenticated bot administration endpoints:
//   - POST, PATCH, or PUT /api/v1/bots/{hash} (or /api/v1/bots/{hash}/rename)
//   - POST /api/v1/bots/{hash}/regenerate (or /api/v1/bots/{hash}/roast)
func (s *Server) handleBotAPI(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/bots/")
	hash, suffix, hasSlash := strings.Cut(rest, "/")
	hash = strings.TrimSpace(hash)
	if hash == "" {
		http.NotFound(w, r)
		return
	}
	if !hasSlash || suffix == "rename" {
		s.handleRenameBot(w, r, hash)
		return
	}
	if suffix == "regenerate" || suffix == "roast" {
		s.handleRegenerateBot(w, r, hash)
		return
	}
	http.NotFound(w, r)
}

func (s *Server) handleRenameBot(w http.ResponseWriter, r *http.Request, hash string) {
	if r.Method != http.MethodPost && r.Method != http.MethodPatch && r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := s.authenticateToken(r); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var req struct {
		Name string `json:"name"`
	}
	if err := decodeIngestJSON(w, r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	name, err := validateBotText(req.Name, "name", maxBotNameRunes, true)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	oldName, err := s.store.RenamePersonality(r.Context(), hash, name)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "bot not found", http.StatusNotFound)
			return
		}
		klog.Errorf("rename bot %s: %v", hash, err)
		http.Error(w, "rename bot failed", http.StatusInternalServerError)
		return
	}
	if s.roaster != nil && oldName != name {
		s.roaster.Trigger()
	}
	s.pageCache.flush()
	klog.Infof("bot[%s] renamed %q -> %q", hash, oldName, name)

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	type renameResp struct {
		Hash         string `json:"hash"`
		PreviousName string `json:"previous_name"`
		Name         string `json:"name"`
	}
	resp := renameResp{
		Hash:         hash,
		PreviousName: oldName,
		Name:         name,
	}
	if encErr := json.NewEncoder(w).Encode(resp); encErr != nil {
		klog.Warningf("encode rename bot response: %v", encErr)
	}
}

func (s *Server) handleRegenerateBot(w http.ResponseWriter, r *http.Request, hash string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := s.authenticateToken(r); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var req struct {
		Hint      string `json:"hint"`
		SessionID string `json:"session_id"`
	}
	if err := decodeIngestJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	hint, err := validateBotText(req.Hint, "hint", maxBotHintRunes, false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	sessionID, err := s.store.RequeueRoast(r.Context(), hash, hint, req.SessionID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "bot not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, store.ErrSessionNotFound) {
			http.Error(w, "session not found for bot", http.StatusBadRequest)
			return
		}
		klog.Errorf("requeue bot roast %s: %v", hash, err)
		http.Error(w, "requeue bot roast failed", http.StatusInternalServerError)
		return
	}
	if s.roaster != nil {
		s.roaster.Trigger()
	}
	s.pageCache.flush()
	klog.Infof("bot[%s] requeued for LLM roast (session=%q hint=%q)", hash, sessionID, hint)

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusAccepted)
	type regenerateResp struct {
		Hash       string `json:"hash"`
		SessionID  string `json:"session_id,omitempty"`
		Hint       string `json:"hint,omitempty"`
		Status     string `json:"status"`
		LLMEnabled bool   `json:"llm_enabled"`
	}
	resp := regenerateResp{
		Hash:       hash,
		SessionID:  sessionID,
		Hint:       hint,
		Status:     "pending",
		LLMEnabled: s.roaster != nil && s.roaster.Enabled(),
	}
	if encErr := json.NewEncoder(w).Encode(resp); encErr != nil {
		klog.Warningf("encode regenerate bot response: %v", encErr)
	}
}

func validateBotText(raw, field string, maxRunes int, required bool) (string, error) {
	val := strings.TrimSpace(raw)
	if val == "" {
		if required {
			return "", errors.New("missing " + field)
		}
		return "", nil
	}
	if utf8.RuneCountInString(val) > maxRunes {
		return "", errors.New(field + " exceeds maximum length")
	}
	for _, r := range val {
		if unicode.IsControl(r) {
			return "", errors.New(field + " contains control characters")
		}
	}
	return val, nil
}
