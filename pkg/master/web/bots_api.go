package web

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"k8s.io/klog/v2"
)

const maxBotNameRunes = 100

// handleBotAPI serves authenticated bot administration endpoints:
// POST, PATCH, or PUT /api/v1/bots/{hash} (or /api/v1/bots/{hash}/rename).
func (s *Server) handleBotAPI(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/bots/")
	hash, suffix, hasSlash := strings.Cut(rest, "/")
	hash = strings.TrimSpace(hash)
	if hash == "" || (hasSlash && suffix != "rename") {
		http.NotFound(w, r)
		return
	}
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
	name, err := validateBotName(req.Name)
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

func validateBotName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("missing name")
	}
	if utf8.RuneCountInString(name) > maxBotNameRunes {
		return "", errors.New("name exceeds maximum length")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", errors.New("name contains control characters")
		}
	}
	return name, nil
}
