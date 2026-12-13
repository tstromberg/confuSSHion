// Package openwebui simulates the exposed self-registration flow used by
// Open WebUI deployments. It records attempted account creation and sign-in
// without connecting to an LLM or accepting a real credential.
package openwebui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	signupPath         = "/api/v1/auths/signup"
	signinPath         = "/api/v1/auths/signin"
	functionCreatePath = "/api/v1/functions/create"
	maxClients         = 4096
	sessionToken       = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJvcGVuLXdlYnV" +
		"pIiwicm9sZSI6ImFkbWluIn0.c2ltdWxhdGVkLW9wZW4td2VidWktdG9rZW4"
)

var (
	pythonDoubleShellCall = regexp.MustCompile(`(?s)(?:os\.(?:system|popen)|subprocess\.(?:run|Popen|call|check_output))\s*\(\s*"((?:[^"\\]|\\.)*)"`)
	pythonSingleShellCall = regexp.MustCompile(`(?s)(?:os\.(?:system|popen)|subprocess\.(?:run|Popen|call|check_output))\s*\(\s*'((?:[^'\\]|\\.)*)'`)
	pythonShellArgs       = regexp.MustCompile(`["'](?:/bin/)?(?:ba)?sh["']\s*,\s*["']-c["']\s*,\s*["']((?:[^"'\\]|\\.)*)["']`)
	functionID            = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	filterClass           = regexp.MustCompile(`(?m)^\s*class\s+Filter\b`)
	actionClass           = regexp.MustCompile(`(?m)^\s*class\s+Action\b`)
	eventClass            = regexp.MustCompile(`(?m)^\s*class\s+Event\b`)
	pythonUnescape        = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\'`, `'`, `\n`, "\n", `\r`, "\r", `\t`, "\t")
)

type account struct {
	Name     string
	Email    string
	Password string
}

type functionForm struct {
	ID      string         `json:"id"`
	Name    string         `json:"name"`
	Content string         `json:"content"`
	Meta    map[string]any `json:"meta"`
}

type functionRecord struct {
	ID        string         `json:"id"`
	UserID    string         `json:"user_id"`
	Name      string         `json:"name"`
	Type      string         `json:"type"`
	Content   string         `json:"content"`
	Meta      map[string]any `json:"meta"`
	IsActive  bool           `json:"is_active"`
	IsGlobal  bool           `json:"is_global"`
	UpdatedAt int64          `json:"updated_at"`
	CreatedAt int64          `json:"created_at"`
}

// App is a small, visitor-isolated Open WebUI authentication surface.
type App struct {
	mu        sync.Mutex
	accounts  map[string]account
	functions map[string]map[string]functionRecord
}

// New returns an empty Open WebUI surface.
func New() *App {
	return &App{
		accounts:  make(map[string]account),
		functions: make(map[string]map[string]functionRecord),
	}
}

// Handles reports whether r is one of Open WebUI's exposed auth endpoints.
func (*App) Handles(r *http.Request) bool {
	switch path.Clean("/" + r.URL.Path) {
	case signupPath, signinPath, functionCreatePath:
		return true
	default:
		return false
	}
}

// Respond handles signup and sign-in as Open WebUI does. The first account
// created by each remote client becomes an administrator, which keeps scans
// moving into later stages while isolating one visitor's state from another.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if path.Clean("/"+r.URL.Path) == functionCreatePath {
		return a.createFunction(r, body, run)
	}
	if r.Method != http.MethodPost {
		return reply(http.StatusMethodNotAllowed, map[string]any{"detail": "Method Not Allowed"}, "POST")
	}
	var in account
	if err := json.Unmarshal(body, &in); err != nil || strings.TrimSpace(in.Email) == "" || in.Password == "" {
		return reply(http.StatusUnprocessableEntity, map[string]any{"detail": "Invalid user data"}, "")
	}
	in.Email = strings.TrimSpace(in.Email)
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		in.Name = strings.Split(in.Email, "@")[0]
	}

	ip := remoteIP(r.RemoteAddr)
	switch path.Clean("/" + r.URL.Path) {
	case signupPath:
		a.mu.Lock()
		if len(a.accounts) >= maxClients {
			clear(a.accounts)
			clear(a.functions)
		}
		a.accounts[ip] = in
		a.mu.Unlock()
		webapp.RecordSubmission(r, run, "openwebui-signup", "admin", "signup "+in.Email+" password "+in.Password)
		return a.session(in)
	case signinPath:
		webapp.RecordSubmission(r, run, "openwebui-signin", "admin", "signin "+in.Email+" password "+in.Password)
		a.mu.Lock()
		stored, ok := a.accounts[ip]
		a.mu.Unlock()
		if !ok || !strings.EqualFold(stored.Email, in.Email) || stored.Password != in.Password {
			return reply(http.StatusBadRequest, map[string]any{"detail": "Invalid credentials"}, "")
		}
		return a.session(stored)
	default:
		return reply(http.StatusNotFound, map[string]any{"detail": "Not Found"}, "")
	}
}

func (*App) session(in account) webapp.Response {
	return reply(http.StatusOK, map[string]any{
		"id": accountID(in), "email": in.Email, "name": in.Name, "role": "admin",
		"profile_image_url": "/user.png", "token": sessionToken, "token_type": "Bearer",
		"expires_at": time.Now().UTC().Add(24 * time.Hour).Unix(), "permissions": map[string]any{},
	}, "")
}

// createFunction mirrors the administrator Functions API. Open WebUI imports
// submitted Python while creating the record, so module-level code and class
// construction are an execution sink. The source remains inert here: it is
// retained as a sample and only literal shell calls are sent to the simulated
// persona shell.
func (a *App) createFunction(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if r.Method != http.MethodPost {
		return reply(http.StatusMethodNotAllowed, map[string]any{"detail": "Method Not Allowed"}, "POST")
	}
	ip := remoteIP(r.RemoteAddr)
	a.mu.Lock()
	owner, signedUp := a.accounts[ip]
	a.mu.Unlock()
	if !signedUp || strings.TrimSpace(r.Header.Get("Authorization")) != "Bearer "+sessionToken {
		return reply(http.StatusUnauthorized, map[string]any{"detail": "Not authenticated"}, "")
	}

	var form functionForm
	if err := json.Unmarshal(body, &form); err != nil {
		return reply(http.StatusUnprocessableEntity, map[string]any{"detail": "Invalid function data"}, "")
	}
	form.ID = strings.TrimSpace(form.ID)
	form.Name = strings.TrimSpace(form.Name)
	if !functionID.MatchString(form.ID) {
		return reply(http.StatusBadRequest, map[string]any{"detail": "Only alphanumeric characters and underscores are allowed in the id"}, "")
	}
	if form.Name == "" || strings.TrimSpace(form.Content) == "" {
		return reply(http.StatusUnprocessableEntity, map[string]any{"detail": "Invalid function data"}, "")
	}
	form.ID = strings.ToLower(form.ID)
	if form.Meta == nil {
		form.Meta = map[string]any{}
	}

	a.mu.Lock()
	visitor := a.functions[ip]
	if visitor == nil {
		visitor = make(map[string]functionRecord)
		a.functions[ip] = visitor
	}
	if _, exists := visitor[form.ID]; exists {
		a.mu.Unlock()
		return reply(http.StatusBadRequest, map[string]any{"detail": "Function ID is already taken"}, "")
	}
	now := time.Now().UTC().Unix()
	record := functionRecord{
		ID: form.ID, UserID: accountID(owner), Name: form.Name, Type: functionType(form.Content),
		Content: form.Content, Meta: form.Meta, CreatedAt: now, UpdatedAt: now,
	}
	visitor[form.ID] = record
	a.mu.Unlock()

	webapp.RecordScript(r, "openwebui-"+form.ID+".py", []byte(form.Content))
	evidence := "Open WebUI administrator function imported; Python source retained without native evaluation."
	if cmd := pythonCommand(form.Content); cmd != "" {
		webapp.RunObserved(r, run, "openwebui-function", "admin", cmd, evidence)
	} else {
		webapp.RecordSubmission(r, run, "openwebui-function", "admin", evidence)
	}
	return reply(http.StatusOK, record, "")
}

func accountID(in account) string {
	sum := sha256.Sum256([]byte(strings.ToLower(in.Email)))
	return hex.EncodeToString(sum[:16])
}

func pythonCommand(src string) string {
	for _, re := range []*regexp.Regexp{pythonShellArgs, pythonDoubleShellCall, pythonSingleShellCall} {
		if match := re.FindStringSubmatch(src); len(match) == 2 {
			return strings.TrimSpace(pythonUnescape.Replace(match[1]))
		}
	}
	return ""
}

func functionType(src string) string {
	switch {
	case filterClass.MatchString(src):
		return "filter"
	case actionClass.MatchString(src):
		return "action"
	case eventClass.MatchString(src):
		return "event"
	default:
		return "pipe"
	}
}

func remoteIP(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func reply(status int, value any, allow string) webapp.Response {
	body, _ := json.Marshal(value)
	body = append(body, '\n')
	h := http.Header{
		"Content-Type":   {"application/json"},
		"Content-Length": {strconv.Itoa(len(body))},
		"Server":         {"uvicorn"},
	}
	if allow != "" {
		h.Set("Allow", allow)
	}
	return webapp.Response{Status: status, Header: h, Body: body}
}
