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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	signupPath = "/api/v1/auths/signup"
	signinPath = "/api/v1/auths/signin"
	maxClients = 4096
)

type account struct {
	Name     string
	Email    string
	Password string
}

// App is a small, visitor-isolated Open WebUI authentication surface.
type App struct {
	mu       sync.Mutex
	accounts map[string]account
}

// New returns an empty Open WebUI surface.
func New() *App { return &App{accounts: make(map[string]account)} }

// Handles reports whether r is one of Open WebUI's exposed auth endpoints.
func (*App) Handles(r *http.Request) bool {
	switch path.Clean("/" + r.URL.Path) {
	case signupPath, signinPath:
		return true
	default:
		return false
	}
}

// Respond handles signup and sign-in as Open WebUI does. The first account
// created by each remote client becomes an administrator, which keeps scans
// moving into later stages while isolating one visitor's state from another.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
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
	sum := sha256.Sum256([]byte(strings.ToLower(in.Email)))
	id := hex.EncodeToString(sum[:16])
	token := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJvcGVuLXdlYnVpIiwicm9sZSI6ImFkbWluIn0.c2ltdWxhdGVkLW9wZW4td2VidWktdG9rZW4"
	return reply(http.StatusOK, map[string]any{
		"id": id, "email": in.Email, "name": in.Name, "role": "admin",
		"profile_image_url": "/user.png", "token": token, "token_type": "Bearer",
		"expires_at": time.Now().UTC().Add(24 * time.Hour).Unix(), "permissions": map[string]any{},
	}, "")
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
