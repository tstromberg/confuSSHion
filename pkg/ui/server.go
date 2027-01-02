// Package ui serves the SQLite-backed session and sample inspection web UI.
package ui

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/store"
	"k8s.io/klog/v2"
)

// Server provides a localhost-bound web interface for viewing SSH sessions and
// captured file samples.
type Server struct {
	store     *store.Store
	templates *template.Template
	host      string
	port      int
}

// NewServer creates a new UI server bound to host (default 127.0.0.1) and port.
func NewServer(st *store.Store, host string, port int) (*Server, error) {
	if host == "" {
		host = "127.0.0.1"
	}
	tmpl := template.New("").Funcs(template.FuncMap{
		"add":   func(a, b int) int { return a + b },
		"proto": sessionProto,
		"upper": strings.ToUpper,
		"dur": func(start, end time.Time) string {
			if end.IsZero() {
				return "active"
			}
			return end.Sub(start).Round(time.Second).String()
		},
	})
	for name, content := range map[string]string{
		"index.html":   indexTemplate,
		"session.html": sessionTemplate,
		"samples.html": samplesTemplate,
		"auth.html":    authTemplate,
	} {
		if _, err := tmpl.New(name).Parse(content); err != nil {
			return nil, fmt.Errorf("parse template %s: %w", name, err)
		}
	}
	return &Server{
		store:     st,
		host:      host,
		port:      port,
		templates: tmpl,
	}, nil
}

// Handler returns the HTTP handler for the UI routes wrapped with strict
// security headers and GET/HEAD method enforcement.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/session/", s.handleSessionDetail)
	mux.HandleFunc("/samples", s.handleSamples)
	mux.HandleFunc("/auth", s.handleAuth)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Start begins serving the web UI.
func (s *Server) Start() error {
	if s.store == nil {
		return errors.New("store is nil")
	}
	addr := fmt.Sprintf("%s:%d", s.host, s.port)
	klog.Infof("Starting web UI on http://%s", addr)
	server := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	return server.ListenAndServe()
}

func sessionProto(authMethod string) string {
	m := strings.ToLower(strings.TrimSpace(authMethod))
	switch {
	case m == "postgres" || strings.HasPrefix(m, "postgres/") ||
		m == "postgresql" || strings.HasPrefix(m, "postgresql/") ||
		m == "pgsql" || strings.HasPrefix(m, "pgsql/"):
		return "postgres"
	case m == "docker" || strings.HasPrefix(m, "docker/") ||
		strings.HasPrefix(m, "http/docker") || strings.HasPrefix(m, "https/docker"):
		return "docker"
	case m == "kubernetes" || strings.HasPrefix(m, "kubernetes/") ||
		strings.HasPrefix(m, "http/k8s-") || strings.HasPrefix(m, "https/k8s-"):
		return "kubernetes"
	case m == "https" || strings.HasPrefix(m, "https/"):
		return "https"
	case m == "http" || strings.HasPrefix(m, "http/"):
		return "http"
	case m == "telnet" || strings.HasPrefix(m, "telnet/"):
		return "telnet"
	default:
		return "ssh"
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	sessions, err := s.store.ListSessions(r.Context(), 200)
	if err != nil {
		http.Error(w, fmt.Sprintf("Error listing sessions: %v", err), http.StatusInternalServerError)
		return
	}
	proto := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("proto")))
	switch proto {
	case "pgsql", "postgresql", "pg":
		proto = "postgres"
	default:
	}
	switch proto {
	case "ssh", "telnet", "http", "https", "postgres", "docker", "kubernetes":
		filtered := make([]*store.Session, 0, len(sessions))
		for _, sess := range sessions {
			if sessionProto(sess.AuthMethod) == proto {
				filtered = append(filtered, sess)
			}
		}
		sessions = filtered
	default:
		proto = ""
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	err = s.templates.ExecuteTemplate(w, "index.html", struct {
		Time     time.Time
		Title    string
		Proto    string
		Sessions []*store.Session
	}{
		Title:    "confuSSHion Sessions",
		Time:     time.Now().UTC(),
		Proto:    proto,
		Sessions: sessions,
	})
	if err != nil {
		klog.Errorf("Template error: %v", err)
	}
}

func (s *Server) handleSessionDetail(w http.ResponseWriter, r *http.Request) {
	sid := strings.TrimPrefix(r.URL.Path, "/session/")
	if sid == "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	sess, err := s.store.GetSession(r.Context(), sid)
	if err != nil {
		http.Error(w, fmt.Sprintf("Session not found: %v", err), http.StatusNotFound)
		return
	}
	refs, err := s.store.ListSampleRefsBySession(r.Context(), sid)
	if err != nil {
		klog.Errorf("List sample refs for session %s: %v", sid, err)
	}
	connectionID, err := s.store.SessionConnection(r.Context(), sid)
	if err != nil {
		http.Error(w, "Error loading connection", http.StatusInternalServerError)
		return
	}
	var attempts []store.AuthAttempt
	var sshRequests []store.SSHRequest
	type httpHeaderRow struct {
		TS    time.Time
		Name  string
		Value string
	}
	var httpHeaders []httpHeaderRow
	if connectionID != "" {
		attempts, err = s.store.ListAuthAttempts(r.Context(), connectionID)
		if err != nil {
			http.Error(w, "Error loading authentication attempts", http.StatusInternalServerError)
			return
		}
		allReqs, reqErr := s.store.ListSSHRequests(r.Context(), connectionID)
		if reqErr != nil {
			http.Error(w, "Error loading client requests", http.StatusInternalServerError)
			return
		}
		for _, req := range allReqs {
			if req.Type == "http-header" {
				name, val, _ := strings.Cut(req.Value, ": ")
				httpHeaders = append(httpHeaders, httpHeaderRow{TS: req.TS, Name: name, Value: val})
				continue
			}
			sshRequests = append(sshRequests, req)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	err = s.templates.ExecuteTemplate(w, "session.html", struct {
		Time         time.Time
		Session      *store.Session
		Title        string
		SampleRefs   []store.SampleRef
		ConnectionID string
		Attempts     []store.AuthAttempt
		Requests     []store.SSHRequest
		HTTPHeaders  []httpHeaderRow
	}{
		Title:        fmt.Sprintf("Session %s", sid),
		Time:         time.Now().UTC(),
		Session:      sess,
		SampleRefs:   refs,
		ConnectionID: connectionID,
		Attempts:     attempts,
		Requests:     sshRequests,
		HTTPHeaders:  httpHeaders,
	})
	if err != nil {
		klog.Errorf("Template error: %v", err)
	}
}

func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	attempts, err := s.store.ListAuthAttempts(r.Context(), "")
	if err != nil {
		http.Error(w, "Error listing authentication attempts", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.templates.ExecuteTemplate(w, "auth.html", attempts); err != nil {
		klog.Errorf("Template error: %v", err)
	}
}

func (s *Server) handleSamples(w http.ResponseWriter, r *http.Request) {
	blobs, err := s.store.ListBlobs(r.Context(), 200)
	if err != nil {
		http.Error(w, fmt.Sprintf("Error listing samples: %v", err), http.StatusInternalServerError)
		return
	}
	samples := make([]store.Blob, 0, len(blobs))
	for _, b := range blobs {
		if b.Size > 32 || len(b.Refs) > 0 || b.Verdict != "" {
			samples = append(samples, b)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	err = s.templates.ExecuteTemplate(w, "samples.html", struct {
		Time    time.Time
		Title   string
		Samples []store.Blob
	}{
		Title:   "confuSSHion Samples",
		Time:    time.Now().UTC(),
		Samples: samples,
	})
	if err != nil {
		klog.Errorf("Template error: %v", err)
	}
}

const indexTemplate = `<!DOCTYPE html>
<html>
<head>
    <title>{{.Title}}</title>
    <meta charset="utf-8">
</head>
<body>
    <h1>Sessions</h1>
    <p><a href="/samples">Captured Samples</a> | <a href="/auth">Authentication Attempts</a></p>
    <p>Protocol:
        <a href="/">{{if eq .Proto ""}}<strong>All</strong>{{else}}All{{end}}</a> |
        <a href="/?proto=ssh">{{if eq .Proto "ssh"}}<strong>SSH</strong>{{else}}SSH{{end}}</a> |
        <a href="/?proto=telnet">{{if eq .Proto "telnet"}}<strong>Telnet</strong>{{else}}Telnet{{end}}</a> |
        <a href="/?proto=http">{{if eq .Proto "http"}}<strong>HTTP</strong>{{else}}HTTP{{end}}</a> |
        <a href="/?proto=https">{{if eq .Proto "https"}}<strong>HTTPS</strong>{{else}}HTTPS{{end}}</a> |
        <a href="/?proto=postgres">{{if eq .Proto "postgres"}}<strong>Postgres</strong>{{else}}Postgres{{end}}</a> |
        <a href="/?proto=docker">{{if eq .Proto "docker"}}<strong>Docker</strong>{{else}}Docker{{end}}</a> |
        <a href="/?proto=kubernetes">{{if eq .Proto "kubernetes"}}<strong>Kubernetes</strong>{{else}}Kubernetes{{end}}</a>
    </p>

    {{if .Sessions}}
        <ul>
        {{range .Sessions}}
            <li>
                [{{upper (proto .AuthMethod)}}]
                <a href="/session/{{.SID}}">{{.SID}}</a> -
                User: {{.User}} ({{.AuthMethod}}) -
                IP: {{.RemoteIP}} -
                OS: {{.OS}} -
                Started: {{.StartTime.Format "2006-01-02 15:04:05"}} UTC -
                Duration: {{dur .StartTime .EndTime}} -
                LLM calls: {{.LLMCalls}}
            </li>
        {{end}}
        </ul>
    {{else}}
        <p>No sessions recorded yet.</p>
    {{end}}

    <p><small>Generated at {{.Time.Format "2006-01-02 15:04:05"}} UTC</small></p>
</body>
</html>
`

const sessionTemplate = `<!DOCTYPE html>
<html>
<head>
    <title>{{.Title}}</title>
    <meta charset="utf-8">
</head>
<body>
    <h1>SSH Session: {{.Session.SID}}</h1>
    <p><a href="/">Back to sessions</a> | <a href="/samples">Captured Samples</a></p>

    <h2>Session Info</h2>
    <pre>
User: {{.Session.User}}
Auth Method: {{.Session.AuthMethod}}
{{if .Session.AuthUser}}Auth User: {{.Session.AuthUser}}
{{end}}{{if .Session.ClientVersion}}Client: {{.Session.ClientVersion}}
{{end}}Remote Address: {{.Session.RemoteAddr}}
Local Address: {{.Session.LocalAddr}}
Connection ID: {{.ConnectionID}}
Login Command: {{.Session.LoginCommand}}
{{if .Session.Password}}Password: {{.Session.Password}}
{{end}}{{if .Session.PublicKey}}Public Key: {{.Session.PublicKey}}
{{end}}
Started: {{.Session.StartTime.Format "2006-01-02 15:04:05"}} UTC
Duration: {{dur .Session.StartTime .Session.EndTime}}
OS: {{.Session.OS}} ({{.Session.Arch}})
Hostname: {{.Session.Hostname}}
LLM Calls: {{.Session.LLMCalls}}
    </pre>

    <h2>Authentication Attempts</h2>
    {{template "attempts" .Attempts}}
    {{if .HTTPHeaders}}
    <h2>Client HTTP Headers</h2>
    <table border="1" cellpadding="6"><tr><th>Time (UTC)</th><th>Header</th><th>Value</th></tr>
    {{range .HTTPHeaders}}<tr><td>{{.TS.Format "2006-01-02 15:04:05"}}</td><td><code>{{.Name}}</code></td><td><pre>{{.Value}}</pre></td></tr>{{end}}
    </table>
    {{end}}
    {{if or .Requests (not .HTTPHeaders)}}
    <h2>Client SSH Channel Requests</h2>
    <p>Requests are shared across channels on this connection; payloads are hexadecimal.</p>
    <table border="1" cellpadding="6"><tr><th>Time (UTC)</th><th>Type</th><th>Value</th>` +
	`<th>Reply requested</th><th>Raw payload (hex)</th></tr>
    {{range .Requests}}<tr><td>{{.TS.Format "2006-01-02 15:04:05"}}</td><td>{{.Type}}</td><td><pre>{{.Value}}</pre></td>` +
	`<td>{{.WantReply}}</td><td><code>{{.Payload}}</code></td></tr>{{end}}
    </table>
    {{end}}

    <h2>Events</h2>
    <pre>
{{range $i, $ev := .Session.Events}}======== {{add $i 1}} [{{$ev.Kind}}] {{$ev.TS.Format "2006-01-02 15:04:05"}} UTC (exit={{$ev.ExitCode}}) ========
{{if $ev.Input}}$ {{$ev.Input}}
{{end}}{{$ev.Output}}
{{end}}
    </pre>

    {{if .SampleRefs}}
    <h2>Samples Referenced</h2>
    <table border="1" cellpadding="6" cellspacing="0">
    <tr><th>Time (UTC)</th><th>Op</th><th>Path</th><th>SHA-256</th><th>Command</th></tr>
    {{range .SampleRefs}}
        <tr>
            <td>{{.TS.Format "2006-01-02 15:04:05"}}</td>
            <td><code>{{.Op}}</code></td>
            <td><code>{{.Path}}</code></td>
            <td><a href="https://sha256.is/{{.HexSHA256}}" target="_blank" rel="noopener noreferrer"><code>{{.HexSHA256}}</code></a></td>
            <td><code>{{.Command}}</code></td>
        </tr>
    {{end}}
    </table>
    {{end}}

    <p><small>Generated at {{.Time.Format "2006-01-02 15:04:05"}} UTC</small></p>
</body>
</html>`

const authTemplate = `{{define "attempts"}}<table border="1" cellpadding="6"><tr><th>Time (UTC)</th><th>Connection ID</th>` +
	`<th>IP</th><th>User</th><th>Method</th><th>Secret or public key</th><th>Client</th><th>Accepted</th></tr>
{{range .}}<tr><td>{{.TS.Format "2006-01-02 15:04:05"}}</td><td><code>{{.SID}}</code></td><td>{{.RemoteIP}}</td>` +
	`<td>{{.User}}</td><td>{{.Method}}</td><td><pre>{{.Secret}}</pre></td><td>{{.ClientVersion}}</td><td>{{.Accepted}}</td></tr>{{end}}</table>{{end}}
<!DOCTYPE html><html><head><title>Authentication Attempts</title><meta charset="utf-8"></head><body>` +
	`<h1>Authentication Attempts</h1><p><a href="/">Back to sessions</a></p>{{template "attempts" .}}</body></html>`

const samplesTemplate = `<!DOCTYPE html>
<html>
<head>
    <title>{{.Title}}</title>
    <meta charset="utf-8">
</head>
<body>
    <h1>Captured Samples</h1>
    <p><a href="/">Back to sessions</a></p>

    {{if .Samples}}
        <table border="1" cellpadding="6" cellspacing="0">
        <tr><th>SHA-256</th><th>Size</th><th>First Seen (UTC)</th><th>Verdict</th><th>Referenced By</th></tr>
        {{range .Samples}}
            <tr>
                <td><a href="https://sha256.is/{{.HexSHA256}}" target="_blank" rel="noopener noreferrer"><code>{{.HexSHA256}}</code></a></td>
                <td>{{.Size}}</td>
                <td>{{.SeenAt.Format "2006-01-02 15:04:05"}}</td>
                <td><code>{{.Verdict}}</code></td>
                <td>
                {{if .Refs}}
                    <ul>
                    {{range .Refs}}
                        <li>
                            <code>{{.Op}}</code> <code>{{.Path}}</code>
                            {{if .SID}}(<a href="/session/{{.SID}}">{{.SID}}</a>){{end}}
                            {{if .Command}} &mdash; <code>{{.Command}}</code>{{end}}
                        </li>
                    {{end}}
                    </ul>
                {{end}}
                </td>
            </tr>
        {{end}}
        </table>
    {{else}}
        <p>No samples captured yet.</p>
    {{end}}

    <p><small>Generated at {{.Time.Format "2006-01-02 15:04:05"}} UTC</small></p>
</body>
</html>`
