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
		"add": func(a, b int) int { return a + b },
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
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	err = s.templates.ExecuteTemplate(w, "index.html", struct {
		Time     time.Time
		Title    string
		Sessions []*store.Session
	}{
		Title:    "confuSSHion Sessions",
		Time:     time.Now().UTC(),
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	err = s.templates.ExecuteTemplate(w, "session.html", struct {
		Time       time.Time
		Session    *store.Session
		Title      string
		SampleRefs []store.SampleRef
	}{
		Title:      fmt.Sprintf("Session %s", sid),
		Time:       time.Now().UTC(),
		Session:    sess,
		SampleRefs: refs,
	})
	if err != nil {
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
    <h1>SSH Sessions</h1>
    <p><a href="/samples">Captured Samples</a></p>

    {{if .Sessions}}
        <ul>
        {{range .Sessions}}
            <li>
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
Started: {{.Session.StartTime.Format "2006-01-02 15:04:05"}} UTC
Duration: {{dur .Session.StartTime .Session.EndTime}}
OS: {{.Session.OS}} ({{.Session.Arch}})
Hostname: {{.Session.Hostname}}
LLM Calls: {{.Session.LLMCalls}}
    </pre>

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
