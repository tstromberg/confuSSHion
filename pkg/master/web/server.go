// Package web serves the bots.atomdrift.org public terminal-dump showcase and
// authenticated honeypot ingest API for cmd/master.
package web

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/humanoid"
	"github.com/tstromberg/confuSSHion/pkg/master/badges"
	"github.com/tstromberg/confuSSHion/pkg/master/roast"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
	"github.com/tstromberg/confuSSHion/pkg/notify"
	"k8s.io/klog/v2"
)

//go:embed static/* templates/*
var assetsFS embed.FS

var (
	ansiOSCRe = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiCSIRe = regexp.MustCompile(`\x1b\[[0-9;?]*[\x20-\x2f]*[\x40-\x7e]`)
	ansiEscRe = regexp.MustCompile(`\x1b[\x40-\x5f]`)

	snarkyHeaders = []string{
		"SunOS 5.11 sun4v (definitely real)",
		"Haiku R1/beta5 (please try apt-get again)",
		"OpenBSD 8.0 arm64 (no, systemctl is not installed)",
		"Debian RISC-V (your x86_64 binary looks adorable)",
		"FreeBSD 15.1 (chmod +x 404.html energy)",
	}
)

// Config configures the master HTTP server.
type Config struct {
	Store               *store.Store
	Roaster             *roast.Worker
	Notifier            *notify.Notifier
	ReportClient        *atomdrift.ReportClient
	Tokens              map[string]string // bearer token -> default sensor name
	CanaryWebhookSecret string
	ListenAddr          string
	PublicURL           string
	SiteTitle           string
	AllowUnauthIngest   bool
}

// Server serves both the public bots.atomdrift.org UI and the ingest API.
type Server struct {
	store               *store.Store
	roaster             *roast.Worker
	notifier            *notify.Notifier
	reportClient        *atomdrift.ReportClient
	reportWake          chan struct{}
	hub                 *liveHub
	pages               map[string]*template.Template
	staticHandler       http.Handler
	tokens              map[string]string
	canaryWebhookSecret string
	listenAddr          string
	publicURL           string
	siteTitle           string
	intel               *intelCache
	stats               *statsCache
	pageCache           *pageCache
	headerSeq           atomic.Uint64
	reportPausedUntil   atomic.Int64 // Unix seconds; no report fetches before then
	allowUnauthIngest   bool
}

// New initializes templates, static assets, and handlers for Server.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("master store is nil")
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8080"
	}
	if cfg.SiteTitle == "" {
		cfg.SiteTitle = "Bots Behaving Badly"
	}
	if cfg.PublicURL == "" {
		cfg.PublicURL = "https://bots.atomdrift.org"
	}

	assetVer := computeAssetVersion()
	funcs := templateFuncs(assetVer)
	pageNames := []string{
		"index.html",
		"session.html",
		"sessions.html",
		"bots.html",
		"bot.html",
		"humans.html",
		"suspect.html",
		"hosts.html",
		"host.html",
		"stats.html",
		"clusters.html", "files.html",
		"file.html",
		"canaries.html",
		"live.html",
		"notfound.html",
	}
	pages := make(map[string]*template.Template, len(pageNames))
	for _, name := range pageNames {
		tmpl, err := template.New("layout.html").Funcs(funcs).ParseFS(assetsFS, "templates/layout.html", "templates/parts.html", "templates/"+name)
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", name, err)
		}
		pages[name] = tmpl
	}

	staticSub, err := fs.Sub(assetsFS, "static")
	if err != nil {
		return nil, fmt.Errorf("static fs: %w", err)
	}

	tokensCopy := make(map[string]string, len(cfg.Tokens))
	for k, v := range cfg.Tokens {
		if strings.TrimSpace(k) != "" {
			tokensCopy[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}

	return &Server{
		store:               cfg.Store,
		roaster:             cfg.Roaster,
		notifier:            cfg.Notifier,
		reportClient:        cfg.ReportClient,
		reportWake:          make(chan struct{}, 1),
		hub:                 newLiveHub(),
		pages:               pages,
		staticHandler:       http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))),
		tokens:              tokensCopy,
		canaryWebhookSecret: strings.TrimSpace(cfg.CanaryWebhookSecret),
		listenAddr:          cfg.ListenAddr,
		publicURL:           strings.TrimRight(cfg.PublicURL, "/"),
		siteTitle:           cfg.SiteTitle,
		intel:               newIntelCache(),
		stats:               newStatsCache(),
		pageCache:           newPageCache(),
		allowUnauthIngest:   cfg.AllowUnauthIngest,
	}, nil
}

// Handler builds the root http.Handler with strict security headers and routing.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// Ingest API, Audit APIs & Webhooks
	mux.HandleFunc("/api/v1/ingest/session", s.handleIngestSession)
	mux.HandleFunc("/api/v1/ingest/requests", s.handleIngestRequests)
	mux.HandleFunc("/api/v1/ingest/auth", s.handleIngestAuth)
	mux.HandleFunc("/api/v1/ingest/verdict", s.handleIngestVerdict)
	mux.HandleFunc("/api/v1/ingest/checkin", s.handleIngestCheckin)
	mux.HandleFunc("/api/v1/bots/", s.handleBotAPI)
	mux.HandleFunc("/api/v1/audit/llm", s.handleAuditLLM)
	mux.HandleFunc("/api/v1/audit/commands", s.handleAuditCommands)
	mux.HandleFunc("/api/v1/audit/errors", s.handleAuditErrors)
	mux.HandleFunc("/api/v1/audit/unsupported", s.handleAuditUnsupported)
	mux.HandleFunc("/api/v1/audit/sessions/", s.handleAuditSessionRoute)
	mux.HandleFunc("/api/v1/audit/requests", s.handleAuditRequests)
	mux.HandleFunc(canaryWebhookPrefix, s.handleCanaryWebhook)
	// Public assets & utilities
	mux.Handle("/static/", s.staticHandler)
	mux.HandleFunc("/robots.txt", s.handleRobots)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n")) //nolint:errcheck // best-effort health check
	})
	// Showcase UI routes
	mux.HandleFunc("/", s.handleRoot)
	mux.HandleFunc("/s/", s.handleSessionRoute)
	mux.HandleFunc("/sessions", s.handleSessions)
	mux.HandleFunc("/bots", s.handleBots)
	mux.HandleFunc("/bot/", s.handleBotDetail)
	mux.HandleFunc("/humans", s.handleHumans)
	mux.HandleFunc("/ip/", s.handleSuspect)
	mux.HandleFunc("/hosts", s.handleHosts)
	mux.HandleFunc("/host/", s.handleHost)
	mux.HandleFunc("/stats", s.handleStats)
	mux.HandleFunc("/stats.txt", s.handleStatsText)
	mux.HandleFunc("/files", s.handleFiles)
	mux.HandleFunc("/file/", s.handleFileDetail)
	mux.HandleFunc("/samples", handleRenamed("/samples", "/files"))
	mux.HandleFunc("/sample/", handleRenamed("/sample/", "/file/"))
	mux.HandleFunc("/awards", handleRenamed("/awards", "/stats#shame"))
	mux.HandleFunc("/canaries", s.handleCanaries)
	mux.HandleFunc("/live", s.handleLive)
	mux.HandleFunc("/events", s.handleSSE)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx := s.headerSeq.Add(1) % uint64(len(snarkyHeaders))
		w.Header().Set("X-Victim-Arch", snarkyHeaders[idx])
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			const csp = "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; " +
				"img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
			w.Header().Set("Content-Security-Policy", csp)
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") && r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.pageCache.serve(r.Context(), w, r, mux)
	})
}

// Start runs the HTTP server on ListenAddr until ctx is canceled, then drains
// in-flight requests cleanly before returning.
func (s *Server) Start(ctx context.Context) error {
	klog.Infof("Starting master showcase server (%s) on http://%s", s.siteTitle, s.listenAddr)
	if s.reportClient != nil {
		go s.runReportBackfill(ctx)
	}
	go s.runStatsRefresh(ctx)
	srv := &http.Server{
		Addr:              s.listenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // allow long-lived SSE /events streams
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if shutErr := srv.Shutdown(shutCtx); shutErr != nil {
			klog.Warningf("master HTTP shutdown: %v", shutErr)
		}
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func (s *Server) render(w http.ResponseWriter, status int, name string, data any) {
	tmpl, ok := s.pages[name]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := tmpl.ExecuteTemplate(w, "layout.html", data); err != nil {
		klog.Errorf("render %s: %v", name, err)
	}
}

func computeAssetVersion() string {
	h := sha256.New()
	for _, p := range []string{"static/style.css", "static/app.js"} {
		if b, err := assetsFS.ReadFile(p); err == nil {
			_, _ = h.Write(b)
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:8]
}

func templateFuncs(assetVer string) template.FuncMap {
	return template.FuncMap{
		"proto":     store.SessionProto,
		"assetVer":  func() string { return assetVer },
		"localTime": formatLocalTimeHTML,
		"durMS": func(ms int64) string {
			if ms <= 0 {
				return "<1s"
			}
			d := time.Duration(ms) * time.Millisecond
			if d < 10*time.Second {
				return d.Round(100 * time.Millisecond).String()
			}
			return d.Round(time.Second).String()
		},
		"wastedFmt": func(sec int64) string {
			if sec < 60 {
				return fmt.Sprintf("%ds", sec)
			}
			if sec < 3600 {
				return fmt.Sprintf("%dm %ds", sec/60, sec%60)
			}
			return fmt.Sprintf("%dh %dm", sec/3600, (sec%3600)/60)
		},
		"bytesFmt": func(n int64) string {
			switch {
			case n >= 1<<20:
				return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
			case n >= 1<<10:
				return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
			default:
				return fmt.Sprintf("%d B", n)
			}
		},
		"bar":           asciiBar,
		"cleanTerm":     sanitizeTerminal,
		"webTranscript": webTranscript,
		"cleanLine":     func(s string) string { return sanitizeOneLine(s, 140) },
		"shortHash": func(s string) string {
			if len(s) > 12 {
				return s[:12]
			}
			return s
		},
		"age": ageHTML,
		"dignityScore": func(s string) string {
			score, _ := dignityParts(s)
			return score
		},
		"dignityQuip": func(s string) string {
			_, quip := dignityParts(s)
			return quip
		},
		"badgeLabel":  badges.BadgeLabel,
		"badgeDesc":   badges.BadgeDescription,
		"humanoidTip": humanoid.FormatSummary,
		"verdictClass": func(outcome string) string {
			switch strings.ToLower(strings.TrimSpace(outcome)) {
			case "hostile", "bad", "critical", "high":
				return "v-hostile"
			case "suspicious", "dual-use", "medium":
				return "v-suspicious"
			case "benign", "good", "low", "info":
				return "v-benign"
			default:
				return "v-pending"
			}
		},
		"fileName": func(p string) string {
			return path.Base(strings.ReplaceAll(p, `\`, "/"))
		},
		"join":  strings.Join,
		"shape": atomdrift.MoleculeShape,
		"pesc":  url.PathEscape,
		"hostURL": func(_, hostname, env string) string {
			if env != "" {
				return "/host/" + url.PathEscape(hostname) + "/" + url.PathEscape(env)
			}
			return "/host/" + url.PathEscape(hostname)
		},
		"otherHoneypots": func(hps []store.SampleHoneypot, hostname, env string) []store.SampleHoneypot {
			var out []store.SampleHoneypot
			for _, hp := range hps {
				if hp.Hostname == hostname && hp.Env == env {
					continue
				}
				out = append(out, hp)
			}
			return out
		},
		"pctFmt":      func(v float64) string { return fmt.Sprintf("%.1f%%", v*100) },
		"confFmt":     func(v float64) string { return fmt.Sprintf("%.0f%%", v*100) },
		"osTermLabel": osTermLabel,
		"sshURL": func(host string, port int) template.URL {
			return connectURI("ssh", host, port, 22)
		},
		"telnetURL": func(host string, port int) template.URL {
			return connectURI("telnet", host, port, 23)
		},
		"sshCmd":    formatSSHCmd,
		"telnetCmd": formatTelnetCmd,
	}
}

func connectURI(scheme, host string, port, defaultPort int) template.URL {
	h := sanitizePublicHost(host)
	if h == "" || port < 1 || port > 65535 {
		return ""
	}
	uriHost := h
	if strings.Contains(h, ":") {
		uriHost = "[" + h + "]"
	}
	if port == defaultPort {
		return template.URL(scheme + "://" + uriHost) //nolint:gosec // scheme is fixed; host validated by sanitizePublicHost
	}
	return template.URL(fmt.Sprintf("%s://%s:%d", scheme, uriHost, port)) //nolint:gosec // scheme/port/host strictly validated
}

func formatSSHCmd(host string, port int) string {
	h := sanitizePublicHost(host)
	if h == "" || port < 1 || port > 65535 {
		return ""
	}
	if port == 22 {
		return "ssh " + h
	}
	return fmt.Sprintf("ssh -p %d %s", port, h)
}

func formatTelnetCmd(host string, port int) string {
	h := sanitizePublicHost(host)
	if h == "" || port < 1 || port > 65535 {
		return ""
	}
	if port == 23 {
		return "telnet " + h
	}
	return fmt.Sprintf("telnet %s %d", h, port)
}

func formatLocalTimeHTML(t time.Time, fmtName string) template.HTML {
	if t.IsZero() {
		return ""
	}
	u := t.UTC()
	iso := u.Format(time.RFC3339)
	title := u.Format("2006-01-02 15:04:05 UTC")
	var text string
	switch fmtName {
	case "datetime-tz":
		text = u.Format("2006-01-02 15:04:05 UTC")
	case "datetime-short":
		text = u.Format("2006-01-02 15:04")
	case "datetime-short-tz":
		text = u.Format("2006-01-02 15:04 UTC")
	case "md-time":
		text = u.Format("01-02 15:04:05")
	case "time":
		text = u.Format("15:04:05")
	case "term-time":
		text = "[" + u.Format("15:04:05") + "]"
	case "date":
		text = u.Format("2006-01-02")
	case "date-tz":
		text = u.Format("2006-01-02 UTC")
	default:
		text = u.Format("2006-01-02 15:04:05")
	}
	//nolint:gosec // iso/title/text are time.Format output; fmtName is HTML-escaped
	return template.HTML(
		`<time datetime="` + iso + `" data-fmt="` + template.HTMLEscapeString(fmtName) +
			`" title="` + title + `">` + text + `</time>`,
	)
}

// ageHTML renders a compact age badge ("7m") that app.js keeps current.
func ageHTML(t time.Time) template.HTML {
	if t.IsZero() {
		return ""
	}
	now := time.Now()
	u := t.UTC()
	//nolint:gosec // every interpolated value is time.Format or a fixed class name
	return template.HTML(`<time class="age ` + agoClass(t, now) + `" datetime="` + u.Format(time.RFC3339) +
		`" data-fmt="ago" title="` + u.Format("2006-01-02 15:04:05 UTC") + `">` + ago(t, now) + `</time>`)
}

func asciiBar(pct float64, width int) string {
	if width <= 0 {
		width = 18
	}
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := min(int((pct/100.0)*float64(width)+0.5), width)
	if filled == 0 && pct > 0 {
		filled = 1
	}
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}

// sanitizeTerminal strips ANSI/OSC escape sequences and unsafe control bytes
// while preserving newlines and tabs so raw terminal dumps render safely.
func sanitizeTerminal(src string) string {
	s := ansiOSCRe.ReplaceAllString(src, "")
	s = ansiCSIRe.ReplaceAllString(s, "")
	s = ansiEscRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	var sb strings.Builder
	sb.Grow(len(s))
	for _, rn := range s {
		if rn == '\n' || rn == '\t' || !unicode.IsControl(rn) {
			sb.WriteRune(rn)
		}
	}
	return sb.String()
}

func sanitizeOneLine(src string, maxLen int) string {
	s := sanitizeTerminal(src)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.TrimSpace(s)
	if maxLen > 0 && len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}
