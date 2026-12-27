package metabase

import (
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/aiapi"
	"github.com/tstromberg/confuSSHion/pkg/leftovers"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Respond serves the installed Metabase 0.58.23 profile. Old PHP pages that
// scanners look for are modeled alongside it.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	tls := isHTTPS(r)
	if resp, ok := leftovers.Respond(r, body, a.User, run); ok {
		mergeBaselineHeaders(&resp, tls)
		return resp
	}
	if resp, ok := aiapi.Respond(r, body, a.User, run); ok {
		mergeBaselineHeaders(&resp, tls)
		return resp
	}
	p := path.Clean("/" + r.URL.Path)
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case r.Method == http.MethodConnect:
		resp := textResponse(http.StatusMethodNotAllowed, "Method Not Allowed", tls)
		resp.Header.Set("Allow", "GET, HEAD, POST, OPTIONS")
		return resp
	case r.Method == http.MethodOptions:
		resp := webapp.Response{Status: http.StatusOK, Header: headers("text/plain;charset=utf-8", tls)}
		resp.Header.Set("Allow", "GET, HEAD, POST, OPTIONS")
		return resp
	case p == "/api/geojson" && get:
		return a.geoJSON(r, run, tls)
	case p == "/api/health" && get:
		return jsonResponse(http.StatusOK, `{"status":"ok"}`, tls)
	case p == "/api/session/properties" && get:
		record(run, "metabase-probe", a.User, "")
		return jsonResponse(http.StatusOK, string(a.properties()), tls)
	case p == "/api/session" && r.Method == http.MethodPost:
		return login(body, run, tls)
	case p == "/api/session/reset_password" && r.Method == http.MethodPost:
		return a.resetPassword(r, body, run, tls)
	case p == "/api/user/current" && get:
		return a.currentUser(r, tls)
	case p == "/api" || strings.HasPrefix(p, "/api/"):
		return textResponse(http.StatusUnauthorized, "Unauthenticated", tls)
	case p == "/favicon.ico" && get:
		return asset("/app/assets/img/favicon.ico", tls)
	case strings.HasPrefix(p, "/app/") && get:
		return asset(p, tls)
	case !get || isNonSPARoute(r, p):
		return textResponse(http.StatusNotFound, "Not found.", tls)
	default: // Unmatched GETs serve the SPA.
		return webapp.Response{Status: http.StatusOK, Header: headers("text/html;charset=utf-8", tls), Body: a.index()}
	}
}

// nonSPAExtensions are static or server-side file extensions that Metabase's
// SPA router should not answer with 200 index.html.
var nonSPAExtensions = map[string]bool{
	".7z": true, ".action": true, ".ashx": true, ".asmx": true, ".asp": true,
	".aspx": true, ".axd": true, ".bak": true, ".bz2": true, ".cfg": true,
	".cfm": true, ".cgi": true, ".cjs": true, ".conf": true, ".css": true,
	".dat": true, ".do": true, ".env": true, ".eot": true, ".exe": true,
	".gif": true, ".gz": true, ".htm": true, ".html": true, ".ico": true,
	".ini": true, ".jpeg": true, ".jpg": true, ".js": true, ".json": true,
	".jsp": true, ".jspx": true, ".key": true, ".log": true, ".map": true,
	".mjs": true, ".msi": true, ".old": true, ".otf": true, ".pem": true,
	".php": true, ".pl": true, ".png": true, ".properties": true, ".py": true,
	".rar": true, ".rb": true, ".sh": true, ".sql": true, ".svc": true,
	".svg": true, ".tar": true, ".tfvars": true, ".tgz": true, ".toml": true,
	".ttf": true, ".txt": true, ".webp": true, ".woff": true, ".woff2": true,
	".xml": true, ".xz": true, ".yaml": true, ".yml": true, ".zip": true,
}

func isNonSPARoute(r *http.Request, p string) bool {
	if r != nil && r.URL != nil {
		raw := r.URL.Path
		if r.URL.RawPath != "" {
			raw = r.URL.RawPath
		}
		lowerRaw := strings.ToLower(raw)
		if strings.Contains(raw, "..") || strings.Contains(lowerRaw, "%2e") ||
			strings.Contains(lowerRaw, "%2f") || strings.Contains(lowerRaw, "%5c") {
			return true
		}
	}
	if strings.Contains(p, "/.") || p == "/shell" ||
		strings.HasPrefix(p, "/@") || strings.HasPrefix(p, "/cgi-bin/") || strings.HasPrefix(p, "/ews/") {
		return true
	}
	ext := strings.ToLower(path.Ext(path.Base(p)))
	return ext != "" && nonSPAExtensions[ext]
}

// geoJSON models CVE-2021-41277 against the simulated OS VFS. file:// URLs
// read from the active persona's base image and the visitor's per-IP overlay
// under the Metabase service account's permissions; nothing touches the host
// filesystem or makes outbound HTTP requests.
func (a *App) geoJSON(r *http.Request, run webapp.Runner, tls bool) webapp.Response {
	raw := r.URL.Query().Get("url")
	if raw == "" {
		return jsonResponse(http.StatusBadRequest, `{"message":"Missing required parameter: url"}`, tls)
	}
	webapp.RecordSubmission(r, run, "metabase-geojson", a.User, "url="+raw[:min(len(raw), 2048)])
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "file" || (u.Host != "" && !strings.EqualFold(u.Host, "localhost")) ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path == "" {
		return jsonResponse(http.StatusBadRequest, `{"message":"Unable to load GeoJSON."}`, tls)
	}
	target := a.geoJSONPath(u.Path)
	if target == "" {
		return jsonResponse(http.StatusBadRequest, `{"message":"Unable to load GeoJSON."}`, tls)
	}
	own, target, inside := a.ownText(target)
	if inside {
		if own == "" {
			return jsonResponse(http.StatusNotFound, `{"message":"Unable to load GeoJSON."}`, tls)
		}
		return textResponse(http.StatusOK, own, tls)
	}
	data, readErr, ok := webapp.ReadFile(r, a.User, target)
	if !ok || readErr != nil {
		return jsonResponse(http.StatusNotFound, `{"message":"Unable to load GeoJSON."}`, tls)
	}
	return textResponse(http.StatusOK, string(data), tls)
}

// geoJSONPath resolves a file:// URL path to a simulated VFS path, remapping
// /proc/self to Metabase's own PID on Unix personas and Windows drive paths
// such as /C:/Windows/win.ini via webapp.VFSPath.
func (a *App) geoJSONPath(rawPath string) string {
	trimmed := strings.TrimLeft(rawPath, "/")
	if trimmed == "" {
		return ""
	}
	if a.windows() && len(trimmed) >= 2 && trimmed[1] == ':' {
		return path.Clean("/" + webapp.VFSPath(trimmed))
	}
	p := path.Clean("/" + trimmed)
	if !a.windows() && !a.vms() && a.PID > 0 && (p == "/proc/self" || strings.HasPrefix(p, "/proc/self/")) {
		p = "/proc/" + strconv.Itoa(a.PID) + strings.TrimPrefix(p, "/proc/self")
	}
	return p
}

// record runs cmd through run, if the request came from outside.
func record(run webapp.Runner, method, user, cmd string) {
	if run != nil {
		run(method, user, cmd)
	}
}

func login(body []byte, run webapp.Runner, tls bool) webapp.Response {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if json.Unmarshal(body, &req) != nil {
		return jsonResponse(http.StatusBadRequest, `{"message":"Malformed JSON in request body."}`, tls)
	}
	record(run, "metabase-login", req.Username, "")
	return jsonResponse(http.StatusUnauthorized, `{"errors":{"password":"did not match stored password"}}`, tls)
}

func (a *App) resetPassword(r *http.Request, body []byte, run webapp.Runner, tls bool) webapp.Response {
	webapp.RecordSubmission(r, run, "metabase-reset-password", a.User, string(body[:min(len(body), 2048)]))
	var req struct {
		Token    string          `json:"token"`
		Password string          `json:"password"`
		UserID   json.RawMessage `json:"user-id"`
	}
	if json.Unmarshal(body, &req) != nil {
		return jsonResponse(http.StatusBadRequest, `{"message":"Malformed JSON in request body."}`, tls)
	}
	if strings.TrimSpace(req.Token) == "" {
		return jsonResponse(http.StatusBadRequest, `{"errors":{"token":"value must be a non-blank string."}}`, tls)
	}
	if strings.TrimSpace(req.Password) == "" {
		return jsonResponse(http.StatusBadRequest, `{"errors":{"password":"value must be a non-blank string."}}`, tls)
	}
	// CVE-2026-72898 allowed an unexpected user-id map to carry a HoneySQL
	// raw expression into the application-database query. Model the exploit's
	// observable session-forging side effect, but never execute the submitted
	// SQL. Real attacks normally insert a UUID into core_session, then present
	// that UUID in X-Metabase-Session.
	if sql := rawSQL(req.UserID); forgesSession(sql) {
		for _, id := range sessionUUID.FindAllString(sql, -1) {
			a.addSession(strings.ToLower(id))
		}
	}
	return jsonResponse(http.StatusBadRequest, `{"errors":{"token":"Invalid reset token"}}`, tls)
}

var sessionUUID = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)

// rawSQL extracts a HoneySQL raw expression from either {"raw":"..."} or
// nested forms such as {"select":{"raw":"..."}} used by public probes.
func rawSQL(data json.RawMessage) string {
	if len(data) == 0 {
		return ""
	}
	var value any
	if json.Unmarshal(data, &value) != nil {
		return ""
	}
	var find func(any) string
	find = func(v any) string {
		obj, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		if raw, ok := obj["raw"].(string); ok {
			return raw
		}
		for _, child := range obj {
			if raw := find(child); raw != "" {
				return raw
			}
		}
		return ""
	}
	return find(value)
}

func forgesSession(sql string) bool {
	lower := strings.ToLower(sql)
	return strings.Contains(lower, "insert") && strings.Contains(lower, "core_session")
}

func (a *App) currentUser(r *http.Request, tls bool) webapp.Response {
	id := strings.TrimSpace(r.Header.Get("X-Metabase-Session"))
	if id == "" {
		if cookie, err := r.Cookie("metabase.SESSION"); err == nil {
			id = cookie.Value
		}
	}
	if !a.hasSession(strings.ToLower(id)) {
		return textResponse(http.StatusUnauthorized, "Unauthenticated", tls)
	}
	return jsonResponse(http.StatusOK, `{"id":1,"email":"admin@example.com","first_name":"Admin","last_name":"User","common_name":"Admin User","is_superuser":true,"is_active":true}`, tls)
}

func (a *App) siteURL() string {
	site := "http://" + a.Hostname
	if a.HTTPPort != HTTPPort {
		site += ":" + strconv.Itoa(a.HTTPPort)
	}
	return site
}

func (a *App) properties() []byte {
	site := a.siteUUID()
	seed := binary.BigEndian.Uint64([]byte(site[:8]))
	created := a.Started.AddDate(0, 0, -int(30+seed%400)).Add(-time.Duration(seed%86400) * time.Second)
	props := map[string]any{
		"site-uuid":                      site,
		"has-user-setup":                 true,
		"site-name":                      siteName(a.Hostname),
		"site-url":                       a.siteURL(),
		"site-locale":                    "en",
		"application-name":               "Metabase",
		"version":                        map[string]string{"tag": Version, "hash": releaseHash, "date": releaseDate},
		"instance-creation":              created.UTC().Format("2006-01-02T15:04:05.000Z"),
		"startup-time-millis":            float64(18000 + seed%9000),
		"anon-tracking-enabled":          false,
		"enable-password-login":          true,
		"password-complexity":            map[string]int{"total": 6, "digit": 1},
		"redirect-all-requests-to-https": false,
		"landing-page":                   "",
		"loading-message":                "doing-science",
		"ssh-heartbeat-interval-sec":     180,
		"embedding":                      false,
		"email-configured?":              false,
		"ldap-configured?":               false,
		"google-auth-client-id":          nil,
		"has-sample-database?":           true,
		"uploads-enabled":                false,
		"show-metabot":                   true,
		"custom-homepage":                false,
		"version-info-last-checked":      nil,
		"available-locales": [][2]string{
			{"en", "English"}, {"de", "German"}, {"es", "Spanish"}, {"fr", "French"}, {"ja", "Japanese"}, {"pt_BR", "Portuguese (Brazil)"},
		},
		"engines": map[string]any{
			"h2":       map[string]string{"driver-name": "H2"},
			"postgres": map[string]string{"driver-name": "PostgreSQL"},
			"mysql":    map[string]string{"driver-name": "MySQL"},
			"mongo":    map[string]string{"driver-name": "MongoDB"},
		},
		"token-features": map[string]bool{
			"advanced_permissions": false, "audit_app": false, "embedding": false, "hosting": false,
			"sandboxes": false, "sso": false, "whitelabel": false,
		},
	}
	raw, _ := json.Marshal(props) //nolint:errcheck,errchkjson // built from marshalable literals
	return raw
}

// siteName turns "bi-prod-02" into "Bi-prod-02 Analytics".
func siteName(host string) string {
	host, _, _ = strings.Cut(host, ".")
	if host == "" {
		return "Metabase"
	}
	return strings.ToUpper(host[:1]) + host[1:] + " Analytics"
}

func (a *App) index() []byte {
	return []byte(`<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <link rel="apple-touch-icon" sizes="180x180" href="app/assets/img/apple-touch-icon.png" />
  <link rel="manifest" href="app/assets/img/site.webmanifest" />
  <link rel="icon" type="image/png" href="app/assets/img/favicon.ico" />
  <meta name="msapplication-TileColor" content="#ffffff" />
  <meta name="theme-color" content="#ffffff" />
  <title>Metabase</title>
  <script type="application/json" id="_metabaseBootstrap">` + string(a.properties()) + `</script>
  <script type="application/json" id="_metabaseUserLocalization">{"headers":{"language":"en"},"translations":{"":{}}}</script>
  <script type="application/json" id="_metabaseSiteLocalization">{"headers":{"language":"en"},"translations":{"":{}}}</script>
  <script defer src="app/dist/vendor.bundle.js"></script>
  <script defer src="app/dist/app-main.bundle.js"></script>
  <link rel="stylesheet" href="app/dist/styles.bundle.css" />
</head>
<body>
  <div id="root"></div>
</body>
</html>
`)
}

func isHTTPS(r *http.Request) bool {
	// Incoming server requests carry a request target even in absolute form.
	// Only an in-persona client request, which has no RequestURI, uses its URL
	// scheme to represent the simulated transport.
	return r.TLS != nil || (r.RequestURI == "" && strings.EqualFold(r.URL.Scheme, "https"))
}

// mergeBaselineHeaders adds generic reverse-proxy security headers to co-hosted
// routes (leftovers, aiapi) without leaking Metabase-specific headers such as
// its Content-Security-Policy.
func mergeBaselineHeaders(resp *webapp.Response, tls bool) {
	if resp.Header == nil {
		resp.Header = make(http.Header)
	}
	base := http.Header{
		"Date":                   {time.Now().UTC().Format(http.TimeFormat)},
		"X-Content-Type-Options": {"nosniff"},
		"X-Frame-Options":        {"DENY"},
		"X-XSS-Protection":       {"1; mode=block"},
	}
	if tls {
		base.Set("Strict-Transport-Security", "max-age=31536000")
	}
	for k, vals := range base {
		if resp.Header.Get(k) != "" {
			continue
		}
		resp.Header[k] = vals
	}
}

// headers returns the security headers Metabase's middleware adds to every
// response. Strict-Transport-Security is included only on HTTPS responses.
func headers(contentType string, tls bool) http.Header {
	now := time.Now().UTC().Format(http.TimeFormat)
	h := http.Header{
		"Date":                              {now},
		"Last-Modified":                     {now},
		"Cache-Control":                     {"max-age=0, no-cache, must-revalidate, proxy-revalidate"},
		"Expires":                           {"Tue, 03 Jul 2001 06:00:00 GMT"},
		"X-Content-Type-Options":            {"nosniff"},
		"X-Frame-Options":                   {"DENY"},
		"X-Permitted-Cross-Domain-Policies": {"none"},
		"X-XSS-Protection":                  {"1; mode=block"},
		"Content-Security-Policy": {"default-src 'none'; script-src 'self' 'unsafe-eval' https://maps.google.com " +
			"https://accounts.google.com; child-src 'self' https://accounts.google.com; style-src 'self' 'unsafe-inline' " +
			"https://accounts.google.com; font-src *; img-src * 'self' data:; connect-src 'self' https://accounts.google.com " +
			"metabase.us10.list-manage.com; manifest-src 'self'; frame-ancestors 'none';"},
	}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	if tls {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	return h
}

func jsonResponse(status int, body string, tls bool) webapp.Response {
	return webapp.Response{Status: status, Header: headers("application/json;charset=utf-8", tls), Body: []byte(body)}
}

func textResponse(status int, body string, tls bool) webapp.Response {
	return webapp.Response{Status: status, Header: headers("text/plain", tls), Body: []byte(body)}
}

// Mounts implements webapp.Mounter: behind a front door Metabase answers
// under /metabase/ and at the absolute paths its pages and scanners use.
func (*App) Mounts() []webapp.Mount {
	return []webapp.Mount{
		{Prefix: "/metabase/", Strip: true},
		{Prefix: "/api/session"},
		{Prefix: "/api/setup"},
		{Prefix: "/api/geojson"},
		{Prefix: "/api/health"},
		{Prefix: "/api/user"},
		{Prefix: "/api/database"},
		{Prefix: "/api/util"},
		{Prefix: "/app/"},
		{Prefix: "/setup"},
		{Prefix: "/auth/"},
		{Prefix: "/public/"},
		{Prefix: "/embed/"},
	}
}
