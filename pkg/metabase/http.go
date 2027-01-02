package metabase

import (
	"bytes"
	"cmp"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
	raw := cmp.Or(r.URL.RawPath, r.URL.EscapedPath())
	if why := badURI(raw); why != "" {
		return jettyError(r, raw, why)
	}
	resp := a.route(r, raw, body, run)
	if r.Method == http.MethodHead && resp.Header.Get("Content-Length") == "" {
		if resp.Status != http.StatusUnauthorized {
			resp.Body = nil // as Compojure drops a route's body
		}
		resp.Header["Content-Length"] = []string{strconv.Itoa(len(resp.Body))}
		delete(resp.Header, "Transfer-Encoding")
	}
	if strings.HasPrefix(raw, "/api") {
		resp.Header["x-metabase-version"] = []string{Version}
	}
	if strings.HasPrefix(raw, "/embed/") || strings.HasPrefix(raw, "/public/") { // which may be framed
		resp.Header["Content-Security-Policy"] = []string{strings.Replace(resp.Header.Get("Content-Security-Policy"),
			"frame-ancestors 'none'", "frame-ancestors *", 1)}
		delete(resp.Header, "X-Frame-Options")
	}
	if _, err := r.Cookie("metabase.DEVICE"); err != nil && resp.Header.Get("Content-Security-Policy") != "" {
		attrs := "; SameSite=Lax"
		if tls {
			attrs = "; SameSite=None; Secure"
		}
		resp.Header["Set-Cookie"] = []string{"metabase.DEVICE=" + uuidFrom(rand.Text()) + "; HttpOnly; Path=/; Expires=" +
			time.Now().UTC().AddDate(20, 0, 0).Format(rfc1123) + attrs}
	}
	return resp
}

// route answers a request that Jetty let through, in the order of Metabase's
// own routes. p is its path as sent.
func (a *App) route(r *http.Request, p string, body []byte, run webapp.Runner) webapp.Response {
	get := r.Method == http.MethodGet
	head := r.Method == http.MethodHead
	switch {
	case (p == "/livez" || p == "/readyz") && (get || head):
		return jsonResponse(http.StatusOK, `{"status":"ok"}`)
	case p == "/auth/sso" && get:
		resp := jsonResponse(http.StatusOK, `{"message":"The auth/sso endpoint only exists in enterprise builds","status":"ee-build-required"}`)
		resp.Status = http.StatusBadRequest
		for _, k := range []string{"Headers", "Methods", "Origin"} {
			resp.Header.Set("Access-Control-Allow-"+k, "*")
		}
		return resp
	case p == "/api" || strings.HasPrefix(p, "/api/"):
		return a.api(r, p, body, run)
	case p == "/app" || strings.HasPrefix(p, "/app/"):
		if !get && !head {
			p = "" // no such route
		}
		return asset(path.Clean(p))
	case get || head: // the single-page app, whatever the path
		return a.page(p)
	default:
		return webapp.Response{Status: http.StatusOK, Header: headers("")}
	}
}

// api answers a request under /api.
func (a *App) api(r *http.Request, p string, body []byte, run webapp.Runner) webapp.Response {
	get, post := r.Method == http.MethodGet, r.Method == http.MethodPost
	name, _, _ := strings.Cut(strings.TrimPrefix(p, "/api/"), "/")
	switch {
	case r.Method == http.MethodOptions:
		return textResponse(http.StatusOK, "")
	case (p == "/api/geojson" || p == "/api/geojson/") && get:
		return a.geoJSON(r, run)
	case p == "/api/health" && (get || r.Method == http.MethodHead):
		return jsonResponse(http.StatusOK, `{"status":"ok"}`)
	case p == "/api/session/properties" && get:
		record(run, "metabase-probe", a.User, "")
		resp := jsonResponse(http.StatusOK, a.properties())
		resp.Header["Transfer-Encoding"] = []string{"chunked"}
		return resp
	case (p == "/api/session" || p == "/api/session/") && post:
		return login(r, body, run)
	case p == "/api/session/reset_password" && post:
		return a.resetPassword(r, body, run)
	case p == "/api/user/current" && get:
		return a.currentUser(r)
	case name == "notify":
		return jsonResponse(http.StatusForbidden, `"MB_API_KEY is not set. See https://www.metabase.com/docs/latest/configuring-metabase/`+
			`environment-variables#mb_api_key for details"`)
	case sessionAPIs[name]:
		return textResponse(http.StatusUnauthorized, "Unauthenticated")
	default:
		return jsonResponse(http.StatusNotFound, `"API endpoint does not exist."`)
	}
}

// sessionAPIs are the parts of the API that refuse every request without a
// session, before looking at the rest of its path.
var sessionAPIs = func() map[string]bool {
	m := make(map[string]bool)
	for name := range strings.FieldsSeq(`action activity alert analytics api-key automagic-dashboards bookmark
		bug-reporting cache card cards channel cloud-migration collection comment dashboard database dataset document
		eid-translation field glossary google ldap logger login-history model-index native-query-snippet notification
		permissions persist premium-features preview_embed pulse revision search segment setting slack table task tiles
		timeline timeline-event upload user user-key-value`) {
		m[name] = true
	}
	return m
}()

// badURI returns why Jetty 12 refuses the request path raw, or "". It reports
// every rule broken, in this order.
func badURI(raw string) string {
	const bad = "Bad Request"
	var empty, dots, separator, parameter, encoding, utf16, suspicious, illegal bool
	segments := strings.Split(strings.TrimPrefix(raw, "/"), "/")
	depth := 0
	for i, segment := range segments {
		name, _, hasParameter := strings.Cut(segment, ";")
		decoded := strings.ReplaceAll(strings.ToLower(name), "%2e", ".")
		dot := decoded == "." || decoded == ".."
		switch {
		case name == "" && i < len(segments)-1:
			empty = true
			depth++
		case decoded == "..":
			if depth--; depth < 0 {
				return bad
			}
		case !dot:
			depth++
		default: // the same directory
		}
		dots = dots || dot && decoded != name
		parameter = parameter || dot && hasParameter
	}
	plain := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c != '%' {
			suspicious = suspicious || c == '\\'
			illegal = illegal || strings.IndexByte("\"<>\\^`{|} []", c) >= 0
			plain = append(plain, c)
			continue
		}
		if i+1 < len(raw) && raw[i+1] == 'u' {
			utf16 = true
			continue
		}
		if i+2 >= len(raw) {
			return bad
		}
		n, err := strconv.ParseUint(raw[i+1:i+3], 16, 8)
		if err != nil || n == 0 {
			return bad
		}
		c = byte(n)
		separator = separator || c == '/'
		encoding = encoding || c == '%'
		suspicious = suspicious || c == '\\' || c < ' ' || c == 0x7f
		plain = append(plain, c)
		i += 2
	}
	var why []string
	for _, rule := range []struct {
		broken bool
		words  string
	}{
		{dots, "Ambiguous URI path segment"},
		{empty, "Ambiguous URI empty segment"},
		{separator, "Ambiguous URI path separator"},
		{parameter, "Ambiguous URI path parameter"},
		{encoding, "Ambiguous URI path encoding"},
		{utf16, "UTF-16 encoding"},
		{!utf8.Valid(plain), "Bad UTF-8 encoding"},
		{suspicious, "Suspicious Path Character"},
		{illegal, "Illegal Path Character"},
	} {
		if rule.broken {
			why = append(why, rule.words)
		}
	}
	return strings.Join(why, ", ")
}

var escapeHTML = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")

// jettyError is the page Jetty itself refuses a request with.
func jettyError(r *http.Request, raw, why string) webapp.Response {
	uri := "/badMessage"
	if why != "Bad Request" {
		uri = "http://" + r.Host + raw
		if isHTTPS(r) {
			uri = "https://" + r.Host + raw
		}
	}
	body := "<html>\n<head>\n<meta http-equiv=\"Content-Type\" content=\"text/html;charset=ISO-8859-1\"/>\n" +
		"<title>Error 400 " + why + "</title>\n</head>\n<body>\n<h2>HTTP ERROR 400 " + why + "</h2>\n<table>\n" +
		"<tr><th>URI:</th><td>" + escapeHTML.Replace(uri) + "</td></tr>\n" +
		"<tr><th>STATUS:</th><td>400</td></tr>\n<tr><th>MESSAGE:</th><td>" + why + "</td></tr>\n</table>\n\n</body>\n</html>\n"
	return webapp.Response{Status: http.StatusBadRequest, Header: http.Header{
		"Cache-Control": {"must-revalidate,no-cache,no-store"}, "Content-Type": {"text/html;charset=iso-8859-1"},
	}, Body: []byte(body)}
}

// geoJSON models CVE-2021-41277 against the simulated OS VFS. file:// URLs
// read from the active persona's base image and the visitor's per-IP overlay
// under the Metabase service account's permissions; nothing touches the host
// filesystem or makes outbound HTTP requests.
func (a *App) geoJSON(r *http.Request, run webapp.Runner) webapp.Response {
	raw := r.URL.Query().Get("url")
	if raw == "" {
		why := "missing required key, received: nil"
		if r.URL.Query().Has("url") {
			why = `should be at least 1 character, received: \"\"","non-blank string, received: \"\"`
		}
		return jsonResponse(http.StatusBadRequest, `{"specific-errors":{"url":["`+why+`"]},"errors":{"url":"`+nonBlank+`"}}`)
	}
	webapp.RecordSubmission(r, run, "metabase-geojson", a.User, "url="+raw[:min(len(raw), 2048)])
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "file" || (u.Host != "" && !strings.EqualFold(u.Host, "localhost")) ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path == "" {
		return jsonResponse(http.StatusBadRequest, `{"message":"Unable to load GeoJSON."}`)
	}
	target := a.geoJSONPath(u.Path)
	if target == "" {
		return jsonResponse(http.StatusBadRequest, `{"message":"Unable to load GeoJSON."}`)
	}
	own, target, inside := a.ownText(target)
	if inside {
		if own == "" {
			return jsonResponse(http.StatusNotFound, `{"message":"Unable to load GeoJSON."}`)
		}
		return textResponse(http.StatusOK, own)
	}
	data, readErr, ok := webapp.ReadFile(r, a.User, target)
	if !ok || readErr != nil {
		return jsonResponse(http.StatusNotFound, `{"message":"Unable to load GeoJSON."}`)
	}
	return textResponse(http.StatusOK, string(data))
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

// nonBlank is how Metabase describes a required string.
const nonBlank = "value must be a non-blank string."

// param is a string parameter of a request body and its complaint if it is
// missing or blank.
type param struct{ name, value, words string }

// invalid returns Metabase's refusal of a body for want of any of params, in
// the words of its schema checker, and false if they are all there.
func invalid(params []param) (webapp.Response, bool) {
	var specific, errs []string
	for _, p := range params {
		if strings.TrimSpace(p.value) == "" {
			specific = append(specific, `"`+p.name+`":["missing required key, received: nil"]`)
			errs = append(errs, `"`+p.name+`":"`+p.words+`"`)
		}
	}
	if len(errs) == 0 {
		return webapp.Response{}, false
	}
	return jsonResponse(http.StatusBadRequest, `{"specific-errors":{`+strings.Join(specific, ",")+`},"errors":{`+strings.Join(errs, ",")+`}}`), true
}

// parseBody reads a JSON or form body into v, returning the answer to one
// that is not well formed. Metabase ignores a body of any other type.
func parseBody(r *http.Request, body []byte, v any) (webapp.Response, bool) {
	kind, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "application/json":
	case "application/x-www-form-urlencoded":
		form, err := url.ParseQuery(string(body))
		if err != nil {
			return webapp.Response{}, true
		}
		fields := make(map[string]string, len(form))
		for k := range form {
			fields[k] = form.Get(k)
		}
		if body, err = json.Marshal(fields); err != nil {
			return webapp.Response{}, true
		}
	default:
		return webapp.Response{}, true
	}
	// Like Metabase's, this parser stops after one value.
	err := json.NewDecoder(bytes.NewReader(body)).Decode(v)
	var wrongType *json.UnmarshalTypeError
	if err == nil || errors.Is(err, io.EOF) || errors.As(err, &wrongType) {
		return webapp.Response{}, true // a value of the wrong type reads as missing
	}
	quoted := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(jacksonError(body, err))
	// The parser runs before the middleware that adds the other headers.
	return webapp.Response{Status: http.StatusBadRequest, Header: http.Header{
		"Content-Type": {"application/json"},
	}, Body: []byte(`{"error":"` + quoted + `"}`)}, false
}

// jacksonError words the error a JSON parser stopped body with, as Jackson,
// Metabase's own, does.
func jacksonError(body []byte, err error) string {
	const (
		values = "(JSON String, Number, Array, Object or token 'null', 'true' or 'false')"
		closed = "expected close marker for Object (start marker at [Source: REDACTED " +
			"(`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1])"
	)
	position := func(i int) string {
		before := body[:i]
		return " at " + strconv.Itoa(1+bytes.Count(before, []byte("\n"))) + ":" + strconv.Itoa(i-bytes.LastIndexByte(before, '\n'))
	}
	var syntax *json.SyntaxError
	if !errors.As(err, &syntax) { // the body ended too soon
		end := position(len(body))
		switch rest := bytes.TrimSpace(quotedString.ReplaceAll(body, []byte("$"))); {
		case bytes.IndexByte(rest, '"') >= 0:
			return "Unexpected end-of-input: was expecting closing quote for a string value" + end
		case lastToken.Match(rest):
			token := lastToken.Find(rest)
			return "Unrecognized token '" + string(token) + "': was expecting " + values + position(bytes.LastIndex(body, token))
		case bytes.HasSuffix(rest, []byte(":")) || keyOnly.Match(rest):
			return "Unexpected end-of-input within/between Object entries" + end
		default:
			return "Unexpected end-of-input: " + closed + end
		}
	}
	i := max(int(syntax.Offset)-1, 0)
	c := body[i]
	unexpected := "Unexpected character ('" + string(rune(c)) + "' (code " + strconv.Itoa(int(c)) + ")): "
	token := jsonToken.Find(body[i:])
	switch msg := syntax.Error(); {
	case strings.Contains(msg, "object key string"):
		return unexpected + "was expecting double-quote to start field name" + position(i)
	case strings.Contains(msg, "after object key:value pair"):
		return unexpected + "was expecting comma to separate Object entries" + position(i)
	case strings.Contains(msg, "after object key"):
		return unexpected + "was expecting a colon to separate field name and value" + position(i)
	case strings.Contains(msg, "escape sequence") || strings.Contains(msg, "escape code"):
		return "Unrecognized character escape '" + string(rune(c)) + "' (code " + strconv.Itoa(int(c)) + ")" + position(i)
	case token != nil:
		return "Unrecognized token '" + string(token) + "': was expecting " + values + position(i)
	case c == '}':
		return unexpected + "expected a value" + position(i)
	default:
		return unexpected + "expected a valid value " + values + position(i)
	}
}

var (
	quotedString = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	keyOnly      = regexp.MustCompile(`[{,]\s*\$$`)
	lastToken    = regexp.MustCompile(`[A-Za-z_]\w*$`)
	jsonToken    = regexp.MustCompile(`^[A-Za-z_]\w*`)
)

func login(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if resp, ok := parseBody(r, body, &req); !ok {
		return resp
	}
	if resp, bad := invalid([]param{{"username", req.Username, nonBlank}, {"password", req.Password, nonBlank}}); bad {
		return resp
	}
	record(run, "metabase-login", req.Username, "")
	return jsonResponse(http.StatusUnauthorized, `{"errors":{"password":"did not match stored password"}}`)
}

func (a *App) resetPassword(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	webapp.RecordSubmission(r, run, "metabase-reset-password", a.User, string(body[:min(len(body), 2048)]))
	var req struct {
		Token    string          `json:"token"`
		Password string          `json:"password"`
		UserID   json.RawMessage `json:"user-id"`
	}
	if resp, ok := parseBody(r, body, &req); !ok {
		return resp
	}
	if resp, bad := invalid([]param{{"token", req.Token, nonBlank}, {"password", req.Password, "password is too common."}}); bad {
		return resp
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
	return jsonResponse(http.StatusBadRequest, `{"errors":{"password":"Invalid reset token"}}`)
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

func (a *App) currentUser(r *http.Request) webapp.Response {
	id := strings.TrimSpace(r.Header.Get("X-Metabase-Session"))
	if id == "" {
		if cookie, err := r.Cookie("metabase.SESSION"); err == nil {
			id = cookie.Value
		}
	}
	if !a.hasSession(strings.ToLower(id)) {
		return textResponse(http.StatusUnauthorized, "Unauthenticated")
	}
	return jsonResponse(http.StatusOK, `{"id":1,"email":"admin@example.com","first_name":"Admin","last_name":"User","common_name":"Admin User","is_superuser":true,"is_active":true}`)
}

func (a *App) siteURL() string {
	site := "http://" + a.Hostname
	if a.HTTPPort != HTTPPort {
		site += ":" + strconv.Itoa(a.HTTPPort)
	}
	return site
}

// The frontend directory holds what Metabase v0.58.23, which is under the
// GNU AGPL, serves: its public settings, page, and icons. Names in double
// braces are filled in per instance or request.
var (
	//go:embed frontend/properties.json
	propertiesJSON string
	//go:embed frontend/index.html
	indexHTML string
)

// properties returns the settings Metabase shows a visitor without a session.
func (a *App) properties() string {
	seed := binary.BigEndian.Uint64([]byte(a.siteUUID()))
	created := a.Started.AddDate(0, 0, -int(30+seed%400)).Add(-time.Duration(seed%86_400_000_000) * time.Microsecond)
	return strings.NewReplacer(
		"{{analyticsUUID}}", uuidFrom("analytics-uuid|"+a.Hostname),
		"{{setupToken}}", uuidFrom("setup-token|"+a.Hostname),
		"{{created}}", created.UTC().Format("2006-01-02T15:04:05.999999Z"),
		"{{siteURL}}", a.siteURL(),
		"{{startup}}", strconv.FormatUint(18000+seed%9000, 10)+".0",
	).Replace(propertiesJSON)
}

// page is the single-page app, as served at path p.
func (a *App) page(p string) webapp.Response {
	nonce := base62(10)
	resp := webapp.Response{Status: http.StatusOK, Header: headers("text/html;charset=utf-8")}
	page := strings.NewReplacer("{{properties}}", a.properties(), "{{nonce}}", nonce, "{{uri}}", escapeHTML.Replace(p)).Replace(indexHTML)
	if first, _, _ := strings.Cut(p[1:], "/"); bundles[first] != nil {
		page = bundles[first].Replace(page)
		link := a.siteURL() + "/api/public/oembed?url=" + url.QueryEscape(a.siteURL()+p) + "&amp;format=json"
		page = strings.Replace(page, `/><title>`, `/><meta content="Metabase" name="generator" /><link href="`+link+
			`" rel="alternate" title="Metabase" type="application/json+oembed" /><title>`, 1)
	}
	resp.Header["Content-Security-Policy"] = []string{nonced(nonce)}
	resp.Header["Transfer-Encoding"] = []string{"chunked"}
	resp.Body = []byte(page)
	return resp
}

// nonced is the policy of a response that lets the page use nonce.
func nonced(nonce string) string {
	return strings.Replace(contentPolicy, "style-src 'self' ", "style-src 'self' 'nonce-"+nonce+"'", 1)
}

// base62 returns n random letters and digits.
func base62(n int) string {
	const digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = digits[int(b[i])%len(digits)]
	}
	return string(b)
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

// rfc1123 is RFC 1123's date with no leading zero in the day, as Java's
// DateTimeFormatter writes it.
const rfc1123 = "Mon, 2 Jan 2006 15:04:05 GMT"

// contentPolicy is the policy Metabase sends, without the page's nonce.
const contentPolicy = "font-src *; " +
	"script-src 'self' https://maps.google.com https://accounts.google.com    'sha256-SxNB1/NQ1TUHWrwTi7scFI31VsahWQBj54W7KQZQs1Q=' 'sha256-isH538cVBUY8IMlGYGbWtBwr+cGqkc4mN6nLcA7lUjE=' 'sha256-3N2Z+Nu++/yNMVHIl863JigVmt2Nr9gt2doEMJT2Wzk='; " +
	"style-src 'self'    https://accounts.google.com; " +
	"manifest-src 'self'; " +
	"connect-src 'self' https://accounts.google.com metabase.us10.list-manage.com   ; " +
	"img-src * 'self' data:; " +
	"frame-src 'self' https://www.metabase.com/ https://metabase.com/ youtube.com *.youtube.com youtu.be *.youtu.be loom.com *.loom.com vimeo.com *.vimeo.com docs.google.com calendar.google.com airtable.com *.airtable.com typeform.com *.typeform.com canva.com *.canva.com codepen.io *.codepen.io figma.com *.figma.com grafana.com *.grafana.com miro.com *.miro.com excalidraw.com *.excalidraw.com notion.com *.notion.com atlassian.com *.atlassian.com trello.com *.trello.com asana.com *.asana.com gist.github.com linkedin.com *.linkedin.com twitter.com *.twitter.com x.com *.x.com; " +
	"default-src 'none'; " +
	"media-src www.metabase.com; " +
	"child-src 'self' https://accounts.google.com; " +
	" frame-ancestors 'none';"

// headers returns the security headers Metabase's middleware adds to every
// response. Metabase sends Strict-Transport-Security over plain HTTP too.
func headers(contentType string) http.Header {
	now := time.Now().UTC()
	h := http.Header{
		"Date":                              {now.Format(http.TimeFormat)},
		"Last-Modified":                     {now.Format(rfc1123)},
		"Cache-Control":                     {"max-age=0, no-cache, must-revalidate, proxy-revalidate"},
		"Expires":                           {"Tue, 03 Jul 2001 06:00:00 GMT"},
		"Strict-Transport-Security":         {"max-age=31536000"},
		"X-Content-Type-Options":            {"nosniff"},
		"X-Frame-Options":                   {"DENY"},
		"X-Permitted-Cross-Domain-Policies": {"none"},
		"X-XSS-Protection":                  {"1; mode=block"},
		"Content-Security-Policy":           {nonced(base62(10))},
		"Content-Type":                      nil, // suppress net/http's content sniffing
	}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	return h
}

func jsonResponse(status int, body string) webapp.Response {
	h := headers("application/json;charset=utf-8")
	if status == http.StatusBadRequest || status == http.StatusUnauthorized {
		h["Content-Security-Policy"] = []string{contentPolicy} // an exception leaves the nonce out
	}
	return webapp.Response{Status: status, Header: h, Body: []byte(body)}
}

func textResponse(status int, body string) webapp.Response {
	return webapp.Response{Status: status, Header: headers("text/plain"), Body: []byte(body)}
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
