package metabase

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/leftovers"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// Respond answers r as Metabase, recording logins, setup attempts, probes of
// the leaked setup token, and connection tests through run. Old PHP pages
// that scanners look for answer beside it.
func (a *App) Respond(r *http.Request, body []byte, run webapp.Runner) webapp.Response {
	if resp, ok := leftovers.Respond(r, body, a.User, run); ok {
		return resp
	}
	p := path.Clean("/" + r.URL.Path)
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case p == "/api/health" && get:
		return jsonResponse(http.StatusOK, `{"status":"ok"}`)
	case p == "/api/session/properties" && get:
		record(run, "metabase-probe", a.User, "")
		return jsonResponse(http.StatusOK, string(a.properties()))
	case p == "/api/session" && r.Method == http.MethodPost:
		return login(body, run)
	case p == "/api/setup/validate" && r.Method == http.MethodPost:
		return a.validate(body, run)
	case p == "/api/setup" && r.Method == http.MethodPost:
		return setup(body, run)
	case p == "/api" || strings.HasPrefix(p, "/api/"):
		return textResponse(http.StatusUnauthorized, "Unauthenticated")
	case strings.HasPrefix(p, "/app/") && get:
		return asset(p)
	case !get:
		return textResponse(http.StatusNotFound, "Not found.")
	default: // v0.46.6 serves the SPA for unmatched GETs. React handles unknown pages.
		return webapp.Response{Status: http.StatusOK, Header: headers("text/html;charset=utf-8"), Body: a.index()}
	}
}

// record runs cmd through run, if the request came from outside.
func record(run webapp.Runner, method, user, cmd string) {
	if run != nil {
		run(method, user, cmd)
	}
}

func login(body []byte, run webapp.Runner) webapp.Response {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if json.Unmarshal(body, &req) != nil {
		return jsonResponse(http.StatusBadRequest, `{"message":"Malformed JSON in request body."}`)
	}
	record(run, "metabase-login", req.Username, "")
	return jsonResponse(http.StatusUnauthorized, `{"errors":{"password":"did not match stored password"}}`)
}

func setup(body []byte, run webapp.Runner) webapp.Response {
	var req struct {
		User struct {
			Email string `json:"email"`
		} `json:"user"`
	}
	_ = json.Unmarshal(body, &req) //nolint:errcheck // the answer is the same either way
	record(run, "metabase-setup", req.User.Email, "")
	return textResponse(http.StatusForbidden,
		"The /api/setup route can only be used to create the first user, however a user currently exists.")
}

// validate emulates POST /api/setup/validate, which tests a database
// connection. In v0.46.6 any caller holding the leaked setup token can make
// it open an H2 connection string that runs code (CVE-2023-38646).
func (a *App) validate(body []byte, run webapp.Runner) webapp.Response {
	var req struct {
		Token   string `json:"token"`
		Details struct {
			Engine  string `json:"engine"`
			Details struct {
				DB string `json:"db"`
			} `json:"details"`
		} `json:"details"`
	}
	if json.Unmarshal(body, &req) != nil {
		return jsonResponse(http.StatusBadRequest, `{"message":"Malformed JSON in request body."}`)
	}
	db := req.Details.Details.DB
	cmd := ""
	var resp webapp.Response
	switch {
	case req.Token != a.SetupToken():
		resp = jsonResponse(http.StatusBadRequest, `{"errors":{"token":"Token does not match the setup token."}}`)
	case !knownEngine(req.Details.Engine):
		resp = jsonResponse(http.StatusBadRequest, `{"errors":{"engine":"value must be a valid database engine."}}`)
	case req.Details.Engine != "h2":
		resp = jsonResponse(http.StatusBadRequest, `{"message":"Hmm, we couldn't connect to the database. `+
			`Make sure your Host and Port settings are correct","errors":{"host":"check your host settings","port":"check your port settings"}}`)
	default:
		cmd = Command(db)
		msg := "Vector arg to map conj must be a pair"
		if cmd == "" {
			msg = fmt.Sprintf("Database %q not found, either pre-create it or allow remote database creation "+
				"(please consult the documentation) [90146-214]", strings.SplitN(db, ";", 2)[0])
		}
		raw, _ := json.Marshal(map[string]string{"message": msg}) //nolint:errcheck,errchkjson // a string map always marshals
		resp = jsonResponse(http.StatusBadRequest, string(raw))
	}
	record(run, "metabase-validate", a.User, cmd)
	return resp
}

func knownEngine(e string) bool {
	switch e {
	case "h2", "postgres", "mysql", "sqlserver", "redshift", "bigquery-cloud-sdk", "snowflake",
		"mongo", "oracle", "sqlite", "presto-jdbc", "sparksql", "athena", "druid", "vertica", "googleanalytics":
		return true
	}
	return false
}

func (a *App) properties() []byte {
	site := a.siteUUID()
	seed := binary.BigEndian.Uint64([]byte(site[:8]))
	created := a.Started.AddDate(0, 0, -int(30+seed%400)).Add(-time.Duration(seed%86400) * time.Second)
	props := map[string]any{
		"setup-token":                    a.SetupToken(),
		"site-uuid":                      site,
		"has-user-setup":                 true,
		"site-name":                      siteName(a.Hostname),
		"site-url":                       "http://" + a.Hostname,
		"site-locale":                    "en",
		"application-name":               "Metabase",
		"version":                        map[string]string{"date": "2023-06-29", "tag": Version, "branch": "release-x.46.x", "hash": "1bb88f5"},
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
  <script defer src="app/dist/vendor.bundle.js?1bb88f5"></script>
  <script defer src="app/dist/app-main.bundle.js?1bb88f5"></script>
  <link rel="stylesheet" href="app/dist/styles.bundle.css?1bb88f5" />
</head>
<body>
  <div id="root"></div>
</body>
</html>
`)
}

// headers returns the security headers Metabase's middleware adds to every
// response.
func headers(contentType string) http.Header {
	now := time.Now().UTC().Format(http.TimeFormat)
	return http.Header{
		"Content-Type":                      {contentType},
		"Date":                              {now},
		"Last-Modified":                     {now},
		"Cache-Control":                     {"max-age=0, no-cache, must-revalidate, proxy-revalidate"},
		"Expires":                           {"Tue, 03 Jul 2001 06:00:00 GMT"},
		"Strict-Transport-Security":         {"max-age=31536000"},
		"X-Content-Type-Options":            {"nosniff"},
		"X-Frame-Options":                   {"DENY"},
		"X-Permitted-Cross-Domain-Policies": {"none"},
		"X-XSS-Protection":                  {"1; mode=block"},
		"Content-Security-Policy": {"default-src 'none'; script-src 'self' 'unsafe-eval' https://maps.google.com " +
			"https://accounts.google.com; child-src 'self' https://accounts.google.com; style-src 'self' 'unsafe-inline' " +
			"https://accounts.google.com; font-src *; img-src * 'self' data:; connect-src 'self' https://accounts.google.com " +
			"metabase.us10.list-manage.com; manifest-src 'self'; frame-ancestors 'none';"},
	}
}

func jsonResponse(status int, body string) webapp.Response {
	return webapp.Response{Status: status, Header: headers("application/json;charset=utf-8"), Body: []byte(body)}
}

func textResponse(status int, body string) webapp.Response {
	return webapp.Response{Status: status, Header: headers("text/plain"), Body: []byte(body)}
}
