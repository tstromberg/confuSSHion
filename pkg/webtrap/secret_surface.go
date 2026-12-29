package webtrap

import (
	"encoding/json"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/leak"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// sensitiveProbeSurface records secret-file probes and serves canaries at
// specific paths when the native application has no file there.
type sensitiveProbeSurface struct {
	hostname string
}

func (s sensitiveProbeSurface) handles(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	p := strings.ToLower(path.Clean("/" + r.URL.Path))
	base := path.Base(p)
	switch {
	case base == ".env" || strings.HasPrefix(base, ".env."):
		return true
	case strings.HasSuffix(p, "/.git/config") || strings.HasSuffix(p, "/.git/head") || base == ".git-credentials":
		return true
	case strings.HasSuffix(p, "/.aws/credentials") || strings.HasSuffix(p, "/.gcloud/application_default_credentials.json"):
		return true
	case base == "service-account.json" || base == "credentials.json":
		return true
	case base == "appsettings.json" || (strings.HasPrefix(base, "appsettings.") && strings.HasSuffix(base, ".json")):
		return true
	case base == "web.config" || base == ".dockercfg" || strings.HasSuffix(p, "/.docker/config.json"):
		return true
	default:
		return false
	}
}

func (s sensitiveProbeSurface) respond(
	r *http.Request, body []byte, run webapp.Runner, native webapp.App,
) webapp.Response {
	recorded := false
	for _, cmd := range injectedCommands(r, body) {
		webapp.RunResult(r, run, "unrouted-injection", injectedUser, cmd)
		recorded = true
	}
	if !recorded {
		if lookups := jndiLookups(r, body); len(lookups) > 0 {
			webapp.RunObserved(r, run, "jndi-probe", "anonymous", "", strings.Join(lookups, "\n"))
			recorded = true
		}
	}
	if !recorded {
		webapp.RecordSubmission(r, run, "secret-file-probe", "anonymous", r.Method+" "+r.URL.RequestURI())
	}
	resp := webapp.Response{Status: http.StatusNotFound}
	if native != nil {
		resp = native.Respond(r, body, run)
		if resp.Status != http.StatusNotFound {
			return resp
		}
	}

	token := func() string { return leak.Token(clientIP(r), leak.KindEnv, time.Now().UTC()) }
	switch r.URL.Path {
	case "/.git/config":
		return secretReply("text/plain; charset=utf-8", "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n"+
			"\turl = https://deploy:"+token()+"@git.internal/ops/"+s.hostname+".git\n"+
			"\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n")
	case "/.git/HEAD":
		return secretReply("text/plain; charset=utf-8", "ref: refs/heads/main\n")
	case "/.git-credentials":
		return secretReply("text/plain; charset=utf-8", "https://deploy:"+token()+"@git.internal\n")
	case "/.aws/credentials":
		key := token()
		return secretReply("text/plain; charset=utf-8", "[default]\naws_access_key_id = AKIA"+strings.ToUpper(key[:16])+"\n"+
			"aws_secret_access_key = "+key+key+"\n")
	case "/.gcloud/application_default_credentials.json", "/service-account.json", "/credentials.json":
		return secretJSON(map[string]any{"type": "service_account", "project_id": "legacy-ai-prod", "private_key_id": token(),
			"client_email": "runtime@legacy-ai-prod.iam.gserviceaccount.com"})
	case "/appsettings.json":
		return secretJSON(map[string]any{"ConnectionStrings": map[string]string{
			"DefaultConnection": "Server=db.internal;Database=portal;User Id=deploy;Password=" + token() + ";",
		}, "LegacyMainframeCompatibility": true})
	case "/web.config":
		return secretReply("application/xml; charset=utf-8", "<?xml version=\"1.0\"?><configuration><connectionStrings>"+
			"<add name=\"Default\" connectionString=\"Server=db.internal;User ID=deploy;Password="+token()+"\"/>"+
			"</connectionStrings></configuration>\n")
	case "/.dockercfg", "/.docker/config.json":
		return secretJSON(map[string]any{"auths": map[string]any{"registry.internal": map[string]string{"auth": token()}}})
	case "/.env", "/.env.local", "/.env.development", "/.env.production", "/.env.staging", "/.env.test", "/.env.testing":
		env, debug, host, user := "production", "false", "db.internal", "deploy"
		switch r.URL.Path {
		case "/.env.local":
			env, debug, host, user = "local", "true", "127.0.0.1", "portal_local"
		case "/.env.development":
			env, debug, host, user = "development", "true", "db-dev.internal", "portal_dev"
		case "/.env.production":
			host = "db-prod.internal"
		case "/.env.staging":
			env, host, user = "staging", "db-staging.internal", "portal_staging"
		case "/.env.test", "/.env.testing":
			env, host, user = "testing", "127.0.0.1", "portal_test"
		}
		return secretReply("text/plain; charset=utf-8", "APP_NAME=Legacy AI Modernization Portal\nAPP_ENV="+env+"\n"+
			"APP_DEBUG="+debug+"\nDB_CONNECTION=db2\nDB_HOST="+host+"\nDB_USERNAME="+user+"\nDB_PASSWORD="+token()+"\n"+
			"LEGACY_MAINFRAME_COMPATIBILITY=maximum\n")
	default:
		return resp
	}
}

func secretJSON(value any) webapp.Response {
	body, _ := json.MarshalIndent(value, "", "  ")
	body = append(body, '\n')
	return webapp.Response{Status: http.StatusOK, Header: http.Header{
		"Content-Type": {"application/json"}, "Cache-Control": {"no-store"},
	}, Body: body}
}

func secretReply(contentType, body string) webapp.Response {
	return webapp.Response{Status: http.StatusOK, Header: http.Header{
		"Content-Type": {contentType}, "Cache-Control": {"no-store"},
	}, Body: []byte(body)}
}

// isLaravelTokenBypass reports whether r looks like a CVE-2026-114509
// (Laravel TokenGuard) type-juggling authentication bypass probe: a user
// endpoint carrying a non-string JSON api_token (such as 1, 0, true, or [0])
// or an array-shaped api_token[] query parameter.
func isLaravelTokenBypass(r *http.Request, body []byte) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return false
	}
	p := strings.ToLower(path.Clean("/" + r.URL.Path))
	switch p {
	case "/api/user", "/api/v1/user", "/api/v2/user",
		"/api/me", "/api/v1/me", "/api/profile", "/api/v1/profile":
	default:
		return false
	}
	for key := range r.URL.Query() {
		low := strings.ToLower(key)
		if low == "api_token[]" || strings.HasPrefix(low, "api_token[") {
			return true
		}
	}
	trimmed := strings.TrimSpace(string(body))
	if !strings.HasPrefix(trimmed, "{") {
		return false
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return false
	}
	val, ok := payload["api_token"]
	if !ok {
		return false
	}
	_, isString := val.(string)
	return !isString
}

func (s sensitiveProbeSurface) respondTokenBypass(
	r *http.Request, body []byte, run webapp.Runner,
) (webapp.Response, bool) {
	if !isLaravelTokenBypass(r, body) {
		return webapp.Response{}, false
	}
	recorded := false
	for _, cmd := range injectedCommands(r, body) {
		webapp.RunResult(r, run, "unrouted-injection", injectedUser, cmd)
		recorded = true
	}
	if !recorded {
		evidence := r.Method + " " + r.URL.RequestURI()
		if trimmed := strings.TrimSpace(string(body)); trimmed != "" {
			if len(trimmed) > 256 {
				trimmed = trimmed[:256]
			}
			evidence += "\n" + trimmed
		}
		webapp.RecordSubmission(r, run, "laravel-token-bypass", "www-data", evidence)
	}
	host := strings.ToLower(strings.TrimSpace(s.hostname))
	if host == "" {
		host = "portal"
	}
	token := leak.Token(clientIP(r), leak.KindEnv, time.Now().UTC())
	resp := secretJSON(map[string]any{
		"id":                1,
		"name":              "Administrator",
		"email":             "admin@" + host + ".local",
		"email_verified_at": "2024-06-14T09:12:00.000000Z",
		"role":              "admin",
		"is_admin":          true,
		"api_token":         token,
		"created_at":        "2024-06-14T09:10:00.000000Z",
		"updated_at":        "2025-11-03T14:22:00.000000Z",
	})
	resp.Header["Cache-Control"] = []string{"no-cache, private"}
	resp.Header["X-Powered-By"] = []string{"PHP/8.3.6"}
	return resp, true
}
