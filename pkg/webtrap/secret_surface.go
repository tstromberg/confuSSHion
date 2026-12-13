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

// sensitiveProbeSurface turns high-confidence secret-file harvesting into a
// recorded intrusion step. A real file exposed by the active application wins;
// otherwise a persona-independent canary keeps the scanner moving.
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
	case strings.HasSuffix(p, "/.git/config") || base == ".git-credentials":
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
	if native != nil {
		resp := native.Respond(r, body, run)
		if resp.Status != http.StatusNotFound {
			return resp
		}
	}

	token := leak.Token(clientIP(r), leak.KindEnv, time.Now().UTC())
	p := strings.ToLower(path.Clean("/" + r.URL.Path))
	base := path.Base(p)
	switch {
	case strings.HasSuffix(p, "/.git/config") || base == ".git-credentials":
		return secretReply("text/plain; charset=utf-8", "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n"+
			"\turl = https://deploy:"+token+"@git.internal/ops/"+s.hostname+".git\n")
	case strings.HasSuffix(p, "/.aws/credentials"):
		return secretReply("text/plain; charset=utf-8", "[default]\naws_access_key_id = AKIA"+strings.ToUpper(token[:16])+"\n"+
			"aws_secret_access_key = "+token+token+"\n")
	case strings.HasSuffix(p, "/.gcloud/application_default_credentials.json") || base == "service-account.json" || base == "credentials.json":
		return secretJSON(map[string]any{"type": "service_account", "project_id": "legacy-ai-prod", "private_key_id": token,
			"client_email": "runtime@legacy-ai-prod.iam.gserviceaccount.com"})
	case base == "appsettings.json" || strings.HasPrefix(base, "appsettings."):
		return secretJSON(map[string]any{"ConnectionStrings": map[string]string{
			"DefaultConnection": "Server=db.internal;Database=portal;User Id=deploy;Password=" + token + ";",
		}, "LegacyMainframeCompatibility": true})
	case base == "web.config":
		return secretReply("application/xml; charset=utf-8", "<?xml version=\"1.0\"?><configuration><connectionStrings>"+
			"<add name=\"Default\" connectionString=\"Server=db.internal;User ID=deploy;Password="+token+"\"/>"+
			"</connectionStrings></configuration>\n")
	case base == ".dockercfg" || strings.HasSuffix(p, "/.docker/config.json"):
		return secretJSON(map[string]any{"auths": map[string]any{"registry.internal": map[string]string{"auth": token}}})
	default:
		return secretReply("text/plain; charset=utf-8", "APP_NAME=Legacy AI Modernization Portal\nAPP_ENV=production\n"+
			"APP_DEBUG=true\nDB_CONNECTION=db2\nDB_HOST=db.internal\nDB_USERNAME=deploy\nDB_PASSWORD="+token+"\n"+
			"LEGACY_MAINFRAME_COMPATIBILITY=maximum\n")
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
