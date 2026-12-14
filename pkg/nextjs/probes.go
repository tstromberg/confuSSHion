package nextjs

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	cloudUserDataPath = "/var/lib/cloud/instance/user-data.txt"
	cloudIAMRolePath  = "/var/lib/cloud/instance/iam-role"
)

// These fixtures expose only public decoy data sourced from the persona's VFS
// when available. Flight responses do not invoke an authorization path, and
// metadata-shaped upgrades never relay traffic or open a WebSocket connection.
func isPortalFlight(r *http.Request, p string) bool {
	switch p {
	case "/admin.rsc", "/dashboard.rsc",
		"/admin.segments/$c$children/__PAGE__.segment.rsc",
		"/dashboard.segments/$c$children/__PAGE__.segment.rsc":
		return true
	case "/api/env", "/api/settings", "/api/config":
		return r.Header.Get("Rsc") == "1"
	default:
		return false
	}
}

func (a *App) portalFlight(r *http.Request, p string) webapp.Response {
	switch p {
	case "/api/env":
		return portalConfig(a.publicEnvJSON(r))
	case "/api/settings":
		return portalConfig(`{"siteName":` + jsonString(a.Title) + `,"registrationEnabled":false}`)
	case "/api/config":
		return portalConfig(`{"app":` + jsonString(a.Name) + `,"environment":"production","region":"us-east-1"}`)
	}
	route, title := "/dashboard", "Dashboard"
	if strings.HasPrefix(p, "/admin") {
		route, title = "/admin", "Administration"
	}
	props := `{"children":["$","main",null,{"children":[["$","h1",null,{"children":` +
		jsonString(title) + `}],["$","p",null,{"children":` + jsonString(a.Title) +
		`}],["$","a",null,{"href":"/login","children":"Sign in"}]]}]}`
	return webapp.Response{
		Status: http.StatusOK, Header: header("text/x-component", noStore, ""),
		Body: []byte(a.flightBody(route, props)),
	}
}

// publicEnvJSON projects the public NODE_ENV and PORT keys from the persona's
// VFS .env.production file so /api/env stays consistent with disk edits.
func (a *App) publicEnvJSON(r *http.Request) string {
	nodeEnv, port := "production", strconv.Itoa(Port)
	envFile := webapp.VFSPath(a.join(".env.production"))
	text, _, inside := a.ownText(envFile)
	if !inside {
		if data, err, ok := webapp.ReadFile(r, a.Account.Name, envFile); ok && err == nil {
			text = string(data)
		}
	}
	for line := range strings.SplitSeq(text, "\n") {
		k, v, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		switch strings.TrimSpace(k) {
		case "NODE_ENV":
			if v = strings.TrimSpace(v); v != "" {
				nodeEnv = v
			}
		case "PORT":
			if v = strings.TrimSpace(v); v != "" {
				port = v
			}
		default:
		}
	}
	raw, err := json.Marshal(struct {
		NodeEnv string `json:"NODE_ENV"`
		Port    string `json:"PORT"`
	}{NodeEnv: nodeEnv, Port: port})
	if err != nil {
		return `{"NODE_ENV":"production","PORT":"3000"}`
	}
	return string(raw)
}

func portalConfig(body string) webapp.Response {
	return webapp.Response{Status: http.StatusOK, Header: header("application/json", noStore, ""), Body: []byte(body)}
}

const (
	metadataRolePath = "/latest/meta-data/iam/security-credentials"
	metadataRole     = "dashboard-worker"
)

func isMetadataUpgrade(r *http.Request, p string) bool {
	if p != "/latest/user-data" && p != metadataRolePath && !strings.HasPrefix(p, metadataRolePath+"/") {
		return false
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for token := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

func (a *App) metadataFixture(r *http.Request, p string, run webapp.Runner) webapp.Response {
	webapp.RunObserved(r, run, "nextjs-metadata-probe", a.Account.Name, "", "")
	resp := webapp.Response{Status: http.StatusOK, Header: http.Header{
		"Content-Type": {"text/plain"}, "Cache-Control": {"no-store"}, "Connection": {"close"},
	}}
	role := metadataRole
	if data, err, ok := webapp.ReadFile(r, a.Account.Name, cloudIAMRolePath); ok && err == nil {
		if trimmed := strings.TrimSpace(string(data)); trimmed != "" {
			role = trimmed
		}
	}
	switch p {
	case metadataRolePath:
		resp.Body = []byte(role + "\n")
	case "/latest/user-data":
		if data, err, ok := webapp.ReadFile(r, a.Account.Name, cloudUserDataPath); ok && err == nil && len(data) > 0 {
			resp.Body = data
		} else {
			resp.Body = []byte("#cloud-config\npreserve_hostname: true\n")
		}
	case metadataRolePath + "/" + role:
		resp.Status = http.StatusServiceUnavailable
		resp.Body = []byte("Service Unavailable\n")
	default:
		resp.Status = http.StatusNotFound
		resp.Body = []byte("Not Found\n")
	}
	return resp
}
