package nextjs

import (
	"net/http"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// These fixtures expose only public decoy data. Flight responses do not
// invoke an authorization path, and metadata-shaped upgrades never relay
// traffic or open a WebSocket connection.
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

func (a *App) portalFlight(p string) webapp.Response {
	switch p {
	case "/api/env":
		return portalConfig(`{"NODE_ENV":"production","PORT":"3000"}`)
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
	switch p {
	case metadataRolePath:
		resp.Body = []byte(metadataRole + "\n")
	case "/latest/user-data":
		resp.Body = []byte("#cloud-config\npreserve_hostname: true\n")
	case metadataRolePath + "/" + metadataRole:
		resp.Status = http.StatusServiceUnavailable
		resp.Body = []byte("Service Unavailable\n")
	default:
		resp.Status = http.StatusNotFound
		resp.Body = []byte("Not Found\n")
	}
	return resp
}
