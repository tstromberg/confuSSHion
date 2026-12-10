package webapp

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type namedApp struct {
	name   string
	mounts []Mount
}

func (a *namedApp) Respond(r *http.Request, _ []byte, _ Runner) Response {
	return Response{Status: http.StatusOK, Body: []byte(a.name + " " + r.URL.Path)}
}

func (a *namedApp) Mounts() []Mount { return a.mounts }

type plainApp struct{}

func (plainApp) Respond(*http.Request, []byte, Runner) Response {
	return Response{Status: http.StatusOK, Body: []byte("plain")}
}

func TestFrontDoor(t *testing.T) {
	mb := &namedApp{name: "metabase", mounts: []Mount{{Prefix: "/api/session/"}, {Prefix: "/metabase/", Strip: true}}}
	ai := &namedApp{name: "aiapi", mounts: []Mount{{Prefix: "/api/session/properties/x"}, {Prefix: "/mcp"}}}
	def := &namedApp{name: "default"}
	sites := FrontDoor([]Site{{App: mb, Port: 80}, {App: mb, Port: 443, TLS: true}, {App: ai, Port: 8081}}, def)
	if len(sites) != 3 || !sites[1].TLS || sites[2].App != ai {
		t.Fatalf("sites = %+v", sites)
	}
	for _, tt := range []struct{ path, want string }{
		{"/api/session/properties", "metabase /api/session/properties"},
		{"/api/session/properties/x", "aiapi /api/session/properties/x"},
		{"/metabase/", "metabase /"},
		{"/metabase/app/dist/x.js", "metabase /app/dist/x.js"},
		{"/mcp", "aiapi /mcp"},
		{"/mcp/sse", "aiapi /mcp/sse"},
		{"/mcpx", "default /mcpx"},
		{"/.env", "default /.env"},
	} {
		resp := sites[0].App.Respond(httptest.NewRequest(http.MethodGet, tt.path, http.NoBody), nil, nil)
		if got := string(resp.Body); got != tt.want {
			t.Errorf("%s => %q, want %q", tt.path, got, tt.want)
		}
	}

	// Without a fallback, a port's own plain application keeps unmatched paths,
	// and a front door of only Mounters answers them with a 404.
	win := FrontDoor([]Site{{App: plainApp{}, Port: 443, TLS: true}, {App: mb, Port: 8040}}, nil)
	if got := string(win[0].App.Respond(httptest.NewRequest(http.MethodGet, "/x", http.NoBody), nil, nil).Body); got != "plain" {
		t.Errorf("fallback to port app => %q", got)
	}
	only := FrontDoor([]Site{{App: mb, Port: 80}}, nil)
	if resp := only[0].App.Respond(httptest.NewRequest(http.MethodGet, "/x", http.NoBody), nil, nil); resp.Status != http.StatusNotFound {
		t.Errorf("unrouted => %d", resp.Status)
	}
}
