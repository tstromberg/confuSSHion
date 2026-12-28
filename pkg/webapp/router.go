package webapp

import (
	"net/http"
	"slices"
	"strings"
)

// Mount is a URL prefix an application answers behind a path-routing front
// door. A prefix ending in "/" matches every path below it; one without
// matches that exact path and every path below it. Strip removes the prefix
// before the application sees the request, as a reverse proxy's
// strip-prefix rule does.
type Mount struct {
	Prefix string
	Strip  bool
}

// Mounter is an application reachable through the front door on ports 80
// and 443 at the URL prefixes it returns.
type Mounter interface {
	Mounts() []Mount
}

// FrontPorts are the ports a path-routing front door holds.
var FrontPorts = []int{80, 443}

type route struct { //nolint:govet // Mount leads, as embedded fields should
	Mount

	app App
}

// Router sends each request to the application whose mount is the longest
// prefix of its path, or to Fallback.
type Router struct {
	Fallback App
	routes   []route
}

// Daemons returns the processes behind the shared listener.
func (rt *Router) Daemons() []Daemon {
	daemons := AppDaemons(rt.Fallback)
	for _, r := range rt.routes {
		daemons = append(daemons, AppDaemons(r.app)...)
	}
	return daemons
}

// NewRouter returns a router over the mounts of apps that are Mounters,
// longest prefix first. An application listed twice is harmless: its routes
// repeat.
func NewRouter(fallback App, apps ...App) *Router {
	rt := &Router{Fallback: fallback}
	for _, a := range apps {
		m, ok := a.(Mounter)
		if !ok {
			continue
		}
		for _, mt := range m.Mounts() {
			rt.routes = append(rt.routes, route{Mount: mt, app: a})
		}
	}
	slices.SortStableFunc(rt.routes, func(a, b route) int { return len(b.Prefix) - len(a.Prefix) })
	return rt
}

func (m Mount) matches(p string) bool {
	if before, ok := strings.CutSuffix(m.Prefix, "/"); ok {
		return p == before || strings.HasPrefix(p, m.Prefix)
	}
	return p == m.Prefix || strings.HasPrefix(p, m.Prefix+"/")
}

// Route returns the application for path p and the mount it matched, if any.
func (rt *Router) Route(p string) (App, *Mount) {
	for i := range rt.routes {
		if rt.routes[i].matches(p) {
			return rt.routes[i].app, &rt.routes[i].Mount
		}
	}
	return rt.Fallback, nil
}

// Respond implements App.
func (rt *Router) Respond(r *http.Request, body []byte, run Runner) Response {
	app, m := rt.Route(r.URL.Path)
	if app == nil {
		return Response{Status: http.StatusNotFound, Body: []byte("404 page not found\n"), Header: http.Header{
			"Content-Type":           {"text/plain; charset=utf-8"},
			"X-Content-Type-Options": {"nosniff"},
		}}
	}
	if m != nil && m.Strip {
		r2 := r.Clone(r.Context())
		p := "/" + strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, strings.TrimSuffix(m.Prefix, "/")), "/")
		r2.URL.Path, r2.URL.RawPath = p, ""
		r = r2
	}
	return app.Respond(r, body, run)
}

// FrontDoor puts a Router on each of FrontPorts that sites already use. It
// routes to every application in sites that is a Mounter, on any port, and
// sends the rest to fallback, or, when fallback is nil, to the port's own
// application unless that is a Mounter (then unmatched paths get a 404).
func FrontDoor(sites []Site, fallback App) []Site {
	apps := make([]App, 0, len(sites))
	for _, s := range sites {
		apps = append(apps, s.App)
	}
	out := slices.Clone(sites)
	for i := range out {
		if !slices.Contains(FrontPorts, out[i].Port) {
			continue
		}
		fb := fallback
		if fb == nil {
			if _, mounted := out[i].App.(Mounter); !mounted {
				fb = out[i].App
			}
		}
		out[i].App = NewRouter(fb, apps...)
	}
	return out
}
