package webtrap

import (
	"context"
	"net/http"
	"path"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"k8s.io/klog/v2"
)

// metabaseHost is implemented by personas that run Metabase on ports 80 and
// 443.
type metabaseHost interface {
	Metabase() *metabase.App
}

// activeMetabase returns the Metabase instance of the persona run is
// serving, or nil if it runs none.
func activeMetabase(run Runner) *metabase.App {
	p, ok := run.(interface{ Persona() env.Persona })
	if !ok {
		return nil
	}
	if host, ok := p.Persona().(metabaseHost); ok {
		return host.Metabase()
	}
	return nil
}

// handleMetabase answers as the active persona's Metabase v0.46.6 server
// (CVE-2023-38646), which serves its single-page app for any path it does
// not route, so it claims every request it sees. It declines when the
// persona runs no Metabase; decoys listed before it keep their paths.
func handleMetabase(ctx context.Context, r *http.Request, body []byte, run Runner) (Response, bool) {
	app := activeMetabase(run)
	if app == nil {
		return Response{}, false
	}
	resp := app.Handle(r, body)
	if at := resp.Attempt; at != nil || path.Clean(r.URL.Path) == "/api/session/properties" {
		kind, user, cmd := "probe", app.User, ""
		if at != nil {
			kind, cmd = at.Kind, at.Command
			if at.User != "" && cmd == "" {
				user = at.User
			}
		}
		klog.Infof("metabase %s from=%s path=%s user=%q cmd=%q", kind, r.RemoteAddr, r.URL.Path, user, cmd)
		run.Exec(ctx, holodeck.ExecRequest{
			RemoteAddr:    r.RemoteAddr,
			LocalAddr:     localAddrFromRequest(r),
			User:          user,
			AuthMethod:    "http/metabase-" + kind,
			ClientVersion: r.UserAgent(),
			LoginCommand:  r.Method + " " + r.URL.RequestURI(),
			HTTPExchange:  formatHTTPExchange(r, body),
			Cmd:           cmd,
			RXBytes:       int64(len(body)),
		})
	}
	headers := make(map[string]string, len(resp.Header)+1)
	for k := range resp.Header {
		headers[k] = resp.Header.Get(k)
	}
	headers["Server"] = "" // Metabase's Jetty sends none
	return Response{
		Status:      resp.Status,
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     headers,
		Body:        string(resp.Body),
	}, true
}
