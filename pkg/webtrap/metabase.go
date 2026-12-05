package webtrap

import (
	"context"
	"net/http"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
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
	var runner webapp.Runner
	if run != nil {
		runner = func(method, user, cmd string) (string, string) {
			klog.Infof("metabase %s from=%s path=%s user=%q cmd=%q", method, r.RemoteAddr, r.URL.Path, user, cmd)
			res := run.Exec(ctx, buildExecRequest(r, body, user, "http/"+method, r.Method+" "+r.URL.RequestURI(), cmd))
			return res.Stdout, res.Stderr
		}
	}
	resp := app.Respond(r, body, runner)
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
