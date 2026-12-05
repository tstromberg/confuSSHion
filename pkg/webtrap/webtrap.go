// Package webtrap provides a minimal, extensible HTTP honeypot listener that
// executes simulated web-triggered commands inside confuSSHion's per-IP VFS
// and shell via holodeck.Holodeck.
package webtrap

import (
	"context"
	"fmt"
	"html"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"k8s.io/klog/v2"
)

const (
	maxRequestBodyBytes = 64 << 10
	maxHeaderCount      = 64
	maxHeaderValueBytes = 2048
	maxLogHeadersBytes  = 1024
)

// Runner executes simulated commands and records HTTP sessions in Holodeck.
// *holodeck.Holodeck implements Runner directly.
type Runner interface {
	Exec(ctx context.Context, req holodeck.ExecRequest) holodeck.ExecResult
}

// Response is returned by a Handler when it claims an HTTP request.
type Response struct {
	Headers     map[string]string
	ContentType string
	Body        string
	Status      int
}

// Handler matches and handles one class of HTTP decoy or vulnerability probe.
// Return handled=false to pass the request to the next handler.
type Handler func(ctx context.Context, r *http.Request, body []byte, run Runner) (resp Response, handled bool)

// Server dispatches incoming HTTP requests through an ordered list of handlers.
type Server struct {
	ServerHeader string
	Runner       Runner
	Handlers     []Handler
}

// NewMulti constructs an HTTP honeypot server combining all disjoint web decoy
// handlers (Kestra workflow API, Next.js Server Actions, Movable Type setup
// wizard, and Netlink GPON Boa) behind a single listener.
func NewMulti(run Runner) *Server {
	kestra := newKestraDecoy()
	return &Server{
		ServerHeader: boaServerHeader,
		Runner:       run,
		Handlers: []Handler{
			kestra.handle,
			handleNextJSRSC,
			handleMovableTypeWizard,
			handleMetabase,
			handleBoaFormPing,
			handleBoaFormLogin,
			handleBoaAdminPages,
			handleBoaNotFound,
		},
	}
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body []byte
	if r.Body != nil {
		limited := http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
		defer limited.Close() //nolint:errcheck // best-effort close
		var err error
		if body, err = io.ReadAll(limited); err != nil {
			klog.Infof("webtrap: body from %s cut at %d bytes: %v", r.RemoteAddr, len(body), err)
		}
	}

	for _, h := range s.Handlers {
		resp, ok := h(r.Context(), r, body, s.Runner)
		if !ok {
			continue
		}
		if s.ServerHeader != "" {
			w.Header().Set("Server", s.ServerHeader)
		}
		for k, v := range resp.Headers {
			if v == "" {
				w.Header().Del(k) // e.g. a decoy whose real server sends no Server header
				continue
			}
			w.Header().Set(k, v)
		}
		if resp.ContentType != "" {
			w.Header().Set("Content-Type", resp.ContentType)
		} else {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		status := resp.Status
		if status == 0 {
			status = http.StatusOK
		}
		klog.Infof("webtrap %s %s from=%s local=%s status=%d headers=%q",
			r.Method, r.URL.RequestURI(), r.RemoteAddr, localAddrFromRequest(r), status, formatHTTPHeadersSummary(collectHTTPHeaders(r)))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, resp.Body) //nolint:errcheck // best-effort HTTP response
		return
	}

	klog.Infof("webtrap %s %s from=%s local=%s status=%d headers=%q",
		r.Method, r.URL.RequestURI(), r.RemoteAddr, localAddrFromRequest(r), http.StatusNotFound, formatHTTPHeadersSummary(collectHTTPHeaders(r)))
	if s.ServerHeader != "" {
		w.Header().Set("Server", s.ServerHeader)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	const notFound = "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD>\n<BODY><H1>404 Not Found</H1>\n" +
		"The requested URL %s was not found on this server.\n</BODY></HTML>\n"
	_, _ = fmt.Fprintf(w, notFound, html.EscapeString(r.URL.Path)) //nolint:errcheck // best-effort HTTP response
}

// collectHTTPHeaders extracts all client-supplied HTTP request headers in
// deterministic order (Host first, then sorted header names with all values
// preserved, plus Transfer-Encoding when omitted from r.Header).
func collectHTTPHeaders(r *http.Request) []holodeck.HTTPHeader {
	out := make([]holodeck.HTTPHeader, 0, len(r.Header)+2)
	appendHdr := func(name, val string) {
		if len(out) >= maxHeaderCount {
			return
		}
		if len(val) > maxHeaderValueBytes {
			val = val[:maxHeaderValueBytes] + "...(truncated)"
		}
		out = append(out, holodeck.HTTPHeader{Name: name, Value: val})
	}
	if r.Host != "" {
		appendHdr("Host", r.Host)
	}
	for _, k := range slices.Sorted(maps.Keys(r.Header)) {
		for _, v := range r.Header[k] {
			appendHdr(k, v)
		}
	}
	if len(r.TransferEncoding) > 0 && r.Header.Get("Transfer-Encoding") == "" {
		appendHdr("Transfer-Encoding", strings.Join(r.TransferEncoding, ", "))
	}
	return out
}

func formatHTTPHeadersSummary(hdrs []holodeck.HTTPHeader) string {
	var b strings.Builder
	for i, h := range hdrs {
		if i > 0 {
			b.WriteString("; ")
		}
		entry := h.Name + ": " + h.Value
		if b.Len()+len(entry) > maxLogHeadersBytes {
			b.WriteString("...(truncated)")
			break
		}
		b.WriteString(entry)
	}
	return b.String()
}

func buildExecRequest(r *http.Request, body []byte, user, authMethod, loginCmd, cmd string) holodeck.ExecRequest {
	hdrs := collectHTTPHeaders(r)
	return holodeck.ExecRequest{
		RemoteAddr:    r.RemoteAddr,
		LocalAddr:     localAddrFromRequest(r),
		User:          user,
		AuthMethod:    authMethod,
		ClientVersion: r.UserAgent(),
		LoginCommand:  loginCmd,
		HTTPExchange:  formatHTTPExchange(r, hdrs, body),
		HTTPHeaders:   hdrs,
		Cmd:           cmd,
		RXBytes:       int64(len(body)),
	}
}

// formatHTTPExchange builds a request summary including all client headers and
// a bounded body preview, stored in session events.
func formatHTTPExchange(r *http.Request, hdrs []holodeck.HTTPHeader, body []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s\n", r.Method, r.URL.RequestURI(), r.Proto)
	for _, h := range hdrs {
		fmt.Fprintf(&b, "%s: %s\n", h.Name, h.Value)
	}
	if len(body) > 0 {
		preview := string(body)
		if len(preview) > 2048 {
			preview = preview[:2048] + "...(truncated)"
		}
		b.WriteByte('\n')
		b.WriteString(preview)
		if !strings.HasSuffix(preview, "\n") {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func localAddrFromRequest(r *http.Request) string {
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(fmt.Stringer); ok && addr != nil {
		return addr.String()
	}
	return r.Host
}
