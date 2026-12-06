// Package webtrap serves the web applications a persona runs, port by port,
// recording what visitors try and running their commands in confuSSHion's
// per-IP VFS and shell via holodeck.Holodeck.
package webtrap

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

const (
	maxHeaderCount      = 64
	maxHeaderValueBytes = 2048
	maxLogHeadersBytes  = 1024
	maxLogBodyBytes     = 512
	// maxBodyPreview bounds the request body kept in a session: enough for
	// whole exploit payloads, which run to several kilobytes, within the
	// master's 64 KiB per event.
	maxBodyPreview     = 32 << 10
	sniffTimeout       = 10 * time.Second
	tlsHandshakeRecord = 0x16 // first byte of a TLS ClientHello
)

// Runner records sessions and runs commands in Holodeck, and names the
// persona being served. *holodeck.Holodeck implements it.
type Runner interface {
	Exec(ctx context.Context, req holodeck.ExecRequest) holodeck.ExecResult
	Persona() env.Persona
}

// Server answers on one TCP port as whatever web application the active
// persona runs there. Personas rotate, so the application is looked up for
// every connection and request.
type Server struct {
	Runner Runner
	// OnPackage, if set, receives the package URL of each artifact a
	// request fetched, such as a pulled container image.
	OnPackage func(purl string)
	visits    visits // requests that ran nothing, recorded by Serve
	Port      int
}

// site returns the active persona's application on s.Port.
func (s *Server) site() (webapp.Site, bool) {
	host, ok := s.Runner.Persona().(webapp.Host)
	if !ok {
		return webapp.Site{}, false
	}
	return webapp.SiteAt(host, s.Port)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	site, ok := s.site()
	if !ok {
		panic(http.ErrAbortHandler) // the persona rotated away: drop the connection as a closed port would
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, webapp.MaxBody))
	if err != nil {
		klog.Infof("webtrap: body from %s cut at %d bytes: %v", r.RemoteAddr, len(body), err)
	}
	ctx := r.Context()
	scheme := "http"
	if site.TLS || r.TLS != nil {
		scheme = "https"
	}
	tripped := false
	var finish []func(string)
	var transcript string
	defer func() {
		for _, publish := range finish {
			publish(transcript)
		}
	}()
	run := func(method, user, cmd string) (string, string) {
		klog.Infof("webtrap %s %s from=%s port=%d path=%s user=%q cmd=%q", scheme, method, r.RemoteAddr, s.Port, r.URL.Path, user, cmd)
		if strings.TrimSpace(cmd) == "" && !recordWithoutCmd(method) {
			return "", ""
		}
		tripped = true
		req := buildExecRequest(r, body, user, scheme+"/"+method, r.Method+" "+r.URL.RequestURI(), cmd)
		req.RegisterHTTPFinish = func(f func(string)) { finish = append(finish, f) }
		res := s.Runner.Exec(ctx, req)
		return res.Stdout, res.Stderr
	}
	resp := site.App.Respond(r, body, run)
	audit := summarizeResponse(r, resp)
	if tripped {
		transcript = audit.transcript()
	}
	for _, p := range resp.Packages {
		klog.Infof("webtrap %s package from=%s port=%d purl=%q", scheme, r.RemoteAddr, s.Port, p)
		if s.OnPackage != nil {
			s.OnPackage(p)
		}
	}
	if tripped {
		if len(body) > 0 {
			klog.Infof("webtrap %s %s %s from=%s local=%s port=%d status=%d body=%q headers=%q",
				scheme, r.Method, r.URL.RequestURI(), r.RemoteAddr, localAddrFromRequest(r), s.Port, audit.status,
				formatBodyPreview(body, maxLogBodyBytes), formatHTTPHeadersSummary(collectHTTPHeaders(r)))
		} else {
			klog.Infof("webtrap %s %s %s from=%s local=%s port=%d status=%d headers=%q",
				scheme, r.Method, r.URL.RequestURI(), r.RemoteAddr, localAddrFromRequest(r), s.Port, audit.status,
				formatHTTPHeadersSummary(collectHTTPHeaders(r)))
		}
	} else {
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || len(body) > 0 {
			klog.Infof("webtrap %s %s %s from=%s local=%s port=%d status=%d body=%q headers=%q",
				scheme, r.Method, r.URL.RequestURI(), r.RemoteAddr, localAddrFromRequest(r), s.Port, audit.status,
				formatBodyPreview(body, maxLogBodyBytes), formatHTTPHeadersSummary(collectHTTPHeaders(r)))
		} else {
			klog.V(2).Infof("webtrap %s %s %s from=%s local=%s port=%d status=%d headers=%q",
				scheme, r.Method, r.URL.RequestURI(), r.RemoteAddr, localAddrFromRequest(r), s.Port, audit.status,
				formatHTTPHeadersSummary(collectHTTPHeaders(r)))
		}
		s.visits.note(r, scheme, audit, body)
	}
	klog.V(2).Infof("webtrap %s response from=%s port=%d request=%q response=%q",
		scheme, r.RemoteAddr, s.Port, r.Method+" "+r.URL.RequestURI(), audit.transcript())
	webapp.Write(w, r, resp)
}

// recordWithoutCmd reports whether method represents an active intrusion step
// that should be recorded as a session even when no shell command runs (for
// example, creating a Docker container or pulling a malicious image).
func recordWithoutCmd(method string) bool {
	switch method {
	case "docker-create", "docker-pull", "docker-start", "docker-stop", "docker-kill", "docker-remove":
		return true
	default:
		return false
	}
}

// Serve accepts connections on ln until ctx ends. Each goes to the active
// persona's application on s.Port, over TLS when the application uses it.
// Connections to a port the persona leaves unused, or that speak plain HTTP
// to a TLS port or TLS to a plain one, are closed, as the real servers'
// differing errors would otherwise give the decoy away.
func (s *Server) Serve(ctx context.Context, ln net.Listener, tlsCfg *tls.Config) error {
	q := &connQueue{addr: ln.Addr(), ch: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0), // TLS handshake noise from scanners
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go s.sweepVisits(ctx)
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = ln.Close()            //nolint:errcheck // stops the accept loop
		_ = srv.Shutdown(shutCtx) //nolint:errcheck // best-effort shutdown
	}()
	go func() {
		defer q.Close() //nolint:errcheck // always nil
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.route(c, q, tlsCfg)
		}
	}()
	if err := srv.Serve(q); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// route sniffs a new connection's first byte and queues it for the HTTP
// server, or closes it.
func (s *Server) route(c net.Conn, q *connQueue, tlsCfg *tls.Config) {
	_ = c.SetReadDeadline(time.Now().Add(sniffTimeout)) //nolint:errcheck // a failed deadline only delays the close
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	site, ok := s.site()
	if err != nil || !ok || (first[0] == tlsHandshakeRecord) != site.TLS || (site.TLS && tlsCfg == nil) {
		klog.V(1).Infof("webtrap: closing %s on port %d (site=%v err=%v)", c.RemoteAddr(), s.Port, ok, err)
		_ = c.Close() //nolint:errcheck // best-effort close
		return
	}
	_ = c.SetReadDeadline(time.Time{}) //nolint:errcheck // the HTTP server sets its own
	var conn net.Conn = &peekedConn{Conn: c, r: br}
	if site.TLS {
		conn = tls.Server(conn, tlsCfg)
	}
	select {
	case q.ch <- conn:
	case <-q.done:
		_ = conn.Close() //nolint:errcheck // shutting down
	}
}

// peekedConn reads first from the buffer that sniffed the connection.
type peekedConn struct {
	net.Conn

	r *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// connQueue is a net.Listener fed by route.
type connQueue struct {
	addr net.Addr
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (q *connQueue) Accept() (net.Conn, error) {
	select {
	case c := <-q.ch:
		return c, nil
	case <-q.done:
		return nil, net.ErrClosed
	}
}

func (q *connQueue) Close() error {
	q.once.Do(func() { close(q.done) })
	return nil
}

func (q *connQueue) Addr() net.Addr { return q.addr }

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

func formatBodyPreview(body []byte, limit int) string {
	if len(body) <= limit {
		return string(body)
	}
	return fmt.Sprintf("%s...(%dB)", string(body[:limit]), len(body))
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
		if len(preview) > maxBodyPreview {
			preview = preview[:maxBodyPreview] + "...(truncated)"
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
