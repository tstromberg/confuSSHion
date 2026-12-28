// Package webtrap serves the web applications a persona runs, port by port,
// recording what visitors try and running their commands in confuSSHion's
// per-IP VFS and shell via holodeck.Holodeck.
package webtrap

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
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
	"github.com/tstromberg/confuSSHion/pkg/openwebui"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

const (
	maxHeaderCount      = 64
	maxHeaderValueBytes = 2048
	maxLogHeadersBytes  = 1024
	maxLogBodyBytes     = 512
	maxAuditHeaders     = 16 << 10
	// maxBodyPreview bounds the request body kept in a session: enough for
	// whole exploit payloads, which run to several kilobytes, within the
	// master's 64 KiB per event.
	maxBodyPreview     = 32 << 10
	sniffTimeout       = 10 * time.Second
	httpCommandTimeout = 30 * time.Second
	tlsHandshakeRecord = 0x16 // first byte of a TLS ClientHello
)

// Runner records sessions and runs commands in Holodeck, and names the
// persona being served. *holodeck.Holodeck implements it.
type Runner interface {
	Exec(ctx context.Context, req *holodeck.ExecRequest) holodeck.ExecResult
	Persona() env.Persona
}

// Server answers on one TCP port as whatever web application the active
// persona runs there. Personas rotate, so the application is looked up for
// every connection and request.
type Server struct {
	Runner Runner
	// OnPackage, if set, receives the package URL of each artifact a
	// request fetched, such as a pulled container image.
	OnPackage      func(purl string)
	deviceReceipts deviceReceipts
	shells         shells // web shells clients uploaded, run when requested
	visits         visits // requests that ran nothing, recorded by Serve
	surfaceOnce    sync.Once
	surface        *exploitSurface
	Port           int
	// DeviceFixtures is retained for configuration compatibility. Embedded
	// exploit routes are now part of the universal HTTP surface.
	DeviceFixtures bool
}

func (s *Server) exploitSurface() *exploitSurface {
	s.surfaceOnce.Do(func() {
		s.surface = newExploitSurface(s.Runner.Persona().Info().Hostname)
	})
	return s.surface
}

// site returns the active persona's application on s.Port.
func (s *Server) site() (webapp.Site, bool) {
	host, ok := s.Runner.Persona().(webapp.Host)
	if !ok {
		return webapp.Site{}, false
	}
	return webapp.SiteAt(host, s.Port)
}

// commandDisposition says what became of the command a request carried.
func commandDisposition(method, cmd, submitted string, observed bool) string {
	switch {
	case submitted != "" && strings.TrimSpace(cmd) != "":
		return "simulated-with-inert-evidence"
	case submitted != "" && observed:
		return "observed-not-run"
	case submitted != "" || method == "docker-exec-create":
		return "submitted"
	case strings.TrimSpace(cmd) != "":
		return "simulated"
	default:
		return "not-run"
	}
}

// requestDisposition classifies a handled request for its request record.
func requestDisposition(sessionSID string, status int, readErr error) string {
	switch {
	case sessionSID != "":
		return "session-created"
	case status == http.StatusNotFound:
		return "not-found"
	case status == http.StatusMethodNotAllowed:
		return "method-not-allowed"
	case status >= http.StatusInternalServerError:
		return "server-error"
	case readErr != nil:
		return "request-body-error"
	default:
		return "responded"
	}
}

// bodyErrorResponse is the reply to a request whose body could not be read.
func bodyErrorResponse(readErr error) webapp.Response {
	status := http.StatusBadRequest
	if _, ok := errors.AsType[*http.MaxBytesError](readErr); ok {
		status = http.StatusRequestEntityTooLarge
	}
	return webapp.Response{
		Status: status,
		Header: http.Header{
			"Content-Type": {"text/plain; charset=utf-8"},
			"Date":         {time.Now().UTC().Format(http.TimeFormat)},
			"Connection":   {"close"},
		},
		Body: []byte(http.StatusText(status) + "\n"),
	}
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	site, ok := s.site()
	if !ok {
		panic(http.ErrAbortHandler) // the persona rotated away: drop the connection as a closed port would
	}
	if tc, ok := r.Context().Value(tlsConnKey{}).(*tls.Conn); ok && r.TLS == nil {
		state := tc.ConnectionState()
		r.TLS = &state
	}
	if host, ok := s.Runner.(interface{ WaitForCPU(context.Context, string) }); ok {
		host.WaitForCPU(r.Context(), r.RemoteAddr)
	}
	body, readErr := readRequest(w, r)
	authBody, protectedRoute := openwebui.AuditRoute(r.URL.Path)
	auditBody := body
	if authBody {
		auditBody = nil
	}
	var artifacts []holodeck.HTTPArtifact
	var captureNote string
	if !authBody {
		artifacts, captureNote = uploadArtifacts(r, body, readErr != nil)
	}
	rawUpload := len(artifacts) > 0
	if readErr != nil {
		klog.Infof("webtrap: body from %s cut at %d bytes: %v", r.RemoteAddr, len(body), readErr)
	}
	ctx := r.Context()
	scheme := "http"
	if site.TLS || r.TLS != nil {
		scheme = "https"
	}
	tripped := false
	var finish []func(string, int64)
	var transcript string
	var responseBytes int64
	var requestID string
	var sessionSID string
	defer func() {
		for _, publish := range finish {
			publish(transcript, responseBytes)
		}
	}()
	recordExecution := func(method, user, cmd, submitted string, observed bool, container *env.ContainerConfig) webapp.Result {
		klog.Infof("webtrap %s %s from=%s port=%d path=%s user=%q cmd=%q", scheme, method, r.RemoteAddr, s.Port, r.URL.Path, user, cmd)
		if strings.TrimSpace(cmd) == "" && !recordWithoutCmd(method) {
			return webapp.Result{}
		}
		if requestID == "" {
			requestID = rand.Text()
		}
		preview := auditBody
		if rawUpload {
			preview = nil // the binary bytes are attached as samples
		}
		req := buildExecRequest(r, preview, user, scheme+"/"+method, r.Method+" "+r.URL.RequestURI(), cmd)
		if authBody {
			req.HTTPExchange = strings.TrimSuffix(req.HTTPExchange, "\n")
		}
		req.Account = s.exploitSurface().account(user)
		req.Container = container
		req.RXBytes = int64(len(body))
		req.HTTPExchange += fmt.Sprintf("\n[request_id=%s captured_body_bytes=%d preview_truncated=%t body_complete=%t]",
			requestID, len(body), !authBody && (len(preview) < len(body) || len(preview) > maxBodyPreview), readErr == nil)
		if authBody && len(body) != 0 {
			req.HTTPExchange += "\n[request_body_redacted=true]"
		}
		req.HTTPExchange += "\n[command_disposition=" + commandDisposition(method, cmd, submitted, observed) + "]"
		if readErr != nil {
			req.HTTPExchange += fmt.Sprintf("\n[body_read_error=%q]", readErr.Error())
		}
		if captureNote != "" {
			req.HTTPExchange += fmt.Sprintf("\n[upload_capture_note=%q]", captureNote)
		}
		if !tripped {
			req.HTTPArtifacts = artifacts
		}
		req.SubmittedCommand = submitted
		if method == "unrouted-injection" {
			req.Dir = injectedDir
		}
		execCtx := ctx
		if strings.TrimSpace(cmd) != "" {
			// Fire-and-forget HTTP exploit scanners frequently close the TCP
			// connection immediately after sending a command (cancelling
			// r.Context()). Detach command execution with a bounded timeout so
			// outbound wget/curl fetches, shell simulation, and sample uploads
			// still complete.
			var cancel context.CancelFunc
			execCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), httpCommandTimeout)
			defer cancel()
		}
		tripped = true
		req.RegisterHTTPFinish = func(f func(string, int64)) { finish = append(finish, f) }
		res := s.Runner.Exec(execCtx, &req)
		if sessionSID == "" {
			sessionSID = res.SID
		}
		return webapp.Result{Stdout: res.Stdout, Stderr: res.Stderr, ExitCode: res.ExitCode, SID: res.SID}
	}
	record := func(method, user, cmd, submitted string, observed bool) webapp.Result {
		return recordExecution(method, user, cmd, submitted, observed, nil)
	}
	runResult := func(method, user, cmd string) webapp.Result {
		return record(method, user, cmd, "", false)
	}
	run := func(method, user, cmd string) (string, string) {
		res := runResult(method, user, cmd)
		return res.Stdout, res.Stderr
	}
	var resp webapp.Response
	r = webapp.WithResultRunner(r, runResult)
	r = webapp.WithContainerRunner(r, func(method, user, cmd string, container *env.ContainerConfig) webapp.Result {
		return recordExecution(method, user, cmd, "", false, container)
	})
	r = webapp.WithObservedRunner(r, func(method, user, cmd, evidence string) webapp.Result {
		return record(method, user, cmd, evidence, true)
	})
	r = webapp.WithSubmissionRecorder(r, func(method, user, submitted string) {
		record(method, user, "", submitted, false)
	})
	r = s.attachArtifactAndJSHooks(ctx, r, &artifacts, &tripped, &sessionSID)
	r = s.attachVFSHooks(ctx, r)
	// HNAP's distinctive SOAP action is exposed on every HTTP front door.
	hnap, handled := hnapInjection(r, body, readErr, run)
	switch {
	case handled:
		resp = hnap
	case readErr != nil:
		resp = bodyErrorResponse(readErr)
	default:
		if overlay, ok := s.exploitSurface().Respond(r, body, run, site.App, s.Runner.Persona()); ok {
			resp = overlay
		} else if fixture, ok := s.deviceFixture(r, body, run); ok {
			resp = fixture
		} else {
			resp = site.App.Respond(r, body, run)
		}
	}
	wroteResp := false
	if !tripped && readErr == nil {
		// The application's answer stands regardless of any unrouted injection,
		// so send it immediately rather than blocking the client on outbound
		// payload fetches.
		if resp.Raw == nil {
			responseBytes = webapp.Write(w, r, resp)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			wroteResp = true
		}
		s.injections(r, auditBody, record) // the application's answer stands
	}
	if !tripped && (len(artifacts) > 0 || readErr != nil || captureNote != "") {
		runResult("request-evidence", "", "")
	}
	audit := summarizeResponse(r, resp)
	if authBody {
		audit.preview = openwebui.AuditAuthResponse(audit.preview)
	}
	if protectedRoute {
		audit.headers = openwebui.AuditHeaderBlock(audit.headers)
	}
	if recorder, ok := s.Runner.(webapp.RequestRecorder); ok {
		protocol := scheme
		if namer, ok := site.App.(webapp.ProtocolNamer); ok && namer.RequestProtocol() != "" {
			protocol = namer.RequestProtocol()
		}
		headers := make(http.Header)
		for _, hdr := range collectHTTPHeaders(r) {
			headers.Add(hdr.Name, hdr.Value)
		}
		recorder.RecordRequest(context.WithoutCancel(ctx), &webapp.RequestRecord{
			TS: time.Now().UTC(), Protocol: protocol, RemoteAddr: r.RemoteAddr,
			LocalAddr: localAddrFromRequest(r), Port: s.Port, Method: r.Method,
			Target: r.URL.RequestURI(), Host: r.Host, UserAgent: r.UserAgent(),
			Headers: headers, Body: append([]byte{}, auditBody...), BodyBytes: int64(len(body)),
			BodyComplete: readErr == nil, Status: audit.status, ResponseBytes: int64(audit.bodyBytes),
			ResponseHeaders: audit.headers, ResponsePreview: audit.preview,
			Disposition: requestDisposition(sessionSID, audit.status, readErr), SessionSID: sessionSID,
		})
	}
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
				formatBodyPreview(auditBody, maxLogBodyBytes), formatHTTPHeadersSummary(collectHTTPHeaders(r)))
		} else {
			klog.Infof("webtrap %s %s %s from=%s local=%s port=%d status=%d headers=%q",
				scheme, r.Method, r.URL.RequestURI(), r.RemoteAddr, localAddrFromRequest(r), s.Port, audit.status,
				formatHTTPHeadersSummary(collectHTTPHeaders(r)))
		}
	} else {
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || len(body) > 0 {
			klog.Infof("webtrap %s %s %s from=%s local=%s port=%d status=%d body=%q headers=%q",
				scheme, r.Method, r.URL.RequestURI(), r.RemoteAddr, localAddrFromRequest(r), s.Port, audit.status,
				formatBodyPreview(auditBody, maxLogBodyBytes), formatHTTPHeadersSummary(collectHTTPHeaders(r)))
		} else {
			klog.V(2).Infof("webtrap %s %s %s from=%s local=%s port=%d status=%d headers=%q",
				scheme, r.Method, r.URL.RequestURI(), r.RemoteAddr, localAddrFromRequest(r), s.Port, audit.status,
				formatHTTPHeadersSummary(collectHTTPHeaders(r)))
		}
		s.visits.note(r, scheme, audit, auditBody)
	}
	klog.V(2).Infof("webtrap %s response from=%s port=%d request=%q response=%q",
		scheme, r.RemoteAddr, s.Port, r.Method+" "+r.URL.RequestURI(), audit.transcript())
	if !wroteResp {
		responseBytes = webapp.Write(w, r, resp)
	}
}

type sessionArtifactRecorder interface {
	RecordSessionArtifact(ctx context.Context, sid string, file holodeck.HTTPArtifact)
}

// attachArtifactAndJSHooks wires deduplicated decoded-artifact capture (both
// before and after Exec) and the runner's optional LLM Node.js simulator onto r.
func (s *Server) attachArtifactAndJSHooks(
	ctx context.Context, r *http.Request, artifacts *[]holodeck.HTTPArtifact, tripped *bool, sessionSID *string,
) *http.Request {
	seen := make(map[[32]byte]int, len(*artifacts))
	for i, existing := range *artifacts {
		seen[sha256.Sum256(existing.Data)] = i
	}
	r = webapp.WithArtifactRecorder(r, func(art webapp.Artifact) {
		if len(art.Data) == 0 {
			return
		}
		sum := sha256.Sum256(art.Data)
		if idx, exists := seen[sum]; exists {
			if !*tripped && idx >= 0 && idx < len(*artifacts) && art.Name != "" {
				(*artifacts)[idx].Name = uploadName(art.Name)
			}
			return
		}
		file := holodeck.HTTPArtifact{
			Name: uploadName(art.Name),
			Data: art.Data,
		}
		if !*tripped {
			seen[sum] = len(*artifacts)
			*artifacts = append(*artifacts, file)
			return
		}
		seen[sum] = -1
		if rec, ok := s.Runner.(sessionArtifactRecorder); ok && *sessionSID != "" {
			rec.RecordSessionArtifact(ctx, *sessionSID, file)
		}
	})
	sim, ok := s.Runner.(webapp.JSSimulator)
	if !ok {
		return r
	}
	return webapp.WithJSSimulator(r, func(simCtx context.Context, req *webapp.JSEvalRequest) webapp.JSEvalResult {
		if req.SessionSID == "" {
			req.SessionSID = *sessionSID
		}
		if req.RemoteAddr == "" {
			req.RemoteAddr = r.RemoteAddr
		}
		return sim.SimulateJS(simCtx, req)
	})
}

// attachVFSHooks wires simulated per-IP VFS read and write access onto r so
// every web application sees the active persona's base tree and visitor overlay.
func (s *Server) attachVFSHooks(ctx context.Context, r *http.Request) *http.Request {
	if lim, ok := s.Runner.(webapp.LimitedFileReader); ok {
		r = webapp.WithFileReader(r, func(user, p string) ([]byte, error) {
			return lim.ReadOverlayFileLimit(ctx, r.RemoteAddr, user, p, webapp.MaxReadBytes)
		})
	} else if reader, ok := s.Runner.(webapp.FileReader); ok {
		r = webapp.WithFileReader(r, func(user, p string) ([]byte, error) {
			return reader.ReadOverlayFile(ctx, r.RemoteAddr, user, p)
		})
	}
	if writer, ok := s.Runner.(webapp.InternalFileWriter); ok {
		r = webapp.WithFileWriter(r, func(user, p string, data []byte, mode fs.FileMode) error {
			return writer.WriteOverlayFileInternal(ctx, r.RemoteAddr, user, p, data, mode)
		})
	} else if writer, ok := s.Runner.(webapp.FileWriter); ok {
		r = webapp.WithFileWriter(r, func(user, p string, data []byte, mode fs.FileMode) error {
			return writer.WriteOverlayFile(ctx, r.RemoteAddr, user, p, data, mode)
		})
	}
	return r
}

// recordWithoutCmd reports whether method represents an active intrusion step
// that should be recorded as a session even when no shell command runs (for
// example, creating a Docker container or pulling a malicious image).
func recordWithoutCmd(method string) bool {
	switch method {
	case "docker-create", "docker-pull", "docker-start", "docker-stop", "docker-kill", "docker-remove",
		"docker-recon", "docker-exec-create", "docker-archive", "request-evidence", "metabase-probe",
		"kestra-flow", "kestra-execution", "nextjs-action", "nextjs-backdoor",
		"movabletype-xmlrpc", "movabletype-wizard", "phpunit-eval-stdin", "php-cgi-inject",
		"dokploy-trpc", "boa-probe", "boa-config-export", "metabase-validate", "metabase-reset-password",
		"camera-ptz-upload", "gpon-diagnostics", "metabase-geojson", "nextjs-metadata-probe",
		"openwrt-webapi", "openwrt-luci-locale", "hikvision-weblanguage",
		"coderunner-exec", "mcp-tool-call", "mcp-probe", "llm-api-probe",
		"langflow-validate", "langflow-auto-login", "openwebui-signup", "openwebui-signin", "openwebui-function",
		"vite-glob", "luci-login", "boa-login", "webshell-upload", "jndi-probe",
		"iis-nemesiis", "iis-probe", "iis-webshell", "netlink-gpon-rce", "screenconnect-probe",
		"screenconnect-setup", "screenconnect-login", "screenconnect-admin", "secret-file-probe",
		"laravel-token-bypass",
		"sap-netweaver-probe", "sap-netweaver-upload", "sap-netweaver-webshell":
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
		ConnContext:       withTLSConn,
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
	conn = wrapRequestLine(conn)
	select {
	case q.ch <- conn:
	case <-q.done:
		_ = conn.Close() //nolint:errcheck // shutting down
	}
}

// tlsConnKey holds a request's *tls.Conn in its context.
type tlsConnKey struct{}

// withTLSConn keeps the *tls.Conn that requestLineConn wraps, since
// net/http fills in Request.TLS only when the connection itself is one.
func withTLSConn(ctx context.Context, c net.Conn) context.Context {
	if rc, ok := c.(*requestLineConn); ok {
		if tc, ok := rc.Conn.(*tls.Conn); ok {
			return context.WithValue(ctx, tlsConnKey{}, tc)
		}
	}
	return ctx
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
	_, protected := openwebui.AuditRoute(r.URL.Path)
	appendHdr := func(name, val string) {
		if len(out) >= maxHeaderCount {
			return
		}
		if protected {
			val = openwebui.AuditHeader(name, val)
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

// formatHTTPExchange builds a bounded request transcript for the master.
// Individual captured headers are also stored separately.
func formatHTTPExchange(r *http.Request, hdrs []holodeck.HTTPHeader, body []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s\n", r.Method, r.URL.RequestURI(), r.Proto)
	start := b.Len()
	for _, h := range hdrs {
		if b.Len()-start+len(h.Name)+len(h.Value)+3 > maxAuditHeaders {
			b.WriteString("[header preview truncated]\n")
			break
		}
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
