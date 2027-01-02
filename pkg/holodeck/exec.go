package holodeck

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
)

// HTTPHeader is a single client-supplied HTTP request header.
type HTTPHeader struct {
	Name  string
	Value string
}

// HTTPArtifact is request evidence, never materialized in the persona.
type HTTPArtifact struct {
	Name    string
	Data    []byte
	Partial bool
}

const (
	minSuppressedSWRPCBytes = 20 << 10
	maxSuppressedSWRPCBytes = 30 << 10
)

// ExecRequest describes a non-SSH command execution or probe (for example, an
// HTTP RCE or webshell invocation) routed through the active OS persona and
// per-IP VFS overlay.
type ExecRequest struct {
	// RegisterHTTPFinish defers publishing this session until the HTTP
	// handler calls the supplied function with its response transcript and
	// the number of body bytes written. The handler must call it once.
	RegisterHTTPFinish func(func(string, int64))
	StartTime          time.Time
	RemoteAddr         string
	LocalAddr          string
	User               string
	Password           string
	AuthMethod         string
	ClientVersion      string
	LoginCommand       string
	HTTPExchange       string // the request transcript, recorded as an event of kind ExchangeKind
	ExchangeKind       string // defaults to "http"; "sql" for database decoys
	Cmd                string
	Dir                string // where Cmd starts, if it exists there; the user's home otherwise
	Stdin              []byte
	SubmittedCommand   string    // evidence only, never passed to the shell
	Account            *env.User // how the application running Cmd created User, for a persona without it
	Container          *env.ContainerConfig
	HTTPHeaders        []HTTPHeader
	HTTPArtifacts      []HTTPArtifact
	RXBytes            int64
	TXBytes            int64
}

// ExecResult holds the captured output and metadata from Holodeck.Exec.
type ExecResult struct {
	SID      string
	Stdout   string
	Stderr   string
	ExitCode int
}

// PersonaSummary returns the active persona's hostname, OS display name, and
// architecture so non-SSH decoys stay consistent with the SSH personality.
func (h *Holodeck) PersonaSummary() (hostname, osDisplay, arch string) {
	curEnv := h.currentEnv()
	return h.hostnameFor(curEnv), h.osNameFor(curEnv), h.archFor(curEnv)
}

// RecordRequest durably stores one handled HTTP or Docker request without
// opening an intrusion session.
func (h *Holodeck) RecordRequest(ctx context.Context, req *webapp.RequestRecord) {
	if req != nil {
		h.harvestHTTPRequestURLs(ctx, req)
	}
	if h.store == nil {
		return
	}
	curEnv := h.currentEnv()
	if curEnv == nil {
		return
	}
	rec := &store.RequestRecord{
		TS: req.TS, Protocol: req.Protocol, Env: h.envNameFor(curEnv),
		Hostname: h.hostnameFor(curEnv), OS: h.osNameFor(curEnv), Arch: h.archFor(curEnv),
		RemoteAddr: req.RemoteAddr, RemoteIP: hostIP(req.RemoteAddr), LocalAddr: req.LocalAddr,
		Port: req.Port, Method: req.Method, Target: req.Target, Host: req.Host,
		UserAgent: req.UserAgent, Headers: map[string][]string(req.Headers), Body: req.Body,
		BodyBytes: req.BodyBytes, BodyComplete: req.BodyComplete, Status: req.Status,
		ResponseBytes: req.ResponseBytes, ResponseHeaders: req.ResponseHeaders,
		ResponsePreview: req.ResponsePreview,
		Disposition:     req.Disposition, SessionSID: req.SessionSID,
	}
	if err := h.store.AppendRequestRecord(context.WithoutCancel(ctx), rec); err != nil {
		klog.Errorf("request record %s %s from=%s: %v", req.Protocol, req.Target, req.RemoteAddr, err)
		return
	}
	if h.onRequest != nil {
		h.onRequest()
	}
}

// RecordSSHBanner durably records the SSH server banner sent to an incoming
// TCP peer (even if the client disconnects before authentication) so it can be
// shipped to master and shown in the /live telemetry stream.
func (h *Holodeck) RecordSSHBanner(ctx context.Context, remoteAddr, localAddr, banner string) {
	banner = strings.TrimSpace(banner)
	if banner == "" {
		banner = "SSH-2.0-Go"
	}
	h.recordBanner(ctx, "ssh", remoteAddr, localAddr, banner)
}

// RecordTelnetBanner durably records the Telnet server banner (or login prompt)
// sent to an incoming TCP peer so it can be shipped to master and shown in the
// /live telemetry stream consistently with SSH banners.
func (h *Holodeck) RecordTelnetBanner(ctx context.Context, remoteAddr, localAddr, banner string) {
	banner = strings.TrimSpace(banner)
	if banner == "" {
		return
	}
	h.recordBanner(ctx, "telnet", remoteAddr, localAddr, banner)
}

func (h *Holodeck) recordBanner(ctx context.Context, protocol, remoteAddr, localAddr, banner string) {
	if h.store == nil {
		return
	}
	curEnv := h.currentEnv()
	if curEnv == nil {
		return
	}
	port := 0
	if _, portStr, err := net.SplitHostPort(strings.TrimSpace(localAddr)); err == nil {
		if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 && p <= 65535 {
			port = p
		}
	}
	rec := &store.RequestRecord{
		TS:          time.Now().UTC(),
		Protocol:    protocol,
		Env:         h.envNameFor(curEnv),
		Hostname:    h.hostnameFor(curEnv),
		OS:          h.osNameFor(curEnv),
		Arch:        h.archFor(curEnv),
		RemoteAddr:  remoteAddr,
		RemoteIP:    hostIP(remoteAddr),
		LocalAddr:   localAddr,
		Port:        port,
		Method:      "BANNER",
		Target:      banner,
		Disposition: "banner-sent",
	}
	if err := h.store.AppendRequestRecord(context.WithoutCancel(ctx), rec); err != nil {
		klog.Errorf("record %s banner %q from=%s: %v", protocol, banner, remoteAddr, err)
		return
	}
	if h.onRequest != nil {
		h.onRequest()
	}
}

// Exec runs req.Cmd (if non-empty) inside the active persona's per-IP VFS
// overlay and records the session, events, LLM fallbacks, and captured samples
// through the same store and master-ingest pipeline used by SSH sessions.
func (h *Holodeck) Exec(ctx context.Context, req *ExecRequest) ExecResult {
	h.sessionWg.Add(1)
	defer h.sessionWg.Done()

	curEnv, curBase := h.currentEnvAndBase()
	if curEnv == nil {
		return ExecResult{ExitCode: 1}
	}

	remoteIP := hostIP(req.RemoteAddr)
	user := strings.TrimSpace(req.User)
	if user == "" {
		user = "www-data"
	}
	sid := newNonSSHSID(req.AuthMethod)
	startTime := req.StartTime.UTC()
	if startTime.IsZero() {
		startTime = time.Now().UTC()
	}
	sess := &store.Session{
		SID:           sid,
		Env:           h.envNameFor(curEnv),
		Hostname:      h.hostnameFor(curEnv),
		OS:            h.osNameFor(curEnv),
		Arch:          h.archFor(curEnv),
		User:          user,
		AuthUser:      user,
		Password:      req.Password,
		AuthMethod:    req.AuthMethod,
		ClientVersion: req.ClientVersion,
		RemoteAddr:    req.RemoteAddr,
		RemoteIP:      remoteIP,
		LocalAddr:     req.LocalAddr,
		LoginCommand:  req.LoginCommand,
		StartTime:     startTime,
		RXBytes:       req.RXBytes,
		TXBytes:       req.TXBytes,
	}
	if h.store != nil {
		if err := h.store.SaveSession(context.WithoutCancel(ctx), sess); err != nil {
			klog.Errorf("session[%s] save start: %v", sid, err)
		}
	}
	h.recordHTTPHeaders(ctx, sid, remoteIP, req.HTTPHeaders)

	h.mu.Lock()
	if h.activeSessions == nil {
		h.activeSessions = make(map[string]*store.Session)
	}
	h.activeSessions[sid] = sess
	h.mu.Unlock()

	var res ExecResult
	res.SID = sid

	finish := func(transcript string, responseBytes int64) {
		h.mu.Lock()
		delete(h.activeSessions, sid)
		h.mu.Unlock()
		if transcript != "" {
			h.recordEvent(ctx, sess, "http-response", "", transcript, 0)
		}
		sess.EndTime = time.Now().UTC()
		sess.TXBytes = req.TXBytes + responseBytes
		if req.RegisterHTTPFinish == nil {
			sess.TXBytes += int64(len(res.Stdout) + len(res.Stderr))
		}
		h.flushSessionAppends(context.WithoutCancel(ctx), sess.RemoteIP, sess.SID)
		if h.store != nil {
			if err := h.store.SaveSession(context.WithoutCancel(ctx), sess); err != nil {
				klog.Errorf("session[%s] save end: %v", sid, err)
			}
		}
		if h.onSessionEnd != nil {
			h.onSessionEnd(sess)
		}
	}
	defer func() {
		if req.RegisterHTTPFinish != nil {
			h.sessionWg.Add(1)
			req.RegisterHTTPFinish(func(transcript string, responseBytes int64) {
				defer h.sessionWg.Done()
				finish(transcript, responseBytes)
			})
		} else {
			finish("", 0)
		}
	}()

	if req.HTTPExchange != "" {
		kind := req.ExchangeKind
		if kind == "" {
			kind = "http"
		}
		h.recordEvent(ctx, sess, kind, req.LoginCommand, req.HTTPExchange, 0)
	}
	for _, file := range req.HTTPArtifacts {
		_ = h.recordHTTPArtifact(ctx, sess, file) // already logged
	}
	if req.SubmittedCommand != "" {
		h.recordEvent(ctx, sess, "http-submission", "", req.SubmittedCommand, 0)
		// Once Cmd has run, as what it downloads is not harvested as well.
		defer h.harvestInputURLs(ctx, sess, req.SubmittedCommand, req.SubmittedCommand, urlHarvestExecWait)
	}
	if strings.TrimSpace(req.Cmd) == "" {
		return res
	}

	if req.Account != nil && req.Account.Name == user {
		if _, known := curEnv.LookupPersonaUser(user); !known && curBase != nil {
			provisionServiceAccount(&vfs.FS{
				Base: curBase, Over: h.overlayForEnv(ctx, remoteIP, curEnv), User: "root", Group: "root", SkipSampleHooks: true, System: true,
			}, *req.Account)
		}
	}
	cmdRes, transfers, fsys, attemptedTCP := h.runCmd(
		ctx, curEnv, curBase, sess, remoteIP, user, req.AuthMethod, req.Cmd, req.Dir, req.Stdin, req.Container,
	)
	res.Stdout, res.Stderr, res.ExitCode = cmdRes.Stdout, cmdRes.Stderr, cmdRes.ExitCode
	h.recordEvent(ctx, sess, "cmd", req.Cmd, res.Stdout+res.Stderr, res.ExitCode)
	h.flushTransfers(ctx, sess, transfers)
	// A persona may authentically lack nc (or use its own command runner). Still
	// connect to literal outbound nc targets not already tried by netcatHook.
	h.harvestInputTCP(ctx, sess, fsys, req.Cmd, urlHarvestExecWait, attemptedTCP)
	h.harvestInputURLs(ctx, sess, req.Cmd, req.Cmd, urlHarvestExecWait)
	return res
}

func (h *Holodeck) runCmd(
	ctx context.Context,
	curEnv env.Persona,
	curBase *vfs.Base,
	sess *store.Session,
	remoteIP, user, authMethod, cmd, dir string,
	stdin []byte,
	container *env.ContainerConfig,
) (ExecResult, transferBatch, *vfs.FS, map[string]bool) {
	var res ExecResult
	res.SID = sess.SID
	if !clock.Known(ctx) {
		var cancel context.CancelFunc
		ctx, cancel = clock.Attached(ctx)
		defer cancel()
	}

	overlay := h.overlayForEnv(ctx, remoteIP, curEnv)
	usr, known := curEnv.LookupPersonaUser(user)
	if usr.Name == "" {
		usr.Name = user
	}
	if usr.Group == "" {
		usr.Group = user
	}
	home := ensureSessionHome(curBase, overlay, usr, known)
	if home == "/tmp" {
		if _, err := (&vfs.FS{Base: curBase, Over: overlay, User: "root", Group: "root"}).Stat("/var/www/html"); err == nil {
			home = "/var/www/html"
		}
	}

	fsys := &vfs.FS{
		Base:  curBase,
		Over:  overlay,
		User:  usr.Name,
		Group: usr.Group,
	}
	fsys.Workload().WaitForCPU(ctx, 210*time.Millisecond)
	var view *env.ContainerView
	if provider, ok := curEnv.(env.ContainerProvider); ok && container != nil {
		view = provider.ContainerView(fsys, container)
	}
	if view != nil {
		fsys = view.FS
		home = view.Env["HOME"]
		dir = container.WorkDir
		if dir == "" {
			dir = "/"
		}
	}
	fsys.SetMeta(env.MetaPeer, sess.RemoteAddr)
	transfers := newTransferCollector(fsys)
	entryApp := webapp.EntryApp(authMethod)
	if entryApp != "" {
		fsys.SetMeta(env.MetaEntryApp, entryApp)
	}
	if !isShellSession(authMethod) {
		if svc, _, ok := strings.Cut(authMethod, "/"); ok && svc != "" {
			fsys.SetMeta(env.MetaService, svc)
		}
	}
	h.bindSessionSampleHooks(ctx, fsys, sess)
	h.setActiveCmd(sess.SID, cmd)
	defer h.clearActiveCmd(sess.SID)
	h.notifyCommand(sess, cmd)

	outBuf := &cappedBuffer{max: maxExecCapture}
	errBuf := &cappedBuffer{max: maxExecCapture}

	if runner, ok := curEnv.(env.ShellRunner); ok {
		var llmCalls atomic.Int32
		res.ExitCode = runner.RunExec(ctx, env.ExecRequest{
			FS:       fsys,
			Home:     home,
			Cmd:      cmd,
			Stdin:    bytes.NewReader(stdin),
			Stdout:   outBuf,
			Stderr:   errBuf,
			Fallback: h.runnerFallback(sess, curEnv, fsys, home, &llmCalls),
		})
		sess.LLMCalls += int(llmCalls.Load())
	} else {
		var llmCalls atomic.Int32
		var unsupportedCount atomic.Int32
		initEnv := curEnv.InitialEnv(usr.Name)
		shellPath := initEnv["SHELL"]
		cmds := curEnv.Commands()
		var pid int
		if view != nil {
			initEnv, cmds, pid = view.Env, view.Commands, view.PID
			shellPath = cmp.Or(view.Shell, initEnv["SHELL"])
		} else if host, ok := curEnv.(webapp.Host); ok && entryApp != "" && container == nil {
			if inherited, workDir := webapp.ServiceCommandEnvironment(host, curBase, entryApp, usr); inherited != nil {
				initEnv = inherited
				if initEnv["HOME"] != "" {
					home = initEnv["HOME"]
				}
				if dir == "" {
					dir = workDir
				}
			}
		}
		if pid == 0 {
			pid = nextSessionPID(curEnv, fsys, sess.SID)
		}
		if dir == "" {
			dir = home
		} else if n, err := fsys.Stat(dir); err != nil || !n.Mode.IsDir() {
			dir = home // as a CGI's directory missing on this persona
		}
		if home != "" {
			initEnv["HOME"] = home
		}
		if dir != "" {
			initEnv["PWD"] = dir
		}
		sh := shell.NewWithShell(fsys, pid, dir, initEnv, shellPath)
		sh.Stdin = bytes.NewReader(stdin)
		sh.Stdout = outBuf
		sh.Stderr = errBuf
		sh.Cmds = cmds
		equip(curEnv, sh, shellPath)
		if view != nil && view.BusyBox != "" {
			sh.BusyBox = view.BusyBox
		}
		sh.OnUnsupported = func(kind, detail string) {
			if h.store == nil || unsupportedCount.Add(1) > 64 {
				return
			}
			_ = h.store.RecordShellUnsupported(context.WithoutCancel(ctx), &store.ShellUnsupported{ //nolint:errcheck // best-effort diagnostics
				TS:      time.Now().UTC(),
				SID:     sess.SID,
				Kind:    previewText(kind, 128),
				Detail:  previewText(detail, 512),
				Command: previewText(cmd, 1024),
			})
		}
		sh.Unknown = func(cmdCtx context.Context, p *shell.Proc) int {
			return h.handleUnknownProgramEnv(cmdCtx, sess, p, &llmCalls, curEnv)
		}
		h.wireNet(sh, sess)
		res.ExitCode = sh.RunCommand(ctx, cmd)
		sess.LLMCalls += int(llmCalls.Load())
	}
	res.Stdout = outBuf.String()
	res.Stderr = errBuf.String()
	klog.Infof("session[%s] %s persona=%q host=%q user=%q from=%s exit=%d llm_calls=%d stdout=%dB stderr=%dB cmd=%q",
		sess.SID, authMethod, sess.Env, sess.Hostname, usr.Name, remoteIP,
		res.ExitCode, sess.LLMCalls, len(res.Stdout), len(res.Stderr), previewText(cmd, maxLogPreview))
	return res, transfers.Drain(), fsys, transfers.AttemptedTCP()
}

// ServiceSession tracks one persistent non-SSH service connection (such as a
// PostgreSQL connection) so protocol exchanges, shell commands, and dropped
// files are all recorded under a single session ID in chronological order.
type ServiceSession struct {
	h          *Holodeck
	curEnv     env.Persona
	curBase    *vfs.Base
	sess       *store.Session
	remoteIP   string
	user       string
	authMethod string
	mu         sync.Mutex
	closed     bool
}

// StartServiceSession opens a persistent non-SSH session and saves its start
// record. Callers must call Close when the connection ends.
func (h *Holodeck) StartServiceSession(ctx context.Context, req *ExecRequest) *ServiceSession {
	curEnv, curBase := h.currentEnvAndBase()
	if curEnv == nil {
		return nil
	}
	h.sessionWg.Add(1)
	remoteIP := hostIP(req.RemoteAddr)
	user := strings.TrimSpace(req.User)
	if user == "" {
		user = "www-data"
	}
	sid := newNonSSHSID(req.AuthMethod)
	startTime := req.StartTime.UTC()
	if startTime.IsZero() {
		startTime = time.Now().UTC()
	}
	sess := &store.Session{
		SID:           sid,
		Env:           h.envNameFor(curEnv),
		Hostname:      h.hostnameFor(curEnv),
		OS:            h.osNameFor(curEnv),
		Arch:          h.archFor(curEnv),
		User:          user,
		AuthUser:      user,
		Password:      req.Password,
		AuthMethod:    req.AuthMethod,
		ClientVersion: req.ClientVersion,
		RemoteAddr:    req.RemoteAddr,
		RemoteIP:      remoteIP,
		LocalAddr:     req.LocalAddr,
		LoginCommand:  req.LoginCommand,
		StartTime:     startTime,
	}
	if h.store != nil {
		if err := h.store.SaveSession(context.WithoutCancel(ctx), sess); err != nil {
			klog.Errorf("session[%s] save start: %v", sid, err)
		}
	}
	return &ServiceSession{
		h:          h,
		curEnv:     curEnv,
		curBase:    curBase,
		sess:       sess,
		remoteIP:   remoteIP,
		user:       user,
		authMethod: req.AuthMethod,
	}
}

// SID returns the session identifier.
func (ss *ServiceSession) SID() string {
	if ss == nil {
		return ""
	}
	return ss.sess.SID
}

// RecordEvent appends an event to this service session.
func (ss *ServiceSession) RecordEvent(ctx context.Context, kind, input, output string, exitCode int) {
	if ss == nil {
		return
	}
	ss.h.recordEvent(ctx, ss.sess, kind, input, output, exitCode)
	if input != "" {
		ss.h.harvestInputURLs(ctx, ss.sess, input, input, 0)
	}
}

// RecordPayload keeps data a client handed a network service, such as a
// script or a stored value, as a sample of this session: its blob and
// reference under op, an event, and the OnSample hook (Atomdrift), with
// sourceURL as its provenance when known. Payloads of minSampleBytes or
// fewer are only logged.
func (ss *ServiceSession) RecordPayload(ctx context.Context, name, sourceURL, op string, data []byte) {
	if ss == nil || len(data) <= minSampleBytes {
		return
	}
	ctx = context.WithoutCancel(ctx)
	sum := sha256.Sum256(data)
	digest := sum[:]
	stored := false
	if h := ss.h; h.store != nil {
		d, _, err := h.store.PutBlob(ctx, data, time.Now().UTC())
		if err == nil {
			digest = d
			err = h.store.RecordSampleRef(ctx, &store.SampleRef{
				SHA256: digest, SID: ss.sess.SID, TS: time.Now().UTC(), Op: op, Path: name, Command: sourceURL,
			})
		}
		if err != nil {
			klog.Errorf("session[%s] record payload %q: %v", ss.sess.SID, name, err)
		}
		stored = err == nil
	}
	klog.Infof("session[%s] payload from=%s op=%s name=%q size=%d sha256=%x source=%q",
		ss.sess.SID, ss.remoteIP, op, name, len(data), sum, sourceURL)
	if ss.h.onSample != nil {
		ss.h.onSample(name, sourceURL, digest, data)
	}
	ss.h.recordEvent(ctx, ss.sess, op, name,
		fmt.Sprintf("captured_bytes=%d sha256=%x stored=%t", len(data), sum, stored), 0)
}

// RunCommand executes cmd with optional stdin in the visitor's overlay under
// this session's SID so any files written by cmd are attributed to this
// session. The caller records the resulting event in the desired order.
func (ss *ServiceSession) RunCommand(ctx context.Context, cmd string, stdin []byte) ExecResult {
	if ss == nil {
		return ExecResult{ExitCode: 1}
	}
	res, transfers, fsys, attemptedTCP := ss.h.runCmd(
		ctx, ss.curEnv, ss.curBase, ss.sess, ss.remoteIP, ss.user, ss.authMethod, cmd, "", stdin, nil,
	)
	ss.h.flushTransfers(ctx, ss.sess, transfers)
	ss.h.harvestInputTCP(ctx, ss.sess, fsys, cmd, urlHarvestExecWait, attemptedTCP)
	ss.h.harvestInputURLs(ctx, ss.sess, cmd, cmd, 0)
	return res
}

// ReadFile reads vfsPath from the visitor's overlay with read sample hooks
// attributed to this session.
func (ss *ServiceSession) ReadFile(ctx context.Context, vfsPath, cmd string) ([]byte, error) {
	if ss == nil {
		return nil, vfs.ErrNotExist
	}
	overlay := ss.h.overlayForEnv(ctx, ss.remoteIP, ss.curEnv)
	fsys := &vfs.FS{Base: ss.curBase, Over: overlay, User: ss.user, Group: ss.user}
	act := activeCmd{sid: ss.sess.SID, cmd: cmd}
	bg := context.WithoutCancel(ctx)
	fsys.OnSampleRead = func(p string, data []byte) {
		ss.h.finishAppendRead(bg, ss.remoteIP, overlay, p, data, act)
	}
	return fsys.ReadFile(path.Clean("/" + vfsPath))
}

// WriteFile writes data to vfsPath in the visitor's overlay with write sample
// hooks attributed to this session so dropped files appear on the session page.
func (ss *ServiceSession) WriteFile(ctx context.Context, vfsPath string, data []byte, mode fs.FileMode, cmd string) error {
	if ss == nil {
		return vfs.ErrNotExist
	}
	cleanPath := path.Clean("/" + vfsPath)
	overlay := ss.h.overlayForEnv(ctx, ss.remoteIP, ss.curEnv)
	act := activeCmd{sid: ss.sess.SID, cmd: cmd}
	bg := context.WithoutCancel(ctx)
	onWrite := func(p string, d []byte, appended bool) {
		ss.h.noteSampleWrite(bg, ss.remoteIP, overlay, p, d, act, appended)
	}

	rootFS := &vfs.FS{Base: ss.curBase, Over: overlay, User: "root", Group: "root", OnSampleWrite: onWrite}
	ensureOverlayDir(rootFS, path.Dir(cleanPath), ss.user)

	fsys := &vfs.FS{Base: ss.curBase, Over: overlay, User: ss.user, Group: ss.user, OnSampleWrite: onWrite}
	if err := fsys.WriteFile(cleanPath, data, mode, false); err != nil {
		if rootErr := rootFS.WriteFile(cleanPath, data, mode, false); rootErr != nil {
			return err
		}
		_ = rootFS.Chown(cleanPath, ss.user, ss.user) //nolint:errcheck // ownership is cosmetic; the write succeeded
	}
	return nil
}

// Close finalizes the service session, saves its end record, and notifies
// session-end listeners (master shipper). Safe to call more than once.
func (ss *ServiceSession) Close(ctx context.Context, rxBytes, txBytes int64) {
	if ss == nil {
		return
	}
	ss.mu.Lock()
	if ss.closed {
		ss.mu.Unlock()
		return
	}
	ss.closed = true
	ss.mu.Unlock()

	defer ss.h.sessionWg.Done()
	ss.sess.EndTime = time.Now().UTC()
	ss.sess.RXBytes = rxBytes
	ss.sess.TXBytes = txBytes
	ss.h.flushSessionAppends(context.WithoutCancel(ctx), ss.remoteIP, ss.sess.SID)
	if ss.h.store != nil {
		if err := ss.h.store.SaveSession(context.WithoutCancel(ctx), ss.sess); err != nil {
			klog.Errorf("session[%s] save end: %v", ss.sess.SID, err)
		}
	}
	if ss.h.onSessionEnd != nil {
		ss.h.onSessionEnd(ss.sess)
	}
}

// recordHTTPHeaders logs a request's headers and stores them against the
// session when there is a store.
func (h *Holodeck) recordHTTPHeaders(ctx context.Context, sid, remoteIP string, headers []HTTPHeader) {
	if h.store != nil && len(headers) > 0 {
		if err := h.store.LinkSessionConnection(ctx, sid, sid); err != nil {
			klog.Errorf("session[%s] link connection: %v", sid, err)
		}
	}
	for _, hdr := range headers {
		klog.V(2).Infof("http[%s] header from=%s name=%q value=%q", sid, remoteIP, hdr.Name, previewText(hdr.Value, maxLogPreview))
		if h.store == nil {
			continue
		}
		if err := h.store.RecordSSHRequest(ctx, sid, "http-header", hdr.Name+": "+hdr.Value, nil, false); err != nil {
			klog.Errorf("session[%s] record http header %q: %v", sid, hdr.Name, err)
		}
	}
}

// isShellSession reports whether authMethod belongs to a shell transport (SSH
// or Telnet) rather than an application protocol (HTTP, PostgreSQL, Styx).
func isShellSession(authMethod string) bool {
	if authMethod == "" || authMethod == "telnet" ||
		strings.HasPrefix(authMethod, "telnet/") ||
		strings.HasPrefix(authMethod, "ssh/") {
		return true
	}
	// Bare SSH auth methods ("password", "publickey", "keyboard-interactive",
	// "none") carry no protocol prefix.
	return !strings.Contains(authMethod, "/")
}

// recordInlineScripts extracts inline script bodies from shell command lines
// (such as python3 -c, node -e, perl -e, php -r, ruby -e, base64-piped
// scripts, and — for non-shell transports such as HTTP — sh/bash -c scripts),
// persists them in the blob store, and dispatches them to OnSample.
func (h *Holodeck) recordInlineScripts(sess *store.Session, cmd string) {
	if h == nil || sess == nil || (h.store == nil && h.onSample == nil) {
		return
	}
	arts := webapp.ExtractInlineShellScripts(cmd, !isShellSession(sess.AuthMethod))
	if len(arts) == 0 {
		return
	}
	ctx := context.Background()
	for _, art := range arts {
		if len(art.Data) <= minSampleBytes {
			continue
		}
		sum := sha256.Sum256(art.Data)
		digest := sum[:]
		hexHash := hex.EncodeToString(digest)
		sourceURL := deriveSourceURL(cmd, sess.RemoteIP, art.Name)
		if h.store != nil {
			storedDigest, _, err := h.store.PutBlob(ctx, art.Data, time.Now().UTC())
			if err != nil {
				klog.Errorf("session[%s] store inline script %s: %v", sess.SID, art.Name, err)
			} else {
				digest = storedDigest
				ref := &store.SampleRef{
					SHA256:  digest,
					SID:     sess.SID,
					TS:      time.Now().UTC(),
					Op:      "inline-script",
					Path:    art.Name,
					Command: cmd,
				}
				if refErr := h.store.RecordSampleRef(ctx, ref); refErr != nil {
					klog.Errorf("session[%s] record inline script ref %s: %v", sess.SID, art.Name, refErr)
				}
			}
		}
		klog.Infof("session[%s] inline script from=%s path=%q size=%d sha256=%s cmd=%q%s https://sha256.is/%s",
			sess.SID, sess.RemoteIP, art.Name, len(art.Data), hexHash, previewText(cmd, maxLogPreview),
			h.formatCachedVerdict(ctx, digest), hexHash)
		if h.onSample != nil {
			h.onSample(art.Name, sourceURL, digest, art.Data)
		}
	}
}

// RecordSessionArtifact records a decoded HTTP artifact against an active
// session after Exec has already started, storing its blob, SampleRef, event,
// and dispatching it to OnSample (Atomdrift).
func (h *Holodeck) RecordSessionArtifact(ctx context.Context, sid string, file HTTPArtifact) {
	if h == nil || sid == "" || len(file.Data) == 0 {
		return
	}
	h.mu.Lock()
	sess := h.activeSessions[sid]
	h.mu.Unlock()
	if sess == nil {
		return
	}
	_ = h.recordHTTPArtifact(ctx, sess, file) //nolint:errcheck // already logged
}

func (h *Holodeck) recordHTTPArtifact(ctx context.Context, sess *store.Session, file HTTPArtifact) error {
	if suppressSWRPCArtifact(file) {
		klog.V(2).Infof("session[%s] suppress repetitive HTTP upload %q size=%d", sess.SID, file.Name, len(file.Data))
		return nil
	}
	ctx = context.WithoutCancel(ctx)
	sum := sha256.Sum256(file.Data)
	digest := sum[:]
	recorded := false
	op := "http-upload"
	if file.Partial {
		op += "-partial"
	}
	var err error
	if h.store != nil {
		var storedDigest []byte
		storedDigest, _, err = h.store.PutBlob(ctx, file.Data, time.Now().UTC())
		if err == nil {
			digest = storedDigest
			err = h.store.RecordSampleRef(ctx, &store.SampleRef{
				SHA256: digest, SID: sess.SID, TS: time.Now().UTC(), Op: op, Path: file.Name,
			})
		}
		if err != nil {
			klog.Errorf("session[%s] record HTTP upload %q: %v", sess.SID, file.Name, err)
		}
		recorded = err == nil
	}
	if h.onSample != nil && len(file.Data) > minSampleBytes {
		uploadName, uploadDigest, uploadData := file.Name, digest, file.Data
		if decoded, ok := webapp.DecodeBase64Blob(file.Name, file.Data); ok {
			dsum := sha256.Sum256(decoded.Data)
			uploadName, uploadDigest, uploadData = decoded.Name, dsum[:], decoded.Data
		}
		h.onSample(uploadName, "", uploadDigest, uploadData)
	}
	h.recordEvent(ctx, sess, "http-upload", "",
		fmt.Sprintf("filename=%q captured_bytes=%d sha256=%x partial=%t stored=%t", file.Name, len(file.Data), sum, file.Partial, recorded), 0)
	return err
}

// suppressSWRPCArtifact drops the repetitive 20-30 KiB payload family while
// retaining the request/session and all _sw_rpc artifacts outside that band.
func suppressSWRPCArtifact(file HTTPArtifact) bool {
	name := strings.ToLower(path.Base(strings.ReplaceAll(file.Name, `\`, "/")))
	isSWRPC := name == "_sw_rpc" || strings.HasPrefix(name, "_sw_rpc.") || strings.HasPrefix(name, "_sw_rpc-")
	return isSWRPC && len(file.Data) >= minSuppressedSWRPCBytes && len(file.Data) <= maxSuppressedSWRPCBytes
}

// lookupOverlayIdentity resolves user's name and primary group against curEnv
// so direct VFS reads and writes apply the same Unix permissions as runCmd.
func lookupOverlayIdentity(curEnv env.Persona, user string) (name, group string) {
	if user == "" {
		user = "www-data"
	}
	usr, _ := curEnv.LookupPersonaUser(user)
	name, group = usr.Name, usr.Group
	if name == "" {
		name = user
	}
	if group == "" {
		group = name
	}
	return name, group
}

// ReadOverlayFile reads vfsPath from remoteIP's per-IP VFS overlay as user.
func (h *Holodeck) ReadOverlayFile(ctx context.Context, remoteAddr, user, vfsPath string) ([]byte, error) {
	return h.ReadOverlayFileLimit(ctx, remoteAddr, user, vfsPath, 0)
}

// ReadOverlayFileLimit reads up to maxBytes of vfsPath from remoteIP's per-IP
// VFS overlay as user (or the whole file when maxBytes <= 0).
func (h *Holodeck) ReadOverlayFileLimit(ctx context.Context, remoteAddr, user, vfsPath string, maxBytes int64) ([]byte, error) {
	curEnv, curBase := h.currentEnvAndBase()
	if curEnv == nil {
		return nil, vfs.ErrNotExist
	}
	name, group := lookupOverlayIdentity(curEnv, user)
	overlay := h.overlayForEnv(ctx, hostIP(remoteAddr), curEnv)
	fsys := &vfs.FS{Base: curBase, Over: overlay, User: name, Group: group}
	return fsys.ReadFileLimit(path.Clean("/"+webapp.VFSPath(vfsPath)), maxBytes)
}

// WriteOverlayFile writes data to vfsPath inside remoteIP's per-IP VFS overlay,
// creating missing parent directories as needed so dropped files persist across
// HTTP and SSH sessions and trigger sample capture.
func (h *Holodeck) WriteOverlayFile(ctx context.Context, remoteAddr, user, vfsPath string, data []byte, mode fs.FileMode) error {
	return h.writeOverlayFile(ctx, remoteAddr, user, vfsPath, data, mode, false)
}

// WriteOverlayFileInternal writes data to vfsPath inside remoteIP's per-IP VFS
// overlay without triggering sample capture hooks, for simulated service state
// (such as diagnostic output or uploads already recorded as HTTP artifacts).
func (h *Holodeck) WriteOverlayFileInternal(ctx context.Context, remoteAddr, user, vfsPath string, data []byte, mode fs.FileMode) error {
	return h.writeOverlayFile(ctx, remoteAddr, user, vfsPath, data, mode, true)
}

func (h *Holodeck) writeOverlayFile(ctx context.Context, remoteAddr, user, vfsPath string, data []byte, mode fs.FileMode, skipSampleHooks bool) error {
	curEnv, curBase := h.currentEnvAndBase()
	if curEnv == nil {
		return vfs.ErrNotExist
	}
	name, group := lookupOverlayIdentity(curEnv, user)
	cleanPath := path.Clean("/" + webapp.VFSPath(vfsPath))
	overlay := h.overlayForEnv(ctx, hostIP(remoteAddr), curEnv)

	// Ensure parent directory exists inside the overlay.
	rootFS := &vfs.FS{Base: curBase, Over: overlay, User: "root", Group: "root", SkipSampleHooks: skipSampleHooks}
	ensureOverlayDir(rootFS, path.Dir(cleanPath), name)

	fsys := &vfs.FS{Base: curBase, Over: overlay, User: name, Group: group, SkipSampleHooks: skipSampleHooks}
	if err := fsys.WriteFile(cleanPath, data, mode, false); err != nil {
		// Fall back to root write if parent was root-owned in the base image.
		if rootErr := rootFS.WriteFile(cleanPath, data, mode, false); rootErr != nil {
			return err
		}
		_ = rootFS.Chown(cleanPath, name, group) //nolint:errcheck // ownership is cosmetic; the write succeeded
	}
	return nil
}

func ensureOverlayDir(rootFS *vfs.FS, dir, owner string) {
	if dir == "" || dir == "/" || dir == "." {
		return
	}
	if _, err := rootFS.Stat(dir); err == nil {
		return
	}
	ensureOverlayDir(rootFS, path.Dir(dir), owner)
	if err := rootFS.Mkdir(dir, 0o755); err == nil && owner != "" {
		_ = rootFS.Chown(dir, owner, owner) //nolint:errcheck // ownership is cosmetic; the directory exists
	}
}

func newNonSSHSID(method string) string {
	var b [6]byte
	rand.Read(b[:]) // never fails: it crashes the program instead
	prefix := "http"
	if p, _, ok := strings.Cut(method, "/"); ok && p != "" {
		prefix = p
	}
	return prefix + "-" + hex.EncodeToString(b[:])
}

// OverlayFS returns the active persona's file system as remoteAddr's per-IP
// overlay shows it to user, or nil if no persona is active. Network decoys
// that export files read through it, so a client sees what it dropped over
// other protocols.
func (h *Holodeck) OverlayFS(ctx context.Context, remoteAddr, user string) *vfs.FS {
	curEnv, curBase := h.currentEnvAndBase()
	if curEnv == nil {
		return nil
	}
	return &vfs.FS{Base: curBase, Over: h.overlayForEnv(ctx, hostIP(remoteAddr), curEnv), User: user, Group: user}
}

// equip gives sh the terminal's name and the bash build or BusyBox release of
// curEnv, when the persona names them. shellPath is the login shell, which bash
// reports as $BASH.
func equip(curEnv env.Persona, sh *shell.Shell, shellPath string) {
	sh.Line = curEnv.Info().TTY
	if bp, ok := curEnv.(env.BashProvider); ok {
		sh.SetBash(bp.Bash(), shellPath)
	}
	if bb, ok := curEnv.(env.BusyBoxProvider); ok {
		sh.BusyBox = bb.BusyBoxVersion()
	}
}
