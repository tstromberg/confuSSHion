package holodeck

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"sync/atomic"
	"time"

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

// ExecRequest describes a non-SSH command execution or probe (for example, an
// HTTP RCE or webshell invocation) routed through the active OS persona and
// per-IP VFS overlay.
type ExecRequest struct {
	// RegisterHTTPFinish defers publishing this session until the HTTP
	// handler calls the supplied function with its response transcript.
	// The handler must call it once, with an empty transcript if it aborts.
	RegisterHTTPFinish func(func(string))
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
	SubmittedCommand   string // evidence only, never passed to the shell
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

	var res ExecResult
	res.SID = sid

	finish := func(transcript string) {
		if transcript != "" {
			h.recordEvent(ctx, sess, "http-response", "", transcript, 0)
		}
		sess.EndTime = time.Now().UTC()
		sess.TXBytes = req.TXBytes + int64(len(res.Stdout)+len(res.Stderr))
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
			req.RegisterHTTPFinish(func(transcript string) {
				defer h.sessionWg.Done()
				finish(transcript)
			})
		} else {
			finish("")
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
	}
	if strings.TrimSpace(req.Cmd) == "" {
		return res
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
	httpSession := strings.HasPrefix(req.AuthMethod, "http/") || strings.HasPrefix(req.AuthMethod, "https/")
	if httpSession {
		act := activeCmd{sid: sid, cmd: req.Cmd}
		bg := context.WithoutCancel(ctx)
		fsys.OnSampleWrite = func(p string, data []byte) {
			h.recordSampleWrite(bg, remoteIP, overlay, p, data, act)
		}
		fsys.OnSampleRead = func(p string, data []byte) {
			h.recordSampleRead(bg, remoteIP, p, data, act)
		}
	}

	if !httpSession {
		h.setActiveCmd(remoteIP, sid, req.Cmd)
		defer h.clearActiveCmd(remoteIP, sid)
	}
	h.notifyCommand(sess, req.Cmd)

	outBuf := &cappedBuffer{max: maxExecCapture}
	errBuf := &cappedBuffer{max: maxExecCapture}

	if runner, ok := curEnv.(env.ShellRunner); ok {
		res.ExitCode = runner.RunExec(ctx, env.ExecRequest{
			FS:     fsys,
			Home:   home,
			Cmd:    req.Cmd,
			Stdin:  bytes.NewReader(nil),
			Stdout: outBuf,
			Stderr: errBuf,
		})
	} else {
		var llmCalls atomic.Int32
		var unsupportedCount atomic.Int32
		initEnv := curEnv.InitialEnv(usr.Name)
		if home != "" {
			initEnv["HOME"] = home
			initEnv["PWD"] = home
		}
		sh := shell.New(fsys, 1400, home, initEnv)
		sh.Stdin = bytes.NewReader(nil)
		sh.Stdout = outBuf
		sh.Stderr = errBuf
		sh.Cmds = curEnv.Commands()
		setBash(curEnv, sh, initEnv["SHELL"])
		sh.OnUnsupported = func(kind, detail string) {
			if h.store == nil || unsupportedCount.Add(1) > 64 {
				return
			}
			_ = h.store.RecordShellUnsupported(context.WithoutCancel(ctx), &store.ShellUnsupported{ //nolint:errcheck // best-effort diagnostics
				TS:      time.Now().UTC(),
				SID:     sid,
				Kind:    previewText(kind, 128),
				Detail:  previewText(detail, 512),
				Command: previewText(req.Cmd, 1024),
			})
		}
		sh.Unknown = func(cmdCtx context.Context, p *shell.Proc) int {
			return h.handleUnknownProgramEnv(cmdCtx, sess, p, &llmCalls, curEnv)
		}
		res.ExitCode = sh.RunCommand(ctx, req.Cmd)
		sess.LLMCalls = int(llmCalls.Load())
	}

	res.Stdout = outBuf.String()
	res.Stderr = errBuf.String()
	combined := res.Stdout + res.Stderr
	klog.Infof("session[%s] %s persona=%q host=%q user=%q from=%s exit=%d llm_calls=%d stdout=%dB stderr=%dB cmd=%q",
		sid, req.AuthMethod, sess.Env, sess.Hostname, usr.Name, remoteIP,
		res.ExitCode, sess.LLMCalls, len(res.Stdout), len(res.Stderr), previewText(req.Cmd, maxLogPreview))
	h.recordEvent(ctx, sess, "cmd", req.Cmd, combined, res.ExitCode)
	return res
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

func (h *Holodeck) recordHTTPArtifact(ctx context.Context, sess *store.Session, file HTTPArtifact) error {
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
		h.onSample(file.Name, "", digest, file.Data)
	}
	h.recordEvent(ctx, sess, "http-upload", "",
		fmt.Sprintf("filename=%q captured_bytes=%d sha256=%x partial=%t stored=%t", file.Name, len(file.Data), sum, file.Partial, recorded), 0)
	return err
}

// ReadOverlayFile reads vfsPath from remoteIP's per-IP VFS overlay as user.
func (h *Holodeck) ReadOverlayFile(ctx context.Context, remoteAddr, user, vfsPath string) ([]byte, error) {
	curEnv, curBase := h.currentEnvAndBase()
	if curEnv == nil {
		return nil, vfs.ErrNotExist
	}
	if user == "" {
		user = "www-data"
	}
	overlay := h.overlayForEnv(ctx, hostIP(remoteAddr), curEnv)
	fsys := &vfs.FS{Base: curBase, Over: overlay, User: user, Group: user}
	return fsys.ReadFile(path.Clean("/" + vfsPath))
}

// WriteOverlayFile writes data to vfsPath inside remoteIP's per-IP VFS overlay,
// creating missing parent directories as needed so dropped files persist across
// HTTP and SSH sessions and trigger sample capture.
func (h *Holodeck) WriteOverlayFile(ctx context.Context, remoteAddr, user, vfsPath string, data []byte, mode fs.FileMode) error {
	curEnv, curBase := h.currentEnvAndBase()
	if curEnv == nil {
		return vfs.ErrNotExist
	}
	if user == "" {
		user = "www-data"
	}
	cleanPath := path.Clean("/" + vfsPath)
	overlay := h.overlayForEnv(ctx, hostIP(remoteAddr), curEnv)

	// Ensure parent directory exists inside the overlay.
	rootFS := &vfs.FS{Base: curBase, Over: overlay, User: "root", Group: "root"}
	ensureOverlayDir(rootFS, path.Dir(cleanPath), user)

	fsys := &vfs.FS{Base: curBase, Over: overlay, User: user, Group: user}
	if err := fsys.WriteFile(cleanPath, data, mode, false); err != nil {
		// Fall back to root write if parent was root-owned in the base image.
		if rootErr := rootFS.WriteFile(cleanPath, data, mode, false); rootErr != nil {
			return err
		}
		_ = rootFS.Chown(cleanPath, user, user) //nolint:errcheck // ownership is cosmetic; the write succeeded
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

// setBash gives sh the bash build curEnv ships, when the persona names one.
// shellPath is the login shell, which bash reports as $BASH.
func setBash(curEnv env.Persona, sh *shell.Shell, shellPath string) {
	if bp, ok := curEnv.(env.BashProvider); ok {
		sh.SetBash(bp.Bash(), shellPath)
	}
}
