package holodeck

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gliderlabs/ssh"
	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/humanoid"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
	"golang.org/x/term"
	"k8s.io/klog/v2"
)

// On personas with Info.PIDAt, sshd's process precedes a session's shell by
// this many process IDs: the user manager comes between, and for a terminal
// the login scripts.
const (
	sshdBeforeShell = 31
	sshdBeforeExec  = 12
)

// promptState mirrors the fields used by the legacy LLM-only prompt templates.
type promptState struct {
	OS                      string
	Arch                    string
	Hostname                string
	User                    string
	RemoteAddr              string
	LocalAddr               string
	NodeIP                  string
	LoginCommand            string
	CurrentCommand          string
	CurrentWorkingDirectory string
	RoleDescription         string
	PromptHints             string
	Environ                 []string
	History                 []promptEntry
}

type promptEntry struct {
	T    time.Time
	Kind string
	In   string
	Out  string
}

type cappedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if rem := b.max - b.buf.Len(); rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// countingSession wraps an ssh.Session to track total bytes sent by the client
// (rx) and sent by the server (tx, including stderr) plus bounded previews for
// diagnostic logging.
type countingSession struct {
	ssh.Session

	tracker     *humanoid.Tracker
	rxPreview   cappedBuffer
	txPreview   cappedBuffer
	rxBytes     atomic.Int64
	txBytes     atomic.Int64
	stderrBytes atomic.Int64
	mu          sync.Mutex
}

func newCountingSession(session ssh.Session) *countingSession {
	return &countingSession{
		Session:   session,
		tracker:   humanoid.NewTracker(),
		rxPreview: cappedBuffer{max: maxLogPreview},
		txPreview: cappedBuffer{max: maxLogPreview},
	}
}

func (c *countingSession) Read(data []byte) (int, error) {
	n, err := c.Session.Read(data)
	if n > 0 {
		c.rxBytes.Add(int64(n))
		c.tracker.RecordRead(data[:n])
		c.mu.Lock()
		_, _ = c.rxPreview.Write(data[:n]) //nolint:errcheck // cappedBuffer never errors
		c.mu.Unlock()
	}
	return n, err
}

func (c *countingSession) Write(data []byte) (int, error) {
	n, err := c.Session.Write(data)
	if n > 0 {
		c.txBytes.Add(int64(n))
		c.tracker.RecordWrite(data[:n])
		c.mu.Lock()
		_, _ = c.txPreview.Write(data[:n]) //nolint:errcheck // cappedBuffer never errors
		c.mu.Unlock()
	}
	return n, err
}

func (c *countingSession) Stderr() io.ReadWriter {
	return &countingStderr{
		rw:          c.Session.Stderr(),
		parent:      c,
		rxBytes:     &c.rxBytes,
		txBytes:     &c.txBytes,
		stderrBytes: &c.stderrBytes,
	}
}

func (c *countingSession) rxText() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rxPreview.String()
}

func (c *countingSession) txText() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.txPreview.String()
}

type countingStderr struct {
	rw          io.ReadWriter
	parent      *countingSession
	rxBytes     *atomic.Int64
	txBytes     *atomic.Int64
	stderrBytes *atomic.Int64
}

func (c *countingStderr) Read(data []byte) (int, error) {
	n, err := c.rw.Read(data)
	if n > 0 {
		c.rxBytes.Add(int64(n))
	}
	return n, err
}

func (c *countingStderr) Write(data []byte) (int, error) {
	n, err := c.rw.Write(data)
	if n > 0 {
		c.txBytes.Add(int64(n))
		c.stderrBytes.Add(int64(n))
		c.parent.mu.Lock()
		_, _ = c.parent.txPreview.Write(data[:n]) //nolint:errcheck // cappedBuffer never errors
		c.parent.mu.Unlock()
	}
	return n, err
}

func previewText(src string, maxBytes int) string {
	if len(src) <= maxBytes {
		return src
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(src[cut]) {
		cut--
	}
	return src[:cut] + "..."
}

// Handler handles incoming SSH sessions (both interactive PTY shells and
// single-command exec requests).
func (h *Holodeck) Handler(session ssh.Session) error {
	h.sessionWg.Add(1)
	defer h.sessionWg.Done()

	ctx := session.Context()
	fullSID := session.Context().SessionID()
	sid, authRec := h.claimAuthSession(fullSID)
	remoteAddr := session.RemoteAddr().String()
	remoteIP := hostIP(remoteAddr)
	localAddr := session.LocalAddr().String()
	loginCmd := session.RawCommand()
	cs := newCountingSession(session)

	curEnv, curBase := h.currentEnvAndBase()
	sess := &store.Session{
		SID:          sid,
		Env:          h.envNameFor(curEnv),
		Hostname:     h.hostnameFor(curEnv),
		OS:           h.osNameFor(curEnv),
		Arch:         h.archFor(curEnv),
		User:         session.User(),
		RemoteAddr:   remoteAddr,
		RemoteIP:     remoteIP,
		LocalAddr:    localAddr,
		LoginCommand: loginCmd,
		StartTime:    time.Now().UTC(),
	}
	if authRec != nil {
		sess.AuthUser = authRec.authUser
		sess.AuthMethod = authRec.method
		sess.Password = authRec.password
		sess.PublicKey = authRec.publicKey
		sess.ClientVersion = authRec.clientVersion
	}

	ptyReq, _, hasPty := session.Pty()
	klog.V(2).Infof("session[%s] opened connection=%q user=%q from=%q local=%q method=%q client=%q pty=%t term=%q env=%d cmd=%q",
		sid, fullSID, sess.User, remoteAddr, localAddr, sess.AuthMethod, sess.ClientVersion, hasPty, ptyReq.Term, len(session.Environ()), loginCmd)

	if h.store != nil {
		if err := h.store.SaveSession(ctx, sess); err != nil {
			klog.Errorf("save session start %s: %v", sid, err)
		}
		if err := h.store.LinkSessionConnection(ctx, sid, fullSID); err != nil {
			klog.Errorf("link session %s: %v", sid, err)
		}
	}

	defer func() {
		sess.EndTime = time.Now().UTC()
		rx := cs.rxBytes.Load()
		tx := cs.txBytes.Load()
		sess.RXBytes = rx
		sess.TXBytes = tx
		if sess.LoginCommand == "" {
			if snap := cs.tracker.Snapshot(); snap != nil {
				if raw, mErr := json.Marshal(snap); mErr == nil {
					sess.Keystrokes = string(raw)
				}
			}
		}
		var extra strings.Builder
		if rx > 0 && !hasCommandEvent(sess.Events) {
			fmt.Fprintf(&extra, " rx_preview=%q", previewText(cs.rxText(), maxLogPreview))
		}
		if tx > 0 && len(sess.Events) <= 1 {
			fmt.Fprintf(&extra, " tx_preview=%q", previewText(cs.txText(), maxLogPreview))
		}
		klog.V(2).Infof("session[%s] closed user=%q from=%s duration=%s events=%d llm_calls=%d rx=%dB tx=%dB%s",
			sid, sess.User, remoteAddr, sess.EndTime.Sub(sess.StartTime).Round(time.Millisecond),
			len(sess.Events), sess.LLMCalls, rx, tx, extra.String())
		if h.store != nil {
			if err := h.store.SaveSession(context.WithoutCancel(ctx), sess); err != nil {
				klog.Errorf("save session end %s: %v", sid, err)
			}
		}
		h.flushSessionAppends(context.WithoutCancel(ctx), remoteIP, sid)
		if h.onSessionEnd != nil {
			h.onSessionEnd(sess)
		}
	}()

	if curEnv != nil {
		return h.handlePersona(ctx, cs, sess, curEnv, curBase)
	}
	return h.handleLegacyLLM(ctx, cs, sess)
}

func hasCommandEvent(events []store.Event) bool {
	for i := range events {
		if events[i].Kind == "cmd" || events[i].Kind == "scp" || events[i].Kind == "sftp" {
			return true
		}
	}
	return false
}

func (h *Holodeck) envNameFor(curEnv env.Persona) string {
	if curEnv != nil && curEnv.Info().Name != "" {
		return curEnv.Info().Name
	}
	return h.currentOS()
}

func (h *Holodeck) hostnameFor(curEnv env.Persona) string {
	if curEnv != nil {
		return curEnv.Info().Hostname
	}
	if h.p != nil {
		return h.p.Hostname()
	}
	h.mu.Lock()
	host := h.nc.Hostname
	h.mu.Unlock()
	return host
}

func (h *Holodeck) osNameFor(curEnv env.Persona) string {
	if curEnv != nil {
		return curEnv.Info().OSDisplayName
	}
	if h.p != nil {
		return h.p.Name()
	}
	h.mu.Lock()
	osName := h.nc.OS
	h.mu.Unlock()
	return osName
}

func (h *Holodeck) archFor(curEnv env.Persona) string {
	if curEnv != nil {
		return curEnv.Info().Arch
	}
	if h.p != nil {
		return h.p.Arch()
	}
	h.mu.Lock()
	arch := h.nc.Arch
	h.mu.Unlock()
	return arch
}

// handlePersona runs a deterministic shell session over the per-IP VFS for a
// configured OS persona, delegating unimplemented binaries/scripts to the
// guarded LLM fallback.
func (h *Holodeck) handlePersona(
	ctx context.Context, session ssh.Session, sess *store.Session, curEnv env.Persona, curBase *vfs.Base,
) error {
	_, _, hasPTY := session.Pty()
	if !hasPTY {
		// Without a terminal nothing hangs up on the programs of a client
		// that leaves.
		var cancel context.CancelFunc
		ctx, cancel = clock.Attached(ctx)
		defer cancel()
	}
	overlay := h.overlayForEnv(ctx, sess.RemoteIP, curEnv)
	usr, known := curEnv.LookupPersonaUser(session.User())
	usr, home := ensureSessionAccount(curBase, overlay, curEnv, usr, known)
	ensureSessionSSHAuth(curBase, overlay, curEnv, usr, home, sess.AuthMethod, sess.PublicKey)
	fsys := &vfs.FS{
		Base:  curBase,
		Over:  overlay,
		User:  usr.Name,
		Group: usr.Group,
	}
	h.bindSessionSampleHooks(ctx, fsys, sess)
	transfers := newTransferCollector(fsys)
	fsys.SetMeta(env.MetaPeer, sess.RemoteAddr)
	fsys.SetMeta(env.MetaService, "ssh")

	defer h.clearActiveCmd(sess.SID)

	// Legacy `scp -t` / `scp -f` over SSH exec shares the exact same per-IP VFS.
	if scpArgs, isSCP := xfer.IsServerSCP(session.Command()); isSCP {
		fsys.Workload().WaitForCPU(ctx, 210*time.Millisecond)
		h.setActiveCmd(sess.SID, sess.LoginCommand)
		h.notifyCommand(sess, sess.LoginCommand)
		status := xfer.ServeSCP(fsys, home, scpArgs, session)
		klog.Infof("session[%s] scp persona=%q host=%q user=%q from=%s exit=%d cmd=%q",
			sess.SID, sess.Env, sess.Hostname, sess.User, sess.RemoteIP, status, sess.LoginCommand)
		h.recordEvent(ctx, sess, "scp", sess.LoginCommand, "", status)
		h.flushTransfers(ctx, sess, transfers.Drain())
		return session.Exit(status)
	}

	onStart := func(cmd string) {
		fsys.Workload().WaitForCPU(ctx, 210*time.Millisecond)
		transfers.Drain()
		h.setActiveCmd(sess.SID, cmd)
		klog.V(2).Infof("session[%s] cmd start persona=%q host=%q user=%q from=%s cmd=%q",
			sess.SID, sess.Env, sess.Hostname, sess.User, sess.RemoteIP, cmd)
		h.notifyCommand(sess, cmd)
	}
	onCmd := func(cmd, output string, exitCode int) {
		h.clearActiveCmd(sess.SID)
		klog.Infof("session[%s] cmd persona=%q host=%q user=%q from=%s exit=%d out=%dB cmd=%q output=%q",
			sess.SID, sess.Env, sess.Hostname, sess.User, sess.RemoteIP, exitCode, len(output), cmd, previewText(output, maxLogOutput))
		h.recordEvent(ctx, sess, "cmd", cmd, output, exitCode)
		h.flushTransfers(ctx, sess, transfers.Drain())
		h.harvestInputTCP(ctx, sess, fsys, cmd, 0, transfers.AttemptedTCP())
		h.harvestInputURLs(ctx, sess, cmd, cmd, 0)
	}

	if runner, ok := curEnv.(env.ShellRunner); ok {
		var status int
		var llmCalls atomic.Int32
		fallback := h.runnerFallback(sess, curEnv, fsys, home, &llmCalls)
		defer func() { sess.LLMCalls += int(llmCalls.Load()) }()
		if sess.LoginCommand != "" {
			curEnv.LoginDelay(ctx, false)
			var stdin io.Reader = session
			if hasPTY {
				stdin = &shell.TerminalReader{Reader: session}
			}
			outBuf := &cappedBuffer{max: maxExecCapture}
			errBuf := &cappedBuffer{max: maxExecCapture}
			combinedBuf := &cappedBuffer{max: maxExecCapture}
			status = runner.RunExec(ctx, env.ExecRequest{
				FS:       fsys,
				Home:     home,
				Cmd:      sess.LoginCommand,
				Stdin:    stdin,
				Stdout:   io.MultiWriter(outBuf, combinedBuf, session),
				Stderr:   io.MultiWriter(errBuf, combinedBuf, session.Stderr()),
				OnStart:  onStart,
				OnCmd:    onCmd,
				Fallback: fallback,
			})
			outStr := outBuf.String()
			errStr := errBuf.String()
			klog.Infof(
				"session[%s] exec persona=%q host=%q user=%q from=%s exit=%d duration=%s llm_calls=%d "+
					"stdout=%dB stderr=%dB cmd=%q stdout_out=%q stderr_out=%q",
				sess.SID, sess.Env, sess.Hostname, sess.User, sess.RemoteIP, status, time.Since(sess.StartTime).Round(time.Millisecond),
				llmCalls.Load(),
				len(outStr), len(errStr), sess.LoginCommand, previewText(outStr, maxLogOutput), previewText(errStr, maxLogOutput))
			h.recordEvent(ctx, sess, "cmd", sess.LoginCommand, combinedBuf.String(), status)
			h.flushTransfers(ctx, sess, transfers.Drain())
			h.harvestInputTCP(ctx, sess, fsys, sess.LoginCommand, 0, transfers.AttemptedTCP())
			h.harvestInputURLs(ctx, sess, sess.LoginCommand, sess.LoginCommand, 0)
		} else {
			curEnv.LoginDelay(ctx, true)
			motd := renderLoginBanner(curEnv, fsys, home, hasPTY, false, sess.RemoteIP)
			if motd != "" {
				writeLoginBanner(session, motd, hasPTY)
			}
			h.recordEvent(ctx, sess, "login", "", motd, 0)
			var rw io.ReadWriter = session
			if !hasPTY {
				rw = env.Piped{ReadWriter: session}
			}
			status = runner.RunInteractive(ctx, fsys, home, rw, onStart, onCmd, fallback)
		}
		return session.Exit(status)
	}

	var llmCalls atomic.Int32
	var unsupportedCount atomic.Int32
	initEnv := curEnv.InitialEnv(usr.Name)
	if home != "" {
		initEnv["HOME"] = home
		initEnv["PWD"] = home
	}
	if sess.RemoteIP != "" {
		rPort := "54321"
		if _, p, err := net.SplitHostPort(sess.RemoteAddr); err == nil && p != "" {
			rPort = p
		}
		initEnv["SSH_CLIENT"] = fmt.Sprintf("%s %s 22", sess.RemoteIP, rPort)
		if serverIP := curEnv.Info().IPv4; serverIP != "" {
			initEnv["SSH_CONNECTION"] = fmt.Sprintf("%s %s %s 22", sess.RemoteIP, rPort, serverIP)
		}
	}
	if hasPTY {
		initEnv["SSH_TTY"] = "/dev/" + cmp.Or(curEnv.Info().TTY, "pts/0")
	}
	sh := shell.New(fsys, nextSessionPID(curEnv, fsys, sess.SID), home, initEnv)
	defer func() { noteSessionPID(fsys, sh.LastPID()) }()
	sh.Stdin = session
	sh.Stdout = session
	sh.Stderr = session.Stderr()
	sh.Cmds = curEnv.Commands()
	equip(curEnv, sh, initEnv["SHELL"])
	sh.ExecDelay = curEnv.ExecDelay
	sh.OnCommandStart = onStart
	sh.OnCommand = onCmd
	sh.OnUnsupported = func(kind, detail string) {
		klog.V(2).Infof("session[%s] unsupported shell construct persona=%q host=%q kind=%q detail=%q",
			sess.SID, sess.Env, sess.Hostname, kind, previewText(detail, 256))
		if h.store == nil || unsupportedCount.Add(1) > 64 {
			return
		}
		cmdLine := sess.LoginCommand
		if act := h.getActiveCmd(sess.SID); act.sid == sess.SID && act.cmd != "" {
			cmdLine = act.cmd
		}
		rec := &store.ShellUnsupported{
			TS:      time.Now().UTC(),
			SID:     sess.SID,
			Kind:    previewText(kind, 128),
			Detail:  previewText(detail, 512),
			Command: previewText(cmdLine, 1024),
		}
		if err := h.store.RecordShellUnsupported(context.WithoutCancel(ctx), rec); err != nil {
			klog.Warningf("session[%s] record shell unsupported: %v", sess.SID, err)
		}
	}
	sh.Unknown = func(cmdCtx context.Context, p *shell.Proc) int {
		return h.handleUnknownProgramEnv(cmdCtx, sess, p, &llmCalls, curEnv)
	}
	h.wireNet(sh, sess)

	var status int
	sshdPID := sh.PID - sshdBeforeShell
	if sess.LoginCommand != "" {
		sshdPID = sh.PID - sshdBeforeExec
	}
	logAcceptedLogin(curEnv, fsys, sess, usr, sshdPID, session.RemoteAddr().String())
	if sess.LoginCommand != "" {
		if hasPTY {
			logout := env.RecordLogin(fsys, env.LoginRecord{ID: sess.SID, User: usr.Name, From: sess.RemoteIP, Start: sh.Login})
			defer func() { logout(time.Now().UTC()) }()
		}
		curEnv.LoginDelay(ctx, false)
		outBuf := &cappedBuffer{max: maxExecCapture}
		errBuf := &cappedBuffer{max: maxExecCapture}
		combinedBuf := &cappedBuffer{max: maxExecCapture}
		sh.Stdout = io.MultiWriter(outBuf, combinedBuf, session)
		sh.Stderr = io.MultiWriter(errBuf, combinedBuf, session.Stderr())
		if hasPTY { // ssh -tt
			sh.AttachTerminal(session)
			sh.Stderr = io.MultiWriter(errBuf, combinedBuf, session) // a terminal has one stream
			sh.Stdout = &shell.TerminalWriter{Writer: sh.Stdout}
			sh.Stderr = &shell.TerminalWriter{Writer: sh.Stderr}
		}
		status = sh.RunCommand(ctx, sess.LoginCommand)
		outStr := outBuf.String()
		errStr := errBuf.String()
		combined := combinedBuf.String()
		klog.Infof(
			"session[%s] exec persona=%q host=%q user=%q from=%s exit=%d duration=%s llm_calls=%d "+
				"stdout=%dB stderr=%dB cmd=%q stdout_out=%q stderr_out=%q",
			sess.SID, sess.Env, sess.Hostname, sess.User, sess.RemoteIP, status, time.Since(sess.StartTime).Round(time.Millisecond),
			llmCalls.Load(), len(outStr), len(errStr),
			sess.LoginCommand, previewText(outStr, maxLogOutput), previewText(errStr, maxLogOutput))
		h.recordEvent(ctx, sess, "cmd", sess.LoginCommand, combined, status)
		h.flushTransfers(ctx, sess, transfers.Drain())
		h.harvestInputTCP(ctx, sess, fsys, sess.LoginCommand, 0, transfers.AttemptedTCP())
		h.harvestInputURLs(ctx, sess, sess.LoginCommand, sess.LoginCommand, 0)
	} else {
		curEnv.LoginDelay(ctx, true)
		ptyReq, winCh, _ := session.Pty()
		if hasPTY {
			sh.Resize(ptyReq.Window.Width, ptyReq.Window.Height)
			go func() {
				for {
					select {
					case <-ctx.Done():
						return
					case win, ok := <-winCh:
						if !ok {
							return
						}
						sh.Resize(win.Width, win.Height)
					}
				}
			}()
		}
		sh.SetLoginShell()
		motd := renderLoginBanner(curEnv, fsys, home, hasPTY, false, sess.RemoteIP)
		if motd != "" {
			writeLoginBanner(session, motd, hasPTY)
		}
		if hasPTY {
			logout := env.RecordLogin(fsys, env.LoginRecord{ID: sess.SID, User: usr.Name, From: sess.RemoteIP, Start: sh.Login})
			defer func() { logout(time.Now().UTC()) }()
		}
		h.recordEvent(ctx, sess, "login", "", motd, 0)
		if hasPTY {
			status = sh.RunInteractive(ctx, session, func(cur *shell.Shell) string {
				return curEnv.Prompt(cur.FS.User, cur.Dir)
			})
		} else {
			status = sh.RunLogin(ctx, session)
		}
	}
	sess.LLMCalls = int(llmCalls.Load())
	return session.Exit(status)
}

// SFTPHandler serves the SFTP subsystem (used by `sftp` and OpenSSH 9+ `scp`)
// against the same per-IP VFS overlay as shell sessions.
func (h *Holodeck) SFTPHandler(session ssh.Session) {
	h.sessionWg.Add(1)
	defer h.sessionWg.Done()

	curEnv, curBase := h.currentEnvAndBase()
	if curEnv == nil {
		_ = session.Exit(1) //nolint:errcheck // best-effort exit on unsupported persona
		return
	}
	ctx := session.Context()
	fullSID := ctx.SessionID()
	sid, authRec := h.claimAuthSession(fullSID)
	remoteAddr := session.RemoteAddr().String()
	remoteIP := hostIP(remoteAddr)
	cs := newCountingSession(session)
	sess := &store.Session{
		SID:          sid,
		Env:          h.envNameFor(curEnv),
		Hostname:     h.hostnameFor(curEnv),
		OS:           h.osNameFor(curEnv),
		Arch:         h.archFor(curEnv),
		User:         session.User(),
		RemoteAddr:   remoteAddr,
		RemoteIP:     remoteIP,
		LocalAddr:    session.LocalAddr().String(),
		LoginCommand: "sftp",
		StartTime:    time.Now().UTC(),
	}
	if authRec != nil {
		sess.AuthUser = authRec.authUser
		sess.AuthMethod = authRec.method
		sess.Password = authRec.password
		sess.PublicKey = authRec.publicKey
		sess.ClientVersion = authRec.clientVersion
	}
	klog.V(2).Infof("session[%s] sftp opened connection=%q user=%q from=%q local=%q method=%q client=%q",
		sid, fullSID, sess.User, remoteAddr, sess.LocalAddr, sess.AuthMethod, sess.ClientVersion)
	if h.store != nil {
		if err := h.store.SaveSession(ctx, sess); err != nil {
			klog.Errorf("save sftp session start %s: %v", sid, err)
		}
		if err := h.store.LinkSessionConnection(ctx, sid, fullSID); err != nil {
			klog.Errorf("link session %s: %v", sid, err)
		}
	}
	defer func() {
		sess.EndTime = time.Now().UTC()
		sess.RXBytes = cs.rxBytes.Load()
		sess.TXBytes = cs.txBytes.Load()
		klog.Infof("session[%s] sftp closed user=%q from=%s duration=%s rx=%dB tx=%dB",
			sid, sess.User, remoteAddr, sess.EndTime.Sub(sess.StartTime).Round(time.Millisecond),
			sess.RXBytes, sess.TXBytes)
		if h.store != nil {
			if err := h.store.SaveSession(context.WithoutCancel(ctx), sess); err != nil {
				klog.Errorf("save sftp session end %s: %v", sid, err)
			}
		}
		h.flushSessionAppends(context.WithoutCancel(ctx), remoteIP, sid)
		if h.onSessionEnd != nil {
			h.onSessionEnd(sess)
		}
	}()

	h.setActiveCmd(sid, "sftp")
	defer h.clearActiveCmd(sid)
	overlay := h.overlayForEnv(ctx, remoteIP, curEnv)
	usr, ok := curEnv.LookupPersonaUser(session.User())
	usr, home := ensureSessionAccount(curBase, overlay, curEnv, usr, ok)
	ensureSessionSSHAuth(curBase, overlay, curEnv, usr, home, sess.AuthMethod, sess.PublicKey)
	fsys := &vfs.FS{
		Base:  curBase,
		Over:  overlay,
		User:  usr.Name,
		Group: usr.Group,
	}
	h.bindSessionSampleHooks(ctx, fsys, sess)
	transfers := newTransferCollector(fsys)
	fsys.SetMeta(env.MetaPeer, sess.RemoteAddr)
	fsys.SetMeta(env.MetaService, "ssh")
	fsys.Workload().WaitForCPU(ctx, 210*time.Millisecond)
	if err := xfer.ServeSFTP(fsys, home, cs); err != nil {
		klog.Errorf("session[%s] sftp error from=%s: %v", sid, remoteIP, err)
		h.recordEvent(ctx, sess, "sftp", "sftp", err.Error(), 1)
		h.flushTransfers(ctx, sess, transfers.Drain())
		return
	}
	h.recordEvent(ctx, sess, "sftp", "sftp", "", 0)
	h.flushTransfers(ctx, sess, transfers.Drain())
}

func (h *Holodeck) recordEvent(ctx context.Context, sess *store.Session, kind, in, out string, exitCode int) {
	ev := store.Event{
		SID:      sess.SID,
		TS:       time.Now().UTC(),
		Kind:     kind,
		Input:    in,
		Output:   out,
		ExitCode: exitCode,
	}
	h.mu.Lock()
	sess.Events = append(sess.Events, ev)
	h.mu.Unlock()
	if h.store != nil {
		if err := h.store.AppendEvent(context.WithoutCancel(ctx), &ev); err != nil {
			klog.Errorf("append event %s: %v", sess.SID, err)
		}
	}
}

// ensureSessionHome resolves the login home directory for usr. Known persona
// accounts keep their configured home; arbitrary accepted non-root usernames
// get a writable /home/<user> directory inside the per-IP overlay when /home
// exists on the persona (falling back to /tmp otherwise), so commands like
// `cd ~ && mkdir .ssh` succeed instead of hitting `/root: Permission denied`.
var lastLoginMu sync.Mutex

// writeLoginBanner writes motd to an SSH session, translating bare LF to CRLF
// on interactive PTYs because the banner is sent before term.Terminal wraps the
// session and SSH clients put the local terminal in raw mode (ONLCR=1).
func writeLoginBanner(w io.Writer, motd string, hasPTY bool) {
	if hasPTY {
		motd = strings.ReplaceAll(strings.ReplaceAll(motd, "\r\n", "\n"), "\n", "\r\n")
	}
	_, _ = io.WriteString(w, motd) //nolint:errcheck // best-effort motd
}

// renderLoginBanner returns what a shell of fsys.User starts with. What PAM
// prints, as Debian and Fedora have it do with /etc/motd, comes before the
// previous login and is all that a shell without a terminal gets: sshd, which
// prints the rest, counts that as no login.
func renderLoginBanner(curEnv env.Persona, fsys *vfs.FS, home string, hasPTY, telnet bool, remoteIP string) string {
	if curEnv == nil {
		return ""
	}
	if fsys != nil && home != "" {
		if _, err := fsys.Stat(path.Join(home, ".hushlogin")); err == nil {
			return ""
		}
	}
	now := time.Now().UTC()
	if !hasPTY {
		prov, ok := curEnv.(env.LoginBannerProvider)
		if _, own := curEnv.(env.SessionBannerProvider); own || !ok {
			return ""
		}
		pam, _, found := strings.Cut(prov.LoginBanner(now), "Last login: ")
		if !found {
			return ""
		}
		return pam
	}
	if prov, ok := curEnv.(env.SessionBannerProvider); ok && fsys != nil && fsys.User != "" {
		l := &env.Login{FS: fsys, Now: now, Telnet: telnet}
		l.Last, l.From = swapLastLogin(fsys, now, remoteIP)
		if l.Last.IsZero() {
			l.Last, l.From = dailyLogin(now, curEnv.Info().Hostname+":"+fsys.User), env.SubnetJumpIP(curEnv.Info().IPv4, "")
		}
		return prov.SessionBanner(l)
	}
	var banner string
	if prov, ok := curEnv.(env.LoginBannerProvider); ok {
		banner = prov.LoginBanner(now)
	} else {
		banner = curEnv.Info().MOTD
	}
	if fsys == nil || fsys.User == "" {
		return banner
	}
	last, from := swapLastLogin(fsys, now, remoteIP)
	loc := time.UTC
	if tz, ok := curEnv.(env.TimeZoneProvider); ok && tz.TimeZone() != nil {
		loc = tz.TimeZone()
	}
	if !last.IsZero() {
		banner = replaceLastLoginLine(banner, last.In(loc), from)
	} else if banner != "" {
		var recs []env.LoginRecord
		if prior := curEnv.Info().PriorLogins; prior != nil {
			recs = prior(now)
		}
		if len(recs) > 0 {
			last := priorLastLogin(fsys, recs, now)
			banner = replaceLastLoginLine(banner, last.Start.In(loc), last.From)
		} else {
			banner = jitterSyntheticLastLogin(banner, now.In(loc), curEnv.Info().Hostname+":"+fsys.User)
		}
	}
	if telnet {
		return loginProgramBanner(curEnv.Info().Name, banner, loc)
	}
	return banner
}

// swapLastLogin records a login by fsys.User from remoteIP and returns the
// one before it, or a zero time if this is the first.
func swapLastLogin(fsys *vfs.FS, now time.Time, remoteIP string) (last time.Time, from string) {
	key := "last_login:" + fsys.User
	lastLoginMu.Lock()
	defer lastLoginMu.Unlock()
	prev, _ := fsys.Meta(key)
	if remoteIP != "" {
		fsys.SetMeta(key, now.Format(time.RFC3339)+"|"+remoteIP)
	}
	ts, from, _ := strings.Cut(prev, "|")
	last, err := time.Parse(time.RFC3339, ts)
	if err != nil || from == "" {
		return time.Time{}, ""
	}
	return last, from
}

// dailyLogin returns when the administrator behind an account that logs in
// once a day, at a time seed determines, last did so before now. Unlike an
// offset from now, it does not move as visitors come and go.
func dailyLogin(now time.Time, seed string) time.Time {
	h := fnv.New32a()
	_, _ = h.Write([]byte(seed)) // a hash accepts every write
	const day = 24 * time.Hour
	at := time.Duration(h.Sum32()%86400) * time.Second
	return now.Add(-at).Truncate(day).Add(at)
}

// logAcceptedLogin adds the session's login to auth.log, for personas whose
// log lists every other login.
func logAcceptedLogin(p env.Persona, fsys *vfs.FS, sess *store.Session, usr env.User, sshdPID int, remoteAddr string) {
	info := p.Info()
	if info.PriorLogins == nil {
		return
	}
	_, port, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return // no client port to log
	}
	method := "password"
	if sess.AuthMethod == "publickey" {
		method = "publickey"
	}
	now := time.Now().UTC()
	stamp := func(after time.Duration) string { return now.Add(after).Format("2006-01-02T15:04:05.000000+00:00") }
	proc := fmt.Sprintf("%s sshd[%d]", info.Hostname, sshdPID)
	text := fmt.Sprintf("%s %s: Accepted %s for %s from %s port %s ssh2\n"+
		"%s %s: pam_unix(sshd:session): session opened for user %s(uid=%d) by %[4]s(uid=0)\n",
		stamp(0), proc, method, usr.Name, sess.RemoteIP, port, stamp(3*time.Millisecond), proc, usr.Name, usr.UID)
	root := &vfs.FS{Base: fsys.Base, Over: fsys.Over, User: "root", Group: "root", SkipSampleHooks: true, System: true}
	if err := root.WriteFile("/var/log/auth.log", []byte(text), 0o640, true); err != nil {
		klog.Warningf("session[%s] add login to auth.log: %v", sess.SID, err)
	}
}

// priorLastLogin returns user's latest login in recs. An account made for the
// visitor has files and a shell history, so it must have been used: if recs
// has no login for it, one is recorded in fsys for last to agree with.
func priorLastLogin(fsys *vfs.FS, recs []env.LoginRecord, now time.Time) env.LoginRecord {
	for _, r := range slices.Backward(recs) {
		if r.User == fsys.User {
			return r
		}
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(fsys.User)) // a hash accepts every write
	start := now.Add(-2*time.Hour - time.Duration(667+h.Sum32()%2400)*time.Second)
	rec := env.LoginRecord{ID: "prior", User: fsys.User, From: recs[len(recs)-1].From, Start: start, End: start.Add(14 * time.Minute)}
	env.RecordLogin(fsys, rec)
	return rec
}

// jitterSyntheticLastLogin perturbs a default banner's "Last login:" timestamp
// when a persona derived it by subtracting an exact whole number of hours from
// now (leaving identical :MM:SS), so first logins never mirror the current
// second down to :MM:SS.
func jitterSyntheticLastLogin(banner string, nowLocal time.Time, seed string) string {
	const layout = "Mon Jan _2 15:04:05 2006"
	lines := strings.Split(banner, "\n")
	changed := false
	for i, line := range lines {
		if !strings.HasPrefix(line, "Last login: ") {
			continue
		}
		rest := strings.TrimPrefix(line, "Last login: ")
		tsStr, after, ok := strings.Cut(rest, " from ")
		if !ok {
			continue
		}
		parsed, err := time.ParseInLocation(layout, tsStr, nowLocal.Location())
		if err != nil {
			continue
		}
		if parsed.Minute() != nowLocal.Minute() || parsed.Second() != nowLocal.Second() {
			continue
		}
		var h uint32 = 2166136261
		for j := range len(seed) {
			h ^= uint32(seed[j])
			h *= 16777619
		}
		mins := time.Duration(11+int(h%39)) * time.Minute
		secs := time.Duration(7+int((h>>8)%47)) * time.Second
		jittered := parsed.Add(-(mins + secs))
		lines[i] = fmt.Sprintf("Last login: %s from %s", jittered.Format(layout), after)
		changed = true
	}
	if !changed {
		return banner
	}
	return strings.Join(lines, "\n")
}

func replaceLastLoginLine(banner string, lastTime time.Time, fromIP string) string {
	lines := strings.Split(banner, "\n")
	replaced := false
	for i, line := range lines {
		if strings.HasPrefix(line, "Last login:") && strings.Contains(line, " from ") {
			suffix := ""
			if _, after, ok := strings.Cut(line, " from "); ok {
				if _, tail, hasTail := strings.Cut(after, " "); hasTail {
					suffix = " " + tail
				}
			}
			lines[i] = fmt.Sprintf("Last login: %s from %s%s", lastTime.Format("Mon Jan _2 15:04:05 2006"), fromIP, suffix)
			replaced = true
		}
	}
	if !replaced {
		return banner
	}
	return strings.Join(lines, "\n")
}

func ensureSessionHome(base *vfs.Base, overlay *vfs.Overlay, usr env.User, known bool) string {
	_, home := ensureSessionAccount(base, overlay, nil, usr, known)
	return home
}

const sessionLastPIDMetaKey = "sess:last_pid"

// nextSessionPID returns a monotonically increasing starting shell PID per
// overlay filesystem so consecutive SSH logins and exec channels advance
// realistically (e.g. 23112 -> 23124 -> 23139) instead of jumping backwards.
func nextSessionPID(curEnv env.Persona, fsys *vfs.FS, sid string) int {
	base := sessionPIDFor(curEnv, sid)
	pidAt := curEnv.Info().PIDAt
	if pidAt != nil {
		base = pidAt(time.Now()) + sshdBeforeShell + 3
	}
	if fsys == nil {
		return base
	}
	var last int
	if raw, ok := fsys.Meta(sessionLastPIDMetaKey); ok {
		last, _ = strconv.Atoi(raw) //nolint:errcheck // non-numeric resets to base
	}
	pid := base
	if last > 0 {
		var h uint32 = 2166136261
		for i := range len(sid) {
			h ^= uint32(sid[i])
			h *= 16777619
		}
		step := 4 + int(h%19)
		pid = last + step
		floor, ceiling := sessionPIDBounds(curEnv)
		if pid >= ceiling {
			pid = floor + (pid - ceiling)
		}
		if pidAt != nil {
			pid = max(last+sshdBeforeShell+3, base)
		}
	}
	fsys.SetMeta(sessionLastPIDMetaKey, strconv.Itoa(pid))
	return pid
}

// noteSessionPID records the last process ID a session used, so that the
// next session from its address starts above it.
func noteSessionPID(fsys *vfs.FS, pid int) {
	raw, _ := fsys.Meta(sessionLastPIDMetaKey)
	if last, err := strconv.Atoi(raw); err != nil || pid > last {
		fsys.SetMeta(sessionLastPIDMetaKey, strconv.Itoa(pid))
	}
}

func sessionPIDBounds(curEnv env.Persona) (floor, ceiling int) {
	name := ""
	if curEnv != nil {
		name = curEnv.Info().Name
	}
	switch name {
	case "aix", "aix-73":
		return 4_587_520, 16_000_000
	case "ultrix", "ultrix-45", "netbsd-vax", "openwrt", "hisilicon-dvr", "netlink-gpon", "plan9":
		return 1_840, 32_000
	default:
		return 12_400, 4_194_000
	}
}

// sessionPIDFor picks a realistic, session-varied starting shell PID well
// above boot-time daemons while staying within the active persona's native PID
// range (e.g. 7-digit PIDs on AIX, compact 16-bit PIDs on legacy/embedded OSes).
func sessionPIDFor(curEnv env.Persona, sid string) int {
	var h uint32 = 2166136261
	for i := range len(sid) {
		h ^= uint32(sid[i])
		h *= 16777619
	}
	name := ""
	if curEnv != nil {
		name = curEnv.Info().Name
	}
	switch name {
	case "aix", "aix-73":
		return 4_587_520 + int(h%450_000)
	case "ultrix", "ultrix-45", "netbsd-vax", "openwrt", "hisilicon-dvr", "netlink-gpon", "plan9":
		return 1_840 + int(h%5_400)
	default:
		return 12_400 + int(h%16_000)
	}
}

func isSafeHomeUser(name string) bool {
	if name == "" || name == "root" || name == "." || name == ".." || len(name) > 64 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// handleLegacyLLM serves personalities that do not yet have a VFS base image.
func (h *Holodeck) handleLegacyLLM(ctx context.Context, session ssh.Session, sess *store.Session) error {
	h.mu.Lock()
	nc := h.nc
	h.mu.Unlock()
	if h.p == nil {
		return fmt.Errorf("unknown personality: %q", nc.OS)
	}
	nodeIP := hostIP(sess.LocalAddr)
	if len(nodeIP) < 7 {
		nodeIP = "10.0.0.5"
	}
	state := &promptState{
		OS:              h.p.Name(),
		Arch:            h.p.Arch(),
		Hostname:        h.p.Hostname(),
		User:            sess.User,
		RemoteAddr:      sess.RemoteAddr,
		LocalAddr:       sess.LocalAddr,
		NodeIP:          nodeIP,
		LoginCommand:    sess.LoginCommand,
		RoleDescription: nc.RoleDescription,
		PromptHints:     h.p.Hints(),
		Environ:         session.Environ(),
	}

	var resp *Response
	var err error
	shellPrompt := h.p.ShellPrompt()

	if sess.LoginCommand == "" {
		resp, err = h.hallucinate(ctx, execTmpl("welcome", state))
		if err == nil && resp != nil && shellPrompt == "" {
			shellPrompt = resp.ShellPrompt
		}
	} else {
		cmd := sess.LoginCommand
		h.notifyCommand(sess, cmd)
		cmdBin, _, _ := strings.Cut(strings.TrimSpace(cmd), " ")
		baseCmd := filepath.Base(cmdBin)
		if cached := h.getGlobalCache(cmd); cached != nil {
			resp = cached
		} else {
			resp, err = h.hallucinate(ctx, execTmpl("login_command", state))
			if err == nil && globallyCacheable[baseCmd] {
				h.setGlobalCache(cmd, resp)
			}
		}
	}
	if err != nil {
		return fmt.Errorf("hallucination error: %w", err)
	}
	if resp == nil {
		return errors.New("initial response is nil")
	}

	sess.LLMCalls++
	state.History = append(state.History, promptEntry{T: time.Now().UTC(), Kind: "login", In: sess.LoginCommand, Out: string(resp.Output)})
	h.recordEvent(ctx, sess, "login", sess.LoginCommand, string(resp.Output), 0)

	terminal := term.NewTerminal(session, shellPrompt)
	if _, err := terminal.Write(resp.Output); err != nil {
		return fmt.Errorf("write initial response: %w", err)
	}
	if sess.LoginCommand != "" {
		return nil
	}

	cache := make(map[string]*Response)
	for {
		cmd, err := terminal.ReadLine()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("readline: %w", err)
		}
		cmd = strings.TrimSpace(cmd)
		if cmd == "" {
			continue
		}
		if len(cmd) > 1024 {
			cmd = cmd[:1023]
		}
		h.notifyCommand(sess, cmd)
		state.CurrentCommand = cmd
		cmdBin, _, _ := strings.Cut(cmd, " ")
		baseCmd := path.Base(cmdBin)

		resp = h.getGlobalCache(cmd)
		if globallyCacheable[baseCmd] || locallyCacheable[baseCmd] {
			if cached := cache[cmd]; cached != nil {
				resp = cached
			}
		} else {
			clear(cache)
		}

		if resp == nil {
			tmplName := "subsequent_commands"
			if len(state.History) == 1 {
				tmplName = "first_command"
			}
			resp, err = h.hallucinate(ctx, execTmpl(tmplName, state))
			if err != nil {
				klog.Errorf("hallucination error: %v", err)
				continue
			}
			sess.LLMCalls++
			if globallyCacheable[baseCmd] {
				h.setGlobalCache(cmd, resp)
			} else if locallyCacheable[baseCmd] {
				cache[cmd] = resp
			}
		}
		if _, err := terminal.Write(resp.Output); err != nil {
			return fmt.Errorf("write response: %w", err)
		}
		state.History = append(state.History, promptEntry{Kind: "cmd", T: time.Now().UTC(), In: cmd, Out: string(resp.Output)})
		h.recordEvent(ctx, sess, "cmd", cmd, string(resp.Output), 0)
		h.harvestInputURLs(ctx, sess, cmd, cmd, 0)

		if baseCmd == "exit" || baseCmd == "logout" || baseCmd == "reboot" || baseCmd == "shutdown" || cmd == "kill -9 -1" {
			break
		}
	}
	return nil
}

func (h *Holodeck) notifyCommand(sess *store.Session, cmd string) {
	if strings.TrimSpace(cmd) == "" {
		return
	}
	h.recordInlineScripts(sess, cmd)
	if h.onCommand != nil {
		h.onCommand(sess, cmd)
	}
}

func (h *Holodeck) getGlobalCache(cmd string) *Response {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.globalCache[cmd]
}

func (h *Holodeck) setGlobalCache(cmd string, resp *Response) {
	h.mu.Lock()
	h.globalCache[cmd] = resp
	h.mu.Unlock()
}

func execTmpl(name string, state *promptState) string {
	var sb strings.Builder
	if err := templates.ExecuteTemplate(&sb, fmt.Sprintf("%s.tmpl", name), state); err != nil {
		klog.Errorf("TEMPLATE FAIL: %q - %v", name, err)
		return ""
	}
	return sb.String()
}

func (h *Holodeck) hallucinate(ctx context.Context, prompt string) (*Response, error) {
	fallback := &Response{Output: []byte("Fork failed: Resource temporarily unavailable\n"), ShellPrompt: "$ "}
	if prompt == "" || h.llm == nil {
		return fallback, nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, llmTimeout)
	defer cancel()
	raw, err := h.llm.Generate(reqCtx, "", prompt)
	if err != nil {
		return fallback, fmt.Errorf("model generation failed: %w", err)
	}

	var lines []string
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		if strings.HasPrefix(line, "```") || strings.HasSuffix(line, "```") {
			continue
		}
		if strings.HasPrefix(line, "`") {
			line = strings.Trim(line, "`")
		}
		if strings.HasPrefix(line, "[") {
			line = strings.Trim(line, "[]")
		}
		lines = append(lines, line)
	}
	var output []string
	var shellPrompt string
	for idx, line := range lines {
		if shellPrompt == "" && idx >= len(lines)-1 && shellPromptRe.MatchString(line) {
			output = append(output, "")
			shellPrompt = line
			break
		}
		output = append(output, line)
	}
	out := strings.TrimSpace(strings.Join(output, "\n"))
	if out != "" {
		out += "\n"
	}
	if shellPrompt != "" && !strings.HasSuffix(shellPrompt, " ") {
		shellPrompt += " "
	}
	return &Response{Output: []byte(out), ShellPrompt: shellPrompt}, nil
}
