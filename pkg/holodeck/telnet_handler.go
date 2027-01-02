package holodeck

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/humanoid"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/telnet"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"k8s.io/klog/v2"
)

const (
	telnetLoginGrace     = 60 * time.Second
	telnetIdleTimeout    = 10 * time.Minute
	telnetMaxSessionTime = 2 * time.Hour
	telnetMaxEmptyUsers  = 5
)

// countingTelnetRW wraps a *telnet.Conn to enforce idle/max session deadlines
// and track RX/TX byte counts and bounded log previews.
type countingTelnetRW struct {
	conn      *telnet.Conn
	tracker   *humanoid.Tracker
	maxEnd    time.Time
	leave     context.CancelFunc // called once the client has left
	busy      atomic.Int64       // until when a program sleeps, in Unix nanoseconds
	rxPreview cappedBuffer
	txPreview cappedBuffer
	rxBytes   atomic.Int64
	txBytes   atomic.Int64
	mu        sync.Mutex
}

func newCountingTelnetRW(conn *telnet.Conn, maxEnd time.Time, leave context.CancelFunc) *countingTelnetRW {
	return &countingTelnetRW{
		conn:      conn,
		tracker:   humanoid.NewTracker(),
		maxEnd:    maxEnd,
		leave:     leave,
		rxPreview: cappedBuffer{max: maxLogPreview},
		txPreview: cappedBuffer{max: maxLogPreview},
	}
}

func (c *countingTelnetRW) nextDeadline() time.Time {
	d := time.Now()
	if busy := time.Unix(0, c.busy.Load()); busy.After(d) {
		d = busy
	}
	if d = d.Add(telnetIdleTimeout); d.After(c.maxEnd) {
		return c.maxEnd
	}
	return d
}

// hold keeps the connection from timing out while a program sleeps for d.
func (c *countingTelnetRW) hold(d time.Duration) {
	c.busy.Store(time.Now().Add(min(d, telnetMaxSessionTime)).UnixNano())
	_ = c.conn.SetReadDeadline(c.nextDeadline()) //nolint:errcheck // best-effort idle timeout
}

func (c *countingTelnetRW) Read(p []byte) (int, error) {
	_ = c.conn.SetReadDeadline(c.nextDeadline()) //nolint:errcheck // best-effort idle timeout
	n, err := c.conn.Read(p)
	if n > 0 {
		c.rxBytes.Add(int64(n))
		c.tracker.RecordRead(p[:n])
		c.mu.Lock()
		_, _ = c.rxPreview.Write(p[:n]) //nolint:errcheck // cappedBuffer never errors
		c.mu.Unlock()
	}
	if err != nil {
		c.leave()
	}
	return n, err
}

func (c *countingTelnetRW) Write(p []byte) (int, error) {
	_ = c.conn.SetWriteDeadline(c.nextDeadline()) //nolint:errcheck // best-effort write timeout
	n, err := c.conn.Write(p)
	if n > 0 {
		c.txBytes.Add(int64(n))
		c.tracker.RecordWrite(p[:n])
		c.mu.Lock()
		_, _ = c.txPreview.Write(p[:n]) //nolint:errcheck // cappedBuffer never errors
		c.mu.Unlock()
	}
	return n, err
}

func (c *countingTelnetRW) rxText() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rxPreview.String()
}

func (c *countingTelnetRW) txText() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.txPreview.String()
}

func newTelnetSID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("telnet%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func telnetClientVersion(termType string) string {
	if termType == "" {
		return "telnet"
	}
	return "telnet (" + termType + ")"
}

// SupportsTelnet reports whether the currently active OS persona supports
// incoming Telnet connections.
func (h *Holodeck) SupportsTelnet() bool {
	curEnv := h.currentEnv()
	return curEnv != nil && curEnv.Info().SupportsTelnet()
}

// HandleTelnetConn serves one incoming TCP connection on the Telnet port using
// the active OS persona's Telnet login presentation, credential pinning, VFS
// overlay, dynamic user provisioning, and shell/DCL runner.
//
// If the active OS persona does not support Telnet, the connection is reset
// and closed immediately.
func (h *Holodeck) HandleTelnetConn(ctx context.Context, rawConn net.Conn) error {
	h.sessionWg.Add(1)
	defer h.sessionWg.Done()
	defer rawConn.Close() //nolint:errcheck // ensure TCP connection always closes

	curEnv, curBase := h.currentEnvAndBase()
	if curEnv == nil || !curEnv.Info().SupportsTelnet() {
		klog.V(1).Infof("telnet rejected from=%q local=%q: persona %q does not support telnet",
			rawConn.RemoteAddr(), rawConn.LocalAddr(), h.envNameFor(curEnv))
		if tc, ok := rawConn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0) //nolint:errcheck // send immediate TCP RST when persona has no telnetd
		}
		return nil
	}

	// Ensure context cancellation unblocks any pending read on rawConn.
	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-sessCtx.Done():
			_ = rawConn.Close() //nolint:errcheck // unblock pending read on shutdown/rotation
		case <-done:
		}
	}()

	tconn := telnet.NewConn(rawConn)
	_ = tconn.SetDeadline(time.Now().Add(telnetLoginGrace)) //nolint:errcheck // enforce pre-auth login grace

	klog.Infof("telnet conn accepted from=%q local=%q persona=%q",
		rawConn.RemoteAddr(), rawConn.LocalAddr(), curEnv.Info().Name)

	if err := tconn.NegotiateInitial(); err != nil {
		klog.V(1).Infof("telnet negotiate failed from=%q: %v", rawConn.RemoteAddr(), err)
		return nil
	}

	connSID := newTelnetSID()
	var authRes telnetAuthResult
	var ok bool
	if so, own := curEnv.(env.TelnetSignOn); own {
		authRes, ok = h.signOnTelnet(sessCtx, tconn, connSID, curEnv.Info().Telnet, so)
	} else {
		authRes, ok = h.authenticateTelnet(sessCtx, tconn, connSID, curEnv.Info().Telnet)
	}
	if !ok {
		return nil
	}

	return h.runTelnetSession(sessCtx, tconn, connSID, authRes, curEnv, curBase)
}

type telnetAuthResult struct {
	user      string
	password  string
	clientVer string
}

func (h *Holodeck) authenticateTelnet(
	ctx context.Context, tconn *telnet.Conn, connSID string, cfg *env.TelnetConfig,
) (telnetAuthResult, bool) {
	loginPrompt := cfg.LoginPrompt
	if loginPrompt == "" {
		loginPrompt = "login: "
	}
	remoteAddr := tconn.RemoteAddr().String()
	localAddr := tconn.LocalAddr().String()

	if cfg.Banner != "" {
		if _, err := io.WriteString(tconn, cfg.Banner); err != nil {
			return telnetAuthResult{}, false
		}
	}
	bannerText := strings.TrimSpace(cfg.Banner)
	if bannerText == "" {
		bannerText = strings.TrimSpace(loginPrompt)
	}
	h.RecordTelnetBanner(ctx, remoteAddr, localAddr, bannerText)

	passPromptTmpl := cfg.PasswordPrompt
	if passPromptTmpl == "" {
		passPromptTmpl = "Password: "
	}
	failMsg := cfg.FailMessage
	if failMsg == "" {
		failMsg = "Login incorrect\r\n"
	}
	maxAttempts := cfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 3
	}

	emptyUsers := 0
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if _, err := io.WriteString(tconn, loginPrompt); err != nil {
			return telnetAuthResult{}, false
		}
		rawUser, err := tconn.ReadLine(256, true)
		if err != nil {
			return telnetAuthResult{}, false
		}
		candUser := strings.TrimSpace(rawUser)
		if candUser == "" {
			emptyUsers++
			if emptyUsers >= telnetMaxEmptyUsers {
				return telnetAuthResult{}, false
			}
			attempt--
			continue
		}

		passPrompt := passPromptTmpl
		if strings.Contains(passPrompt, "%s") {
			passPrompt = fmt.Sprintf(passPrompt, candUser)
		}
		if _, err := io.WriteString(tconn, passPrompt); err != nil {
			return telnetAuthResult{}, false
		}
		candPass, err := tconn.ReadLine(512, false)
		if err != nil {
			return telnetAuthResult{}, false
		}

		if h.checkTelnetCred(ctx, tconn, connSID, candUser, candPass) {
			return telnetAuthResult{user: candUser, password: candPass, clientVer: telnetClientVersion(tconn.TermType())}, true
		}
		if _, err := io.WriteString(tconn, failMsg); err != nil {
			return telnetAuthResult{}, false
		}
	}
	return telnetAuthResult{}, false
}

// signOnTelnet runs the persona's own sign-on dialog, checking and recording
// each attempt as authenticateTelnet does.
func (h *Holodeck) signOnTelnet(
	ctx context.Context, tconn *telnet.Conn, connSID string, cfg *env.TelnetConfig, so env.TelnetSignOn,
) (telnetAuthResult, bool) {
	remoteAddr := tconn.RemoteAddr().String()
	h.RecordTelnetBanner(ctx, remoteAddr, tconn.LocalAddr().String(), strings.TrimSpace(cfg.Banner))
	attempts, maxAttempts := 0, cfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	check := func(user, password string) bool {
		if attempts >= maxAttempts || user == "" {
			return false
		}
		attempts++
		return h.checkTelnetCred(ctx, tconn, connSID, user, password)
	}
	user, password, ok := so.TelnetSignOn(ctx, tconn, check)
	if !ok || user == "" {
		klog.V(1).Infof("telnet sign-on [%s] from=%q ended without login after %d attempts", connSID, remoteAddr, attempts)
		return telnetAuthResult{}, false
	}
	return telnetAuthResult{user: user, password: password, clientVer: telnetClientVersion(tconn.TermType())}, true
}

// checkTelnetCred rules on one Telnet login attempt, applying the auth delay,
// and logs and stores it.
func (h *Holodeck) checkTelnetCred(ctx context.Context, tconn *telnet.Conn, connSID, user, password string) bool {
	remoteAddr := tconn.RemoteAddr().String()
	remoteIP := hostIP(remoteAddr)
	cv := telnetClientVersion(tconn.TermType())
	accepted, reason := false, "public key auth required"
	if !h.requirePubKey {
		accepted, reason = h.shouldAcceptSecret(ctx, remoteIP, user, password)
	}
	h.sleepAuthDelay(ctx, accepted)

	klog.Infof("Telnet auth [%s] user=%q from=%q local=%q client=%q accepted=%t password=%q reason=%q",
		connSID, user, remoteAddr, tconn.LocalAddr().String(), cv, accepted, password, reason)

	if h.store != nil {
		att := &store.AuthAttempt{
			TS:            time.Now().UTC(),
			SID:           connSID,
			RemoteIP:      remoteIP,
			User:          user,
			Method:        "telnet",
			Secret:        password,
			ClientVersion: cv,
			Accepted:      accepted,
		}
		if err := h.store.RecordAuth(ctx, att); err != nil {
			klog.Errorf("record telnet auth: %v", err)
		}
	}
	return accepted
}

func (h *Holodeck) runTelnetSession(
	ctx context.Context,
	tconn *telnet.Conn,
	connSID string,
	authRes telnetAuthResult,
	curEnv env.Persona,
	curBase *vfs.Base,
) error {
	user, password, clientVer := authRes.user, authRes.password, authRes.clientVer
	now := time.Now().UTC()
	maxEnd := now.Add(telnetMaxSessionTime)
	_ = tconn.SetDeadline(time.Time{}) //nolint:errcheck // clear pre-auth grace; countingTelnetRW enforces idle/max
	// What a client typed before it left still runs, but sleeps no more.
	conn, leave := context.WithCancel(ctx)
	rw := newCountingTelnetRW(tconn, maxEnd, leave)
	ctx, cancel := clock.Attached(context.WithValue(conn, clock.HoldKey{}, rw.hold))
	defer cancel()
	defer leave()

	sid := connSID
	if len(sid) > 12 {
		sid = sid[:12]
	}
	remoteAddr := tconn.RemoteAddr().String()
	remoteIP := hostIP(remoteAddr)
	localAddr := tconn.LocalAddr().String()

	sess := &store.Session{
		SID:           sid,
		Env:           h.envNameFor(curEnv),
		Hostname:      h.hostnameFor(curEnv),
		OS:            h.osNameFor(curEnv),
		Arch:          h.archFor(curEnv),
		User:          user,
		AuthMethod:    "telnet",
		Password:      password,
		ClientVersion: clientVer,
		RemoteAddr:    remoteAddr,
		RemoteIP:      remoteIP,
		LocalAddr:     localAddr,
		StartTime:     now,
	}

	klog.V(2).Infof("session[%s] telnet opened connection=%q user=%q from=%q local=%q client=%q term=%q",
		sid, connSID, sess.User, remoteAddr, localAddr, sess.ClientVersion, tconn.TermType())

	if h.store != nil {
		if err := h.store.SaveSession(ctx, sess); err != nil {
			klog.Errorf("save telnet session start %s: %v", sid, err)
		}
		if err := h.store.LinkSessionConnection(ctx, sid, connSID); err != nil {
			klog.Errorf("link telnet session %s: %v", sid, err)
		}
	}

	defer func() {
		h.clearActiveCmd(sess.SID)
		sess.EndTime = time.Now().UTC()
		rx := rw.rxBytes.Load()
		tx := rw.txBytes.Load()
		sess.RXBytes = rx
		sess.TXBytes = tx
		if snap := rw.tracker.Snapshot(); snap != nil {
			if raw, mErr := json.Marshal(snap); mErr == nil {
				sess.Keystrokes = string(raw)
			}
		}
		var extra strings.Builder
		if rx > 0 && !hasCommandEvent(sess.Events) {
			fmt.Fprintf(&extra, " rx_preview=%q", previewText(rw.rxText(), maxLogPreview))
		}
		if tx > 0 && len(sess.Events) <= 1 {
			fmt.Fprintf(&extra, " tx_preview=%q", previewText(rw.txText(), maxLogPreview))
		}
		klog.V(2).Infof("session[%s] telnet closed user=%q from=%s duration=%s events=%d llm_calls=%d rx=%dB tx=%dB%s",
			sid, sess.User, remoteAddr, sess.EndTime.Sub(sess.StartTime).Round(time.Millisecond),
			len(sess.Events), sess.LLMCalls, rx, tx, extra.String())
		if h.store != nil {
			if err := h.store.SaveSession(context.WithoutCancel(ctx), sess); err != nil {
				klog.Errorf("save telnet session end %s: %v", sid, err)
			}
		}
		h.flushSessionAppends(context.WithoutCancel(ctx), remoteIP, sid)
		if h.onSessionEnd != nil {
			h.onSessionEnd(sess)
		}
	}()

	overlay := h.overlayForEnv(ctx, remoteIP, curEnv)
	usr, known := curEnv.LookupPersonaUser(user)
	usr, home := ensureSessionAccount(curBase, overlay, curEnv, usr, known)
	fsys := &vfs.FS{
		Base:           curBase,
		Over:           overlay,
		User:           usr.Name,
		Group:          usr.Group,
		ShellParentPID: curEnv.Info().Telnet.ShellParentPID,
	}
	h.bindSessionSampleHooks(ctx, fsys, sess)
	transfers := newTransferCollector(fsys)
	fsys.SetMeta(env.MetaPeer, sess.RemoteAddr)
	fsys.SetMeta(env.MetaService, "telnet")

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
		curEnv.LoginDelay(ctx, true)
		// Line-oriented non-POSIX runners (e.g. OpenVMS DCL) rely on client-side
		// line editing/echo rather than term.Terminal.
		_, echoes := curEnv.(env.InputEchoer)
		_ = tconn.SetServerEcho(echoes) //nolint:errcheck // best-effort echo negotiation
		motd := renderLoginBanner(curEnv, fsys, home, true, true, sess.RemoteIP)
		if motd != "" {
			_, _ = io.WriteString(rw, motd) //nolint:errcheck // best-effort motd
		}
		h.recordEvent(ctx, sess, "login", "", motd, 0)
		var llmCalls atomic.Int32
		runner.RunInteractive(ctx, fsys, home, rw, onStart, onCmd, h.runnerFallback(sess, curEnv, fsys, home, &llmCalls))
		sess.LLMCalls += int(llmCalls.Load())
		return nil
	}

	var llmCalls atomic.Int32
	var unsupportedCount atomic.Int32
	initEnv := curEnv.InitialEnv(usr.Name)
	if home != "" {
		initEnv["HOME"] = home
		initEnv["PWD"] = home
	}
	if termType := tconn.TermType(); termType != "" {
		initEnv["TERM"] = termType
	}

	// posixShell starts a fresh login shell, as each CALL QP2TERM starts a process.
	posixShell := func(ctx context.Context) int {
		sh := shell.New(fsys, nextSessionPID(curEnv, fsys, sess.SID), home, initEnv)
		defer func() { noteSessionPID(fsys, sh.LastPID()) }()
		sh.Cmds = curEnv.Commands()
		setBash(curEnv, sh, initEnv["SHELL"])
		sh.ExecDelay = curEnv.ExecDelay
		sh.OnCommandStart = onStart
		sh.OnCommand = onCmd
		sh.OnUnsupported = func(kind, detail string) {
			klog.V(2).Infof("session[%s] unsupported shell construct persona=%q host=%q kind=%q detail=%q",
				sess.SID, sess.Env, sess.Hostname, kind, previewText(detail, 256))
			if h.store == nil || unsupportedCount.Add(1) > 64 {
				return
			}
			cmdLine := ""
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
		if w, height := tconn.WindowSize(); w > 0 && height > 0 {
			sh.Resize(w, height)
		}
		sh.SetLoginShell()
		return sh.RunInteractive(ctx, rw, func(cur *shell.Shell) string {
			return curEnv.Prompt(cur.FS.User, cur.Dir)
		})
	}
	defer func() { sess.LLMCalls = int(llmCalls.Load()) }()

	curEnv.LoginDelay(ctx, true)
	if prog, ok := curEnv.(env.TelnetProgram); ok {
		h.recordEvent(ctx, sess, "login", "", "", 0)
		prog.RunTelnet(ctx, env.TelnetSession{
			FS: fsys, Home: home, Term: telnetTerm{rw, tconn},
			OnStart: onStart, OnCmd: onCmd, Shell: posixShell,
		})
		return nil
	}
	motd := renderLoginBanner(curEnv, fsys, home, true, true, sess.RemoteIP)
	if motd != "" {
		_, _ = io.WriteString(rw, motd) //nolint:errcheck // best-effort motd
	}
	h.recordEvent(ctx, sess, "login", "", motd, 0)
	logout := env.RecordLogin(fsys, env.LoginRecord{ID: sess.SID, User: fsys.User, From: sess.RemoteIP, Start: time.Now().UTC()})
	posixShell(ctx)
	logout(time.Now().UTC())
	return nil
}

// telnetTerm is the Telnet client a TelnetProgram drives: reads and writes
// pass through the session's counters and deadlines, while line input, echo
// and terminal details come from the connection.
type telnetTerm struct {
	*countingTelnetRW

	conn *telnet.Conn
}

func (t telnetTerm) ReadLine(maxBytes int, echo bool) (string, error) {
	return t.conn.ReadLine(maxBytes, echo)
}
func (t telnetTerm) SetServerEcho(enabled bool) error { return t.conn.SetServerEcho(enabled) }
func (t telnetTerm) TermType() string                 { return t.conn.TermType() }
func (t telnetTerm) WindowSize() (width, height int)  { return t.conn.WindowSize() }
