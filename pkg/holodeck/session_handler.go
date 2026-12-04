package holodeck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
	"golang.org/x/term"
	"k8s.io/klog/v2"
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
	buf bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if rem := b.max - b.buf.Len(); rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string { return b.buf.String() }

// Handler handles incoming SSH sessions (both interactive PTY shells and
// single-command exec requests).
func (h *Holodeck) Handler(session ssh.Session) error {
	ctx := session.Context()
	fullSID := session.Context().SessionID()
	sid := fullSID
	if len(sid) > 12 {
		sid = sid[:12]
	}
	authRec := h.popAuthRecord(fullSID)
	remoteAddr := session.RemoteAddr().String()
	remoteIP := hostIP(remoteAddr)
	localAddr := session.LocalAddr().String()
	loginCmd := strings.Join(session.Command(), " ")

	sess := &store.Session{
		SID:          sid,
		Env:          h.nc.OS,
		Hostname:     h.hostname(),
		OS:           h.osName(),
		Arch:         h.arch(),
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

	klog.Infof("session[%s] opened user=%q from=%s method=%s client=%q cmd=%q",
		sid, sess.User, remoteAddr, sess.AuthMethod, sess.ClientVersion, loginCmd)

	if h.store != nil {
		if err := h.store.SaveSession(ctx, sess); err != nil {
			klog.Errorf("save session start %s: %v", sid, err)
		}
	}

	defer func() {
		sess.EndTime = time.Now().UTC()
		klog.Infof("session[%s] closed user=%q from=%s duration=%s events=%d llm_calls=%d",
			sid, sess.User, remoteAddr, sess.EndTime.Sub(sess.StartTime).Round(time.Millisecond), len(sess.Events), sess.LLMCalls)
		if h.store != nil {
			if err := h.store.SaveSession(context.WithoutCancel(ctx), sess); err != nil {
				klog.Errorf("save session end %s: %v", sid, err)
			}
		}
		if h.onSessionEnd != nil {
			h.onSessionEnd(sess)
		}
	}()

	if h.solaris != nil {
		return h.handleSolaris(ctx, session, sess)
	}
	return h.handleLegacyLLM(ctx, session, sess)
}

func (h *Holodeck) hostname() string {
	if h.solaris != nil {
		return h.solaris.Config.Hostname
	}
	if h.p != nil {
		return h.p.Hostname()
	}
	return h.nc.Hostname
}

func (h *Holodeck) osName() string {
	if h.solaris != nil {
		return "Oracle Solaris 11.2 SPARC"
	}
	if h.p != nil {
		return h.p.Name()
	}
	return h.nc.OS
}

func (h *Holodeck) arch() string {
	if h.solaris != nil {
		return h.solaris.Hardware.Arch
	}
	if h.p != nil {
		return h.p.Arch()
	}
	return h.nc.Arch
}

// handleSolaris runs a deterministic bash/ksh93 session over the per-IP
// Solaris 11.2 VFS, delegating unimplemented binaries/scripts to the guarded
// LLM fallback.
func (h *Holodeck) handleSolaris(ctx context.Context, session ssh.Session, sess *store.Session) error {
	overlay := h.overlayFor(ctx, sess.RemoteIP)
	usr, ok := h.solaris.LookupUser(session.User())
	home := usr.Home
	if !ok {
		home = "/tmp"
	}
	fsys := &vfs.FS{
		Base:  h.solaris.Base,
		Over:  overlay,
		User:  usr.Name,
		Group: usr.Group,
	}

	// Legacy `scp -t` / `scp -f` over SSH exec shares the exact same per-IP VFS.
	if scpArgs, isSCP := xfer.IsServerSCP(session.Command()); isSCP {
		h.setActiveCmd(sess.RemoteIP, sess.SID, sess.LoginCommand)
		h.notifyCommand(sess, sess.LoginCommand)
		status := xfer.ServeSCP(fsys, home, scpArgs, session)
		klog.Infof("session[%s] scp user=%q from=%s exit=%d cmd=%q", sess.SID, sess.User, sess.RemoteIP, status, sess.LoginCommand)
		h.recordEvent(ctx, sess, "scp", sess.LoginCommand, "", status)
		return session.Exit(status)
	}

	var llmCalls atomic.Int32
	sh := shell.New(fsys, 1200, home, h.solaris.InitialEnv(usr.Name))
	sh.Stdin = session
	sh.Stdout = session
	sh.Stderr = session.Stderr()
	sh.Cmds = h.solaris.Commands()
	sh.ExecDelay = solaris11.ExecDelay
	sh.OnCommandStart = func(cmd string) {
		h.setActiveCmd(sess.RemoteIP, sess.SID, cmd)
		klog.Infof("session[%s] cmd start user=%q from=%s cmd=%q", sess.SID, sess.User, sess.RemoteIP, cmd)
		h.notifyCommand(sess, cmd)
	}
	sh.OnCommand = func(cmd, output string, exitCode int) {
		klog.Infof("session[%s] cmd user=%q from=%s exit=%d cmd=%q", sess.SID, sess.User, sess.RemoteIP, exitCode, cmd)
		h.recordEvent(ctx, sess, "cmd", cmd, output, exitCode)
	}
	sh.Unknown = func(cmdCtx context.Context, p *shell.Proc) int {
		return h.handleUnknownProgram(cmdCtx, sess, p, &llmCalls)
	}

	var status int
	if sess.LoginCommand != "" {
		solaris11.LoginDelay(ctx, false)
		outBuf := &cappedBuffer{max: maxExecCapture}
		errBuf := &cappedBuffer{max: maxExecCapture}
		sh.Stdout = io.MultiWriter(session, outBuf)
		sh.Stderr = io.MultiWriter(session.Stderr(), errBuf)
		status = sh.RunCommand(ctx, sess.LoginCommand)
		klog.Infof("session[%s] exec user=%q from=%s exit=%d cmd=%q", sess.SID, sess.User, sess.RemoteIP, status, sess.LoginCommand)
		h.recordEvent(ctx, sess, "cmd", sess.LoginCommand, outBuf.String()+errBuf.String(), status)
	} else {
		solaris11.LoginDelay(ctx, true)
		_, _ = io.WriteString(session, h.solaris.MOTD) //nolint:errcheck // best-effort motd
		h.recordEvent(ctx, sess, "login", "", h.solaris.MOTD, 0)
		status = sh.RunInteractive(ctx, session, func(cur *shell.Shell) string {
			return h.solaris.Prompt(cur.FS.User, cur.Dir)
		})
	}
	sess.LLMCalls = int(llmCalls.Load())
	return session.Exit(status)
}

// SFTPHandler serves the SFTP subsystem (used by `sftp` and OpenSSH 9+ `scp`)
// against the same per-IP VFS overlay as shell sessions.
func (h *Holodeck) SFTPHandler(session ssh.Session) {
	if h.solaris == nil {
		_ = session.Exit(1) //nolint:errcheck // best-effort exit on unsupported persona
		return
	}
	ctx := session.Context()
	fullSID := ctx.SessionID()
	sid := fullSID
	if len(sid) > 12 {
		sid = sid[:12]
	}
	authRec := h.popAuthRecord(fullSID)
	remoteAddr := session.RemoteAddr().String()
	remoteIP := hostIP(remoteAddr)
	sess := &store.Session{
		SID:          sid,
		Env:          h.nc.OS,
		Hostname:     h.hostname(),
		OS:           h.osName(),
		Arch:         h.arch(),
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
	klog.Infof("session[%s] sftp opened user=%q from=%s method=%s", sid, sess.User, remoteAddr, sess.AuthMethod)
	if h.store != nil {
		if err := h.store.SaveSession(ctx, sess); err != nil {
			klog.Errorf("save sftp session start %s: %v", sid, err)
		}
	}
	defer func() {
		sess.EndTime = time.Now().UTC()
		klog.Infof("session[%s] sftp closed user=%q from=%s duration=%s",
			sid, sess.User, remoteAddr, sess.EndTime.Sub(sess.StartTime).Round(time.Millisecond))
		if h.store != nil {
			if err := h.store.SaveSession(context.WithoutCancel(ctx), sess); err != nil {
				klog.Errorf("save sftp session end %s: %v", sid, err)
			}
		}
	}()

	h.setActiveCmd(remoteIP, sid, "sftp")
	overlay := h.overlayFor(ctx, remoteIP)
	usr, ok := h.solaris.LookupUser(session.User())
	home := usr.Home
	if !ok {
		home = "/tmp"
	}
	fsys := &vfs.FS{
		Base:  h.solaris.Base,
		Over:  overlay,
		User:  usr.Name,
		Group: usr.Group,
	}
	if err := xfer.ServeSFTP(fsys, home, session); err != nil {
		klog.Errorf("session[%s] sftp error from=%s: %v", sid, remoteIP, err)
		h.recordEvent(ctx, sess, "sftp", "sftp", err.Error(), 1)
		return
	}
	h.recordEvent(ctx, sess, "sftp", "sftp", "", 0)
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
	sess.Events = append(sess.Events, ev)
	if h.store != nil {
		if err := h.store.AppendEvent(context.WithoutCancel(ctx), &ev); err != nil {
			klog.Errorf("append event %s: %v", sess.SID, err)
		}
	}
}

// handleLegacyLLM serves personalities that do not yet have a VFS base image.
func (h *Holodeck) handleLegacyLLM(ctx context.Context, session ssh.Session, sess *store.Session) error {
	if h.p == nil {
		return fmt.Errorf("unknown personality: %q", h.nc.OS)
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
		RoleDescription: h.nc.RoleDescription,
		PromptHints:     h.p.Hints(),
		Environ:         session.Environ(),
	}

	var resp *Response
	var err error
	shellPrompt := h.p.ShellPrompt()

	if len(session.Command()) == 0 {
		resp, err = h.hallucinate(ctx, execTmpl("welcome", state))
		if err == nil && resp != nil && shellPrompt == "" {
			shellPrompt = resp.ShellPrompt
		}
	} else {
		cmd := sess.LoginCommand
		h.notifyCommand(sess, cmd)
		baseCmd := filepath.Base(session.Command()[0])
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
	if len(session.Command()) > 0 {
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

		if baseCmd == "exit" || baseCmd == "logout" || baseCmd == "reboot" || baseCmd == "shutdown" || cmd == "kill -9 -1" {
			break
		}
	}
	return nil
}

func (h *Holodeck) notifyCommand(sess *store.Session, cmd string) {
	if h.onCommand != nil && strings.TrimSpace(cmd) != "" {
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
