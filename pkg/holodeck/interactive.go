package holodeck

import (
	"context"
	"io"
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

// ExecInteractive gives a client that came by another way than SSH or
// Telnet, such as kubectl exec -it, a shell on rw until it exits, hangs up
// or ctx ends, recorded as one session. It returns the shell's exit status.
// The sizes of the client's window arrive on resize, which may be nil.
func (h *Holodeck) ExecInteractive(ctx context.Context, req *ExecRequest, rw io.ReadWriter, resize <-chan [2]int) int {
	ss := h.StartServiceSession(ctx, req)
	if ss == nil {
		return 1
	}
	counted := &countingRW{rw: rw}
	defer func() { ss.Close(ctx, counted.rx.Load(), counted.tx.Load()) }()
	sess, curEnv := ss.sess, ss.curEnv
	if _, ok := curEnv.(env.ShellRunner); ok {
		return 1 // such personas run no containers
	}
	if req.HTTPExchange != "" {
		h.recordEvent(ctx, sess, "http", req.LoginCommand, req.HTTPExchange, 0)
	}

	usr, known := curEnv.LookupPersonaUser(ss.user)
	overlay := h.overlayForEnv(ctx, ss.remoteIP, curEnv)
	usr, home := ensureSessionAccount(ss.curBase, overlay, curEnv, usr, known)
	fsys := &vfs.FS{Base: ss.curBase, Over: overlay, User: usr.Name, Group: usr.Group}
	initEnv, cmds, pid := curEnv.InitialEnv(usr.Name), curEnv.Commands(), 0
	dir := home
	shellPath, busyBox := initEnv["SHELL"], ""
	prompt := func(cur *shell.Shell) string { return curEnv.Prompt(cur.FS.User, cur.Dir) }
	if provider, ok := curEnv.(env.ContainerProvider); ok && req.Container != nil {
		if view := provider.ContainerView(fsys, req.Container); view != nil {
			fsys, initEnv, cmds, pid = view.FS, view.Env, view.Commands, view.PID
			home, dir = initEnv["HOME"], req.Container.WorkDir
			if dir == "" {
				dir = "/"
			}
			if view.Shell != "" {
				shellPath, busyBox = view.Shell, view.BusyBox
			}
			prompt = containerPrompt(shellPath, busyBox, initEnv["HOSTNAME"], home)
		}
	}
	initEnv["HOME"], initEnv["PWD"] = home, dir
	if initEnv["TERM"] == "" {
		initEnv["TERM"] = "xterm"
	}
	fsys.SetMeta(env.MetaPeer, sess.RemoteAddr)
	if app := webapp.EntryApp(req.AuthMethod); app != "" {
		fsys.SetMeta(env.MetaEntryApp, app)
	}
	h.bindSessionSampleHooks(ctx, fsys, sess)
	transfers := newTransferCollector(fsys)
	if pid == 0 {
		pid = nextSessionPID(curEnv, fsys, sess.SID)
	}

	sh := shell.NewWithShell(fsys, pid, dir, initEnv, shellPath)
	sh.Cmds = cmds
	setBash(curEnv, sh, shellPath)
	if busyBox != "" {
		sh.BusyBox = busyBox
	}
	sh.ExecDelay = curEnv.ExecDelay
	sh.OnCommandStart = func(cmd string) {
		fsys.Workload().WaitForCPU(ctx, 210*time.Millisecond)
		transfers.Drain()
		h.setActiveCmd(sess.SID, cmd)
		h.notifyCommand(sess, cmd)
	}
	sh.OnCommand = func(cmd, output string, exitCode int) {
		h.clearActiveCmd(sess.SID)
		klog.Infof("session[%s] %s cmd persona=%q host=%q user=%q from=%s exit=%d out=%dB cmd=%q",
			sess.SID, req.AuthMethod, sess.Env, sess.Hostname, sess.User, sess.RemoteIP, exitCode, len(output), previewText(cmd, maxLogPreview))
		h.recordEvent(ctx, sess, "cmd", cmd, output, exitCode)
		h.flushTransfers(ctx, sess, transfers.Drain())
		h.harvestInputTCP(ctx, sess, fsys, cmd, 0, transfers.AttemptedTCP())
		h.harvestInputURLs(ctx, sess, cmd, cmd, 0)
	}
	var llmCalls, unsupported atomic.Int32
	sh.OnUnsupported = func(kind, detail string) {
		if h.store == nil || unsupported.Add(1) > 64 {
			return
		}
		if err := h.store.RecordShellUnsupported(context.WithoutCancel(ctx), &store.ShellUnsupported{
			TS: time.Now().UTC(), SID: sess.SID, Kind: previewText(kind, 128), Detail: previewText(detail, 512),
			Command: previewText(strings.TrimSpace(h.getActiveCmd(sess.SID).cmd), 1024),
		}); err != nil {
			klog.Warningf("session[%s] record shell unsupported: %v", sess.SID, err)
		}
	}
	sh.Unknown = func(cmdCtx context.Context, p *shell.Proc) int {
		return h.handleUnknownProgramEnv(cmdCtx, sess, p, &llmCalls, curEnv)
	}
	h.wireNet(sh, sess)
	defer func() {
		h.clearActiveCmd(sess.SID)
		sess.LLMCalls += int(llmCalls.Load())
	}()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if resize != nil {
		go func() {
			for {
				select {
				case size, ok := <-resize:
					if !ok {
						return
					}
					sh.Resize(size[0], size[1])
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	return sh.RunInteractive(ctx, counted, prompt)
}

// containerPrompt returns the prompt of an image's shell: bash's as Debian
// sets it up, dash's, or that of BusyBox.
func containerPrompt(shellPath, busyBox, hostname, home string) func(*shell.Shell) string {
	return func(cur *shell.Shell) string {
		sign := "$ "
		if cur.FS.User == "root" {
			sign = "# "
		}
		at := cur.Dir
		if rest, ok := strings.CutPrefix(at+"/", home+"/"); ok {
			at = strings.TrimSuffix("~/"+rest, "/")
		}
		switch {
		case strings.HasSuffix(shellPath, "bash"):
			return cur.FS.User + "@" + hostname + ":" + at + sign
		case busyBox == "" && strings.HasPrefix(shellPath, "/bin/"):
			return sign
		default:
			return at + " " + sign
		}
	}
}

// countingRW counts the bytes that pass through it.
type countingRW struct {
	rw     io.ReadWriter
	rx, tx atomic.Int64
}

func (c *countingRW) Read(p []byte) (int, error) {
	n, err := c.rw.Read(p)
	c.rx.Add(int64(n))
	return n, err
}

func (c *countingRW) Write(p []byte) (int, error) {
	n, err := c.rw.Write(p)
	c.tx.Add(int64(n))
	return n, err
}
