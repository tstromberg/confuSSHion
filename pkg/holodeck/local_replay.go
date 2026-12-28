package holodeck

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// LocalReplayStep is one command or one evidence-only upload in a local replay.
type LocalReplayStep struct {
	Command string
	Upload  *HTTPArtifact
}

// ReplayLocal runs an in-process transcript in a fresh persona overlay and
// writes the results to a dedicated local capture database. It takes no network
// address or transport and uses only simulated shell builtins. Uploaded bytes
// are stored as evidence and never passed to the shell.
func ReplayLocal(ctx context.Context, persona env.Persona, captureDB, user string, steps []LocalReplayStep) (sid string, err error) {
	if persona == nil || strings.TrimSpace(captureDB) == "" {
		return "", errors.New("local replay requires a persona and a capture database path")
	}
	st, err := store.Open(ctx, captureDB)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	return New(Config{Env: persona, Store: st}).replayLocal(ctx, user, steps)
}

func (h *Holodeck) replayLocal(ctx context.Context, user string, steps []LocalReplayStep) (string, error) {
	for i, step := range steps {
		if (strings.TrimSpace(step.Command) != "") == (step.Upload != nil) {
			return "", fmt.Errorf("step %d must contain exactly one command or upload", i+1)
		}
	}
	curEnv, base := h.currentEnvAndBase()
	if curEnv == nil {
		return "", errors.New("local replay requires a persona")
	}
	if user = strings.TrimSpace(user); user == "" {
		user = "www-data"
	}
	usr, known := curEnv.LookupPersonaUser(user)
	if usr.Name == "" {
		usr.Name = user
	}
	if usr.Group == "" {
		usr.Group = user
	}
	const method = "http/local-replay"
	sess := &store.Session{
		SID: newNonSSHSID(method), AuthMethod: method, StartTime: time.Now().UTC(),
		Env: h.envNameFor(curEnv), Hostname: h.hostnameFor(curEnv),
		OS: h.osNameFor(curEnv), Arch: h.archFor(curEnv), User: user, AuthUser: user,
		RemoteIP: "127.0.0.1",
	}
	if err := h.store.SaveSession(ctx, sess); err != nil {
		return "", err
	}

	overlay := vfs.NewOverlay(nil)
	home := ensureSessionHome(base, overlay, usr, known)
	fsys := &vfs.FS{Base: base, Over: overlay, User: usr.Name, Group: usr.Group}
	sh := shell.New(fsys, 1400, home, map[string]string{"HOME": home, "PWD": home, "USER": user, "SHELL": "/bin/sh"})
	bg := context.WithoutCancel(ctx)
	replayErr := func() error {
		for _, step := range steps {
			if err := ctx.Err(); err != nil {
				return err
			}
			if sh.Exited {
				break
			}
			if step.Upload != nil {
				sess.RXBytes += int64(len(step.Upload.Data))
				if err := h.recordHTTPArtifact(bg, sess, *step.Upload); err != nil {
					return err
				}
				continue
			}
			combined := &cappedBuffer{max: maxExecCapture}
			sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), combined, combined
			var captureErr error
			act := activeCmd{sid: sess.SID, cmd: step.Command}
			fsys.OnSampleWrite = func(path string, data []byte, appended bool) {
				if overlay.IsStockExecutable(data) {
					return
				}
				// Large appends are one assembled file. Small writes stay immediate
				// so a short redirect is still evidence when the replay ends.
				if appended && len(data) > minSampleBytes {
					h.noteSampleWrite(bg, sess.RemoteIP, overlay, path, data, act, true)
					return
				}
				ts := time.Now().UTC()
				digest, _, err := h.store.PutBlob(bg, data, ts)
				if err == nil {
					err = h.store.RecordSampleRef(bg, &store.SampleRef{
						SHA256: digest, SID: sess.SID, TS: ts, Op: "write",
						Path: path, Command: step.Command,
					})
				}
				captureErr = errors.Join(captureErr, err)
			}
			fsys.OnSampleRead = func(path string, data []byte) {
				h.finishAppendRead(bg, sess.RemoteIP, overlay, path, data, act)
			}
			sess.RXBytes += int64(len(step.Command))
			status := sh.RunCommand(ctx, step.Command)
			output := combined.String()
			sess.TXBytes += int64(len(output))
			if err := errors.Join(captureErr, h.store.AppendEvent(bg, &store.Event{
				SID: sess.SID, TS: time.Now().UTC(), Kind: "cmd",
				Input: step.Command, Output: output, ExitCode: status,
			})); err != nil {
				return err
			}
		}
		return ctx.Err()
	}()
	h.flushSessionAppends(bg, sess.RemoteIP, sess.SID)
	sess.EndTime = time.Now().UTC()
	return sess.SID, errors.Join(replayErr, h.store.SaveSession(bg, sess))
}
