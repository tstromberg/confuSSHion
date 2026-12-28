package holodeck

import (
	"bytes"
	"context"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// pendingAppend is the latest contents of a file built by appends that nobody
// has read yet. echo '...' >> .k writes each chunk as its own file; keeping
// only this buffer stores the finished payload once.
type pendingAppend struct {
	ov   *vfs.Overlay
	data []byte
	act  activeCmd
	ip   string
	path string
}

func appendKey(remoteIP, path string) string {
	return remoteIP + "\x00" + path
}

// noteSampleWrite stores a full write immediately. An append that only extends
// an unread file replaces the buffer instead, so the sample is the final bytes.
func (h *Holodeck) noteSampleWrite(ctx context.Context, remoteIP string, ov *vfs.Overlay, p string, data []byte, act activeCmd, appended bool) {
	if !appended {
		if prev, ok := h.dropAppend(remoteIP, p); ok && !bytes.Equal(prev.data, data) {
			h.recordFinished(ctx, prev)
		}
		if len(data) > minSampleBytes {
			h.recordSampleWrite(ctx, remoteIP, ov, p, data, act)
		}
		return
	}
	if finished, ok := h.stageAppend(remoteIP, ov, p, data, act); ok {
		h.recordFinished(ctx, finished)
	}
}

// stageAppend keeps the latest unread append. A write that does not extend
// that buffer finishes the previous payload.
func (h *Holodeck) stageAppend(remoteIP string, ov *vfs.Overlay, p string, data []byte, act activeCmd) (pendingAppend, bool) {
	h.appendMu.Lock()
	defer h.appendMu.Unlock()
	if h.appends == nil {
		h.appends = make(map[string]*pendingAppend)
	}
	key := appendKey(remoteIP, p)
	prev := h.appends[key]
	switch {
	case prev != nil && bytes.Equal(prev.data, data):
		return pendingAppend{}, false
	case prev != nil && len(data) > len(prev.data) && bytes.HasPrefix(data, prev.data):
		prev.data = bytes.Clone(data)
		prev.act = act
		prev.ov = ov
		return pendingAppend{}, false
	default:
		var finished pendingAppend
		ok := false
		if prev != nil {
			finished = *prev
			ok = true
			delete(h.appends, key)
		}
		if len(data) > minSampleBytes {
			h.appends[key] = &pendingAppend{
				ov: ov, data: bytes.Clone(data), act: act, ip: remoteIP, path: p,
			}
		}
		return finished, ok
	}
}

func (h *Holodeck) dropAppend(remoteIP, p string) (pendingAppend, bool) {
	h.appendMu.Lock()
	defer h.appendMu.Unlock()
	key := appendKey(remoteIP, p)
	prev := h.appends[key]
	if prev == nil {
		return pendingAppend{}, false
	}
	delete(h.appends, key)
	return *prev, true
}

// finishAppendRead stores the assembled append, then records the read against
// it. The write keeps the command that produced the bytes.
func (h *Holodeck) finishAppendRead(ctx context.Context, remoteIP string, ov *vfs.Overlay, p string, data []byte, act activeCmd) {
	if prev, ok := h.dropAppend(remoteIP, p); ok {
		if len(data) > len(prev.data) && bytes.HasPrefix(data, prev.data) {
			prev.data = data
		}
		h.recordFinished(ctx, prev)
	}
	if len(data) <= minSampleBytes || ov.IsStockExecutable(data) {
		return
	}
	h.recordSampleRead(ctx, remoteIP, p, data, act)
}

// flushAppends stores every unread append assembly for remoteIP. It is kept
// for explicit cleanup; session finalization should use flushSessionAppends so
// one concurrent session cannot drain another session's pending writes.
func (h *Holodeck) flushAppends(ctx context.Context, remoteIP string) {
	h.flushAppendsFor(ctx, remoteIP, "")
}

// flushSessionAppends stores only unread append assemblies owned by sid.
func (h *Holodeck) flushSessionAppends(ctx context.Context, remoteIP, sid string) {
	h.flushAppendsFor(ctx, remoteIP, sid)
}

func (h *Holodeck) flushAppendsFor(ctx context.Context, remoteIP, sid string) {
	h.appendMu.Lock()
	var batch []pendingAppend
	for key, pending := range h.appends {
		if pending.ip == remoteIP && (sid == "" || pending.act.sid == sid) {
			batch = append(batch, *pending)
			delete(h.appends, key)
		}
	}
	h.appendMu.Unlock()
	for i := range batch {
		h.recordFinished(ctx, batch[i])
	}
}

func (h *Holodeck) recordFinished(ctx context.Context, pending pendingAppend) {
	if pending.ov == nil || len(pending.data) <= minSampleBytes {
		return
	}
	h.recordSampleWrite(ctx, pending.ip, pending.ov, pending.path, pending.data, pending.act)
}
