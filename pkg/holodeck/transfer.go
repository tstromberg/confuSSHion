package holodeck

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const maxTransfersPerCommand = 32

// transferCollector captures simulated network and file transfers performed
// during a single command so they can be recorded immediately after the
// command event and deduplicated against out-of-band TCP harvesting.
type transferCollector struct {
	mu           sync.Mutex
	batch        transferBatch
	attemptedTCP map[string]bool
}

type transferBatch struct {
	items   []vfs.Transfer
	omitted int
}

func newTransferCollector(fsys *vfs.FS) *transferCollector {
	c := &transferCollector{}
	if fsys != nil {
		fsys.OnTransfer = c.Record
	}
	return c
}

// Record appends t to the pending transfer list and notes any TCP endpoint
// attempted by nc or bash /dev/tcp.
func (c *transferCollector) Record(t vfs.Transfer) {
	if c == nil || t.Tool == "" {
		return
	}
	c.mu.Lock()
	if len(c.batch.items) < maxTransfersPerCommand {
		c.batch.items = append(c.batch.items, t)
	} else {
		c.batch.omitted++
	}
	if t.Tool == "nc" || t.Tool == "bash" {
		if addr := canonicalTCPAddress(t.Target); addr != "" {
			if c.attemptedTCP == nil {
				c.attemptedTCP = make(map[string]bool)
			}
			c.attemptedTCP[addr] = true
		}
	}
	c.mu.Unlock()
}

// Drain returns and clears all transfers recorded since the last Drain.
func (c *transferCollector) Drain() transferBatch {
	if c == nil {
		return transferBatch{}
	}
	c.mu.Lock()
	batch := c.batch
	c.batch = transferBatch{}
	c.mu.Unlock()
	return batch
}

// AttemptedTCP returns a snapshot of canonical host:port endpoints already
// attempted by nc or bash /dev/tcp during this command.
func (c *transferCollector) AttemptedTCP() map[string]bool {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.attemptedTCP) == 0 {
		return nil
	}
	out := make(map[string]bool, len(c.attemptedTCP))
	for k, v := range c.attemptedTCP {
		out[k] = v
	}
	return out
}

// formatTransferEvent encodes t as a compact key=value line matching the
// sensor's http-upload and http-response telemetry conventions.
func formatTransferEvent(t vfs.Transfer) string {
	var b strings.Builder
	fmt.Fprintf(&b, "tool=%s", sanitizeTransferToken(t.Tool))
	if target := strings.TrimSpace(t.Target); target != "" {
		fmt.Fprintf(&b, " target=%s", strconv.Quote(previewText(target, 512)))
	}
	fmt.Fprintf(&b, " rx=%d tx=%d", max(t.Received, 0), max(t.Sent, 0))
	if ms := t.Duration.Round(time.Millisecond).Milliseconds(); ms > 0 {
		fmt.Fprintf(&b, " duration_ms=%d", ms)
	}
	if status := strings.TrimSpace(t.Status); status != "" {
		fmt.Fprintf(&b, " status=%s", strconv.Quote(previewText(status, 160)))
	}
	return b.String()
}

func sanitizeTransferToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unknown"
	}
	var b strings.Builder
	for i := range len(s) {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			b.WriteByte(ch)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func (h *Holodeck) flushTransfers(ctx context.Context, sess *store.Session, batch transferBatch) {
	if h == nil || sess == nil {
		return
	}
	for i, transfer := range batch.items {
		// What a simulated program asked for is not harvested as well, which its
		// server would see as the same request from another program. A redirect
		// it did not follow, a file it only looked at, or a download it was
		// stopped in the middle of still is.
		switch {
		case transfer.Status == vfs.OutboundDisabled, transfer.Status == vfs.TransferAbandoned,
			strings.HasPrefix(transfer.Status, "3"), strings.HasSuffix(transfer.Tool, "-head"):
		default:
			h.markURLFetched(transfer.Target)
		}
		output := formatTransferEvent(transfer)
		if i == len(batch.items)-1 && batch.omitted > 0 {
			output += fmt.Sprintf(" omitted=%d", batch.omitted)
		}
		h.recordEvent(ctx, sess, "xfer", "", output, 0)
	}
}

func (h *Holodeck) recordTransferEvent(ctx context.Context, sess *store.Session, t vfs.Transfer) {
	if h == nil || sess == nil || t.Tool == "" {
		return
	}
	h.recordEvent(ctx, sess, "xfer", "", formatTransferEvent(t), 0)
}

func (h *Holodeck) recordTransferForSID(ctx context.Context, sid string, t vfs.Transfer) {
	if h == nil || sid == "" || t.Tool == "" {
		return
	}
	h.mu.Lock()
	sess := h.activeSessions[sid]
	h.mu.Unlock()
	if sess != nil {
		h.recordTransferEvent(ctx, sess, t)
		return
	}
	if h.store == nil {
		return
	}
	ev := store.Event{
		SID:      sid,
		TS:       time.Now().UTC(),
		Kind:     "xfer",
		Output:   formatTransferEvent(t),
		ExitCode: 0,
	}
	_ = h.store.AppendEvent(context.WithoutCancel(ctx), &ev) //nolint:errcheck // best-effort async telemetry
}
