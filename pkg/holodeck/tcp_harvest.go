package holodeck

import (
	"context"
	"io"
	"net"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"k8s.io/klog/v2"
	"mvdan.cc/sh/v3/syntax"
)

const maxTCPCallsPerInput = 4

// harvestInputTCP finds literal outbound nc command lines and reads their
// peer's response out-of-band. The normal nc hook claims successful captures
// first, so this is a fallback for personas that lack nc or reject the command.
func (h *Holodeck) harvestInputTCP(
	ctx context.Context,
	sess *store.Session,
	fsys *vfs.FS,
	text string,
	waitFor time.Duration,
	skip map[string]bool,
) {
	if h == nil || h.net == nil || fsys == nil || fsys.Over == nil || (h.store == nil && h.onSample == nil) {
		return
	}
	calls := extractInputTCPCalls(text)
	if len(calls) == 0 {
		return
	}

	baseCtx := context.WithoutCancel(ctx)
	act := activeCmd{cmd: text}
	remoteIP := ""
	if sess != nil {
		act.sid = sess.SID
		remoteIP = sess.RemoteIP
	}
	over := fsys.Over

	var localWG *waitSignal
	if waitFor > 0 {
		localWG = newWaitSignal()
	}
	for _, call := range calls {
		address := net.JoinHostPort(call.host, call.port)
		if skip[canonicalTCPAddress(address)] {
			continue
		}
		claimedAt, ok := h.claimTCPForFetch(address)
		if !ok {
			continue
		}
		select {
		case h.urlFetchSem <- struct{}{}:
		default:
			h.releaseTCPFetch(address, claimedAt)
			klog.V(1).Infof("tcp-harvest busy; skipping %q", address)
			continue
		}
		h.urlFetchWg.Add(1)
		if localWG != nil {
			localWG.add()
		}
		go func(call ncCall, address string, claimedAt time.Time) {
			defer func() {
				<-h.urlFetchSem
				if localWG != nil {
					localWG.done()
				}
				h.urlFetchWg.Done()
			}()

			captureFS := &vfs.FS{Over: over}
			captureFS.OnSampleWrite = func(p string, data []byte, appended bool) {
				h.noteSampleWrite(baseCtx, remoteIP, over, p, data, act, appended)
			}
			captureFS.OnPartialSample = func(p string, data []byte) {
				cut := act
				cut.partial = true
				h.noteSampleWrite(baseCtx, remoteIP, over, p, data, cut, false)
			}
			captureFS.OnTransfer = func(t vfs.Transfer) {
				h.recordTransferForSID(baseCtx, act.sid, t)
			}
			conn, err := h.openTCP(baseCtx, act.sid, captureFS, "nc-harvest", call.host, call.port)
			if err != nil {
				h.releaseTCPFetch(address, claimedAt)
				return
			}
			_, _ = io.Copy(io.Discard, conn) //nolint:errcheck // Close records whatever arrived
			n := len(conn.received)
			_ = conn.Close() //nolint:errcheck // Close records the sample
			if n <= minSampleBytes {
				h.releaseTCPFetch(address, claimedAt)
			}
		}(call, address, claimedAt)
	}
	if localWG != nil {
		localWG.waitTimeout(waitFor)
	}
}

func (h *Holodeck) markTCPFetched(address string) {
	address = canonicalTCPAddress(address)
	if h == nil || address == "" {
		return
	}
	h.mu.Lock()
	h.fetchedTCP[address] = time.Now().UTC()
	h.mu.Unlock()
}

func (h *Holodeck) claimTCPForFetch(address string) (time.Time, bool) {
	address = canonicalTCPAddress(address)
	if address == "" {
		return time.Time{}, false
	}
	now := time.Now().UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	if prev, ok := h.fetchedTCP[address]; ok && now.Sub(prev) < fetchedURLTTL {
		return time.Time{}, false
	}
	if len(h.fetchedTCP) >= maxFetchedURLCache {
		cutoff := now.Add(-fetchedURLTTL)
		for key, ts := range h.fetchedTCP {
			if ts.Before(cutoff) {
				delete(h.fetchedTCP, key)
			}
		}
		if len(h.fetchedTCP) >= maxFetchedURLCache {
			clear(h.fetchedTCP)
		}
	}
	h.fetchedTCP[address] = now
	return now, true
}

func (h *Holodeck) releaseTCPFetch(address string, claimedAt time.Time) {
	address = canonicalTCPAddress(address)
	h.mu.Lock()
	if h.fetchedTCP[address].Equal(claimedAt) {
		delete(h.fetchedTCP, address)
	}
	h.mu.Unlock()
}

func canonicalTCPAddress(address string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil || host == "" || port == "" {
		return ""
	}
	return net.JoinHostPort(strings.ToLower(host), port)
}

// extractInputTCPCalls returns literal nc connect-mode calls from a shell
// command. Dynamic $host/$port expressions remain with the authentic simulator.
func extractInputTCPCalls(text string) []ncCall {
	seen := make(map[string]bool)
	var calls []ncCall
	walkLiteralCalls(text, func(name string, args []string) bool {
		if !isNetcatName(name) {
			return true
		}
		parsed, ok := parseNC(args)
		if !ok {
			return true
		}
		address := canonicalTCPAddress(net.JoinHostPort(parsed.host, parsed.port))
		if address != "" && !seen[address] {
			seen[address] = true
			calls = append(calls, parsed)
		}
		return len(calls) < maxTCPCallsPerInput
	})
	return calls
}

// walkLiteralCalls calls fn, until it returns false, with the name and
// arguments of each program text runs whose words are all literal.
func walkLiteralCalls(text string, fn func(name string, args []string) bool) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil {
		return
	}
	more := true
	syntax.Walk(f, func(n syntax.Node) bool {
		if !more || n == nil {
			return false
		}
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		argv := make([]string, 0, len(call.Args))
		for _, word := range call.Args {
			lit := word.Lit()
			if lit == "" {
				return true
			}
			argv = append(argv, lit)
		}
		more = fn(netTool(argv[0], argv))
		return more
	})
}

func portableBase(name string) string {
	return strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(name, `\`, "/"))), ".exe")
}

func isNetcatName(name string) bool {
	switch name {
	case "nc", "ncat", "netcat", "nc.openbsd", "nc.traditional":
		return true
	default:
		return false
	}
}
