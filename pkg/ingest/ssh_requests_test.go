package ingest

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// TestBusyConnectionIsNotLoadedWhole covers a bot that pushed a file through
// well over a thousand exec requests on one connection. Each of its sessions
// used to load every request, which pinned a sensor at its memory limit.
func TestBusyConnectionIsNotLoadedWhole(t *testing.T) {
	ctx := t.Context()
	s, st, _ := newBacklogShipper(t)
	saveSessions(ctx, t, st, 1)
	const requests, size = 1000, 30 << 10
	for i := range requests {
		blob := fmt.Sprintf("%04d ", i) + strings.Repeat("A", size)
		if err := st.RecordSSHRequest(ctx, "conn-sess-000", "exec", blob, []byte(blob), true); err != nil {
			t.Fatalf("record ssh request: %v", err)
		}
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	bundle, err := s.buildSessionBundle(ctx, "sess-000")
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("buildSessionBundle() error = %v", err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > requests*size {
		t.Errorf("building the bundle allocated %d bytes, want under %d", got, requests*size)
	}
	reqs := bundle.SSHRequests
	if len(reqs) < 2 || len(reqs) > 2*sshRequestEnds {
		t.Fatalf("kept %d requests, want some from each end", len(reqs))
	}
	first, last := reqs[0], reqs[len(reqs)-1]
	if !strings.HasPrefix(first.Value, "0000 ") || !strings.HasPrefix(last.Value, "0999 ") {
		t.Errorf("kept requests %.4q to %.4q, want 0000 to 0999", first.Value, last.Value)
	}
	for _, field := range []string{first.Value, first.Payload} {
		if len(field) > maxSSHRequestBytes || !strings.HasSuffix(field, "[truncated]...") {
			t.Errorf("field of %d bytes ends %q, want it cut and marked", len(field), field[max(0, len(field)-20):])
		}
	}
}
