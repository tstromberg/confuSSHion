package ingest

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/store"
)

// fakeMaster accepts uploads under the real master's size cap. Sessions listed
// in refuse get that status instead.
type fakeMaster struct {
	refuse   map[string]int
	accepted map[string]SessionBundle
	requests []int64 // local IDs, in arrival order
	attempts int
	tries    int
}

func (m *fakeMaster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	gzr, err := gzip.NewReader(http.MaxBytesReader(w, r.Body, MaxPayloadBytes))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	dec := json.NewDecoder(io.LimitReader(gzr, MaxPayloadBytes+1))
	switch r.URL.Path {
	case "/api/v1/ingest/session":
		m.tries++
		var b SessionBundle
		if err = dec.Decode(&b); err != nil {
			break
		}
		if code := m.refuse[b.SID]; code != 0 {
			http.Error(w, "refused", code)
			return
		}
		m.accepted[b.SID] = b
	case "/api/v1/ingest/requests":
		var b RequestBatch
		if err = dec.Decode(&b); err != nil {
			break
		}
		for i := range b.Records {
			m.requests = append(m.requests, b.Records[i].LocalID)
		}
	case "/api/v1/ingest/auth":
		var b AuthBatch
		if err = dec.Decode(&b); err != nil {
			break
		}
		m.attempts += len(b.Attempts)
	default:
	}
	if err != nil {
		http.Error(w, "decode json: "+err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func newBacklogShipper(t *testing.T) (*Shipper, *store.Store, *fakeMaster) {
	t.Helper()
	st, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	m := &fakeMaster{refuse: make(map[string]int), accepted: make(map[string]SessionBundle)}
	client := NewClient("http://master.test", "tok")
	client.HTTP = &http.Client{Transport: handlerTransport{h: m}}
	client.BaseBackoff = time.Millisecond
	return NewShipper(st, client, "sensor-a", "lark", "Multics", "dps8m"), st, m
}

// saveSessions stores n ended sessions named sess-000 onward, oldest first.
func saveSessions(ctx context.Context, t *testing.T, st *store.Store, n int) {
	t.Helper()
	start := time.Now().UTC().Truncate(time.Second).Add(-24 * time.Hour)
	for i := range n {
		sid := fmt.Sprintf("sess-%03d", i)
		at := start.Add(time.Duration(i) * time.Minute)
		if err := st.SaveSession(ctx, &store.Session{
			SID: sid, RemoteIP: "203.0.113.42", RemoteAddr: "203.0.113.42:5", LocalAddr: "10.0.0.1:22",
			StartTime: at, EndTime: at.Add(time.Second),
		}); err != nil {
			t.Fatalf("save session: %v", err)
		}
		if err := st.LinkSessionConnection(ctx, sid, "conn-"+sid); err != nil {
			t.Fatalf("link connection: %v", err)
		}
	}
}

func unsynced(ctx context.Context, t *testing.T, st *store.Store) []string {
	t.Helper()
	sids, err := st.ListUnsyncedSessions(ctx, 1000)
	if err != nil {
		t.Fatalf("ListUnsyncedSessions: %v", err)
	}
	return sids
}

func TestRejectedSessionsDoNotBlockTheQueue(t *testing.T) {
	// More rejections than one batch holds must not hide the sessions behind them.
	const rejected = sessionBatchLimit + 8
	for _, code := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusRequestEntityTooLarge} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			ctx := t.Context()
			s, st, m := newBacklogShipper(t)
			saveSessions(ctx, t, st, rejected+5)
			for i := range rejected {
				m.refuse[fmt.Sprintf("sess-%03d", i)] = code
			}

			s.SyncOnce(ctx)
			if len(m.accepted) != 5 {
				t.Errorf("accepted %d sessions behind the rejected ones, want 5", len(m.accepted))
			}
			if got := unsynced(ctx, t, st); len(got) != rejected {
				t.Errorf("%d sessions left unsynced, want the %d rejected ones", len(got), rejected)
			}

			tries := m.tries
			s.SyncOnce(ctx)
			if m.tries != tries {
				t.Errorf("retried %d rejected sessions at once, want them deferred", m.tries-tries)
			}

			// Once the wait is over and the master relents, nothing is lost.
			clear(m.refuse)
			for sid := range s.deferred {
				s.deferred[sid] = time.Now().Add(-deferredRetryInterval)
			}
			s.SyncOnce(ctx)
			if got := unsynced(ctx, t, st); len(got) != 0 || len(s.deferred) != 0 {
				t.Errorf("after retry: unsynced %v, %d deferred; want none", got, len(s.deferred))
			}
		})
	}
}

func TestMasterFailureEndsThePass(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusBadGateway} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			ctx := t.Context()
			s, st, m := newBacklogShipper(t)
			saveSessions(ctx, t, st, 3)
			m.refuse["sess-000"] = code
			s.SyncOnce(ctx)
			if len(m.accepted) != 0 || len(s.deferred) != 0 {
				t.Errorf("accepted %d, deferred %d; want the pass to stop at the first failure", len(m.accepted), len(s.deferred))
			}
		})
	}
}

func TestOversizedSessionsAreTrimmedToFit(t *testing.T) {
	ctx := t.Context()
	s, st, m := newBacklogShipper(t)
	saveSessions(ctx, t, st, 3)
	now := time.Now().UTC()

	// sess-000: control bytes, which JSON escapes to six times their size.
	for i := range 40 {
		if err := st.AppendEvent(ctx, &store.Event{
			SID: "sess-000", TS: now, Kind: "cmd", Input: fmt.Sprintf("%d", i) + strings.Repeat("\x01", 60<<10),
		}); err != nil {
			t.Fatalf("append event: %v", err)
		}
	}
	// sess-001: an upload pushed through exec requests.
	for i := range 200 {
		blob := fmt.Sprintf("%03d ", i) + strings.Repeat("A", 30<<10)
		if err := st.RecordSSHRequest(ctx, "conn-sess-001", "exec", blob, []byte(blob), true); err != nil {
			t.Fatalf("record ssh request: %v", err)
		}
	}

	s.SyncOnce(ctx)
	if got := unsynced(ctx, t, st); len(got) != 0 {
		t.Fatalf("unsynced after one pass: %v", got)
	}
	events := m.accepted["sess-000"].Events
	gap := slices.IndexFunc(events, func(ev Event) bool { return ev.Kind == "omitted" })
	if gap < 1 || gap == len(events)-1 {
		t.Fatalf("gap marker at %d of %d events, want events on both sides", gap, len(events))
	}
	if first, last := events[0].Input, events[len(events)-1].Input; !strings.HasPrefix(first, "0\x01") || !strings.HasPrefix(last, "39\x01") {
		t.Errorf("trimming lost the first or last event: got %.3q and %.3q", first, last)
	}
	if want := fmt.Sprintf("[%d events omitted]\n", 40-(len(events)-1)); events[gap].Output != want {
		t.Errorf("gap marker = %q, want %q", events[gap].Output, want)
	}
	reqs := m.accepted["sess-001"].SSHRequests
	if len(reqs) < 2 || len(reqs) >= 200 {
		t.Fatalf("kept %d of 200 ssh requests, want some from each end", len(reqs))
	}
	if first, last := reqs[0].Value, reqs[len(reqs)-1].Value; !strings.HasPrefix(first, "000 ") || !strings.HasPrefix(last, "199 ") {
		t.Errorf("trimming lost the first or last request: got %.4q and %.4q", first, last)
	}
}

func TestHeadTail(t *testing.T) {
	items := []int{1, 2, 3, 4, 5, 6, 7, 8} // two bytes each, with the comma
	for _, tc := range []struct {
		budget     int
		head, tail []int
	}{
		{0, nil, nil},
		{2, nil, []int{8}},
		{8, []int{1, 2}, []int{7, 8}},
		{10, []int{1, 2}, []int{6, 7, 8}},
		{16, []int{1, 2, 3, 4}, []int{5, 6, 7, 8}},
		{99, items, nil},
	} {
		head, tail := headTail(items, tc.budget)
		if !slices.Equal(head, tc.head) || !slices.Equal(tail, tc.tail) {
			t.Errorf("headTail(budget %d) = %v, %v; want %v, %v", tc.budget, head, tail, tc.head, tc.tail)
		}
	}
}

func TestOutputBudgetReachesBothEnds(t *testing.T) {
	reply := strings.Repeat("x", MaxEventOutputBytes)
	for _, n := range []int{20, 21} {
		events := make([]store.Event, n)
		for i := range events {
			events[i] = store.Event{Kind: "cmd", Input: "id", Output: reply}
		}
		got := uploadedEvents(events)
		if got[0].Output != reply || got[n-1].Output != reply {
			t.Errorf("%d events: first or last reply was dropped", n)
		}
		if got[n/2].Output != "" {
			t.Errorf("%d events: middle reply kept past the output budget", n)
		}
	}
}

func TestRepeatedSampleRefsCollapse(t *testing.T) {
	ctx := t.Context()
	s, st, m := newBacklogShipper(t)
	saveSessions(ctx, t, st, 1)
	now := time.Now().UTC()
	digest, _, err := st.PutBlob(ctx, []byte("#!/bin/sh\n# an installer that reads itself line by line\n"), now)
	if err != nil {
		t.Fatalf("put blob: %v", err)
	}
	for _, op := range []string{"write", "read", "read", "read", "exec", "read"} {
		if err := st.RecordSampleRef(ctx, &store.SampleRef{
			SHA256: digest, SID: "sess-000", TS: now, Op: op, Path: "/root/agent.sh", Command: "sh agent.sh",
		}); err != nil {
			t.Fatalf("record sample ref: %v", err)
		}
	}

	s.SyncOnce(ctx)
	var ops []string
	for _, sm := range m.accepted["sess-000"].Samples {
		ops = append(ops, sm.Op)
	}
	if want := []string{"write", "read", "exec"}; !slices.Equal(ops, want) {
		t.Errorf("uploaded sample ops %v, want %v", ops, want)
	}
}

func appendRequests(ctx context.Context, t *testing.T, st *store.Store, n, bodyBytes int) {
	t.Helper()
	for range n {
		if err := st.AppendRequestRecord(ctx, &store.RequestRecord{
			Protocol: "http", RemoteAddr: "203.0.113.42:5", Method: "POST", Target: "/", Body: make([]byte, bodyBytes),
		}); err != nil {
			t.Fatalf("append request record: %v", err)
		}
	}
}

func TestBacklogsTakeTurns(t *testing.T) {
	ctx := t.Context()
	s, st, m := newBacklogShipper(t)
	s.backlogSlice = time.Nanosecond // one batch of each kind per pass
	const sessions, requests, attempts = 2*sessionBatchLimit + 1, 3*requestBatchLimit + 1, authBatchLimit + 1
	saveSessions(ctx, t, st, sessions)
	appendRequests(ctx, t, st, requests, 1)
	for range attempts {
		if err := st.RecordAuth(ctx, &store.AuthAttempt{RemoteIP: "203.0.113.42", User: "root", Method: "password"}); err != nil {
			t.Fatalf("record auth: %v", err)
		}
	}

	s.SyncOnce(ctx)
	if len(m.accepted) != sessionBatchLimit || len(m.requests) != requestBatchLimit || m.attempts != authBatchLimit {
		t.Errorf("first pass sent %d sessions, %d requests, %d attempts; want one batch of each",
			len(m.accepted), len(m.requests), m.attempts)
	}

	// A pass that leaves work behind asks for another, and the last one does not.
	passes := 1
	for len(s.wake) > 0 {
		<-s.wake
		s.SyncOnce(ctx)
		passes++
		if passes > 10 {
			t.Fatal("still asking for passes with nothing left to send")
		}
	}
	if len(m.accepted) != sessions || len(m.requests) != requests || m.attempts != attempts {
		t.Errorf("after %d passes sent %d sessions, %d requests, %d attempts; want %d, %d, %d",
			passes, len(m.accepted), len(m.requests), m.attempts, sessions, requests, attempts)
	}
}

func TestLargeRequestsAreSplitAcrossBatches(t *testing.T) {
	ctx := t.Context()
	s, st, m := newBacklogShipper(t)
	const n = 7
	appendRequests(ctx, t, st, n, 1<<20)
	s.SyncOnce(ctx)
	if len(m.requests) != n || !slices.IsSorted(m.requests) || len(slices.Compact(m.requests)) != n {
		t.Errorf("master got request records %v, want each of %d once, in order", m.requests, n)
	}
}
