package store

import (
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/progress"
)

func TestSessionProgressBackfillAndStaleRevision(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	makeBundle := func(sid, command string, start time.Time) *ingest.SessionBundle {
		return &ingest.SessionBundle{Sensor: "progress", SID: sid, Env: "test", Hostname: "host", User: "root", AuthMethod: "password", RemoteIP: "198.51.100.7", StartTime: start, EndTime: start.Add(time.Second), Events: []ingest.Event{{Kind: "cmd", Input: command, TS: start, ExitCode: 0}}}
	}
	id, _, err := st.IngestSession(ctx, makeBundle("one", "uname -a", now))
	if err != nil {
		t.Fatal(err)
	}
	pending, err := st.ListPendingProgress(ctx, 1, 0)
	if err != nil || len(pending) != 1 || pending[0].SessionID != id {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	old := pending[0]
	if saved, err := st.SaveSessionProgress(ctx, id, old.Revision, progress.Claims{}); err != nil || !saved {
		t.Fatalf("save = %v, %v", saved, err)
	}
	assessment, err := st.GetSessionProgress(ctx, id)
	if err != nil || assessment == nil || assessment.Score != 1 {
		t.Fatalf("assessment = %+v, %v", assessment, err)
	}
	merged, _, err := st.IngestSession(ctx, makeBundle("two", "id", now.Add(10*time.Second)))
	if err != nil || merged != id {
		t.Fatalf("merge = %q, %v", merged, err)
	}
	if assessment, err := st.GetSessionProgress(ctx, id); err != nil || assessment != nil {
		t.Fatalf("stale assessment visible: %+v, %v", assessment, err)
	}
	if saved, err := st.SaveSessionProgress(ctx, id, old.Revision, progress.Claims{}); err != nil || saved {
		t.Fatalf("stale save = %v, %v", saved, err)
	}
	pending, err = st.ListPendingProgress(ctx, 1, 0)
	if err != nil || len(pending) != 1 || pending[0].Revision == old.Revision {
		t.Fatalf("pending after merge = %+v, %v", pending, err)
	}
	if saved, err := st.SaveSessionProgress(ctx, id, pending[0].Revision, progress.Claims{}); err != nil || !saved {
		t.Fatalf("save updated session = %v, %v", saved, err)
	}
	assessment, err = st.GetSessionProgress(ctx, id)
	if err != nil || assessment == nil || assessment.Score != 2 {
		t.Fatalf("updated assessment = %+v, %v", assessment, err)
	}
	bots, err := st.ListPersonalitiesPage(ctx, "newest", 10, 0)
	if err != nil || len(bots) != 1 || bots[0].ProgressScore == nil || *bots[0].ProgressScore != 2 || bots[0].ProgressSessionID != id {
		t.Fatalf("personality progress = %+v, %v", bots, err)
	}
}

func TestProgressDoesNotTrustCachedLLMFallbacks(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Add(-time.Minute)
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "cached", SID: "cached", User: "root", AuthMethod: "password", StartTime: now, EndTime: now.Add(time.Second),
		Events:       []ingest.Event{{Kind: "cmd", Input: "unknown-command", TS: now, ExitCode: 0}},
		LLMFallbacks: []ingest.LLMFallback{{Path: "unknown-command", Command: "unknown-command", Cached: true, TS: now}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := st.ListPendingProgress(ctx, 1, 0)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	if saved, err := st.SaveSessionProgress(ctx, id, pending[0].Revision, progress.Claims{}); err != nil || !saved {
		t.Fatalf("save = %v, %v", saved, err)
	}
	a, err := st.GetSessionProgress(ctx, id)
	if err != nil || a == nil || a.Score != 0 || len(a.Unknown) != 1 || a.Unknown[0] != "action_outcomes" {
		t.Fatalf("cached fallback was scored: %+v, %v", a, err)
	}
}

func TestLocalProgressSurvivesModelFailure(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Add(-time.Minute)
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{Sensor: "local", SID: "local", AuthMethod: "password", StartTime: now, EndTime: now.Add(time.Second), Events: []ingest.Event{{Kind: "cmd", Input: "id", TS: now}}})
	if err != nil {
		t.Fatal(err)
	}
	local, err := st.ListPendingProgress(ctx, 1, 0)
	if err != nil || len(local) != 1 {
		t.Fatalf("local queue = %+v, %v", local, err)
	}
	if ok, err := st.SaveLocalSessionProgress(ctx, id, local[0].Revision); err != nil || !ok {
		t.Fatalf("local save = %v, %v", ok, err)
	}
	flags, err := st.ListPendingProgressFlags(ctx, 1, 0)
	if err != nil || len(flags) != 1 {
		t.Fatalf("flag queue = %+v, %v", flags, err)
	}
	if err := st.RecordProgressFailure(ctx, flags[0], time.Now().Add(time.Hour), 8); err != nil {
		t.Fatal(err)
	}
	a, err := st.GetSessionProgress(ctx, id)
	if err != nil || a == nil || a.Score != 1 || a.FlagsAssessed {
		t.Fatalf("local score lost after model failure: %+v, %v", a, err)
	}
	if pending, err := st.ListPendingProgressFlags(ctx, 1, 0); err != nil || len(pending) != 0 {
		t.Fatalf("failed model call retried before backoff: %+v, %v", pending, err)
	}
	if ok, err := st.SaveSessionProgress(ctx, id, local[0].Revision, progress.Claims{}); err != nil || !ok {
		t.Fatalf("model save = %v, %v", ok, err)
	}
	if ok, err := st.SaveLocalSessionProgress(ctx, id, local[0].Revision); err != nil || ok {
		t.Fatalf("late local save overwrote model result: %v, %v", ok, err)
	}
	a, err = st.GetSessionProgress(ctx, id)
	if err != nil || a == nil || !a.FlagsAssessed {
		t.Fatalf("model assessment not preserved: %+v, %v", a, err)
	}
}
