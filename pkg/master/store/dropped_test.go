package store

import (
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

// TestDroppedFileCounts counts distinct files a session wrote: the same file
// written twice counts once, and files it only read or that are under 16
// bytes do not count.
func TestDroppedFileCounts(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	sample := func(sha, op, path string, sec int) ingest.Sample {
		return ingest.Sample{TS: now.Add(time.Duration(sec) * time.Second), SHA256: sha, Size: 4096, Op: op, Path: path}
	}
	tiny := ingest.Sample{TS: now, SHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", Size: 15, Op: "write", Path: "/tmp/.x"}
	a := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	b := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	c := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	ingestOne := func(sid, ip string, samples ...ingest.Sample) string {
		id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
			Sensor: "s1", SID: sid, Env: "wolfi", Hostname: "pod", OS: "Wolfi", Arch: "x86_64",
			User: "root", RemoteIP: ip, StartTime: now, EndTime: now.Add(10 * time.Second), Samples: samples,
		})
		if err != nil {
			t.Fatalf("ingest %s: %v", sid, err)
		}
		return id
	}
	two := ingestOne("two", "198.51.100.1",
		sample(a, "write", "/tmp/a", 1), sample(a, "write", "/tmp/a.copy", 2), sample(b, "write", "/tmp/b", 3),
		sample(c, "read", "/usr/bin/busybox", 4), tiny)
	none := ingestOne("none", "198.51.100.2", sample(c, "read", "/usr/bin/busybox", 1), tiny)

	got, err := st.DroppedFileCounts(ctx, []string{two, none, "missing"})
	if err != nil {
		t.Fatalf("DroppedFileCounts: %v", err)
	}
	if len(got) != 1 || got[two] != 2 {
		t.Errorf("DroppedFileCounts = %v, want only %s: 2", got, two)
	}
	if got, err := st.DroppedFileCounts(ctx, nil); err != nil || len(got) != 0 {
		t.Errorf("DroppedFileCounts(nil) = %v, %v", got, err)
	}
}

// TestListSamplesSkipsTinyFiles hides files under 16 bytes from /files and
// per-host file listings.
func TestListSamplesSkipsTinyFiles(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	tiny := "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	edge := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	_, _, err = st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "s1", SID: "tiny", Env: "wolfi", Hostname: "pod", OS: "Wolfi", Arch: "x86_64",
		User: "root", RemoteIP: "198.51.100.3", StartTime: now, EndTime: now.Add(time.Second),
		Samples: []ingest.Sample{
			{TS: now, SHA256: tiny, Size: 15, Op: "write", Path: "/tmp/x"},
			{TS: now, SHA256: edge, Size: 16, Op: "write", Path: "/tmp/y"},
		},
	})
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	got, err := st.ListSamplesFiltered(ctx, "", "", 10, 0)
	if err != nil {
		t.Fatalf("ListSamplesFiltered: %v", err)
	}
	if len(got) != 1 || got[0].SHA256 != edge {
		t.Errorf("ListSamplesFiltered = %d files, want only the 16-byte one", len(got))
	}
	got, err = st.ListSamplesByHoneypot(ctx, "s1", "pod", "wolfi", 10)
	if err != nil {
		t.Fatalf("ListSamplesByHoneypot: %v", err)
	}
	if len(got) != 1 || got[0].SHA256 != edge {
		t.Errorf("ListSamplesByHoneypot = %d files, want only the 16-byte one", len(got))
	}
}
