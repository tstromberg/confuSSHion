package store

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

// clusterFixture stores five files: three that share a malecule but for its
// counts, the oldest of them a month old, one of another, and one without.
// Each file's digest is its letter, repeated.
func clusterFixture(t *testing.T, st *Store, now time.Time) {
	t.Helper()
	ctx := t.Context()
	for _, f := range []struct {
		letter, molecule, severity string
		size                       int64
		age                        time.Duration
	}{
		{"a", "O₃(XeC)H₂(NOs)", "hostile", 100, time.Hour},
		{"b", "O(CXe₄)H₉(Os₂N)", "suspicious", 900, 2 * time.Hour},
		{"c", "H(NOs)O(XeC)", "hostile", 500, 30 * 24 * time.Hour},
		{"d", "Md(Pt)", "benign", 50, time.Minute},
		{"e", "", "hostile", 60, time.Minute},
	} {
		sha, at := strings.Repeat(f.letter, 64), now.Add(-f.age)
		if _, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
			Sensor: "s1", SID: "c-" + f.letter, Env: "wolfi", Hostname: "pod", OS: "Wolfi", User: "root",
			RemoteIP: "198.51.100.3", StartTime: at, EndTime: at.Add(time.Second),
			Samples: []ingest.Sample{{
				TS: at, SHA256: sha, Size: f.size, Op: "write", Path: "/tmp/" + f.letter,
				Verdict: `{"status":"analyzed","severity":"` + f.severity + `"}`,
			}},
		}); err != nil {
			t.Fatalf("ingest %s: %v", f.letter, err)
		}
		report := &atomdrift.ReportSummary{Molecule: f.molecule, LLMReason: "Reason " + f.letter}
		if err := st.SaveSampleReport(ctx, sha, report, now); err != nil {
			t.Fatalf("save report %s: %v", f.letter, err)
		}
	}
}

// summarize is each cluster as its latest file's letter and its size.
func summarize(clusters []SampleCluster) map[string]int {
	out := map[string]int{}
	for i := range clusters {
		out[clusters[i].Latest.SHA256[:1]] = clusters[i].Files
	}
	return out
}

func TestListSampleClusters(t *testing.T) {
	st, err := Open(t.Context(), "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	clusterFixture(t, st, now)

	got, unshaped, err := st.ListSampleClusters(t.Context(), SampleFilter{}, true)
	if err != nil {
		t.Fatalf("ListSampleClusters: %v", err)
	}
	if len(got) != 2 || unshaped != 1 {
		t.Fatalf("got %d clusters and %d unshaped files, want 2 and 1", len(got), unshaped)
	}
	c := got[0]
	if c.Shape != "O(CXe)H(NOs)" || c.Files != 3 || c.MinSize != 100 || c.MaxSize != 900 {
		t.Errorf("largest cluster = %s with %d files of %d-%d bytes, want O(CXe)H(NOs) with 3 of 100-900",
			c.Shape, c.Files, c.MinSize, c.MaxSize)
	}
	if want := []OutcomeCount{{"hostile", 2}, {"suspicious", 1}}; !reflect.DeepEqual(c.Outcomes, want) {
		t.Errorf("outcomes = %v, want %v", c.Outcomes, want)
	}
	if !c.Newest.Equal(now.Add(-time.Hour)) || !c.Oldest.Equal(now.Add(-30*24*time.Hour)) {
		t.Errorf("seen %s to %s", c.Oldest, c.Newest)
	}
	if c.Latest.AtomdriftReason != "Reason a" || !reflect.DeepEqual(c.Latest.Paths, []string{"/tmp/a"}) {
		t.Errorf("latest file says %q at %v, want the newest one's reason and path", c.Latest.AtomdriftReason, c.Latest.Paths)
	}

	for name, tc := range map[string]struct {
		want   map[string]int
		filter SampleFilter
	}{
		"newest first, one page": {filter: SampleFilter{Limit: 1}, want: map[string]int{"d": 1}},
		"second page":            {filter: SampleFilter{Limit: 1, Offset: 1}, want: map[string]int{"a": 3}},
		"past the end":           {filter: SampleFilter{Limit: 1, Offset: 9}, want: map[string]int{}},
		"this week":              {filter: SampleFilter{Since: now.Add(-7 * 24 * time.Hour)}, want: map[string]int{"d": 1, "a": 2}},
		"one verdict":            {filter: SampleFilter{Outcome: "suspicious"}, want: map[string]int{"b": 1}},
		"one shape":              {filter: SampleFilter{Shape: "Md(Pt)"}, want: map[string]int{"d": 1}},
	} {
		got, _, err := st.ListSampleClusters(t.Context(), tc.filter, false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if s := summarize(got); !reflect.DeepEqual(s, tc.want) {
			t.Errorf("%s: clusters %v, want %v", name, s, tc.want)
		}
	}

	for shape, want := range map[string]int{"O(CXe)H(NOs)": 3, NoShape: 1, "O(I)": 0} {
		files, err := st.ListSamplesFiltered(t.Context(), SampleFilter{Shape: shape})
		if err != nil {
			t.Fatalf("list %s: %v", shape, err)
		}
		if len(files) != want {
			t.Errorf("shape %s lists %d files, want %d", shape, len(files), want)
		}
	}
}

// A database from before samples.shape gets it from the reports it holds.
func TestSampleShapeMigration(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "master.db")
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	clusterFixture(t, st, time.Now().UTC())
	for _, q := range []string{`DROP INDEX idx_samples_shape`, `ALTER TABLE samples DROP COLUMN shape`} {
		if _, err := st.db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	if st, err = Open(ctx, path); err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	got, unshaped, err := st.ListSampleClusters(ctx, SampleFilter{}, false)
	if err != nil {
		t.Fatalf("ListSampleClusters: %v", err)
	}
	if want := map[string]int{"d": 1, "a": 3}; !reflect.DeepEqual(summarize(got), want) || unshaped != 1 {
		t.Errorf("after migration: clusters %v and %d unshaped, want %v and 1", summarize(got), unshaped, want)
	}
}
