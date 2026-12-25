package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

func TestFilesClusteredByMalecule(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	bundle := &ingest.SessionBundle{
		Sensor: "s1", SID: "m1", Env: "macos", Hostname: "studio-mini", OS: "macOS", User: "root",
		RemoteIP: "203.0.113.9", StartTime: now, EndTime: now.Add(time.Second),
	}
	molecules := map[string]string{"a": "O₃(XeC)", "b": "O(CXe₂)", "c": "Md(Pt)", "d": ""}
	for letter := range molecules {
		bundle.Samples = append(bundle.Samples, ingest.Sample{
			TS: now, SHA256: strings.Repeat(letter, 64), Size: 100, Op: "write", Path: "/tmp/" + letter,
			Verdict: `{"status":"analyzed","severity":"hostile"}`,
		})
	}
	if _, _, err := st.IngestSession(ctx, bundle); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	for letter, molecule := range molecules {
		report := &atomdrift.ReportSummary{Molecule: molecule, LLMReason: "Does <" + molecule + ">"}
		if err := st.SaveSampleReport(ctx, strings.Repeat(letter, 64), report, now); err != nil {
			t.Fatalf("save report: %v", err)
		}
	}
	srv, err := New(Config{Store: st})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}

	const shape = "/files?shape=O%28CXe%29"
	for path, tc := range map[string]struct{ want, unwanted []string }{
		"/files": {
			want: []string{
				`<a href="` + shape + `">`, `<code>O(CXe)</code>`, `<span class="num" title="files">2</span>`,
				`<a href="/file/` + strings.Repeat("c", 64) + `">`, "Does &lt;Md(Pt)&gt;",
				`<a href="/files?shape=none">1 more</a>`,
			},
		},
		"/files?sort=largest&window=24h": {
			want: []string{`href="/files?sort=largest&amp;window=30d"`, `href="/files?window=24h">newest`},
		},
		shape: {
			want: []string{
				">O(CXe)</h1>", "<b>objectives</b> command and control, execution",
				"/file/" + strings.Repeat("a", 64), "/file/" + strings.Repeat("b", 64),
			},
			unwanted: []string{"/file/" + strings.Repeat("c", 64)},
		},
		"/files?shape=none": {
			want:     []string{"/file/" + strings.Repeat("d", 64)},
			unwanted: []string{"/file/" + strings.Repeat("a", 64)},
		},
		"/file/" + strings.Repeat("a", 64): {want: []string{`<a href="` + shape + `">`, "https://sha256.is/firehose?m="}},
	} {
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if w.Code != http.StatusOK {
			t.Errorf("GET %s: status %d", path, w.Code)
			continue
		}
		body := w.Body.String()
		for _, want := range tc.want {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s: missing %q", path, want)
			}
		}
		for _, unwanted := range tc.unwanted {
			if strings.Contains(body, unwanted) {
				t.Errorf("GET %s: has %q", path, unwanted)
			}
		}
	}

	for _, path := range []string{"/files?shape=O%28I%29", "/files?shape=%3Cscript%3E"} {
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if w.Code != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", path, w.Code)
		}
	}
}
