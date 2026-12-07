package progressworker

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
	"github.com/tstromberg/confuSSHion/pkg/llm"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
)

type fakeTransport struct{ body string }

func TestStartBackfillsWithoutModel(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Add(-time.Minute)
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "progress-test", SID: "local", AuthMethod: "password", User: "root", RemoteIP: "198.51.100.5", StartTime: now, EndTime: now.Add(time.Second),
		Events: []ingest.Event{{Kind: "cmd", Input: "id", TS: now}},
	})
	if err != nil {
		t.Fatal(err)
	}
	worker := New(st, nil, 0)
	worker.Start(ctx)
	t.Cleanup(worker.Close)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		a, err := st.GetSessionProgress(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if a != nil {
			if a.Score != 1 || a.FlagsAssessed {
				t.Fatalf("assessment = %+v", a)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("local backfill did not run")
}

func (f fakeTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(f.body))}, nil
}

func TestProcessOneBackfillsAndValidatesReferences(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Add(-time.Minute)
	id, _, err := st.IngestSession(ctx, &ingest.SessionBundle{
		Sensor: "progress-test", SID: "one", AuthMethod: "password", User: "root", RemoteIP: "198.51.100.5", StartTime: now, EndTime: now.Add(time.Second),
		Events: []ingest.Event{{Kind: "login", TS: now}, {Kind: "cmd", Input: "systemd-detect-virt", TS: now.Add(time.Second)}, {Kind: "cmd", Input: "id", TS: now.Add(2 * time.Second)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	content := `{"flags":[{"label":"environment_checks","evidence":[{"kind":"event","index":1}]},{"label":"suspected_ransomware","evidence":[{"kind":"event","index":999}]}]}`
	body, err := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": content}}}})
	if err != nil {
		t.Fatal(err)
	}
	client := &llm.Client{HTTP: &http.Client{Transport: fakeTransport{body: string(body)}}, URL: "http://llm.test/v1", Model: "test-model"}
	worker := New(st, client, 0)
	if !worker.ProcessOne(ctx) {
		t.Fatal("expected one completed assessment")
	}
	a, err := st.GetSessionProgress(ctx, id)
	if err != nil || a == nil || a.Score != 2 || len(a.Flags) != 1 || a.Flags[0].Label != "environment_checks" {
		t.Fatalf("assessment = %+v, %v", a, err)
	}
	if worker.ProcessOne(ctx) {
		t.Fatal("completed session should not be processed again")
	}
}

func TestParseClaimsRequiresFlagsArray(t *testing.T) {
	for _, raw := range []string{"not json", `{}`, `{"flags":null}`} {
		if _, err := parseClaims(raw); err == nil {
			t.Errorf("accepted invalid response %q", raw)
		}
	}
	if _, err := parseClaims(`{"flags":[]}`); err != nil {
		t.Fatal(err)
	}
}

func TestPromptSamplesBeginningAndEndWithStableIndexes(t *testing.T) {
	sess := &store.Session{AuthMethod: "password"}
	for i := range 40 {
		sess.Events = append(sess.Events, ingest.Event{Kind: "cmd", Input: "echo marker"})
		if i == 39 {
			sess.Events[i].Input = "systemd-detect-virt"
		}
	}
	prompt, visible := buildPrompt(sess)
	if !visible[0] || !visible[39] || visible[20] || !strings.Contains(prompt, "systemd-detect-virt") || !strings.Contains(prompt, `"sampled":true`) {
		t.Fatalf("unexpected sampled prompt %s, visible=%v", prompt, visible)
	}
}
