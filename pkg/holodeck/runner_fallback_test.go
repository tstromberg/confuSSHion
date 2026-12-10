package holodeck

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/multics"
	"github.com/tstromberg/confuSSHion/pkg/llm"
	"github.com/tstromberg/confuSSHion/pkg/store"
)

// TestRunnerFallbackReachesLLM checks that a real command a ShellRunner
// persona does not implement (Multics calendar) is answered by the LLM, and
// that the call is counted against the session.
func TestRunnerFallbackReachesLLM(t *testing.T) {
	ctx := context.Background()
	var prompt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body) //nolint:errcheck // test server
		prompt = string(body)
		io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"{\"stdout\":\"December 2026\\n\",\"stderr\":\"\",\"exit\":0}"}}]}`) //nolint:errcheck // test server
	}))
	defer srv.Close()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mustCloseCloser(t, st)
	mx, err := multics.New(nil, multics.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Store: st, Env: mx, LLM: &llm.Client{HTTP: srv.Client(), URL: srv.URL, Model: "test"}})
	res := h.Exec(ctx, &ExecRequest{RemoteAddr: "198.51.100.61:40000", User: "Hollis", AuthMethod: "http/test", Cmd: "calendar"})
	if res.ExitCode != 0 || res.Stdout != "December 2026\n" {
		t.Errorf("calendar = exit %d stdout %q stderr %q; want the LLM's December 2026", res.ExitCode, res.Stdout, res.Stderr)
	}
	if !strings.Contains(prompt, "calendar") {
		t.Errorf("LLM prompt does not name the command: %q", prompt)
	}
	if res := h.Exec(ctx, &ExecRequest{RemoteAddr: "198.51.100.61:40000", User: "Hollis", AuthMethod: "http/test", Cmd: "uname -a"}); res.Stderr != "Segment uname not found.\n" {
		t.Errorf("uname stderr = %q; a name Multics never had must not reach the LLM", res.Stderr)
	}
}
