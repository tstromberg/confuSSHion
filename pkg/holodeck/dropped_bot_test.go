package holodeck

import (
	"debug/elf"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/busybox"
	"github.com/tstromberg/confuSSHion/pkg/env/hisilicon"
	"github.com/tstromberg/confuSSHion/pkg/llm"
	"github.com/tstromberg/confuSSHion/pkg/store"
)

// TestDroppedBotAnsweredLocally replays jaws on the HiSilicon DVR: the ARM
// build of a uClibc bot runs silently in the background without the LLM,
// while a tiny test ELF and a dynamically linked program still reach it.
func TestDroppedBotAnsweredLocally(t *testing.T) {
	ctx := t.Context()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"{\"stdout\":\"Hello, world!\\n\",\"exit\":0}"}}]}`) //nolint:errcheck // test server
	}))
	defer srv.Close()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	mustCloseCloser(t, st)
	dvr, err := hisilicon.New(nil, hisilicon.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Store: st, Env: dvr, LLM: &llm.Client{HTTP: srv.Client(), URL: srv.URL, Model: "test"}})
	const remote = "198.51.100.62:40000"

	arm := busybox.ELFHeader(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.EM_ARM)
	bot := slices.Concat(arm[:52], make([]byte, minBotBytes), []byte("npxXoudifFeEgGaACScs"))
	tiny := slices.Concat(arm[:52], []byte("Hello, world!\n"))
	for name, data := range map[string][]byte{"/tmp/76d32be0": bot, "/tmp/hello": tiny} {
		if err := h.WriteOverlayFile(ctx, remote, "root", name, data, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	res := h.Exec(ctx, &ExecRequest{RemoteAddr: remote, User: "root", AuthMethod: "http/test", Cmd: "cd /tmp; ./76d32be0 jaws.exploit; echo next; ps"})
	if calls.Load() != 0 || !strings.HasPrefix(res.Stdout, "next\n") || !strings.Contains(res.Stdout, "76d32be0 jaws.exploit") {
		t.Errorf("bot => %d LLM calls, stdout %q stderr %q; want silent, then in ps", calls.Load(), res.Stdout, res.Stderr)
	}
	res = h.Exec(ctx, &ExecRequest{RemoteAddr: remote, User: "root", AuthMethod: "http/test", Cmd: "/tmp/hello"})
	if calls.Load() != 1 || res.Stdout != "Hello, world!\n" {
		t.Errorf("tiny ELF => %d LLM calls, stdout %q; want the LLM's answer", calls.Load(), res.Stdout)
	}
}
