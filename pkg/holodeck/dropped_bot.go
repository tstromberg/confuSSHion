package holodeck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/json"

	"github.com/tstromberg/confuSSHion/pkg/atomdrift"
)

// minBotBytes keeps tiny hand-made ELFs, such as the "Hello, world!" a bot
// uploads to test that uploads run, with the LLM, which reads their strings.
const minBotBytes = 16 << 10

// isDroppedBot reports whether data, a program an intruder put on the host,
// is an IoT bot such as Mirai or Gafgyt. Run, one prints nothing and stays
// in the background, which is all an LLM could answer for it too, after
// seconds a dropper's command may not have. It is a statically linked,
// stripped ELF other than Go's, built with uClibc or packed by UPX, or one
// Atomdrift already judged hostile.
func (h *Holodeck) isDroppedBot(ctx context.Context, data []byte) bool {
	if len(data) < minBotBytes {
		return false
	}
	ef, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return false
	}
	for _, prog := range ef.Progs {
		if prog.Type == elf.PT_INTERP { // dynamically linked
			return false
		}
	}
	if ef.Section(".symtab") != nil || ef.Section(".gopclntab") != nil || bytes.Contains(data, []byte("\xff Go buildinf:")) {
		return false
	}
	// uClibc's printf conversion characters, in every static uClibc build.
	if bytes.Contains(data, []byte("npxXoudi")) || bytes.Contains(data[:min(len(data), 4096)], []byte("UPX!")) {
		return true
	}
	return h.judgedHostile(ctx, data)
}

// judgedHostile reports whether Atomdrift has judged data hostile.
func (h *Holodeck) judgedHostile(ctx context.Context, data []byte) bool {
	if h.store == nil {
		return false
	}
	sum := sha256.Sum256(data)
	blob, err := h.store.GetBlob(ctx, sum[:])
	if err != nil || blob == nil || blob.Verdict == "" {
		return false
	}
	var v atomdrift.Verdict
	return json.Unmarshal([]byte(blob.Verdict), &v) == nil && v.Severity == "hostile"
}
