package holodeck

import (
	"io/fs"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// TestInterruptedUploadIsPartial checks that a file cut short by a lost
// connection is still captured and analyzed, but recorded as a fragment.
func TestInterruptedUploadIsPartial(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck // in-memory test store

	analyzed := 0
	h := New(Config{Store: st, OnSample: func(string, string, []byte, []byte) { analyzed++ }})
	const ip = "198.51.100.9"
	dir := &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}
	base, err := vfs.NewBase(map[string]*vfs.Node{"/": dir, "/tmp": dir})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: h.overlayFor(ctx, ip), User: "root", Group: "root"}
	h.bindSessionSampleHooks(ctx, fsys, &store.Session{SID: "sess-cut", RemoteIP: ip})

	for _, p := range []string{"/tmp/whole", "/tmp/fragment"} {
		fsys.Interrupted = p == "/tmp/fragment"
		if err := fsys.WriteFile(p, []byte(p+" holds more than thirty-two bytes of payload"), 0o644, false); err != nil {
			t.Fatal(err)
		}
	}
	refs, err := st.ListSampleRefsBySession(ctx, "sess-cut")
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 2 || refs[0].Op != "write" || refs[1].Op != store.OpPartial {
		t.Fatalf("sample refs = %+v, want a write and a partial", refs)
	}
	if analyzed != 2 {
		t.Errorf("sent %d samples for analysis, want both", analyzed)
	}
	if ok, err := st.HasSampleWrite(ctx, refs[1].SHA256); err != nil || !ok {
		t.Errorf("HasSampleWrite(fragment) = %t, %v; want true", ok, err)
	}
}
