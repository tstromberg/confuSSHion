package shell

import (
	"bytes"
	"io/fs"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// TestExportSplits checks that what export is given by an expansion is split
// into assignments, and what is written as one is not.
func TestExportSplits(t *testing.T) {
	for _, tt := range []struct{ cmd, want string }{
		{`export $(echo A=1 B=2); echo "$A,$B"`, "1,2\n"},
		{`E='A=1 B=2'; export $E; echo "$A,$B"`, "1,2\n"},
		{`E='A=1 B=2'; export "$E"; echo "$A,$B"`, "1 B=2,\n"},
		{`V='1 B=2'; export A=$V; echo "$A,$B"`, "1 B=2,\n"},
		{`export $(printf 'A=1\nB=2\n'); echo "$A,$B"`, "1,2\n"},
	} {
		base, err := vfs.NewBase(map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}})
		if err != nil {
			t.Fatal(err)
		}
		sh := New(&vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}, 500, "/", map[string]string{})
		var out bytes.Buffer
		sh.Stdout, sh.Stderr = &out, &out
		if sh.RunCommand(t.Context(), tt.cmd); out.String() != tt.want {
			t.Errorf("%s: %q, want %q", tt.cmd, out.String(), tt.want)
		}
	}
}
