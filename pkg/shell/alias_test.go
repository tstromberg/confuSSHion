package shell

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestAliases(t *testing.T) {
	base, err := vfs.NewBase(map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var out strings.Builder
	s := New(fsys, 100, "/", nil)
	if s.Aliases == nil {
		t.Fatal("New() shell has no alias table; bash's alias builtin would be missing")
	}
	s.Stdout, s.Stderr, s.Stdin = &out, &out, strings.NewReader("")
	s.TTY = &scriptTTY{}
	s.Run(t.Context(), "alias hi='echo hello' echo='echo -n'")
	s.Run(t.Context(), "hi 'a  b'; type hi; alias hi; unalias hi echo; unalias nope")
	s.Run(t.Context(), "hi") // on a line read once the alias is gone
	for _, want := range []string{"hello a  b", "hi is aliased to `echo hello'", "alias hi='echo hello'", "hi: command not found", "unalias: nope: not found"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output = %q, want %q", out.String(), want)
		}
	}

	// Command strings leave aliases unexpanded.
	out.Reset()
	s.Run(t.Context(), "alias hi='echo hello'")
	s.RunCommand(t.Context(), "hi")
	if !strings.Contains(out.String(), "hi: command not found") {
		t.Errorf("non-interactive output = %q", out.String())
	}

	// A shell without an alias table has no alias builtin.
	out.Reset()
	s.Aliases = nil
	s.RunCommand(t.Context(), "alias")
	if !strings.Contains(out.String(), "alias: command not found") {
		t.Errorf("without aliases output = %q", out.String())
	}
}
