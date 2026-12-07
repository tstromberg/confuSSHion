package solaris11

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestGrepContext(t *testing.T) {
	body := "a\nb\nmatch1\nc\nd\ne\nf\nmatch2\ng\nmatch3\nh\n"
	fsys := &vfs.FS{Base: mustBase(t, map[string]*vfs.Node{
		"/":      {Mode: fs.ModeDir | 0o755},
		"/f.txt": {Mode: 0o644, Data: []byte(body), Size: int64(len(body))},
	}), Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	for _, tc := range []struct{ cmd, want string }{
		{"grep -A1 match /f.txt", "match1\nc\n--\nmatch2\ng\nmatch3\nh\n"},
		{"grep -A 1 match /f.txt", "match1\nc\n--\nmatch2\ng\nmatch3\nh\n"},
		{"grep -B2 match2 /f.txt", "e\nf\nmatch2\n"},
		{"grep -C1 -n match1 /f.txt", "2-b\n3:match1\n4-c\n"},
		{"grep -1 match3 /f.txt", "g\nmatch3\nh\n"},
		{"grep --context=1 -H match1 /f.txt", "/f.txt-b\n/f.txt:match1\n/f.txt-c\n"},
		{"grep -m1 -A1 match /f.txt", "match1\nc\n"},
		{"grep -c -A3 match /f.txt", "3\n"},
		{"grep match /f.txt", "match1\nmatch2\nmatch3\n"},
	} {
		var out, errBuf strings.Builder
		sh := shell.New(fsys, 1200, "/", map[string]string{"PATH": "/bin"})
		sh.Cmds = map[string]shell.Command{"/bin/grep": cmdGrep}
		sh.Stdout, sh.Stderr = &out, &errBuf
		sh.RunCommand(t.Context(), tc.cmd)
		if out.String() != tc.want {
			t.Errorf("%s = %q (stderr %q), want %q", tc.cmd, out.String(), errBuf.String(), tc.want)
		}
	}
}

func mustBase(t *testing.T, nodes map[string]*vfs.Node) *vfs.Base {
	t.Helper()
	nodes["/bin"] = &vfs.Node{Mode: fs.ModeDir | 0o755}
	nodes["/bin/grep"] = &vfs.Node{Mode: 0o755, Size: 64}
	b, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
