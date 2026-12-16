package xfer

import (
	"bytes"
	"io"
	"io/fs"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func FuzzSCP(f *testing.F) {
	f.Add("C0644 5 hello\nworld\x00")
	f.Add("D0755 0 sub\nC0600 3 a.txt\nabc\x00E\n")
	f.Add("T1700000000 0 1700000000 0\nC0644 0 empty\n\x00")
	f.Add("C0644 5 ../escape\nabcde\x00")
	f.Add("E\nE\nE\n")
	f.Add("\x01remote error\n")

	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/tmp": {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Owner: "root", Group: "sys", Size: 512},
	})
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(_ *testing.T, wire string) {
		if len(wire) > 8192 {
			return
		}
		_, _ = ParseSCPHeader(wire) //nolint:errcheck // fuzzing error paths
		fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		_, _ = recvSCP(fsys, "/tmp", false, bytes.NewBufferString(wire), io.Discard, 64<<10) //nolint:errcheck // fuzzing error paths
	})
}
