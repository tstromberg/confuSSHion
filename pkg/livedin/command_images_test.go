package livedin

import (
	"bytes"
	"path"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Check the finished filesystems. An executable script may be just a few
// bytes long. A native binary should never be just its header, or have a
// backing reader that ends before the length reported by stat.
func TestCommandImagesAcrossPersonas(t *testing.T) {
	for _, p := range allRealPersonas(t) {
		info := p.Info()
		t.Run(info.Name, func(t *testing.T) {
			fsys := &vfs.FS{Base: info.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			var walk func(string)
			walk = func(dir string) {
				names, err := fsys.ReadDir(dir)
				if err != nil {
					t.Errorf("read %s: %v", dir, err)
					return
				}
				for _, name := range names {
					file := path.Join(dir, name)
					n, err := fsys.Lstat(file)
					if err != nil {
						t.Errorf("stat %s: %v", file, err)
						continue
					}
					if n.Mode.IsDir() {
						walk(file)
						continue
					}
					if !n.Mode.IsRegular() || n.Mode.Perm()&0o111 == 0 || n.Gen != nil || n.GenMeta != nil {
						continue
					}
					if n.Source != nil && n.Size > 0 {
						var last [1]byte
						if count, _ := n.Source.ReadAt(last[:], n.Size-1); count != 1 {
							t.Errorf("%s: cannot read last byte of %d", file, n.Size)
						}
					}
					if n.Size >= 1024 {
						continue
					}
					data, err := fsys.ReadFile(file)
					if err != nil {
						t.Errorf("read %s: %v", file, err)
						continue
					}
					if bytes.HasPrefix(data, []byte("\x7fELF")) || bytes.HasPrefix(data, []byte("MZ")) {
						t.Errorf("%s: short native executable (%d bytes)", file, n.Size)
					}
				}
			}
			walk("/")
		})
	}
}
