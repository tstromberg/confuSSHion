package diskimage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"
)

// A tiny UFS image: 1 KiB fragments, 8 KiB blocks, and one cylinder group
// whose inodes start at fragment 16. Data starts at fragment 24.
const (
	fragment = 1024
	block    = 8 * fragment
	inodes   = 16 * fragment
	bigSize  = 12*block + 100 // one block past those held in the inode
)

type image []byte

func (m image) put32(off int, v ...int) {
	for i, x := range v {
		binary.BigEndian.PutUint32(m[off+4*i:], uint32(x))
	}
}

// inode writes inode n and returns its offset.
func (m image) inode(n, mode, uid, gid, size int) int {
	at := inodes + n*inodeSize
	binary.BigEndian.PutUint16(m[at:], uint16(mode))
	binary.BigEndian.PutUint64(m[at+8:], uint64(size))
	m.put32(at+0x18, 1403646350)
	m.put32(at+0x74, uid, gid)
	return at
}

// dir writes a one-fragment directory at the given fragment.
func (m image) dir(frag int, entries map[string]int) {
	names := []string{".", ".."}
	for name := range entries {
		names = append(names, name)
	}
	off := frag * fragment
	for i, name := range names {
		length := 8 + (len(name)+4)&^3
		if i == len(names)-1 {
			length = frag*fragment + 512 - off
		}
		m.put32(off, max(entries[name], 2))
		binary.BigEndian.PutUint16(m[off+4:], uint16(length))
		binary.BigEndian.PutUint16(m[off+6:], uint16(len(name)))
		copy(m[off+8:], name)
		off += length
	}
}

func testImage() (m image, big []byte) {
	m = make(image, 200*fragment)
	for off, v := range map[int]int{0x10: 16, 0x1c: -1, 0x30: block, 0x34: fragment, 0x38: 8, 0x78: 64, 0xb8: 64, 0xbc: 2048} {
		m.put32(ufsSuper+off, v)
	}
	copy(m[ufsMagicOffset:], ufsMagic)

	m.put32(m.inode(2, 0o040755, 0, 0, 512)+0x28, 24)
	m.dir(24, map[string]int{"etc": 3, "fast": 5, "slow": 6, "hole": 7})
	m.put32(m.inode(3, 0o040755, 0, 3, 512)+0x28, 25)
	m.dir(25, map[string]int{"big": 4})

	// big fills the direct blocks from fragment 32, then one reached through
	// an indirect block.
	big = make([]byte, bigSize)
	for i := range big {
		big[i] = byte(i / 7)
	}
	at := m.inode(4, 0o104555, 0, 2, bigSize)
	for i := range 13 {
		frag := 32 + 8*i
		copy(m[frag*fragment:], big[i*block:min((i+1)*block, bigSize)])
		if i < 12 {
			m.put32(at+0x28+4*i, frag)
		}
	}
	m.put32(at+0x58, 136+8)
	m.put32((136+8)*fragment, 32+8*12)

	copy(m[m.inode(5, 0o120777, 0, 0, 7)+0x28:], "etc/big")
	long := strings.Repeat("../", 25) + "x"
	at = m.inode(6, 0o120777, 0, 0, len(long))
	m.put32(at+0x28, 26)
	m.put32(at+0x68, 2) // it owns blocks
	copy(m[26*fragment:], long)
	m.inode(7, 0o100600, 1001, 10, 100) // no blocks at all
	return m, big
}

func TestWalkUFS(t *testing.T) {
	m, big := testImage()
	files := make(map[string]*File)
	err := Walk(bytes.NewReader(m), "/", func(name string, f *File) error {
		files[name] = f
		return nil
	})
	if err != nil {
		t.Fatalf("Walk() error = %v", err)
	}

	tests := []struct {
		name     string
		mode     fs.FileMode
		uid, gid int
		target   string
		content  []byte
	}{
		{".", fs.ModeDir | 0o755, 0, 0, "", nil},
		{"etc", fs.ModeDir | 0o755, 0, 3, "", nil},
		{"etc/big", fs.ModeSetuid | 0o555, 0, 2, "", big},
		{"fast", fs.ModeSymlink | 0o777, 0, 0, "etc/big", nil},
		{"slow", fs.ModeSymlink | 0o777, 0, 0, strings.Repeat("../", 25) + "x", nil},
		{"hole", 0o600, 1001, 10, "", make([]byte, 100)},
	}
	if len(files) != len(tests) {
		t.Errorf("Walk() visited %d entries, want %d", len(files), len(tests))
	}
	for _, tt := range tests {
		f := files[tt.name]
		if f == nil {
			t.Errorf("%s: missing", tt.name)
			continue
		}
		if f.Mode != tt.mode || f.UID != tt.uid || f.GID != tt.gid || f.Target != tt.target {
			t.Errorf("%s = %v %d:%d %q, want %v %d:%d %q",
				tt.name, f.Mode, f.UID, f.GID, f.Target, tt.mode, tt.uid, tt.gid, tt.target)
		}
		if want := time.Unix(1403646350, 0); !f.ModTime.Equal(want) {
			t.Errorf("%s: ModTime = %v, want %v", tt.name, f.ModTime, want)
		}
		if tt.content == nil {
			continue
		}
		got, err := io.ReadAll(io.NewSectionReader(f.Data, 0, f.Size))
		if err != nil || !bytes.Equal(got, tt.content) {
			t.Errorf("%s: read %d bytes, %v; want %d matching bytes", tt.name, len(got), err, len(tt.content))
		}
	}

	// A read across the boundary into the indirect block, and past the end.
	p := make([]byte, 200)
	n, err := files["etc/big"].Data.ReadAt(p, 12*block-50)
	if n != 150 || !errors.Is(err, io.EOF) || !bytes.Equal(p[:n], big[12*block-50:]) {
		t.Errorf("ReadAt() across blocks = %d, %v", n, err)
	}
}

func TestWalkUFSSubdirectory(t *testing.T) {
	m, _ := testImage()
	var names []string
	err := Walk(bytes.NewReader(m), "etc", func(name string, _ *File) error {
		names = append(names, name)
		return nil
	})
	if err != nil || !slices.Equal(names, []string{".", "big"}) {
		t.Errorf("Walk(etc) = %q, %v", names, err)
	}
}

// FuzzWalkUFS checks that a damaged image is reported, not crashed on.
func FuzzWalkUFS(f *testing.F) {
	data, _ := testImage()
	f.Add(uint32(ufsSuper+0x30), byte(0xff))
	f.Add(uint32(inodes+2*inodeSize+8), byte(0x7f))
	f.Add(uint32(24*fragment+4), byte(0))
	f.Fuzz(func(t *testing.T, at uint32, b byte) {
		m := slices.Clone(data)
		m[int(at)%len(m)] = b
		_ = Walk(bytes.NewReader(m), "/", func(string, *File) error { return nil }) //nolint:errcheck // either result is fine
	})
}
