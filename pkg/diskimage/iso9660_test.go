package diskimage

import (
	"bytes"
	"encoding/binary"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// testdata/tree.iso is built from testdata/tree.mtree, in that directory, by:
//
//	bsdtar -c --format=iso9660 --options '!joliet,rockridge=strict,!pad' -f tree.iso @tree.mtree
const fixture = "testdata/tree.iso"

func readFixture(t *testing.T, dir string) (files map[string]*File, order []string) {
	t.Helper()
	f, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	files = make(map[string]*File)
	err = Walk(f, dir, func(name string, file *File) error {
		files[name] = file
		order = append(order, name)
		return nil
	})
	if err != nil {
		t.Fatalf("Walk(%q) error = %v", dir, err)
	}
	return files, order
}

func TestWalk(t *testing.T) {
	files, order := readFixture(t, "/tree")
	passwd, err := os.ReadFile("testdata/passwd")
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("n", 200)
	bottom := "deep/level0/level1/level2/level3/level4/level5/level6/level7/level8/bottom"

	tests := []struct {
		name     string
		mode     fs.FileMode
		uid, gid int
		target   string
		content  bool
	}{
		{".", fs.ModeDir | 0o755, 0, 0, "", false},
		{"etc", fs.ModeDir | 0o755, 0, 3, "", false},
		{"etc/passwd", 0o644, 0, 3, "", true},
		{"etc/shadow", 0o400, 0, 3, "", true},
		{"etc/su", fs.ModeSetuid | 0o555, 0, 2, "", true}, // bsdtar drops write bits
		{"etc/link", fs.ModeSymlink | 0o777, 0, 0, "../usr/bin/a:b@0,0", false},
		{"etc/abs", fs.ModeSymlink | 0o777, 0, 0, "/usr/lib", false},
		{long, 0o600, 65534, 65534, "", true}, // a name needing a continuation
		{bottom, 0o644, 0, 0, "", true},       // below a relocated directory
		{"deep/level0/level1/level2/level3/level4/level5/level6", fs.ModeDir | 0o700, 0, 0, "", false},
	}
	when := time.Unix(1403646350, 0).UTC()
	for _, tt := range tests {
		f := files[tt.name]
		if f == nil {
			t.Errorf("%.40s: missing", tt.name)
			continue
		}
		if f.Mode != tt.mode || f.UID != tt.uid || f.GID != tt.gid || f.Target != tt.target {
			t.Errorf("%.40s = %v %d:%d %q, want %v %d:%d %q",
				tt.name, f.Mode, f.UID, f.GID, f.Target, tt.mode, tt.uid, tt.gid, tt.target)
		}
		if tt.name != "." && !f.ModTime.Equal(when) {
			t.Errorf("%.40s: ModTime = %v, want %v", tt.name, f.ModTime, when)
		}
		if !tt.content {
			continue
		}
		got, err := io.ReadAll(io.NewSectionReader(f.Data, 0, f.Size))
		if err != nil || !bytes.Equal(got, passwd) || f.Size != int64(len(passwd)) {
			t.Errorf("%.40s: content = %q (size %d), %v", tt.name, got, f.Size, err)
		}
	}

	// 7 named entries, deep and its nine levels, bottom, the long name, and ".".
	if want := 19; len(order) != want {
		t.Errorf("Walk() visited %d entries, want %d: %.60q", len(order), want, order)
	}
	if slices.Index(order, "etc") > slices.Index(order, "etc/passwd") {
		t.Errorf("a file was visited before its directory: %.60q", order)
	}
}

func TestWalkSubdirectory(t *testing.T) {
	files, _ := readFixture(t, "tree/etc/")
	if files["passwd"] == nil || files["."].GID != 3 {
		t.Errorf("Walk(tree/etc) = %v", files)
	}
}

func TestWalkErrors(t *testing.T) {
	f, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read only
	nop := func(string, *File) error { return nil }

	if err := Walk(f, "/tree/nope", nop); err == nil {
		t.Error("Walk() of a missing directory succeeded")
	}
	if err := Walk(f, "/tree/etc/passwd", nop); err == nil {
		t.Error("Walk() of a file succeeded")
	}
	if err := Walk(strings.NewReader(strings.Repeat("x", 40000)), "/", nop); err == nil {
		t.Error("Walk() of junk succeeded")
	}
}

// FuzzWalk checks that a damaged image is reported, not crashed on.
func FuzzWalk(f *testing.F) {
	data, err := os.ReadFile(fixture)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(uint32(32768+156+2), byte(0xff))
	f.Add(uint32(len(data)/2), byte(0))
	f.Fuzz(func(t *testing.T, at uint32, b byte) {
		img := slices.Clone(data)
		img[int(at)%len(img)] = b
		_ = Walk(strings.NewReader(string(img)), "/tree", func(string, *File) error { return nil }) //nolint:errcheck // either result is fine
	})
}

func TestWalkPlan9ISO9660(t *testing.T) {
	// Build a minimal 20-sector Plan 9 mk9660 -9 ISO9660 image in memory:
	// sector 16: PVD ("PLAN 9 BOOT ISO9660"), root at sector 17
	// sector 17: root dir (".", "..", "amd64" -> sector 18)
	// sector 18: /amd64 dir (".", "..", "9pc64" -> sector 19)
	// sector 19: file contents of /amd64/9pc64
	img := make([]byte, 20*sectorSize)
	putBoth32 := func(dst []byte, v uint32) {
		binary.LittleEndian.PutUint32(dst[0:4], v)
		binary.BigEndian.PutUint32(dst[4:8], v)
	}
	putBoth16 := func(dst []byte, v uint16) {
		binary.LittleEndian.PutUint16(dst[0:2], v)
		binary.BigEndian.PutUint16(dst[2:4], v)
	}
	makeRec := func(isoName string, ext, size uint32, isDir bool, p9Name, owner, group string, p9Mode uint32) []byte {
		var su []byte
		su = append(su, byte(len(p9Name)))
		su = append(su, p9Name...)
		su = append(su, byte(len(owner)))
		su = append(su, owner...)
		su = append(su, byte(len(group)))
		su = append(su, group...)
		if len(su)%2 != 0 {
			su = append(su, 0)
		}
		var modeBuf [4]byte
		binary.LittleEndian.PutUint32(modeBuf[:], p9Mode)
		su = append(su, modeBuf[:]...)

		recLen := 33 + len(isoName) + (len(isoName)+1)%2 + len(su)
		rec := make([]byte, recLen)
		rec[0] = byte(recLen)
		putBoth32(rec[2:10], ext)
		putBoth32(rec[10:18], size)
		rec[18], rec[19], rec[20] = 126, 8, 1 // 2026-08-01
		if isDir {
			rec[25] = 2
		}
		rec[32] = byte(len(isoName))
		copy(rec[33:], isoName)
		copy(rec[33+len(isoName)+(len(isoName)+1)%2:], su)
		return rec
	}

	// PVD at sector 16.
	pvd := img[16*sectorSize : 17*sectorSize]
	pvd[0] = 1
	copy(pvd[1:6], "CD001")
	pvd[6] = 1
	copy(pvd[8:40], "PLAN 9 BOOT ISO9660             ")
	putBoth16(pvd[128:132], sectorSize)
	putBoth32(pvd[156+2:156+10], 17)
	putBoth32(pvd[156+10:156+18], sectorSize)

	// Root directory at sector 17.
	rootDir := img[17*sectorSize : 18*sectorSize]
	off := 0
	for _, r := range [][]byte{
		makeRec("\x00", 17, sectorSize, true, "", "sys", "sys", 0x80000000|0o755),
		makeRec("\x01", 17, sectorSize, true, "", "sys", "sys", 0x80000000|0o755),
		makeRec("AMD64", 18, sectorSize, true, "amd64", "sys", "sys", 0x80000000|0o775),
	} {
		copy(rootDir[off:], r)
		off += len(r)
	}

	// /amd64 directory at sector 18.
	payload := []byte("plan9-kernel-payload")
	copy(img[19*sectorSize:], payload)
	amd64Dir := img[18*sectorSize : 19*sectorSize]
	off = 0
	for _, r := range [][]byte{
		makeRec("\x00", 18, sectorSize, true, "", "sys", "sys", 0x80000000|0o775),
		makeRec("\x01", 17, sectorSize, true, "", "sys", "sys", 0x80000000|0o755),
		makeRec("9PC64;1", 19, uint32(len(payload)), false, "9pc64", "glenda", "sys", 0o755),
	} {
		copy(amd64Dir[off:], r)
		off += len(r)
	}

	got := make(map[string]*File)
	if err := Walk(bytes.NewReader(img), "/", func(name string, f *File) error {
		got[name] = f
		return nil
	}); err != nil {
		t.Fatalf("Walk(Plan 9 ISO) error = %v", err)
	}
	kern := got["amd64/9pc64"]
	if kern == nil {
		t.Fatalf("missing amd64/9pc64 in %v", got)
	}
	if kern.Mode != 0o755 || kern.Owner != "glenda" || kern.Group != "sys" {
		t.Errorf("amd64/9pc64 = mode=%v owner=%q group=%q, want 0755 glenda:sys", kern.Mode, kern.Owner, kern.Group)
	}
	raw, err := io.ReadAll(io.NewSectionReader(kern.Data, 0, kern.Size))
	if err != nil || !bytes.Equal(raw, payload) {
		t.Errorf("amd64/9pc64 content = %q, %v", raw, err)
	}
}
