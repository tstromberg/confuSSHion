package diskimage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"testing"
	"time"

	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

type testCPIOEntry struct {
	name    string
	mode    uint32
	ino     uint32
	nlink   uint32
	mtime   uint32
	payload []byte
}

func buildTestCPIO(entries []testCPIOEntry) []byte {
	var buf bytes.Buffer
	writeOne := func(e testCPIOEntry) {
		nameBytes := append([]byte(e.name), 0)
		fmt.Fprintf(&buf, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			e.ino, e.mode, 0, 0, e.nlink, e.mtime, len(e.payload),
			1, 1, 0, 0, len(nameBytes), 0,
		)
		buf.Write(nameBytes)
		if pad := (4 - ((cpioHeaderSize + len(nameBytes)) % 4)) % 4; pad > 0 {
			buf.Write(make([]byte, pad))
		}
		buf.Write(e.payload)
		if pad := (4 - (len(e.payload) % 4)) % 4; pad > 0 {
			buf.Write(make([]byte, pad))
		}
	}
	for _, e := range entries {
		writeOne(e)
	}
	writeOne(testCPIOEntry{name: "TRAILER!!!", nlink: 1})
	return buf.Bytes()
}

func buildTestRPM(t *testing.T, name, compressor string, cpioRaw []byte, dirNames, baseNames []string, dirIndexes []uint32, users, groups []string) []byte {
	t.Helper()
	var buf bytes.Buffer

	// 96-byte lead.
	var lead [rpmLeadSize]byte
	copy(lead[:4], rpmLeadMagic)
	lead[4] = 3 // major version
	buf.Write(lead[:])

	// Empty signature header (0 entries, 0 store bytes -> already 8-byte aligned).
	buf.Write(rpmHeaderMagic)
	buf.Write(binary.BigEndian.AppendUint32(nil, 0))
	buf.Write(binary.BigEndian.AppendUint32(nil, 0))

	// Build main header index + store.
	type hdrTag struct {
		tag    uint32
		typ    uint32
		offset uint32
		count  uint32
	}
	var tags []hdrTag
	var store bytes.Buffer

	addStr := func(tag uint32, val string) {
		off := uint32(store.Len())
		store.WriteString(val)
		store.WriteByte(0)
		tags = append(tags, hdrTag{tag: tag, typ: rpmTypeString, offset: off, count: 1})
	}
	addStrArr := func(tag uint32, vals []string) {
		if len(vals) == 0 {
			return
		}
		off := uint32(store.Len())
		for _, v := range vals {
			store.WriteString(v)
			store.WriteByte(0)
		}
		tags = append(tags, hdrTag{tag: tag, typ: rpmTypeStringArray, offset: off, count: uint32(len(vals))})
	}
	addInt32Arr := func(tag uint32, vals []uint32) {
		if len(vals) == 0 {
			return
		}
		// Align to 4-byte boundary per RPM header spec.
		for store.Len()%4 != 0 {
			store.WriteByte(0)
		}
		off := uint32(store.Len())
		for _, v := range vals {
			store.Write(binary.BigEndian.AppendUint32(nil, v))
		}
		tags = append(tags, hdrTag{tag: tag, typ: rpmTypeInt32, offset: off, count: uint32(len(vals))})
	}

	addStr(rpmTagName, name)
	addStr(rpmTagVersion, "3.0")
	addStr(rpmTagRelease, "1.rss3")
	addStr(rpmTagArch, "i686")
	addInt32Arr(rpmTagBuildTime, []uint32{uint32(time.Date(2013, 12, 12, 0, 0, 0, 0, time.UTC).Unix())})
	if compressor != "" {
		addStr(rpmTagPayloadCompressor, compressor)
	}
	addStrArr(rpmTagDirNames, dirNames)
	addStrArr(rpmTagBaseNames, baseNames)
	addInt32Arr(rpmTagDirIndexes, dirIndexes)
	addStrArr(rpmTagFileUsername, users)
	addStrArr(rpmTagFileGroupname, groups)

	buf.Write(rpmHeaderMagic)
	buf.Write(binary.BigEndian.AppendUint32(nil, uint32(len(tags))))
	buf.Write(binary.BigEndian.AppendUint32(nil, uint32(store.Len())))
	for _, tg := range tags {
		buf.Write(binary.BigEndian.AppendUint32(nil, tg.tag))
		buf.Write(binary.BigEndian.AppendUint32(nil, tg.typ))
		buf.Write(binary.BigEndian.AppendUint32(nil, tg.offset))
		buf.Write(binary.BigEndian.AppendUint32(nil, tg.count))
	}
	buf.Write(store.Bytes())

	switch compressor {
	case "gzip", "":
		gw := gzip.NewWriter(&buf)
		if _, err := gw.Write(cpioRaw); err != nil {
			t.Fatalf("gzip write: %v", err)
		}
		if err := gw.Close(); err != nil {
			t.Fatalf("gzip close: %v", err)
		}
	case "xz":
		xw, err := xz.NewWriter(&buf)
		if err != nil {
			t.Fatalf("xz writer: %v", err)
		}
		if _, err := xw.Write(cpioRaw); err != nil {
			t.Fatalf("xz write: %v", err)
		}
		if err := xw.Close(); err != nil {
			t.Fatalf("xz close: %v", err)
		}
	case "lzma":
		lw, err := lzma.NewWriter(&buf)
		if err != nil {
			t.Fatalf("lzma writer: %v", err)
		}
		if _, err := lw.Write(cpioRaw); err != nil {
			t.Fatalf("lzma write: %v", err)
		}
		if err := lw.Close(); err != nil {
			t.Fatalf("lzma close: %v", err)
		}
	default:
		t.Fatalf("unsupported test compressor %q", compressor)
	}
	return buf.Bytes()
}

func TestExtractRPMToTARCompressorsAndHardlinks(t *testing.T) {
	mtime := uint32(1386806400)
	cpioRaw := buildTestCPIO([]testCPIOEntry{
		{name: "./etc", mode: cpioModeDir | 0o755, ino: 1, nlink: 2, mtime: mtime},
		{name: "./etc/redstar-release", mode: cpioModeReg | 0o644, ino: 2, nlink: 1, mtime: mtime, payload: []byte("Red Star OS 3.0\n")},
		{name: "./etc/system-release", mode: cpioModeSymlink | 0o777, ino: 3, nlink: 1, mtime: mtime, payload: []byte("redstar-release")},
		// SVR4 newc hardlink: first occurrence carries 0 bytes, last carries payload.
		{name: "./bin/awk", mode: cpioModeReg | 0o755, ino: 10, nlink: 2, mtime: mtime, payload: nil},
		{name: "./bin/gawk", mode: cpioModeReg | 0o755, ino: 10, nlink: 2, mtime: mtime, payload: []byte("\x7fELF-gawk")},
		{name: "./usr/share/doc/skipme", mode: cpioModeReg | 0o644, ino: 11, nlink: 1, mtime: mtime, payload: []byte("ignored")},
	})

	for _, comp := range []string{"gzip", "xz", "lzma"} {
		t.Run(comp, func(t *testing.T) {
			rpmBytes := buildTestRPM(
				t, "redstar-release", comp, cpioRaw,
				[]string{"/etc/", "/bin/"},
				[]string{"redstar-release", "gawk"},
				[]uint32{0, 1},
				[]string{"root", "bin"},
				[]string{"root", "bin"},
			)

			var tarBuf bytes.Buffer
			tw := tar.NewWriter(&tarBuf)
			opts := &RPMExtractOptions{
				Skip:      func(p string) bool { return p == "/usr/share/doc/skipme" },
				SeenDirs:  make(map[string]bool),
				SeenFiles: make(map[string]bool),
			}
			meta, err := ExtractRPMToTAR(bytes.NewReader(rpmBytes), tw, opts)
			if err != nil {
				t.Fatalf("ExtractRPMToTAR(%s): %v", comp, err)
			}
			if err := tw.Close(); err != nil {
				t.Fatalf("tar close: %v", err)
			}

			if meta.Name != "redstar-release" || meta.Version != "3.0" || meta.Arch != "i686" {
				t.Fatalf("unexpected meta: %+v", meta)
			}

			// Round-trip through diskimage.Walk to verify tar.go reads files, symlinks, and hardlinks.
			got := make(map[string]*File)
			err = Walk(bytes.NewReader(tarBuf.Bytes()), "/", func(name string, f *File) error {
				got[name] = f
				return nil
			})
			if err != nil {
				t.Fatalf("Walk(tar): %v", err)
			}

			if _, ok := got["usr/share/doc/skipme"]; ok {
				t.Errorf("skipped path appeared in tar")
			}
			rel := got["etc/redstar-release"]
			if rel == nil || rel.Size != int64(len("Red Star OS 3.0\n")) {
				t.Fatalf("etc/redstar-release = %+v", rel)
			}
			sym := got["etc/system-release"]
			if sym == nil || sym.Mode&fs.ModeSymlink == 0 || sym.Target != "redstar-release" {
				t.Fatalf("etc/system-release = %+v", sym)
			}
			for _, p := range []string{"bin/awk", "bin/gawk"} {
				f := got[p]
				if f == nil || f.Data == nil {
					t.Fatalf("%s missing or nil data: %+v", p, f)
				}
				raw := make([]byte, f.Size)
				if _, err := f.Data.ReadAt(raw, 0); err != nil && err != io.EOF {
					t.Fatalf("read %s: %v", p, err)
				}
				if string(raw) != "\x7fELF-gawk" {
					t.Errorf("%s content = %q, want %q", p, string(raw), "\x7fELF-gawk")
				}
			}
			if g := got["bin/gawk"]; g.Owner != "bin" || g.Group != "bin" {
				t.Errorf("bin/gawk owner/group = %q/%q, want bin/bin", g.Owner, g.Group)
			}
		})
	}
}
