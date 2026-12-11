package webapp

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// ZipEntry is a member a synthetic archive lists.
type ZipEntry struct {
	Name string
	Data []byte // the member's content, for one that can be extracted
	Size uint64 // uncompressed, for a member without Data
}

// SyntheticZip adds a size-byte archive, such as a jar, whose central
// directory lists entries, all built at built: unzip -l and jar tf read
// it as they would the real one, at no more memory than the listing.
// Only members with Data can be extracted; the rest fail as corrupt.
func (f *Files) SyntheticZip(p, owner, group string, mode fs.FileMode, built time.Time, entries []ZipEntry, size int64) {
	if !f.parents(p) {
		return
	}
	src := zipTail(built, entries, size)
	f.Nodes[p] = &vfs.Node{Mode: mode, Owner: owner, Group: group, MTime: f.MTime, Source: src, Size: size}
}

// zipTail returns a size-byte file that starts with the local file header
// of the first entry, as java.util.jar.JarOutputStream writes it, with the
// 0xcafe extra field that marks a jar, and ends with local headers and a
// central directory for entries.
func zipTail(built time.Time, entries []ZipEntry, size int64) framed {
	// MS-DOS date and time, which only count from 1980 at two-second steps.
	dosDate := uint16(max(built.Year()-1980, 0)&0x7f<<9 | int(built.Month())<<5 | built.Day()) //nolint:gosec // masked to 16 bits
	dosTime := uint16(built.Hour()<<11 | built.Minute()<<5 | built.Second()/2)                 //nolint:gosec // at most 0xbf7d
	var tail bytes.Buffer
	build := func(base int64) {
		tail.Reset()
		zw := zip.NewWriter(&tail)
		zw.SetOffset(base)
		for _, e := range entries {
			hdr := &zip.FileHeader{
				Name:               e.Name,
				Method:             zip.Deflate,
				ModifiedDate:       dosDate, //nolint:staticcheck // CreateRaw ignores Modified
				ModifiedTime:       dosTime, //nolint:staticcheck // CreateRaw ignores Modified
				CompressedSize64:   e.Size * 2 / 5,
				UncompressedSize64: e.Size,
				CRC32:              crc32.ChecksumIEEE([]byte(e.Name)), // what no data can match
			}
			switch {
			case e.Data != nil:
				hdr.Method = zip.Store
				hdr.CompressedSize64 = uint64(len(e.Data))
				hdr.UncompressedSize64 = uint64(len(e.Data))
				hdr.CRC32 = crc32.ChecksumIEEE(e.Data)
			case e.Size == 0:
				hdr.Method, hdr.CRC32 = zip.Store, 0
			default:
			}
			if strings.HasSuffix(e.Name, "/") {
				hdr.SetMode(fs.ModeDir | 0o755)
			} else {
				hdr.SetMode(0o644)
			}
			w, _ := zw.CreateRaw(hdr) //nolint:errcheck // writes to a bytes.Buffer
			if w != nil {
				_, _ = w.Write(e.Data) //nolint:errcheck // writes to a bytes.Buffer
			}
		}
		_ = zw.Close() //nolint:errcheck // writes to a bytes.Buffer
	}
	build(0)
	build(size - int64(tail.Len())) // the same length: only offsets change
	head := binary.LittleEndian.AppendUint16(slices.Clone(MagicJar), dosTime)
	head = binary.LittleEndian.AppendUint16(head, dosDate)
	head = append(head, make([]byte, 12)...) // CRC and sizes follow in a data descriptor
	if len(entries) > 0 {
		name := entries[0].Name
		head = binary.LittleEndian.AppendUint16(head, uint16(len(name))) //nolint:gosec // entry names are short
		head = append(binary.LittleEndian.AppendUint16(head, 4), name...)
		head = append(head, 0xfe, 0xca, 0, 0)
	}
	return framed{head: head, tail: tail.Bytes(), size: size}
}

// framed reads as head, zeros, then tail, size bytes in all.
type framed struct {
	head, tail []byte
	size       int64
}

// ReadAt implements io.ReaderAt.
func (r framed) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	if off >= r.size {
		return 0, io.EOF
	}
	n := len(p)
	if rest := r.size - off; int64(n) > rest {
		n = int(rest)
	}
	clear(p[:n])
	if off < int64(len(r.head)) {
		copy(p[:n], r.head[off:])
	}
	tailStart := r.size - int64(len(r.tail))
	if end := off + int64(n); end > tailStart {
		from := max(off, tailStart)
		copy(p[from-off:n], r.tail[from-tailStart:])
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
