package diskimage

import (
	"archive/tar"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	hpkgHeaderSize       = 80
	hpkgVersion          = 2
	hpkgCompNone         = 0
	hpkgCompZlib         = 1
	hpkgCompZstd         = 2
	hpkgMaxHeapBytes     = 1 << 30 // 1 GiB cap against hostile HPKG archives
	hpkgMaxTOCBytes      = 64 << 20
	hpkgMaxTOCEntries    = 200_000
	hpkgAttrDirEntry     = 0
	hpkgAttrFileType     = 1
	hpkgAttrFilePerms    = 2
	hpkgAttrFileMTime    = 6
	hpkgAttrData         = 13
	hpkgAttrSymlinkPath  = 14
	hpkgTypeInt          = 1
	hpkgTypeUint         = 2
	hpkgTypeString       = 3
	hpkgTypeRaw          = 4
	hpkgEncStringInline  = 0
	hpkgEncStringTable   = 1
	hpkgEncRawInline     = 0
	hpkgEncRawHeap       = 1
	hpkgFileTypeFile     = 0
	hpkgFileTypeDir      = 1
	hpkgFileTypeSymlink  = 2
	hpkgDefaultFilePerms = 0o644
	hpkgDefaultDirPerms  = 0o755
)

type hpkgHeader struct {
	totalSize        uint64
	heapCompSize     uint64
	heapUncompSize   uint64
	tocLength        uint64
	tocStringsLength uint64
	tocStringsCount  uint64
	heapChunkSize    uint32
	attrsLength      uint32
	headerSize       uint16
	version          uint16
	heapCompression  uint16
}

// ConvertHPKGToTAR reads a Haiku HPKG v2 archive from r and writes all files,
// directories, and symbolic links into a standard POSIX TAR stream under
// mountPrefix (e.g. "boot/system").
func ConvertHPKGToTAR(r io.ReaderAt, fileSize int64, mountPrefix string, dst io.Writer) error {
	hdr, err := parseHPKGHeader(r, fileSize)
	if err != nil {
		return err
	}
	heap, err := openHPKGHeap(r, hdr)
	if err != nil {
		return err
	}
	defer heap.Close()

	if hdr.tocLength > hpkgMaxTOCBytes || uint64(hdr.attrsLength)+hdr.tocLength > hdr.heapUncompSize {
		return errors.New("hpkg TOC exceeds uncompressed heap bounds")
	}
	tocOffset := hdr.heapUncompSize - uint64(hdr.attrsLength) - hdr.tocLength
	tocBytes, err := heap.readRange(tocOffset, hdr.tocLength)
	if err != nil {
		return fmt.Errorf("read hpkg TOC: %w", err)
	}
	stringsTable, treeBytes, err := parseHPKGStrings(tocBytes, hdr.tocStringsLength, hdr.tocStringsCount)
	if err != nil {
		return fmt.Errorf("parse hpkg TOC strings: %w", err)
	}

	tw := tar.NewWriter(dst)
	prefix := strings.Trim(path.Clean("/"+mountPrefix), "/")
	if err := writePrefixDirs(tw, prefix); err != nil {
		return err
	}

	dec := &hpkgTOCDecoder{
		buf:     treeBytes,
		strings: stringsTable,
		heap:    heap,
		tw:      tw,
		count:   0,
	}
	if err := dec.walkDir(prefix, 0); err != nil {
		return err
	}
	return tw.Close()
}

func parseHPKGHeader(r io.ReaderAt, fileSize int64) (hpkgHeader, error) {
	if fileSize < hpkgHeaderSize {
		return hpkgHeader{}, errors.New("file too small to be an HPKG archive")
	}
	var raw [hpkgHeaderSize]byte
	if _, err := r.ReadAt(raw[:], 0); err != nil {
		return hpkgHeader{}, fmt.Errorf("read hpkg header: %w", err)
	}
	if string(raw[0:4]) != "hpkg" {
		return hpkgHeader{}, errors.New("invalid HPKG magic")
	}
	hdr := hpkgHeader{
		headerSize:       binary.BigEndian.Uint16(raw[4:6]),
		version:          binary.BigEndian.Uint16(raw[6:8]),
		totalSize:        binary.BigEndian.Uint64(raw[8:16]),
		heapCompression:  binary.BigEndian.Uint16(raw[18:20]),
		heapChunkSize:    binary.BigEndian.Uint32(raw[20:24]),
		heapCompSize:     binary.BigEndian.Uint64(raw[24:32]),
		heapUncompSize:   binary.BigEndian.Uint64(raw[32:40]),
		attrsLength:      binary.BigEndian.Uint32(raw[40:44]),
		tocLength:        binary.BigEndian.Uint64(raw[56:64]),
		tocStringsLength: binary.BigEndian.Uint64(raw[64:72]),
		tocStringsCount:  binary.BigEndian.Uint64(raw[72:80]),
	}
	if hdr.version != hpkgVersion || hdr.headerSize < hpkgHeaderSize {
		return hpkgHeader{}, fmt.Errorf("unsupported HPKG version %d (header %d)", hdr.version, hdr.headerSize)
	}
	if hdr.heapChunkSize == 0 || hdr.heapChunkSize > 1<<20 {
		return hpkgHeader{}, fmt.Errorf("invalid HPKG chunk size %d", hdr.heapChunkSize)
	}
	if hdr.heapUncompSize > hpkgMaxHeapBytes {
		return hpkgHeader{}, fmt.Errorf("HPKG uncompressed heap %d exceeds limit", hdr.heapUncompSize)
	}
	if uint64(hdr.headerSize)+hdr.heapCompSize > uint64(fileSize) {
		return hpkgHeader{}, errors.New("HPKG compressed heap exceeds file size")
	}
	return hdr, nil
}

type hpkgHeap struct {
	r           io.ReaderAt
	zstdDec     *zstd.Decoder
	offsets     []uint64
	cachedChunk []byte
	cachedIdx   int
	heapOffset  uint64
	compDataLen uint64
	uncompLen   uint64
	chunkSize   uint64
	compression uint16
}

func openHPKGHeap(r io.ReaderAt, hdr hpkgHeader) (*hpkgHeap, error) {
	chunkSize := uint64(hdr.heapChunkSize)
	chunkCount := (hdr.heapUncompSize + chunkSize - 1) / chunkSize
	h := &hpkgHeap{
		r:           r,
		cachedIdx:   -1,
		heapOffset:  uint64(hdr.headerSize),
		compDataLen: hdr.heapCompSize,
		uncompLen:   hdr.heapUncompSize,
		chunkSize:   chunkSize,
		compression: hdr.heapCompression,
	}
	if chunkCount == 0 {
		return h, nil
	}
	if hdr.heapCompression == hpkgCompZstd {
		dec, err := zstd.NewReader(nil)
		if err != nil {
			return nil, fmt.Errorf("init zstd decoder: %w", err)
		}
		h.zstdDec = dec
	}
	if hdr.heapCompression == hpkgCompNone {
		if hdr.heapCompSize != hdr.heapUncompSize {
			return nil, errors.New("uncompressed HPKG heap size mismatch")
		}
		h.offsets = make([]uint64, chunkCount)
		for i := range chunkCount {
			h.offsets[i] = i * chunkSize
		}
		return h, nil
	}

	tableBytes := (chunkCount - 1) * 2
	if hdr.heapCompSize <= tableBytes {
		return nil, errors.New("HPKG chunk table exceeds compressed heap")
	}
	h.compDataLen = hdr.heapCompSize - tableBytes
	table := make([]byte, tableBytes)
	if _, err := r.ReadAt(table, int64(h.heapOffset+h.compDataLen)); err != nil { //nolint:gosec // bounded by fileSize
		return nil, fmt.Errorf("read HPKG chunk table: %w", err)
	}
	h.offsets = make([]uint64, chunkCount)
	var cur uint64
	for i := range chunkCount - 1 {
		h.offsets[i] = cur
		storedSize := uint64(binary.BigEndian.Uint16(table[i*2:i*2+2])) + 1
		cur += storedSize
		if cur > h.compDataLen {
			return nil, errors.New("corrupt HPKG chunk offset table")
		}
	}
	h.offsets[chunkCount-1] = cur
	return h, nil
}

func (h *hpkgHeap) Close() {
	if h.zstdDec != nil {
		h.zstdDec.Close()
	}
}

func (h *hpkgHeap) readChunk(idx int) ([]byte, error) {
	if idx == h.cachedIdx {
		return h.cachedChunk, nil
	}
	if idx < 0 || idx >= len(h.offsets) {
		return nil, fmt.Errorf("hpkg chunk index %d out of range", idx)
	}
	off := h.offsets[idx]
	isLast := idx == len(h.offsets)-1
	var compSize uint64
	if isLast {
		compSize = h.compDataLen - off
	} else {
		compSize = h.offsets[idx+1] - off
	}
	uncompSize := h.chunkSize
	if isLast {
		uncompSize = h.uncompLen - uint64(idx)*h.chunkSize
	}
	if compSize > uncompSize || compSize > h.chunkSize {
		return nil, fmt.Errorf("invalid HPKG chunk %d sizes (%d/%d)", idx, compSize, uncompSize)
	}
	raw := make([]byte, compSize)
	if _, err := h.r.ReadAt(raw, int64(h.heapOffset+off)); err != nil { //nolint:gosec // bounded by fileSize
		return nil, fmt.Errorf("read HPKG chunk %d: %w", idx, err)
	}
	var out []byte
	if h.compression == hpkgCompNone || compSize == uncompSize {
		out = raw
	} else {
		var err error
		switch h.compression {
		case hpkgCompZlib:
			zr, zErr := zlib.NewReader(bytes.NewReader(raw))
			if zErr != nil {
				return nil, fmt.Errorf("zlib chunk %d: %w", idx, zErr)
			}
			out, err = io.ReadAll(io.LimitReader(zr, int64(uncompSize)+1)) //nolint:gosec // uncompSize <= 1 MiB
			_ = zr.Close()                                                 //nolint:errcheck // read-only zlib stream
		case hpkgCompZstd:
			out, err = h.zstdDec.DecodeAll(raw, make([]byte, 0, uncompSize))
		default:
			return nil, fmt.Errorf("unsupported HPKG compression %d", h.compression)
		}
		if err != nil {
			return nil, fmt.Errorf("decompress HPKG chunk %d: %w", idx, err)
		}
		if uint64(len(out)) != uncompSize {
			return nil, fmt.Errorf("HPKG chunk %d decompressed size %d != %d", idx, len(out), uncompSize)
		}
	}
	h.cachedIdx = idx
	h.cachedChunk = out
	return out, nil
}

func (h *hpkgHeap) readRange(offset, length uint64) ([]byte, error) {
	if offset > h.uncompLen || length > h.uncompLen-offset {
		return nil, errors.New("hpkg read out of heap bounds")
	}
	if length == 0 {
		return nil, nil
	}
	out := make([]byte, length)
	var written uint64
	for written < length {
		pos := offset + written
		chunkIdx := int(pos / h.chunkSize) //nolint:gosec // bounded by maxHeap/chunkSize
		inChunk := pos % h.chunkSize
		chunk, err := h.readChunk(chunkIdx)
		if err != nil {
			return nil, err
		}
		n := copy(out[written:], chunk[inChunk:])
		if n <= 0 {
			return nil, io.ErrUnexpectedEOF
		}
		written += uint64(n)
	}
	return out, nil
}

func parseHPKGStrings(toc []byte, strLen, strCount uint64) (table []string, tree []byte, err error) {
	if strLen > uint64(len(toc)) {
		return nil, nil, errors.New("TOC strings length exceeds TOC section")
	}
	rawStrs := toc[:strLen]
	table = make([]string, 0, min(strCount, 1<<18))
	pos := 0
	for uint64(len(table)) < strCount && pos < len(rawStrs) {
		nul := bytes.IndexByte(rawStrs[pos:], 0)
		if nul < 0 {
			return nil, nil, errors.New("unterminated TOC string")
		}
		table = append(table, string(rawStrs[pos:pos+nul]))
		pos += nul + 1
	}
	return table, toc[strLen:], nil
}

func writePrefixDirs(tw *tar.Writer, prefix string) error {
	now := time.Date(2024, 9, 11, 6, 51, 47, 0, time.UTC)
	rootHdr := &tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: now}
	if err := tw.WriteHeader(rootHdr); err != nil {
		return err
	}
	if prefix == "" {
		return nil
	}
	cur := ""
	for part := range strings.SplitSeq(prefix, "/") {
		if part == "" {
			continue
		}
		cur = path.Join(cur, part)
		hdr := &tar.Header{Name: "./" + cur + "/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: now}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
	}
	return nil
}

type hpkgTOCDecoder struct {
	heap    *hpkgHeap
	tw      *tar.Writer
	buf     []byte
	strings []string
	pos     int
	count   int
}

type hpkgAttrVal struct {
	strVal     string
	rawInline  []byte
	uintVal    uint64
	rawHeapOff uint64
	rawHeapLen uint64
	isHeapRaw  bool
}

func (d *hpkgTOCDecoder) readULEB128() (uint64, error) {
	var val uint64
	var shift uint
	for range 10 {
		if d.pos >= len(d.buf) {
			return 0, io.ErrUnexpectedEOF
		}
		b := d.buf[d.pos]
		d.pos++
		val |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return val, nil
		}
		shift += 7
	}
	return 0, errors.New("hpkg ULEB128 overflow")
}

func (d *hpkgTOCDecoder) readAttrValue(attrType, encoding uint16) (hpkgAttrVal, error) {
	var out hpkgAttrVal
	switch attrType {
	case hpkgTypeInt, hpkgTypeUint:
		nBytes := 1 << encoding
		if nBytes > 8 || d.pos+nBytes > len(d.buf) {
			return out, io.ErrUnexpectedEOF
		}
		var v uint64
		for range nBytes {
			v = (v << 8) | uint64(d.buf[d.pos])
			d.pos++
		}
		out.uintVal = v
	case hpkgTypeString:
		switch encoding {
		case hpkgEncStringInline:
			nul := bytes.IndexByte(d.buf[d.pos:], 0)
			if nul < 0 {
				return out, io.ErrUnexpectedEOF
			}
			out.strVal = string(d.buf[d.pos : d.pos+nul])
			d.pos += nul + 1
		case hpkgEncStringTable:
			idx, err := d.readULEB128()
			if err != nil {
				return out, err
			}
			if idx >= uint64(len(d.strings)) {
				return out, fmt.Errorf("hpkg string index %d out of bounds", idx)
			}
			out.strVal = d.strings[idx]
		default:
			return out, fmt.Errorf("unknown hpkg string encoding %d", encoding)
		}
	case hpkgTypeRaw:
		size, err := d.readULEB128()
		if err != nil {
			return out, err
		}
		switch encoding {
		case hpkgEncRawInline:
			rem := len(d.buf) - d.pos
			if rem < 0 || size > uint64(rem) {
				return out, io.ErrUnexpectedEOF
			}
			out.rawInline = d.buf[d.pos : d.pos+int(size)] //nolint:gosec // bounded by len(d.buf)
			d.pos += int(size)                             //nolint:gosec // bounded by len(d.buf)
		case hpkgEncRawHeap:
			off, err := d.readULEB128()
			if err != nil {
				return out, err
			}
			out.isHeapRaw = true
			out.rawHeapLen = size
			out.rawHeapOff = off
		default:
			return out, fmt.Errorf("unknown hpkg raw encoding %d", encoding)
		}
	default:
		return out, fmt.Errorf("unknown hpkg attribute type %d", attrType)
	}
	return out, nil
}

func (d *hpkgTOCDecoder) skipChildren(depth int) error {
	if depth > 64 {
		return errors.New("hpkg attribute nesting too deep")
	}
	for {
		tag, err := d.readULEB128()
		if err != nil {
			return err
		}
		if tag == 0 {
			return nil
		}
		tag16 := uint16(tag) //nolint:gosec // tag fits in 13 bits
		aType := ((tag16 - 1) >> 7) & 0x7
		enc := ((tag16 - 1) >> 11) & 0x3
		hasChildren := (((tag16 - 1) >> 10) & 0x1) != 0
		if _, err := d.readAttrValue(aType, enc); err != nil {
			return err
		}
		if hasChildren {
			if err := d.skipChildren(depth + 1); err != nil {
				return err
			}
		}
	}
}

func (d *hpkgTOCDecoder) walkDir(dirPrefix string, depth int) error {
	if depth > 64 {
		return errors.New("hpkg directory tree too deep")
	}
	for {
		tag, err := d.readULEB128()
		if err != nil {
			return err
		}
		if tag == 0 {
			return nil
		}
		tag16 := uint16(tag) //nolint:gosec // tag fits in 13 bits
		aID := (tag16 - 1) & 0x7f
		aType := ((tag16 - 1) >> 7) & 0x7
		enc := ((tag16 - 1) >> 11) & 0x3
		hasChildren := (((tag16 - 1) >> 10) & 0x1) != 0

		val, err := d.readAttrValue(aType, enc)
		if err != nil {
			return err
		}
		if aID != hpkgAttrDirEntry {
			if hasChildren {
				if err := d.skipChildren(depth + 1); err != nil {
					return err
				}
			}
			continue
		}
		if err := d.readEntry(dirPrefix, val.strVal, hasChildren, depth+1); err != nil {
			return err
		}
	}
}

func (d *hpkgTOCDecoder) readEntry(dirPrefix, name string, hasChildren bool, depth int) error {
	d.count++
	if d.count > hpkgMaxTOCEntries {
		return fmt.Errorf("hpkg exceeds %d entries", hpkgMaxTOCEntries)
	}
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		if hasChildren {
			return d.skipChildren(depth)
		}
		return nil
	}

	entryPath := path.Join(dirPrefix, name)
	fileType := uint64(hpkgFileTypeFile)
	perms := int64(-1)
	mtime := time.Date(2024, 9, 11, 6, 51, 47, 0, time.UTC)
	symlinkTarget := ""
	var dataAttr hpkgAttrVal
	hasData := false
	wroteDir := false

	writeDirOnce := func() error {
		if wroteDir {
			return nil
		}
		wroteDir = true
		mode := perms
		if mode < 0 {
			mode = hpkgDefaultDirPerms
		}
		return d.tw.WriteHeader(&tar.Header{
			Name:     "./" + entryPath + "/",
			Typeflag: tar.TypeDir,
			Mode:     mode,
			ModTime:  mtime,
		})
	}

	if hasChildren {
		for {
			tag, err := d.readULEB128()
			if err != nil {
				return err
			}
			if tag == 0 {
				break
			}
			tag16 := uint16(tag) //nolint:gosec // tag fits in 13 bits
			aID := (tag16 - 1) & 0x7f
			aType := ((tag16 - 1) >> 7) & 0x7
			enc := ((tag16 - 1) >> 11) & 0x3
			childHasKids := (((tag16 - 1) >> 10) & 0x1) != 0

			val, err := d.readAttrValue(aType, enc)
			if err != nil {
				return err
			}
			switch aID {
			case hpkgAttrFileType:
				fileType = val.uintVal
			case hpkgAttrFilePerms:
				perms = int64(val.uintVal & 0o7777)
			case hpkgAttrFileMTime:
				mtime = time.Unix(int64(val.uintVal), 0).UTC() //nolint:gosec // unix timestamp
			case hpkgAttrSymlinkPath:
				symlinkTarget = val.strVal
			case hpkgAttrData:
				dataAttr = val
				hasData = true
			case hpkgAttrDirEntry:
				fileType = hpkgFileTypeDir
				if err := writeDirOnce(); err != nil {
					return err
				}
				if err := d.readEntry(entryPath, val.strVal, childHasKids, depth+1); err != nil {
					return err
				}
				continue
			default:
			}
			if childHasKids {
				if err := d.skipChildren(depth + 1); err != nil {
					return err
				}
			}
		}
	}

	switch fileType {
	case hpkgFileTypeDir:
		return writeDirOnce()
	case hpkgFileTypeSymlink:
		return d.tw.WriteHeader(&tar.Header{
			Name:     "./" + entryPath,
			Typeflag: tar.TypeSymlink,
			Linkname: symlinkTarget,
			Mode:     0o777,
			ModTime:  mtime,
		})
	default:
		return d.writeRegEntry(entryPath, perms, mtime, hasData, dataAttr)
	}
}

func (d *hpkgTOCDecoder) writeRegEntry(entryPath string, perms int64, mtime time.Time, hasData bool, dataAttr hpkgAttrVal) error {
	mode := perms
	if mode < 0 {
		mode = hpkgDefaultFilePerms
	}
	var payload []byte
	if hasData {
		if dataAttr.isHeapRaw {
			var err error
			payload, err = d.heap.readRange(dataAttr.rawHeapOff, dataAttr.rawHeapLen)
			if err != nil {
				return fmt.Errorf("read hpkg data for %s: %w", entryPath, err)
			}
		} else {
			payload = dataAttr.rawInline
		}
	}
	hdr := &tar.Header{
		Name:     "./" + entryPath,
		Typeflag: tar.TypeReg,
		Mode:     mode,
		Size:     int64(len(payload)),
		ModTime:  mtime,
	}
	if err := d.tw.WriteHeader(hdr); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := d.tw.Write(payload); err != nil {
			return err
		}
	}
	return nil
}
