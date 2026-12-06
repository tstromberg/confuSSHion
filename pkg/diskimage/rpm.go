package diskimage

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	rpmLeadSize         = 96
	rpmHeaderIntroSize  = 16
	rpmMaxHeaderEntries = 1 << 16
	rpmMaxHeaderBytes   = 64 << 20
	rpmDefaultMaxBytes  = 512 << 20 // 512 MiB per RPM payload guard
	cpioHeaderSize      = 110
	cpioMaxNameSize     = 64 << 10
	cpioMaxSymlinkSize  = 16 << 10

	rpmTagName              = 1000
	rpmTagVersion           = 1001
	rpmTagRelease           = 1002
	rpmTagBuildTime         = 1006
	rpmTagArch              = 1022
	rpmTagFileUsername      = 1039
	rpmTagFileGroupname     = 1040
	rpmTagDirIndexes        = 1116
	rpmTagBaseNames         = 1117
	rpmTagDirNames          = 1118
	rpmTagPayloadCompressor = 1125
	rpmTypeInt32            = 4
	rpmTypeString           = 6
	rpmTypeStringArray      = 8
	rpmTypeI18NString       = 9
	cpioModeTypeMask        = 0o170000
	cpioModeFifo            = 0o010000
	cpioModeChar            = 0o020000
	cpioModeDir             = 0o040000
	cpioModeBlock           = 0o060000
	cpioModeReg             = 0o100000
	cpioModeSymlink         = 0o120000
	cpioModePermMask        = 0o7777
)

var (
	rpmLeadMagic   = []byte{0xed, 0xab, 0xee, 0xdb}
	rpmHeaderMagic = []byte{0x8e, 0xad, 0xe8, 0x01, 0x00, 0x00, 0x00, 0x00}
	xzStreamMagic  = []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}
	zstdFrameMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}
)

// RPMMeta holds package identity metadata parsed from an RPM v4 main header.
type RPMMeta struct {
	BuildTime  time.Time
	Name       string
	Version    string
	Release    string
	Arch       string
	Compressor string
}

// RPMExtractOptions controls how ExtractRPMToTAR writes RPM payload entries.
type RPMExtractOptions struct {
	// Skip reports whether a cleaned absolute path (e.g. "/usr/share/doc/foo")
	// should be omitted from the output TAR.
	Skip func(cleanPath string) bool
	// SeenDirs records cleaned directory paths already written to tw so
	// repeated directory entries across multiple RPMs are emitted only once.
	SeenDirs map[string]bool
	// SeenFiles records cleaned non-directory paths already written to tw so
	// duplicate files across packages are skipped.
	SeenFiles map[string]bool
	// MaxBytes bounds uncompressed bytes read from a single RPM payload.
	// Zero defaults to 512 MiB.
	MaxBytes int64
}

type rpmHeaderEntry struct {
	tag    uint32
	typ    uint32
	offset uint32
	count  uint32
}

type rpmOwner struct {
	user  string
	group string
}

type cpioInodeKey struct {
	ino      uint32
	devMajor uint32
	devMinor uint32
}

type cpioDeferred struct {
	mtime     time.Time
	cleanPath string
	tarName   string
	uname     string
	gname     string
	mode      int64
	uid       int
	gid       int
}

// ExtractRPMToTAR parses an RPM v4 archive from r, decompresses its CPIO
// payload (gzip, bzip2, xz, lzma, zstd, or uncompressed), and streams entries
// into tw.
func ExtractRPMToTAR(r io.Reader, tw *tar.Writer, opts *RPMExtractOptions) (RPMMeta, error) {
	if opts == nil {
		opts = &RPMExtractOptions{}
	}
	br := bufio.NewReaderSize(r, 64<<10)

	var lead [rpmLeadSize]byte
	if _, err := io.ReadFull(br, lead[:]); err != nil {
		return RPMMeta{}, fmt.Errorf("read rpm lead: %w", err)
	}
	if !bytes.Equal(lead[:4], rpmLeadMagic) {
		return RPMMeta{}, errors.New("not an RPM archive (bad lead magic)")
	}

	// Signature header (padded to 8-byte boundary).
	if _, _, err := readRPMHeader(br, true); err != nil {
		return RPMMeta{}, fmt.Errorf("read rpm signature header: %w", err)
	}
	// Main header (no trailing padding before payload).
	entries, store, err := readRPMHeader(br, false)
	if err != nil {
		return RPMMeta{}, fmt.Errorf("read rpm main header: %w", err)
	}
	meta, owners := parseRPMMainHeader(entries, store)

	payload, closeFn, err := openRPMPayload(br, meta.Compressor)
	if err != nil {
		return meta, fmt.Errorf("open rpm payload (%q): %w", meta.Compressor, err)
	}
	defer closeFn()

	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = rpmDefaultMaxBytes
	}
	if err := extractCPIOToTAR(payload, tw, owners, opts, maxBytes); err != nil {
		return meta, err
	}
	return meta, nil
}

func readRPMHeader(r io.Reader, pad8 bool) ([]rpmHeaderEntry, []byte, error) {
	var intro [rpmHeaderIntroSize]byte
	if _, err := io.ReadFull(r, intro[:]); err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(intro[:8], rpmHeaderMagic) {
		return nil, nil, errors.New("bad rpm header magic")
	}
	nindex := binary.BigEndian.Uint32(intro[8:12])
	hsize := binary.BigEndian.Uint32(intro[12:16])
	if nindex > rpmMaxHeaderEntries {
		return nil, nil, fmt.Errorf("rpm header index count %d exceeds limit", nindex)
	}
	if hsize > rpmMaxHeaderBytes {
		return nil, nil, fmt.Errorf("rpm header store size %d exceeds limit", hsize)
	}

	indexBuf := make([]byte, int(nindex)*16)
	if _, err := io.ReadFull(r, indexBuf); err != nil {
		return nil, nil, fmt.Errorf("read rpm header index: %w", err)
	}
	store := make([]byte, hsize)
	if _, err := io.ReadFull(r, store); err != nil {
		return nil, nil, fmt.Errorf("read rpm header store: %w", err)
	}
	if pad8 {
		if pad := (8 - (hsize % 8)) % 8; pad > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(pad)); err != nil {
				return nil, nil, fmt.Errorf("skip rpm signature padding: %w", err)
			}
		}
	}

	entries := make([]rpmHeaderEntry, nindex)
	for i := range entries {
		off := i * 16
		entries[i] = rpmHeaderEntry{
			tag:    binary.BigEndian.Uint32(indexBuf[off : off+4]),
			typ:    binary.BigEndian.Uint32(indexBuf[off+4 : off+8]),
			offset: binary.BigEndian.Uint32(indexBuf[off+8 : off+12]),
			count:  binary.BigEndian.Uint32(indexBuf[off+12 : off+16]),
		}
	}
	return entries, store, nil
}

func parseRPMMainHeader(entries []rpmHeaderEntry, store []byte) (meta RPMMeta, owners map[string]rpmOwner) {
	var baseNames, dirNames, fileUsers, fileGroups []string
	var dirIndexes []uint32

	for _, e := range entries {
		switch e.tag {
		case rpmTagName:
			meta.Name = readRPMString(store, e.offset)
		case rpmTagVersion:
			meta.Version = readRPMString(store, e.offset)
		case rpmTagRelease:
			meta.Release = readRPMString(store, e.offset)
		case rpmTagArch:
			meta.Arch = readRPMString(store, e.offset)
		case rpmTagPayloadCompressor:
			meta.Compressor = strings.ToLower(strings.TrimSpace(readRPMString(store, e.offset)))
		case rpmTagBuildTime:
			if e.typ == rpmTypeInt32 && e.count >= 1 && uint64(e.offset)+4 <= uint64(len(store)) {
				ts := binary.BigEndian.Uint32(store[e.offset : e.offset+4])
				meta.BuildTime = time.Unix(int64(ts), 0).UTC()
			}
		case rpmTagBaseNames:
			if e.typ == rpmTypeStringArray {
				baseNames = readRPMStringArray(store, e.offset, e.count)
			}
		case rpmTagDirNames:
			if e.typ == rpmTypeStringArray {
				dirNames = readRPMStringArray(store, e.offset, e.count)
			}
		case rpmTagDirIndexes:
			if e.typ == rpmTypeInt32 {
				dirIndexes = readRPMUint32Array(store, e.offset, e.count)
			}
		case rpmTagFileUsername:
			if e.typ == rpmTypeStringArray {
				fileUsers = readRPMStringArray(store, e.offset, e.count)
			}
		case rpmTagFileGroupname:
			if e.typ == rpmTypeStringArray {
				fileGroups = readRPMStringArray(store, e.offset, e.count)
			}
		default:
		}
	}

	owners = make(map[string]rpmOwner, len(baseNames))
	for i, base := range baseNames {
		if i >= len(dirIndexes) {
			break
		}
		di := int(dirIndexes[i])
		if di < 0 || di >= len(dirNames) {
			continue
		}
		clean := path.Clean("/" + dirNames[di] + base)
		var o rpmOwner
		if i < len(fileUsers) {
			o.user = fileUsers[i]
		}
		if i < len(fileGroups) {
			o.group = fileGroups[i]
		}
		if o.user != "" || o.group != "" {
			owners[clean] = o
		}
	}
	return meta, owners
}

func readRPMString(store []byte, off uint32) string {
	if int(off) >= len(store) {
		return ""
	}
	rest := store[off:]
	if before, _, ok := bytes.Cut(rest, []byte{0}); ok {
		return string(before)
	}
	return string(rest)
}

func readRPMStringArray(store []byte, off, count uint32) []string {
	if int(off) >= len(store) || count == 0 {
		return nil
	}
	out := make([]string, 0, min(int(count), 4096))
	pos := int(off)
	for i := uint32(0); i < count && pos < len(store); i++ {
		idx := bytes.IndexByte(store[pos:], 0)
		if idx < 0 {
			out = append(out, string(store[pos:]))
			break
		}
		out = append(out, string(store[pos:pos+idx]))
		pos += idx + 1
	}
	return out
}

func readRPMUint32Array(store []byte, off, count uint32) []uint32 {
	if uint64(off)+uint64(count)*4 > uint64(len(store)) {
		return nil
	}
	out := make([]uint32, count)
	pos := int(off)
	for i := range out {
		out[i] = binary.BigEndian.Uint32(store[pos : pos+4])
		pos += 4
	}
	return out
}

func openRPMPayload(br *bufio.Reader, compressor string) (io.Reader, func(), error) {
	noop := func() {}
	peek, err := br.Peek(6)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, noop, err
	}

	// Uncompressed CPIO payload (rare, used in tests or uncompressed RPMs).
	if len(peek) >= 6 && (string(peek[:6]) == "070701" || string(peek[:6]) == "070702") {
		return br, noop, nil
	}
	// Detect by stream magic when unambiguous, falling back to RPM header tag.
	switch {
	case len(peek) >= 2 && peek[0] == 0x1f && peek[1] == 0x8b:
		compressor = "gzip"
	case len(peek) >= 6 && bytes.Equal(peek[:6], xzStreamMagic):
		compressor = "xz"
	case len(peek) >= 3 && string(peek[:3]) == "BZh":
		compressor = "bzip2"
	case len(peek) >= 4 && bytes.Equal(peek[:4], zstdFrameMagic):
		compressor = "zstd"
	case compressor == "":
		compressor = "gzip"
	default:
		// Trust the compressor named by the RPM header.
	}

	switch compressor {
	case "gzip":
		gr, err := gzip.NewReader(br)
		if err != nil {
			return nil, noop, err
		}
		return gr, func() { _ = gr.Close() }, nil //nolint:errcheck // a payload read error surfaces first
	case "bzip2":
		return bzip2.NewReader(br), noop, nil
	case "xz":
		xr, err := xz.NewReader(br)
		if err != nil {
			return nil, noop, err
		}
		return xr, noop, nil
	case "lzma":
		lr, err := lzma.NewReader(br)
		if err != nil {
			return nil, noop, err
		}
		return lr, noop, nil
	case "zstd":
		zr, err := zstd.NewReader(br)
		if err != nil {
			return nil, noop, err
		}
		return zr, zr.Close, nil
	default:
		return nil, noop, fmt.Errorf("unsupported rpm payload compressor %q", compressor)
	}
}

type countedReader struct {
	r     io.Reader
	limit int64
	read  int64
}

func (c *countedReader) Read(p []byte) (int, error) {
	if c.read >= c.limit {
		return 0, fmt.Errorf("rpm payload exceeds %d byte limit", c.limit)
	}
	if int64(len(p)) > c.limit-c.read {
		p = p[:c.limit-c.read]
	}
	n, err := c.r.Read(p)
	c.read += int64(n)
	return n, err
}

//nolint:gocognit,maintidx,revive // one linear pass over the CPIO stream; splitting it scatters the hard-link state
func extractCPIOToTAR(
	payload io.Reader,
	tw *tar.Writer,
	owners map[string]rpmOwner,
	opts *RPMExtractOptions,
	maxBytes int64,
) error {
	cr := &countedReader{r: payload, limit: maxBytes}
	deferred := make(map[cpioInodeKey][]cpioDeferred)
	var deferredOrder []cpioInodeKey

	var hdrBuf [cpioHeaderSize]byte
	for {
		if _, err := io.ReadFull(cr, hdrBuf[:]); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("read cpio header: %w", err)
		}
		magic := string(hdrBuf[0:6])
		if magic != "070701" && magic != "070702" {
			return fmt.Errorf("unsupported cpio magic %q", magic)
		}
		ino, err := parseCPIOHex(hdrBuf[6:14])
		if err != nil {
			return err
		}
		mode, err := parseCPIOHex(hdrBuf[14:22])
		if err != nil {
			return err
		}
		uid, err := parseCPIOHex(hdrBuf[22:30])
		if err != nil {
			return err
		}
		gid, err := parseCPIOHex(hdrBuf[30:38])
		if err != nil {
			return err
		}
		nlink, err := parseCPIOHex(hdrBuf[38:46])
		if err != nil {
			return err
		}
		mtimeSec, err := parseCPIOHex(hdrBuf[46:54])
		if err != nil {
			return err
		}
		fileSize, err := parseCPIOHex(hdrBuf[54:62])
		if err != nil {
			return err
		}
		devMajor, err := parseCPIOHex(hdrBuf[62:70])
		if err != nil {
			return err
		}
		devMinor, err := parseCPIOHex(hdrBuf[70:78])
		if err != nil {
			return err
		}
		rdevMajor, err := parseCPIOHex(hdrBuf[78:86])
		if err != nil {
			return err
		}
		rdevMinor, err := parseCPIOHex(hdrBuf[86:94])
		if err != nil {
			return err
		}
		nameSize, err := parseCPIOHex(hdrBuf[94:102])
		if err != nil {
			return err
		}
		if nameSize == 0 || nameSize > cpioMaxNameSize {
			return fmt.Errorf("invalid cpio name size %d", nameSize)
		}

		nameBuf := make([]byte, nameSize)
		if _, err := io.ReadFull(cr, nameBuf); err != nil {
			return fmt.Errorf("read cpio name: %w", err)
		}
		if namePad := (4 - ((cpioHeaderSize + nameSize) % 4)) % 4; namePad > 0 {
			if _, err := io.CopyN(io.Discard, cr, int64(namePad)); err != nil {
				return fmt.Errorf("skip cpio name padding: %w", err)
			}
		}

		rawName := strings.TrimRight(string(nameBuf), "\x00")
		if rawName == "TRAILER!!!" {
			break
		}

		dataPad := int64((4 - (fileSize % 4)) % 4)
		clean := path.Clean("/" + strings.TrimPrefix(rawName, "./"))
		tarName := strings.TrimPrefix(clean, "/")
		mtime := time.Unix(int64(mtimeSec), 0).UTC()
		permMode := int64(mode & cpioModePermMask)
		own := owners[clean]

		skipEntry := clean == "/" || tarName == "" || (opts.Skip != nil && opts.Skip(clean))

		switch mode & cpioModeTypeMask {
		case cpioModeDir:
			if fileSize > 0 {
				if _, err := io.CopyN(io.Discard, cr, int64(fileSize)+dataPad); err != nil {
					return err
				}
			}
			if skipEntry || (opts.SeenDirs != nil && opts.SeenDirs[clean]) {
				continue
			}
			if opts.SeenDirs != nil {
				opts.SeenDirs[clean] = true
			}
			hdr := &tar.Header{
				Typeflag: tar.TypeDir,
				Name:     tarName + "/",
				Mode:     permMode,
				Uid:      int(uid),
				Gid:      int(gid),
				Uname:    own.user,
				Gname:    own.group,
				ModTime:  mtime,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}

		case cpioModeSymlink:
			if fileSize > cpioMaxSymlinkSize {
				return fmt.Errorf("cpio symlink %q target too long (%d bytes)", clean, fileSize)
			}
			targetBuf := make([]byte, fileSize)
			if _, err := io.ReadFull(cr, targetBuf); err != nil {
				return fmt.Errorf("read cpio symlink %q: %w", clean, err)
			}
			if dataPad > 0 {
				if _, err := io.CopyN(io.Discard, cr, dataPad); err != nil {
					return err
				}
			}
			if skipEntry || (opts.SeenFiles != nil && opts.SeenFiles[clean]) {
				continue
			}
			if opts.SeenFiles != nil {
				opts.SeenFiles[clean] = true
			}
			hdr := &tar.Header{
				Typeflag: tar.TypeSymlink,
				Name:     tarName,
				Linkname: string(targetBuf),
				Mode:     0o777,
				Uid:      int(uid),
				Gid:      int(gid),
				Uname:    own.user,
				Gname:    own.group,
				ModTime:  mtime,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}

		case cpioModeReg:
			key := cpioInodeKey{ino: ino, devMajor: devMajor, devMinor: devMinor}
			// In SVR4 newc CPIO, hard-linked regular files carry filesize==0 on
			// all occurrences except the last one. Buffer earlier names so they
			// become tar.TypeLink pointing to the entry that receives the bytes.
			if nlink > 1 && fileSize == 0 {
				if !skipEntry && (opts.SeenFiles == nil || !opts.SeenFiles[clean]) {
					if _, exists := deferred[key]; !exists {
						deferredOrder = append(deferredOrder, key)
					}
					deferred[key] = append(deferred[key], cpioDeferred{
						cleanPath: clean,
						tarName:   tarName,
						uname:     own.user,
						gname:     own.group,
						mtime:     mtime,
						mode:      permMode,
						uid:       int(uid),
						gid:       int(gid),
					})
				}
				continue
			}

			curEntry := cpioDeferred{
				cleanPath: clean,
				tarName:   tarName,
				uname:     own.user,
				gname:     own.group,
				mtime:     mtime,
				mode:      permMode,
				uid:       int(uid),
				gid:       int(gid),
			}
			var candidates []cpioDeferred
			if !skipEntry && (opts.SeenFiles == nil || !opts.SeenFiles[clean]) {
				candidates = append(candidates, curEntry)
			}
			if nlink > 1 {
				for _, d := range deferred[key] {
					if opts.SeenFiles == nil || !opts.SeenFiles[d.cleanPath] {
						candidates = append(candidates, d)
					}
				}
				delete(deferred, key)
			}

			if len(candidates) == 0 {
				if _, err := io.CopyN(io.Discard, cr, int64(fileSize)+dataPad); err != nil {
					return err
				}
				continue
			}

			primary := candidates[0]
			if opts.SeenFiles != nil {
				opts.SeenFiles[primary.cleanPath] = true
			}
			hdr := &tar.Header{
				Typeflag: tar.TypeReg,
				Name:     primary.tarName,
				Size:     int64(fileSize),
				Mode:     primary.mode,
				Uid:      primary.uid,
				Gid:      primary.gid,
				Uname:    primary.uname,
				Gname:    primary.gname,
				ModTime:  primary.mtime,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if fileSize > 0 {
				if _, err := io.CopyN(tw, cr, int64(fileSize)); err != nil {
					return fmt.Errorf("copy cpio file %q: %w", primary.cleanPath, err)
				}
			}
			if dataPad > 0 {
				if _, err := io.CopyN(io.Discard, cr, dataPad); err != nil {
					return err
				}
			}
			for _, link := range candidates[1:] {
				if opts.SeenFiles != nil {
					if opts.SeenFiles[link.cleanPath] {
						continue
					}
					opts.SeenFiles[link.cleanPath] = true
				}
				hdr := &tar.Header{
					Typeflag: tar.TypeLink,
					Name:     link.tarName,
					Linkname: primary.tarName,
					Mode:     link.mode,
					Uid:      link.uid,
					Gid:      link.gid,
					Uname:    link.uname,
					Gname:    link.gname,
					ModTime:  link.mtime,
				}
				if err := tw.WriteHeader(hdr); err != nil {
					return err
				}
			}

		case cpioModeChar, cpioModeBlock, cpioModeFifo:
			if fileSize > 0 {
				if _, err := io.CopyN(io.Discard, cr, int64(fileSize)+dataPad); err != nil {
					return err
				}
			}
			if skipEntry || (opts.SeenFiles != nil && opts.SeenFiles[clean]) {
				continue
			}
			if opts.SeenFiles != nil {
				opts.SeenFiles[clean] = true
			}
			var tf byte
			switch mode & cpioModeTypeMask {
			case cpioModeChar:
				tf = tar.TypeChar
			case cpioModeBlock:
				tf = tar.TypeBlock
			default:
				tf = tar.TypeFifo
			}
			hdr := &tar.Header{
				Typeflag: tf,
				Name:     tarName,
				Mode:     permMode,
				Uid:      int(uid),
				Gid:      int(gid),
				Uname:    own.user,
				Gname:    own.group,
				ModTime:  mtime,
				Devmajor: int64(rdevMajor),
				Devminor: int64(rdevMinor),
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}

		default:
			if fileSize > 0 || dataPad > 0 {
				if _, err := io.CopyN(io.Discard, cr, int64(fileSize)+dataPad); err != nil {
					return err
				}
			}
		}
	}

	// Flush any hard-linked 0-byte files whose inode never saw filesize > 0.
	for _, key := range deferredOrder {
		group := deferred[key]
		if len(group) == 0 {
			continue
		}
		primary := group[0]
		if opts.SeenFiles != nil {
			if opts.SeenFiles[primary.cleanPath] {
				continue
			}
			opts.SeenFiles[primary.cleanPath] = true
		}
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     primary.tarName,
			Size:     0,
			Mode:     primary.mode,
			Uid:      primary.uid,
			Gid:      primary.gid,
			Uname:    primary.uname,
			Gname:    primary.gname,
			ModTime:  primary.mtime,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		for _, link := range group[1:] {
			if opts.SeenFiles != nil {
				if opts.SeenFiles[link.cleanPath] {
					continue
				}
				opts.SeenFiles[link.cleanPath] = true
			}
			hdr := &tar.Header{
				Typeflag: tar.TypeLink,
				Name:     link.tarName,
				Linkname: primary.tarName,
				Mode:     link.mode,
				Uid:      link.uid,
				Gid:      link.gid,
				Uname:    link.uname,
				Gname:    link.gname,
				ModTime:  link.mtime,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseCPIOHex(b []byte) (uint32, error) {
	v, err := strconv.ParseUint(string(b), 16, 32)
	if err != nil {
		return 0, fmt.Errorf("parse cpio hex %q: %w", string(b), err)
	}
	return uint32(v), nil
}
