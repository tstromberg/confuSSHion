package diskimage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"
)

// ISO 9660 with Rock Ridge extensions. An entry is located by its first block.

const (
	sectorSize = 2048
	pvdOffset  = 16 * sectorSize // the primary volume descriptor
	maxAreas   = 16              // continuations of one system use area
	minRecord  = 34              // bytes in the shortest directory record
)

// record is a parsed directory record.
type record struct {
	entry

	child     int64 // first block of a relocated directory, named elsewhere
	relocated bool  // listed here only to hold a relocated directory
}

type iso struct {
	r     io.ReaderAt
	block int64 // bytes per block
	skip  int   // bytes before the system use entries
	plan9 bool  // Plan 9 mk9660 -9 extensions instead of Rock Ridge
}

// openISO reads the volume descriptor and returns the root directory.
func openISO(r io.ReaderAt) (volume, *entry, error) {
	pvd := make([]byte, sectorSize)
	if _, err := r.ReadAt(pvd, pvdOffset); err != nil {
		return nil, nil, fmt.Errorf("read volume descriptor: %w", err)
	}
	img := &iso{r: r, block: int64(binary.LittleEndian.Uint16(pvd[128:]))}
	if pvd[0] != 1 || img.block == 0 {
		return nil, nil, errors.New("bad volume descriptor")
	}

	extent := le32(pvd[156+2:])
	// Plan 9 mk9660 -9 images identify themselves with system ID "PLAN 9...".
	if string(pvd[8:14]) == "PLAN 9" {
		img.plan9 = true
		root, err := img.self(extent)
		if err != nil {
			return nil, nil, err
		}
		return img, &root.entry, nil
	}

	// The root directory's own entry says whether Rock Ridge is in use.
	sec := make([]byte, sectorSize)
	if _, err := r.ReadAt(sec, extent*img.block); err != nil {
		return nil, nil, fmt.Errorf("read root directory: %w", err)
	}
	if n := int(sec[0]); n < minRecord+7 || string(sec[34:36]) != "SP" || sec[38] != 0xbe || sec[39] != 0xef {
		return nil, nil, errors.New("image has no Rock Ridge extensions")
	}
	root, err := img.self(extent)
	if err != nil {
		return nil, nil, err
	}
	img.skip = int(sec[40])
	return img, &root.entry, nil
}

// list returns the entries of d. A directory holding nothing but relocated
// directories, which belong elsewhere, is an artifact.
func (img *iso) list(d *entry) (kids []*entry, artifact bool, err error) {
	if d.Size > maxDir {
		return nil, false, errors.New("directory too large")
	}
	data := make([]byte, d.Size)
	if _, err := img.r.ReadAt(data, d.at*img.block); err != nil {
		return nil, false, fmt.Errorf("read directory: %w", err)
	}
	moved := 0
	for off := 0; off < len(data); {
		n := int(data[off])
		if n == 0 { // records do not cross sectors
			off = (off/sectorSize + 1) * sectorSize
			continue
		}
		if n < minRecord || off+n > len(data) {
			return nil, false, errors.New("bad directory record")
		}
		raw := data[off : off+n]
		off += n
		if raw[32] == 1 && raw[33] <= 1 {
			continue // "." and ".."
		}
		k, err := img.parse(raw)
		if err != nil {
			return nil, false, err
		}
		if k.relocated {
			moved++
			continue
		}
		if k.child != 0 {
			name := k.name
			if k, err = img.self(k.child); err != nil {
				return nil, false, err
			}
			k.name = name
		}
		kids = append(kids, &k.entry)
	}
	return kids, moved > 0 && len(kids) == 0, nil
}

// self returns the directory starting at the given block, as described by
// its own "." record.
func (img *iso) self(extent int64) (*record, error) {
	sec := make([]byte, sectorSize)
	if _, err := img.r.ReadAt(sec, extent*img.block); err != nil {
		return nil, fmt.Errorf("read directory: %w", err)
	}
	if int(sec[0]) < minRecord {
		return nil, errors.New("bad directory record")
	}
	return img.parse(sec[:sec[0]])
}

// parse decodes one directory record.
func (img *iso) parse(raw []byte) (*record, error) {
	n := int(raw[32]) // length of the name
	if 33+n > len(raw) {
		return nil, errors.New("bad directory record")
	}
	if raw[25]&0x80 != 0 {
		return nil, errors.New("files in several extents are not supported")
	}
	name, _, _ := strings.Cut(string(raw[33:33+n]), ";")
	baseName := strings.TrimSuffix(name, ".")
	if img.plan9 {
		baseName = strings.ToLower(baseName)
	}
	k := &record{
		name:    baseName,
		at:      le32(raw[2:]) + int64(raw[1]),
		Size:    le32(raw[10:]),
		ModTime: recordTime(raw[18:25]),
		Mode:    0o444,
	}
	if raw[25]&2 != 0 {
		k.Mode = fs.ModeDir | 0o555
	}
	start := 33 + n + (n+1)%2 + img.skip // names are padded to an odd length
	if start < len(raw) {
		if img.plan9 {
			parsePlan9SystemUse(k, raw[start:], raw[25]&2 != 0)
		} else if err := img.systemUse(k, raw[start:]); err != nil {
			return nil, fmt.Errorf("%s: %w", k.name, err)
		}
	}
	if k.Mode.IsRegular() {
		k.Data = io.NewSectionReader(img.r, k.at*img.block, k.Size)
	}
	if k.Mode&fs.ModeSymlink != 0 {
		k.Size = int64(len(k.Target))
	}
	return k, nil
}

// systemUse applies the Rock Ridge entries in a record's system use area,
// and any continuations of it, to k.
func (img *iso) systemUse(k *record, su []byte) error {
	var name strings.Builder
	slash := false // the link target needs a "/" before its next component
	for range maxAreas {
		var next []byte
		for len(su) >= 4 && int(su[2]) >= 4 && int(su[2]) <= len(su) {
			e := su[:su[2]]
			su = su[su[2]:]
			switch sig := string(e[:2]); {
			case sig == "CE" && len(e) >= 28:
				size := le32(e[20:])
				if size > sectorSize {
					return errors.New("continuation too large")
				}
				next = make([]byte, size)
				if _, err := img.r.ReadAt(next, le32(e[4:])*img.block+le32(e[12:])); err != nil {
					return fmt.Errorf("read continuation: %w", err)
				}
			case sig == "PX" && len(e) >= 36:
				k.Mode = fileMode(binary.LittleEndian.Uint32(e[4:]))
				k.UID, k.GID = int(le32(e[20:])), int(le32(e[28:]))
			case sig == "NM" && len(e) >= 5 && e[4]&0x06 == 0:
				name.Write(e[5:])
			case sig == "SL" && len(e) >= 5:
				for c := e[5:]; len(c) >= 2 && 2+int(c[1]) <= len(c); c = c[2+int(c[1]):] {
					if slash {
						k.Target += "/"
					}
					switch {
					case c[0]&0x02 != 0:
						k.Target += "."
					case c[0]&0x04 != 0:
						k.Target += ".."
					case c[0]&0x08 != 0:
						k.Target += "/"
					default:
						k.Target += string(c[2 : 2+int(c[1])])
					}
					slash = c[0]&0x09 == 0 // not after "/" or a split component
				}
			case sig == "CL" && len(e) >= 12:
				k.child = le32(e[4:])
			case sig == "RE":
				k.relocated = true
			case sig == "ST":
				su = nil
			default: // other entries are of no interest
			}
		}
		if next == nil {
			if name.Len() > 0 {
				k.name = name.String()
			}
			return nil
		}
		su = next
	}
	return errors.New("too many continuations")
}

// parsePlan9SystemUse decodes Plan 9 mk9660 -9 directory record extensions:
// [namelen, name...], [uidlen, uid...], [gidlen, gid...], optional 1-byte pad
// to an even offset, and 4-byte little-endian Plan 9 mode (DMDIR = 0x80000000).
func parsePlan9SystemUse(k *record, su []byte, isDir bool) {
	pos := 0
	readPascal := func() (string, bool) {
		if pos >= len(su) {
			return "", false
		}
		l := int(su[pos])
		pos++
		if pos+l > len(su) {
			return "", false
		}
		s := string(su[pos : pos+l])
		pos += l
		return s, true
	}
	name, ok := readPascal()
	if !ok {
		return
	}
	if name != "" {
		k.name = name
	}
	owner, ok := readPascal()
	if !ok {
		return
	}
	if owner != "" {
		k.Owner = owner
	}
	group, ok := readPascal()
	if !ok {
		return
	}
	if group != "" {
		k.Group = group
	}
	if pos%2 != 0 {
		pos++
	}
	if pos+4 <= len(su) {
		const plan9DMDIR = 0x80000000
		p9mode := binary.LittleEndian.Uint32(su[pos : pos+4])
		k.Mode = fs.FileMode(p9mode & 0o777)
		if p9mode&plan9DMDIR != 0 || isDir {
			k.Mode |= fs.ModeDir
		}
	}
}

// le32 reads the little-endian half of a both-endian 32-bit field.
func le32(b []byte) int64 {
	return int64(binary.LittleEndian.Uint32(b))
}

// recordTime decodes the seven-byte time in a directory record, whose last
// byte is the offset from GMT in quarter hours.
func recordTime(b []byte) time.Time {
	t := time.Date(1900+int(b[0]), time.Month(b[1]), int(b[2]), int(b[3]), int(b[4]), int(b[5]), 0, time.UTC)
	quarters := int(b[6])
	if quarters > 127 { // it is signed
		quarters -= 256
	}
	return t.Add(-time.Duration(quarters) * 15 * time.Minute)
}
