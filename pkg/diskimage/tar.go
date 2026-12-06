package diskimage

import (
	"archive/tar"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
)

const (
	tarMagicOffset = 257
	tarMagic       = "ustar"
	maxTarEntries  = 200_000
)

type tarOffsetReader struct {
	r   io.ReaderAt
	off int64
}

func (t *tarOffsetReader) Read(p []byte) (int, error) {
	n, err := t.r.ReadAt(p, t.off)
	t.off += int64(n)
	return n, err
}

func (t *tarOffsetReader) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
		if offset < 0 {
			return 0, errors.New("negative seek offset")
		}
		t.off = offset
	case io.SeekCurrent:
		next := t.off + offset
		if next < 0 {
			return 0, errors.New("negative seek offset")
		}
		t.off = next
	default:
		return 0, errors.New("unsupported seek whence")
	}
	return t.off, nil
}

type tarVolume struct {
	kids map[int64][]*entry
}

func (v *tarVolume) list(d *entry) ([]*entry, bool, error) {
	return v.kids[d.at], false, nil
}

type pendingHardlink struct {
	entry  *entry
	target string
}

// openTAR indexes a POSIX/GNU TAR archive lazily, keeping regular file bytes in
// r via io.NewSectionReader rather than loading them into memory.
func openTAR(r io.ReaderAt) (volume, *entry, error) {
	or := &tarOffsetReader{r: r}
	tr := tar.NewReader(or)

	nextInode := int64(1)
	allocInode := func() int64 {
		id := nextInode
		nextInode++
		return id
	}

	root := &entry{
		File: File{Mode: fs.ModeDir | 0o755}, //nolint:modernize // Go requires keyed embedded struct init alongside sibling fields
		name: "",
		at:   allocInode(),
	}
	byPath := map[string]*entry{"/": root}
	kids := map[int64][]*entry{root.at: nil}
	var hardlinks []pendingHardlink

	ensureDir := func(dirPath string) *entry {
		if existing := byPath[dirPath]; existing != nil {
			return existing
		}
		parts := strings.Split(strings.TrimPrefix(dirPath, "/"), "/")
		curPath := "/"
		cur := root
		for _, part := range parts {
			if part == "" {
				continue
			}
			nextPath := path.Join(curPath, part)
			next := byPath[nextPath]
			if next == nil {
				next = &entry{
					File: File{Mode: fs.ModeDir | 0o755}, //nolint:modernize // Go requires keyed embedded struct init alongside sibling fields
					name: part,
					at:   allocInode(),
				}
				byPath[nextPath] = next
				kids[cur.at] = append(kids[cur.at], next)
			}
			curPath = nextPath
			cur = next
		}
		return cur
	}

	count := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read tar header: %w", err)
		}
		count++
		if count > maxTarEntries {
			return nil, nil, fmt.Errorf("tar archive exceeds %d entries", maxTarEntries)
		}
		if hdr.Size < 0 {
			return nil, nil, fmt.Errorf("tar entry %q has negative size %d", hdr.Name, hdr.Size)
		}
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader ||
			hdr.Typeflag == tar.TypeGNULongName || hdr.Typeflag == tar.TypeGNULongLink {
			continue
		}

		clean := normalizeTarPath(hdr.Name)
		if clean == "/" {
			root.Mode = fs.ModeDir | tarPermMode(hdr.Mode)
			root.UID = hdr.Uid
			root.GID = hdr.Gid
			root.ModTime = hdr.ModTime.UTC()
			continue
		}

		parent := ensureDir(path.Dir(clean))
		base := path.Base(clean)
		e := buildTarEntry(r, hdr, base, or.off, allocInode())
		if hdr.Typeflag == tar.TypeLink {
			hardlinks = append(hardlinks, pendingHardlink{
				entry:  e,
				target: normalizeTarPath(hdr.Linkname),
			})
		}

		if old := byPath[clean]; old != nil {
			// Replace an earlier synthesized or duplicate entry cleanly.
			e.at = old.at
			replaceEntry(kids[parent.at], old, e)
		} else {
			kids[parent.at] = append(kids[parent.at], e)
		}
		byPath[clean] = e
	}

	for _, hl := range hardlinks {
		if target := byPath[hl.target]; target != nil {
			hl.entry.Data = target.Data
			hl.entry.Size = target.Size
			if hl.entry.Mode == 0 {
				hl.entry.Mode = target.Mode
			}
		}
	}

	for _, list := range kids {
		slices.SortFunc(list, func(a, b *entry) int { return cmp.Compare(a.name, b.name) })
	}
	return &tarVolume{kids: kids}, root, nil
}

func normalizeTarPath(name string) string {
	trimmed := strings.TrimPrefix(name, "./")
	return path.Clean("/" + trimmed)
}

func tarPermMode(m int64) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	if m&0o4000 != 0 {
		mode |= fs.ModeSetuid
	}
	if m&0o2000 != 0 {
		mode |= fs.ModeSetgid
	}
	if m&0o1000 != 0 {
		mode |= fs.ModeSticky
	}
	return mode
}

func buildTarEntry(r io.ReaderAt, hdr *tar.Header, name string, dataOff, inode int64) *entry {
	mode := tarPermMode(hdr.Mode)
	e := &entry{
		File: File{ //nolint:modernize // Go requires keyed embedded struct init alongside sibling fields
			ModTime: hdr.ModTime.UTC(),
			Owner:   hdr.Uname,
			Group:   hdr.Gname,
			UID:     hdr.Uid,
			GID:     hdr.Gid,
		},
		name: name,
		at:   inode,
	}
	switch hdr.Typeflag {
	case tar.TypeDir:
		e.Mode = fs.ModeDir | mode
		e.Size = 4096
	case tar.TypeSymlink:
		e.Mode = fs.ModeSymlink | fs.ModePerm
		e.Target = hdr.Linkname
		e.Size = int64(len(hdr.Linkname))
	case tar.TypeChar:
		e.Mode = fs.ModeDevice | fs.ModeCharDevice | mode
	case tar.TypeBlock:
		e.Mode = fs.ModeDevice | mode
	case tar.TypeFifo:
		e.Mode = fs.ModeNamedPipe | mode
	default: // TypeReg, TypeRegA, TypeLink
		e.Mode = mode
		e.Size = hdr.Size
		if hdr.Typeflag != tar.TypeLink {
			e.Data = io.NewSectionReader(r, dataOff, hdr.Size)
		}
	}
	return e
}

func replaceEntry(list []*entry, old, replacement *entry) {
	for i := range list {
		if list[i] == old {
			list[i] = replacement
			return
		}
	}
}
