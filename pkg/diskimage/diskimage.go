// Package diskimage reads the filesystems in disk images: ISO 9660 with Rock
// Ridge extensions, big-endian UFS as Solaris on SPARC makes it, and POSIX/GNU
// TAR archives (such as Debian rootfs layers).
//
// Only directories and file metadata are read while walking. File contents
// stay in the image until they are asked for.
package diskimage

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
)

// maxDir bounds the size of one directory.
const maxDir = 16 << 20

// File describes one entry in an image.
type File struct {
	ModTime time.Time
	Data    io.ReaderAt // the Size bytes of a regular file
	Target  string      // where a symbolic link points
	Owner   string      // optional symbolic owner name (e.g. Plan 9 ISO9660)
	Group   string      // optional symbolic group name (e.g. Plan 9 ISO9660)
	Size    int64
	Mode    fs.FileMode
	UID     int
	GID     int
}

// entry is a named file and where the format keeps it.
type entry struct { //nolint:govet // embedded fields come first
	File

	name string
	at   int64 // a block or inode number
}

// volume is a filesystem in one of the supported formats.
type volume interface {
	// list returns the entries of the directory d. artifact reports that d
	// is only a device of the format and should not be shown.
	list(d *entry) (kids []*entry, artifact bool, err error)
}

// Walk calls fn for the directory dir in the image and for everything
// beneath it, each directory before its contents. Names are relative to
// dir, which is itself named ".".
func Walk(r io.ReaderAt, dir string, fn func(name string, f *File) error) error {
	v, d, err := open(r)
	if err != nil {
		return err
	}
	for part := range strings.SplitSeq(path.Clean("/"+dir), "/") {
		if part == "" {
			continue
		}
		kids, _, err := v.list(d)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(kids, func(k *entry) bool { return k.name == part && k.Mode.IsDir() })
		if i < 0 {
			return fmt.Errorf("%s: no such directory in image", dir)
		}
		d = kids[i]
	}
	return walk(v, d, ".", fn, make(map[int64]bool))
}

// Open looks up a single file or directory by absolute or relative path in an
// ISO 9660 or UFS image without walking unrelated directories.
func Open(r io.ReaderAt, filePath string) (*File, error) {
	v, d, err := open(r)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(path.Clean("/"+filePath), "/"), "/")
	for idx, part := range parts {
		if part == "" {
			continue
		}
		kids, _, err := v.list(d)
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(kids, func(k *entry) bool { return k.name == part })
		if i < 0 {
			return nil, fmt.Errorf("%s: no such file in image", filePath)
		}
		d = kids[i]
		if idx < len(parts)-1 && !d.Mode.IsDir() {
			return nil, fmt.Errorf("%s: not a directory in image", filePath)
		}
	}
	return &d.File, nil
}

// open recognizes the image's format and returns its root directory.
func open(r io.ReaderAt) (volume, *entry, error) {
	has := func(off int64, magic string) bool {
		b := make([]byte, len(magic))
		_, err := r.ReadAt(b, off)
		return err == nil && string(b) == magic
	}
	switch {
	case has(pvdOffset+1, "CD001"):
		return openISO(r)
	case has(ufsMagicOffset, ufsMagic):
		return openUFS(r)
	case has(ext4MagicOffset, ext4Magic):
		return openExt4(r)
	case has(tarMagicOffset, tarMagic):
		return openTAR(r)
	default:
		return nil, nil, errors.New("neither an ISO 9660, big-endian UFS, ext4, nor TAR image")
	}
}

func walk(v volume, d *entry, name string, fn func(string, *File) error, seen map[int64]bool) error {
	if seen[d.at] {
		return fmt.Errorf("%s: directory loop", name)
	}
	seen[d.at] = true
	kids, artifact, err := v.list(d)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if artifact && name != "." {
		return nil
	}
	if err := fn(name, &d.File); err != nil {
		return err
	}
	for _, k := range kids {
		if k.name == "" || k.name == "." || k.name == ".." || strings.ContainsAny(k.name, "/\x00") {
			return fmt.Errorf("%s: bad file name %q", name, k.name)
		}
		child := path.Join(name, k.name)
		if k.Mode.IsDir() {
			err = walk(v, k, child, fn, seen)
		} else {
			err = fn(child, &k.File)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// fileMode converts a Unix st_mode.
func fileMode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	switch m & 0o170000 {
	case 0o040000:
		mode |= fs.ModeDir
	case 0o120000:
		mode |= fs.ModeSymlink
	case 0o020000:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case 0o060000:
		mode |= fs.ModeDevice
	case 0o010000:
		mode |= fs.ModeNamedPipe
	case 0o140000:
		mode |= fs.ModeSocket
	default: // a regular file
	}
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
