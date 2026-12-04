package diskimage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"
)

// Big-endian UFS, version 1. An entry is located by its inode number.

const (
	ufsSuper       = 8192 // the superblock
	ufsMagicOffset = ufsSuper + 1372
	ufsMagic       = "\x00\x01\x19\x54"
	ufsRoot        = 2 // the root directory's inode
	inodeSize      = 128
	directBlocks   = 12      // block addresses held in an inode
	indirectLevels = 3       // trees of block addresses hanging off an inode
	fastLink       = 60      // shorter link targets are held in the inode
	maxLink        = 1024    // bytes in a link target
	maxFile        = 1 << 31 // bytes in a file
)

type ufs struct {
	r io.ReaderAt

	// From the superblock.
	iblkno, cgoffset, cgmask int64 // where cylinder groups keep inodes
	bsize, fsize, frag       int64 // block and fragment sizes
	inopb, ipg, fpg          int64 // inodes and fragments per block and group
}

// ufsFile reads one file through its block addresses.
type ufsFile struct {
	u     *ufs
	inode []byte
	size  int64
}

func openUFS(r io.ReaderAt) (volume, *entry, error) {
	sb := make([]byte, ufsMagicOffset-ufsSuper)
	if _, err := r.ReadAt(sb, ufsSuper); err != nil {
		return nil, nil, fmt.Errorf("read superblock: %w", err)
	}
	u := &ufs{
		r:      r,
		iblkno: be32(sb[0x10:]), cgoffset: be32(sb[0x18:]), cgmask: be32(sb[0x1c:]),
		bsize: be32(sb[0x30:]), fsize: be32(sb[0x34:]), frag: be32(sb[0x38:]),
		inopb: be32(sb[0x78:]), ipg: be32(sb[0xb8:]), fpg: be32(sb[0xbc:]),
	}
	if u.bsize < 512 || u.bsize > 1<<16 || u.fsize == 0 || u.inopb == 0 || u.ipg == 0 {
		return nil, nil, errors.New("bad superblock")
	}
	root, err := u.entry(ufsRoot, "")
	if err != nil {
		return nil, nil, err
	}
	return u, root, nil
}

func (u *ufs) list(d *entry) (kids []*entry, artifact bool, err error) {
	f, err := u.file(d.at)
	if err != nil {
		return nil, false, err
	}
	if f.size > maxDir {
		return nil, false, errors.New("directory too large")
	}
	data := make([]byte, f.size)
	if _, err := f.ReadAt(data, 0); err != nil {
		return nil, false, fmt.Errorf("read directory: %w", err)
	}
	for off := 0; off+8 <= len(data); {
		number := be32(data[off:])
		length := int(binary.BigEndian.Uint16(data[off+4:]))
		n := int(binary.BigEndian.Uint16(data[off+6:]))
		if length == 0 {
			break
		}
		if length < 8+n || off+length > len(data) {
			return nil, false, errors.New("bad directory entry")
		}
		name := string(data[off+8 : off+8+n])
		off += length
		if number == 0 || name == "." || name == ".." {
			continue
		}
		k, err := u.entry(number, name)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", name, err)
		}
		kids = append(kids, k)
	}
	return kids, false, nil
}

// file reads inode n.
func (u *ufs) file(n int64) (*ufsFile, error) {
	group := n / u.ipg
	start := u.fpg*group + u.cgoffset*(group&^u.cgmask)
	block := start + u.iblkno + n%u.ipg/u.inopb*u.frag
	inode := make([]byte, inodeSize)
	if _, err := u.r.ReadAt(inode, block*u.fsize+n%u.inopb*inodeSize); err != nil {
		return nil, fmt.Errorf("read inode %d: %w", n, err)
	}
	size := binary.BigEndian.Uint64(inode[8:])
	if size > maxFile {
		return nil, fmt.Errorf("inode %d: file too large", n)
	}
	return &ufsFile{u: u, inode: inode, size: int64(size)}, nil
}

// entry describes inode n, listed as name.
func (u *ufs) entry(n int64, name string) (*entry, error) {
	f, err := u.file(n)
	if err != nil {
		return nil, err
	}
	e := &entry{
		name:    name,
		at:      n,
		Mode:    fileMode(uint32(binary.BigEndian.Uint16(f.inode))),
		Size:    f.size,
		ModTime: time.Unix(be32(f.inode[0x18:]), 0).UTC(),
		UID:     int(be32(f.inode[0x74:])),
		GID:     int(be32(f.inode[0x78:])),
	}
	if e.Mode.IsRegular() {
		e.Data = f
	}
	if e.Mode&fs.ModeSymlink == 0 {
		return e, nil
	}
	if f.size > maxLink {
		return nil, errors.New("link target too long")
	}
	if be32(f.inode[0x68:]) == 0 && f.size < fastLink { // it owns no blocks
		e.Target = string(f.inode[0x28 : 0x28+f.size])
		return e, nil
	}
	target := make([]byte, f.size)
	if _, err := f.ReadAt(target, 0); err != nil {
		return nil, fmt.Errorf("read link: %w", err)
	}
	e.Target = string(target)
	return e, nil
}

// ReadAt implements io.ReaderAt.
func (f *ufsFile) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) && off < f.size {
		in := off % f.u.bsize
		want := min(int64(len(p)-n), f.u.bsize-in, f.size-off)
		addr, err := f.u.address(f.inode, off/f.u.bsize)
		if err != nil {
			return n, err
		}
		chunk := p[n : n+int(want)]
		if addr == 0 {
			clear(chunk) // a hole
		} else if _, err := f.u.r.ReadAt(chunk, addr*f.u.fsize+in); err != nil {
			return n, err
		}
		n += int(want)
		off += want
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// address returns the fragment address of block i of a file, or 0 for a
// hole.
func (u *ufs) address(inode []byte, i int64) (int64, error) {
	if i < directBlocks {
		return be32(inode[0x28+4*i:]), nil
	}
	i -= directBlocks
	per := u.bsize / 4 // addresses in a block
	span := per        // blocks reached through this level
	for level := range int64(indirectLevels) {
		if i >= span {
			i -= span
			span *= per
			continue
		}
		addr := be32(inode[0x58+4*level:])
		for span > 1 && addr != 0 {
			span /= per
			var b [4]byte
			if _, err := u.r.ReadAt(b[:], addr*u.fsize+i/span*4); err != nil {
				return 0, fmt.Errorf("read indirect block: %w", err)
			}
			addr = be32(b[:])
			i %= span
		}
		return addr, nil
	}
	return 0, errors.New("block number out of range")
}

// be32 reads a big-endian 32-bit field.
func be32(b []byte) int64 {
	return int64(binary.BigEndian.Uint32(b))
}
