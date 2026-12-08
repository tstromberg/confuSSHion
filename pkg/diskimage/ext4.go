package diskimage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"
)

// Read-only Linux ext2/ext3/ext4 reader. Supports 1KiB/2KiB/4KiB blocks,
// 32-byte and 64-byte group descriptors (EXT4_FEATURE_INCOMPAT_64BIT),
// extent trees (including unwritten extents) as well as classic indirect
// block maps, fast inline symlinks, and linear/HTree directory blocks.

const (
	ext4SuperOffset = 1024
	ext4MagicOffset = ext4SuperOffset + 0x38
	ext4Magic       = "\x53\xef"
	ext4RootInode   = 2

	ext4Incompat64Bit = 0x0080
	ext4ExtentsFlag   = 0x00080000
	ext4ExtentMagic   = 0xf30a
	ext4FastSymlink   = 60
	ext4MaxExtentDep  = 6
)

type ext4 struct {
	r io.ReaderAt

	blockSize      int64
	inodesPerGroup int64
	inodeSize      int64
	descSize       int64
	gdtOffset      int64
	inodesCount    int64
	blocksCount    int64
	incompat       uint32
	is64Bit        bool
}

type ext4File struct {
	fs    *ext4
	inode []byte
	size  int64
	flags uint32
}

func openExt4(r io.ReaderAt) (volume, *entry, error) {
	sb := make([]byte, 1024)
	if _, err := r.ReadAt(sb, ext4SuperOffset); err != nil {
		return nil, nil, fmt.Errorf("read ext4 superblock: %w", err)
	}
	if sb[0x38] != 0x53 || sb[0x39] != 0xef {
		return nil, nil, errors.New("not an ext4 superblock")
	}

	logBlockSize := binary.LittleEndian.Uint32(sb[0x18:])
	if logBlockSize > 6 {
		return nil, nil, fmt.Errorf("invalid ext4 log_block_size %d", logBlockSize)
	}
	blockSize := int64(1024) << logBlockSize
	inodesCount := int64(binary.LittleEndian.Uint32(sb[0x00:]))
	blocksCount := int64(binary.LittleEndian.Uint32(sb[0x04:]))
	inodesPerGroup := int64(binary.LittleEndian.Uint32(sb[0x28:]))
	revLevel := binary.LittleEndian.Uint32(sb[0x4c:])
	incompat := binary.LittleEndian.Uint32(sb[0x60:])

	inodeSize := int64(128)
	if revLevel >= 1 {
		inodeSize = int64(binary.LittleEndian.Uint16(sb[0x58:]))
		if inodeSize < 128 || inodeSize > blockSize {
			return nil, nil, fmt.Errorf("invalid ext4 inode_size %d", inodeSize)
		}
	}

	is64Bit := incompat&ext4Incompat64Bit != 0
	descSize := int64(32)
	if is64Bit {
		if ds := int64(binary.LittleEndian.Uint16(sb[0xfe:])); ds >= 64 {
			descSize = ds
		} else {
			descSize = 64
		}
		blocksHi := int64(binary.LittleEndian.Uint32(sb[0x150:]) & 0x7fffffff)
		blocksCount |= blocksHi << 32
	}
	if inodesPerGroup <= 0 || inodesCount <= 0 {
		return nil, nil, errors.New("bad ext4 superblock geometry")
	}

	gdtBlock := int64(1)
	if blockSize == 1024 {
		gdtBlock = 2
	}
	e := &ext4{
		r:              r,
		blockSize:      blockSize,
		inodesPerGroup: inodesPerGroup,
		inodeSize:      inodeSize,
		descSize:       descSize,
		gdtOffset:      gdtBlock * blockSize,
		inodesCount:    inodesCount,
		blocksCount:    blocksCount,
		incompat:       incompat,
		is64Bit:        is64Bit,
	}
	root, err := e.entry(ext4RootInode, "")
	if err != nil {
		return nil, nil, err
	}
	return e, root, nil
}

func (e *ext4) readInode(ino int64) ([]byte, error) {
	if ino <= 0 || ino > e.inodesCount {
		return nil, fmt.Errorf("ext4 inode %d out of range", ino)
	}
	group := (ino - 1) / e.inodesPerGroup
	index := (ino - 1) % e.inodesPerGroup

	desc := make([]byte, e.descSize)
	if _, err := e.r.ReadAt(desc, e.gdtOffset+group*e.descSize); err != nil {
		return nil, fmt.Errorf("read group descriptor %d: %w", group, err)
	}
	tableBlock := int64(binary.LittleEndian.Uint32(desc[0x08:]))
	if e.is64Bit && e.descSize >= 64 {
		tableBlock |= int64(binary.LittleEndian.Uint32(desc[0x28:])&0x7fffffff) << 32
	}

	buf := make([]byte, e.inodeSize)
	off := tableBlock*e.blockSize + index*e.inodeSize
	if _, err := e.r.ReadAt(buf, off); err != nil {
		return nil, fmt.Errorf("read inode %d: %w", ino, err)
	}
	return buf, nil
}

func (e *ext4) file(ino int64) (*ext4File, error) {
	inode, err := e.readInode(ino)
	if err != nil {
		return nil, err
	}
	mode := uint32(binary.LittleEndian.Uint16(inode[0x00:]))
	size := uint64(binary.LittleEndian.Uint32(inode[0x04:]))
	if mode&0o170000 == 0o100000 { // regular file uses 64-bit size (i_size_high)
		size |= uint64(binary.LittleEndian.Uint32(inode[0x6c:])) << 32
	}
	if size > maxFile {
		return nil, fmt.Errorf("inode %d: file too large (%d)", ino, size)
	}
	flags := binary.LittleEndian.Uint32(inode[0x20:])
	return &ext4File{fs: e, inode: inode, size: int64(size), flags: flags}, nil
}

func (e *ext4) entry(ino int64, name string) (*entry, error) {
	f, err := e.file(ino)
	if err != nil {
		return nil, err
	}
	mode := fileMode(uint32(binary.LittleEndian.Uint16(f.inode[0x00:])))
	uid := uint32(binary.LittleEndian.Uint16(f.inode[0x02:])) | (uint32(binary.LittleEndian.Uint16(f.inode[0x78:])) << 16)
	gid := uint32(binary.LittleEndian.Uint16(f.inode[0x18:])) | (uint32(binary.LittleEndian.Uint16(f.inode[0x7a:])) << 16)
	mtime := int64(int32(binary.LittleEndian.Uint32(f.inode[0x10:]))) //nolint:gosec // signed Unix timestamp
	ent := &entry{
		name:    name,
		at:      ino,
		Mode:    mode,
		Size:    f.size,
		ModTime: time.Unix(mtime, 0).UTC(),
		UID:     int(uid),
		GID:     int(gid),
	}
	if mode.IsRegular() {
		ent.Data = f
		return ent, nil
	}
	if mode&fs.ModeSymlink == 0 {
		return ent, nil
	}
	if f.size > maxLink {
		return nil, fmt.Errorf("inode %d: symlink too long (%d)", ino, f.size)
	}
	blocksLo := binary.LittleEndian.Uint32(f.inode[0x1c:])
	fileACL := uint64(binary.LittleEndian.Uint32(f.inode[0x68:])) | (uint64(binary.LittleEndian.Uint16(f.inode[0x76:])) << 32)
	var eaSectors uint32
	if fileACL != 0 {
		eaSectors = uint32(e.blockSize / 512) //nolint:gosec // blockSize <= 64KiB
	}
	if blocksLo == eaSectors && f.size <= ext4FastSymlink && f.flags&ext4ExtentsFlag == 0 {
		ent.Target = string(f.inode[0x28 : 0x28+f.size])
		return ent, nil
	}
	target := make([]byte, f.size)
	if _, err := f.ReadAt(target, 0); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read symlink %d: %w", ino, err)
	}
	ent.Target = string(target)
	return ent, nil
}

func (e *ext4) list(d *entry) (kids []*entry, artifact bool, err error) {
	f, err := e.file(d.at)
	if err != nil {
		return nil, false, err
	}
	if f.size > maxDir {
		return nil, false, errors.New("ext4 directory too large")
	}
	data := make([]byte, f.size)
	if _, err := f.ReadAt(data, 0); err != nil && !errors.Is(err, io.EOF) {
		return nil, false, fmt.Errorf("read ext4 directory: %w", err)
	}
	// Walk directory block-by-block so HTree/checksum boundaries never desync.
	for blkStart := 0; blkStart < len(data); blkStart += int(e.blockSize) {
		blkEnd := min(blkStart+int(e.blockSize), len(data))
		for off := blkStart; off+8 <= blkEnd; {
			ino := int64(binary.LittleEndian.Uint32(data[off:]))
			recLen := int(binary.LittleEndian.Uint16(data[off+4:]))
			nameLen := int(data[off+6])
			fileType := data[off+7]
			if recLen < 8 || off+recLen > blkEnd {
				break
			}
			// fileType 0xDE is an ext4 metadata_csum directory tail entry.
			if ino != 0 && fileType != 0xde && nameLen > 0 && 8+nameLen <= recLen {
				name := string(data[off+8 : off+8+nameLen])
				if name != "." && name != ".." {
					k, entErr := e.entry(ino, name)
					if entErr != nil {
						return nil, false, fmt.Errorf("%s: %w", name, entErr)
					}
					kids = append(kids, k)
				}
			}
			off += recLen
		}
	}
	return kids, false, nil
}

// ReadAt implements io.ReaderAt for an ext4 regular file, directory, or long symlink.
func (f *ext4File) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) && off < f.size {
		inBlk := off % f.fs.blockSize
		want := min(int64(len(p)-n), f.fs.blockSize-inBlk, f.size-off)
		lblk := off / f.fs.blockSize
		pblk, err := f.physicalBlock(lblk)
		if err != nil {
			return n, err
		}
		chunk := p[n : n+int(want)]
		if pblk == 0 {
			clear(chunk)
		} else if _, err := f.fs.r.ReadAt(chunk, pblk*f.fs.blockSize+inBlk); err != nil {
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

func (f *ext4File) physicalBlock(lblk int64) (int64, error) {
	if f.flags&ext4ExtentsFlag != 0 {
		return f.fs.lookupExtent(f.inode[0x28:0x64], lblk, 0)
	}
	return f.fs.lookupBlockMap(f.inode[0x28:0x64], lblk)
}

func (e *ext4) lookupExtent(node []byte, lblk int64, recDepth int) (int64, error) {
	if recDepth > ext4MaxExtentDep || len(node) < 12 {
		return 0, errors.New("corrupt ext4 extent tree")
	}
	if binary.LittleEndian.Uint16(node[0:]) != ext4ExtentMagic {
		return 0, errors.New("bad ext4 extent magic")
	}
	entries := int(binary.LittleEndian.Uint16(node[2:]))
	depth := binary.LittleEndian.Uint16(node[6:])
	if 12+entries*12 > len(node) {
		return 0, errors.New("ext4 extent entry count exceeds node")
	}
	if depth == 0 {
		for i := range entries {
			off := 12 + i*12
			eeBlock := int64(binary.LittleEndian.Uint32(node[off:]))
			eeLen := int64(binary.LittleEndian.Uint16(node[off+4:]))
			unwritten := false
			if eeLen > 32768 {
				unwritten = true
				eeLen -= 32768
			}
			if lblk >= eeBlock && lblk < eeBlock+eeLen {
				if unwritten {
					return 0, nil
				}
				startHi := int64(binary.LittleEndian.Uint16(node[off+6:]))
				startLo := int64(binary.LittleEndian.Uint32(node[off+8:]))
				return ((startHi << 32) | startLo) + (lblk - eeBlock), nil
			}
		}
		return 0, nil // sparse hole
	}

	// Internal index node: find last entry with ei_block <= lblk.
	var childBlock int64
	found := false
	for i := range entries {
		off := 12 + i*12
		eiBlock := int64(binary.LittleEndian.Uint32(node[off:]))
		if eiBlock > lblk {
			break
		}
		leafLo := int64(binary.LittleEndian.Uint32(node[off+4:]))
		leafHi := int64(binary.LittleEndian.Uint16(node[off+8:]))
		childBlock = (leafHi << 32) | leafLo
		found = true
	}
	if !found || childBlock == 0 {
		return 0, nil
	}
	buf := make([]byte, e.blockSize)
	if _, err := e.r.ReadAt(buf, childBlock*e.blockSize); err != nil {
		return 0, fmt.Errorf("read ext4 extent block %d: %w", childBlock, err)
	}
	return e.lookupExtent(buf, lblk, recDepth+1)
}

func (e *ext4) lookupBlockMap(iblock []byte, lblk int64) (int64, error) {
	if lblk < 12 {
		return int64(binary.LittleEndian.Uint32(iblock[lblk*4:])), nil
	}
	lblk -= 12
	ptrs := e.blockSize / 4
	span := ptrs
	for level := 1; level <= 3; level++ {
		if lblk < span {
			blk := int64(binary.LittleEndian.Uint32(iblock[(11+level)*4:]))
			for step := level; step > 0 && blk != 0; step-- {
				span /= ptrs
				idx := lblk / span
				lblk %= span
				var raw [4]byte
				if _, err := e.r.ReadAt(raw[:], blk*e.blockSize+idx*4); err != nil {
					return 0, fmt.Errorf("read ext4 indirect block: %w", err)
				}
				blk = int64(binary.LittleEndian.Uint32(raw[:]))
			}
			return blk, nil
		}
		lblk -= span
		span *= ptrs
	}
	return 0, nil
}
