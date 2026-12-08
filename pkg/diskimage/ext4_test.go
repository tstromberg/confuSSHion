package diskimage

import (
	"bytes"
	"encoding/binary"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
)

// buildSyntheticExt4 constructs a minimal 4KiB-block 64-bit ext4 filesystem in
// memory containing:
//   - /etc/os-release (regular file stored via depth-0 extent tree)
//   - /bin -> usr/bin (fast inline symlink)
//   - /longlink -> 72-byte target (block-backed symlink via extent tree)
//   - /sparse.bin (regular file with an unwritten/sparse extent followed by data)
//   - /legacy.txt (regular file stored via classic direct block map)
func buildSyntheticExt4() []byte {
	const (
		blockSize      = 4096
		totalBlocks    = 32
		inodeSize      = 256
		inodesPerGroup = 16
		descSize       = 64
		inodeTableBlk  = 4
	)
	img := make([]byte, totalBlocks*blockSize)

	// Superblock at offset 1024.
	sb := img[ext4SuperOffset : ext4SuperOffset+1024]
	binary.LittleEndian.PutUint32(sb[0x00:], inodesPerGroup) // s_inodes_count
	binary.LittleEndian.PutUint32(sb[0x04:], totalBlocks)    // s_blocks_count_lo
	binary.LittleEndian.PutUint32(sb[0x18:], 2)              // s_log_block_size -> 4096
	binary.LittleEndian.PutUint32(sb[0x28:], inodesPerGroup) // s_inodes_per_group
	sb[0x38], sb[0x39] = 0x53, 0xef                          // s_magic
	binary.LittleEndian.PutUint32(sb[0x4c:], 1)              // dynamic inode size revision
	binary.LittleEndian.PutUint16(sb[0x58:], inodeSize)      // s_inode_size
	binary.LittleEndian.PutUint32(sb[0x60:], ext4Incompat64Bit)
	binary.LittleEndian.PutUint16(sb[0xfe:], descSize) // s_desc_size

	// Group 0 descriptor at block 1.
	gd := img[blockSize : blockSize+descSize]
	binary.LittleEndian.PutUint32(gd[0x08:], inodeTableBlk) // bg_inode_table_lo

	inodeAt := func(ino int) []byte {
		off := inodeTableBlk*blockSize + (ino-1)*inodeSize
		return img[off : off+inodeSize]
	}
	writeExtentHeader := func(dst []byte, entries, depth uint16) {
		binary.LittleEndian.PutUint16(dst[0:], ext4ExtentMagic)
		binary.LittleEndian.PutUint16(dst[2:], entries)
		binary.LittleEndian.PutUint16(dst[4:], 4)
		binary.LittleEndian.PutUint16(dst[6:], depth)
	}
	writeExtentLeaf := func(dst []byte, eeBlock uint32, eeLen uint16, pblk uint64) {
		binary.LittleEndian.PutUint32(dst[0:], eeBlock)
		binary.LittleEndian.PutUint16(dst[4:], eeLen)
		binary.LittleEndian.PutUint16(dst[6:], uint16(pblk>>32))
		binary.LittleEndian.PutUint32(dst[8:], uint32(pblk))
	}
	writeDirEnt := func(blk []byte, off int, ino uint32, fileType byte, name string, last bool) int {
		recLen := (8 + len(name) + 3) &^ 3
		if last {
			recLen = len(blk) - off
		}
		binary.LittleEndian.PutUint32(blk[off:], ino)
		binary.LittleEndian.PutUint16(blk[off+4:], uint16(recLen))
		blk[off+6] = byte(len(name))
		blk[off+7] = fileType
		copy(blk[off+8:], name)
		return off + recLen
	}

	// Block 8: root directory (inode 2).
	rootBlk := img[8*blockSize : 9*blockSize]
	off := 0
	off = writeDirEnt(rootBlk, off, 2, 2, ".", false)
	off = writeDirEnt(rootBlk, off, 2, 2, "..", false)
	off = writeDirEnt(rootBlk, off, 11, 2, "etc", false)
	off = writeDirEnt(rootBlk, off, 12, 7, "bin", false)
	off = writeDirEnt(rootBlk, off, 13, 7, "longlink", false)
	off = writeDirEnt(rootBlk, off, 14, 1, "sparse.bin", false)
	off = writeDirEnt(rootBlk, off, 15, 1, "legacy.txt", false)
	off = writeDirEnt(rootBlk, off, 10, 1, "indexed.txt", false)
	// Trailing metadata_csum entry (fileType 0xde) should be ignored.
	writeDirEnt(rootBlk, off, 0, 0xde, "", true)

	rootInode := inodeAt(2)
	binary.LittleEndian.PutUint16(rootInode[0x00:], 0o040755)
	binary.LittleEndian.PutUint32(rootInode[0x04:], blockSize)
	binary.LittleEndian.PutUint32(rootInode[0x20:], ext4ExtentsFlag)
	writeExtentHeader(rootInode[0x28:], 1, 0)
	writeExtentLeaf(rootInode[0x28+12:], 0, 1, 8)

	// Block 9: /etc directory (inode 11).
	etcBlk := img[9*blockSize : 10*blockSize]
	off = 0
	off = writeDirEnt(etcBlk, off, 11, 2, ".", false)
	off = writeDirEnt(etcBlk, off, 2, 2, "..", false)
	writeDirEnt(etcBlk, off, 16, 1, "os-release", true)

	etcInode := inodeAt(11)
	binary.LittleEndian.PutUint16(etcInode[0x00:], 0o040755)
	binary.LittleEndian.PutUint32(etcInode[0x04:], blockSize)
	binary.LittleEndian.PutUint32(etcInode[0x20:], ext4ExtentsFlag)
	writeExtentHeader(etcInode[0x28:], 1, 0)
	writeExtentLeaf(etcInode[0x28+12:], 0, 1, 9)

	// Inode 16: /etc/os-release in block 10.
	osRelease := "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n"
	copy(img[10*blockSize:], osRelease)
	osInode := inodeAt(16)
	binary.LittleEndian.PutUint16(osInode[0x00:], 0o100644)
	binary.LittleEndian.PutUint32(osInode[0x04:], uint32(len(osRelease)))
	binary.LittleEndian.PutUint32(osInode[0x20:], ext4ExtentsFlag)
	writeExtentHeader(osInode[0x28:], 1, 0)
	writeExtentLeaf(osInode[0x28+12:], 0, 1, 10)

	// Inode 12: fast inline symlink /bin -> usr/bin.
	fastTarget := "usr/bin"
	binInode := inodeAt(12)
	binary.LittleEndian.PutUint16(binInode[0x00:], 0o120777)
	binary.LittleEndian.PutUint32(binInode[0x04:], uint32(len(fastTarget)))
	copy(binInode[0x28:], fastTarget)

	// Inode 13: long block-backed symlink in block 11.
	longTarget := strings.Repeat("subdir/", 10) + "target-file"
	copy(img[11*blockSize:], longTarget)
	longInode := inodeAt(13)
	binary.LittleEndian.PutUint16(longInode[0x00:], 0o120777)
	binary.LittleEndian.PutUint32(longInode[0x04:], uint32(len(longTarget)))
	binary.LittleEndian.PutUint32(longInode[0x1c:], blockSize/512)
	binary.LittleEndian.PutUint32(longInode[0x20:], ext4ExtentsFlag)
	writeExtentHeader(longInode[0x28:], 1, 0)
	writeExtentLeaf(longInode[0x28+12:], 0, 1, 11)

	// Inode 14: sparse/unwritten extent (block 0 unwritten, block 1 data in block 12).
	copy(img[12*blockSize:], "TAIL")
	sparseInode := inodeAt(14)
	binary.LittleEndian.PutUint16(sparseInode[0x00:], 0o100644)
	binary.LittleEndian.PutUint32(sparseInode[0x04:], blockSize+4)
	binary.LittleEndian.PutUint32(sparseInode[0x20:], ext4ExtentsFlag)
	writeExtentHeader(sparseInode[0x28:], 2, 0)
	writeExtentLeaf(sparseInode[0x28+12:], 0, 32768+1, 13) // unwritten extent
	writeExtentLeaf(sparseInode[0x28+24:], 1, 1, 12)

	// Inode 15: classic direct block map file in block 14.
	legacyText := "classic ext2 direct block\n"
	copy(img[14*blockSize:], legacyText)
	legacyInode := inodeAt(15)
	binary.LittleEndian.PutUint16(legacyInode[0x00:], 0o100640)
	binary.LittleEndian.PutUint32(legacyInode[0x04:], uint32(len(legacyText)))
	binary.LittleEndian.PutUint32(legacyInode[0x28:], 14)

	// Inode 10: depth-1 extent tree (index -> block 15 leaf -> block 16 data).
	indexedText := "depth-1 extent tree payload\n"
	copy(img[16*blockSize:], indexedText)
	leafBlk := img[15*blockSize : 16*blockSize]
	writeExtentHeader(leafBlk, 1, 0)
	writeExtentLeaf(leafBlk[12:], 0, 1, 16)
	idxInode := inodeAt(10)
	binary.LittleEndian.PutUint16(idxInode[0x00:], 0o100644)
	binary.LittleEndian.PutUint32(idxInode[0x04:], uint32(len(indexedText)))
	binary.LittleEndian.PutUint32(idxInode[0x20:], ext4ExtentsFlag)
	writeExtentHeader(idxInode[0x28:], 1, 1)
	binary.LittleEndian.PutUint32(idxInode[0x28+12:], 0)  // ei_block
	binary.LittleEndian.PutUint32(idxInode[0x28+16:], 15) // ei_leaf_lo

	return img
}

func TestExt4WalkAndOpen(t *testing.T) {
	r := bytes.NewReader(buildSyntheticExt4())

	var names []string
	err := Walk(r, "/", func(name string, _ *File) error {
		names = append(names, name)
		return nil
	})
	if err != nil {
		t.Fatalf("Walk() error = %v", err)
	}
	slices.Sort(names)
	want := []string{".", "bin", "etc", "etc/os-release", "indexed.txt", "legacy.txt", "longlink", "sparse.bin"}
	if !slices.Equal(names, want) {
		t.Fatalf("Walk names = %v, want %v", names, want)
	}

	osFile, err := Open(r, "/etc/os-release")
	if err != nil {
		t.Fatalf("Open(/etc/os-release) error = %v", err)
	}
	gotOS, err := io.ReadAll(io.NewSectionReader(osFile.Data, 0, osFile.Size))
	if err != nil {
		t.Fatalf("read /etc/os-release: %v", err)
	}
	if string(gotOS) != "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n" {
		t.Errorf("/etc/os-release = %q", string(gotOS))
	}

	binLink, err := Open(r, "/bin")
	if err != nil {
		t.Fatalf("Open(/bin) error = %v", err)
	}
	if binLink.Mode&fs.ModeSymlink == 0 || binLink.Target != "usr/bin" {
		t.Errorf("/bin = mode %v target %q, want symlink -> usr/bin", binLink.Mode, binLink.Target)
	}

	longLink, err := Open(r, "/longlink")
	if err != nil {
		t.Fatalf("Open(/longlink) error = %v", err)
	}
	wantLong := strings.Repeat("subdir/", 10) + "target-file"
	if longLink.Target != wantLong {
		t.Errorf("/longlink target = %q, want %q", longLink.Target, wantLong)
	}

	sparseFile, err := Open(r, "/sparse.bin")
	if err != nil {
		t.Fatalf("Open(/sparse.bin) error = %v", err)
	}
	gotSparse, err := io.ReadAll(io.NewSectionReader(sparseFile.Data, 0, sparseFile.Size))
	if err != nil {
		t.Fatalf("read /sparse.bin: %v", err)
	}
	if len(gotSparse) != 4096+4 || !bytes.Equal(gotSparse[:4096], make([]byte, 4096)) || string(gotSparse[4096:]) != "TAIL" {
		t.Errorf("/sparse.bin mismatch: len=%d tail=%q", len(gotSparse), string(gotSparse[4096:]))
	}

	legacyFile, err := Open(r, "/legacy.txt")
	if err != nil {
		t.Fatalf("Open(/legacy.txt) error = %v", err)
	}
	gotLegacy, err := io.ReadAll(io.NewSectionReader(legacyFile.Data, 0, legacyFile.Size))
	if err != nil {
		t.Fatalf("read /legacy.txt: %v", err)
	}
	if string(gotLegacy) != "classic ext2 direct block\n" {
		t.Errorf("/legacy.txt = %q", string(gotLegacy))
	}

	indexedFile, err := Open(r, "/indexed.txt")
	if err != nil {
		t.Fatalf("Open(/indexed.txt) error = %v", err)
	}
	gotIndexed, err := io.ReadAll(io.NewSectionReader(indexedFile.Data, 0, indexedFile.Size))
	if err != nil {
		t.Fatalf("read /indexed.txt: %v", err)
	}
	if string(gotIndexed) != "depth-1 extent tree payload\n" {
		t.Errorf("/indexed.txt = %q", string(gotIndexed))
	}
}
