package baseimage

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ulikunitz/xz"
)

const (
	raspiosMountsTable = `# image      directory  mount point
rootfs.ext4  /          /
`
	maxRaspiosExt4Bytes = 8 << 30 // 8 GiB decompressed ext4 partition guard
	mbrSectorSize       = 512
	mbrLinuxPartType    = 0x83
	ext4HeaderProbeLen  = 2048
	ext4SuperMagicOff   = 1024 + 0x38
)

// Raspios describes the official Raspberry Pi OS Lite (64-bit, Debian 13
// Trixie) disk image and its pure-Go MBR-to-ext4 extraction pipeline.
var Raspios = &Spec{
	Name:     "raspios",
	Filename: "2026-12-05-raspios-trixie-arm64-lite.img.xz",
	URL:      "https://downloads.raspberrypi.com/raspios_lite_arm64/images/raspios_lite_arm64-2026-12-05/2026-12-05-raspios-trixie-arm64-lite.img.xz",
	SHA256:   "995fcc1c74bc91003f861cc381847328ac2f9718bf9b3bcf972dbb11862f1a2b",
	Outputs:  []string{"base.mounts", "rootfs.ext4"},
	Convert:  convertRaspiosImgXz,
}

func convertRaspiosImgXz(srcPath, outDir string, logf func(string, ...any)) error {
	srcFile, err := os.Open(filepath.Clean(srcPath))
	if err != nil {
		return fmt.Errorf("open %s: %w", srcPath, err)
	}
	defer srcFile.Close() //nolint:errcheck // read-only source image

	xr, err := xz.NewReader(bufio.NewReaderSize(srcFile, 1<<20))
	if err != nil {
		return fmt.Errorf("open xz stream %s: %w", srcPath, err)
	}

	var mbr [mbrSectorSize]byte
	if _, err := io.ReadFull(xr, mbr[:]); err != nil {
		return fmt.Errorf("read MBR sector from %s: %w", srcPath, err)
	}
	startLBA, numSectors, err := findMBRLinuxPartition(mbr[:])
	if err != nil {
		return fmt.Errorf("parse MBR partition table in %s: %w", srcPath, err)
	}

	skipBytes := int64(startLBA)*mbrSectorSize - mbrSectorSize
	partBytes := int64(numSectors) * mbrSectorSize
	if skipBytes < 0 || partBytes < ext4HeaderProbeLen || partBytes > maxRaspiosExt4Bytes {
		return fmt.Errorf("invalid Linux ext4 partition geometry (lba=%d sectors=%d)", startLBA, numSectors)
	}

	logf("  extracting Raspberry Pi OS ext4 partition (%d MiB at sector %d)...", partBytes/(1<<20), startLBA)
	if _, err := io.CopyN(io.Discard, xr, skipBytes); err != nil {
		return fmt.Errorf("skip to ext4 partition: %w", err)
	}

	probe := make([]byte, ext4HeaderProbeLen)
	if _, err := io.ReadFull(xr, probe); err != nil {
		return fmt.Errorf("read ext4 superblock header: %w", err)
	}
	if probe[ext4SuperMagicOff] != 0x53 || probe[ext4SuperMagicOff+1] != 0xef {
		return errors.New("partition does not contain an ext4 superblock")
	}

	destPath := filepath.Join(outDir, "rootfs.ext4")
	tmpPath := destPath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644) //nolint:gosec // read-only base image
	if err != nil {
		return fmt.Errorf("create %s: %w", tmpPath, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath) //nolint:errcheck // best-effort cleanup on failure
		}
	}()

	bw := bufio.NewWriterSize(out, 1<<20)
	if _, err := bw.Write(probe); err != nil {
		_ = out.Close() //nolint:errcheck // already returning write error
		return fmt.Errorf("write ext4 header: %w", err)
	}
	if _, err := io.CopyN(bw, xr, partBytes-int64(len(probe))); err != nil {
		_ = out.Close() //nolint:errcheck // already returning copy error
		return fmt.Errorf("extract rootfs.ext4: %w", err)
	}
	if err := bw.Flush(); err != nil {
		_ = out.Close() //nolint:errcheck // already returning flush error
		return fmt.Errorf("flush rootfs.ext4: %w", err)
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false

	if err := writeAtomicFile(filepath.Join(outDir, "base.mounts"), []byte(raspiosMountsTable)); err != nil {
		return fmt.Errorf("write base.mounts: %w", err)
	}
	return nil
}

func findMBRLinuxPartition(mbr []byte) (startLBA, numSectors uint32, err error) {
	if len(mbr) < mbrSectorSize || mbr[510] != 0x55 || mbr[511] != 0xaa {
		return 0, 0, errors.New("missing MBR 0x55AA signature")
	}
	for i := range 4 {
		off := 446 + i*16
		partType := mbr[off+4]
		start := binary.LittleEndian.Uint32(mbr[off+8 : off+12])
		sectors := binary.LittleEndian.Uint32(mbr[off+12 : off+16])
		if partType == mbrLinuxPartType && start > 0 && sectors > 0 {
			return start, sectors, nil
		}
	}
	return 0, 0, errors.New("no Linux (0x83) partition found in MBR")
}
