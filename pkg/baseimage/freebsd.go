package baseimage

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ulikunitz/xz"
)

const (
	freeBSDAmd64MountsTable = `# image      directory  mount point
rootfs.tar   /          /
`
	maxFreeBSDRootfsBytes = 2 << 30 // 2 GiB xz-bomb guard
)

// FreeBSDAmd64 describes the official FreeBSD 15.1-RELEASE amd64 base.txz
// distribution set and its pure-Go conversion pipeline.
var FreeBSDAmd64 = &Spec{
	Name:     "freebsd-amd64",
	Filename: "freebsd-15.1-amd64-base.txz",
	URL:      "https://download.freebsd.org/releases/amd64/15.1-RELEASE/base.txz",
	SHA256:   "3768988b151c20f965679062b065c63a977d6bbb9f47fd83695ec2c40790c18f",
	Outputs:  []string{"base.mounts", "rootfs.tar"},
	Convert:  convertFreeBSDAmd64Txz,
}

// FreeBSDArm64 is the official arm64 distribution set.
var FreeBSDArm64 = &Spec{
	Name: "freebsd-arm64", Filename: "freebsd-15.1-arm64-base.txz",
	URL:     "https://download.freebsd.org/releases/arm64/15.1-RELEASE/base.txz",
	SHA256:  "5b7a46a0abfbe23a1d4454b5600e2efcfce16b705bc7e9c851c37470c035ef98",
	Outputs: []string{"base.mounts", "rootfs.tar"},
	Convert: func(src, out string, logf func(string, ...any)) error {
		return convertXzTar(src, out, "FreeBSD 15.1 arm64 base.txz", freeBSDAmd64MountsTable, logf)
	},
}

func convertFreeBSDAmd64Txz(srcPath, outDir string, logf func(string, ...any)) error {
	return convertXzTar(srcPath, outDir, "FreeBSD 15.1 amd64 base.txz", freeBSDAmd64MountsTable, logf)
}

func convertXzTar(srcPath, outDir, label, mountsTable string, logf func(string, ...any)) error {
	srcFile, err := os.Open(filepath.Clean(srcPath))
	if err != nil {
		return fmt.Errorf("open %s: %w", srcPath, err)
	}
	defer srcFile.Close() //nolint:errcheck // read-only source archive

	xr, err := xz.NewReader(srcFile)
	if err != nil {
		return fmt.Errorf("open xz stream %s: %w", srcPath, err)
	}

	destPath := filepath.Join(outDir, "rootfs.tar")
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

	logf("  decompressing %s -> rootfs.tar...", label)
	n, err := io.Copy(out, io.LimitReader(xr, maxFreeBSDRootfsBytes+1))
	if err != nil {
		_ = out.Close() //nolint:errcheck // already returning copy error
		return fmt.Errorf("decompress rootfs.tar: %w", err)
	}
	if n > maxFreeBSDRootfsBytes {
		_ = out.Close() //nolint:errcheck // already returning limit error
		return fmt.Errorf("decompressed rootfs.tar exceeds %d bytes", maxFreeBSDRootfsBytes)
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false

	if err := writeAtomicFile(filepath.Join(outDir, "base.mounts"), []byte(mountsTable)); err != nil {
		return fmt.Errorf("write base.mounts: %w", err)
	}
	return nil
}
