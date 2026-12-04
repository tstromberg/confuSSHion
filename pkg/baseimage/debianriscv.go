package baseimage

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	debianRISCVMountsTable = `# image      directory  mount point
rootfs.tar   /          /
`
	maxDebianRootfsBytes = 1 << 30 // 1 GiB gzip-bomb guard
)

// DebianRISCV describes the official Debian 13 (trixie) riscv64 rootfs tarball
// from debuerreotype/docker-debian-artifacts and its pure-Go conversion pipeline.
var DebianRISCV = &Spec{
	Name:     "debian-riscv",
	Filename: "debian-13-trixie-riscv64-rootfs.tar.gz",
	URL: "https://raw.githubusercontent.com/debuerreotype/docker-debian-artifacts/" +
		"9389909d9f27ca8d87357d1f34162643840dc8f1/trixie/oci/blobs/rootfs.tar.gz",
	SHA256:   "7e2a264f16d9da2cf2c29cfb971a35bc9c10b3f0d4b549dcc67cdd18cd01a72c",
	Outputs:  []string{"base.mounts", "rootfs.tar"},
	Convert:  convertDebianRISCVTarGz,
}

func convertDebianRISCVTarGz(srcPath, outDir string, logf func(string, ...any)) error {
	srcFile, err := os.Open(filepath.Clean(srcPath))
	if err != nil {
		return fmt.Errorf("open %s: %w", srcPath, err)
	}
	defer srcFile.Close() //nolint:errcheck // read-only source archive

	gz, err := gzip.NewReader(srcFile)
	if err != nil {
		return fmt.Errorf("open gzip stream %s: %w", srcPath, err)
	}
	defer gz.Close() //nolint:errcheck // read-only gzip stream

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

	logf("  decompressing rootfs.tar...")
	n, err := io.Copy(out, io.LimitReader(gz, maxDebianRootfsBytes+1))
	if err != nil {
		_ = out.Close() //nolint:errcheck // already returning copy error
		return fmt.Errorf("decompress rootfs.tar: %w", err)
	}
	if n > maxDebianRootfsBytes {
		_ = out.Close() //nolint:errcheck // already returning limit error
		return fmt.Errorf("decompressed rootfs.tar exceeds %d bytes", maxDebianRootfsBytes)
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false

	if err := writeAtomicFile(filepath.Join(outDir, "base.mounts"), []byte(debianRISCVMountsTable)); err != nil {
		return fmt.Errorf("write base.mounts: %w", err)
	}
	return nil
}
