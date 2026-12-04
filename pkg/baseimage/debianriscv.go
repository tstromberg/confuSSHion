package baseimage

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	debianRiscvMountsTable = `# image   directory  mount point
root.tar  /          /
`
	maxDecompressedTarBytes = 2 << 30 // 2 GiB safety cap against gzip bombs
)

// DebianRiscv describes the official Debian 13 (Trixie) riscv64 rootfs tarball
// (pinned debuerreotype build) and pure-Go gzip decompression pipeline.
var DebianRiscv = &Spec{
	Name:     "debian-riscv",
	Filename: "debian-13-trixie-riscv64-rootfs.tar.gz",
	URL:      "https://raw.githubusercontent.com/debuerreotype/docker-debian-artifacts/9389909d9f27ca8d87357d1f34162643840dc8f1/trixie/oci/blobs/rootfs.tar.gz",
	SHA256:   "7e2a264f16d9da2cf2c29cfb971a35bc9c10b3f0d4b549dcc67cdd18cd01a72c",
	Outputs:  []string{"base.mounts", "root.tar"},
	Convert:  convertDebianRiscvTarGz,
}

func convertDebianRiscvTarGz(archivePath, outDir string, logf func(string, ...any)) error {
	src, err := os.Open(filepath.Clean(archivePath))
	if err != nil {
		return fmt.Errorf("open archive %s: %w", archivePath, err)
	}
	defer src.Close() //nolint:errcheck // read-only archive

	gz, err := gzip.NewReader(src)
	if err != nil {
		return fmt.Errorf("open gzip stream %s: %w", archivePath, err)
	}
	defer gz.Close() //nolint:errcheck // read-only gzip stream

	destPath := filepath.Join(outDir, "root.tar")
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

	logf("  decompressing root.tar...")
	n, err := io.Copy(out, io.LimitReader(gz, maxDecompressedTarBytes+1))
	if err != nil {
		_ = out.Close() //nolint:errcheck // returning copy error
		return fmt.Errorf("decompress %s: %w", archivePath, err)
	}
	if n > maxDecompressedTarBytes {
		_ = out.Close() //nolint:errcheck // returning size cap error
		return fmt.Errorf("decompressed %s exceeds %d bytes", archivePath, maxDecompressedTarBytes)
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false

	if err := writeAtomicFile(filepath.Join(outDir, "base.mounts"), []byte(debianRiscvMountsTable)); err != nil {
		return fmt.Errorf("write base.mounts: %w", err)
	}
	return nil
}
