package baseimage

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	openBSDArm64MountsTable = `# image      directory  mount point
rootfs.tar   /          /
`
	maxOpenBSDRootfsBytes = 2 << 30 // 2 GiB gzip-bomb guard
)

// OpenBSDArm64 describes the official OpenBSD 8.0 arm64 base set (base80.tgz)
// and its pure-Go conversion pipeline.
var OpenBSDArm64 = &Spec{
	Name:     "openbsd-arm64",
	Filename: "openbsd-8.0-arm64-base80.tgz",
	URL:      "https://cdn.openbsd.org/pub/OpenBSD/8.0/arm64/base80.tgz",
	SHA256:   "92cfeda3da21d14f10f0687d194a3a6ec99fbf89140f927369e37f917ca35ed9",
	Outputs:  []string{"base.mounts", "rootfs.tar"},
	Convert:  convertOpenBSDArm64TarGz,
}

func convertOpenBSDArm64TarGz(srcPath, outDir string, logf func(string, ...any)) error {
	return convertGzipTar(srcPath, outDir, "OpenBSD 8.0 arm64 base80.tgz", openBSDArm64MountsTable, maxOpenBSDRootfsBytes, logf)
}

func convertGzipTar(srcPath, outDir, label, mountsTable string, maxBytes int64, logf func(string, ...any)) error {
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

	logf("  decompressing %s -> rootfs.tar...", label)
	n, err := io.Copy(out, io.LimitReader(gz, maxBytes+1))
	if err != nil {
		_ = out.Close() //nolint:errcheck // already returning copy error
		return fmt.Errorf("decompress rootfs.tar: %w", err)
	}
	if n > maxBytes {
		_ = out.Close() //nolint:errcheck // already returning limit error
		return fmt.Errorf("decompressed rootfs.tar exceeds %d bytes", maxBytes)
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
