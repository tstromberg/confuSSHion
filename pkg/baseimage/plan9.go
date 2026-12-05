package baseimage

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	plan9MountsTable = `# image      directory  mount point
rootfs.iso   /          /
`
	maxPlan9ISOBytes = 2 << 30 // 2 GiB gzip-bomb guard
)

// Plan9 describes the official 9front amd64 ISO9660 image (with Plan 9
// mk9660 -9 extensions) and its pure-Go conversion pipeline.
var Plan9 = &Spec{
	Name:     "plan9",
	Filename: "9front-11952.amd64.iso.gz",
	URL:      "https://9front.org/iso/9front-11952.amd64.iso.gz",
	SHA256:   "59ba79f1304f02c1aae573b337fa2569fc78027ce8e4c2056c4117e971025b91",
	Outputs:  []string{"base.mounts", "rootfs.iso"},
	Convert:  convertPlan9ISOGz,
}

func convertPlan9ISOGz(srcPath, outDir string, logf func(string, ...any)) error {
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

	destPath := filepath.Join(outDir, "rootfs.iso")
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

	logf("  decompressing 9front amd64 ISO -> rootfs.iso...")
	n, err := io.Copy(out, io.LimitReader(gz, maxPlan9ISOBytes+1))
	if err != nil {
		_ = out.Close() //nolint:errcheck // already returning copy error
		return fmt.Errorf("decompress rootfs.iso: %w", err)
	}
	if n > maxPlan9ISOBytes {
		_ = out.Close() //nolint:errcheck // already returning limit error
		return fmt.Errorf("decompressed rootfs.iso exceeds %d bytes", maxPlan9ISOBytes)
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false

	if err := writeAtomicFile(filepath.Join(outDir, "base.mounts"), []byte(plan9MountsTable)); err != nil {
		return fmt.Errorf("write base.mounts: %w", err)
	}
	return nil
}
