package baseimage

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/tstromberg/confuSSHion/pkg/diskimage"
)

const haikuMountsTable = `# image      directory  mount point
rootfs.tar   /          /
`

// Haiku describes the official Haiku OS R1/beta5 (hrev57937_129) x86_64 core
// system HPKG package and its pure-Go conversion pipeline.
var Haiku = &Spec{
	Name:     "haiku",
	Filename: "haiku-r1~beta5_hrev57937_129-1-x86_64.hpkg",
	URL: "https://haiku-repository.cdn.haiku-os.org/r1beta5/x86_64/" +
		"r1~beta5_hrev57937_129/packages/haiku-r1~beta5_hrev57937_129-1-x86_64.hpkg",
	SHA256:  "9326c239f2cfdcd5eddaa7b9b90c12b281f7a65008e687054eeb00bf07d16a31",
	Outputs: []string{"base.mounts", "rootfs.tar"},
	Convert: convertHaikuHPKG,
}

func convertHaikuHPKG(srcPath, outDir string, logf func(string, ...any)) error {
	srcFile, err := os.Open(filepath.Clean(srcPath))
	if err != nil {
		return fmt.Errorf("open %s: %w", srcPath, err)
	}
	defer srcFile.Close() //nolint:errcheck // read-only HPKG archive

	info, err := srcFile.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", srcPath, err)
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

	logf("  extracting Haiku /boot/system from HPKG -> rootfs.tar...")
	if err := diskimage.ConvertHPKGToTAR(srcFile, info.Size(), "boot/system", out); err != nil {
		_ = out.Close() //nolint:errcheck // already returning conversion error
		return fmt.Errorf("convert HPKG: %w", err)
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false

	if err := writeAtomicFile(filepath.Join(outDir, "base.mounts"), []byte(haikuMountsTable)); err != nil {
		return fmt.Errorf("write base.mounts: %w", err)
	}
	return nil
}
