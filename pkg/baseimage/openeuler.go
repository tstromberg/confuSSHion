package baseimage

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ulikunitz/xz"
)

const openEulerLoongArchMountsTable = `# image      directory  mount point
rootfs.tar   /          /
`

// OpenEulerLoongArch describes the official openEuler 24.03 LTS loongarch64
// Docker image archive (a single-layer docker-save .tar.xz) and its pure-Go
// extraction pipeline.
var OpenEulerLoongArch = &Spec{
	Name:     "openeuler-loongarch",
	Filename: "openEuler-24.03-LTS-docker.loongarch64.tar.xz",
	URL:      "https://repo.openeuler.org/openEuler-24.03-LTS/docker_img/loongarch64/openEuler-docker.loongarch64.tar.xz",
	SHA256:   "294c1982d21e8f701762574fe87a77a10159f09ad57933b6820bfbf0b2dbbd3a",
	Outputs:  []string{"base.mounts", "rootfs.tar"},
	Convert:  convertOpenEulerDockerTxz,
}

func convertOpenEulerDockerTxz(srcPath, outDir string, logf func(string, ...any)) error {
	srcFile, err := os.Open(filepath.Clean(srcPath))
	if err != nil {
		return fmt.Errorf("open %s: %w", srcPath, err)
	}
	defer srcFile.Close() //nolint:errcheck // read-only source archive

	xr, err := xz.NewReader(srcFile)
	if err != nil {
		return fmt.Errorf("open xz stream %s: %w", srcPath, err)
	}

	tr := tar.NewReader(xr)
	destPath := filepath.Join(outDir, "rootfs.tar")
	tmpPath := destPath + ".tmp"

	extracted := false
	for {
		hdr, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return fmt.Errorf("read docker archive %s: %w", srcPath, nextErr)
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size <= 0 || !strings.HasSuffix(hdr.Name, ".tar") {
			continue
		}

		logf("  extracting openEuler 24.03 LTS loongarch64 layer (%s) -> rootfs.tar...", hdr.Name)
		if err := extractLimitedFile(tr, tmpPath, destPath, maxFreeBSDRootfsBytes); err != nil {
			return err
		}
		extracted = true
		break
	}
	if !extracted {
		return fmt.Errorf("no rootfs layer .tar found in %s", srcPath)
	}

	if err := writeAtomicFile(filepath.Join(outDir, "base.mounts"), []byte(openEulerLoongArchMountsTable)); err != nil {
		return fmt.Errorf("write base.mounts: %w", err)
	}
	return nil
}

func extractLimitedFile(r io.Reader, tmpPath, destPath string, maxBytes int64) error {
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

	n, err := io.Copy(out, io.LimitReader(r, maxBytes+1))
	if err != nil {
		_ = out.Close() //nolint:errcheck // already returning copy error
		return fmt.Errorf("extract rootfs.tar: %w", err)
	}
	if n > maxBytes {
		_ = out.Close() //nolint:errcheck // already returning limit error
		return fmt.Errorf("extracted rootfs.tar exceeds %d bytes", maxBytes)
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
