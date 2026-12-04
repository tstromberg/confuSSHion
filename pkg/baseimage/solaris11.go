package baseimage

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/tstromberg/confuSSHion/pkg/diskimage"
)

const solaris11MountsTable = `# image    directory  mount point
root.ufs   /          /
usr.iso    /          /usr
misc.iso   /var       /var
misc.iso   /opt       /opt
hide       /.autoinstall
hide       /.cdrom
hide       /.install_env
hide       /.volsetid
hide       /jack
hide       /mnt/misc
`

// Solaris11 describes the Oracle Solaris 11.2 SPARC Automated Installer ISO
// and pure-Go conversion pipeline.
var Solaris11 = &Spec{
	Name:     "solaris11",
	Filename: "sol-11_2-ai-sparc.iso",
	URL:      "http://major.butt.care/mirrors/Unix/Sun/Solaris/sol-11_2-ai-sparc.iso", //nolint:revive // HTTP-only mirror; verified by SHA-256
	SHA256:   "f283419ad2e804be95a24242422bfde5926a1ea1e910d7eae0826a36e9b0e829",
	Outputs:  []string{"base.mounts", "root.ufs", "usr.iso", "misc.iso"},
	Convert:  convertSolaris11ISO,
}

func convertSolaris11ISO(isoPath, outDir string, logf func(string, ...any)) error {
	isoFile, err := os.Open(filepath.Clean(isoPath))
	if err != nil {
		return fmt.Errorf("open iso %s: %w", isoPath, err)
	}
	defer isoFile.Close() //nolint:errcheck // read-only ISO

	logf("  extracting root.ufs...")
	if err := extractISOMember(isoFile, "/platform/sun4u/boot_archive", filepath.Join(outDir, "root.ufs"), false); err != nil {
		return fmt.Errorf("extract root.ufs: %w", err)
	}
	logf("  decompressing usr.iso...")
	if err := extractISOMember(isoFile, "/solaris.zlib", filepath.Join(outDir, "usr.iso"), true); err != nil {
		return fmt.Errorf("decompress usr.iso: %w", err)
	}
	logf("  decompressing misc.iso...")
	if err := extractISOMember(isoFile, "/solarismisc.zlib", filepath.Join(outDir, "misc.iso"), true); err != nil {
		return fmt.Errorf("decompress misc.iso: %w", err)
	}
	if err := writeAtomicFile(filepath.Join(outDir, "base.mounts"), []byte(solaris11MountsTable)); err != nil {
		return fmt.Errorf("write base.mounts: %w", err)
	}
	return nil
}

func extractISOMember(isoReader io.ReaderAt, member, destPath string, lofiLZMA bool) error {
	df, err := diskimage.Open(isoReader, member)
	if err != nil {
		return err
	}
	if df.Data == nil {
		return fmt.Errorf("%s: not a regular file", member)
	}

	tmpPath := destPath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644) //nolint:gosec // read-only base image
	if err != nil {
		return fmt.Errorf("create %s: %w", tmpPath, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath) //nolint:errcheck // best-effort cleanup of temp output
		}
	}()

	if lofiLZMA {
		if err := diskimage.DecompressLofiLZMA(df.Data, df.Size, out); err != nil {
			_ = out.Close() //nolint:errcheck // already returning decompression error
			return err
		}
	} else {
		sr := io.NewSectionReader(df.Data, 0, df.Size)
		if _, err := io.Copy(out, sr); err != nil {
			_ = out.Close() //nolint:errcheck // already returning copy error
			return err
		}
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

func writeAtomicFile(destPath string, data []byte) error {
	tmpPath := destPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o644); err != nil { //nolint:gosec // read-only config file
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath) //nolint:errcheck // best-effort cleanup on rename error
		return err
	}
	return nil
}
