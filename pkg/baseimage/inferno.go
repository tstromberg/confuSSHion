package baseimage

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const infernoMountsTable = `# image      directory  mount point
rootfs.tar   /          /
`

// infernoCommit pins Vita Nuova's Inferno Fourth Edition tree
// (github.com/inferno-os/inferno-os) to the commit of 2026-04-21.
const infernoCommit = "36616fe590c21a8d04981dcce15db66639f7bbd7"

// Inferno describes the pinned inferno-os source tree and its conversion to
// the root a hosted (emu) install serves: the portable trees under the Inferno
// root, without the per-host build directories and sources of emu itself.
var Inferno = &Spec{
	Name:     "inferno",
	Filename: "inferno-os-" + infernoCommit[:12] + ".tar.gz",
	URL:      "https://github.com/inferno-os/inferno-os/archive/" + infernoCommit + ".tar.gz",
	SHA256:   "f211e1eb3b035d4d4ce472ea0ea5b2f353fd8e76f8d071a77c76d079751deedf",
	Outputs:  []string{"base.mounts", "rootfs.tar"},
	Convert:  convertInfernoTarGz,
}

// Bounds on the converted tree: the pinned archive expands to about 120 MB
// in 10,500 entries.
const (
	maxInfernoBytes   = 1 << 30
	maxInfernoEntries = 50_000
	infernoUID        = 1000 // the host account that owns the install
)

// infernoTrees are the top-level directories of the source tree a hosted
// install's namespace shows.
var infernoTrees = map[string]bool{
	"appl": true, "dis": true, "fonts": true, "icons": true, "keydb": true, "lib": true,
	"locale": true, "man": true, "module": true, "services": true, "usr": true,
}

// infernoEmptyDirs are the mount points lib/emptydirs has a distribution
// create, which git does not keep.
var infernoEmptyDirs = []string{
	"mail", "man/lib/man", "mnt", "mnt/factotum", "mnt/keys", "mnt/registry", "mnt/wm", "mnt/wsys",
	"n", "n/client", "n/disk", "n/dist", "n/dump", "n/ftp", "n/kfs", "n/local", "n/registry", "n/remote",
	"services/logs", "src", "tmp", "usr/inferno/charon", "usr/inferno/keyring", "usr/inferno/tmp",
}

func convertInfernoTarGz(srcPath, outDir string, logf func(string, ...any)) error {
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

	logf("  extracting inferno-os %s hosted root -> rootfs.tar...", infernoCommit[:12])
	n, err := copyInfernoTree(tar.NewReader(io.LimitReader(gz, maxInfernoBytes)), tar.NewWriter(out))
	if err != nil {
		_ = out.Close() //nolint:errcheck // already returning conversion error
		return fmt.Errorf("convert %s: %w", srcPath, err)
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false
	logf("  wrote %d entries", n)

	if err := writeAtomicFile(filepath.Join(outDir, "base.mounts"), []byte(infernoMountsTable)); err != nil {
		return fmt.Errorf("write base.mounts: %w", err)
	}
	return nil
}

// copyInfernoTree copies the hosted root's trees from the GitHub archive in
// tr to tw, dropping the archive's top directory, and adds the empty mount
// points. It returns the number of entries written.
func copyInfernoTree(tr *tar.Reader, tw *tar.Writer) (int, error) {
	count := 0
	var last *tar.Header
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return count, fmt.Errorf("read archive: %w", err)
		}
		_, rel, _ := strings.Cut(strings.TrimPrefix(hdr.Name, "./"), "/")
		rel = strings.TrimSuffix(rel, "/")
		top, _, _ := strings.Cut(rel, "/")
		if rel == "" || !infernoTrees[top] || path.Clean(rel) != rel || strings.HasPrefix(rel, "../") {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir, tar.TypeReg, tar.TypeSymlink:
		default:
			continue
		}
		count++
		if count > maxInfernoEntries {
			return count, fmt.Errorf("archive exceeds %d entries", maxInfernoEntries)
		}
		last = hdr
		out := &tar.Header{
			Typeflag: hdr.Typeflag, Name: rel, Linkname: hdr.Linkname, Size: hdr.Size,
			Mode: hdr.Mode & 0o777, ModTime: hdr.ModTime, Uid: infernoUID, Gid: infernoUID, Format: tar.FormatPAX,
		}
		if hdr.Typeflag == tar.TypeDir {
			out.Name += "/"
		}
		if err := tw.WriteHeader(out); err != nil {
			return count, fmt.Errorf("write %s: %w", rel, err)
		}
		if hdr.Typeflag == tar.TypeReg {
			if _, err := io.Copy(tw, tr); err != nil {
				return count, fmt.Errorf("copy %s: %w", rel, err)
			}
		}
	}
	if last == nil {
		return count, errors.New("no Inferno trees in archive")
	}
	for _, d := range infernoEmptyDirs {
		hdr := &tar.Header{
			Typeflag: tar.TypeDir, Name: d + "/", Mode: 0o775, ModTime: last.ModTime,
			Uid: infernoUID, Gid: infernoUID, Format: tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return count, fmt.Errorf("write %s: %w", d, err)
		}
		count++
	}
	return count, tw.Close()
}
