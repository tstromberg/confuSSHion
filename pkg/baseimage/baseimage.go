// Package baseimage fetches, caches, verifies, and converts base OS installer
// ISOs into the read-only filesystem images used by confuSSHion personalities.
package baseimage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	stampFileName       = ".iso.sha256"
	downloadLogInterval = 64 << 20
)

// Spec describes the base OS installer ISO and pure-Go converter for one
// honeypot personality.
type Spec struct {
	Convert  func(isoPath, outDir string, logf func(string, ...any)) error
	Name     string
	Filename string
	URL      string
	SHA256   string
	Outputs  []string
}

// Options configures ISO caching and converted-image output locations.
type Options struct {
	HTTP           *http.Client
	Logf           func(format string, args ...any)
	OutDir         string
	CacheDir       string
	ISOPath        string
	ISOURL         string
	ExpectedSHA256 string
}

// ForDist returns the base image specification for dist, or nil if dist does
// not define an ISO- or rootfs-backed filesystem.
func ForDist(dist string) *Spec {
	switch dist {
	case "solaris11":
		return Solaris11
	case "debian-riscv", "debian-riscv64", "debianriscv":
		return DebianRISCV
	case "haiku", "haiku-x86_64", "haikuos":
		return Haiku
	case "openbsd-arm64", "openbsd":
		return OpenBSDArm64
	case "freebsd-amd64", "freebsd-x86_64", "freebsd":
		return FreeBSDAmd64
	case "ubuntu-amd64", "ubuntu-gpu", "ubuntu":
		return UbuntuAmd64
	case "openwrt", "openwrt-mipsel", "openwrt-mips":
		return OpenWrtMipsel
	case "fedora", "fedora-amd64", "fedora42":
		return Fedora42
	case "netbsd-vax", "netbsd", "vax":
		return NetBSDVax
	case "plan9", "9front":
		return Plan9
	default:
		return nil
	}
}

// DefaultCacheDir returns the default per-user cache directory for downloaded
// base ISOs and converted images.
func DefaultCacheDir() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("determine user cache dir: %w", err)
	}
	return filepath.Join(dir, "confusshion"), nil
}

// Ensure guarantees that converted base images for spec exist in opts.OutDir
// (defaulting to <CacheDir>/<spec.Name>), downloading and caching the source
// ISO if necessary. Returns the path to base.mounts.
func Ensure(ctx context.Context, spec *Spec, opts Options) (string, error) {
	if spec == nil {
		return "", errors.New("nil baseimage spec")
	}
	logf := opts.Logf
	if logf == nil {
		logf = log.Printf
	}
	cacheDir := opts.CacheDir
	if cacheDir == "" {
		var err error
		cacheDir, err = DefaultCacheDir()
		if err != nil {
			return "", err
		}
	}
	outDir := opts.OutDir
	if outDir == "" {
		outDir = filepath.Join(cacheDir, spec.Name)
	}
	isoURL := opts.ISOURL
	if isoURL == "" {
		isoURL = spec.URL
	}
	wantSHA := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
	if wantSHA == "" && isoURL == spec.URL && opts.ISOPath == "" {
		wantSHA = strings.ToLower(spec.SHA256)
	}

	mountsPath := filepath.Join(outDir, "base.mounts")
	if isConvertedReady(outDir, spec.Outputs, wantSHA) {
		return mountsPath, nil
	}

	isoPath, gotSHA, err := ensureISO(ctx, spec, cacheDir, opts.ISOPath, isoURL, wantSHA, opts.HTTP, logf)
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil { //nolint:gosec // read-only base dir shared with unprivileged service
		return "", fmt.Errorf("create base dir %s: %w", outDir, err)
	}
	logf("Converting %s -> %s...", isoPath, outDir)
	start := time.Now()
	if err := spec.Convert(isoPath, outDir, logf); err != nil {
		return "", fmt.Errorf("convert %s: %w", spec.Name, err)
	}
	if gotSHA != "" {
		stampPath := filepath.Join(outDir, stampFileName)
		if err := os.WriteFile(stampPath, []byte(gotSHA+"\n"), 0o644); err != nil { //nolint:gosec // world-readable checksum stamp
			return "", fmt.Errorf("write conversion stamp: %w", err)
		}
	}
	logf("Prepared %s base images in %s (%s)", spec.Name, outDir, time.Since(start).Round(time.Millisecond))
	return mountsPath, nil
}

func isConvertedReady(outDir string, outputs []string, wantSHA string) bool {
	for _, name := range outputs {
		info, err := os.Stat(filepath.Join(outDir, name))
		if err != nil || info.IsDir() || info.Size() == 0 {
			return false
		}
	}
	if wantSHA == "" {
		return true
	}
	stampRaw, err := os.ReadFile(filepath.Join(outDir, stampFileName))
	if errors.Is(err, os.ErrNotExist) {
		// Accept manually imported directories (e.g. from import-solaris11.py)
		// that have all required outputs present.
		return true
	}
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(stampRaw)) == wantSHA
}

func ensureISO(
	ctx context.Context,
	spec *Spec,
	cacheDir, explicitISO, isoURL, wantSHA string,
	httpClient *http.Client,
	logf func(string, ...any),
) (isoPath, actualSHA string, err error) {
	if explicitISO != "" {
		cleaned := filepath.Clean(explicitISO)
		got, hashErr := hashFile(cleaned)
		if hashErr != nil {
			return "", "", fmt.Errorf("read iso %s: %w", cleaned, hashErr)
		}
		if wantSHA != "" && got != wantSHA {
			return "", "", fmt.Errorf("iso %s sha256 = %s, want %s", cleaned, got, wantSHA)
		}
		return cleaned, got, nil
	}

	if err := os.MkdirAll(cacheDir, 0o755); err != nil { //nolint:gosec // cache dir for base ISOs
		return "", "", fmt.Errorf("create iso cache dir %s: %w", cacheDir, err)
	}
	cached := filepath.Join(cacheDir, spec.Filename)
	if _, statErr := os.Stat(cached); statErr == nil {
		got, hashErr := hashFile(cached)
		if hashErr == nil && (wantSHA == "" || got == wantSHA) {
			logf("Using cached %s ISO: %s", spec.Name, cached)
			return cached, got, nil
		}
		logf("Cached ISO %s failed checksum (got %s, want %s); re-downloading...", cached, got, wantSHA)
		_ = os.Remove(cached) //nolint:errcheck // best-effort cleanup of corrupt cache entry
	}

	if isoURL == "" {
		return "", "", fmt.Errorf("no ISO URL configured for %s", spec.Name)
	}
	got, err := downloadISO(ctx, isoURL, cached, wantSHA, httpClient, logf)
	if err != nil {
		return "", "", err
	}
	return cached, got, nil
}

func downloadISO(
	ctx context.Context,
	isoURL, destPath, wantSHA string,
	httpClient *http.Client,
	logf func(string, ...any),
) (string, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Minute}
	}
	logf("Downloading %s -> %s...", isoURL, destPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, isoURL, http.NoBody)
	if err != nil {
		return "", fmt.Errorf("build download request: %w", err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", isoURL, err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only response body
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %s", isoURL, resp.Status)
	}

	partPath := destPath + ".part"
	out, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644) //nolint:gosec // cached read-only ISO
	if err != nil {
		return "", fmt.Errorf("create %s: %w", partPath, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(partPath) //nolint:errcheck // best-effort cleanup on failed download
		}
	}()

	hasher := sha256.New()
	pw := &progressWriter{
		w:     io.MultiWriter(out, hasher),
		total: resp.ContentLength,
		logf:  logf,
	}
	if _, err := io.Copy(pw, resp.Body); err != nil {
		_ = out.Close() //nolint:errcheck // already returning copy error
		return "", fmt.Errorf("stream %s: %w", isoURL, err)
	}
	if err := out.Close(); err != nil {
		return "", fmt.Errorf("close %s: %w", partPath, err)
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if wantSHA != "" && gotSHA != wantSHA {
		return "", fmt.Errorf("downloaded %s sha256 = %s, want %s", isoURL, gotSHA, wantSHA)
	}
	if err := os.Rename(partPath, destPath); err != nil {
		return "", fmt.Errorf("install cached iso %s: %w", destPath, err)
	}
	cleanup = false
	logf("Cached %s (%d MiB, sha256=%s)", destPath, pw.written/(1<<20), gotSHA)
	return gotSHA, nil
}

type progressWriter struct {
	w          io.Writer
	logf       func(string, ...any)
	total      int64
	written    int64
	nextReport int64
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.written += int64(n)
	if p.nextReport == 0 {
		p.nextReport = downloadLogInterval
	}
	if p.written >= p.nextReport {
		for p.nextReport <= p.written {
			p.nextReport += downloadLogInterval
		}
		if p.total > 0 {
			pct := (p.written * 100) / p.total
			p.logf("  downloaded %d / %d MiB (%d%%)", p.written/(1<<20), p.total/(1<<20), pct)
		} else {
			p.logf("  downloaded %d MiB", p.written/(1<<20))
		}
	}
	return n, err
}

func hashFile(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck // read-only file
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
