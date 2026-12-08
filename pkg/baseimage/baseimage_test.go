package baseimage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ulikunitz/xz"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEnsureDownloadsCachesAndSkipsRepeatWork(t *testing.T) {
	payload := []byte("fake-solaris-iso-contents-for-unit-test")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	var downloads atomic.Int32
	var converts atomic.Int32

	spec := &Spec{
		Name:     "testos",
		Filename: "testos.iso",
		URL:      "http://mirror.example/testos.iso",
		SHA256:   hexSum,
		Outputs:  []string{"base.mounts", "root.ufs"},
		Convert: func(isoPath, outDir string, _ func(string, ...any)) error {
			converts.Add(1)
			raw, err := os.ReadFile(isoPath)
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(outDir, "root.ufs"), raw, 0o644); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(outDir, "base.mounts"), []byte("root.ufs / /\n"), 0o644)
		},
	}

	cli := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			downloads.Add(1)
			return &http.Response{
				StatusCode:    http.StatusOK,
				Status:        "200 OK",
				ContentLength: int64(len(payload)),
				Header:        make(http.Header),
				Body:          io.NopCloser(bytes.NewReader(payload)),
			}, nil
		}),
	}

	tmp := t.TempDir()
	opts := Options{
		HTTP:     cli,
		CacheDir: filepath.Join(tmp, "cache"),
		OutDir:   filepath.Join(tmp, "out"),
		Logf:     func(string, ...any) {},
	}

	// First run: downloads ISO, caches it, converts it.
	mounts, err := Ensure(t.Context(), spec, opts)
	if err != nil {
		t.Fatalf("first Ensure() error = %v", err)
	}
	if mounts != filepath.Join(opts.OutDir, "base.mounts") {
		t.Errorf("mounts = %q", mounts)
	}
	if downloads.Load() != 1 || converts.Load() != 1 {
		t.Fatalf("after first run: downloads=%d converts=%d, want 1, 1", downloads.Load(), converts.Load())
	}

	// Second run: outputs already exist -> neither download nor convert.
	if _, err := Ensure(t.Context(), spec, opts); err != nil {
		t.Fatalf("second Ensure() error = %v", err)
	}
	if downloads.Load() != 1 || converts.Load() != 1 {
		t.Errorf("after second run: downloads=%d converts=%d, want 1, 1", downloads.Load(), converts.Load())
	}

	// Third run into a fresh OutDir: reuses cached ISO -> 0 extra downloads, 1 convert.
	opts2 := opts
	opts2.OutDir = filepath.Join(tmp, "out2")
	if _, err := Ensure(t.Context(), spec, opts2); err != nil {
		t.Fatalf("third Ensure() error = %v", err)
	}
	if downloads.Load() != 1 || converts.Load() != 2 {
		t.Errorf("after third run: downloads=%d converts=%d, want 1, 2", downloads.Load(), converts.Load())
	}

	// Corrupt cached ISO and force re-download.
	if err := os.WriteFile(filepath.Join(opts.CacheDir, spec.Filename), []byte("corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	opts3 := opts
	opts3.OutDir = filepath.Join(tmp, "out3")
	if _, err := Ensure(t.Context(), spec, opts3); err != nil {
		t.Fatalf("fourth Ensure() after corrupt cache error = %v", err)
	}
	if downloads.Load() != 2 || converts.Load() != 3 {
		t.Errorf("after corrupt cache: downloads=%d converts=%d, want 2, 3", downloads.Load(), converts.Load())
	}
}

func TestEnsureRejectsBadChecksum(t *testing.T) {
	spec := &Spec{
		Name:     "testos",
		Filename: "testos.iso",
		URL:      "http://mirror.example/testos.iso",
		SHA256:   "0000000000000000000000000000000000000000000000000000000000000000",
		Outputs:  []string{"base.mounts"},
		Convert:  func(string, string, func(string, ...any)) error { return nil },
	}
	cli := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader([]byte("tampered"))),
			}, nil
		}),
	}
	tmp := t.TempDir()
	_, err := Ensure(t.Context(), spec, Options{
		HTTP:     cli,
		CacheDir: filepath.Join(tmp, "cache"),
		OutDir:   filepath.Join(tmp, "out"),
		Logf:     func(string, ...any) {},
	})
	if err == nil {
		t.Fatal("Ensure() succeeded with mismatched SHA-256, want error")
	}
}

func TestConvertSolaris11ISOLive(t *testing.T) {
	isoPath := os.Getenv("CONFUSSHION_SOLARIS_ISO")
	if isoPath == "" {
		t.Skip("set CONFUSSHION_SOLARIS_ISO to test pure-Go conversion of a real Solaris 11.2 ISO")
	}
	outDir := t.TempDir()
	mounts, err := Ensure(t.Context(), Solaris11, Options{
		ISOPath:        isoPath,
		OutDir:         outDir,
		ExpectedSHA256: Solaris11.SHA256,
		Logf:           t.Logf,
	})
	if err != nil {
		t.Fatalf("Ensure(Solaris11) error = %v", err)
	}
	if _, err := os.Stat(mounts); err != nil {
		t.Fatalf("stat %s: %v", mounts, err)
	}
}

func TestForDistAndConvertersNetBSDAndFedora(t *testing.T) {
	if got := ForDist("netbsd-vax"); got != NetBSDVax {
		t.Fatalf("ForDist(netbsd-vax) = %v, want NetBSDVax", got)
	}
	if got := ForDist("fedora"); got != Fedora42 {
		t.Fatalf("ForDist(fedora) = %v, want Fedora42", got)
	}

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	body := []byte("hello-rootfs\n")
	if err := tw.WriteHeader(&tar.Header{Name: "etc/test", Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()

	// NetBSD/vax gzipped tar conversion.
	gzPath := filepath.Join(tmp, "netbsd.tgz")
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(tarBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gzPath, gzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	netbsdOut := filepath.Join(tmp, "netbsd-out")
	if err := os.MkdirAll(netbsdOut, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := NetBSDVax.Convert(gzPath, netbsdOut, func(string, ...any) {}); err != nil {
		t.Fatalf("NetBSDVax.Convert: %v", err)
	}
	if _, err := os.Stat(filepath.Join(netbsdOut, "rootfs.tar")); err != nil {
		t.Fatalf("netbsd rootfs.tar missing: %v", err)
	}

	// Fedora 42 xz tar conversion + WSL hide lines in base.mounts.
	xzPath := filepath.Join(tmp, "fedora.tar.xz")
	var xzBuf bytes.Buffer
	xw, err := xz.NewWriter(&xzBuf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xw.Write(tarBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := xw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(xzPath, xzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	fedoraOut := filepath.Join(tmp, "fedora-out")
	if err := os.MkdirAll(fedoraOut, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Fedora42.Convert(xzPath, fedoraOut, func(string, ...any) {}); err != nil {
		t.Fatalf("Fedora42.Convert: %v", err)
	}
	mountsRaw, err := os.ReadFile(filepath.Join(fedoraOut, "base.mounts"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mountsRaw), "hide         /etc/wsl.conf") {
		t.Errorf("fedora base.mounts missing WSL hide: %q", string(mountsRaw))
	}

	// Plan 9 (9front) gzipped ISO conversion.
	if got := ForDist("plan9"); got != Plan9 {
		t.Fatalf("ForDist(plan9) = %v, want Plan9", got)
	}
	p9Out := filepath.Join(tmp, "plan9-out")
	if err := os.MkdirAll(p9Out, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Plan9.Convert(gzPath, p9Out, func(string, ...any) {}); err != nil {
		t.Fatalf("Plan9.Convert: %v", err)
	}
	p9Mounts, err := os.ReadFile(filepath.Join(p9Out, "base.mounts"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p9Mounts), "rootfs.iso") {
		t.Errorf("plan9 base.mounts = %q, want rootfs.iso", string(p9Mounts))
	}
	if _, err := os.Stat(filepath.Join(p9Out, "rootfs.iso")); err != nil {
		t.Fatalf("plan9 rootfs.iso missing: %v", err)
	}
}

func TestForDistAndConverterOpenEulerLoongArch(t *testing.T) {
	for _, alias := range []string{"openeuler-loongarch", "openeuler", "loongson", "loongarch64"} {
		if got := ForDist(alias); got != OpenEulerLoongArch {
			t.Fatalf("ForDist(%q) = %v, want OpenEulerLoongArch", alias, got)
		}
	}

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	body := []byte("openEuler release 24.03 (LTS)\n")
	if err := tw.WriteHeader(&tar.Header{Name: "etc/openEuler-release", Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	var outerTar bytes.Buffer
	otw := tar.NewWriter(&outerTar)
	manifest := []byte(`[{"Layers":["layer.tar"]}]`)
	if err := otw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(manifest))}); err != nil {
		t.Fatal(err)
	}
	if _, err := otw.Write(manifest); err != nil {
		t.Fatal(err)
	}
	if err := otw.WriteHeader(&tar.Header{Name: "abc123.tar", Mode: 0o444, Size: int64(tarBuf.Len())}); err != nil {
		t.Fatal(err)
	}
	if _, err := otw.Write(tarBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := otw.Close(); err != nil {
		t.Fatal(err)
	}

	var oeXz bytes.Buffer
	oeXw, err := xz.NewWriter(&oeXz)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oeXw.Write(outerTar.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := oeXw.Close(); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	oePath := filepath.Join(tmp, "openeuler-docker.tar.xz")
	if err := os.WriteFile(oePath, oeXz.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	oeOut := filepath.Join(tmp, "openeuler-out")
	if err := os.MkdirAll(oeOut, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := OpenEulerLoongArch.Convert(oePath, oeOut, func(string, ...any) {}); err != nil {
		t.Fatalf("OpenEulerLoongArch.Convert: %v", err)
	}
	gotLayer, err := os.ReadFile(filepath.Join(oeOut, "rootfs.tar"))
	if err != nil {
		t.Fatalf("openeuler rootfs.tar missing: %v", err)
	}
	if !bytes.Equal(gotLayer, tarBuf.Bytes()) {
		t.Errorf("openeuler rootfs.tar mismatch: got %d bytes, want %d", len(gotLayer), tarBuf.Len())
	}
	oeMounts, err := os.ReadFile(filepath.Join(oeOut, "base.mounts"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(oeMounts), "rootfs.tar") {
		t.Errorf("openeuler base.mounts = %q, want rootfs.tar", string(oeMounts))
	}
}

func TestForDistAndConvertersOpenSUSEAndAlmaLinux(t *testing.T) {
	for _, alias := range []string{"debian-amd64", "debian", "debian14", "debian-forky", "debian-x86_64", "gandalf"} {
		if got := ForDist(alias); got != DebianAmd64 {
			t.Fatalf("ForDist(%q) = %v, want DebianAmd64", alias, got)
		}
	}
	for _, alias := range []string{"opensuse-leap", "opensuse", "suse", "leap"} {
		if got := ForDist(alias); got != OpenSUSELeap {
			t.Fatalf("ForDist(%q) = %v, want OpenSUSELeap", alias, got)
		}
	}
	for _, alias := range []string{"almalinux-ua", "almalinux", "alma", "ukraine"} {
		if got := ForDist(alias); got != AlmaLinuxUA {
			t.Fatalf("ForDist(%q) = %v, want AlmaLinuxUA", alias, got)
		}
	}

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	body := []byte("hello-rootfs\n")
	if err := tw.WriteHeader(&tar.Header{Name: "etc/test", Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var xzBuf bytes.Buffer
	xw, err := xz.NewWriter(&xzBuf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xw.Write(tarBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := xw.Close(); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	xzPath := filepath.Join(tmp, "rootfs.tar.xz")
	if err := os.WriteFile(xzPath, xzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, spec := range []*Spec{OpenSUSELeap, AlmaLinuxUA} {
		outDir := filepath.Join(tmp, spec.Name)
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := spec.Convert(xzPath, outDir, func(string, ...any) {}); err != nil {
			t.Fatalf("%s.Convert: %v", spec.Name, err)
		}
		if _, err := os.Stat(filepath.Join(outDir, "rootfs.tar")); err != nil {
			t.Fatalf("%s rootfs.tar missing: %v", spec.Name, err)
		}
		mountsRaw, err := os.ReadFile(filepath.Join(outDir, "base.mounts"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(mountsRaw), "rootfs.tar") {
			t.Errorf("%s base.mounts = %q, want rootfs.tar", spec.Name, string(mountsRaw))
		}
	}
}

type failAfterReader struct {
	data []byte
	pos  int
	err  error
}

func (r *failAfterReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, r.err
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func (r *failAfterReader) Close() error { return nil }

func TestDownloadISOResumesAfterUnexpectedEOF(t *testing.T) {
	origDelay := downloadRetryBaseDelay
	downloadRetryBaseDelay = time.Millisecond
	t.Cleanup(func() { downloadRetryBaseDelay = origDelay })

	payload := bytes.Repeat([]byte("netbsd-vax-chunk-0123456789abcdef"), 64)
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])
	split := len(payload) / 3

	var attempts atomic.Int32
	cli := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := attempts.Add(1)
			switch n {
			case 1:
				if got := req.Header.Get("Range"); got != "" {
					t.Errorf("attempt 1 unexpected Range header %q", got)
				}
				hdr := make(http.Header)
				hdr.Set("ETag", `"v1"`)
				return &http.Response{
					StatusCode:    http.StatusOK,
					Status:        "200 OK",
					ContentLength: int64(len(payload)),
					Header:        hdr,
					Body:          &failAfterReader{data: payload[:split], err: io.ErrUnexpectedEOF},
				}, nil
			case 2:
				wantRange := fmt.Sprintf("bytes=%d-", split)
				if got := req.Header.Get("Range"); got != wantRange {
					t.Errorf("attempt 2 Range = %q, want %q", got, wantRange)
				}
				if got := req.Header.Get("If-Range"); got != `"v1"` {
					t.Errorf("attempt 2 If-Range = %q, want %q", got, `"v1"`)
				}
				rem := payload[split:]
				hdr := make(http.Header)
				hdr.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", split, len(payload)-1, len(payload)))
				return &http.Response{
					StatusCode:    http.StatusPartialContent,
					Status:        "206 Partial Content",
					ContentLength: int64(len(rem)),
					Header:        hdr,
					Body:          io.NopCloser(bytes.NewReader(rem)),
				}, nil
			default:
				t.Fatalf("unexpected attempt %d", n)
				return nil, fmt.Errorf("unexpected attempt %d", n)
			}
		}),
	}

	dest := filepath.Join(t.TempDir(), "base.tgz")
	gotSHA, err := downloadISO(t.Context(), "https://mirror.example/base.tgz", dest, wantSHA, cli, func(string, ...any) {})
	if err != nil {
		t.Fatalf("downloadISO() error = %v", err)
	}
	if gotSHA != wantSHA {
		t.Fatalf("sha256 = %s, want %s", gotSHA, wantSHA)
	}
	if attempts.Load() != 2 {
		t.Errorf("attempts = %d, want 2", attempts.Load())
	}
	gotBytes, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded bytes mismatch (got %d, want %d)", len(gotBytes), len(payload))
	}
}

func TestDownloadISOFallsBackToFullRestartOn200AndRetries503(t *testing.T) {
	origDelay := downloadRetryBaseDelay
	downloadRetryBaseDelay = time.Millisecond
	t.Cleanup(func() { downloadRetryBaseDelay = origDelay })

	payload := []byte("full-payload-when-server-ignores-range-header")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	var attempts atomic.Int32
	cli := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			switch attempts.Add(1) {
			case 1:
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Status:     "503 Service Unavailable",
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("busy")),
				}, nil
			case 2:
				return &http.Response{
					StatusCode:    http.StatusOK,
					Status:        "200 OK",
					ContentLength: int64(len(payload)),
					Header:        make(http.Header),
					Body:          &failAfterReader{data: payload[:10], err: io.ErrUnexpectedEOF},
				}, nil
			default:
				// Server ignores Range and sends 200 OK with full body.
				return &http.Response{
					StatusCode:    http.StatusOK,
					Status:        "200 OK",
					ContentLength: int64(len(payload)),
					Header:        make(http.Header),
					Body:          io.NopCloser(bytes.NewReader(payload)),
				}, nil
			}
		}),
	}

	dest := filepath.Join(t.TempDir(), "base.tgz")
	if _, err := downloadISO(t.Context(), "https://mirror.example/base.tgz", dest, wantSHA, cli, func(string, ...any) {}); err != nil {
		t.Fatalf("downloadISO() error = %v", err)
	}
	if attempts.Load() != 3 {
		t.Errorf("attempts = %d, want 3", attempts.Load())
	}
	gotBytes, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded bytes = %q, want %q", gotBytes, payload)
	}
}

func TestDownloadISOFailsFastOn404(t *testing.T) {
	origDelay := downloadRetryBaseDelay
	downloadRetryBaseDelay = time.Millisecond
	t.Cleanup(func() { downloadRetryBaseDelay = origDelay })

	var attempts atomic.Int32
	cli := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			attempts.Add(1)
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Status:     "404 Not Found",
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("nope")),
			}, nil
		}),
	}

	dest := filepath.Join(t.TempDir(), "missing.tgz")
	if _, err := downloadISO(t.Context(), "https://mirror.example/missing.tgz", dest, "", cli, func(string, ...any) {}); err == nil {
		t.Fatal("downloadISO() succeeded on 404, want error")
	}
	if attempts.Load() != 1 {
		t.Errorf("attempts on 404 = %d, want 1", attempts.Load())
	}
}

func TestForDistAndConverterRaspios(t *testing.T) {
	for _, alias := range []string{"raspios", "raspbian", "raspberry-pi-os", "raspberrypi", "rpi"} {
		if got := ForDist(alias); got != Raspios {
			t.Fatalf("ForDist(%q) = %v, want Raspios", alias, got)
		}
	}

	// Build a minimal MBR image: sector 0 = MBR, sectors 1..3 = boot gap,
	// sectors 4..11 = 4KiB Linux ext4 partition with superblock magic.
	const (
		startLBA   = 4
		numSectors = 8
	)
	rawImg := make([]byte, (startLBA+numSectors)*mbrSectorSize)
	rawImg[510], rawImg[511] = 0x55, 0xaa
	// Partition 1: FAT32 boot partition.
	p1 := rawImg[446 : 446+16]
	p1[4] = 0x0c
	binary.LittleEndian.PutUint32(p1[8:12], 1)
	binary.LittleEndian.PutUint32(p1[12:16], 3)
	// Partition 2: Linux ext4 rootfs.
	p2 := rawImg[462 : 462+16]
	p2[4] = mbrLinuxPartType
	binary.LittleEndian.PutUint32(p2[8:12], startLBA)
	binary.LittleEndian.PutUint32(p2[12:16], numSectors)

	partOff := startLBA * mbrSectorSize
	rawImg[partOff+ext4SuperMagicOff] = 0x53
	rawImg[partOff+ext4SuperMagicOff+1] = 0xef
	copy(rawImg[partOff+3000:], "RASPIOS_EXT4_MARKER")

	var xzBuf bytes.Buffer
	xw, err := xz.NewWriter(&xzBuf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xw.Write(rawImg); err != nil {
		t.Fatal(err)
	}
	if err := xw.Close(); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "raspios.img.xz")
	if err := os.WriteFile(srcPath, xzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(tmp, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Raspios.Convert(srcPath, outDir, func(string, ...any) {}); err != nil {
		t.Fatalf("Raspios.Convert() error = %v", err)
	}

	ext4Bytes, err := os.ReadFile(filepath.Join(outDir, "rootfs.ext4"))
	if err != nil {
		t.Fatalf("read rootfs.ext4: %v", err)
	}
	if len(ext4Bytes) != numSectors*mbrSectorSize {
		t.Fatalf("rootfs.ext4 size = %d, want %d", len(ext4Bytes), numSectors*mbrSectorSize)
	}
	if !bytes.Contains(ext4Bytes, []byte("RASPIOS_EXT4_MARKER")) {
		t.Errorf("rootfs.ext4 missing expected payload marker")
	}
	mountsRaw, err := os.ReadFile(filepath.Join(outDir, "base.mounts"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mountsRaw), "rootfs.ext4") {
		t.Errorf("base.mounts = %q, want rootfs.ext4", string(mountsRaw))
	}
}
