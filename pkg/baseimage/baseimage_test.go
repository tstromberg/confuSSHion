package baseimage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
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
