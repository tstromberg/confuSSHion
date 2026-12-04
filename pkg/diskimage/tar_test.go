package diskimage

import (
	"archive/tar"
	"bytes"
	"io"
	"io/fs"
	"testing"
	"time"
)

func buildTestTAR(t *testing.T) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	now := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)

	entries := []struct {
		hdr  tar.Header
		body string
	}{
		{
			hdr: tar.Header{
				Name:     "./",
				Typeflag: tar.TypeDir,
				Mode:     0o755,
				ModTime:  now,
			},
		},
		{
			hdr: tar.Header{
				Name:     "./etc/os-release",
				Typeflag: tar.TypeReg,
				Mode:     0o644,
				ModTime:  now,
			},
			body: "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\n",
		},
		{
			hdr: tar.Header{
				Name:     "./usr/bin/hello",
				Typeflag: tar.TypeReg,
				Mode:     0o755,
				Uid:      0,
				Gid:      0,
				ModTime:  now,
			},
			body: "#!/bin/sh\necho hi riscv\n",
		},
		{
			hdr: tar.Header{
				Name:     "./usr/bin/hello-hardlink",
				Typeflag: tar.TypeLink,
				Linkname: "./usr/bin/hello",
				Mode:     0o755,
				ModTime:  now,
			},
		},
		{
			hdr: tar.Header{
				Name:     "./bin",
				Typeflag: tar.TypeSymlink,
				Linkname: "usr/bin",
				Mode:     0o777,
				ModTime:  now,
			},
		},
	}

	for i := range entries {
		item := &entries[i]
		hdr := item.hdr
		if hdr.Typeflag == tar.TypeReg {
			hdr.Size = int64(len(item.body))
		}
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatalf("WriteHeader(%s): %v", hdr.Name, err)
		}
		if item.body != "" {
			if _, err := tw.Write([]byte(item.body)); err != nil {
				t.Fatalf("Write(%s): %v", hdr.Name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("Close tar: %v", err)
	}
	return bytes.NewReader(buf.Bytes())
}

func TestTARWalkAndOpen(t *testing.T) {
	img := buildTestTAR(t)

	got := make(map[string]*File)
	if err := Walk(img, "/", func(name string, f *File) error {
		got[name] = f
		return nil
	}); err != nil {
		t.Fatalf("Walk(/): %v", err)
	}

	for _, want := range []string{".", "etc", "etc/os-release", "usr", "usr/bin", "usr/bin/hello", "usr/bin/hello-hardlink", "bin"} {
		if got[want] == nil {
			t.Errorf("missing walked entry %q", want)
		}
	}

	// Verify lazy ReaderAt content reads match exact bytes for regular file and hardlink.
	for _, p := range []string{"usr/bin/hello", "usr/bin/hello-hardlink"} {
		f := got[p]
		if f == nil || f.Data == nil {
			t.Fatalf("%s has nil Data", p)
		}
		raw, err := io.ReadAll(io.NewSectionReader(f.Data, 0, f.Size))
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		if string(raw) != "#!/bin/sh\necho hi riscv\n" {
			t.Errorf("%s content = %q", p, raw)
		}
	}

	if sym := got["bin"]; sym.Mode&fs.ModeSymlink == 0 || sym.Target != "usr/bin" {
		t.Errorf("symlink /bin = mode %v target %q", sym.Mode, sym.Target)
	}

	// Verify Open lookup on a single file.
	osRel, err := Open(img, "/etc/os-release")
	if err != nil {
		t.Fatalf("Open(/etc/os-release): %v", err)
	}
	raw, err := io.ReadAll(io.NewSectionReader(osRel.Data, 0, osRel.Size))
	if err != nil {
		t.Fatalf("read os-release: %v", err)
	}
	if !bytes.Contains(raw, []byte("trixie")) {
		t.Errorf("os-release = %q, want trixie", raw)
	}
}
