package baseimage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// TestInfernoConvert converts a miniature of the GitHub archive: the hosted
// root's trees are kept, without the archive's top directory, host build
// trees and sources are dropped, and lib/emptydirs' mount points added.
func TestInfernoConvert(t *testing.T) {
	if got := ForDist("styx"); got != Inferno {
		t.Fatalf("ForDist(styx) = %v, want Inferno", got)
	}
	tmp := t.TempDir()
	src := filepath.Join(tmp, Inferno.Filename)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	top := "inferno-os-" + infernoCommit + "/"
	mtime := time.Date(2026, 4, 21, 17, 29, 6, 0, time.UTC)
	for _, e := range []struct {
		name string
		body string
		typ  byte
	}{
		{name: "pax_global_header", typ: tar.TypeXGlobalHeader},
		{name: top, typ: tar.TypeDir},
		{name: top + "dis/", typ: tar.TypeDir},
		{name: top + "dis/ls.dis", body: "\xc0\x0c\x80\x30ls", typ: tar.TypeReg},
		{name: top + "dis/lc", body: "#!/dis/sh\nls -p $* | mc\n", typ: tar.TypeReg},
		{name: top + "lib/ndb/local", body: "database=\n", typ: tar.TypeReg},
		{name: top + "Linux/386/include/lib9.h", body: "/* host */\n", typ: tar.TypeReg},
		{name: top + "emu/port/main.c", body: "/* emu */\n", typ: tar.TypeReg},
		{name: top + "dis/../../escape", body: "x", typ: tar.TypeReg},
	} {
		hdr := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o664, Size: int64(len(e.body)), ModTime: mtime}
		if e.typ == tar.TypeXGlobalHeader {
			hdr = &tar.Header{Name: e.name, Typeflag: e.typ, PAXRecords: map[string]string{"comment": infernoCommit}, Format: tar.FormatPAX}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader(%s): %v", e.name, err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatalf("Write(%s): %v", e.name, err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close(), os.WriteFile(src, buf.Bytes(), 0o600)); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(tmp, "out")
	if err := os.MkdirAll(out, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := Inferno.Convert(src, out, func(string, ...any) {}); err != nil {
		t.Fatalf("Convert: %v", err)
	}
	if mounts, err := os.ReadFile(filepath.Join(out, "base.mounts")); err != nil || string(mounts) != infernoMountsTable {
		t.Errorf("base.mounts = %q, %v", mounts, err)
	}
	f, err := os.Open(filepath.Join(out, "rootfs.tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test cleanup
	var names []string
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read rootfs.tar: %v", err)
		}
		names = append(names, hdr.Name)
		if hdr.Uid != infernoUID || !hdr.ModTime.Equal(mtime) {
			t.Errorf("%s: uid %d mtime %v", hdr.Name, hdr.Uid, hdr.ModTime)
		}
	}
	for _, want := range []string{"dis/", "dis/ls.dis", "dis/lc", "lib/ndb/local", "tmp/", "n/remote/", "usr/inferno/keyring/"} {
		if !slices.Contains(names, want) {
			t.Errorf("rootfs.tar lacks %s: %q", want, names)
		}
	}
	for _, unwanted := range []string{"Linux/386/include/lib9.h", "emu/port/main.c", "escape", "pax_global_header"} {
		if slices.ContainsFunc(names, func(n string) bool { return filepath.Base(n) == filepath.Base(unwanted) }) {
			t.Errorf("rootfs.tar has %s: %q", unwanted, names)
		}
	}
}
