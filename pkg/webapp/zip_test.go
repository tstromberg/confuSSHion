package webapp

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"testing"
	"time"
)

// TestSyntheticZip checks a synthetic archive lists its members, reads
// back the ones with data, and reads as zeros between its two ends.
func TestSyntheticZip(t *testing.T) {
	const size = 50 << 20
	built := time.Date(2021, 8, 17, 20, 35, 12, 0, time.UTC)
	src := zipTail(built, []ZipEntry{
		{Name: "META-INF/", Size: 0},
		{Name: "version.properties", Data: []byte("tag=v1\n")},
		{Name: "org/h2/Driver.class", Size: 3_904},
	}, size)
	zr, err := zip.NewReader(io.NewSectionReader(src, 0, size), size)
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 3 || zr.File[2].UncompressedSize64 != 3_904 || !zr.File[0].Modified.Equal(built.Truncate(2*time.Second)) {
		t.Fatalf("listing = %+v", zr.File)
	}
	rc, err := zr.File[1].Open()
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(rc)
	if err != nil || string(data) != "tag=v1\n" {
		t.Errorf("version.properties = %q, %v", data, err)
	}

	head := make([]byte, 16)
	if n, err := src.ReadAt(head, 0); n != 16 || err != nil || !bytes.HasPrefix(head, MagicJar) {
		t.Errorf("head = %q, %d, %v", head, n, err)
	}
	mid := make([]byte, 4096)
	if n, err := src.ReadAt(mid, size/2); n != len(mid) || err != nil || !bytes.Equal(mid, make([]byte, len(mid))) {
		t.Errorf("middle reads %d bytes, %v, not zeros", n, err)
	}
	if n, err := src.ReadAt(make([]byte, 10), size-4); n != 4 || !errors.Is(err, io.EOF) {
		t.Errorf("read across the end = %d, %v; want 4, EOF", n, err)
	}
}
