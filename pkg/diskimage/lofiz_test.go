package diskimage

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/ulikunitz/xz/lzma"
)

func TestDecompressLofiLZMA(t *testing.T) {
	seg0 := bytes.Repeat([]byte("Solaris 11.2 SPARC "), 100) // 1900 bytes (compressed)
	seg1 := []byte("tail-segment-raw-bytes")                 // uncompressed final segment

	var comp0 bytes.Buffer
	lw, err := lzma.NewWriter(&comp0)
	if err != nil {
		t.Fatalf("lzma.NewWriter: %v", err)
	}
	if _, err := lw.Write(seg0); err != nil {
		t.Fatalf("lzma write: %v", err)
	}
	if err := lw.Close(); err != nil {
		t.Fatalf("lzma close: %v", err)
	}

	b0 := append([]byte{1}, comp0.Bytes()...)
	b1 := append([]byte{0}, seg1...)

	var img bytes.Buffer
	var head [lofiHeaderSize]byte
	copy(head[:], "lzma")
	binary.BigEndian.PutUint32(head[36:40], uint32(len(seg0)))
	binary.BigEndian.PutUint32(head[40:44], 3) // 2 segments -> 3 offset entries
	binary.BigEndian.PutUint32(head[44:48], uint32(len(seg1)))
	img.Write(head[:])

	for _, off := range []uint64{0, uint64(len(b0)), uint64(len(b0) + len(b1))} {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], off)
		img.Write(buf[:])
	}
	img.Write(b0)
	img.Write(b1)

	var out bytes.Buffer
	raw := img.Bytes()
	if err := DecompressLofiLZMA(bytes.NewReader(raw), int64(len(raw)), &out); err != nil {
		t.Fatalf("DecompressLofiLZMA() error = %v", err)
	}
	want := append(append([]byte(nil), seg0...), seg1...)
	if !bytes.Equal(out.Bytes(), want) {
		t.Errorf("decompressed len=%d, want %d", out.Len(), len(want))
	}
}
