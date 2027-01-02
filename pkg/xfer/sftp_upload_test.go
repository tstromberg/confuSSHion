package xfer

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"testing"

	"github.com/pkg/sftp"
)

// TestSFTPUploadAllocations uploads in the small blocks real bots use. Copying
// the file again for every block would allocate gigabytes.
func TestSFTPUploadAllocations(t *testing.T) {
	const block = 32 << 10
	payload := bytes.Repeat([]byte("confusshion-0123"), 30<<20/16)
	w := &vfsWriterAt{fsys: testFS(t, nil), path: "/tmp/big", mode: 0o644}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for off := 0; off < len(payload); off += block {
		if _, err := w.WriteAt(payload[off:min(off+block, len(payload))], int64(off)); err != nil {
			t.Fatalf("WriteAt(%d) error = %v", off, err)
		}
	}
	runtime.ReadMemStats(&after)
	if got, limit := after.TotalAlloc-before.TotalAlloc, uint64(10*len(payload)); got > limit {
		t.Errorf("a %d byte upload allocated %d bytes, want at most %d", len(payload), got, limit)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got, err := w.fsys.ReadFile("/tmp/big"); err != nil || !bytes.Equal(got, payload) {
		t.Errorf("stored %d bytes, %v; want the %d uploaded", len(got), err, len(payload))
	}
}

func TestSFTPWriteAtOutOfOrder(t *testing.T) {
	w := &vfsWriterAt{fsys: testFS(t, nil), path: "/tmp/x", mode: 0o644}
	for _, part := range []struct {
		data string
		off  int64
	}{{"gh", 6}, {"ab", 0}, {"ef", 4}} {
		if _, err := w.WriteAt([]byte(part.data), part.off); err != nil {
			t.Fatalf("WriteAt(%q, %d) error = %v", part.data, part.off, err)
		}
	}
	if want := "ab\x00\x00efgh"; string(w.buf) != want {
		t.Errorf("buffer = %q, want %q", w.buf, want)
	}
}

func TestSFTPInterruptedUpload(t *testing.T) {
	for _, interrupted := range []bool{false, true} {
		fsys := testFS(t, nil)
		saved, marked := "", false
		fsys.OnSampleWrite = func(_ string, data []byte, _ bool) {
			saved, marked = string(data), fsys.Interrupted
		}
		srvPipe, cliPipe := biPipe()
		srvErr := make(chan error, 1)
		go func() { srvErr <- ServeSFTP(fsys, "/root", srvPipe) }()
		cli, err := sftp.NewClientPipe(cliPipe.r, cliPipe.w)
		if err != nil {
			t.Fatalf("NewClientPipe() error = %v", err)
		}
		f, err := cli.Create("/tmp/sshd")
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		if _, err := f.Write([]byte("first block")); err != nil {
			t.Fatalf("Write() error = %v", err)
		}
		if !interrupted {
			if err := f.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}
		}
		if err := cliPipe.w.Close(); err != nil {
			t.Fatalf("close connection: %v", err)
		}
		if err := <-srvErr; errors.Is(err, io.ErrUnexpectedEOF) != interrupted {
			t.Errorf("interrupted=%t: ServeSFTP() error = %v", interrupted, err)
		}
		if saved != "first block" || marked != interrupted {
			t.Errorf("interrupted=%t: saved %q marked partial=%t", interrupted, saved, marked)
		}
	}
}
