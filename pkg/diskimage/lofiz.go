package diskimage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"

	"github.com/ulikunitz/xz/lzma"
)

const (
	lofiHeaderSize   = 48
	lofiMaxSegSize   = 16 << 20
	lofiMaxIndexSize = 1 << 20
)

// DecompressLofiLZMA decompresses a Solaris lofi "lzma" image (such as
// solaris.zlib or solarismisc.zlib from a Solaris 11 installer ISO) directly
// from r into w.
//
// Format: 48-byte header ("lzma\0..." + big-endian uint32 segmentSize,
// entries, lastSize), followed by entries big-endian uint64 offsets relative to
// the end of the index. Each segment starts with a 1-byte compressed flag
// (0 = raw, non-zero = LZMA_ALONE stream).
func DecompressLofiLZMA(r io.ReaderAt, size int64, w io.Writer) error {
	if size < lofiHeaderSize {
		return errors.New("lofi lzma image too short")
	}
	var head [lofiHeaderSize]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return fmt.Errorf("read lofi header: %w", err)
	}
	if !bytes.Equal(bytes.TrimRight(head[:36], "\x00"), []byte("lzma")) {
		return errors.New("not a lofi lzma image")
	}
	segSize := int64(binary.BigEndian.Uint32(head[36:40]))
	entries := int(binary.BigEndian.Uint32(head[40:44]))
	lastSize := int64(binary.BigEndian.Uint32(head[44:48]))
	if segSize <= 0 || segSize > lofiMaxSegSize || entries < 2 || entries > lofiMaxIndexSize {
		return fmt.Errorf("invalid lofi header: segSize=%d entries=%d lastSize=%d", segSize, entries, lastSize)
	}

	indexBytes := make([]byte, entries*8)
	if _, err := r.ReadAt(indexBytes, lofiHeaderSize); err != nil {
		return fmt.Errorf("read lofi index: %w", err)
	}
	offsets := make([]int64, entries)
	for i := range entries {
		off := binary.BigEndian.Uint64(indexBytes[i*8 : (i+1)*8])
		if off > uint64(size) {
			return fmt.Errorf("lofi index entry %d out of range", i)
		}
		offsets[i] = int64(off) //nolint:gosec // bounded by positive int64 size above
	}
	dataStart := int64(lofiHeaderSize + len(indexBytes))
	numSegs := entries - 1

	workers := min(max(runtime.GOMAXPROCS(0), 1), 8, numSegs)
	type segJob struct {
		done     chan segResult
		wantSize int64
		start    int64
		length   int64
		idx      int
	}
	jobs := make(chan segJob, workers*2)
	ordered := make(chan chan segResult, workers*2)

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for job := range jobs {
				out, err := decompressLofiSegment(r, job.start, job.length, job.wantSize, job.idx)
				job.done <- segResult{data: out, err: err}
			}
		})
	}

	go func() {
		defer close(jobs)
		defer close(ordered)
		for i := range numSegs {
			want := segSize
			if i == numSegs-1 {
				want = lastSize
			}
			ch := make(chan segResult, 1)
			ordered <- ch
			jobs <- segJob{
				idx:      i,
				start:    dataStart + offsets[i],
				length:   offsets[i+1] - offsets[i],
				wantSize: want,
				done:     ch,
			}
		}
	}()

	var writeErr error
	for ch := range ordered {
		res := <-ch
		if writeErr != nil {
			continue
		}
		if res.err != nil {
			writeErr = res.err
			continue
		}
		if _, err := w.Write(res.data); err != nil {
			writeErr = fmt.Errorf("write decompressed lofi image: %w", err)
		}
	}
	wg.Wait()
	return writeErr
}

type segResult struct {
	err  error
	data []byte
}

func decompressLofiSegment(r io.ReaderAt, start, length, wantSize int64, idx int) ([]byte, error) {
	if length < 1 || length > lofiMaxSegSize*2 {
		return nil, fmt.Errorf("lofi segment %d invalid length %d", idx, length)
	}
	raw := make([]byte, length)
	if _, err := r.ReadAt(raw, start); err != nil {
		return nil, fmt.Errorf("read lofi segment %d: %w", idx, err)
	}
	var out []byte
	if raw[0] == 0 {
		out = raw[1:]
	} else {
		lr, err := lzma.NewReader(bytes.NewReader(raw[1:]))
		if err != nil {
			return nil, fmt.Errorf("init lzma reader for segment %d: %w", idx, err)
		}
		out, err = io.ReadAll(io.LimitReader(lr, wantSize+1))
		if err != nil {
			return nil, fmt.Errorf("decompress lofi segment %d: %w", idx, err)
		}
	}
	if int64(len(out)) != wantSize {
		return nil, fmt.Errorf("lofi segment %d size = %d, want %d", idx, len(out), wantSize)
	}
	return out, nil
}
