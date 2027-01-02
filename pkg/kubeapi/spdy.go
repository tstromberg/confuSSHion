package kubeapi

import (
	"bufio"
	"bytes"
	"compress/zlib"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
)

// spdyDict is the dictionary SPDY/3 compresses headers with.
//
//go:embed spdy.dict
var spdyDict []byte

// SPDY/3.1 frame types, and the flag of a stream's last frame.
const (
	synStream = 1
	synReply  = 2
	rstStream = 3
	pingFrame = 6
	goAway    = 7
	finFlag   = 1

	spdyControl    = 0x8003 // the control bit and the version
	maxSPDYFrame   = 1 << 20
	maxSPDYHeaders = 64
)

// spdyConn is the server's end of a SPDY/3.1 connection.
type spdyConn struct {
	conn net.Conn
	r    *bufio.Reader
	in   bytes.Buffer // compressed headers received
	unz  io.ReadCloser
	out  bytes.Buffer
	z    *zlib.Writer
	mu   sync.Mutex // guards writing
}

// spdyFrame is what a client sent: a new stream's headers, or data.
type spdyFrame struct {
	headers map[string]string // in lower case; nil for data
	data    []byte
	stream  uint32
	fin     bool
}

func newSPDY(conn net.Conn, r *bufio.Reader) (*spdyConn, error) {
	c := &spdyConn{conn: conn, r: r}
	z, err := zlib.NewWriterLevelDict(&c.out, zlib.BestSpeed, spdyDict)
	if err != nil {
		return nil, fmt.Errorf("spdy: %w", err)
	}
	c.z = z
	return c, nil
}

// next returns the next frame that opens, feeds or ends a stream.
func (c *spdyConn) next() (*spdyFrame, error) {
	for {
		var head [8]byte
		if _, err := io.ReadFull(c.r, head[:]); err != nil {
			return nil, err
		}
		size := binary.BigEndian.Uint32(head[4:]) & 0xffffff
		if size > maxSPDYFrame {
			return nil, errors.New("spdy: frame too large")
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(c.r, body); err != nil {
			return nil, err
		}
		fin := head[4]&finFlag != 0
		if head[0]&0x80 == 0 {
			return &spdyFrame{stream: binary.BigEndian.Uint32(head[:]), data: body, fin: fin}, nil
		}
		switch kind := binary.BigEndian.Uint16(head[2:]); {
		case kind == synStream && len(body) >= 10:
			h, err := c.headers(body[10:])
			if err != nil {
				return nil, err
			}
			return &spdyFrame{stream: binary.BigEndian.Uint32(body) &^ (1 << 31), headers: h, fin: fin}, nil
		case kind == rstStream && len(body) >= 4:
			return &spdyFrame{stream: binary.BigEndian.Uint32(body) &^ (1 << 31), fin: true}, nil
		case kind == pingFrame:
			if err := c.control(pingFrame, body); err != nil {
				return nil, err
			}
		case kind == goAway:
			return nil, io.EOF
		default: // settings and windows do not matter here
		}
	}
}

// headers decompresses a header block. Its compression runs on from that of
// the blocks before, so every one has to be read.
func (c *spdyConn) headers(block []byte) (map[string]string, error) {
	c.in.Write(block)
	if c.unz == nil {
		unz, err := zlib.NewReaderDict(&c.in, spdyDict)
		if err != nil {
			return nil, fmt.Errorf("spdy headers: %w", err)
		}
		c.unz = unz
	}
	n, err := c.length()
	if err != nil || n > maxSPDYHeaders {
		return nil, fmt.Errorf("spdy: bad header block: %w", err)
	}
	h := make(map[string]string, n)
	for range n {
		var pair [2]string
		for i := range pair {
			size, err := c.length()
			if err != nil || size > 16<<10 {
				return nil, fmt.Errorf("spdy: bad header: %w", err)
			}
			buf := make([]byte, size)
			if _, err := io.ReadFull(c.unz, buf); err != nil {
				return nil, fmt.Errorf("spdy header: %w", err)
			}
			pair[i] = string(buf)
		}
		h[strings.ToLower(pair[0])] = pair[1]
	}
	return h, nil
}

func (c *spdyConn) length() (uint32, error) {
	var b [4]byte
	_, err := io.ReadFull(c.unz, b[:])
	return binary.BigEndian.Uint32(b[:]), err
}

func (c *spdyConn) control(kind uint16, body []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.send(spdyControl<<16|uint32(kind), 0, body)
}

// send writes a frame. c.mu must be held.
func (c *spdyConn) send(first uint32, flags byte, body []byte) error {
	frame := make([]byte, 8, 8+len(body))
	binary.BigEndian.PutUint32(frame, first)
	binary.BigEndian.PutUint32(frame[4:], uint32(flags)<<24|uint32(len(body))) //nolint:gosec // frames are below 1<<24 bytes
	_, err := c.conn.Write(append(frame, body...))
	return err
}

// accept answers a new stream.
func (c *spdyConn) accept(stream uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.out.Reset()
	if _, err := c.z.Write([]byte{0, 0, 0, 0}); err != nil { // no headers
		return err
	}
	if err := c.z.Flush(); err != nil {
		return err
	}
	return c.send(spdyControl<<16|synReply, 0, append(binary.BigEndian.AppendUint32(nil, stream), c.out.Bytes()...))
}

// write sends p on stream, and ends it if fin.
func (c *spdyConn) write(stream uint32, p []byte, fin bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(p) > 32<<10 {
		if err := c.send(stream, 0, p[:32<<10]); err != nil {
			return err
		}
		p = p[32<<10:]
	}
	flags := byte(0)
	if fin {
		flags = finFlag
	}
	return c.send(stream, flags, p)
}
