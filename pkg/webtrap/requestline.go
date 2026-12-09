package webtrap

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
)

const maxSanitizeRequestLine = 64 << 10

// requestLineConn wraps an incoming HTTP/1.x connection so that non-RFC bytes
// IIS/HTTP.sys tolerates in the request target (raw spaces, control bytes, or
// unescaped '%' such as %TEMP% in CVE-2026-142748 payloads) are percent-encoded
// before Go's net/http parser runs, rather than being silently dropped as 400.
type requestLineConn struct {
	net.Conn

	br   *bufio.Reader
	head []byte
	done bool
}

func wrapRequestLine(c net.Conn) net.Conn {
	return &requestLineConn{Conn: c, br: bufio.NewReader(c)}
}

func (c *requestLineConn) Read(p []byte) (int, error) {
	if !c.done {
		c.done = true
		line, err := readBoundedLine(c.br, maxSanitizeRequestLine)
		if len(line) > 0 {
			c.head = sanitizeHTTP1RequestLine(line)
		}
		if len(c.head) > 0 {
			n := copy(p, c.head)
			c.head = c.head[n:]
			return n, nil
		}
		if err != nil {
			return 0, err
		}
	}
	if len(c.head) > 0 {
		n := copy(p, c.head)
		c.head = c.head[n:]
		return n, nil
	}
	return c.br.Read(p)
}

func readBoundedLine(br *bufio.Reader, limit int) ([]byte, error) {
	var out []byte
	for len(out) < limit {
		frag, err := br.ReadSlice('\n')
		out = append(out, frag...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return out, err
		}
	}
	return out, nil
}

// sanitizeHTTP1RequestLine percent-encodes raw spaces, control characters, and
// invalid '%' sequences inside the request target of an HTTP/1.x request line.
// Valid HTTP/1.x lines, HTTP/2 prefaces ("PRI * HTTP/2.0"), and non-HTTP data
// are returned unchanged.
func sanitizeHTTP1RequestLine(line []byte) []byte {
	trimmed := line
	var eol []byte
	switch {
	case bytes.HasSuffix(trimmed, []byte("\r\n")):
		eol = []byte("\r\n")
		trimmed = trimmed[:len(trimmed)-2]
	case bytes.HasSuffix(trimmed, []byte("\n")):
		eol = []byte("\n")
		trimmed = trimmed[:len(trimmed)-1]
	default:
		return line
	}

	sp := bytes.IndexByte(trimmed, ' ')
	if sp <= 0 {
		return line
	}
	method := trimmed[:sp]
	if !isHTTPToken(method) || bytes.Equal(method, []byte("PRI")) {
		return line
	}

	verIdx := bytes.LastIndex(trimmed[sp+1:], []byte(" HTTP/1."))
	if verIdx < 0 {
		return line
	}
	targetStart := sp + 1
	targetEnd := targetStart + verIdx
	target := trimmed[targetStart:targetEnd]
	version := trimmed[targetEnd:] // includes leading space

	if !needsTargetSanitize(target) {
		return line
	}

	var buf bytes.Buffer
	buf.Grow(len(line) + 32)
	buf.Write(method)
	buf.WriteByte(' ')
	writeSanitizedTarget(&buf, target)
	buf.Write(version)
	buf.Write(eol)
	return buf.Bytes()
}

func isHTTPToken(b []byte) bool {
	if len(b) == 0 || len(b) > 24 {
		return false
	}
	for _, c := range b {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

func needsTargetSanitize(target []byte) bool {
	for i := range len(target) {
		c := target[i]
		if c <= 0x20 || c == 0x7f {
			return true
		}
		if c == '%' && (i+2 >= len(target) || !isHexDigit(target[i+1]) || !isHexDigit(target[i+2])) {
			return true
		}
	}
	return false
}

func writeSanitizedTarget(buf *bytes.Buffer, target []byte) {
	const hexDigits = "0123456789ABCDEF"
	for i := range len(target) {
		c := target[i]
		switch {
		case c <= 0x20 || c == 0x7f:
			buf.WriteByte('%')
			buf.WriteByte(hexDigits[c>>4])
			buf.WriteByte(hexDigits[c&0x0f])
		case c == '%' && (i+2 >= len(target) || !isHexDigit(target[i+1]) || !isHexDigit(target[i+2])):
			buf.WriteString("%25")
		default:
			buf.WriteByte(c)
		}
	}
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

var _ io.Reader = (*requestLineConn)(nil)
