// Package telnet implements a bounded, DoS-safe RFC 854/1073/1091 server-side
// Telnet protocol layer that works seamlessly with both interactive telnet(1)
// clients (IAC negotiation, ECHO/SGA, TTYPE, NAWS) and raw scripted bots
// (Mirai/IoT scanners that send plain TCP lines without IAC negotiation).
package telnet

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// RFC 854 Telnet command bytes.
const (
	CmdSE   byte = 240 // End of subnegotiation parameters
	CmdNOP  byte = 241 // No operation
	CmdDM   byte = 242 // Data Mark
	CmdBRK  byte = 243 // Break
	CmdIP   byte = 244 // Interrupt Process
	CmdAO   byte = 245 // Abort Output
	CmdAYT  byte = 246 // Are You There
	CmdEC   byte = 247 // Erase Character
	CmdEL   byte = 248 // Erase Line
	CmdGA   byte = 249 // Go Ahead
	CmdSB   byte = 250 // Subnegotiation begin
	CmdWILL byte = 251 // Will perform option
	CmdWONT byte = 252 // Won't perform option
	CmdDO   byte = 253 // Request peer perform option
	CmdDONT byte = 254 // Request peer stop performing option
	CmdIAC  byte = 255 // Interpret As Command
)

// Common Telnet option codes.
const (
	OptEcho       byte = 1  // RFC 857 Echo
	OptSGA        byte = 3  // RFC 858 Suppress Go Ahead
	OptTTYPE      byte = 24 // RFC 1091 Terminal Type
	OptNAWS       byte = 31 // RFC 1073 Window Size
	OptLinemode   byte = 34 // RFC 1184 Linemode
	OptNewEnviron byte = 39 // RFC 1572 New Environment
)

const (
	ttypeIS   byte = 0
	ttypeSEND byte = 1

	maxSubnegBytes = 512
	maxTermLen     = 64
	readBufSize    = 1024
)

// ErrLineTooLong is returned by ReadLine when the peer sends more bytes than
// the configured line limit without a line terminator.
var ErrLineTooLong = errors.New("telnet: line too long")

type parseState uint8

const (
	stateData parseState = iota
	stateIAC
	stateWILL
	stateWONT
	stateDO
	stateDONT
	stateSB
	stateSBIAC
)

// Conn wraps a net.Conn with transparent RFC 854 IAC negotiation, NVT newline
// normalization, and thread-safe IAC reply writes.
type Conn struct {
	raw         net.Conn
	termType    string
	subBuf      []byte
	pendingData []byte
	width       int
	height      int
	writeMu     sync.Mutex
	metaMu      sync.RWMutex

	rawBuf   [readBufSize]byte
	sentWill [256]bool
	sentWont [256]bool
	sentDo   [256]bool
	sentDont [256]bool

	state           parseState
	skipNextLFOrNUL bool
	prevWrittenCR   bool
	sentTTYPESend   bool
	clientDoEcho    bool
}

// NewConn wraps raw in a server-side Telnet protocol connection.
func NewConn(raw net.Conn) *Conn {
	return &Conn{raw: raw}
}

// NegotiateInitial sends standard server-side Telnet option offers (WILL ECHO,
// WILL SGA, DO SGA, DO TTYPE, DO NAWS) without blocking for replies so raw TCP
// clients and bots can authenticate immediately.
func (c *Conn) NegotiateInitial() error {
	c.metaMu.Lock()
	c.sentWill[OptEcho] = true
	c.sentWill[OptSGA] = true
	c.sentDo[OptSGA] = true
	c.sentDo[OptTTYPE] = true
	c.sentDo[OptNAWS] = true
	c.metaMu.Unlock()

	initSeq := []byte{
		CmdIAC, CmdWILL, OptEcho,
		CmdIAC, CmdWILL, OptSGA,
		CmdIAC, CmdDO, OptSGA,
		CmdIAC, CmdDO, OptTTYPE,
		CmdIAC, CmdDO, OptNAWS,
	}
	return c.writeRaw(initSeq)
}

// SetServerEcho asks the client to disable (enabled=true) or re-enable
// (enabled=false) local echo.
func (c *Conn) SetServerEcho(enabled bool) error {
	if enabled {
		c.metaMu.Lock()
		c.sentWill[OptEcho] = true
		c.sentWont[OptEcho] = false
		c.metaMu.Unlock()
		return c.writeRaw([]byte{CmdIAC, CmdWILL, OptEcho})
	}
	c.metaMu.Lock()
	c.sentWill[OptEcho] = false
	c.sentWont[OptEcho] = true
	c.clientDoEcho = false
	c.metaMu.Unlock()
	return c.writeRaw([]byte{CmdIAC, CmdWONT, OptEcho})
}

// ClientNegotiatedEcho reports whether the remote client acknowledged server
// echo via IAC DO ECHO.
func (c *Conn) ClientNegotiatedEcho() bool {
	c.metaMu.RLock()
	defer c.metaMu.RUnlock()
	return c.clientDoEcho
}

// TermType returns the client-reported terminal type (e.g. "xterm-256color")
// from RFC 1091 TTYPE subnegotiation, or "" if none was sent.
func (c *Conn) TermType() string {
	c.metaMu.RLock()
	defer c.metaMu.RUnlock()
	return c.termType
}

// WindowSize returns the client-reported terminal dimensions from RFC 1073
// NAWS subnegotiation, or (0, 0) if none was sent.
func (c *Conn) WindowSize() (width, height int) {
	c.metaMu.RLock()
	defer c.metaMu.RUnlock()
	return c.width, c.height
}

// RemoteAddr returns the remote network address.
func (c *Conn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr { return c.raw.LocalAddr() }

// Close closes the underlying network connection.
func (c *Conn) Close() error { return c.raw.Close() }

// SetDeadline sets the read and write deadlines on the underlying connection.
func (c *Conn) SetDeadline(t time.Time) error { return c.raw.SetDeadline(t) }

// SetReadDeadline sets the read deadline on the underlying connection.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.raw.SetReadDeadline(t) }

// SetWriteDeadline sets the write deadline on the underlying connection.
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

func (c *Conn) writeRaw(b []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	for len(b) > 0 {
		n, err := c.raw.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// Write translates bare LF ('\n') to CRLF ("\r\n") for NVT compatibility and
// escapes literal 0xFF bytes as IAC IAC (0xFF 0xFF).
func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var out bytes.Buffer
	out.Grow(len(p) + 16)
	for _, b := range p {
		switch b {
		case CmdIAC:
			out.WriteByte(CmdIAC)
			out.WriteByte(CmdIAC)
			c.prevWrittenCR = false
		case '\n':
			if !c.prevWrittenCR {
				out.WriteByte('\r')
			}
			out.WriteByte('\n')
			c.prevWrittenCR = false
		case '\r':
			out.WriteByte('\r')
			c.prevWrittenCR = true
		default:
			out.WriteByte(b)
			c.prevWrittenCR = false
		}
	}
	wire := out.Bytes()
	for len(wire) > 0 {
		n, err := c.raw.Write(wire)
		if err != nil {
			return 0, err
		}
		wire = wire[n:]
	}
	return len(p), nil
}

// Read reads decoded application bytes from the Telnet stream, transparently
// processing IAC option negotiations and normalizing NVT CRLF / CR NUL to LF.
func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if len(c.pendingData) > 0 {
			n := copy(p, c.pendingData)
			c.pendingData = c.pendingData[n:]
			return n, nil
		}
		n, err := c.raw.Read(c.rawBuf[:])
		if n > 0 {
			c.consumeRaw(c.rawBuf[:n])
		}
		if len(c.pendingData) > 0 {
			copied := copy(p, c.pendingData)
			c.pendingData = c.pendingData[copied:]
			// Defer returning err until pendingData is drained unless err is non-EOF.
			if len(c.pendingData) == 0 && err != nil {
				return copied, err
			}
			return copied, nil
		}
		if err != nil {
			return 0, err
		}
	}
}

func (c *Conn) consumeRaw(chunk []byte) {
	var replies []byte
	for _, b := range chunk {
		switch c.state {
		case stateData:
			if b == CmdIAC {
				c.state = stateIAC
				continue
			}
			c.emitDataByte(b)

		case stateIAC:
			switch b {
			case CmdIAC:
				c.state = stateData
				c.emitDataByte(CmdIAC)
			case CmdWILL:
				c.state = stateWILL
			case CmdWONT:
				c.state = stateWONT
			case CmdDO:
				c.state = stateDO
			case CmdDONT:
				c.state = stateDONT
			case CmdSB:
				c.subBuf = c.subBuf[:0]
				c.state = stateSB
			case CmdIP:
				c.state = stateData
				c.emitDataByte(0x03) // Ctrl-C
			case CmdEC:
				c.state = stateData
				c.emitDataByte(0x7f) // DEL
			case CmdAYT:
				c.state = stateData
				replies = append(replies, '\r', '\n', '[', 'Y', 'e', 's', ']', '\r', '\n')
			default:
				// NOP, DM, BRK, AO, EL, GA, SE, or unknown 2-byte command.
				c.state = stateData
			}

		case stateWILL:
			c.state = stateData
			replies = c.handleWILL(b, replies)

		case stateDO:
			c.state = stateData
			replies = c.handleDO(b, replies)

		case stateDONT:
			c.state = stateData
			if b == OptEcho {
				c.metaMu.Lock()
				c.clientDoEcho = false
				c.metaMu.Unlock()
			}

		case stateSB:
			if b == CmdIAC {
				c.state = stateSBIAC
			} else if len(c.subBuf) < maxSubnegBytes {
				c.subBuf = append(c.subBuf, b)
			}

		case stateSBIAC:
			switch b {
			case CmdSE:
				c.handleSubneg(c.subBuf)
				c.subBuf = c.subBuf[:0]
				c.state = stateData
			case CmdIAC:
				if len(c.subBuf) < maxSubnegBytes {
					c.subBuf = append(c.subBuf, CmdIAC)
				}
				c.state = stateSB
			default:
				// Unexpected command inside SB; terminate subnegotiation cleanly.
				c.subBuf = c.subBuf[:0]
				c.state = stateData
			}

		default:
			// Includes stateWONT (RFC 1143: no reply needed when peer declines an option).
			c.state = stateData
		}
	}
	if len(replies) > 0 {
		_ = c.writeRaw(replies) //nolint:errcheck // best-effort IAC negotiation reply
	}
}

func (c *Conn) emitDataByte(b byte) {
	if c.skipNextLFOrNUL {
		c.skipNextLFOrNUL = false
		if b == '\n' || b == 0 {
			return
		}
	}
	if b == '\r' {
		c.skipNextLFOrNUL = true
		c.pendingData = append(c.pendingData, '\n')
		return
	}
	c.pendingData = append(c.pendingData, b)
}

func (c *Conn) handleWILL(opt byte, replies []byte) []byte {
	c.metaMu.Lock()
	defer c.metaMu.Unlock()

	switch opt {
	case OptSGA, OptNAWS:
		if !c.sentDo[opt] {
			c.sentDo[opt] = true
			replies = append(replies, CmdIAC, CmdDO, opt)
		}
	case OptTTYPE:
		if !c.sentDo[OptTTYPE] {
			c.sentDo[OptTTYPE] = true
			replies = append(replies, CmdIAC, CmdDO, OptTTYPE)
		}
		if !c.sentTTYPESend {
			c.sentTTYPESend = true
			replies = append(replies, CmdIAC, CmdSB, OptTTYPE, ttypeSEND, CmdIAC, CmdSE)
		}
	default:
		if !c.sentDont[opt] {
			c.sentDont[opt] = true
			replies = append(replies, CmdIAC, CmdDONT, opt)
		}
	}
	return replies
}

func (c *Conn) handleDO(opt byte, replies []byte) []byte {
	c.metaMu.Lock()
	defer c.metaMu.Unlock()

	switch opt {
	case OptEcho:
		if !c.sentWont[OptEcho] {
			c.clientDoEcho = true
			if !c.sentWill[OptEcho] {
				c.sentWill[OptEcho] = true
				replies = append(replies, CmdIAC, CmdWILL, OptEcho)
			}
		}
	case OptSGA:
		if !c.sentWill[OptSGA] {
			c.sentWill[OptSGA] = true
			replies = append(replies, CmdIAC, CmdWILL, OptSGA)
		}
	default:
		if !c.sentWont[opt] {
			c.sentWont[opt] = true
			replies = append(replies, CmdIAC, CmdWONT, opt)
		}
	}
	return replies
}

func (c *Conn) handleSubneg(buf []byte) {
	if len(buf) < 2 {
		return
	}
	switch buf[0] {
	case OptTTYPE:
		if buf[1] != ttypeIS || len(buf) < 3 {
			return
		}
		term := sanitizeTerm(string(buf[2:]))
		if term != "" {
			c.metaMu.Lock()
			c.termType = term
			c.metaMu.Unlock()
		}
	case OptNAWS:
		if len(buf) < 5 {
			return
		}
		w := int(buf[1])<<8 | int(buf[2])
		h := int(buf[3])<<8 | int(buf[4])
		if w >= 20 && w <= 500 && h >= 5 && h <= 200 {
			c.metaMu.Lock()
			c.width = w
			c.height = h
			c.metaMu.Unlock()
		}
	default:
	}
}

func sanitizeTerm(raw string) string {
	var b strings.Builder
	for i := range len(raw) {
		ch := raw[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' || ch == '+'
		if !ok {
			continue
		}
		b.WriteByte(ch)
		if b.Len() >= maxTermLen {
			break
		}
	}
	return strings.ToLower(b.String())
}

// ReadLine reads a single line (for login/password prompts) up to maxBytes.
// When echo is true and the client negotiated server-side echo (IAC DO ECHO),
// printable characters and backspaces are echoed back to the client.
func (c *Conn) ReadLine(maxBytes int, echo bool) (string, error) {
	if maxBytes <= 0 {
		maxBytes = 256
	}
	var line []byte
	var one [1]byte
	for {
		n, err := c.Read(one[:])
		if n > 0 {
			b := one[0]
			switch b {
			case '\n':
				if c.ClientNegotiatedEcho() {
					_, _ = c.Write([]byte("\r\n")) //nolint:errcheck // best-effort newline echo
				}
				return string(line), nil
			case 0x03, 0x04: // Ctrl-C / Ctrl-D
				return "", io.EOF
			case 0x08, 0x7f: // BS / DEL
				if len(line) > 0 {
					line = line[:len(line)-1]
					if echo && c.ClientNegotiatedEcho() {
						_, _ = c.Write([]byte("\b \b")) //nolint:errcheck // best-effort backspace echo
					}
				}
			default:
				if b >= 0x20 && b < 0x7f || b == '\t' {
					if len(line) >= maxBytes {
						return "", ErrLineTooLong
					}
					line = append(line, b)
					if echo && c.ClientNegotiatedEcho() {
						_, _ = c.Write([]byte{b}) //nolint:errcheck // best-effort char echo
					}
				}
			}
		}
		if err != nil {
			if len(line) > 0 && errors.Is(err, io.EOF) {
				return string(line), nil
			}
			return "", err
		}
	}
}
