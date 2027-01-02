package fetch

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"k8s.io/klog/v2"
)

// Bounds on a tftp or ftp download, besides the caller's context.
const (
	tftpPort      = 69
	tftpBlock     = 512  // the block size of a server that takes no options
	tftpAskBlock  = 1428 // the block size asked for, which fits an Ethernet frame
	tftpWait      = 3 * time.Second
	tftpTries     = 4
	ftpReplyWait  = 20 * time.Second
	ftpMaxReplies = 64 << 10 // bytes read from a control connection
	maxRemoteName = 255
)

// The TFTP packet types (RFC 1350 and RFC 2347).
const (
	tftpData  = 3
	tftpAck   = 4
	tftpError = 5
	tftpOAck  = 6
)

// TFTPError is the error a TFTP server answered with.
type TFTPError struct {
	Message string
	Code    uint16
}

// Error implements error.
func (e *TFTPError) Error() string {
	return fmt.Sprintf("tftp error %d: %s", e.Code, e.Message)
}

// Download fetches a tftp or ftp URL, for programs such as BusyBox's tftp
// and ftpget. As with Get, only public addresses are reached. A transfer cut
// short returns what arrived along with the error.
func (c *Client) Download(ctx context.Context, rawURL string) (*Response, error) {
	start := time.Now()
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	// A file is named relative to the server's directory (RFC 3617).
	file := strings.TrimPrefix(u.Path, "/")
	if file == "" || len(file) > maxRemoteName || strings.ContainsAny(file, "\x00\r\n") {
		return nil, fmt.Errorf("file name %q: %w", file, ErrForbidden)
	}
	r := &Response{Status: "complete", Code: http.StatusOK, Length: -1}
	switch u.Scheme {
	case "tftp":
		r.Body, r.Addr, err = c.tftp(ctx, u, file)
	case "ftp":
		r.Body, r.Addr, err = c.ftp(ctx, u, file)
	default:
		return nil, fmt.Errorf("scheme %q: %w", u.Scheme, ErrForbidden)
	}
	if ctxErr := ctx.Err(); err != nil && ctxErr != nil {
		err = ctxErr // closing the connection is how the context ends a transfer
	}
	u.User = nil
	r.URL = u.String()
	klog.Infof("outbound download url=%q addr=%q bytes=%d duration=%s err=%v",
		r.URL, r.Addr, len(r.Body), time.Since(start).Round(time.Millisecond), err)
	if err != nil {
		r.Status = "cut short"
	}
	return r, err
}

// tftp reads file from u's server, returning the address asked.
func (c *Client) tftp(ctx context.Context, u *url.URL, file string) (body []byte, addr string, err error) {
	port := uint64(tftpPort)
	if p := u.Port(); p != "" {
		if port, err = strconv.ParseUint(p, 10, 16); err != nil {
			return nil, "", err
		}
	}
	// Other services on well-known ports are not to be sent stray datagrams.
	if port != tftpPort && port < 1024 {
		return nil, "", fmt.Errorf("port %d: %w", port, ErrForbidden)
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		addrs, lookupErr := c.LookupHost(ctx, u.Hostname())
		if lookupErr != nil {
			return nil, "", lookupErr
		}
		if len(addrs) == 0 {
			return nil, "", &net.DNSError{Err: "no such host", Name: u.Hostname(), IsNotFound: true}
		}
		ip = addrs[0]
	}
	ip = ip.Unmap()
	if !Public(ip) {
		return nil, ip.String(), fmt.Errorf("%s: %w", ip, ErrForbidden)
	}
	network := "udp4"
	if ip.Is6() {
		network = "udp6"
	}
	// The server answers from a port of its choosing, so the socket cannot
	// be connected to the one asked.
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, ip.String(), err
	}
	defer conn.Close()                                          //nolint:errcheck // nothing to report on a finished transfer
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() }) //nolint:errcheck // closing ends a blocked read
	defer stop()

	server := netip.AddrPortFrom(ip, uint16(port))
	body, err = tftpGet(conn, server, file, c.max, true)
	var refused *TFTPError
	if errors.As(err, &refused) && refused.Code != 1 && len(body) == 0 {
		// Anything but "file not found" may be a server that knows no options.
		body, err = tftpGet(conn, server, file, c.max, false)
	}
	return body, ip.String(), err
}

// tftpGet reads file from server over conn, asking for larger blocks if
// options is set. What arrived is returned along with any error.
func tftpGet(conn *net.UDPConn, server netip.AddrPort, file string, limit int64, options bool) ([]byte, error) {
	out := []byte("\x00\x01" + file + "\x00octet\x00")
	if options {
		out = append(out, "blksize\x00"+strconv.Itoa(tftpAskBlock)+"\x00"...)
	}
	var (
		body []byte
		buf  = make([]byte, 64<<10)
		size = tftpBlock
		peer = server // its port is the server's choice until it first answers
		want = uint16(1)
		met  = false
	)
	for tries := 0; tries < tftpTries; tries++ {
		if _, err := conn.WriteToUDPAddrPort(out, peer); err != nil {
			return body, err
		}
		if err := conn.SetReadDeadline(time.Now().Add(tftpWait)); err != nil {
			return body, err
		}
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break // send again
			}
			if err != nil {
				return body, err
			}
			from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			if n < 4 || from.Addr() != server.Addr() || (met && from != peer) {
				continue
			}
			arg, rest := binary.BigEndian.Uint16(buf[2:]), buf[4:n]
			switch op := binary.BigEndian.Uint16(buf); {
			case op == tftpError:
				msg, _, _ := strings.Cut(string(rest), "\x00")
				return body, &TFTPError{Code: arg, Message: msg}
			case op == tftpOAck && options && !met:
				if size, err = tftpBlockSize(string(buf[2:n])); err != nil {
					return body, err
				}
				arg = 0 // an option acknowledgment stands for block 0
			case op == tftpData && arg == want:
				if int64(len(body)+len(rest)) > limit {
					return append(body, rest[:limit-int64(len(body))]...), ErrTooLarge
				}
				body = append(body, rest...)
				want++ // wraps, as servers let it past 65535 blocks
			default:
				continue // such as a repeated block, which a timeout answers
			}
			peer, met, tries = from, true, 0
			out = binary.BigEndian.AppendUint16([]byte{0, tftpAck}, arg)
			if _, err := conn.WriteToUDPAddrPort(out, peer); err != nil {
				return body, err
			}
			if binary.BigEndian.Uint16(buf) == tftpData && len(rest) < size {
				return body, nil
			}
			if err := conn.SetReadDeadline(time.Now().Add(tftpWait)); err != nil {
				return body, err
			}
		}
	}
	return body, os.ErrDeadlineExceeded
}

// tftpBlockSize returns the block size an option acknowledgment settles on.
func tftpBlockSize(options string) (int, error) {
	fields := strings.Split(options, "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		if !strings.EqualFold(fields[i], "blksize") {
			continue
		}
		n, err := strconv.Atoi(fields[i+1])
		if err != nil || n < 8 || n > tftpAskBlock {
			return 0, fmt.Errorf("tftp block size %q not asked for", fields[i+1])
		}
		return n, nil
	}
	return tftpBlock, nil
}

// ftp reads file from u's server, in passive mode, returning the address
// connected to.
func (c *Client) ftp(ctx context.Context, u *url.URL, file string) (body []byte, addr string, err error) {
	port := u.Port()
	if port == "" {
		port = "21"
	}
	user, password := "anonymous", "busybox"
	if u.User != nil {
		user = u.User.Username()
		password, _ = u.User.Password()
	}
	if strings.ContainsAny(user+password, "\r\n") {
		return nil, "", fmt.Errorf("ftp login: %w", ErrForbidden)
	}
	conn, err := c.DialTCP(ctx, net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, "", err
	}
	defer conn.Close()                                          //nolint:errcheck // nothing to report on a finished transfer
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() }) //nolint:errcheck // closing ends a blocked read
	defer stop()
	addr, _, err = net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return nil, "", err
	}

	replies := textproto.NewReader(bufio.NewReader(io.LimitReader(conn, ftpMaxReplies)))
	// command sends line, unless empty, and reads a reply in the class, or of
	// the code, want.
	command := func(want int, line string) (int, string, error) {
		if err := conn.SetDeadline(time.Now().Add(ftpReplyWait)); err != nil {
			return 0, "", err
		}
		if line != "" {
			if _, err := io.WriteString(conn, line+"\r\n"); err != nil {
				return 0, "", err
			}
		}
		return replies.ReadResponse(want)
	}
	if _, _, err := command(2, ""); err != nil {
		return nil, addr, err
	}
	code, msg, err := command(0, "USER "+user)
	if err == nil && code == 331 {
		code, msg, err = command(0, "PASS "+password)
	}
	if err != nil {
		return nil, addr, err
	}
	if code/100 != 2 {
		return nil, addr, &textproto.Error{Code: code, Msg: msg}
	}
	if _, _, err := command(2, "TYPE I"); err != nil {
		return nil, addr, err
	}
	_, msg, err = command(229, "EPSV")
	if err != nil {
		_, msg, err = command(227, "PASV")
	}
	if err != nil {
		return nil, addr, err
	}
	dataPort, err := passivePort(msg)
	if err != nil {
		return nil, addr, err
	}
	// Any address in the reply is ignored: the data comes from the same host.
	data, err := c.DialTCP(ctx, net.JoinHostPort(addr, dataPort))
	if err != nil {
		return nil, addr, err
	}
	defer data.Close()                                              //nolint:errcheck // nothing to report on a finished transfer
	stopData := context.AfterFunc(ctx, func() { _ = data.Close() }) //nolint:errcheck // closing ends a blocked read
	defer stopData()
	if _, _, err := command(1, "RETR "+file); err != nil {
		return nil, addr, err
	}
	body, err = io.ReadAll(io.LimitReader(data, c.max+1))
	if err != nil {
		return body, addr, err
	}
	if int64(len(body)) > c.max {
		return body[:c.max], addr, ErrTooLarge
	}
	// A server that reports the transfer failed sent only part of the file;
	// one that just hangs up sent what it had.
	var failed *textproto.Error
	if _, _, err := command(2, ""); errors.As(err, &failed) {
		return body, addr, err
	}
	return body, addr, nil
}

// passivePort returns the data port in the text of an EPSV or PASV reply,
// such as "(|||6446|)" or "(192,0,2,1,25,46)".
func passivePort(msg string) (string, error) {
	_, rest, _ := strings.Cut(msg, "(")
	rest, _, _ = strings.Cut(rest, ")")
	if p := strings.Split(rest, "|"); len(p) == 5 {
		if n, err := strconv.ParseUint(p[3], 10, 16); err == nil && n > 0 {
			return p[3], nil
		}
	}
	if p := strings.Split(rest, ","); len(p) == 6 {
		hi, hiErr := strconv.ParseUint(p[4], 10, 8)
		lo, loErr := strconv.ParseUint(p[5], 10, 8)
		if hiErr == nil && loErr == nil && hi+lo > 0 {
			return strconv.FormatUint(hi<<8|lo, 10), nil
		}
	}
	return "", fmt.Errorf("ftp passive reply %q not understood", msg)
}
