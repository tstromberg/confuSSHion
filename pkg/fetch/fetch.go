// Package fetch downloads URLs on behalf of the programs an intruder runs.
//
// It connects only to addresses on the public internet. The check runs on
// every connection after name resolution, so it also covers redirects and
// names that resolve to internal addresses.
package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"

	"k8s.io/klog/v2"
)

// ErrTooLarge reports a body longer than the client's limit.
var ErrTooLarge = errors.New("response too large")

// ErrForbidden reports an address that is not on the public internet.
var ErrForbidden = errors.New("address not allowed")

// blocked are the ranges not otherwise excluded by netip.Addr's methods.
var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT / Tailscale
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 can reach IPv4 internals
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64 (RFC 8215)
	netip.MustParsePrefix("100::/64"),       // discard-only (RFC 6666)
	netip.MustParsePrefix("2001::/23"),      // IETF protocol assignments / Teredo
	netip.MustParsePrefix("2001:db8::/32"),  // documentation
	netip.MustParsePrefix("2002::/16"),      // 6to4 (can embed private IPv4)
	netip.MustParsePrefix("fec0::/10"),      // deprecated site-local
}

// Public reports whether a is a public unicast address.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Response is a downloaded URL.
type Response struct {
	URL    string // after any redirects
	Status string // such as "200 OK"
	Type   string // Content-Type
	Addr   string // the address connected to
	Body   []byte
	Code   int
}

// Client downloads URLs and opens TCP connections.
type Client struct {
	http *http.Client
	dial func(ctx context.Context, network, address string) (net.Conn, error)
	max  int64
}

// New returns a client that reads at most limit bytes of a body and gives up
// on a download after timeout.
func New(limit int64, timeout time.Duration) *Client {
	d := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !Public(ap.Addr()) {
				return fmt.Errorf("%s: %w", address, ErrForbidden)
			}
			return nil
		},
	}
	t := &http.Transport{
		Proxy:                  nil, // never route through the host's proxy settings
		DialContext:            d.DialContext,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  15 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		// Intruders host payloads on self-signed and expired certificates.
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // see above
		DisableKeepAlives: true,
	}
	return &Client{
		max:  limit,
		dial: d.DialContext,
		http: &http.Client{
			Transport: t,
			Timeout:   timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
					return fmt.Errorf("redirect scheme %q: %w", req.URL.Scheme, ErrForbidden)
				}
				return nil
			},
		},
	}
}

// Get downloads url, sending userAgent. A response with any status is
// returned without error. A body over the limit is returned truncated, with
// ErrTooLarge.
func (c *Client) Get(ctx context.Context, url, userAgent string) (*Response, error) {
	start := time.Now()
	var addr string
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) {
			if host, _, err := net.SplitHostPort(i.Conn.RemoteAddr().String()); err == nil {
				addr = host
			}
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		klog.Infof("outbound fetch url=%q ua=%q err=%q", url, userAgent, err)
		return nil, err
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		err = fmt.Errorf("scheme %q: %w", req.URL.Scheme, ErrForbidden)
		klog.Infof("outbound fetch url=%q ua=%q err=%q", url, userAgent, err)
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		klog.Infof("outbound fetch url=%q ua=%q addr=%q duration=%s err=%q",
			url, userAgent, addr, time.Since(start).Round(time.Millisecond), err)
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // nothing useful to do with a close error on a read body

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.max+1))
	r := &Response{
		URL:    resp.Request.URL.String(),
		Status: resp.Status,
		Code:   resp.StatusCode,
		Type:   resp.Header.Get("Content-Type"),
		Addr:   addr,
		Body:   body,
	}
	switch {
	case err != nil:
		klog.Infof("outbound fetch url=%q ua=%q addr=%q status=%d bytes=%d duration=%s err=%q",
			url, userAgent, addr, r.Code, len(body), time.Since(start).Round(time.Millisecond), err)
		return r, err
	case int64(len(body)) > c.max:
		r.Body = body[:c.max]
		klog.Infof("outbound fetch url=%q ua=%q addr=%q status=%d bytes=%d truncated=true duration=%s",
			url, userAgent, addr, r.Code, len(r.Body), time.Since(start).Round(time.Millisecond))
		return r, ErrTooLarge
	}
	klog.Infof("outbound fetch url=%q ua=%q addr=%q status=%d bytes=%d type=%q duration=%s",
		url, userAgent, addr, r.Code, len(body), r.Type, time.Since(start).Round(time.Millisecond))
	return r, nil
}

// Limit returns the most bytes the client reads from one download.
func (c *Client) Limit() int64 { return c.max }

// DialTCP connects to address, host:port, for a program such as nc that an
// intruder runs. As with Get, only public addresses are reached, checked
// after name resolution.
func (c *Client) DialTCP(ctx context.Context, address string) (net.Conn, error) {
	start := time.Now()
	conn, err := c.dial(ctx, "tcp", address)
	if err != nil {
		klog.Infof("outbound tcp address=%q duration=%s err=%q", address, time.Since(start).Round(time.Millisecond), err)
		return nil, err
	}
	klog.Infof("outbound tcp address=%q remote=%s duration=%s", address, conn.RemoteAddr(), time.Since(start).Round(time.Millisecond))
	return conn, nil
}

// lookupTimeout bounds one name lookup, as a resolv.conf timeout does.
const lookupTimeout = 5 * time.Second

// LookupHost resolves name, a domain name, for a program such as getent or
// ping that an intruder runs. Only names with a dot are looked up, and only
// as fully qualified, so the host's search domains and single-label names
// stay out of reach; only public addresses are returned, so what the host's
// resolver knows about internal networks is not revealed. A name with no
// public address returns none and no error.
func (*Client) LookupHost(ctx context.Context, name string) ([]netip.Addr, error) {
	name = strings.TrimSuffix(name, ".")
	if !strings.Contains(name, ".") {
		return nil, nil
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return nil, nil
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name+".")
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			err = nil
		}
		klog.Infof("outbound lookup name=%q duration=%s err=%v", name, time.Since(start).Round(time.Millisecond), err)
		return nil, err
	}
	var addrs []netip.Addr
	for _, a := range found {
		if a = a.Unmap(); Public(a) && !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	klog.Infof("outbound lookup name=%q addrs=%v withheld=%d duration=%s",
		name, addrs, len(found)-len(addrs), time.Since(start).Round(time.Millisecond))
	return addrs, nil
}
