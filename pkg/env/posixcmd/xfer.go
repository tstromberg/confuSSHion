package posixcmd

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

const (
	wgetUserAgent = "Wget/1.15 (solaris2.11)"
	curlUserAgent = "curl/7.36.0"
)

// TransferConfig configures the shared wget and curl implementations for any
// VFS-backed OS persona.
type TransferConfig struct {
	// Sites answer requests to this machine; requests to ports no site
	// listens on are refused.
	Sites []webapp.Site
	// Peers are the sites of other machines simulated here, by each name and
	// address those go by.
	Peers      map[string][]webapp.Site
	Fetcher    *fetch.Client
	OnOutbound func(tool string, args []string)
	// remote, if set, answers in place of Fetcher, for tests.
	remote func(context.Context, *fetch.Request) (*fetch.Response, error)
	WgetUA string
	CurlUA string
	// LocalHosts are names and addresses, besides localhost and 127/8, that
	// refer to this machine, such as its hostname and IPv4 address.
	LocalHosts []string
	// BusyBoxWget formats wget diagnostics in BusyBox style rather than GNU wget.
	BusyBoxWget bool
	// WgetUsageBanner selects the classic BusyBox usage and transfer messages.
	WgetUsageBanner string
}

// NewWgetCommand returns a shared wget command handler using cfg.
func NewWgetCommand(cfg TransferConfig) shell.Command {
	if cfg.WgetUA == "" {
		cfg.WgetUA = wgetUserAgent
	}
	return func(ctx context.Context, proc *shell.Proc) int {
		return runWget(ctx, proc, &cfg)
	}
}

// NewCurlCommand returns a shared curl command handler using cfg.
func NewCurlCommand(cfg TransferConfig) shell.Command {
	if cfg.CurlUA == "" {
		cfg.CurlUA = curlUserAgent
	}
	return func(ctx context.Context, proc *shell.Proc) int {
		return runCurl(ctx, proc, &cfg)
	}
}

// Get downloads rawURL, parsed as u, answering requests for this machine
// itself through cfg.Sites rather than the network.
func (cfg TransferConfig) Get(ctx context.Context, rawURL string, u *url.URL, ua string) (*fetch.Response, error) {
	return cfg.GetWithFS(ctx, nil, rawURL, u, ua)
}

// GetWithFS downloads rawURL, parsed as u, answering requests for this machine
// through cfg.Sites with simulated VFS access backed by fsys.
func (cfg TransferConfig) GetWithFS(ctx context.Context, fsys *vfs.FS, rawURL string, u *url.URL, ua string) (*fetch.Response, error) {
	if !cfg.IsLocal(u.Hostname()) && cfg.Fetcher != nil {
		return cfg.Fetcher.Get(ctx, rawURL, ua)
	}
	return cfg.do(ctx, fsys, u, &request{Request: fetch.Request{URL: rawURL, Header: http.Header{"User-Agent": {ua}}}, insecure: true})
}

// A request may have more for a simulated machine than what is ever sent
// over the network, which its embedded Request has.
type request struct {
	proc   *shell.Proc // the program sending it, if known
	method string      // GET, or HEAD if Head is set, if empty
	body   []byte
	fetch.Request

	insecure bool // whether to trust any certificate
}

// errUntrusted reports a certificate of a simulated machine, all of which
// sign their own.
var errUntrusted = errors.New("certificate not trusted")

// simulated returns the sites of the machine host names, if this process
// answers for it.
func (cfg *TransferConfig) simulated(host string) ([]webapp.Site, bool) {
	if cfg.IsLocal(host) {
		return cfg.Sites, true
	}
	sites, ok := cfg.Peers[strings.ToLower(strings.TrimSuffix(host, "."))]
	return sites, ok
}

// allSimulated reports whether every one of urls is, so that what is posted
// there stays here.
func (cfg *TransferConfig) allSimulated(urls []string) bool {
	return !slices.ContainsFunc(urls, func(raw string) bool {
		u, err := url.Parse(normalizeURL(raw))
		if err != nil {
			return true
		}
		_, ok := cfg.simulated(u.Hostname())
		return !ok
	})
}

// posted returns the data args stand for, as curl and wget read them: "@"
// before the name of a file, or "-" for standard input.
func posted(proc *shell.Proc, arg string, binary bool) []byte {
	name, ok := strings.CutPrefix(arg, "@")
	if !ok {
		return []byte(arg)
	}
	var data []byte
	if name == "-" {
		if proc.Stdin != nil {
			data, _ = io.ReadAll(io.LimitReader(proc.Stdin, webapp.MaxBody)) //nolint:errcheck // what arrived is sent
		}
	} else {
		data, _ = proc.Sh.FS.ReadFile(proc.Abs(name)) //nolint:errcheck // curl warns, and sends nothing
	}
	if !binary {
		data = bytes.ReplaceAll(bytes.ReplaceAll(data, []byte("\n"), nil), []byte("\r"), nil)
	}
	return data
}

// do downloads r, for u, which may be an ftp or tftp URL, answering requests
// for simulated machines itself through their sites rather than the network.
func (cfg *TransferConfig) do(ctx context.Context, fsys *vfs.FS, u *url.URL, r *request) (*fetch.Response, error) {
	files := strings.EqualFold(u.Scheme, "ftp") || strings.EqualFold(u.Scheme, "tftp")
	sites, simulated := cfg.simulated(u.Hostname())
	switch {
	case simulated && files:
		return nil, fetch.ErrForbidden
	case simulated:
	case r.method != "" || len(r.body) > 0:
		return nil, fetch.ErrForbidden // what is posted never leaves
	case cfg.remote != nil:
		return cfg.remote(ctx, &r.Request)
	case cfg.Fetcher == nil:
		return nil, fetch.ErrForbidden
	case files:
		return cfg.Fetcher.Download(ctx, r.URL)
	default:
		return cfg.Fetcher.Do(ctx, &r.Request)
	}
	site, ok := siteFor(sites, u)
	if !ok {
		return nil, fetch.ErrForbidden
	}
	if site.TLS && u.Scheme == "https" && !r.insecure {
		return nil, errUntrusted
	}
	method := cmp.Or(r.method, http.MethodGet)
	if r.Head {
		method = http.MethodHead
	}
	req, err := http.NewRequestWithContext(ctx, method, r.URL, bytes.NewReader(r.body))
	if err != nil {
		return nil, err
	}
	req.Header = r.Header.Clone()
	if h := req.Header.Get("Host"); h != "" {
		req.Host = h
	}
	addr, own := "127.0.0.1", fsys
	if host := u.Hostname(); !cfg.IsLocal(host) {
		addr, own = host, nil // another machine has other files
	}
	if fsys != nil {
		// What a decoy shows each client differs.
		req.RemoteAddr, _ = fsys.Meta(env.MetaPeer)
	}
	rec := httptest.NewRecorder()
	webapp.LocalProc(site.App, own, r.proc).ServeHTTP(rec, req)
	return &fetch.Response{
		URL:    r.URL,
		Header: rec.Header(),
		Length: int64(rec.Body.Len()),
		Status: strconv.Itoa(rec.Code) + " " + http.StatusText(rec.Code),
		Type:   rec.Header().Get("Content-Type"),
		Addr:   addr,
		Body:   rec.Body.Bytes(),
		Code:   rec.Code,
	}, nil
}

// siteFor returns which of a machine's sites answers u.
func siteFor(sites []webapp.Site, u *url.URL) (webapp.Site, bool) {
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if u.Port() != "" {
		port, _ = strconv.Atoi(u.Port()) //nolint:errcheck // a bad port matches no site
	}
	host := u.Hostname()
	loopback := host == "localhost" || host == "::1" || strings.HasPrefix(host, "127.")
	i := slices.IndexFunc(sites, func(s webapp.Site) bool {
		// A site bound to the host's address is not reachable over loopback.
		return s.Port == port && (s.Addr == "" || !loopback || strings.HasPrefix(s.Addr, "127."))
	})
	if i < 0 {
		return webapp.Site{}, false
	}
	return sites[i], true
}

// IsLocal reports whether host names this machine.
func (cfg TransferConfig) IsLocal(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "localhost" || host == "::1" || host == "0.0.0.0" ||
		strings.HasPrefix(host, "127.") || slices.Contains(cfg.LocalHosts, host)
}

// transfer downloads req, for u, as tool, recording the attempt. It returns
// no response if it failed before any of the body arrived, and one along with
// an error if it was cut short after that.
func (cfg *TransferConfig) transfer(ctx context.Context, fsys *vfs.FS, tool string, u *url.URL, req *request) (*fetch.Response, error) {
	record := vfs.Transfer{Tool: tool, Target: u.String()}
	if req.Head {
		record.Tool += "-head"
	}
	if _, ok := cfg.simulated(u.Hostname()); !ok && cfg.Fetcher == nil && cfg.remote == nil {
		record.Status = vfs.OutboundDisabled
		fsys.RecordTransfer(record)
		return nil, context.DeadlineExceeded
	}
	start := time.Now()
	resp, err := cfg.do(ctx, fsys, u, req)
	record.Duration = time.Since(start)
	abandoned := err != nil && ctx.Err() != nil
	if err != nil && (resp == nil || len(resp.Body) == 0) {
		record.Status = transferErrorStatus(err)
		if abandoned {
			record.Status = vfs.TransferAbandoned
		}
		fsys.RecordTransfer(record)
		return nil, err
	}
	record.Received, record.Status = int64(len(resp.Body)), resp.Status
	switch {
	case abandoned:
		record.Status = vfs.TransferAbandoned
	case err != nil:
		record.Status += ", cut short"
	default:
	}
	fsys.RecordTransfer(record)
	paceTransfer(ctx, len(resp.Body), time.Since(start))
	return resp, err
}

// loginURL returns u with the password a program gives for an anonymous FTP
// login, if it is an FTP URL that names no user.
func loginURL(u *url.URL, password string) string {
	if !strings.EqualFold(u.Scheme, "ftp") || u.User != nil {
		return u.String()
	}
	login := *u
	login.User = url.UserPassword("anonymous", password)
	return login.String()
}

// saveDownload writes body, received from sourceURL, to dest, keeping it as
// a sample even if it cannot be written or dest is a device.
func (cfg *TransferConfig) saveDownload(fsys *vfs.FS, dest string, u *url.URL, sourceURL string, body []byte, partial bool) error {
	node, err := fsys.Stat(dest)
	if device := err == nil && !node.Mode.IsRegular() && !node.Mode.IsDir(); device {
		cfg.captureStdout(fsys, u, sourceURL, body, partial)
	}
	err = fsys.WriteDownload(dest, sourceURL, body, partial)
	if err != nil && !errors.Is(err, vfs.ErrNoSpace) { // which WriteDownload captures
		cfg.captureStdout(fsys, u, sourceURL, body, partial)
	}
	return err
}

// captureStdout keeps body, received from sourceURL, as a sample no file holds,
// unless it is what a simulated API, such as Docker's, answered.
func (cfg *TransferConfig) captureStdout(fsys *vfs.FS, u *url.URL, sourceURL string, body []byte, partial bool) {
	sites, _ := cfg.simulated(u.Hostname())
	if site, ok := siteFor(sites, u); ok {
		if _, api := site.App.(webapp.ProtocolNamer); api {
			return
		}
	}
	capture := fsys.CaptureSample
	if partial {
		capture = fsys.CapturePartial
	}
	capture(path.Join("/dev/stdout", urlBaseName(u)), sourceURL, body)
}

// paceTransfer adds a realistic, jittered WAN latency + bandwidth delay
// (~180-450ms floor + ~2-5 MB/s transfer pacing, capped at 3s) so downloads
// look like a real Solaris SPARC server rather than an instant local fetch.
func paceTransfer(ctx context.Context, bytes int, actual time.Duration) {
	base := triangularRand(180*time.Millisecond, 450*time.Millisecond)
	// Simulate ~2-5 MB/s enterprise WAN throughput (~200-500ms per MiB).
	perMiB := triangularRand(200*time.Millisecond, 500*time.Millisecond)
	transfer := time.Duration(int64(bytes) * int64(perMiB) / (1 << 20))
	target := min(base+transfer, 3*time.Second)
	if deficit := target - actual; deficit > 0 {
		sleepCtx(ctx, deficit)
	}
}

func normalizeURL(raw string) string {
	if !strings.Contains(raw, "://") {
		return "http://" + raw
	}
	return raw
}

func urlBaseName(u *url.URL) string {
	base := path.Base(u.Path)
	if base == "" || base == "/" || base == "." {
		return "index.html"
	}
	return base
}

func sleepCtx(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func triangularRand(minD, maxD time.Duration) time.Duration {
	span := int64(maxD - minD)
	if span <= 0 {
		return minD
	}
	randN := func(n int64) int64 {
		if n <= 1 {
			return 0
		}
		v, err := rand.Int(rand.Reader, big.NewInt(n))
		if err != nil {
			return n / 2
		}
		return v.Int64()
	}
	return minD + time.Duration((randN(span+1)+randN(span+1))/2)
}

func transferErrorStatus(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, fetch.ErrForbidden):
		return "address not allowed"
	case errors.Is(err, context.Canceled):
		return vfs.TransferAbandoned
	case errors.Is(err, context.DeadlineExceeded):
		return "connection timed out"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.Is(err, io.EOF):
		return "empty reply"
	default:
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return "connection timed out"
		}
		msg := strings.ToLower(err.Error())
		switch {
		case strings.Contains(msg, "connection refused"):
			return "connection refused"
		case strings.Contains(msg, "no such host"):
			return "could not resolve host"
		case strings.Contains(msg, "timed out") || strings.Contains(msg, "timeout"):
			return "connection timed out"
		default:
			return "transfer failed"
		}
	}
}
