package solaris11

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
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
	Sites      []webapp.Site
	Fetcher    *fetch.Client
	OnOutbound func(tool string, args []string)
	WgetUA     string
	CurlUA     string
	// LocalHosts are names and addresses, besides localhost and 127/8, that
	// refer to this machine, such as its hostname and IPv4 address.
	LocalHosts []string
	// BusyBoxWget formats wget diagnostics in BusyBox style rather than GNU wget.
	BusyBoxWget bool
}

// NewWgetCommand returns a shared wget command handler using cfg.
func NewWgetCommand(cfg TransferConfig) shell.Command {
	if cfg.WgetUA == "" {
		cfg.WgetUA = wgetUserAgent
	}
	return func(ctx context.Context, proc *shell.Proc) int {
		return runWget(ctx, proc, cfg)
	}
}

// NewCurlCommand returns a shared curl command handler using cfg.
func NewCurlCommand(cfg TransferConfig) shell.Command {
	if cfg.CurlUA == "" {
		cfg.CurlUA = curlUserAgent
	}
	return func(ctx context.Context, proc *shell.Proc) int {
		return runCurl(ctx, proc, cfg)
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
	if !cfg.IsLocal(u.Hostname()) {
		if cfg.Fetcher == nil {
			return nil, fetch.ErrForbidden
		}
		return cfg.Fetcher.Get(ctx, rawURL, ua)
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if u.Port() != "" {
		port, _ = strconv.Atoi(u.Port()) //nolint:errcheck // a bad port matches no site
	}
	host := u.Hostname()
	loopback := host == "localhost" || host == "::1" || strings.HasPrefix(host, "127.")
	i := slices.IndexFunc(cfg.Sites, func(s webapp.Site) bool {
		// A site bound to the host's address is not reachable over loopback.
		return s.Port == port && (s.Addr == "" || !loopback || strings.HasPrefix(s.Addr, "127."))
	})
	if i < 0 {
		return nil, fetch.ErrForbidden
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	rec := httptest.NewRecorder()
	webapp.LocalFS(cfg.Sites[i].App, fsys).ServeHTTP(rec, req)
	return &fetch.Response{
		URL:    rawURL,
		Status: strconv.Itoa(rec.Code) + " " + http.StatusText(rec.Code),
		Type:   rec.Header().Get("Content-Type"),
		Addr:   "127.0.0.1",
		Body:   rec.Body.Bytes(),
		Code:   rec.Code,
	}, nil
}

// IsLocal reports whether host names this machine.
func (cfg TransferConfig) IsLocal(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "localhost" || host == "::1" || host == "0.0.0.0" ||
		strings.HasPrefix(host, "127.") || slices.Contains(cfg.LocalHosts, host)
}

type wgetOpts struct {
	outFile   string
	prefixDir string
	userAgent string
	urls      []string
	quiet     bool
	isPost    bool
}

func parseWgetArgs(args []string, defaultUA string) wgetOpts {
	opts := wgetOpts{userAgent: defaultUA}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case (arg == "-O" || arg == "--output-document") && i+1 < len(args):
			i++
			opts.outFile = args[i]
		case strings.HasPrefix(arg, "--output-document="):
			opts.outFile = strings.TrimPrefix(arg, "--output-document=")
		case strings.HasPrefix(arg, "-O") && len(arg) > 2:
			opts.outFile = arg[2:]
		case arg == "-qO" && i+1 < len(args):
			opts.quiet = true
			i++
			opts.outFile = args[i]
		case strings.HasPrefix(arg, "-qO") && len(arg) > 3:
			opts.quiet = true
			opts.outFile = arg[3:]
		case arg == "-P" && i+1 < len(args):
			i++
			opts.prefixDir = args[i]
		case arg == "-U" && i+1 < len(args):
			i++
			opts.userAgent = args[i]
		case arg == "-q" || arg == "--quiet":
			opts.quiet = true
		case strings.HasPrefix(arg, "--post-data") || strings.HasPrefix(arg, "--post-file") || arg == "--method=POST":
			opts.isPost = true
			if (arg == "--post-data" || arg == "--post-file") && i+1 < len(args) {
				i++
			}
		case (arg == "-T" || arg == "-t" || arg == "-o" || arg == "--header" || arg == "--timeout") && i+1 < len(args):
			i++
		case strings.HasPrefix(arg, "-"):
			// Accept common flags like --no-check-certificate, -c, -nc, -S, --header=..., --timeout=...
		default:
			opts.urls = append(opts.urls, arg)
		}
	}
	return opts
}

func runWget(ctx context.Context, proc *shell.Proc, cfg TransferConfig) int {
	onOutbound := cfg.OnOutbound
	if !cfg.BusyBoxWget && slices.ContainsFunc(proc.Args[1:], func(a string) bool { return a == "-V" || a == "--version" }) {
		if ver := wgetVersionOf(cfg.WgetUA); ver != "" {
			printWgetVersion(proc, ver)
			return 0
		}
	}
	opts := parseWgetArgs(proc.Args[1:], cfg.WgetUA)
	if len(opts.urls) == 0 {
		if cfg.BusyBoxWget {
			proc.Errorf("wget: missing URL\nUsage: wget [OPTION]... [URL]...")
		} else {
			proc.Errorf("wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.")
		}
		return 1
	}
	if opts.isPost {
		if onOutbound != nil {
			onOutbound("wget-post", proc.Args[1:])
		}
		return 0
	}

	status := 0
	for _, rawURL := range opts.urls {
		if code := wgetOne(ctx, proc, cfg, opts, rawURL); code != 0 {
			status = code
		}
	}
	return status
}

func wgetOne(ctx context.Context, proc *shell.Proc, cfg TransferConfig, opts wgetOpts, rawURL string) int {
	fullURL := normalizeURL(rawURL)
	parsed, err := url.Parse(fullURL)
	if err != nil || parsed.Host == "" {
		if cfg.BusyBoxWget {
			proc.Errorf("wget: bad address '%s'", rawURL)
			return 1
		}
		proc.Errorf("wget: unable to resolve host address '%s'", rawURL)
		return 4
	}
	if !opts.quiet && !cfg.BusyBoxWget {
		proc.Errorf("--%s--  %s", time.Now().UTC().Format("2006-01-02 15:04:05"), fullURL)
		proc.Errorf("Resolving %s...", parsed.Hostname())
	}
	if cfg.Fetcher == nil && !cfg.IsLocal(parsed.Hostname()) {
		proc.Sh.FS.RecordTransfer(vfs.Transfer{
			Tool:   "wget",
			Target: fullURL,
			Status: "outbound disabled",
		})
		return wgetConnectError(proc, cfg, opts.quiet, parsed, "Connection timed out")
	}
	start := time.Now()
	resp, err := cfg.GetWithFS(ctx, proc.Sh.FS, fullURL, parsed, opts.userAgent)
	if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
		proc.Sh.FS.RecordTransfer(vfs.Transfer{
			Tool:     "wget",
			Target:   fullURL,
			Duration: time.Since(start),
			Status:   transferErrorStatus(err),
		})
		return wgetConnectError(proc, cfg, opts.quiet, parsed, "Connection refused")
	}
	proc.Sh.FS.RecordTransfer(vfs.Transfer{
		Tool:     "wget",
		Target:   fullURL,
		Received: int64(len(resp.Body)),
		Duration: time.Since(start),
		Status:   resp.Status,
	})
	paceTransfer(ctx, len(resp.Body), time.Since(start))
	if !opts.quiet {
		if cfg.BusyBoxWget {
			proc.Errorf("Connecting to %s (%s:%s)", parsed.Host, resp.Addr, wgetPort(parsed))
		} else {
			proc.Errorf("Connecting to %s|%s|... connected.", parsed.Hostname(), resp.Addr)
			proc.Errorf("HTTP request sent, awaiting response... %s", resp.Status)
		}
	}
	if resp.Code >= 400 {
		return wgetHTTPError(proc, cfg, opts.quiet, resp.Status)
	}
	if opts.outFile == "-" {
		// Kept as a sample: wget -O- | sh runs a script no file holds.
		proc.Sh.FS.CaptureSample(path.Join("/dev/stdout", urlBaseName(parsed)), fullURL, resp.Body)
		writeBytes(proc.Stdout, resp.Body)
		return 0
	}
	destName := wgetDestName(opts, parsed)
	destAbs := proc.Abs(destName)
	proc.Sh.FS.SetSourceURL(destAbs, fullURL)
	if err := proc.Sh.FS.WriteFile(destAbs, resp.Body, 0o644, false); err != nil {
		proc.Errorf("%s: %s", destName, vfsErrMsg(err))
		return 3
	}
	if !opts.quiet {
		if cfg.BusyBoxWget {
			proc.Errorf("saving to '%s'", destName)
			proc.Errorf("'%s' saved", destName)
		} else {
			proc.Errorf("Length: %d [%s]", len(resp.Body), resp.Type)
			proc.Errorf("Saving to: '%s'\n", destName)
			proc.Errorf("'%s' saved [%d/%d]", destName, len(resp.Body), len(resp.Body))
		}
	}
	return 0
}

func wgetConnectError(proc *shell.Proc, cfg TransferConfig, quiet bool, parsed *url.URL, reason string) int {
	if !quiet {
		if cfg.BusyBoxWget {
			proc.Errorf("Connecting to %s (%s)", parsed.Host, wgetHostPort(parsed))
			proc.Errorf("wget: can't connect to remote host (%s): %s", parsed.Hostname(), reason)
		} else {
			proc.Errorf("Connecting to %s... failed: %s.", parsed.Hostname(), reason)
		}
	}
	if cfg.BusyBoxWget {
		return 1
	}
	return 4
}

func wgetHTTPError(proc *shell.Proc, cfg TransferConfig, quiet bool, statusText string) int {
	if !quiet {
		if cfg.BusyBoxWget {
			proc.Errorf("wget: server returned error: HTTP/1.1 %s", statusText)
		} else {
			proc.Errorf("%s ERROR %s.", time.Now().UTC().Format("2006-01-02 15:04:05"), statusText)
		}
	}
	if cfg.BusyBoxWget {
		return 1
	}
	return 8
}

func wgetDestName(opts wgetOpts, parsed *url.URL) string {
	if opts.outFile != "" {
		return opts.outFile
	}
	destName := urlBaseName(parsed)
	if opts.prefixDir != "" {
		destName = path.Join(opts.prefixDir, destName)
	}
	return destName
}

func wgetPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func wgetHostPort(u *url.URL) string {
	return net.JoinHostPort(u.Hostname(), wgetPort(u))
}

type curlOpts struct {
	outFile    string
	userAgent  string
	urls       []string
	remoteName bool
	silent     bool
	failErr    bool
	headOnly   bool
	showHeader bool
	isPost     bool
}

func parseCurlArgs(args []string, defaultUA string) curlOpts {
	opts := curlOpts{userAgent: defaultUA}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case (arg == "-o" || arg == "--output") && i+1 < len(args):
			i++
			opts.outFile = args[i]
		case strings.HasPrefix(arg, "--output="):
			opts.outFile = strings.TrimPrefix(arg, "--output=")
		case (arg == "-A" || arg == "--user-agent") && i+1 < len(args):
			i++
			opts.userAgent = args[i]
		case (arg == "-X" || arg == "--request") && i+1 < len(args):
			i++
			method := strings.ToUpper(args[i])
			if method != "GET" && method != "HEAD" {
				opts.isPost = true
			}
		case (arg == "-d" || arg == "-F" || arg == "-T" || arg == "--data" || arg == "--data-raw" ||
			arg == "--data-binary" || arg == "--data-urlencode" || arg == "--form" || arg == "--upload-file") && i+1 < len(args):
			i++
			opts.isPost = true
		case strings.HasPrefix(arg, "--data=") || strings.HasPrefix(arg, "--data-raw=") ||
			strings.HasPrefix(arg, "--data-binary=") || strings.HasPrefix(arg, "-d"):
			opts.isPost = true
		case (arg == "-H" || arg == "-m" || arg == "--header" || arg == "--max-time" || arg == "--connect-timeout") && i+1 < len(args):
			i++
		case len(arg) > 1 && arg[0] == '-' && !strings.HasPrefix(arg, "--"):
			if consumeNext := parseCurlShortFlags(arg[1:], args, i, &opts); consumeNext {
				i++
			}
		case strings.HasPrefix(arg, "--"):
			switch arg {
			case "--silent":
				opts.silent = true
			case "--remote-name":
				opts.remoteName = true
			case "--fail":
				opts.failErr = true
			case "--head":
				opts.headOnly = true
			case "--include":
				opts.showHeader = true
			default:
			}
		default:
			opts.urls = append(opts.urls, arg)
		}
	}
	return opts
}

func parseCurlShortFlags(flags string, args []string, idx int, opts *curlOpts) bool {
	for j := range len(flags) {
		switch flags[j] {
		case 'O':
			opts.remoteName = true
		case 'o':
			if j+1 < len(flags) {
				opts.outFile = flags[j+1:]
				return false
			}
			if idx+1 < len(args) {
				opts.outFile = args[idx+1]
				return true
			}
			return false
		case 's':
			opts.silent = true
		case 'f':
			opts.failErr = true
		case 'I':
			opts.headOnly = true
		case 'i':
			opts.showHeader = true
		default:
		}
	}
	return false
}

func runCurl(ctx context.Context, proc *shell.Proc, cfg TransferConfig) int {
	onOutbound := cfg.OnOutbound
	opts := parseCurlArgs(proc.Args[1:], cfg.CurlUA)
	if len(opts.urls) == 0 {
		proc.Errorf("curl: try 'curl --help' for more information")
		return 2
	}
	if opts.isPost {
		if onOutbound != nil {
			onOutbound("curl-post", proc.Args[1:])
		}
		return 0
	}

	status := 0
	for _, rawURL := range opts.urls {
		fullURL := normalizeURL(rawURL)
		parsed, err := url.Parse(fullURL)
		if err != nil || parsed.Host == "" {
			if !opts.silent {
				proc.Errorf("curl: (6) Could not resolve host: %s", rawURL)
			}
			status = 6
			continue
		}
		if cfg.Fetcher == nil && !cfg.IsLocal(parsed.Hostname()) {
			proc.Sh.FS.RecordTransfer(vfs.Transfer{
				Tool:   "curl",
				Target: fullURL,
				Status: "outbound disabled",
			})
			if !opts.silent {
				proc.Errorf("curl: (7) Failed to connect to %s: Connection timed out", parsed.Hostname())
			}
			status = 7
			continue
		}
		start := time.Now()
		resp, err := cfg.GetWithFS(ctx, proc.Sh.FS, fullURL, parsed, opts.userAgent)
		if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
			proc.Sh.FS.RecordTransfer(vfs.Transfer{
				Tool:     "curl",
				Target:   fullURL,
				Duration: time.Since(start),
				Status:   transferErrorStatus(err),
			})
			if !opts.silent {
				proc.Errorf("curl: (7) Failed to connect to %s: Connection refused", parsed.Hostname())
			}
			status = 7
			continue
		}
		proc.Sh.FS.RecordTransfer(vfs.Transfer{
			Tool:     "curl",
			Target:   fullURL,
			Received: int64(len(resp.Body)),
			Duration: time.Since(start),
			Status:   resp.Status,
		})
		paceTransfer(ctx, len(resp.Body), time.Since(start))
		elapsed := max(time.Since(start), time.Millisecond)
		if opts.failErr && resp.Code >= 400 {
			if !opts.silent {
				proc.Errorf("curl: (22) The requested URL returned error: %s", resp.Status)
			}
			status = 22
			continue
		}
		if opts.headOnly {
			proc.Printf("HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n",
				resp.Status, resp.Type, len(resp.Body))
			continue
		}
		dest := opts.outFile
		if dest == "" && opts.remoteName {
			dest = urlBaseName(parsed)
		}
		if dest == "" || dest == "-" {
			if opts.showHeader {
				proc.Printf("HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n",
					resp.Status, resp.Type, len(resp.Body))
			}
			// Kept as a sample: curl | sh runs a script no file holds.
			proc.Sh.FS.CaptureSample(path.Join("/dev/stdout", urlBaseName(parsed)), fullURL, resp.Body)
			writeBytes(proc.Stdout, resp.Body)
			continue
		}
		destAbs := proc.Abs(dest)
		proc.Sh.FS.SetSourceURL(destAbs, fullURL)
		if err := proc.Sh.FS.WriteFile(destAbs, resp.Body, 0o644, false); err != nil {
			if !opts.silent {
				proc.Errorf("curl: (23) Failed writing body (%s)", vfsErrMsg(err))
			}
			status = 23
			continue
		}
		if !opts.silent {
			printCurlProgress(proc, len(resp.Body), elapsed)
		}
	}
	return status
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

func printCurlProgress(proc *shell.Proc, size int, elapsed time.Duration) {
	secs := elapsed.Seconds()
	rate := int(float64(size) / secs)
	if rate <= 0 {
		rate = size
	}
	spent := fmtDurationHMS(elapsed)
	proc.Errorf("  %% Total    %% Received %% Xferd  Average Speed   Time    Time     Time  Current")
	proc.Errorf("                                 Dload  Upload   Total   Spent    Left  Speed")
	proc.Errorf("100 %5s  100 %5s    0     0  %6s      0 %s %s --:--:-- %6s",
		formatCurlSize(size), formatCurlSize(size), formatCurlSize(rate), spent, spent, formatCurlSize(rate))
}

func formatCurlSize(n int) string {
	switch {
	case n >= 1024*1024:
		return strconv.Itoa(n/(1024*1024)) + "M"
	case n >= 100000:
		return strconv.Itoa(n/1024) + "k"
	default:
		return strconv.Itoa(n)
	}
}

func fmtDurationHMS(d time.Duration) string {
	total := int(d.Seconds())
	if total <= 0 {
		return "--:--:--"
	}
	h := total / 3600
	m := (total % 3600) / 60
	s := total % 60
	return strconv.Itoa(h/10) + strconv.Itoa(h%10) + ":" +
		strconv.Itoa(m/10) + strconv.Itoa(m%10) + ":" +
		strconv.Itoa(s/10) + strconv.Itoa(s%10)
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

func (e *Env) recordOutbound(tool string, args []string) {
	if e.OnOutbound != nil {
		e.OnOutbound(tool, args)
	}
}

func (e *Env) cmdSSH(_ context.Context, p *shell.Proc) int {
	e.recordOutbound("ssh", p.Args[1:])
	host := firstPositional(p.Args[1:], "-p", "-l", "-i", "-o", "-F", "-b", "-c", "-D", "-L", "-R")
	if host == "" {
		p.Errorf("usage: ssh [-1246AaCfgKkMNnqsTtVvXxYy] [-l login_name] [-p port] [user@]hostname [command]")
		return 255
	}
	if _, h, ok := strings.Cut(host, "@"); ok {
		host = h
	}
	p.Errorf("ssh: connect to host %s port 22: Connection timed out", host)
	return 255
}

func (e *Env) cmdScp(ctx context.Context, proc *shell.Proc) int {
	e.recordOutbound("scp", proc.Args[1:])
	port := 22
	var keyFile string
	var recursive, preserve bool
	var pos []string
	for i := 1; i < len(proc.Args); i++ {
		arg := proc.Args[i]
		switch {
		case arg == "-P" && i+1 < len(proc.Args):
			i++
			if n, err := strconv.Atoi(proc.Args[i]); err == nil && n > 0 {
				port = n
			}
		case arg == "-i" && i+1 < len(proc.Args):
			i++
			keyFile = proc.Args[i]
		case (arg == "-o" || arg == "-c" || arg == "-F" || arg == "-l" || arg == "-S") && i+1 < len(proc.Args):
			i++
		case len(arg) > 1 && arg[0] == '-':
			if strings.Contains(arg, "r") {
				recursive = true
			}
			if strings.Contains(arg, "p") {
				preserve = true
			}
		default:
			pos = append(pos, arg)
		}
	}
	if len(pos) < 2 {
		proc.Errorf("usage: scp [-1246BCpqrv] [-P port] [[user@]host1:]file1 ... [[user@]host2:]file2")
		return 1
	}

	src, dst := pos[0], pos[len(pos)-1]
	srcRem, srcRemote := xfer.ParseRemote(src)
	dstRem, dstRemote := xfer.ParseRemote(dst)
	if !srcRemote && !dstRemote {
		// Both paths are local: delegate to cp semantics.
		if err := copyPath(proc.Sh.FS, proc.Abs(src), proc.Abs(dst), recursive); err != nil {
			proc.Errorf("scp: %s: %s", src, vfsErrMsg(err))
			return 1
		}
		return 0
	}
	if srcRemote && dstRemote {
		proc.Errorf("scp: remote-to-remote copy not supported")
		return 1
	}

	opts := xfer.OutboundOpts{
		Port:      port,
		Recursive: recursive,
		Preserve:  preserve,
	}
	if srcRemote {
		opts.User, opts.Host, opts.RemotePath = srcRem.User, srcRem.Host, srcRem.Path
	} else {
		opts.User, opts.Host, opts.RemotePath = dstRem.User, dstRem.Host, dstRem.Path
	}
	if opts.User == "" {
		opts.User = proc.Sh.FS.User
	}
	if keyFile != "" {
		if data, err := proc.Sh.FS.ReadFile(proc.Abs(keyFile)); err == nil {
			opts.KeyPEM = data
		}
	}
	if len(opts.KeyPEM) == 0 && proc.Sh.TTY != nil {
		if pw, err := proc.Sh.TTY.ReadPassword(opts.User + "@" + opts.Host + "'s password: "); err == nil {
			opts.Password = pw
			e.recordOutbound("scp-auth", []string{opts.User + "@" + opts.Host, pw})
		}
	}

	if e.SCP == nil {
		proc.Sh.FS.RecordTransfer(vfs.Transfer{
			Tool:   "scp",
			Target: formatSCPURL(opts.Host, opts.Port, opts.RemotePath),
			Status: "outbound disabled",
		})
		proc.Errorf("ssh: connect to host %s port %d: Connection timed out\nlost connection", opts.Host, port)
		return 1
	}
	var err error
	if srcRemote {
		destAbs := proc.Abs(dst)
		proc.Sh.FS.SetSourceURL(destAbs, formatSCPURL(opts.Host, opts.Port, opts.RemotePath))
		err = e.SCP.Fetch(ctx, opts, proc.Sh.FS, destAbs)
	} else {
		err = e.SCP.Push(ctx, opts, proc.Sh.FS, proc.Abs(src))
	}
	if err != nil {
		if errors.Is(err, fetch.ErrForbidden) {
			proc.Errorf("ssh: connect to host %s port %d: Connection refused\nlost connection", opts.Host, port)
			return 1
		}
		proc.Errorf("scp: %v", err)
		return 1
	}
	return 0
}

func (e *Env) cmdTelnet(_ context.Context, p *shell.Proc) int {
	e.recordOutbound("telnet", p.Args[1:])
	host := firstPositional(p.Args[1:], "-l")
	if host == "" {
		p.Errorf("usage: telnet [-8EFKLacdfrx] [-l user] [host [port]]")
		return 1
	}
	p.Printf("Trying %s...\n", host)
	p.Errorf("telnet: Unable to connect to remote host: Connection timed out")
	return 1
}

func (e *Env) cmdFtp(_ context.Context, p *shell.Proc) int {
	e.recordOutbound("ftp", p.Args[1:])
	host := firstPositional(p.Args[1:])
	if host == "" {
		p.Errorf("ftp> ")
		return 0
	}
	p.Errorf("ftp: connect: Connection timed out")
	return 1
}

func transferErrorStatus(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, fetch.ErrForbidden):
		return "address not allowed"
	case errors.Is(err, context.DeadlineExceeded):
		return "connection timed out"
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

func formatSCPURL(host string, port int, remotePath string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	authority := host
	if port > 0 && port != 22 {
		authority = net.JoinHostPort(host, strconv.Itoa(port))
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		authority = "[" + host + "]"
	}
	if !strings.HasPrefix(remotePath, "/") {
		remotePath = "/" + remotePath
	}
	return "scp://" + authority + remotePath
}

func firstPositional(args []string, valueFlags ...string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			return arg
		}
		for _, vf := range valueFlags {
			if arg == vf && i+1 < len(args) {
				i++
				break
			}
		}
	}
	return ""
}

// wgetVersionOf returns the version in a "Wget/1.20.3 (linux-gnu)" user
// agent, or "" for any other build, whose --version text is not modeled.
func wgetVersionOf(ua string) string {
	v, ok := strings.CutPrefix(ua, "Wget/1.20.")
	if !ok || !strings.Contains(ua, "(linux") {
		return ""
	}
	v, _, _ = strings.Cut(v, " ")
	return "1.20." + v
}

// printWgetVersion prints GNU wget 1.20's --version text for a Linux build.
func printWgetVersion(p *shell.Proc, ver string) {
	p.Printf("GNU Wget %s built on linux-gnu.\n\n"+
		"-cares +digest -gpgme +https +ipv6 +iri +large-file -metalink +nls +ntlm \n"+
		"+opie +psl +ssl/openssl \n\n"+
		"Wgetrc: \n    /etc/wgetrc (system)\nLocale: \n    /usr/share/locale \n"+
		"Compile: \n    gcc -DHAVE_CONFIG_H -DSYSTEM_WGETRC=\"/etc/wgetrc\" \n"+
		"    -DLOCALEDIR=\"/usr/share/locale\" -I. -I../lib -I../lib -D_FORTIFY_SOURCE=2 \n"+
		"    -fstack-protector-strong -O2 -g \n"+
		"Link: \n    gcc -O2 -g -lpcre -luuid -lidn2 -lnettle -lgnutls -lz -lpsl -lssl -lcrypto \n\n"+
		"Copyright (C) 2015 Free Software Foundation, Inc.\n"+
		"License GPLv3+: GNU GPL version 3 or later\n<http://www.gnu.org/licenses/gpl.html>.\n"+
		"This is free software: you are free to change and redistribute it.\n"+
		"There is NO WARRANTY, to the extent permitted by law.\n\n"+
		"Originally written by Hrvoje Niksic <hniksic@xemacs.org>.\n"+
		"Please send bug reports and questions to <bug-wget@gnu.org>.\n", ver)
}
