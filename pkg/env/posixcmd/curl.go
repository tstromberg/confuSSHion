package posixcmd

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

// curlShort are the long names of curl's single-letter options that matter
// here or that take a value.
var curlShort = map[byte]string{
	'A': "user-agent", 'b': "cookie", 'c': "cookie-jar", 'C': "continue-at", 'd': "data", 'D': "dump-header",
	'e': "referer", 'E': "cert", 'f': "fail", 'F': "form", 'G': "get", 'H': "header", 'i': "include", 'I': "head",
	'k': "insecure", 'K': "config", 'L': "location", 'm': "max-time", 'o': "output", 'O': "remote-name", 'P': "ftp-port", 'Q': "quote",
	'r': "range", 's': "silent", 'S': "show-error", 't': "telnet-option", 'T': "upload-file", 'u': "user", 'U': "proxy-user",
	'w': "write-out", 'x': "proxy", 'X': "request", 'y': "speed-time", 'Y': "speed-limit", 'z': "time-cond",
}

// curlValued are curl's options that take a value, which is not a URL.
var curlValued = nameSet(`abstract-unix-socket alt-svc aws-sigv4 cacert capath cert cert-type ciphers config
	connect-timeout connect-to continue-at cookie cookie-jar create-file-mode crlfile curves data data-ascii data-binary
	data-raw data-urlencode delegation dns-interface dns-ipv4-addr dns-ipv6-addr dns-servers doh-url dump-header ech
	egd-file engine etag-compare etag-save expect100-timeout form form-string ftp-account ftp-alternative-to-user
	ftp-method ftp-port ftp-ssl-ccc-mode happy-eyeballs-timeout-ms haproxy-clientip header hostpubmd5 hostpubsha256 hsts
	interface ip-tos ipfs-gateway json keepalive-cnt keepalive-time key key-type krb libcurl limit-rate local-port
	login-options mail-auth mail-from mail-rcpt max-filesize max-redirs max-time netrc-file noproxy oauth2-bearer output
	output-dir parallel-max pass pinnedpubkey preproxy proto proto-default proto-redir proxy proxy-cacert proxy-capath
	proxy-cert proxy-cert-type proxy-ciphers proxy-crlfile proxy-header proxy-key proxy-key-type proxy-pass
	proxy-pinnedpubkey proxy-service-name proxy-tls13-ciphers proxy-tlsauthtype proxy-tlspassword proxy-tlsuser proxy-user
	proxy1.0 pubkey quote random-file range rate referer request request-target resolve retry retry-delay retry-max-time
	sasl-authzid service-name socks4 socks4a socks5 socks5-gssapi-service socks5-hostname speed-limit speed-time stderr
	telnet-option tftp-blksize time-cond tls-max tls13-ciphers tlsauthtype tlspassword tlsuser trace trace-ascii
	trace-config unix-socket upload-file url url-query user user-agent variable vlan-priority write-out`)

// nameSet returns the whitespace-separated names as a set.
func nameSet(names string) map[string]bool {
	set := make(map[string]bool)
	for name := range strings.FieldsSeq(names) {
		set[name] = true
	}
	return set
}

// curlOutput is where curl saves one URL: a file, or the URL's own name.
type curlOutput struct {
	name   string
	remote bool
}

type curlOpts struct {
	header     http.Header
	outputDir  string
	writeOut   string
	urls       []string
	outputs    []curlOutput // for the URLs, in order
	data       []string
	method     string
	cacert     string
	binary     bool // whether files' line ends are kept
	insecure   bool
	silent     bool
	showErr    bool
	noProgress bool
	failErr    bool
	headOnly   bool
	showHeader bool
	follow     bool
	dataInURL  bool
	createDirs bool
	remoteAll  bool
	isPost     bool
}

func parseCurlArgs(args []string, defaultUA string) curlOpts {
	opts := curlOpts{header: http.Header{"User-Agent": {defaultUA}, "Accept": {"*/*"}}}
	sends := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		// next returns the value of an option, which may be the next argument.
		next := func(attached string, ok bool) string {
			if !ok && i+1 < len(args) {
				i++
				return args[i]
			}
			return attached
		}
		switch {
		case arg == "--":
			opts.urls = append(opts.urls, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(arg, "--"):
			name, val, attached := strings.Cut(arg[2:], "=")
			if curlValued[name] {
				val = next(val, attached)
			}
			sends = opts.set(name, val) || sends
		case len(arg) > 1 && arg[0] == '-':
			for j := 1; j < len(arg); j++ {
				name := curlShort[arg[j]]
				if curlValued[name] {
					sends = opts.set(name, next(arg[j+1:], j+1 < len(arg))) || sends
					break
				}
				opts.set(name, "")
			}
		default:
			opts.urls = append(opts.urls, arg)
		}
	}
	opts.isPost = opts.isPost || (sends && !opts.dataInURL)
	return opts
}

// set applies the option called name. It reports whether the option gives
// curl data to send, which -G puts in the URL.
func (o *curlOpts) set(name, val string) bool {
	switch name {
	case "output":
		o.outputs = append(o.outputs, curlOutput{name: val})
	case "remote-name":
		o.outputs = append(o.outputs, curlOutput{remote: true})
	case "remote-name-all":
		o.remoteAll = true
	case "output-dir":
		o.outputDir = val
	case "create-dirs":
		o.createDirs = true
	case "url":
		o.urls = append(o.urls, val)
	case "silent":
		o.silent = true
	case "show-error":
		o.showErr = true
	case "no-progress-meter":
		o.noProgress = true
	case "progress-meter":
		o.noProgress = false
	case "fail", "fail-with-body":
		o.failErr = true
	case "head":
		o.headOnly = true
	case "include", "show-headers":
		o.showHeader = true
	case "location", "location-trusted":
		o.follow = true
	case "write-out":
		o.writeOut = val
	case "user-agent":
		setHeader(o.header, "User-Agent: "+val)
	case "referer":
		setHeader(o.header, "Referer: "+val)
	case "cookie":
		if strings.Contains(val, "=") { // otherwise a file
			setHeader(o.header, "Cookie: "+val)
		}
	case "range":
		setHeader(o.header, "Range: bytes="+val)
	case "user":
		setHeader(o.header, "Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte(val)))
	case "header":
		setHeader(o.header, val)
	case "request":
		switch strings.ToUpper(val) {
		case "GET":
		case "HEAD":
			o.headOnly = true
		default:
			o.isPost = true
			o.method = val
		}
	case "insecure":
		o.insecure = true
	case "cacert":
		o.cacert = val
	case "get":
		o.dataInURL = true
	case "data", "data-ascii", "data-binary", "data-raw":
		o.binary = o.binary || name == "data-binary"
		o.data = append(o.data, val)
		return true
	case "data-urlencode":
		key, content, named := strings.Cut(val, "=")
		if !named {
			key, content = "", val
		}
		content = strings.ReplaceAll(url.QueryEscape(content), "+", "%20")
		if key != "" {
			content = key + "=" + content
		}
		o.data = append(o.data, content)
		return true
	case "json":
		setHeader(o.header, "Content-Type: application/json")
		setHeader(o.header, "Accept: application/json")
		o.data, o.binary = append(o.data, val), true
		return true
	case "upload-file":
		o.data, o.binary, o.isPost = append(o.data, "@"+val), true, true
		o.method = cmp.Or(o.method, http.MethodPut)
	case "form", "form-string":
		o.isPost = true
	default: // such as -k, or --connect-timeout's value
	}
	return false
}

// setHeader applies a "Name: value" line from curl's -H or wget's --header
// to h. A line without a value removes the header, and one that could not be
// sent is ignored.
func setHeader(h http.Header, line string) {
	name, val, ok := strings.Cut(line, ":")
	if val = strings.TrimSpace(val); !ok || name == "" || strings.ContainsFunc(val, func(r rune) bool { return r < ' ' && r != '\t' }) {
		return
	}
	for i := range len(name) {
		c := name[i]
		if c != '-' && c != '_' && (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return
		}
	}
	h.Del(name)
	if val != "" {
		h.Set(name, val)
	}
}

func runCurl(ctx context.Context, proc *shell.Proc, cfg *TransferConfig) int {
	opts := parseCurlArgs(proc.Args[1:], cfg.CurlUA)
	if len(opts.urls) == 0 {
		proc.Errorf("curl: try 'curl --help' for more information")
		return 2
	}
	if opts.isPost && !cfg.allSimulated(opts.urls) {
		if cfg.OnOutbound != nil {
			cfg.OnOutbound("curl-post", proc.Args[1:])
		}
		return 0
	}
	status := 0
	for i, rawURL := range opts.urls {
		out := curlOutput{remote: opts.remoteAll}
		if i < len(opts.outputs) {
			out = opts.outputs[i]
		}
		t := curlTransfer{proc: proc, cfg: cfg, opts: &opts, resp: &fetch.Response{URL: normalizeURL(rawURL)}}
		if code, msg := t.run(ctx, rawURL, out); code != 0 {
			status = code
			if !opts.silent || opts.showErr {
				proc.Errorf("curl: (%d) %s", code, msg)
			}
		}
		if opts.writeOut != "" {
			t.writeOut()
		}
	}
	return status
}

// curlTransfer is curl's download of one URL.
type curlTransfer struct {
	proc  *shell.Proc
	cfg   *TransferConfig
	opts  *curlOpts
	resp  *fetch.Response
	saved string // the file written
	took  time.Duration
}

// run downloads rawURL to out, returning curl's exit status and, if that is
// not 0, its error message.
func (t *curlTransfer) run(ctx context.Context, rawURL string, out curlOutput) (status int, message string) {
	proc, opts := t.proc, t.opts
	fullURL := t.resp.URL
	if opts.dataInURL && len(opts.data) > 0 {
		sep := "?"
		if strings.Contains(fullURL, "?") {
			sep = "&"
		}
		fullURL += sep + strings.Join(opts.data, "&")
		t.resp.URL = fullURL
	}
	parsed, err := url.Parse(fullURL)
	if err != nil || parsed.Host == "" {
		return 6, "Could not resolve host: " + rawURL
	}
	start := time.Now()
	req := request{Request: fetch.Request{
		URL: loginURL(parsed, "ftp@example.com"), Header: opts.header, Head: opts.headOnly, NoRedirect: !opts.follow,
	}, insecure: opts.insecure}
	if opts.cacert != "" {
		ca, err := proc.Sh.FS.ReadFile(proc.Abs(opts.cacert))
		if err != nil {
			return 77, "error setting certificate file: " + opts.cacert
		}
		req.insecure = req.insecure || bytes.Contains(ca, []byte("BEGIN CERTIFICATE"))
	}
	if opts.isPost {
		req.method = cmp.Or(opts.method, http.MethodPost)
		parts := make([][]byte, len(opts.data))
		for i, d := range opts.data {
			parts[i] = posted(proc, d, opts.binary)
		}
		req.body = bytes.Join(parts, []byte("&"))
		if len(opts.data) > 0 && opts.header.Get("Content-Type") == "" {
			setHeader(opts.header, "Content-Type: application/x-www-form-urlencoded")
		}
	}
	req.proc = proc
	resp, err := t.cfg.transfer(ctx, proc.Sh.FS, "curl", parsed, &req)
	t.took = time.Since(start)
	if resp == nil {
		var refused *textproto.Error
		switch {
		case errors.Is(err, errUntrusted):
			return 60, "SSL certificate problem: unable to get local issuer certificate\n" +
				"More details here: https://curl.se/docs/sslcerts.html\n\n" +
				"curl failed to verify the legitimacy of the server and therefore could not\n" +
				"establish a secure connection to it. To learn more about this situation and\n" +
				"how to fix it, please visit the web page mentioned above."
		case !errors.As(err, &refused):
			return curlConnectError(parsed.Hostname(), transferErrorStatus(err))
		case refused.Code == 530:
			return 67, "Access denied: 530"
		default:
			return 78, "RETR response: " + strconv.Itoa(refused.Code)
		}
	}
	t.resp = resp
	if opts.failErr && resp.Code >= 400 {
		return 22, "The requested URL returned error: " + resp.Status
	}
	var head []byte
	if opts.headOnly || opts.showHeader {
		head = curlHead(resp)
	}
	if out.remote {
		out.name = urlBaseName(parsed)
	}
	if opts.headOnly && !out.remote && out.name == "" {
		writeBytes(proc.Stdout, head)
		return 0, ""
	}
	partial := err != nil
	if out.name == "" || out.name == "-" {
		// Kept as a sample: curl | sh runs a script no file holds.
		t.cfg.captureStdout(proc.Sh.FS, parsed, fullURL, resp.Body, partial)
		writeBytes(proc.Stdout, head)
		writeBytes(proc.Stdout, resp.Body)
	} else {
		if opts.outputDir != "" {
			out.name = path.Join(opts.outputDir, out.name)
		}
		dest := proc.Abs(out.name)
		if opts.createDirs {
			_ = mkdirAll(proc.Sh.FS, path.Dir(dest), 0o750) //nolint:errcheck // saving below reports a missing directory
		}
		save := func() error { return t.cfg.saveDownload(proc.Sh.FS, dest, parsed, fullURL, resp.Body, partial) }
		if len(head) > 0 { // which make the file no sample
			view := *proc.Sh.FS
			view.SkipSampleHooks = true
			save = func() error { return view.WriteFile(dest, slices.Concat(head, resp.Body), 0o644, false) }
			t.cfg.captureStdout(proc.Sh.FS, parsed, fullURL, resp.Body, partial)
		}
		if err := save(); err != nil {
			return 23, "Failed writing body (" + vfsErrMsg(err) + ")"
		}
		t.saved = out.name
	}
	if !opts.silent && !opts.noProgress && (t.saved != "" || !proc.StdoutIsTerminal()) {
		writeBytes(proc.Stderr, []byte(xfer.CurlProgress(len(resp.Body), t.took)))
	}
	if partial && !errors.Is(err, fetch.ErrTooLarge) {
		return curlCutError(resp, err, t.took)
	}
	return 0, ""
}

// curlHead returns the headers of resp as -i prints them.
func curlHead(resp *fetch.Response) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %s\r\n", resp.Status)
	for _, name := range slices.Sorted(maps.Keys(resp.Header)) {
		for _, v := range resp.Header[name] {
			fmt.Fprintf(&b, "%s: %s\r\n", name, v)
		}
	}
	if resp.Header.Get("Content-Length") == "" && resp.Length >= 0 {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", resp.Length)
	}
	b.WriteString("\r\n")
	return []byte(b.String())
}

// curlConnectError returns curl's exit status and message for a transfer
// from host that failed, as status says, before any of the body arrived.
func curlConnectError(host, status string) (code int, message string) {
	switch status {
	case "connection timed out", vfs.OutboundDisabled:
		return 28, "Failed to connect to " + host + ": Connection timed out"
	case "could not resolve host":
		return 6, "Could not resolve host: " + host
	case "connection reset":
		return 56, "Recv failure: Connection reset by peer"
	case "empty reply":
		return 52, "Empty reply from server"
	default:
		return 7, "Failed to connect to " + host + ": Connection refused"
	}
}

// curlCutError returns curl's exit status and message for a body that err
// cut short after took.
func curlCutError(resp *fetch.Response, err error, took time.Duration) (code int, message string) {
	switch {
	case errors.Is(err, syscall.ECONNRESET):
		return 56, "Recv failure: Connection reset by peer"
	case transferErrorStatus(err) == "connection timed out":
		return 28, fmt.Sprintf("Operation timed out after %d milliseconds with %d out of %d bytes received",
			took.Milliseconds(), len(resp.Body), max(resp.Length, 0))
	case resp.Length < 0:
		return 18, "transfer closed with outstanding read data remaining"
	default:
		return 18, fmt.Sprintf("end of response with %d bytes missing", resp.Length-int64(len(resp.Body)))
	}
}

// writeOut prints curl's --write-out text.
func (t *curlTransfer) writeOut() {
	r := t.resp
	var location, scheme, host, port string
	if u, err := url.Parse(r.URL); err == nil {
		scheme, host, port = u.Scheme, r.Addr, wgetPort(u)
		if next, err := u.Parse(r.Header.Get("Location")); err == nil && r.Header.Get("Location") != "" {
			location = next.String()
		}
	}
	method, secs := http.MethodGet, strconv.FormatFloat(t.took.Seconds(), 'f', 6, 64)
	if t.opts.headOnly {
		method = http.MethodHead
	}
	values := map[string]string{
		"content_type": r.Type, "exitcode": "0", "errormsg": "", "filename_effective": t.saved,
		"http_code": fmt.Sprintf("%03d", r.Code), "response_code": fmt.Sprintf("%03d", r.Code), "http_connect": "000",
		"http_version": "1.1", "method": method, "num_connects": "1", "num_headers": strconv.Itoa(len(r.Header)),
		"num_redirects": strconv.Itoa(r.Redirects), "redirect_url": location, "remote_ip": host, "remote_port": port,
		"scheme": scheme, "size_download": strconv.Itoa(len(r.Body)), "size_upload": "0", "speed_upload": "0",
		"speed_download": strconv.Itoa(int(float64(len(r.Body)) / max(t.took.Seconds(), 0.001))), "ssl_verify_result": "0",
		"time_total": secs, "time_starttransfer": secs, "time_namelookup": "0.000000", "time_connect": "0.000000",
		"time_appconnect": "0.000000", "time_pretransfer": "0.000000", "time_redirect": "0.000000",
		"url": r.URL, "url_effective": r.URL, "urlnum": "0",
	}
	var b strings.Builder
	for s := t.opts.writeOut; s != ""; {
		switch {
		case strings.HasPrefix(s, "%%"):
			b.WriteByte('%')
			s = s[2:]
		case strings.HasPrefix(s, "%{") && strings.Contains(s, "}"):
			name, rest, _ := strings.Cut(s[2:], "}")
			if v, ok := values[name]; ok {
				b.WriteString(v)
			} else {
				t.proc.Errorf("curl: unknown --write-out variable: '%s'", name)
			}
			s = rest
		case s[0] == '\\' && len(s) > 1:
			switch s[1] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteString(s[:2])
			}
			s = s[2:]
		default:
			b.WriteByte(s[0])
			s = s[1:]
		}
	}
	_, _ = io.WriteString(t.proc.Stdout, b.String()) //nolint:errcheck // best-effort output
}
