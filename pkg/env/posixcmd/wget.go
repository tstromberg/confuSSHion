package posixcmd

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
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
)

// wgetShort are the long names of wget's single-letter options that matter
// here or that take a value, as -n does in -nc and -nv.
var wgetShort = map[byte]string{
	'a': "append-output", 'A': "accept", 'B': "base", 'D': "domains", 'e': "execute", 'i': "input-file", 'I': "include-directories",
	'l': "level", 'n': "no", 'o': "output-file", 'O': "output-document", 'P': "directory-prefix", 'q': "quiet", 'Q': "quota",
	'R': "reject", 't': "tries", 'T': "timeout", 'U': "user-agent", 'w': "wait", 'X': "exclude-directories", 'Y': "proxy",
}

// wgetValued are wget's options that take a value, which is not a URL.
var wgetValued = nameSet(`accept accept-regex append-output base bind-address body-data body-file ca-certificate
	ca-directory certificate certificate-type ciphers compression config connect-timeout crl-file cut-dirs default-page
	directory-prefix dns-servers dns-timeout domains egd-file exclude-directories exclude-domains execute follow-tags
	ftp-password ftp-user header hsts-file http-password http-user ignore-tags include-directories input-file level
	limit-rate load-cookies local-encoding max-redirect method no output-document output-file password pinnedpubkey
	post-data post-file prefer-family private-key private-key-type progress proxy proxy-password proxy-user quota
	random-file read-timeout referer regex-type reject reject-regex rejected-log remote-encoding report-speed
	restrict-file-names retry-on-http-error save-cookies secure-protocol start-pos timeout tries use-askpass user
	user-agent wait waitretry warc-file warc-header`)

type wgetOpts struct {
	header    http.Header
	outFile   string
	prefixDir string
	inputFile string
	user      string
	password  string
	method    string
	body      string // to post, or "@" and the name of a file that has it
	urls      []string
	insecure  bool
	quiet     bool
	spider    bool
	isPost    bool
}

func parseWgetArgs(args []string, header http.Header) wgetOpts {
	opts := wgetOpts{header: header}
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
			if wgetValued[name] {
				val = next(val, attached)
			}
			opts.set(name, val)
		case len(arg) > 1 && arg[0] == '-':
			for j := 1; j < len(arg); j++ {
				name := wgetShort[arg[j]]
				if wgetValued[name] {
					opts.set(name, next(arg[j+1:], j+1 < len(arg)))
					break
				}
				opts.set(name, "")
			}
		default:
			opts.urls = append(opts.urls, arg)
		}
	}
	if opts.user != "" {
		setHeader(opts.header, "Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte(opts.user+":"+opts.password)))
	}
	return opts
}

// set applies the option called name.
func (o *wgetOpts) set(name, val string) {
	switch name {
	case "output-document":
		o.outFile = val
	case "directory-prefix":
		o.prefixDir = val
	case "input-file":
		o.inputFile = val
	case "user-agent":
		setHeader(o.header, "User-Agent: "+val)
	case "referer":
		setHeader(o.header, "Referer: "+val)
	case "header":
		setHeader(o.header, val)
	case "user", "http-user":
		o.user = val
	case "password", "http-password":
		o.password = val
	case "quiet", "output-file", "append-output": // the last two send messages to a log
		o.quiet = true
	case "spider":
		o.spider = true
	case "post-data", "body-data":
		o.isPost, o.body = true, val
	case "post-file", "body-file":
		o.isPost, o.body = true, "@"+val
	case "no-check-certificate":
		o.insecure = true
	case "method":
		switch strings.ToUpper(val) {
		case "GET":
		case "HEAD":
			o.spider = true
		default:
			o.isPost, o.method = true, strings.ToUpper(val)
		}
	default: // such as -T's value
	}
}

func runWget(ctx context.Context, proc *shell.Proc, cfg *TransferConfig) int {
	if !cfg.BusyBoxWget && slices.ContainsFunc(proc.Args[1:], func(a string) bool { return a == "-V" || a == "--version" }) {
		if ver := wgetVersionOf(cfg.WgetUA); ver != "" {
			printWgetVersion(proc, ver)
			return 0
		}
	}
	header := fetch.WgetHeader(cfg.WgetUA)
	if cfg.BusyBoxWget {
		header = http.Header{"User-Agent": {cfg.WgetUA}, "Connection": {"close"}}
	}
	opts := parseWgetArgs(proc.Args[1:], header)
	if opts.inputFile != "" {
		opts.urls = append(opts.urls, wgetInput(proc, opts.inputFile)...)
	}
	if len(opts.urls) == 0 {
		switch {
		case cfg.WgetUsageBanner != "":
			proc.Errorf("%s\n\nUsage: wget [-csq] [-O FILE] [-Y on/off] [-P DIR] [-U AGENT] [-T SEC] URL...\n\n"+
				"Retrieve files via HTTP or FTP\n", cfg.WgetUsageBanner)
		case cfg.BusyBoxWget:
			proc.Errorf("wget: missing URL\nUsage: wget [OPTION]... [URL]...")
		default:
			proc.Errorf("wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.")
		}
		return 1
	}
	if opts.isPost && !cfg.allSimulated(opts.urls) {
		if cfg.OnOutbound != nil {
			cfg.OnOutbound("wget-post", proc.Args[1:])
		}
		return 0
	}
	if !cfg.BusyBoxWget && !opts.spider && opts.outFile != "" && opts.outFile != "-" {
		// GNU wget empties its output file before it connects.
		if err := proc.Sh.FS.WriteFile(proc.Abs(opts.outFile), nil, 0o644, false); err != nil {
			proc.Errorf("%s: %s", opts.outFile, vfsErrMsg(err))
			return 1
		}
	}

	status := 0
	for _, rawURL := range opts.urls {
		if code := wgetOne(ctx, proc, cfg, &opts, rawURL); code != 0 {
			status = code
		}
	}
	return status
}

// wgetInput returns the URLs listed in the file name, or in standard input
// if it is "-" and already holds them.
func wgetInput(proc *shell.Proc, name string) []string {
	var list []byte
	if name != "-" {
		list, _ = proc.Sh.FS.ReadFile(proc.Abs(name)) //nolint:errcheck // a missing list names no URLs
	} else if in, ok := proc.Stdin.(interface{ Len() int }); ok && in.Len() > 0 {
		list, _ = io.ReadAll(io.LimitReader(proc.Stdin, 64<<10)) //nolint:errcheck // reading memory does not fail
	}
	return strings.Fields(string(list))
}

func wgetOne(ctx context.Context, proc *shell.Proc, cfg *TransferConfig, opts *wgetOpts, rawURL string) int {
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
	destName := wgetDestName(cfg, opts, parsed)
	isFTP := strings.EqualFold(parsed.Scheme, "ftp")
	gnu := !opts.quiet && !cfg.BusyBoxWget
	if gnu {
		if opts.spider {
			proc.Errorf("Spider mode enabled. Check if remote file exists.")
		}
		proc.Errorf("--%s--  %s", wgetTime(), fullURL)
		if isFTP {
			proc.Errorf("           => '%s'", destName)
		}
		proc.Errorf("Resolving %s...", parsed.Hostname())
	}
	start := time.Now()
	password := "-wget@"
	if cfg.BusyBoxWget {
		password = "busybox"
	}
	req := request{
		Request: fetch.Request{URL: loginURL(parsed, password), Header: opts.header, Head: opts.spider}, insecure: opts.insecure,
	}
	if opts.isPost {
		req.method, req.body = cmp.Or(opts.method, http.MethodPost), posted(proc, opts.body, true)
		if opts.header.Get("Content-Type") == "" {
			setHeader(opts.header, "Content-Type: application/x-www-form-urlencoded")
		}
	}
	req.proc = proc
	resp, err := cfg.transfer(ctx, proc.Sh.FS, "wget", parsed, &req)
	took := time.Since(start)
	if errors.Is(err, errUntrusted) {
		switch {
		case cfg.BusyBoxWget:
			if !opts.quiet {
				proc.Errorf("Connecting to %s (%s)", parsed.Host, net.JoinHostPort(parsed.Hostname(), wgetPort(parsed)))
			}
			proc.Errorf("%X0000:error:0A000086:SSL routines:tls_post_process_server_certificate:certificate verify failed:ssl/statem/statem_clnt.c:2104:\n"+
				"ssl_client: SSL_connect\nwget: error getting response: Connection reset by peer", 0x200D_4186_E7E7+start.UnixMicro()&0xffff)
			return 1
		case !opts.quiet:
			proc.Errorf("ERROR: cannot verify %[1]s's certificate, issued by unknown authority:\n"+
				"  Unable to locally verify the issuer's authority.\nTo connect to %[1]s insecurely, use `--no-check-certificate'.", parsed.Hostname())
		default:
		}
		return 5
	}
	if resp == nil {
		return wgetConnectError(proc, cfg, opts.quiet, parsed, err)
	}
	if !opts.quiet {
		addr := resp.Addr
		if net.ParseIP(parsed.Hostname()) != nil {
			addr = parsed.Hostname()
		}
		switch {
		case cfg.BusyBoxWget:
			proc.Errorf("Connecting to %s (%s:%s)", parsed.Host, addr, wgetPort(parsed))
		case isFTP:
			proc.Errorf("Connecting to %s|%s|:%s... connected.\nLogging in as %s ... Logged in!\n"+
				"==> SYST ... done.    ==> PWD ... done.\n==> TYPE I ... done.  ==> CWD not needed.\n"+
				"==> SIZE %s ... %d\n==> PASV ... done.    ==> RETR %s ... done.",
				parsed.Hostname(), addr, wgetPort(parsed), ftpUser(parsed), path.Base(parsed.Path), len(resp.Body), path.Base(parsed.Path))
		default:
			proc.Errorf("Connecting to %s|%s|... connected.", parsed.Hostname(), addr)
			proc.Errorf("HTTP request sent, awaiting response... %s", resp.Status)
		}
	}
	if resp.Code >= 400 {
		return wgetHTTPError(proc, cfg, opts, resp.Status)
	}
	if opts.spider {
		switch {
		case !gnu:
		case strings.HasPrefix(resp.Type, "text/html") || resp.Type == "":
			proc.Errorf("Length: %s\nRemote file exists and could contain further links,\n"+
				"but recursion is disabled -- not retrieving.\n", wgetLength(resp))
		default:
			proc.Errorf("Length: %s\nRemote file exists.\n", wgetLength(resp))
		}
		return 0
	}
	partial := err != nil
	if destName == "-" {
		// Kept as a sample: wget -O- | sh runs a script no file holds.
		cfg.captureStdout(proc.Sh.FS, parsed, fullURL, resp.Body, partial)
		writeBytes(proc.Stdout, resp.Body)
	} else {
		dest := proc.Abs(destName)
		if opts.prefixDir != "" && !cfg.BusyBoxWget {
			_ = mkdirAll(proc.Sh.FS, path.Dir(dest), 0o755) //nolint:errcheck // saving below reports a missing directory
		}
		if err := cfg.saveDownload(proc.Sh.FS, dest, parsed, fullURL, resp.Body, partial); err != nil {
			proc.Errorf("%s: %s", destName, vfsErrMsg(err))
			return 3
		}
	}
	if partial && !errors.Is(err, fetch.ErrTooLarge) {
		return wgetCutError(proc, cfg, opts.quiet, resp, err, took)
	}
	if destName != "-" && !opts.quiet && cfg.WgetUsageBanner == "" {
		if cfg.BusyBoxWget {
			proc.Errorf("saving to '%s'", destName)
			proc.Errorf("'%s' saved", destName)
		} else {
			proc.Errorf("Length: %s", wgetLength(resp))
			proc.Errorf("Saving to: '%s'\n", destName)
			proc.Errorf("'%s' saved [%d/%d]", destName, len(resp.Body), len(resp.Body))
		}
	}
	return 0
}

func wgetTime() string { return time.Now().UTC().Format("2006-01-02 15:04:05") }

// wgetLength words the size and type of resp as GNU wget's Length line does.
func wgetLength(resp *fetch.Response) string {
	length := "unspecified"
	if resp.Length >= 0 {
		length = strconv.FormatInt(resp.Length, 10)
	}
	if resp.Type != "" {
		length += " [" + resp.Type + "]"
	}
	return length
}

// wgetConnectError reports that a transfer failed with err before any of the
// body arrived.
func wgetConnectError(proc *shell.Proc, cfg *TransferConfig, quiet bool, parsed *url.URL, err error) int {
	host, reason := parsed.Hostname(), wgetErrorReason(transferErrorStatus(err))
	var refused *textproto.Error
	ftpError := errors.As(err, &refused)
	switch {
	case quiet:
	case cfg.BusyBoxWget && ftpError:
		proc.Errorf("wget: bad response to RETR: %d %s", refused.Code, refused.Msg)
	case cfg.BusyBoxWget:
		proc.Errorf("Connecting to %s (%s)", parsed.Host, net.JoinHostPort(host, wgetPort(parsed)))
		proc.Errorf("wget: can't connect to remote host (%s): %s", host, reason)
	case ftpError && refused.Code == 530:
		proc.Errorf("Connecting to %s... connected.\nLogging in as %s ... \nLogin incorrect.", host, ftpUser(parsed))
	case ftpError:
		proc.Errorf("Connecting to %s... connected.\nLogging in as %s ... Logged in!\n==> RETR %s ... \nNo such file '%s'.\n",
			host, ftpUser(parsed), path.Base(parsed.Path), path.Base(parsed.Path))
	case reason == "No data received" || reason == "Connection reset by peer":
		if reason != "No data received" {
			reason = "Read error (" + reason + ") in headers"
		}
		proc.Errorf("Connecting to %s... connected.\nHTTP request sent, awaiting response... %s.\nGiving up.\n", host, reason)
	default:
		proc.Errorf("Connecting to %s... failed: %s.", host, reason)
	}
	switch {
	case cfg.BusyBoxWget:
		return 1
	case ftpError && refused.Code == 530:
		return 6
	case ftpError:
		return 8
	default:
		return 4
	}
}

// wgetCutError reports a body that err cut short after took.
func wgetCutError(proc *shell.Proc, cfg *TransferConfig, quiet bool, resp *fetch.Response, err error, took time.Duration) int {
	if cfg.BusyBoxWget {
		reason := "connection closed prematurely"
		if transferErrorStatus(err) == "connection timed out" {
			reason = "download timed out"
		}
		proc.Errorf("wget: %s", reason)
		return 1
	}
	if quiet {
		return 4
	}
	what := fmt.Sprintf("Connection closed at byte %d", len(resp.Body))
	if errors.Is(err, syscall.ECONNRESET) || transferErrorStatus(err) == "connection timed out" {
		what = fmt.Sprintf("Read error at byte %d/%d (%s)", len(resp.Body), resp.Length, wgetErrorReason(transferErrorStatus(err)))
	}
	rate, unit := float64(len(resp.Body))/max(took.Seconds(), 0.001)/1024, "KB/s"
	if rate >= 1024 {
		rate, unit = rate/1024, "MB/s"
	}
	proc.Errorf("\n%s (%.3g %s) - %s. Giving up.\n", wgetTime(), rate, unit, what)
	return 4
}

func wgetHTTPError(proc *shell.Proc, cfg *TransferConfig, opts *wgetOpts, statusText string) int {
	switch {
	case opts.quiet:
	case cfg.BusyBoxWget:
		proc.Errorf("wget: server returned error: HTTP/1.1 %s", statusText)
	case opts.spider:
		proc.Errorf("Remote file does not exist -- broken link!!!\n")
	default:
		proc.Errorf("%s ERROR %s.", wgetTime(), statusText)
	}
	if cfg.BusyBoxWget {
		return 1
	}
	return 8
}

func wgetErrorReason(status string) string {
	switch status {
	case "connection timed out", vfs.OutboundDisabled:
		return "Connection timed out"
	case "could not resolve host":
		return "Name or service not known"
	case "connection reset":
		return "Connection reset by peer"
	case "empty reply":
		return "No data received"
	default:
		return "Connection refused"
	}
}

// wgetDestName returns the file wget saves parsed in. Unlike curl's, a name
// taken from the URL includes its query.
func wgetDestName(cfg *TransferConfig, opts *wgetOpts, parsed *url.URL) string {
	if opts.outFile != "" {
		return opts.outFile
	}
	name := urlBaseName(parsed)
	if strings.HasSuffix(parsed.Path, "/") {
		name = "index.html"
	}
	switch {
	case parsed.RawQuery == "":
	case cfg.BusyBoxWget: // takes what follows the last slash
		name = path.Base(name + "?" + parsed.RawQuery)
	default:
		name += "?" + strings.ReplaceAll(parsed.RawQuery, "/", "%2F")
	}
	return path.Join(opts.prefixDir, name)
}

func wgetPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "ftp":
		return "21"
	case "tftp":
		return "69"
	default:
		return "80"
	}
}

// ftpUser returns the user name to log in to u's FTP server with.
func ftpUser(u *url.URL) string {
	if u.User != nil {
		return u.User.Username()
	}
	return "anonymous"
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
