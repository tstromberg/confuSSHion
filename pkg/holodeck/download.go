package holodeck

import (
	"context"
	"errors"
	"net"
	"net/textproto"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"k8s.io/klog/v2"

	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// downloadTotal is the longest a tftp or ftpget download may take.
const downloadTotal = time.Minute

// Downloader fetches tftp and ftp URLs, returning what arrived along with
// any error. *fetch.Client is a Downloader that reaches only public
// addresses.
type Downloader interface {
	Download(ctx context.Context, rawURL string) (*fetch.Response, error)
}

// download is a tftp or ftpget command line that fetches a file.
type download struct {
	local string // the file to write, or "-" for standard output
	url   url.URL
}

// newDownload returns the download of file from host, on port unless empty.
func newDownload(scheme, host, port, file, local string) (download, bool) {
	if n, err := strconv.ParseUint(port, 10, 16); port != "" && (err != nil || n == 0) {
		return download{}, false
	}
	if host == "" || file == "" {
		return download{}, false
	}
	d := download{local: local, url: url.URL{Scheme: scheme, Host: host, Path: "/" + file}}
	switch {
	case port != "" && (scheme != "tftp" || port != "69") && (scheme != "ftp" || port != "21"):
		d.url.Host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		d.url.Host = "[" + host + "]"
	default:
	}
	if d.local == "" {
		d.local = path.Base(file)
	}
	return d, true
}

// parseTFTP reads a tftp command line that downloads a file. It knows
// BusyBox's form, for which it reports busybox, such as
// `tftp -g -r FILE -l LOCAL HOST`; tftp-hpa's `tftp HOST -c get FILE`; and
// Windows' `tftp -i HOST GET FILE`.
func parseTFTP(args []string) (d download, busybox, ok bool) {
	var operands []string
	var local, remote string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) < 2 || a[0] != '-' {
			operands = append(operands, a)
			continue
		}
		for j := 1; j < len(a); j++ {
			if a[j] == 'g' {
				busybox = true
				continue
			}
			if a[j] == 'p' {
				return d, false, false // an upload
			}
			if strings.IndexByte("lrbBmRc", a[j]) < 0 {
				continue
			}
			val := a[j+1:]
			if val == "" {
				i++
				if i >= len(args) {
					return d, false, false
				}
				val = args[i]
			}
			switch a[j] {
			case 'l':
				local = val
			case 'r':
				remote = val
			case 'c': // the rest is a command to tftp
				if val != "get" || len(operands) == 0 || i+1 >= len(args) {
					return d, false, false
				}
				if i+2 < len(args) {
					local = args[i+2]
				}
				d, ok = newDownload("tftp", operands[0], strings.Join(operands[1:], ""), args[i+1], local)
				return d, false, ok
			default:
			}
			break
		}
	}
	if !busybox {
		if len(operands) < 3 || !strings.EqualFold(operands[1], "get") {
			return d, false, false
		}
		d, ok = newDownload("tftp", operands[0], "", operands[2], strings.Join(operands[3:], ""))
		return d, false, ok
	}
	if len(operands) == 0 || len(operands) > 2 {
		return d, true, false
	}
	if remote == "" && local != "-" {
		remote = local
	}
	d, ok = newDownload("tftp", operands[0], strings.Join(operands[1:], ""), remote, local)
	return d, true, ok
}

// parseFTPGet reads a BusyBox ftpget command line, as in
// `ftpget [-u USER] [-p PASS] [-P PORT] HOST [LOCAL] REMOTE`.
func parseFTPGet(args []string) (download, bool) {
	var operands []string
	var user, password, port string
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, attached := strings.Cut(a, "=")
		var dst *string
		switch {
		case name == "--username":
			dst = &user
		case name == "--password":
			dst = &password
		case name == "--port":
			dst = &port
		case len(a) < 2 || a[0] != '-':
			operands = append(operands, a)
			continue
		case strings.HasPrefix(a, "--"):
			continue
		default:
			a = strings.TrimLeft(a[1:], "cv")
			if a == "" {
				continue
			}
			val, attached = a[1:], len(a) > 1
			switch a[0] {
			case 'u':
				dst = &user
			case 'p':
				dst = &password
			case 'P':
				dst = &port
			default:
				return download{}, false
			}
		}
		if !attached {
			i++
			if i >= len(args) {
				return download{}, false
			}
			val = args[i]
		}
		*dst = val
	}
	if len(operands) < 2 || len(operands) > 3 {
		return download{}, false
	}
	d, ok := newDownload("ftp", operands[0], port, operands[len(operands)-1], operands[1])
	if user != "" {
		d.url.User = url.UserPassword(user, password)
	}
	return d, ok
}

// downloadHook runs a BusyBox tftp or ftpget, tool, which really downloads
// the file, through the public-address guard, and keeps it as a sample. It
// reports false for command lines it does not simulate.
func (h *Holodeck) downloadHook(ctx context.Context, sess *store.Session, proc *shell.Proc, tool string, args []string) (int, bool) {
	var d download
	ok := false
	if tool == "ftpget" {
		d, ok = parseFTPGet(args)
	} else if call, busybox, parsed := parseTFTP(args); busybox {
		d, ok = call, parsed
	}
	if !ok {
		return 0, false
	}
	fsys, target := proc.Sh.FS, d.url.Redacted()
	h.markURLFetched(d.url.String()) // so that it is not harvested as well
	start := time.Now()
	resp, err := &fetch.Response{}, errConnTimedOut
	if client, ok := h.net.(Downloader); ok {
		dlCtx, cancel := context.WithTimeout(ctx, downloadTotal)
		resp, err = client.Download(dlCtx, d.url.String())
		cancel()
		if resp == nil {
			resp = &fetch.Response{}
		}
	}
	status := resp.Status
	if err != nil && len(resp.Body) == 0 {
		status = urlFetchErrorStatus(err)
	}
	klog.Infof("session[%s] %s url=%q local=%q received=%dB duration=%s status=%q err=%v",
		sessionID(sess), tool, target, d.local, len(resp.Body), time.Since(start).Round(time.Millisecond), status, err)
	fsys.RecordTransfer(vfs.Transfer{
		Tool: tool, Target: target, Received: int64(len(resp.Body)), Duration: time.Since(start), Status: status,
	})
	if err != nil {
		// The program removes what it could not finish; the sample is kept.
		fsys.CapturePartial(proc.Abs(path.Base(d.url.Path)), resp.URL, resp.Body)
		proc.Errorf("%s: %s", tool, downloadError(d.url.Hostname(), err))
		return 1, true
	}
	if d.local == "-" {
		fsys.CaptureSample(proc.Abs(path.Base(d.url.Path)), resp.URL, resp.Body)
		_, _ = proc.Stdout.Write(resp.Body) //nolint:errcheck // a full pipe is not tftp's to report
		return 0, true
	}
	local := proc.Abs(d.local)
	fsys.SetSourceURL(local, resp.URL)
	if err := fsys.WriteFile(local, resp.Body, 0o644, false); err != nil {
		fsys.CaptureSample(local, resp.URL, resp.Body)
		proc.Errorf("%s: can't open '%s': %s", tool, d.local, shell.Strerror(err))
		return 1, true
	}
	return 0, true
}

// downloadError words err, from a download off host, as BusyBox does.
func downloadError(host string, err error) string {
	var tftpErr *fetch.TFTPError
	var ftpErr *textproto.Error
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &tftpErr):
		return "server error: (" + strconv.Itoa(int(tftpErr.Code)) + ") " + tftpErr.Message
	case errors.As(err, &ftpErr):
		return "unexpected server response: " + strconv.Itoa(ftpErr.Code) + " " + ftpErr.Msg
	case errors.As(err, &dnsErr):
		return "bad address '" + host + "'"
	case urlFetchErrorStatus(err) == "connection refused":
		return "can't connect to remote host (" + host + "): " + errConnRefused.Error()
	default:
		return "timeout"
	}
}

// extractDownloadURLs returns the files literal tftp and ftpget command
// lines in text download, as URLs, so they can be fetched for personas that
// lack those programs.
func extractDownloadURLs(text string, selfHosts []string) []string {
	var urls []string
	seen := make(map[string]bool)
	walkLiteralCalls(text, func(name string, args []string) bool {
		var d download
		ok := false
		switch name {
		case "tftp":
			d, _, ok = parseTFTP(args)
		case "ftpget":
			d, ok = parseFTPGet(args)
		default:
		}
		if !ok {
			return true
		}
		if u, ok := sanitizeHarvestURL(d.url.String(), selfHosts); ok && !seen[u] {
			seen[u] = true
			urls = append(urls, u)
		}
		return len(urls) < maxURLsPerInput
	})
	return urls
}
