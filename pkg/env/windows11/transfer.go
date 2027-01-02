package windows11

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/xfer"
)

// curlValueOpts are curl's options that take a value, which is not the URL.
var curlValueOpts = map[string]bool{
	"-m": true, "--max-time": true, "--connect-timeout": true, "-A": true, "--user-agent": true,
	"-H": true, "--header": true, "-d": true, "--data": true, "--data-binary": true, "--data-raw": true,
	"-X": true, "--request": true, "-u": true, "--user": true, "-x": true, "--proxy": true,
	"-e": true, "--referer": true, "-b": true, "--cookie": true, "-c": true, "--cookie-jar": true,
	"-w": true, "--write-out": true, "-T": true, "--upload-file": true, "-F": true, "--form": true,
	"--retry": true, "-r": true, "--range": true, "-C": true, "--continue-at": true,
	"--limit-rate": true, "--resolve": true, "--cacert": true, "-E": true, "--cert": true,
	"-o": true, "--output": true,
}

func (s *cmdSession) downloadToVFS(ctx context.Context, rawURL, outPath, userAgent string) (int, error) {
	if s.env.offline(rawURL) {
		return 0, errors.New("network unavailable")
	}
	resp, err := s.download(ctx, rawURL, userAgent)
	if resp == nil && err != nil {
		return 0, err
	}
	if resp == nil || resp.Code >= 400 {
		code := 0
		if resp != nil {
			code = resp.Code
		}
		return 0, fmt.Errorf("HTTP status %d", code)
	}
	vfsTarget := winToVFS(s.fsys, s.cwd, outPath)
	if writeErr := s.fsys.WriteDownload(vfsTarget, rawURL, resp.Body, err != nil); writeErr != nil {
		return 0, writeErr
	}
	if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
		return 0, err
	}
	return len(resp.Body), nil
}

// download fetches rawURL, recording the attempt. It returns no response if
// it failed before any of the body arrived, and one along with an error if
// it was cut short after that.
func (s *cmdSession) download(ctx context.Context, rawURL, userAgent string) (*fetch.Response, error) {
	start := time.Now()
	resp, err := s.env.download(ctx, s.fsys, rawURL, userAgent)
	t := vfs.Transfer{Tool: "download", Target: rawURL, Duration: time.Since(start)}
	if err != nil && (resp == nil || len(resp.Body) == 0) {
		t.Status = "failed"
		if ctx.Err() != nil {
			t.Status = vfs.TransferAbandoned
		}
		s.fsys.RecordTransfer(t)
		return nil, err
	}
	t.Received, t.Status = int64(len(resp.Body)), resp.Status
	if err != nil && ctx.Err() != nil {
		t.Status = vfs.TransferAbandoned
	}
	s.fsys.RecordTransfer(t)
	return resp, err
}

func (s *cmdSession) cmdCertutil(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var rawURL, outFile string
	for _, a := range args {
		if strings.HasPrefix(a, "-") || strings.HasPrefix(a, "/") {
			continue
		}
		if rawURL == "" && (strings.HasPrefix(strings.ToLower(a), "http://") || strings.HasPrefix(strings.ToLower(a), "https://")) {
			rawURL = a
			continue
		}
		if rawURL != "" && outFile == "" {
			outFile = a
		}
	}
	if rawURL == "" {
		wprint(stdout, "CertUtil: -URLCache command completed successfully.\r\n")
		return 0
	}
	if outFile == "" {
		outFile = path.Base(rawURL)
	}
	if _, err := s.downloadToVFS(ctx, rawURL, outFile, "Microsoft-CryptoAPI/"+s.env.flavor.VersionMajorMinor); err != nil {
		wprintf(stderr, "CertUtil: -URLCache command FAILED: %v\r\n", err)
		return 1
	}
	wprint(stdout, "****  Online  ****\r\nCertUtil: -URLCache command completed successfully.\r\n")
	return 0
}

func (s *cmdSession) cmdCurl(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var rawURL, outFile string
	remoteName := false
	showErrors, showProgress := curlDisplay(args)
	if !showErrors {
		stderr = io.Discard
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-o", "--output":
			if i+1 < len(args) {
				outFile = args[i+1]
				i++
			}
		case "-O", "--remote-name":
			remoteName = true
		default:
			if value, ok := strings.CutPrefix(args[i], "--output="); ok {
				outFile = value
				continue
			}
			if value, ok := strings.CutPrefix(args[i], "-o"); ok {
				outFile = value
				continue
			}
			if curlValueOpts[args[i]] {
				i++ // its value is not the URL
				continue
			}
			if !strings.HasPrefix(args[i], "-") && rawURL == "" {
				rawURL = args[i]
			}
		}
	}
	if rawURL == "" {
		wprint(stderr, "curl: no URL specified!\r\n")
		return 2
	}
	if outFile == "" && remoteName {
		outFile = path.Base(rawURL)
	}
	curlUA := s.env.flavor.CurlUserAgent
	if curlUA == "" {
		curlUA = "curl/8.9.1"
	}
	start := time.Now()
	if outFile != "" && outFile != "-" {
		size, err := s.downloadToVFS(ctx, rawURL, outFile, curlUA)
		if err != nil {
			wprintf(stderr, "curl: (7) Failed to connect: %v\r\n", err)
			return 7
		}
		if showProgress {
			printCurlProgress(stderr, size, time.Since(start))
		}
		return 0
	}
	if s.env.offline(rawURL) {
		wprint(stderr, "curl: (7) Failed to connect\r\n")
		return 7
	}
	resp, err := s.download(ctx, rawURL, curlUA)
	if resp == nil && err != nil {
		wprintf(stderr, "curl: (7) %v\r\n", err)
		return 7
	}
	if resp != nil {
		capture := s.fsys.CaptureSample
		if err != nil {
			capture = s.fsys.CapturePartial
		}
		capture("/dev/stdout/"+path.Base(rawURL), rawURL, resp.Body)
		_, _ = stdout.Write(resp.Body) //nolint:errcheck // best-effort
		if _, terminal := stdout.(*shell.TerminalWriter); showProgress && !terminal {
			printCurlProgress(stderr, len(resp.Body), time.Since(start))
		}
	}
	return 0
}

func (s *cmdSession) cmdBitsadmin(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var rawURL, outFile string
	for _, a := range args {
		if strings.HasPrefix(strings.ToLower(a), "http://") || strings.HasPrefix(strings.ToLower(a), "https://") {
			rawURL = a
			continue
		}
		if rawURL != "" && !strings.HasPrefix(a, "/") && outFile == "" {
			outFile = a
		}
	}
	bitsUA := "Microsoft BITS/7.8"
	bitsVer := "BITSADMIN version 3.0\r\n"
	if s.env.flavor.UseXPApache {
		bitsUA = "Microsoft BITS/6.6"
		bitsVer = "BITSADMIN version 2.0\r\n"
	}
	if rawURL != "" && outFile != "" {
		if _, err := s.downloadToVFS(ctx, rawURL, outFile, bitsUA); err != nil {
			wprintf(stderr, "BITSADMIN: Unable to complete transfer: %v\r\n", err)
			return 1
		}
		wprint(stdout, "Transfer complete.\r\n")
		return 0
	}
	wprint(stdout, bitsVer)
	return 0
}

func printCurlProgress(w io.Writer, size int, elapsed time.Duration) {
	wprint(w, strings.ReplaceAll(xfer.CurlProgress(size, elapsed), "\n", "\r\n"))
}

// curlDisplay resolves the error and progress switches independently.
func curlDisplay(args []string) (showErrors, showProgress bool) {
	silent, show, noProgress := false, false, false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--silent":
			silent = true
		case a == "--show-error":
			show = true
		case a == "--no-progress-meter":
			noProgress = true
		case a == "--progress-meter":
			noProgress = false
		case curlValueOpts[a]:
			i++
		case len(a) > 1 && a[0] == '-' && a[1] != '-' && a[1] != 'o':
			silent = silent || strings.ContainsRune(a, 's')
			show = show || strings.ContainsRune(a, 'S')
		default:
		}
	}
	return !silent || show, !silent && !noProgress
}
