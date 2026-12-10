package windows11

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/fetch"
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
}

func (s *cmdSession) downloadToVFS(ctx context.Context, rawURL, outPath, userAgent string) error {
	if s.env.offline(rawURL) {
		return errors.New("network unavailable")
	}
	resp, err := s.env.download(ctx, s.fsys, rawURL, userAgent)
	if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
		return err
	}
	if resp == nil || resp.Code >= 400 {
		code := 0
		if resp != nil {
			code = resp.Code
		}
		return fmt.Errorf("HTTP status %d", code)
	}
	vfsTarget := winToVFS(s.fsys, s.cwd, outPath)
	if err := s.fsys.WriteFile(vfsTarget, resp.Body, 0o644, false); err != nil {
		return err
	}
	s.fsys.SetSourceURL(vfsTarget, rawURL)
	return nil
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
	if err := s.downloadToVFS(ctx, rawURL, outFile, "Microsoft-CryptoAPI/"+s.env.flavor.VersionMajorMinor); err != nil {
		wprintf(stderr, "CertUtil: -URLCache command FAILED: %v\r\n", err)
		return 1
	}
	wprint(stdout, "****  Online  ****\r\nCertUtil: -URLCache command completed successfully.\r\n")
	return 0
}

func (s *cmdSession) cmdCurl(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var rawURL, outFile string
	remoteName := false
	if curlSilent(args) {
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
	if outFile != "" {
		if err := s.downloadToVFS(ctx, rawURL, outFile, curlUA); err != nil {
			wprintf(stderr, "curl: (7) Failed to connect: %v\r\n", err)
			return 7
		}
		return 0
	}
	if s.env.offline(rawURL) {
		wprint(stderr, "curl: (7) Failed to connect\r\n")
		return 7
	}
	resp, err := s.env.download(ctx, s.fsys, rawURL, curlUA)
	if err != nil && !errors.Is(err, fetch.ErrTooLarge) {
		wprintf(stderr, "curl: (7) %v\r\n", err)
		return 7
	}
	if resp != nil {
		_, _ = stdout.Write(resp.Body) //nolint:errcheck // best-effort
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
		if err := s.downloadToVFS(ctx, rawURL, outFile, bitsUA); err != nil {
			wprintf(stderr, "BITSADMIN: Unable to complete transfer: %v\r\n", err)
			return 1
		}
		wprint(stdout, "Transfer complete.\r\n")
		return 0
	}
	wprint(stdout, bitsVer)
	return 0
}

// curlSilent reports whether args make curl print no errors: -s without -S,
// alone or among short options such as -fsSL.
func curlSilent(args []string) bool {
	silent, show := false, false
	for _, a := range args {
		switch {
		case a == "--silent":
			silent = true
		case a == "--show-error":
			show = true
		case len(a) > 1 && a[0] == '-' && a[1] != '-' && !curlValueOpts[a]:
			silent = silent || strings.ContainsRune(a, 's')
			show = show || strings.ContainsRune(a, 'S')
		default:
		}
	}
	return silent && !show
}
