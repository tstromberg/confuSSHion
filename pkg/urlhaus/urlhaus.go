// Package urlhaus selects captured malware URLs that meet the URLhaus
// submission policy, https://urlhaus.abuse.ch/api/#policy.
//
// It only logs what it would submit. Nothing is sent to abuse.ch.
package urlhaus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"k8s.io/klog/v2"
)

const (
	queueSize     = 64
	maxSeen       = 8192
	verifyTimeout = 30 * time.Second
	// userAgent matches the tool most droppers use, as some payload servers
	// answer nothing else.
	userAgent = "Wget/1.21.3"
)

// sharedHosts serve mostly legitimate files, and intruders fetch real tools
// from them, so a person should review their URLs. Subdomains are included.
var sharedHosts = []string{
	"alpinelinux.org",
	"amazonaws.com",
	"archive.org",
	"archlinux.org",
	"bitbucket.org",
	"centos.org",
	"debian.org",
	"discordapp.com",
	"docker.com",
	"docker.io",
	"dropbox.com",
	"dropboxusercontent.com",
	"fedoraproject.org",
	"freebsd.org",
	"github.com",
	"githubusercontent.com",
	"gitlab.com",
	"golang.org",
	"google.com",
	"googleapis.com",
	"kernel.org",
	"microsoft.com",
	"nodejs.org",
	"npmjs.org",
	"openbsd.org",
	"pypi.org",
	"python.org",
	"pythonhosted.org",
	"sourceforge.net",
	"ubuntu.com",
	"windows.net",
}

var (
	errScheme     = errors.New("not an http or https URL")
	errSharedHost = errors.New("shared host needs manual review")
	errDuplicate  = errors.New("already reported")
	errMismatch   = errors.New("URL no longer serves the judged payload")
)

// Fetcher downloads a URL from the public internet. *fetch.Client is one.
type Fetcher interface {
	Get(ctx context.Context, rawURL, userAgent string) (*fetch.Response, error)
}

// submission is a URL that meets the policy.
type submission struct {
	url  string
	tags []string
}

type candidate struct {
	url    string
	digest [sha256.Size]byte
}

// Reporter verifies candidate URLs in the background and logs those it would
// submit.
type Reporter struct {
	fetcher Fetcher
	queue   chan candidate
	seen    map[string]bool // URLs already reported; used only by the worker
}

// NewReporter returns a reporter that verifies URLs with fetcher.
func NewReporter(fetcher Fetcher) *Reporter {
	return &Reporter{
		fetcher: fetcher,
		queue:   make(chan candidate, queueSize),
		seen:    make(map[string]bool),
	}
}

// Start verifies queued candidates in the background until ctx is canceled.
func (r *Reporter) Start(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case c := <-r.queue:
				s, err := r.verify(ctx, c)
				if err != nil {
					klog.Infof("urlhaus dry-run skip url=%q sha256=%x reason=%q", c.url, c.digest, err)
					continue
				}
				klog.Infof("urlhaus dry-run would submit url=%q threat=malware_download tags=%q sha256=%x",
					s.url, s.tags, c.digest)
			}
		}
	}()
}

// Enqueue offers a payload's source URL, SHA-256 digest and Atomdrift
// severity. Only hostile payloads with a known source are considered. It
// never blocks: a candidate is dropped if the queue is full.
func (r *Reporter) Enqueue(rawURL string, digest []byte, severity string) {
	if severity != "hostile" || rawURL == "" || len(digest) != sha256.Size {
		return
	}
	select {
	case r.queue <- candidate{url: rawURL, digest: [sha256.Size]byte(digest)}:
	default:
		klog.Warningf("urlhaus dry-run queue full; dropping url=%q sha256=%x", rawURL, digest)
	}
}

// verify checks c against the policy. It downloads the URL again, as the
// policy requires it to be serving the payload now, and because the source
// recorded for a sample can be a guess. The URL returned is the one that
// served the payload, after any redirects.
func (r *Reporter) verify(ctx context.Context, c candidate) (*submission, error) {
	src, err := normalize(c.url)
	if err != nil {
		return nil, err
	}
	if r.seen[src] {
		return nil, errDuplicate
	}
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	resp, err := r.fetcher.Get(ctx, src, userAgent)
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	if resp.Code != 200 {
		return nil, fmt.Errorf("verify: status %d", resp.Code)
	}
	if sha256.Sum256(resp.Body) != c.digest {
		return nil, errMismatch
	}
	final, err := normalize(resp.URL)
	if err != nil {
		return nil, err
	}
	if r.seen[final] {
		return nil, errDuplicate
	}
	if len(r.seen) >= maxSeen {
		clear(r.seen)
	}
	r.seen[src] = true
	r.seen[final] = true
	return &submission{url: final, tags: tags(resp.Body)}, nil
}

// normalize returns raw without credentials or fragment, or an error if it
// is a URL that should not be submitted automatically.
func normalize(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errScheme
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "", errors.New("no host")
	}
	for _, shared := range sharedHosts {
		if host == shared || strings.HasSuffix(host, "."+shared) {
			return "", errSharedHost
		}
	}
	u.Host = strings.ToLower(u.Host)
	u.User = nil
	u.Fragment = ""
	return u.String(), nil
}

// tags describes the payload's file type, and an ELF file's architecture.
func tags(data []byte) []string {
	switch {
	case bytes.HasPrefix(data, []byte("#!")):
		return []string{"script"}
	case bytes.HasPrefix(data, []byte("MZ")):
		return []string{"exe"}
	case !bytes.HasPrefix(data, []byte(elf.ELFMAG)):
		return nil
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return []string{"elf"} // often damaged on purpose
	}
	var arch string
	switch f.Machine {
	case elf.EM_386:
		arch = "x86"
	case elf.EM_X86_64:
		arch = "x86-64"
	case elf.EM_ARM:
		arch = "arm"
	case elf.EM_AARCH64:
		arch = "arm64"
	case elf.EM_MIPS:
		arch = "mips"
		if f.Data == elf.ELFDATA2LSB {
			arch = "mipsel"
		}
	case elf.EM_PPC:
		arch = "powerpc"
	case elf.EM_SH:
		arch = "superh"
	case elf.EM_SPARC:
		arch = "sparc"
	case elf.EM_68K:
		arch = "m68k"
	case elf.EM_RISCV:
		arch = "riscv"
	default:
		return []string{"elf"}
	}
	return []string{"elf", arch}
}
