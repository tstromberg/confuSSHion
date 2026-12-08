// Package atomdrift uploads captured honeypot files to the Atomdrift Beamline
// API for analysis and verdict retrieval.
package atomdrift

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"k8s.io/klog/v2"
)

const (
	// DefaultURL is the production Atomdrift Beamline API base URL.
	DefaultURL = "https://api.atomdrift.org"

	// OriginHeader identifies confuSSHion to Beamline.
	OriginHeader = "confusshion"

	maxAttempts                = 4
	maxNDJSONLine              = 2 << 20
	maxRetryWait               = 30 * time.Second
	maxSeenHashes              = 8192
	maxFilename                = 255
	maxSourceURL               = 2048
	maxDirectUploadWithURLSize = 16 << 20
)

// Finding describes one trait or intel match returned by Beamline.
type Finding struct {
	ID    string `json:"id"`
	File  string `json:"file,omitempty"`
	Desc  string `json:"desc,omitempty"`
	Crit  int    `json:"crit"`
	Feeds int    `json:"feeds,omitempty"`
}

// CritLabel returns the human-readable Beamline criticality level for Crit.
func (f Finding) CritLabel() string {
	switch f.Crit {
	case 5:
		return "hostile"
	case 4:
		return "suspicious"
	case 3:
		return "notable"
	default:
		return strconv.Itoa(f.Crit)
	}
}

// Verdict holds the parsed top-level fields and raw JSON of a Beamline answer.
type Verdict struct {
	Status         string    `json:"status"`
	PURL           string    `json:"purl,omitempty"`
	SHA256         string    `json:"sha256,omitempty"`
	Severity       string    `json:"severity,omitempty"`
	Cause          string    `json:"cause,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	Desc           string    `json:"description,omitempty"`
	Label          string    `json:"label,omitempty"`
	RawJSON        string    `json:"-"`
	Filename       string    `json:"-"`
	Path           string    `json:"-"`
	URL            string    `json:"-"`
	Findings       []Finding `json:"findings,omitempty"`
	FiresAt        int       `json:"fires_at,omitempty"`
	Size           int       `json:"-"`
	Uploaded       bool      `json:"-"`
	NewToAtomdrift bool      `json:"-"`
}

// ParseVerdict decodes a stored Beamline verdict JSON string, returning nil if
// rawJSON is empty or cannot be parsed.
func ParseVerdict(rawJSON string) *Verdict {
	rawJSON = strings.TrimSpace(rawJSON)
	if rawJSON == "" {
		return nil
	}
	var v Verdict
	if err := json.Unmarshal([]byte(rawJSON), &v); err != nil {
		return nil
	}
	v.RawJSON = rawJSON
	return &v
}

// Outcome returns the primary verdict outcome (e.g. "hostile", "suspicious",
// "dual-use", "benign", "unavailable", "unanalyzed").
func (v *Verdict) Outcome() string {
	if v == nil {
		return ""
	}
	if v.Severity != "" && v.Severity != "unknown" {
		return v.Severity
	}
	if v.Label != "" {
		return v.Label
	}
	if v.Status != "" {
		return v.Status
	}
	return "unknown"
}

// ReasonText returns the analysis reason, falling back to cause (for
// unavailable responses) or formatted trait findings when available.
func (v *Verdict) ReasonText() string {
	if v == nil {
		return ""
	}
	if v.Reason != "" {
		return v.Reason
	}
	if v.Cause != "" {
		return v.Cause
	}
	return v.FormatFindings()
}

// Description returns the human-readable Beamline description for UI display:
// Desc or Reason when present, otherwise unique finding descriptions (falling
// back to finding IDs), or Cause when unavailable.
func (v *Verdict) Description() string {
	if v == nil {
		return ""
	}
	if d := strings.TrimSpace(v.Desc); d != "" {
		return d
	}
	if r := strings.TrimSpace(v.Reason); r != "" {
		return r
	}
	if len(v.Findings) > 0 {
		seen := make(map[string]bool, len(v.Findings))
		parts := make([]string, 0, len(v.Findings))
		for _, f := range v.Findings {
			d := strings.TrimSpace(f.Desc)
			if d == "" {
				d = strings.TrimSpace(f.ID)
			}
			if d != "" && !seen[d] {
				seen[d] = true
				parts = append(parts, d)
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, "; ")
		}
	}
	return strings.TrimSpace(v.Cause)
}

// IsNotable reports whether the verdict indicates anything suspicious, hostile,
// dual-use, labeled bad, or carries trait findings.
func (v *Verdict) IsNotable() bool {
	if v == nil {
		return false
	}
	return v.Severity == "hostile" || v.Severity == "suspicious" || v.Severity == "dual-use" ||
		v.Label == "bad" || len(v.Findings) > 0
}

// FormatFindings returns a concise summary of detected traits and criticalities.
func (v *Verdict) FormatFindings() string {
	if v == nil || len(v.Findings) == 0 {
		return ""
	}
	parts := make([]string, 0, len(v.Findings))
	for _, f := range v.Findings {
		entry := fmt.Sprintf("%s(crit=%d/%s)", f.ID, f.Crit, f.CritLabel())
		if f.Desc != "" {
			entry += ":" + f.Desc
		}
		parts = append(parts, entry)
	}
	return strings.Join(parts, "; ")
}

// Client talks to a Beamline API server.
type Client struct {
	HTTP        *http.Client
	BaseURL     string
	Token       string
	BaseBackoff time.Duration
}

// NewClient creates a Beamline client targeting baseURL (defaults to
// DefaultURL) with an optional bearer token.
func NewClient(baseURL, token string) *Client {
	if baseURL == "" {
		baseURL = DefaultURL
	}
	return &Client{
		HTTP:        &http.Client{Timeout: 5 * time.Minute},
		BaseURL:     strings.TrimRight(baseURL, "/"),
		Token:       token,
		BaseBackoff: 2 * time.Second,
	}
}

// Analyze looks up data by SHA-256 and, if unanalyzed, uploads it to
// /v1/analyze. Transient conditions (cut-short NDJSON stream, 429 with
// Retry-After, or unavailable with cause saturated/mixed) are retried with
// backoff.
func (c *Client) Analyze(ctx context.Context, data []byte) (*Verdict, error) {
	return c.AnalyzeFile(ctx, "", data)
}

// AnalyzeFile is like Analyze, attaching filename via the Beamline X-Filename
// header when uploading an unanalyzed sample.
func (c *Client) AnalyzeFile(ctx context.Context, filename string, data []byte) (*Verdict, error) {
	return c.AnalyzeSample(ctx, filename, "", data)
}

// AnalyzeSample is like AnalyzeFile, also attaching an observed provenance
// sourceURL via Beamline's `?url=` query parameter when it is an allowed URL
// scheme (http, https, ftp, scp, sftp) and fits in the buffered upload tier.
// If the server rejects the provenance URL with a 4xx error, the upload is
// retried without `?url=` so the sample is never dropped.
func (c *Client) AnalyzeSample(ctx context.Context, filename, sourceURL string, data []byte) (*Verdict, error) {
	sum := sha256.Sum256(data)
	hexHash := hex.EncodeToString(sum[:])
	cleanName := sanitizeFilename(filename)
	cleanURL := sanitizeSourceURL(sourceURL)

	// Always look up the hash first so we know definitively whether Atomdrift
	// already has this payload. When an observed provenance URL is present on an
	// already-known hash (and fits in the buffered upload tier), still POST with
	// ?url= so Hopper backfills fetch.url without marking it NewToAtomdrift.
	lookup, err := c.lookupWithRetry(ctx, "sha256="+hexHash)
	if err != nil {
		return nil, err
	}
	query := ""
	if cleanURL != "" && len(data) <= maxDirectUploadWithURLSize {
		query = "url=" + url.QueryEscape(cleanURL)
	}
	if lookup.Status != "unanalyzed" {
		if query != "" {
			klog.Infof("atomdrift backfilling url for known sample sha256=%s filename=%q url=%q size=%d -> %s/v1/analyze",
				hexHash, cleanName, cleanURL, len(data), c.BaseURL)
			if updated, upErr := c.analyzeWithRetry(ctx, query, cleanName, data); upErr == nil && updated != nil {
				updated.Uploaded = true
				updated.Filename = cleanName
				updated.URL = cleanURL
				return updated, nil
			}
		}
		lookup.Filename = cleanName
		lookup.URL = cleanURL
		return lookup, nil
	}
	klog.Infof("atomdrift uploading new sample sha256=%s filename=%q url=%q size=%d -> %s/v1/analyze",
		hexHash, cleanName, cleanURL, len(data), c.BaseURL)
	uploaded, err := c.analyzeWithRetry(ctx, query, cleanName, data)
	if err != nil && query != "" && isClientRejectedErr(err) {
		// Never lose a sample because Beamline rejected an observed provenance URL.
		klog.Warningf("atomdrift rejected url=%q for sha256=%s (%v); retrying upload without url", cleanURL, hexHash, err)
		cleanURL = ""
		uploaded, err = c.analyzeWithRetry(ctx, "", cleanName, data)
	}
	if err != nil {
		return nil, err
	}
	uploaded.Uploaded = true
	uploaded.NewToAtomdrift = uploaded.Status == "analyzed"
	uploaded.Filename = cleanName
	uploaded.URL = cleanURL
	return uploaded, nil
}

// AnalyzePURL looks up the release purl names and, if unanalyzed, has
// Beamline fetch and analyze it, so a public artifact such as a container
// image is judged without its bytes passing through here.
func (c *Client) AnalyzePURL(ctx context.Context, purl string) (*Verdict, error) {
	query := "purl=" + url.QueryEscape(purl)
	lookup, err := c.lookupWithRetry(ctx, query)
	if err != nil || lookup.Status != "unanalyzed" {
		return lookup, err
	}
	klog.Infof("atomdrift analyzing new release purl=%q -> %s/v1/analyze", purl, c.BaseURL)
	v, err := c.analyzeWithRetry(ctx, query, "", nil)
	if err != nil {
		return nil, err
	}
	v.NewToAtomdrift = v.Status == "analyzed"
	return v, nil
}

// lookupWithRetry asks /v1/lookup about the artifact query names, such as
// "sha256=…" or "purl=…".
func (c *Client) lookupWithRetry(ctx context.Context, query string) (*Verdict, error) {
	var lastErr error
	for attempt := range maxAttempts {
		res, err := c.lookupOnce(ctx, query)
		if err == nil && !res.retryable {
			return res.verdict, nil
		}
		lastErr = err
		if !res.retryable || attempt == maxAttempts-1 {
			if res.verdict != nil {
				return res.verdict, nil
			}
			return nil, lastErr
		}
		if err := c.sleepBackoff(ctx, attempt, res.retryAfter); err != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

// analyzeWithRetry posts to /v1/analyze with query, and data as the body
// unless it is nil.
func (c *Client) analyzeWithRetry(ctx context.Context, query, filename string, data []byte) (*Verdict, error) {
	var lastErr error
	for attempt := range maxAttempts {
		res, err := c.analyzeOnce(ctx, query, filename, data)
		if err == nil && !res.retryable {
			return res.verdict, nil
		}
		lastErr = err
		if !res.retryable || attempt == maxAttempts-1 {
			if res.verdict != nil {
				return res.verdict, nil
			}
			return nil, lastErr
		}
		if err := c.sleepBackoff(ctx, attempt, res.retryAfter); err != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

type attemptResult struct {
	verdict    *Verdict
	retryAfter time.Duration
	retryable  bool
}

func (c *Client) lookupOnce(ctx context.Context, query string) (attemptResult, error) {
	reqURL := c.BaseURL + "/v1/lookup?" + query + "&follow=all"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, http.NoBody)
	if err != nil {
		return attemptResult{}, err
	}
	c.setHeaders(req)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return attemptResult{retryable: true}, fmt.Errorf("beamline lookup: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only response body

	return handleStatusAndJSON(resp)
}

func (c *Client) analyzeOnce(ctx context.Context, query, filename string, data []byte) (attemptResult, error) {
	reqURL := c.BaseURL + "/v1/analyze?follow=all"
	if query != "" {
		reqURL += "&" + query
	}
	body := io.Reader(http.NoBody)
	if data != nil {
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, body)
	if err != nil {
		return attemptResult{}, err
	}
	if data != nil {
		req.ContentLength = int64(len(data))
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	if filename != "" {
		req.Header.Set("X-Filename", filename)
	}
	c.setHeaders(req)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return attemptResult{retryable: true}, fmt.Errorf("beamline analyze: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only response body

	if resp.StatusCode == http.StatusTooManyRequests {
		return attemptResult{
			retryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
			retryable:  true,
		}, errors.New("beamline quota exceeded (429)")
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512)) //nolint:errcheck // diagnostic body
		return attemptResult{retryable: resp.StatusCode >= 500},
			&httpStatusError{
				statusCode: resp.StatusCode,
				msg:        fmt.Sprintf("beamline analyze %s: %s", resp.Status, strings.TrimSpace(string(body))),
			}
	}

	verdict, err := readNDJSONVerdict(resp.Body)
	if err != nil {
		return attemptResult{retryable: true}, err
	}
	if verdict == nil {
		// Stream ended before any line carried "status": cut short, retry.
		return attemptResult{retryable: true}, errors.New("beamline stream ended without status")
	}
	if verdict.Status == "unavailable" {
		return attemptResult{
			verdict:   verdict,
			retryable: shouldRetryUnavailable(verdict.Cause),
		}, fmt.Errorf("beamline unavailable: %s", verdict.Cause)
	}
	return attemptResult{verdict: verdict}, nil
}

func handleStatusAndJSON(resp *http.Response) (attemptResult, error) {
	if resp.StatusCode == http.StatusTooManyRequests {
		return attemptResult{
			retryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
			retryable:  true,
		}, errors.New("beamline quota exceeded (429)")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxNDJSONLine))
	if err != nil {
		return attemptResult{retryable: true}, fmt.Errorf("read beamline lookup: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return attemptResult{retryable: resp.StatusCode >= 500},
			fmt.Errorf("beamline lookup %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	var verdict Verdict
	if err := json.Unmarshal(raw, &verdict); err != nil {
		return attemptResult{}, fmt.Errorf("decode beamline lookup: %w", err)
	}
	verdict.RawJSON = strings.TrimSpace(string(raw))
	if verdict.Status == "unavailable" {
		return attemptResult{
			verdict:   &verdict,
			retryable: shouldRetryUnavailable(verdict.Cause),
		}, fmt.Errorf("beamline unavailable: %s", verdict.Cause)
	}
	return attemptResult{verdict: &verdict}, nil
}

func readNDJSONVerdict(r io.Reader) (*Verdict, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), maxNDJSONLine)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var v Verdict
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			continue
		}
		if v.Status != "" {
			v.RawJSON = line
			return &v, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read beamline stream: %w", err)
	}
	return nil, nil //nolint:nilnil // nil verdict signals truncated stream without status
}

type httpStatusError struct {
	msg        string
	statusCode int
}

func (e *httpStatusError) Error() string { return e.msg }

func isClientRejectedErr(err error) bool {
	var he *httpStatusError
	return errors.As(err, &he) && he.statusCode >= 400 && he.statusCode < 500
}

func shouldRetryUnavailable(cause string) bool {
	return cause == "saturated" || cause == "mixed"
}

func parseRetryAfter(hdr string) time.Duration {
	if hdr == "" {
		return 0
	}
	if secs, err := strconv.Atoi(strings.TrimSpace(hdr)); err == nil && secs > 0 {
		return min(time.Duration(secs)*time.Second, maxRetryWait)
	}
	return 0
}

func (c *Client) setHeaders(req *http.Request) {
	req.Header.Set("Atomdrift-Origin", OriginHeader)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) sleepBackoff(ctx context.Context, attempt int, retryAfter time.Duration) error {
	wait := retryAfter
	if wait <= 0 {
		base := c.BaseBackoff
		if base <= 0 {
			base = 2 * time.Second
		}
		wait = min(base<<uint(attempt), maxRetryWait)
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// sanitizeFilename converts a VFS path into a clean basename accepted by
// Beamline's X-Filename header (<= 255 bytes, no ASCII control characters).
func sanitizeFilename(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	base := path.Base(strings.ReplaceAll(raw, "\\", "/"))
	if base == "." || base == "/" || base == ".." {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(base), maxFilename))
	for i := range len(base) {
		ch := base[i]
		if ch < 0x20 || ch == 0x7f {
			continue
		}
		b.WriteByte(ch)
		if b.Len() >= maxFilename {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// sanitizeSourceURL validates and normalizes an observed provenance URL for
// Beamline's `?url=` upload parameter, matching Atomdrift's upload URL schemes
// (http, https, ftp, scp, sftp, tcp) and stripping any embedded credentials.
func sanitizeSourceURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxSourceURL {
		return ""
	}
	for i := range len(raw) {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return ""
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "ftp", "scp", "sftp", "tcp":
	default:
		return ""
	}
	u.User = nil
	out := u.String()
	if len(out) > maxSourceURL {
		return ""
	}
	return out
}

type uploadJob struct {
	purl      string // a release for Beamline to fetch, in place of data
	path      string
	filename  string
	sourceURL string
	sha256    []byte
	data      []byte
}

// Uploader manages a bounded background queue and worker pool for uploading
// captured samples to Atomdrift without blocking SSH sessions.
type Uploader struct {
	client    *Client
	onVerdict func(digest []byte, verdict *Verdict)
	OnError   func(digest []byte, path string, size int, err error)
	queue     chan uploadJob
	seen      map[string]bool
	wg        sync.WaitGroup
	mu        sync.Mutex
	workers   int
}

// NewUploader returns an async uploader with queueSize capacity and workerCount
// concurrent workers.
func NewUploader(client *Client, queueSize, workerCount int, onVerdict func(digest []byte, verdict *Verdict)) *Uploader {
	if queueSize <= 0 {
		queueSize = 256
	}
	if workerCount <= 0 {
		workerCount = 2
	}
	return &Uploader{
		client:    client,
		onVerdict: onVerdict,
		queue:     make(chan uploadJob, queueSize),
		seen:      make(map[string]bool),
		workers:   workerCount,
	}
}

// Start launches the background worker goroutines until ctx is cancelled or
// Close is called.
func (u *Uploader) Start(ctx context.Context) {
	for range u.workers {
		u.wg.Add(1)
		go u.worker(ctx)
	}
}

// Enqueue schedules a sample for upload if its digest has not already been
// queued and the queue has room.
func (u *Uploader) Enqueue(digest, data []byte) bool {
	return u.EnqueueFile("", digest, data)
}

// EnqueueFile schedules a named sample for upload if its digest has not
// already been queued and the queue has room.
func (u *Uploader) EnqueueFile(filename string, digest, data []byte) bool {
	return u.EnqueueSample(filename, "", digest, data)
}

// EnqueueSample schedules a named sample with an optional observed provenance
// URL for upload if the (digest, sourceURL) pair has not already been queued.
func (u *Uploader) EnqueueSample(filename, sourceURL string, digest, data []byte) bool {
	if u == nil || u.client == nil || len(data) == 0 {
		return false
	}
	cleanURL := sanitizeSourceURL(sourceURL)
	return u.enqueue(hex.EncodeToString(digest)+"|"+cleanURL, uploadJob{
		path:      filename,
		filename:  sanitizeFilename(filename),
		sourceURL: cleanURL,
		sha256:    append([]byte(nil), digest...),
		data:      append([]byte(nil), data...),
	})
}

// EnqueuePURL schedules the release purl names, such as a container image,
// for Beamline to look up and, if new, fetch and analyze, unless it was
// already queued or the queue is full.
func (u *Uploader) EnqueuePURL(purl string) bool {
	if u == nil || u.client == nil || purl == "" {
		return false
	}
	return u.enqueue("purl|"+purl, uploadJob{purl: purl})
}

// enqueue queues job unless key was already queued or the queue is full.
func (u *Uploader) enqueue(key string, job uploadJob) bool {
	u.mu.Lock()
	if u.seen[key] {
		u.mu.Unlock()
		return false
	}
	if len(u.seen) >= maxSeenHashes {
		clear(u.seen)
	}
	u.seen[key] = true
	u.mu.Unlock()
	select {
	case u.queue <- job:
		return true
	default:
		u.mu.Lock()
		delete(u.seen, key)
		u.mu.Unlock()
		klog.Warningf("atomdrift upload queue full; dropping %s", key)
		return false
	}
}

// Close stops accepting new uploads and waits for workers to drain.
func (u *Uploader) Close() {
	close(u.queue)
	u.wg.Wait()
}

func (u *Uploader) worker(ctx context.Context) {
	defer u.wg.Done()
	for job := range u.queue {
		if ctx.Err() != nil {
			return
		}
		if job.purl != "" {
			u.analyzePURL(ctx, job.purl)
			continue
		}
		hexHash := hex.EncodeToString(job.sha256)
		verdict, err := u.client.AnalyzeSample(ctx, job.filename, job.sourceURL, job.data)
		if err != nil {
			klog.Errorf("atomdrift upload sha256=%s url=%q outcome=error reason=%q https://sha256.is/%s",
				hexHash, job.sourceURL, err.Error(), hexHash)
			if u.OnError != nil {
				u.OnError(job.sha256, job.path, len(job.data), err)
			}
			continue
		}
		verdict.Path = job.path
		verdict.Size = len(job.data)
		action := "lookup_hit"
		if verdict.Uploaded {
			action = "uploaded"
		}
		logVerdict(action, hexHash, verdict)
		if u.onVerdict != nil {
			u.onVerdict(job.sha256, verdict)
		}
	}
}

// analyzePURL has Beamline judge the release purl names. Its verdict goes to
// onVerdict under the digest of the bytes Beamline analyzed, if it names one.
func (u *Uploader) analyzePURL(ctx context.Context, purl string) {
	verdict, err := u.client.AnalyzePURL(ctx, purl)
	if err != nil {
		klog.Errorf("atomdrift lookup purl=%q outcome=error reason=%q", purl, err.Error())
		return
	}
	verdict.PURL = cmp.Or(verdict.PURL, purl)
	action := "lookup_hit"
	if verdict.NewToAtomdrift {
		action = "analyzed"
	}
	logVerdict(action, verdict.SHA256, verdict)
	digest, err := hex.DecodeString(verdict.SHA256)
	if err == nil && len(digest) == sha256.Size && u.onVerdict != nil {
		u.onVerdict(digest, verdict)
	}
}

func logVerdict(action, hexHash string, v *Verdict) {
	var extra strings.Builder
	if v.PURL != "" {
		fmt.Fprintf(&extra, " purl=%q", v.PURL)
	}
	if v.URL != "" {
		fmt.Fprintf(&extra, " url=%q", v.URL)
	}
	if v.Label != "" {
		fmt.Fprintf(&extra, " label=%s", v.Label)
	}
	if reason := v.ReasonText(); reason != "" {
		fmt.Fprintf(&extra, " reason=%q", reason)
	}
	if findings := v.FormatFindings(); findings != "" && findings != v.ReasonText() {
		fmt.Fprintf(&extra, " findings=[%s]", findings)
	}
	if v.IsNotable() {
		klog.Warningf("atomdrift ALERT %s sha256=%s outcome=%s status=%s fires_at=%d%s https://sha256.is/%s",
			action, hexHash, v.Outcome(), v.Status, v.FiresAt, extra.String(), hexHash)
		return
	}
	klog.Infof("atomdrift %s sha256=%s outcome=%s status=%s fires_at=%d%s https://sha256.is/%s",
		action, hexHash, v.Outcome(), v.Status, v.FiresAt, extra.String(), hexHash)
}
