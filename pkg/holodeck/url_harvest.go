package holodeck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
	"k8s.io/klog/v2"
	"mvdan.cc/sh/v3/syntax"
)

const (
	maxURLsPerInput         = 4
	maxConcurrentURLFetches = 4
	maxFetchedURLCache      = 2048
	fetchedURLTTL           = 15 * time.Minute
	urlHarvestFetchTimeout  = time.Minute
	urlHarvestExecWait      = 3 * time.Second
	maxHTTPBodyURLScanBytes = 64 << 10
	urlHarvestUserAgent     = "Wget/1.21.3"
	maxVarsPerScript        = 32
	maxValuesPerVar         = 16
	maxTemplateVarsPerURL   = 2
)

// URLFetcher downloads attacker-supplied URLs out-of-band so payloads can be
// captured and uploaded to Atomdrift even when the simulated OS rejects or
// cannot execute the command that referenced them. *fetch.Client satisfies this.
type URLFetcher interface {
	Get(ctx context.Context, rawURL, userAgent string) (*fetch.Response, error)
}

var (
	inputURLRe        = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s'"<>|;&` + "`" + `]+`)
	encodedInputURLRe = regexp.MustCompile(`(?i)\bhttps?%3a%2f%2f[^\s'"<>|;&` + "`" + `]+`)
	// schemelessIPURLRe catches common bot commands like `wget 102.220.163.30/jaws`
	// or `curl -O 202.163.81.40:59842/Mozi.m` that omit the http:// prefix.
	schemelessIPURLRe = regexp.MustCompile(
		`(?i)\b(?:wget|curl|fetch)\b[^;|&` + "`" + `\r\n]*?\s((?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?/[^\s'"<>|;&` + "`" + `]+)`,
	)
	shellVarRefRe   = regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*)|\()`)
	unameMSubstRe   = regexp.MustCompile(`\$\(\s*uname\s+-m\s*\)|` + "`" + `\s*uname\s+-m\s*` + "`")
	defaultArchList = []string{"x86_64", "armv7l", "mips", "aarch64"}

	// ignoredURLHosts suppresses standard XML namespaces, RFC examples, and
	// showcase hosts that are never attacker payload servers.
	ignoredURLHosts = map[string]bool{
		"www.w3.org":            true,
		"w3.org":                true,
		"schemas.xmlsoap.org":   true,
		"schemas.microsoft.com": true,
		"xml.apache.org":        true,
		"ns.adobe.com":          true,
		"purl.org":              true,
		"www.ietf.org":          true,
		"ietf.org":              true,
		"example.com":           true,
		"www.example.com":       true,
		"example.org":           true,
		"www.example.org":       true,
		"example.net":           true,
		"www.example.net":       true,
		"bots.atomdrift.org":    true,
		"sha256.is":             true,
		"localhost":             true,
	}

	ignoredURLSuffixes = []string{
		".local",
		".svc", // a Kubernetes service's name within its cluster
		"kubernetes.default",
		".internal",
		".invalid",
		".localhost",
		".example",
		".test",
	}

	headerInjectionHints = []string{
		"wget", "curl", "fetch", "tftp", "powershell", "iwr ", "invoke-webrequest",
		"certutil", "bitsadmin", "() {", "${", "$(", "`", "|",
	}
)

// WaitURLFetches blocks until all in-flight background URL and TCP harvests finish.
func (h *Holodeck) WaitURLFetches() {
	if h == nil {
		return
	}
	h.urlFetchWg.Wait()
}

// markURLFetched records rawURL as already downloaded (e.g. by a simulated
// wget/curl command) so out-of-band harvesting skips redundant fetches.
func (h *Holodeck) markURLFetched(rawURL string) {
	if h == nil || rawURL == "" {
		return
	}
	canon := canonicalHarvestURL(rawURL)
	if canon == "" {
		return
	}
	now := time.Now().UTC()
	h.mu.Lock()
	if h.fetchedURLs == nil {
		h.fetchedURLs = make(map[string]time.Time)
	}
	h.pruneFetchedURLsLocked(now)
	h.fetchedURLs[canon] = now
	h.mu.Unlock()
}

func (h *Holodeck) claimURLForFetch(rawURL string) bool {
	canon := canonicalHarvestURL(rawURL)
	if canon == "" {
		return false
	}
	now := time.Now().UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fetchedURLs == nil {
		h.fetchedURLs = make(map[string]time.Time)
	}
	if prev, ok := h.fetchedURLs[canon]; ok && now.Sub(prev) < fetchedURLTTL {
		return false
	}
	h.pruneFetchedURLsLocked(now)
	h.fetchedURLs[canon] = now
	return true
}

func (h *Holodeck) pruneFetchedURLsLocked(now time.Time) {
	if len(h.fetchedURLs) < maxFetchedURLCache {
		return
	}
	cutoff := now.Add(-fetchedURLTTL)
	for k, ts := range h.fetchedURLs {
		if ts.Before(cutoff) {
			delete(h.fetchedURLs, k)
		}
	}
	if len(h.fetchedURLs) >= maxFetchedURLCache {
		clear(h.fetchedURLs)
	}
}

func (h *Holodeck) selfHostList(extra ...string) []string {
	var hosts []string
	if curEnv := h.currentEnv(); curEnv != nil {
		if ip := strings.TrimSpace(curEnv.Info().IPv4); ip != "" {
			hosts = append(hosts, ip)
		}
	}
	for _, raw := range extra {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
			hosts = append(hosts, host)
		} else {
			hosts = append(hosts, raw)
		}
	}
	return hosts
}

// harvestInputURLs extracts public HTTP/HTTPS URLs, and the files tftp and
// ftpget command lines name, from user-provided input text (such as a shell
// command or HTTP submission) and fetches each unseen one
// out-of-band so the response can be persisted and uploaded to Atomdrift.
// When waitFor > 0, it waits up to waitFor for launched fetches to finish so
// fast payload servers are included in the session's SampleRefs before sync.
func (h *Holodeck) harvestInputURLs(ctx context.Context, sess *store.Session, text, cmd string, waitFor time.Duration) {
	if h == nil || (h.store == nil && h.onSample == nil) {
		return
	}
	var extra []string
	var sid, remoteIP string
	if sess != nil {
		sid = sess.SID
		remoteIP = sess.RemoteIP
		extra = append(extra, sess.LocalAddr)
	}
	selfHosts := h.selfHostList(extra...)
	var urls []string
	if h.fetcher != nil {
		urls = extractInputURLs(text, selfHosts)
	}
	if _, ok := h.net.(Downloader); ok {
		urls = append(urls, extractDownloadURLs(text, selfHosts)...)
	}
	if len(urls) == 0 {
		return
	}
	h.dispatchURLFetches(ctx, sid, remoteIP, cmd, urls, waitFor)
}

// harvestHTTPRequestURLs extracts public HTTP/HTTPS URLs from an incoming HTTP
// request's query parameters, embedded path payload, request body, and
// injection-bearing headers and fetches them out-of-band.
func (h *Holodeck) harvestHTTPRequestURLs(ctx context.Context, req *webapp.RequestRecord) {
	if h == nil || h.fetcher == nil || req == nil || (h.store == nil && h.onSample == nil) {
		return
	}
	selfHosts := h.selfHostList(req.LocalAddr, req.Host)
	urls := extractHTTPRequestURLs(req, selfHosts)
	if len(urls) == 0 {
		return
	}
	cmd := strings.TrimSpace(req.Method + " " + req.Target)
	h.dispatchURLFetches(ctx, req.SessionSID, hostIP(req.RemoteAddr), cmd, urls, 0)
}

func (h *Holodeck) dispatchURLFetches(ctx context.Context, sid, remoteIP, cmd string, urls []string, waitFor time.Duration) {
	var localWG *waitSignal
	if waitFor > 0 {
		localWG = newWaitSignal()
	}
	baseCtx := context.WithoutCancel(ctx)
	for _, rawURL := range urls {
		if !h.claimURLForFetch(rawURL) {
			continue
		}
		select {
		case h.urlFetchSem <- struct{}{}:
		default:
			klog.V(1).Infof("url-harvest busy; skipping %q", rawURL)
			continue
		}
		h.urlFetchWg.Add(1)
		if localWG != nil {
			localWG.add()
		}
		go func(targetURL string) {
			defer func() {
				<-h.urlFetchSem
				if localWG != nil {
					localWG.done()
				}
				h.urlFetchWg.Done()
			}()
			h.fetchAndRecordURLSample(baseCtx, sid, remoteIP, cmd, targetURL)
		}(rawURL)
	}
	if localWG != nil {
		localWG.waitTimeout(waitFor)
	}
}

func (h *Holodeck) fetchAndRecordURLSample(baseCtx context.Context, sid, remoteIP, cmd, targetURL string) {
	get := func(ctx context.Context) (*fetch.Response, error) {
		return h.fetcher.Get(ctx, targetURL, urlHarvestUserAgent)
	}
	if d, ok := h.net.(Downloader); ok && !strings.HasPrefix(targetURL, "http") {
		get = func(ctx context.Context) (*fetch.Response, error) { return d.Download(ctx, targetURL) }
	}
	ctx, cancel := context.WithTimeout(baseCtx, urlHarvestFetchTimeout)
	defer cancel()

	start := time.Now()
	resp, err := get(ctx)
	// Part of a payload is still worth keeping, marked as such.
	op := "url-fetch"
	if err != nil && resp != nil && len(resp.Body) > minSampleBytes {
		klog.Infof("session[%s] url-fetch cut short from=%s url=%q bytes=%d err=%v", sid, remoteIP, targetURL, len(resp.Body), err)
		op, err = store.OpPartial, nil
	}
	if err != nil {
		klog.V(1).Infof("session[%s] url-fetch failed from=%s url=%q err=%v", sid, remoteIP, targetURL, err)
		h.recordTransferForSID(baseCtx, sid, vfs.Transfer{
			Tool:     "url-fetch",
			Target:   targetURL,
			Duration: time.Since(start),
			Status:   urlFetchErrorStatus(err),
		})
		return
	}
	h.recordTransferForSID(baseCtx, sid, vfs.Transfer{
		Tool:     "url-fetch",
		Target:   targetURL,
		Received: int64(len(resp.Body)),
		Duration: time.Since(start),
		Status:   resp.Status,
	})
	if resp == nil || resp.Code < 200 || resp.Code >= 300 || len(resp.Body) <= minSampleBytes {
		code := 0
		n := 0
		if resp != nil {
			code = resp.Code
			n = len(resp.Body)
		}
		klog.V(1).Infof("session[%s] url-fetch skipped from=%s url=%q status=%d bytes=%d", sid, remoteIP, targetURL, code, n)
		return
	}

	fetchedURL := targetURL
	if strings.TrimSpace(resp.URL) != "" {
		fetchedURL = resp.URL
	}
	filename := filenameFromURL(fetchedURL)
	data := resp.Body
	sum := sha256.Sum256(data)
	digest := sum[:]
	hexHash := hex.EncodeToString(digest)

	if h.store != nil {
		// A download that ran out of time is still to be stored, so not with ctx.
		storedDigest, _, putErr := h.store.PutBlob(baseCtx, data, time.Now().UTC())
		if putErr != nil {
			klog.Errorf("session[%s] store url-fetch blob %q: %v", sid, fetchedURL, putErr)
		} else {
			digest = storedDigest
			hexHash = hex.EncodeToString(digest)
			if sid != "" {
				ref := &store.SampleRef{
					SHA256:  digest,
					SID:     sid,
					TS:      time.Now().UTC(),
					Op:      op,
					Path:    filename,
					Command: cmd,
				}
				if refErr := h.store.RecordSampleRef(baseCtx, ref); refErr != nil {
					klog.Errorf("session[%s] record url-fetch sample ref %q: %v", sid, filename, refErr)
				}
			}
		}
	}

	klog.Infof("session[%s] url-fetch sample op=%s from=%s url=%q path=%q size=%d sha256=%s%s https://sha256.is/%s",
		sid, op, remoteIP, fetchedURL, filename, len(data), hexHash, h.formatCachedVerdict(ctx, digest), hexHash)

	if h.onSample != nil {
		uploadPath, uploadDigest, uploadData := filename, digest, data
		if decoded, ok := webapp.DecodeBase64Blob(filename, data); ok {
			dsum := sha256.Sum256(decoded.Data)
			uploadPath, uploadDigest, uploadData = decoded.Name, dsum[:], decoded.Data
		}
		h.onSample(uploadPath, fetchedURL, uploadDigest, uploadData)
	}
}

func urlFetchErrorStatus(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, fetch.ErrForbidden):
		return "address not allowed"
	case errors.Is(err, context.DeadlineExceeded):
		return "connection timed out"
	default:
		msg := strings.ToLower(err.Error())
		switch {
		case strings.Contains(msg, "connection refused"):
			return "connection refused"
		case strings.Contains(msg, "no such host"):
			return "could not resolve host"
		case strings.Contains(msg, "timed out") || strings.Contains(msg, "timeout"):
			return "connection timed out"
		default:
			return "fetch failed"
		}
	}
}

func extractInputURLs(text string, selfHosts []string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	addCandidate := func(raw string) {
		if len(out) >= maxURLsPerInput {
			return
		}
		cleaned, ok := sanitizeHarvestURL(raw, selfHosts)
		if !ok {
			return
		}
		canon := canonicalHarvestURL(cleaned)
		if _, dup := seen[canon]; dup {
			return
		}
		seen[canon] = struct{}{}
		out = append(out, cleaned)
	}

	scanSource := func(src string) {
		if len(out) >= maxURLsPerInput || strings.TrimSpace(src) == "" {
			return
		}
		normalized := unameMSubstRe.ReplaceAllLiteralString(src, "${__UNAME_M__}")
		var vars map[string][]string
		varsParsed := false
		getVars := func() map[string][]string {
			if !varsParsed {
				varsParsed = true
				vars = extractShellVarValues(normalized)
			}
			return vars
		}
		addRaw := func(raw string) {
			if len(out) >= maxURLsPerInput {
				return
			}
			if shellVarRefRe.MatchString(raw) {
				for _, expanded := range expandURLTemplate(raw, getVars(), maxURLsPerInput-len(out)) {
					addCandidate(expanded)
				}
				return
			}
			addCandidate(raw)
		}

		for _, match := range inputURLRe.FindAllString(normalized, maxURLsPerInput*4) {
			addRaw(match)
		}
		if len(out) < maxURLsPerInput && strings.Contains(strings.ToLower(normalized), "%3a%2f%2f") {
			for _, match := range encodedInputURLRe.FindAllString(normalized, maxURLsPerInput*3) {
				if decoded, err := url.QueryUnescape(match); err == nil {
					for _, inner := range inputURLRe.FindAllString(decoded, maxURLsPerInput) {
						addRaw(inner)
					}
				}
			}
		}
		if len(out) < maxURLsPerInput {
			for _, sub := range schemelessIPURLRe.FindAllStringSubmatch(normalized, maxURLsPerInput*2) {
				if len(sub) > 1 {
					addRaw("http://" + sub[1])
				}
			}
		}
	}

	scanSource(text)
	if len(out) < maxURLsPerInput {
		for _, art := range webapp.ExtractInlineShellScripts(text, false) {
			if len(out) >= maxURLsPerInput {
				break
			}
			scanSource(string(art.Data))
		}
	}
	return out
}

// extractShellVarValues statically collects literal values assigned to shell
// variables (including inside case arms and for-in lists) without executing
// the script, so parameterized dropper URLs like http://host/spider.$X can be
// expanded into concrete payload URLs.
func extractShellVarValues(src string) map[string][]string {
	if len(src) > maxHTTPBodyURLScanBytes {
		src = src[:maxHTTPBodyURLScanBytes]
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
	if err != nil {
		return map[string][]string{"__UNAME_M__": defaultArchList}
	}
	vals := map[string][]string{"__UNAME_M__": defaultArchList}
	deps := make(map[string][]string)

	addVal := func(name, val string) {
		val = strings.TrimSpace(val)
		if name == "" || val == "" || len(val) > 128 || strings.ContainsAny(val, " \t\r\n'\"`$()") {
			return
		}
		if _, exists := vals[name]; !exists && len(vals) >= maxVarsPerScript {
			return
		}
		cur := vals[name]
		if len(cur) >= maxValuesPerVar {
			return
		}
		for _, existing := range cur {
			if existing == val {
				return
			}
		}
		vals[name] = append(cur, val)
	}

	syntax.Walk(f, func(n syntax.Node) bool {
		switch node := n.(type) {
		case *syntax.Assign:
			if node.Name == nil || node.Value == nil {
				return true
			}
			if lit, ok := staticWordLiteral(node.Value); ok {
				addVal(node.Name.Value, lit)
			}
		case *syntax.WordIter:
			if node.Name == nil {
				return true
			}
			target := node.Name.Value
			for _, item := range node.Items {
				if lit, ok := staticWordLiteral(item); ok {
					addVal(target, lit)
					continue
				}
				if ref, ok := singleParamRef(item); ok && ref != target {
					deps[target] = append(deps[target], ref)
				}
			}
		default:
		}
		return true
	})

	// Resolve `for X in $A $B` dependencies (bounded to two passes).
	for range 2 {
		for target, refs := range deps {
			for _, ref := range refs {
				for _, v := range vals[ref] {
					addVal(target, v)
				}
			}
		}
	}
	return vals
}

func staticWordLiteral(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) == 0 {
		return "", false
	}
	var b strings.Builder
	for _, p := range w.Parts {
		switch part := p.(type) {
		case *syntax.Lit:
			b.WriteString(part.Value)
		case *syntax.SglQuoted:
			b.WriteString(part.Value)
		case *syntax.DblQuoted:
			for _, inner := range part.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), b.Len() > 0
}

func singleParamRef(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) != 1 {
		return "", false
	}
	pe, ok := w.Parts[0].(*syntax.ParamExp)
	if !ok || pe.Param == nil || pe.Param.Value == "" {
		return "", false
	}
	return pe.Param.Value, true
}

func expandURLTemplate(raw string, vars map[string][]string, limit int) []string {
	if limit <= 0 || len(vars) == 0 {
		return nil
	}
	matches := shellVarRefRe.FindAllStringSubmatchIndex(raw, maxTemplateVarsPerURL+1)
	if len(matches) == 0 || len(matches) > maxTemplateVarsPerURL {
		return nil
	}
	type slot struct {
		start, end int
		values     []string
	}
	slots := make([]slot, 0, len(matches))
	for _, m := range matches {
		var name string
		switch {
		case m[2] >= 0 && m[3] >= 0:
			name = raw[m[2]:m[3]]
		case m[4] >= 0 && m[5] >= 0:
			name = raw[m[4]:m[5]]
		default:
			return nil
		}
		v := vars[name]
		if len(v) == 0 {
			return nil
		}
		slots = append(slots, slot{start: m[0], end: m[1], values: v})
	}

	var out []string
	var build func(idx int, prefix string, cursor int)
	build = func(idx int, prefix string, cursor int) {
		if len(out) >= limit {
			return
		}
		if idx == len(slots) {
			out = append(out, prefix+raw[cursor:])
			return
		}
		s := slots[idx]
		seg := prefix + raw[cursor:s.start]
		for _, v := range s.values {
			if len(out) >= limit {
				return
			}
			build(idx+1, seg+v, s.end)
		}
	}
	build(0, "", 0)
	return out
}

func extractHTTPRequestURLs(req *webapp.RequestRecord, selfHosts []string) []string {
	seen := make(map[string]struct{})
	var out []string
	addFromText := func(text string) {
		if len(out) >= maxURLsPerInput || strings.TrimSpace(text) == "" {
			return
		}
		for _, u := range extractInputURLs(text, selfHosts) {
			if len(out) >= maxURLsPerInput {
				return
			}
			canon := canonicalHarvestURL(u)
			if _, dup := seen[canon]; dup {
				continue
			}
			seen[canon] = struct{}{}
			out = append(out, u)
		}
	}

	// 1. Query parameter values (decoded) and embedded URLs after the first path segment.
	target := req.Target
	if rawPath, rawQuery, hasQuery := strings.Cut(target, "?"); hasQuery {
		if vals, err := url.ParseQuery(rawQuery); err == nil {
			for _, list := range vals {
				for _, v := range list {
					addFromText(v)
				}
			}
		}
		addFromText(rawQuery)
		target = rawPath
	}
	// Skip forward-proxy requests whose entire target starts with http(s)://,
	// while still catching path-embedded command injections like /cgi-bin/;wget%20http://...
	lowerTarget := strings.ToLower(strings.TrimSpace(target))
	if !strings.HasPrefix(lowerTarget, "http://") && !strings.HasPrefix(lowerTarget, "https://") {
		if unesc, err := url.PathUnescape(target); err == nil {
			addFromText(unesc)
		} else {
			addFromText(target)
		}
	}

	// 2. Request body (capped to 64 KiB).
	if len(req.Body) > 0 {
		body := req.Body
		if len(body) > maxHTTPBodyURLScanBytes {
			body = body[:maxHTTPBodyURLScanBytes]
		}
		bodyStr := string(body)
		addFromText(bodyStr)
		if strings.Contains(bodyStr, "=") && strings.Contains(strings.ToLower(bodyStr), "%3a%2f%2f") {
			if unesc, err := url.QueryUnescape(bodyStr); err == nil {
				addFromText(unesc)
			}
		}
	}

	// 3. Headers only when they look like exploit/command injections (avoids
	// fetching normal crawler contact URLs in User-Agent or Referer).
	for name, vals := range req.Headers {
		if strings.EqualFold(name, "Host") {
			continue
		}
		for _, v := range vals {
			if hasInjectionHint(v) {
				addFromText(v)
			}
		}
	}
	return out
}

func hasInjectionHint(s string) bool {
	low := strings.ToLower(s)
	for _, hint := range headerInjectionHints {
		if strings.Contains(low, hint) {
			return true
		}
	}
	return false
}

func sanitizeHarvestURL(raw string, selfHosts []string) (string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimRight(s, ".,;:!?)']}\"\\")
	if s == "" || shellVarRefRe.MatchString(s) {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "tftp", "ftp":
	default:
		return "", false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || ignoredURLHosts[host] {
		return "", false
	}
	for _, suf := range ignoredURLSuffixes {
		if strings.HasSuffix(host, suf) {
			return "", false
		}
	}
	for _, self := range selfHosts {
		if strings.EqualFold(host, strings.TrimSpace(self)) {
			return "", false
		}
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if !fetch.Public(addr) {
			return "", false
		}
	} else if !strings.Contains(host, ".") {
		return "", false
	}
	u.Scheme = scheme
	u.Fragment = ""
	return u.String(), true
}

func canonicalHarvestURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.User = nil
	u.Fragment = ""
	return u.String()
}

func filenameFromURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "url-payload"
	}
	base := path.Base(strings.TrimRight(u.Path, "/"))
	if base == "" || base == "." || base == "/" {
		return "url-payload"
	}
	var sb strings.Builder
	for i := range len(base) {
		ch := base[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '_' {
			sb.WriteByte(ch)
		}
	}
	clean := strings.TrimLeft(sb.String(), ".")
	if clean == "" {
		return "url-payload"
	}
	if len(clean) > 64 {
		clean = clean[:64]
	}
	return clean
}

type waitSignal struct {
	ch      chan struct{}
	pending int
}

func newWaitSignal() *waitSignal {
	return &waitSignal{ch: make(chan struct{}, maxURLsPerInput)}
}

func (w *waitSignal) add() {
	w.pending++
}

func (w *waitSignal) done() {
	w.ch <- struct{}{}
}

func (w *waitSignal) waitTimeout(d time.Duration) {
	if w.pending == 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	for range w.pending {
		select {
		case <-w.ch:
		case <-timer.C:
			return
		}
	}
}
