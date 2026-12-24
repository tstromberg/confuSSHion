package web

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"github.com/codeGROOVE-dev/fido"
	"k8s.io/klog/v2"
)

const (
	pageCacheMaxEntries = 512
	maxCachedBodyBytes  = 512 << 10 // cap per-entry body size to bound RSS on giant transcripts
	pageRenderTimeout   = 30 * time.Second
	pageStaleWindow     = 5 * time.Minute // how long past its TTL a page may be served while it is refreshed
	listPageCacheTTL    = 15 * time.Second
	detailPageCacheTTL  = 30 * time.Second
	cardSVGCacheTTL     = 5 * time.Minute
)

// errSkipPageCache tells fido.FetchTTL not to retain the entry in S3-FIFO while
// still returning the rendered response to all coalesced concurrent callers.
var errSkipPageCache = errors.New("skip page cache")

type cachedPage struct {
	contentType  string
	cacheControl string
	disposition  string
	location     string
	freshUntil   time.Time // served stale, and refreshed, after this
	body         []byte
	status       int
	refreshing   atomic.Bool
}

type pageCache struct {
	cache   *fido.Cache[string, *cachedPage]
	flushes atomic.Uint64
}

func newPageCache() *pageCache {
	return &pageCache{
		cache: fido.New[string, *cachedPage](
			fido.Size(pageCacheMaxEntries),
			fido.TTL(listPageCacheTTL),
		),
	}
}

func (pc *pageCache) flush() {
	if pc == nil || pc.cache == nil {
		return
	}
	pc.flushes.Add(1)
	pc.cache.Flush()
}

func (pc *pageCache) serve(ctx context.Context, w http.ResponseWriter, r *http.Request, next http.Handler) {
	if pc == nil || pc.cache == nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		next.ServeHTTP(w, r)
		return
	}
	ttl := pageCacheTTL(r.URL.Path)
	if ttl <= 0 {
		next.ServeHTTP(w, r)
		return
	}

	key := pageCacheKey(r)
	if page, ok := pc.cache.Get(key); ok {
		state := "HIT"
		if time.Now().After(page.freshUntil) {
			state = "STALE"
			pc.refresh(ctx, key, ttl, page, r, next)
		}
		writeCachedPage(w, r, page, state)
		return
	}

	page, err := pc.cache.FetchTTL(key, ttl+pageStaleWindow, func() (*cachedPage, error) {
		p := renderPage(ctx, r, next, ttl)
		if !p.cacheable() {
			return p, errSkipPageCache
		}
		return p, nil
	})
	if err != nil && !errors.Is(err, errSkipPageCache) {
		http.Error(w, "error rendering page", http.StatusInternalServerError)
		return
	}
	cacheState := "MISS"
	if errors.Is(err, errSkipPageCache) {
		cacheState = "BYPASS"
	}
	writeCachedPage(w, r, page, cacheState)
}

// refresh replaces a stale page in the background, once at a time. The stale
// page stays if rendering fails.
func (pc *pageCache) refresh(ctx context.Context, key string, ttl time.Duration, stale *cachedPage, r *http.Request, next http.Handler) {
	if !stale.refreshing.CompareAndSwap(false, true) {
		return
	}
	flushes := pc.flushes.Load()
	ctx = context.WithoutCancel(ctx)
	req := r.Clone(ctx)
	go func() {
		defer stale.refreshing.Store(false)
		defer func() {
			// Outside a request, net/http is not there to contain a panic.
			if p := recover(); p != nil {
				klog.Errorf("refresh %s: panic: %v\n%s", req.URL.Path, p, debug.Stack())
			}
		}()
		p := renderPage(ctx, req, next, ttl)
		if !p.cacheable() {
			klog.Warningf("refresh %s: status %d, %d bytes; keeping the stale page", req.URL.Path, p.status, len(p.body))
			return
		}
		if pc.flushes.Load() == flushes { // else this page may predate the flush
			pc.cache.SetTTL(key, p, ttl+pageStaleWindow)
		}
	}()
}

// renderPage captures next's response to r, detached from r's cancellation so
// that a visitor leaving does not abandon a page others are waiting for.
func renderPage(ctx context.Context, r *http.Request, next http.Handler, ttl time.Duration) *cachedPage {
	rec := &responseCapture{header: make(http.Header)}
	renderCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pageRenderTimeout)
	defer cancel()
	req := r.Clone(renderCtx)
	req.Method = http.MethodGet
	next.ServeHTTP(rec, req)
	p := rec.snapshot()
	p.freshUntil = time.Now().Add(ttl)
	return p
}

func (p *cachedPage) cacheable() bool {
	return p.status == http.StatusOK && len(p.body) <= maxCachedBodyBytes
}

func pageCacheTTL(path string) time.Duration {
	switch {
	case path == "/",
		path == "/sessions",
		path == "/bots",
		path == "/humans",
		path == "/hosts",
		path == "/files",
		path == "/canaries",
		strings.HasPrefix(path, "/ip/"):
		return listPageCacheTTL
	case strings.HasPrefix(path, "/s/") && strings.HasSuffix(path, "/card.svg"):
		return cardSVGCacheTTL
	case strings.HasPrefix(path, "/s/"),
		strings.HasPrefix(path, "/bot/"),
		strings.HasPrefix(path, "/file/"),
		strings.HasPrefix(path, "/host/"),
		path == "/stats",
		path == "/stats.txt":
		return detailPageCacheTTL
	default:
		return 0
	}
}

func pageCacheKey(r *http.Request) string {
	format := "html"
	switch {
	case wantsJSON(r):
		format = "json"
	case wantsPlainText(r):
		format = "txt"
	default:
	}
	if q := r.URL.Query().Encode(); q != "" {
		return format + "\x00" + r.URL.Path + "?" + q
	}
	return format + "\x00" + r.URL.Path
}

func writeCachedPage(w http.ResponseWriter, r *http.Request, page *cachedPage, state string) {
	if page == nil {
		http.Error(w, "empty cached response", http.StatusInternalServerError)
		return
	}
	if page.contentType != "" {
		w.Header().Set("Content-Type", page.contentType)
	}
	if page.cacheControl != "" {
		w.Header().Set("Cache-Control", page.cacheControl)
	}
	if page.disposition != "" {
		w.Header().Set("Content-Disposition", page.disposition)
	}
	if page.location != "" {
		w.Header().Set("Location", page.location)
	}
	w.Header().Set("X-Cache", state)
	w.WriteHeader(page.status)
	if r.Method != http.MethodHead && len(page.body) > 0 {
		_, _ = w.Write(page.body) //nolint:errcheck,gosec // best-effort write of already-rendered handler response
	}
}

type responseCapture struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (rc *responseCapture) Header() http.Header {
	return rc.header
}

func (rc *responseCapture) WriteHeader(code int) {
	if rc.status == 0 {
		rc.status = code
	}
}

func (rc *responseCapture) Write(p []byte) (int, error) {
	if rc.status == 0 {
		rc.status = http.StatusOK
	}
	return rc.body.Write(p)
}

func (rc *responseCapture) snapshot() *cachedPage {
	status := rc.status
	if status == 0 {
		status = http.StatusOK
	}
	body := bytes.Clone(rc.body.Bytes())
	return &cachedPage{
		contentType:  rc.header.Get("Content-Type"),
		cacheControl: rc.header.Get("Cache-Control"),
		disposition:  rc.header.Get("Content-Disposition"),
		location:     rc.header.Get("Location"),
		body:         body,
		status:       status,
	}
}
