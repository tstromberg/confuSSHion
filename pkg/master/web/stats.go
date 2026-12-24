package web

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/codeGROOVE-dev/fido"
	"github.com/tstromberg/confuSSHion/pkg/master/store"
	"k8s.io/klog/v2"
)

// Gathering stats scans millions of login attempts, too slow to do while a
// visitor waits, so runStatsRefresh does it ahead of time. Wide windows cost
// the most and change the least, so they are gathered less often.
const (
	statsRefreshPeriod = 15 * time.Minute
	wideRefreshEvery   = 8 // periods between refreshes of windows over a week

	// statsTTL outlasts the slowest refresh so that no window goes cold.
	statsTTL = (wideRefreshEvery + 2) * statsRefreshPeriod
)

// runStatsRefresh keeps every /stats window warm until ctx is done. It gathers
// one thing at a time to leave database readers free for visitors.
func (s *Server) runStatsRefresh(ctx context.Context) {
	ticker := time.NewTicker(statsRefreshPeriod)
	defer ticker.Stop()
	for period := 0; ; period++ {
		if stats, err := gatherStats(ctx, s.store); err != nil {
			klog.Warningf("refresh stats counters: %v", err)
		} else {
			s.stats.cache.Set(globalStatsKey, stats)
		}
		for _, w := range statsWindows {
			wide := w.Span == 0 || w.Span > 7*24*time.Hour
			if wide && period%wideRefreshEvery != 0 {
				continue
			}
			in, err := gatherIntel(ctx, s.store, w)
			if err != nil {
				klog.Warningf("refresh stats: %v", err)
				continue
			}
			s.intel.cache.Set(w.Name, in)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type cachedStats struct {
	counters *store.StatsSummary
	awards   []store.Award
}

// statsCache holds global counters and Hall of Shame awards for /stats with
// singleflight deduplication via fido.
type statsCache struct {
	cache *fido.Cache[string, *cachedStats]
}

func newStatsCache() *statsCache {
	return &statsCache{
		cache: fido.New[string, *cachedStats](fido.Size(4), fido.TTL(statsTTL)),
	}
}

const globalStatsKey = "global"

func gatherStats(ctx context.Context, st *store.Store) (*cachedStats, error) {
	counters, err := st.GetGlobalCounters(ctx)
	if err != nil {
		return nil, err
	}
	awards, err := st.GetAwards(ctx)
	if err != nil {
		klog.Warningf("stats awards: %v", err)
	}
	return &cachedStats{counters: counters, awards: awards}, nil
}

func (c *statsCache) load(ctx context.Context, st *store.Store) (*store.StatsSummary, []store.Award, error) {
	entry, err := c.cache.Fetch(globalStatsKey, func() (*cachedStats, error) {
		return gatherStats(context.WithoutCancel(ctx), st)
	})
	if err != nil {
		return nil, nil, err
	}
	return entry.counters, entry.awards, nil
}

// statsWindow is a span the stats page can cover.
type statsWindow struct {
	Name string
	Span time.Duration // zero covers everything
}

var statsWindows = []statsWindow{{"24h", 24 * time.Hour}, {"7d", 7 * 24 * time.Hour}, {"30d", 30 * 24 * time.Hour}, {"all", 0}}

// windowNamed returns the window called name, or the week's.
func windowNamed(name string) statsWindow {
	for _, w := range statsWindows {
		if w.Name == name {
			return w
		}
	}
	return statsWindows[1]
}

// intelCache holds each window's leaderboards with per-window singleflight
// deduplication via fido.
type intelCache struct {
	cache *fido.Cache[string, *store.Intel]
}

func newIntelCache() *intelCache {
	return &intelCache{
		cache: fido.New[string, *store.Intel](fido.Size(len(statsWindows)*2), fido.TTL(statsTTL)),
	}
}

func (c *intelCache) load(ctx context.Context, st *store.Store, w statsWindow) (*store.Intel, error) {
	return c.cache.Fetch(w.Name, func() (*store.Intel, error) {
		// A visitor leaving must not abandon the work others are waiting for.
		return gatherIntel(context.WithoutCancel(ctx), st, w)
	})
}

func gatherIntel(ctx context.Context, st *store.Store, w statsWindow) (*store.Intel, error) {
	started := time.Now().UTC()
	var since time.Time
	if w.Span > 0 {
		since = started.Add(-w.Span)
	}
	in, err := st.Intel(ctx, since)
	if err != nil {
		return nil, fmt.Errorf("gather %s stats: %w", w.Name, err)
	}
	klog.Infof("gathered %s stats in %s", w.Name, time.Since(started).Round(time.Millisecond))
	return in, nil
}

// statsBoard is one titled leaderboard.
type statsBoard struct {
	Title string
	Note  string
	Rows  []store.StatRow
}

func statsBoards(in *store.Intel, missing []store.StatRow) []statsBoard {
	return []statsBoard{
		{"TARGETED USERNAMES", "login attempts", in.Users},
		{"TOP SOURCE IPS", "sessions and logins", in.IPs},
		{"TOP COMMANDS", "sessions", in.Programs},
		{"TOP COMMANDS WITH FLAGS", "sessions", in.Invocations},
		{"TOP INCOMING PORTS", "sessions", in.Ports},
		{"EXPLOITS AND TECHNIQUES", "non-shell sessions", in.Exploits},
		{"REQUESTS THAT RAN COMMANDS", "sessions", in.Paths},
		{"OUTBOUND HOSTS", "payload and C2", in.C2},
		{"TOP SSH CLIENTS", "login attempts", in.SSHClients},
		{"TOP USER AGENTS", "", in.UserAgents},
		{"MOST OPTIMISTIC CREDENTIALS", "login attempts", in.Creds},
		{"TOP PASSWORDS", "login attempts", in.Passwords},
		{"COMMANDS THEY WISHED EXISTED", "all time", missing},
	}
}

// statsText renders boards for terminals.
func statsText(boards []statsBoard) string {
	var sb strings.Builder
	for _, b := range boards {
		if b.Note != "" {
			fmt.Fprintf(&sb, "\n--- %s (%s) ---\n", b.Title, b.Note)
		} else {
			fmt.Fprintf(&sb, "\n--- %s ---\n", b.Title)
		}
		for _, r := range b.Rows {
			fmt.Fprintf(&sb, "%-48s  %s  %6d\n", sanitizeOneLine(strings.TrimSpace(r.Label+" "+r.Sublabel), 48), asciiBar(r.Percent, 20), r.Count)
		}
	}
	return sb.String()
}
