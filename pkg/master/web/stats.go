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

// intelTTL is how long leaderboards are served before being gathered again.
const intelTTL = 5 * time.Minute

// statsTTL is how long global counters and awards on /stats are cached.
const statsTTL = 30 * time.Second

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

func (c *statsCache) load(ctx context.Context, st *store.Store) (*store.StatsSummary, []store.Award, error) {
	entry, err := c.cache.Fetch("global", func() (*cachedStats, error) {
		bgCtx := context.WithoutCancel(ctx)
		counters, err := st.GetGlobalCounters(bgCtx)
		if err != nil {
			return nil, err
		}
		awards, aErr := st.GetAwards(bgCtx)
		if aErr != nil {
			klog.Warningf("stats awards: %v", aErr)
		}
		return &cachedStats{counters: counters, awards: awards}, nil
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
		cache: fido.New[string, *store.Intel](fido.Size(len(statsWindows)*2), fido.TTL(intelTTL)),
	}
}

func (c *intelCache) load(ctx context.Context, st *store.Store, w statsWindow) (*store.Intel, error) {
	return c.cache.Fetch(w.Name, func() (*store.Intel, error) {
		started := time.Now().UTC()
		var since time.Time
		if w.Span > 0 {
			since = started.Add(-w.Span)
		}
		// A visitor leaving must not abandon the work others are waiting for.
		in, err := st.Intel(context.WithoutCancel(ctx), since)
		if err != nil {
			return nil, fmt.Errorf("gather %s stats: %w", w.Name, err)
		}
		klog.Infof("gathered %s stats in %s", w.Name, time.Since(started).Round(time.Millisecond))
		return in, nil
	})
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
		{"TOP COMMANDS", "sessions running each program", in.Programs},
		{"TOP COMMANDS WITH FLAGS", "sessions", in.Invocations},
		{"TOP INCOMING PORTS", "sessions", in.Ports},
		{"EXPLOITS AND TECHNIQUES", "web, database and file service sessions", in.Exploits},
		{"REQUESTS THAT RAN COMMANDS", "sessions", in.Paths},
		{"OUTBOUND HOSTS", "sessions reaching for payloads or C2", in.C2},
		{"TOP SSH CLIENTS", "login attempts", in.SSHClients},
		{"TOP USER AGENTS", "web sessions", in.UserAgents},
		{"MOST OPTIMISTIC CREDENTIALS", "login attempts", in.Creds},
		{"TOP PASSWORDS", "login attempts", in.Passwords},
		{"COMMANDS THEY WISHED EXISTED", "command not found, all time", missing},
	}
}

// statsText renders boards for terminals.
func statsText(boards []statsBoard) string {
	var sb strings.Builder
	for _, b := range boards {
		fmt.Fprintf(&sb, "\n--- %s (%s) ---\n", b.Title, b.Note)
		for _, r := range b.Rows {
			fmt.Fprintf(&sb, "%-48s  %s  %6d\n", sanitizeOneLine(strings.TrimSpace(r.Label+" "+r.Sublabel), 48), asciiBar(r.Percent, 20), r.Count)
		}
	}
	return sb.String()
}
