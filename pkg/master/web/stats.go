package web

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/master/store"
	"k8s.io/klog/v2"
)

// intelTTL is how long leaderboards are served before being gathered again.
const intelTTL = 5 * time.Minute

// statsTTL is how long global counters and awards on /stats are cached.
const statsTTL = 30 * time.Second

// statsCache holds global counters and Hall of Shame awards for /stats.
type statsCache struct {
	at       time.Time
	counters *store.StatsSummary
	awards   []store.Award
	mu       sync.Mutex
}

func (c *statsCache) load(ctx context.Context, st *store.Store) (*store.StatsSummary, []store.Award, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().UTC()
	if c.counters != nil && now.Sub(c.at) < statsTTL {
		return c.counters, c.awards, nil
	}
	bgCtx := context.WithoutCancel(ctx)
	counters, err := st.GetGlobalCounters(bgCtx)
	if err != nil {
		return nil, nil, err
	}
	awards, aErr := st.GetAwards(bgCtx)
	if aErr != nil {
		klog.Warningf("stats awards: %v", aErr)
	}
	c.at = now
	c.counters = counters
	c.awards = awards
	return counters, awards, nil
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

// intelCache holds each window's leaderboards. The zero value is ready.
type intelCache struct {
	byWindow map[string]cachedIntel
	mu       sync.Mutex // held while gathering, so requests do not pile up
}

type cachedIntel struct {
	at    time.Time
	intel *store.Intel
}

func (c *intelCache) load(ctx context.Context, st *store.Store, w statsWindow) (*store.Intel, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().UTC()
	if hit, ok := c.byWindow[w.Name]; ok && now.Sub(hit.at) < intelTTL {
		return hit.intel, nil
	}
	var since time.Time
	if w.Span > 0 {
		since = now.Add(-w.Span)
	}
	// A visitor leaving must not abandon the work others are waiting for.
	in, err := st.Intel(context.WithoutCancel(ctx), since)
	if err != nil {
		return nil, fmt.Errorf("gather %s stats: %w", w.Name, err)
	}
	klog.Infof("gathered %s stats in %s", w.Name, time.Since(now).Round(time.Millisecond))
	if c.byWindow == nil {
		c.byWindow = map[string]cachedIntel{}
	}
	c.byWindow[w.Name] = cachedIntel{at: now, intel: in}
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
