package webtrap

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"k8s.io/klog/v2"
)

// Requests that run nothing (scans, crawls, probes for paths a persona does
// not serve) are recorded too, so that what reaches a decoy can be measured
// against what trips it. Each address's requests to a port are gathered into
// one visit, recorded as a single session once the address falls quiet, so a
// scanner's thousand requests cost one session rather than a thousand.
const (
	visitIdle      = 2 * time.Minute  // quiet time that ends a visit
	visitMaxAge    = 15 * time.Minute // longest a visit is held before it is recorded
	visitSweep     = 30 * time.Second // how often visits are checked
	maxVisitors    = 4096             // addresses tracked at once, per port
	maxVisitLines  = 64               // requests listed per visit; more are counted
	maxVisitTarget = 256              // bytes of a request target kept
	maxVisitBody   = 512              // bytes of a request body kept per line
)

// visit is the requests one address made to a port that ran nothing.
type visit struct {
	first, last time.Time
	remote      string // the first request's address, with its port
	local       string
	scheme      string
	agent       string // the first request's User-Agent
	login       string // the first request line
	lines       []string
	requests    int
	rxBytes     int64
}

// visits gathers each address's visit. The zero value is ready to use.
type visits struct {
	m       map[string]*visit
	dropped int // requests not recorded because maxVisitors addresses were tracked
	mu      sync.Mutex
}

// note adds a request that ran nothing to its address's visit.
func (vs *visits) note(r *http.Request, scheme string, status int, body []byte) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	now := time.Now().UTC()
	target := r.URL.RequestURI()
	if len(target) > maxVisitTarget {
		target = target[:maxVisitTarget] + "..."
	}
	vs.mu.Lock()
	defer vs.mu.Unlock()
	if vs.m == nil {
		vs.m = make(map[string]*visit)
	}
	v, ok := vs.m[ip]
	if !ok {
		if len(vs.m) >= maxVisitors {
			vs.dropped++
			return
		}
		v = &visit{
			first: now, remote: r.RemoteAddr, local: localAddrFromRequest(r), scheme: scheme,
			agent: r.UserAgent(), login: r.Method + " " + target,
		}
		vs.m[ip] = v
	}
	v.last = now
	v.requests++
	v.rxBytes += int64(len(body))
	if len(v.lines) < maxVisitLines {
		line := fmt.Sprintf("%s %s %s %d", now.Format(time.TimeOnly), r.Method, target, status)
		if host := r.Host; host != "" {
			line += " host=" + host
		}
		if ua := r.UserAgent(); ua != v.agent {
			line += fmt.Sprintf(" ua=%q", ua)
		}
		if len(body) > 0 {
			line += fmt.Sprintf(" body=%q", formatBodyPreview(body, maxVisitBody))
		}
		v.lines = append(v.lines, line)
	}
}

// take removes and returns the visits that are over: idle, too old, or, if
// all is set, every one.
func (vs *visits) take(now time.Time, all bool) (done []*visit, dropped int) {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	for ip, v := range vs.m {
		if all || now.Sub(v.last) >= visitIdle || now.Sub(v.first) >= visitMaxAge {
			done = append(done, v)
			delete(vs.m, ip)
		}
	}
	dropped, vs.dropped = vs.dropped, 0
	slices.SortFunc(done, func(a, b *visit) int { return a.first.Compare(b.first) })
	return done, dropped
}

// recordVisits records the visits that are over as sessions.
func (s *Server) recordVisits(ctx context.Context, all bool) {
	done, dropped := s.visits.take(time.Now().UTC(), all)
	if dropped > 0 {
		klog.Warningf("webtrap: port %d: %d requests not recorded: %d addresses already tracked", s.Port, dropped, maxVisitors)
	}
	for _, v := range done {
		var b strings.Builder
		fmt.Fprintf(&b, "%d request(s) to port %d that ran nothing, %s to %s UTC\nUser-Agent: %s\n\n",
			v.requests, s.Port, v.first.Format(time.DateTime), v.last.Format(time.TimeOnly), v.agent)
		for _, l := range v.lines {
			b.WriteString(l + "\n")
		}
		if more := v.requests - len(v.lines); more > 0 {
			fmt.Fprintf(&b, "... and %d more\n", more)
		}
		klog.Infof("webtrap %s visit from=%s port=%d requests=%d rx=%dB first=%q",
			v.scheme, v.remote, s.Port, v.requests, v.rxBytes, v.login)
		s.Runner.Exec(ctx, holodeck.ExecRequest{
			RemoteAddr: v.remote, LocalAddr: v.local, AuthMethod: v.scheme + "/visit",
			ClientVersion: v.agent, LoginCommand: v.login, HTTPExchange: b.String(), RXBytes: v.rxBytes,
		})
	}
}

// sweepVisits records visits as they end, and the rest when ctx ends.
func (s *Server) sweepVisits(ctx context.Context) {
	t := time.NewTicker(visitSweep)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.recordVisits(context.WithoutCancel(ctx), true)
			return
		case <-t.C:
			s.recordVisits(ctx, false)
		}
	}
}
