// Package clock has simulated programs sleep for exactly as long as real ones
// while somebody can tell, and not at all otherwise.
//
// A command whose client is connected sleeps in real time. One that nobody
// waits for, such as a background job, or that outlives its client's
// connection, only adds up how long it would have slept, so that what it does
// next is still seen and recorded.
package clock

import (
	"context"
	"math"
	"sync"
	"time"
)

const (
	// Forever is how long sleep infinity sleeps.
	Forever = time.Duration(math.MaxInt64)
	// MaxSession is how long a client may stay connected, and thus the
	// longest that anything sleeps in real time.
	MaxSession = 2 * time.Hour
	// afterwards is how long a command may go on once its client has left.
	afterwards = 2 * time.Minute
)

type clockKey struct{}

// HoldKey is the context key of a func(time.Duration) that keeps the client's
// connection from timing out for lack of traffic during a sleep that long.
type HoldKey struct{}

// Clock tells how the sleeps of a command pass.
type Clock struct {
	parent   *Clock
	gone     <-chan struct{}    // closed once the client has left
	cancel   context.CancelFunc // ends the command when its time is up
	budget   *time.Timer        // runs while the command does not sleep
	resumed  time.Time          // when budget last started
	left     time.Duration      // of the budget at that time
	limit    time.Duration      // of skipped, or 0 for none
	skipped  time.Duration
	slept    time.Duration // in real time
	credit   time.Duration // of sleep that has passed already
	mu       sync.Mutex
	detached bool // whether nobody waits for the command
}

func from(ctx context.Context) *Clock {
	if c, ok := ctx.Value(clockKey{}).(*Clock); ok {
		return c
	}
	return nil
}

// Detached returns a context for a command that nobody waits for. Its sleeps
// take no time; the Clock adds them up.
func Detached(ctx context.Context) (context.Context, *Clock) {
	c := &Clock{detached: true}
	return context.WithValue(ctx, clockKey{}, c), c
}

// Attached returns a context for a command whose client is connected for as
// long as ctx lasts. The command may finish without it, but sleeps no more.
func Attached(ctx context.Context) (context.Context, context.CancelFunc) {
	here, leave := context.WithTimeout(ctx, MaxSession)
	out, cancel := context.WithCancel(context.WithoutCancel(ctx))
	out = context.WithValue(out, clockKey{}, &Clock{gone: here.Done()})
	stop := context.AfterFunc(here, func() { time.AfterFunc(afterwards, cancel) })
	return out, func() {
		stop()
		leave()
		cancel()
	}
}

// Known reports whether ctx says how sleeps pass.
func Known(ctx context.Context) bool { return from(ctx) != nil }

// WithBudget ends the command once it has run for limit without sleeping.
func WithBudget(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	c := &Clock{parent: from(ctx), resumed: time.Now(), left: limit, budget: time.AfterFunc(limit, cancel)}
	return context.WithValue(ctx, clockKey{}, c), func() {
		c.budget.Stop()
		cancel()
	}
}

// WithTimeout ends the command after limit, sleeps included, as timeout(1)
// does.
func WithTimeout(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	c := &Clock{parent: from(ctx), limit: limit, cancel: cancel}
	return context.WithValue(ctx, clockKey{}, c), cancel
}

// Track returns a context for a command whose Clock tells how long it sleeps.
func Track(ctx context.Context) (context.Context, *Clock) {
	c := &Clock{parent: from(ctx)}
	return context.WithValue(ctx, clockKey{}, c), c
}

// Alongside returns a context for a command that started together with one
// that has already slept for d, and a function to call once the command has
// waited for the other, from which on it can no longer have slept meanwhile.
func Alongside(ctx context.Context, d time.Duration) (out context.Context, met func()) {
	c := &Clock{parent: from(ctx), credit: d}
	return context.WithValue(ctx, clockKey{}, c), func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.credit = 0
	}
}

// Remaining returns how much of a sleep of d is left, given what has passed
// while a command that started together with this one slept.
func Remaining(ctx context.Context, d time.Duration) time.Duration {
	for c := from(ctx); c != nil; c = c.parent {
		c.mu.Lock()
		passed := min(c.credit, d)
		c.credit -= passed
		c.mu.Unlock()
		d -= passed
	}
	return d
}

// Slept returns how long the command has slept so far, one way or the other.
func (c *Clock) Slept() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.skipped + min(c.slept, Forever-c.skipped)
}

// Skipped returns how long the command would have slept so far.
func (c *Clock) Skipped() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.skipped
}

// Skips reports whether sleeps take no time now.
func Skips(ctx context.Context) bool {
	for c := from(ctx); c != nil; c = c.parent {
		if c.detached {
			return true
		}
		select {
		case <-c.gone:
			return true
		default:
		}
	}
	return false
}

// Sleep waits for d, or until ctx ends, or for as long as a client may stay.
func Sleep(ctx context.Context, d time.Duration) {
	if d <= 0 || ctx.Err() != nil {
		return
	}
	first := from(ctx)
	if Skips(ctx) {
		first.skip(d)
		return
	}
	if hold, ok := ctx.Value(HoldKey{}).(func(time.Duration)); ok {
		hold(d)
	}
	var gone <-chan struct{}
	var paused []*Clock
	for c := first; c != nil; c = c.parent {
		if c.gone != nil {
			gone = c.gone
		}
		if c.pause() {
			paused = append(paused, c)
		}
	}
	start := time.Now()
	timer := time.NewTimer(min(d, MaxSession))
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-gone:
		first.skip(d - time.Since(start))
	case <-timer.C:
	}
	for _, c := range paused {
		c.resume()
	}
	for c := first; c != nil; c = c.parent {
		c.mu.Lock()
		c.slept += time.Since(start)
		c.mu.Unlock()
	}
}

// skip adds d to what c and those around it have skipped, up to the first
// that is to end before that.
func (c *Clock) skip(d time.Duration) {
	var around []*Clock
	for ; c != nil; c = c.parent {
		around = append(around, c)
		if c.limit > 0 {
			d = min(d, c.limit-c.Skipped())
		}
		if c.detached {
			break
		}
	}
	for _, c := range around {
		c.mu.Lock()
		c.skipped += min(max(d, 0), Forever-c.skipped)
		over := c.limit > 0 && c.skipped >= c.limit
		c.mu.Unlock()
		if over {
			c.cancel()
		}
	}
}

// pause stops the budget, reporting whether it was running.
func (c *Clock) pause() bool {
	if c.budget == nil || !c.budget.Stop() {
		return false
	}
	c.left -= time.Since(c.resumed)
	return true
}

func (c *Clock) resume() {
	c.resumed = time.Now()
	c.budget.Reset(max(c.left, 0))
}
