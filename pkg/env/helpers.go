package env

import (
	"context"
	"hash/fnv"
	"math/rand/v2"
	"strings"
	"time"
)

// SleepJitter sleeps for a random duration in [minMs, maxMs) milliseconds,
// returning early if ctx is canceled.
func SleepJitter(ctx context.Context, minMs, maxMs int) {
	dur := time.Duration(minMs) * time.Millisecond
	if maxMs > minMs {
		dur += time.Duration(rand.IntN(maxMs-minMs)) * time.Millisecond //nolint:gosec // non-crypto latency jitter
	}
	timer := time.NewTimer(dur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// SubnetPrefix returns the /24 prefix (first three octets) of ipv4, or
// fallback if ipv4 does not contain three dots.
func SubnetPrefix(ipv4, fallback string) string {
	if i := strings.LastIndexByte(ipv4, '.'); i > 0 {
		return ipv4[:i]
	}
	return fallback
}

// SubnetBroadcast returns the /24 broadcast address (x.y.z.255) for ipv4.
func SubnetBroadcast(ipv4, fallbackPrefix string) string {
	return SubnetPrefix(ipv4, fallbackPrefix) + ".255"
}

// RealisticSize returns a deterministic, plausible size in bytes derived from
// its path. With two optional bounds (minSize, maxSize), the result falls in
// [minSize, maxSize]; otherwise it defaults to [24576, 114575].
func RealisticSize(p string, bounds ...int64) int64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(p))
	if len(bounds) == 2 && bounds[1] > bounds[0] {
		return bounds[0] + int64(h.Sum32())%(bounds[1]-bounds[0]+1)
	}
	return 24576 + int64(h.Sum32()%90000)
}
