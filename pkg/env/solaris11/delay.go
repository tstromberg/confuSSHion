package solaris11

import (
	"context"
	"crypto/rand"
	"math/big"
	"path"
	"time"
)

// heavyCommands models Solaris utilities that inspect kernel state, ZFS/SMF,
// packages, or walk filesystems and naturally take slightly longer on a
// SPARC T4-1 than simple POSIX text/file tools.
var heavyCommands = map[string]bool{
	"beadm": true, "crontab": true, "df": true, "dladm": true, "dmesg": true,
	"file": true, "find": true, "gunzip": true, "gzip": true, "ifconfig": true,
	"ipadm": true, "last": true, "netstat": true, "pkg": true, "prstat": true,
	"prtconf": true, "prtdiag": true, "ps": true, "psrinfo": true, "strings": true,
	"svcs": true, "swap": true, "tar": true, "vmstat": true, "zfs": true,
	"zoneadm": true, "zpool": true,
}

// networkCommands already have real network or simulated timeout latency, so
// ExecDelay skips adding extra startup jitter to them.
var networkCommands = map[string]bool{
	"curl": true, "ftp": true, "scp": true, "ssh": true, "telnet": true, "wget": true,
}

// LoginDelay sleeps for a brief, randomized duration matching realistic
// Solaris 11.2 PAM authentication, wtmpx logging, and login shell startup.
// Returns immediately if ctx is cancelled.
func LoginDelay(ctx context.Context, interactive bool) {
	sleepCtx(ctx, loginDelayDuration(interactive))
}

func loginDelayDuration(interactive bool) time.Duration {
	if interactive {
		return triangularRand(180*time.Millisecond, 480*time.Millisecond)
	}
	return triangularRand(60*time.Millisecond, 180*time.Millisecond)
}

// ExecDelay sleeps for a brief, randomized duration matching realistic SPARC
// T4-1 Solaris 11.2 process startup and execution time for resolvedPath.
// Returns immediately if ctx is cancelled.
func ExecDelay(ctx context.Context, resolvedPath string) {
	sleepCtx(ctx, execDelayDuration(resolvedPath))
}

func sleepCtx(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func execDelayDuration(resolvedPath string) time.Duration {
	base := path.Base(resolvedPath)
	if networkCommands[base] {
		return 0
	}
	if heavyCommands[base] {
		return triangularRand(45*time.Millisecond, 165*time.Millisecond)
	}
	return triangularRand(12*time.Millisecond, 55*time.Millisecond)
}

// triangularRand returns a duration in [minD, maxD] with a triangular
// distribution peaked around the midpoint for natural-feeling jitter.
func triangularRand(minD, maxD time.Duration) time.Duration {
	span := int64(maxD - minD)
	if span <= 0 {
		return minD
	}
	a := randInt64N(span + 1)
	b := randInt64N(span + 1)
	return minD + time.Duration((a+b)/2)
}

func randInt64N(n int64) int64 {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return n / 2
	}
	return v.Int64()
}
