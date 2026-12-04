package debianriscv

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"os"
	"path"
	"strings"
	"time"
)

// DisableDelays suppresses simulated execution and login latency when true
// (automatically enabled under `go test`).
var DisableDelays = strings.HasSuffix(os.Args[0], ".test") || strings.Contains(os.Args[0], ".test.")

func execDelay(ctx context.Context, resolvedPath string) {
	if DisableDelays || ctx.Err() != nil {
		return
	}
	base := path.Base(resolvedPath)
	var minMs, maxMs int
	switch base {
	case "apt", "apt-get", "apt-cache", "dpkg", "find", "tar", "gzip", "gunzip", "openssl", "systemctl", "journalctl":
		minMs, maxMs = 180, 620
	case "ps", "top", "ss", "netstat", "ip", "ifconfig", "df", "lsblk", "lscpu", "dmesg", "free", "vmstat", "man":
		minMs, maxMs = 60, 220
	case "wget", "curl", "scp", "ssh", "telnet", "nc":
		minMs, maxMs = 120, 380
	default:
		minMs, maxMs = 15, 75
	}
	sleepJitter(ctx, minMs, maxMs)
}

func loginDelay(ctx context.Context, interactive bool) {
	if DisableDelays || ctx.Err() != nil {
		return
	}
	if interactive {
		sleepJitter(ctx, 220, 680)
		return
	}
	sleepJitter(ctx, 80, 240)
}

func sleepJitter(ctx context.Context, minMs, maxMs int) {
	ms := minMs
	if span := maxMs - minMs; span > 0 {
		ms += randInt(span + 1)
	}
	if ms <= 0 {
		return
	}
	t := time.NewTimer(time.Duration(ms) * time.Millisecond)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func randInt(n int) int {
	if n <= 1 {
		return 0
	}
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return int(uint64(binary.LittleEndian.Uint32(b[:])) % uint64(n)) //nolint:gosec // n > 1 bounded by small ms ranges
}
