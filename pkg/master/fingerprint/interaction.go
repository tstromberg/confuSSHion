package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

// Interaction returns the SHA-256 of what a session did: its protocol and the
// sorted set of distinct canonicalized inputs it sent, with volatile literals
// removed as CanonicalizeLine does. Credentials, source address, client banner,
// timing, concurrent exec arrival order, and the honeypot's replies play no
// part, so the same attack replayed hashes the same. A line repeated, as when
// one login's script is retried by the next, counts once.
func Interaction(bundle *ingest.SessionBundle) string {
	proto, _, _ := strings.Cut(bundle.AuthMethod, "/")
	switch proto {
	case "telnet", "http", "https", "pgsql", "docker", "styx":
	default: // password, publickey, and the rest are SSH
		proto = "ssh"
	}
	users := sessionUsernames(bundle)
	var lines []string
	seen := map[string]bool{}
	seenRaw := map[string]bool{}
	add := func(s string) {
		if seenRaw[s] {
			return
		}
		seenRaw[s] = true
		if s = canonicalizeLineForUsers(s, users); s != "" && !seen[s] {
			seen[s] = true
			lines = append(lines, s)
		}
	}
	for i := range bundle.Events {
		ev := &bundle.Events[i]
		switch {
		case ev.Kind == "login" || ev.Kind == "xfer":
		case ev.Kind == "sql" || ev.Kind == "styx" || ev.Kind == "redis":
			// The transcript holds what was sent; "--" lines are outcomes.
			for l := range strings.SplitSeq(ev.Output, "\n") {
				if !strings.HasPrefix(l, "-- ") {
					add(l)
				}
			}
		case ev.Kind == "http" && strings.Contains(ev.Output, " that ran nothing, "):
			// A visit lists its requests as "time method target status ...".
			_, list, _ := strings.Cut(ev.Output, "\n\n")
			for l := range strings.SplitSeq(list, "\n") {
				if f := strings.Fields(l); len(f) >= 4 && f[0] != "..." {
					add(f[1] + " " + f[2])
				}
			}
		default:
			for l := range strings.SplitSeq(ev.Input, "\n") {
				add(l)
			}
		}
	}
	if len(lines) == 0 {
		add(bundle.LoginCommand)
	}
	if len(lines) == 0 { // nothing said: tell apart what was left behind
		for i := range bundle.Samples {
			lines = append(lines, strings.ToLower(bundle.Samples[i].SHA256))
		}
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)
	sum := sha256.Sum256([]byte(proto + "\n" + strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}
