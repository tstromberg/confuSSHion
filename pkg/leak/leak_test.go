package leak

import (
	"testing"
	"time"
)

func TestTokenRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 10, 14, 37, 0, 0, time.UTC)
	tok := Token("198.51.100.7", KindEnv, now)
	if len(tok) != tokenLen {
		t.Fatalf("token %q has length %d", tok, len(tok))
	}
	h, ok := Parse(tok)
	if !ok || h.IP.String() != "198.51.100.7" || h.Kind != KindEnv || !h.At.Equal(now.Truncate(time.Hour)) {
		t.Fatalf("Parse(%q) = %+v, %t", tok, h, ok)
	}
	if other := Token("198.51.100.8", KindEnv, now); other == tok {
		t.Errorf("tokens for different harvesters match: %s", tok)
	}
	v6, ok := Parse(Token("2001:db8::1", KindWebConfig, now))
	if !ok || v6.IP.IsValid() || v6.Kind != KindWebConfig {
		t.Errorf("IPv6 token parse = %+v, %t", v6, ok)
	}
}

func TestParseRejects(t *testing.T) {
	tok := Token("203.0.113.9", KindSPAConfig, time.Now())
	flipped := []byte(tok)
	flipped[5] = map[bool]byte{true: 'a', false: 'b'}[flipped[5] != 'a']
	for _, s := range []string{"", "password123", "postgres", string(flipped), tok + "x", "!!!!!!!!!!!!!!!!!!"} {
		if _, ok := Parse(s); ok {
			t.Errorf("Parse(%q) accepted", s)
		}
	}
}
