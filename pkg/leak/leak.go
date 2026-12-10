// Package leak issues the credentials the decoy leaks in files scanners
// harvest, such as a Laravel .env, and recognizes them when they come back.
//
// A leaked password carries, sealed under a fixed key, the IPv4 address
// that harvested it, the hour it was issued, and the file it came from. Any
// service on any sensor can therefore accept it on first use and attribute
// the login to the scan that found it, with no state kept between the two.
// The seal only keeps the token looking random and stops casual guessing; a
// forged token merely logs in to a honeypot.
package leak

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"net/netip"
	"strings"
	"time"
)

// Kind names the file a credential leaked from.
type Kind byte

// Leak sources.
const (
	KindEnv           Kind = iota + 1 // a Laravel .env or one of its variants
	KindLaravelLog                    // storage/logs/laravel.log
	KindWebConfig                     // web.config inside an IIS site backup
	KindSPAConfig                     // a single-page app's env.js or config.json
	KindScreenConnect                 // a ScreenConnect installer or setup page
	KindPHPInfo                       // a phpinfo() page left in a web root
)

var kindNames = map[Kind]string{
	KindEnv: "env", KindLaravelLog: "laravel-log", KindWebConfig: "web.config",
	KindSPAConfig: "spa-config", KindScreenConnect: "screenconnect", KindPHPInfo: "phpinfo",
}

func (k Kind) String() string {
	if s, ok := kindNames[k]; ok {
		return s
	}
	return "unknown"
}

const (
	payloadLen = 8 // IPv4, hours since epoch (3 bytes), kind
	macLen     = 5
	tokenLen   = 18 // base62 digits of payloadLen+macLen bytes, zero-padded
	alphabet   = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// epoch is the zero hour of issued tokens.
var epoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// key seals tokens. It is fixed so every sensor accepts every other's.
var key = []byte("confusshion leaked credential v1")

// Harvest describes where an accepted token came from.
type Harvest struct {
	IP   netip.Addr // the address that fetched the file, unspecified for IPv6
	At   time.Time  // the hour it was issued
	Kind Kind
}

func mac(data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

// Token returns the password leaked to remoteIP at now through kind.
// IPv6 visitors get a token with an unspecified address.
func Token(remoteIP string, kind Kind, now time.Time) string {
	var payload [payloadLen]byte
	if ip, err := netip.ParseAddr(remoteIP); err == nil && ip.Unmap().Is4() {
		a := ip.Unmap().As4()
		copy(payload[:4], a[:])
	}
	// Hours since epoch, big-endian, of which the low three bytes are kept.
	var hours [4]byte
	binary.BigEndian.PutUint32(hours[:], uint32(max(now.Sub(epoch)/time.Hour, 0))) //nolint:gosec // wraps after 1,900 years
	copy(payload[4:7], hours[1:])
	payload[7] = byte(kind)
	tag := mac(payload[:])[:macLen]
	pad := mac(tag)
	sealed := make([]byte, 0, payloadLen+macLen)
	for i, b := range payload {
		sealed = append(sealed, b^pad[i])
	}
	sealed = append(sealed, tag...)
	s := new(big.Int).SetBytes(sealed).Text(62)
	var b strings.Builder
	for range tokenLen - len(s) {
		b.WriteByte('0')
	}
	for _, c := range s {
		b.WriteByte(alphabet[digit(c)])
	}
	return b.String()
}

// digit maps big.Int's base-62 digit (0-9, a-z, A-Z) to its value.
func digit(c rune) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 10
	default:
		return int(c-'A') + 36
	}
}

// Parse reports whether s is a token Token issued, and where it leaked.
func Parse(s string) (Harvest, bool) {
	if len(s) != tokenLen {
		return Harvest{}, false
	}
	n := new(big.Int)
	for _, c := range []byte(s) {
		v := strings.IndexByte(alphabet, c)
		if v < 0 {
			return Harvest{}, false
		}
		n.Mul(n, big.NewInt(62)).Add(n, big.NewInt(int64(v)))
	}
	raw := n.Bytes()
	if len(raw) > payloadLen+macLen {
		return Harvest{}, false
	}
	sealed := make([]byte, payloadLen+macLen)
	copy(sealed[len(sealed)-len(raw):], raw)
	tag := sealed[payloadLen:]
	pad := mac(tag)
	payload := make([]byte, payloadLen)
	for i := range payload {
		payload[i] = sealed[i] ^ pad[i]
	}
	if !hmac.Equal(mac(payload)[:macLen], tag) {
		return Harvest{}, false
	}
	hours := binary.BigEndian.Uint32(append([]byte{0}, payload[4:7]...))
	h := Harvest{At: epoch.Add(time.Duration(hours) * time.Hour), Kind: Kind(payload[7])}
	if a := [4]byte(payload[:4]); a != [4]byte{} {
		h.IP = netip.AddrFrom4(a)
	}
	return h, true
}

// String describes h for logs.
func (h Harvest) String() string {
	ip := "an IPv6 address"
	if h.IP.IsValid() {
		ip = h.IP.String()
	}
	return "leaked via " + h.Kind.String() + " to " + ip + " at " + h.At.Format("2006-01-02T15Z")
}
