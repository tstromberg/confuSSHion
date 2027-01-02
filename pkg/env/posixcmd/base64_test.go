package posixcmd

import "testing"

// TestDecodeBase64 compares with base64 -d of Debian 13 and Alpine, for
// tokens in particular, which have no padding.
func TestDecodeBase64(t *testing.T) {
	for _, tt := range []struct {
		in, gnu, busybox     string
		gnuFails, busyboxToo bool
	}{
		{"eyJhbGciOiJSUzI1NiJ9", `{"alg":"RS256"}`, `{"alg":"RS256"}`, false, false},
		{"eyJhbGciOiJSUzI1NiJ", `{"alg":"RS256"`, `{"alg":"RS25`, true, true},
		{"eyJhbGciOiJSUzI1Ni", `{"alg":"RS256`, `{"alg":"RS25`, true, true},
		{"eyJhbGciOiJSUzI1N", `{"alg":"RS25`, `{"alg":"RS25`, true, true},
		{"eyJh.eyJh", `{"a`, `{"a{"a`, true, false},
		{"eyJh_2Fh", `{"a`, `{"a`, true, true},
		{"eyJh YWJj", `{"a`, `{"aabc`, true, false},
		{"YQ==\n", "a", "a", false, false},
		{"YQ==YWJj", "aabc", "aabc", false, false},
	} {
		if out, ok := decodeBase64([]byte(tt.in), false, true); string(out) != tt.gnu || ok == tt.gnuFails {
			t.Errorf("GNU %q: %q, %t", tt.in, out, ok)
		}
		if out, ok := decodeBase64([]byte(tt.in), true, false); string(out) != tt.busybox || ok == tt.busyboxToo {
			t.Errorf("BusyBox %q: %q, %t", tt.in, out, ok)
		}
	}
}
