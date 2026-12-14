package fetch

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestPublic(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"93.184.216.34", true},
		{"2606:4700::1111", true},
		{"127.0.0.1", false},
		{"10.1.2.3", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"169.254.169.254", false}, // cloud metadata
		{"100.64.0.1", false},
		{"0.0.0.0", false},
		{"224.0.0.1", false},
		{"255.255.255.255", false},
		{"::1", false},
		{"fe80::1", false},
		{"fc00::1", false},
		{"::ffff:127.0.0.1", false},
		{"::ffff:10.0.0.1", false},
		{"64:ff9b::a00:1", false},
		{"64:ff9b:1::1", false},
		{"2002:7f00:0001::1", false},
		{"2001::1", false},
		{"100::1", false},
		{"fec0::1", false},
	}
	for _, tt := range tests {
		if got := Public(netip.MustParseAddr(tt.addr)); got != tt.want {
			t.Errorf("Public(%s) = %v, want %v", tt.addr, got, tt.want)
		}
	}
}

func TestGetRefusesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the server was reached")
	}))
	defer srv.Close()

	_, err := New(1024, 5*time.Second).Get(t.Context(), srv.URL, "test")
	if !errors.Is(err, ErrForbidden) {
		t.Errorf("Get(%s) error = %v, want ErrForbidden", srv.URL, err)
	}
}

func TestGetRejectsSchemes(t *testing.T) {
	for _, u := range []string{"file:///etc/passwd", "ftp://example.com/x", "gopher://example.com/"} {
		if _, err := New(1024, time.Second).Get(t.Context(), u, "test"); err == nil {
			t.Errorf("Get(%s) succeeded", u)
		}
	}
}

// TestDialTCPRefusesInternal checks that nc's connections get the same
// public-address guard as downloads.
func TestDialTCPRefusesInternal(t *testing.T) {
	c := New(1<<20, 5*time.Second)
	for _, addr := range []string{"127.0.0.1:4545", "10.0.0.1:4545", "[::1]:4545", "169.254.169.254:80", "localhost:4545"} {
		conn, err := c.DialTCP(t.Context(), addr)
		if err == nil {
			conn.Close() //nolint:errcheck // test cleanup
			t.Errorf("DialTCP(%q) connected", addr)
			continue
		}
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("DialTCP(%q) = %v, want ErrForbidden", addr, err)
		}
	}
}

// TestLookupHostSkipsLocalNames checks that names the host's resolver would
// answer from its own search domains or hosts file, and addresses, are not
// looked up. localhost has no dot, so it would otherwise resolve to loopback.
func TestLookupHostSkipsLocalNames(t *testing.T) {
	c := New(1<<20, 5*time.Second)
	for _, name := range []string{"localhost", "localhost.", "metadata", "127.0.0.1", "::1", ""} {
		addrs, err := c.LookupHost(t.Context(), name)
		if err != nil || len(addrs) != 0 {
			t.Errorf("LookupHost(%q) = %v, %v; want none", name, addrs, err)
		}
	}
}
