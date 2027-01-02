package fetch

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// loopback returns a client that may reach the test servers, and only them.
func loopback() *Client {
	c := New(1<<20, 5*time.Second)
	c.dial = new(net.Dialer).DialContext
	if t, ok := c.http.Transport.(*http.Transport); ok {
		t.DialContext = c.dial
	}
	return c
}

func TestDo(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		switch r.URL.Path {
		case "/redir":
			http.Redirect(w, r, "/one", http.StatusFound)
		case "/cut":
			w.Header().Set("Content-Length", "9000")
			_, _ = io.WriteString(w, strings.Repeat("A", 5000)) //nolint:errcheck // test server
		default:
			_, _ = io.WriteString(w, "one\n") //nolint:errcheck // test server
		}
	}))
	defer srv.Close()
	c := loopback()

	// curl sends nothing but what it is given; nor does Go add to it.
	r, err := c.Do(t.Context(), &Request{URL: srv.URL + "/one", Header: http.Header{
		"User-Agent": {"curl/8.24.0"}, "Accept": {"*/*"}, "Host": {"front.example"}, "Transfer-Encoding": {"chunked"},
	}})
	if err != nil || string(r.Body) != "one\n" || r.Length != 4 {
		t.Fatalf("Do = %+v, %v", r, err)
	}
	if len(got.Header) != 2 || got.Host != "front.example" || len(got.TransferEncoding) != 0 {
		t.Errorf("server saw host %q, headers %v, encoding %v", got.Host, got.Header, got.TransferEncoding)
	}

	r, err = c.Do(t.Context(), &Request{URL: srv.URL + "/redir", NoRedirect: true})
	if err != nil || r.Code != 302 || r.Redirects != 0 {
		t.Errorf("unfollowed redirect = %+v, %v", r, err)
	}
	r, err = c.Get(t.Context(), srv.URL+"/redir", "Wget/1.25.0")
	if err != nil || r.URL != srv.URL+"/one" || r.Redirects != 1 {
		t.Errorf("followed redirect = %+v, %v", r, err)
	}
	if got.Header.Get("Referer") != "" || got.Header.Get("Connection") != "Keep-Alive" || got.Header.Get("Accept-Encoding") != "identity" {
		t.Errorf("wget sent %v", got.Header)
	}

	r, err = c.Get(t.Context(), srv.URL+"/cut", "x")
	if !errors.Is(err, io.ErrUnexpectedEOF) || len(r.Body) != 5000 || r.Length != 9000 {
		t.Errorf("cut download = %+v, %v", r, err)
	}
	if r, err = c.Do(t.Context(), &Request{URL: srv.URL + "/one", Head: true}); err != nil || got.Method != http.MethodHead || len(r.Body) != 0 {
		t.Errorf("Head = %+v, %v by %s", r, err, got.Method)
	}
	if _, err = c.Do(t.Context(), &Request{URL: srv.URL, Header: http.Header{"X": {strings.Repeat("x", maxHeaderBytes)}}}); !errors.Is(err, ErrForbidden) {
		t.Errorf("oversized headers: %v, want ErrForbidden", err)
	}
}
