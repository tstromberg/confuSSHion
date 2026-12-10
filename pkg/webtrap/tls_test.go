package webtrap

import (
	"crypto/tls"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/windows11"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/store"
)

// TestTLSRequestsKnowTheyAreTLS checks that applications see Request.TLS
// on a TLS port even though requestLineConn wraps the *tls.Conn.
func TestTLSRequestsKnowTheyAreTLS(t *testing.T) {
	st, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() }) //nolint:errcheck // in-memory store
	env, err := windows11.NewServer2022(nil, windows11.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := KeytoolCertificate(filepath.Join(t.TempDir(), "cert.pem"), "app-srv01", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Runner: holodeck.New(holodeck.Config{Store: st, Env: env}), Port: 443}
	ln := &testPipeListener{ch: make(chan net.Conn, 1), done: make(chan struct{})}
	go func() { _ = srv.Serve(t.Context(), ln, &tls.Config{Certificates: []tls.Certificate{*cert}}) }() //nolint:errcheck // stops with the test

	client, server := net.Pipe()
	ln.ch <- server
	conn := tls.Client(client, &tls.Config{InsecureSkipVerify: true})
	defer conn.Close() //nolint:errcheck // test cleanup
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Request filtering answers /bin itself; a missing file would go to
	// the PHP back office in the web root.
	if _, err := io.WriteString(conn, "GET /bin/missing HTTP/1.1\r\nHost: 192.0.2.10\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, _ := io.ReadAll(conn) //nolint:errcheck // a close after the response is expected
	if !strings.Contains(string(resp), "Requested URL: https://192.0.2.10/bin/missing") {
		t.Fatalf("IIS error page over TLS does not name https:\n%s", resp)
	}
}
