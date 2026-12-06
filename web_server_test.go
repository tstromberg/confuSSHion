package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/plan9"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/store"
)

func TestWebDecoyServesPersonaMetabase(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close() //nolint:errcheck // in-memory store
	persona, err := ubuntuamd64.New(nil, ubuntuamd64.Config{Hostname: "bi-prod-02"})
	if err != nil {
		t.Fatal(err)
	}
	h := holodeck.New(holodeck.Config{Store: st, Env: persona})
	var lc net.ListenConfig
	httpLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpsLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	unusedLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	startWebDecoy(ctx, h, nil, "127.0.0.1", map[int]int{1: 80, 2: 443, 3: 9}, map[int]net.Listener{1: httpLn, 2: httpsLn, 3: unusedLn}, t.TempDir())

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // the decoy certificate is self-signed
	}}
	want := `"setup-token":"` + persona.Metabase().SetupToken() + `"`
	for _, u := range []string{"http://" + httpLn.Addr().String(), "https://" + httpsLn.Addr().String()} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"/api/session/properties", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", u, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close() //nolint:errcheck // read fully above
		if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), want) {
			t.Errorf("GET %s => %d %.120q, %v", u, resp.StatusCode, body, err)
		}
		if resp.TLS != nil {
			c := resp.TLS.PeerCertificates[0]
			if c.Subject.CommonName != "bi-prod-02" || c.Subject.Organization[0] != "Unknown" || c.PublicKeyAlgorithm != x509.RSA {
				t.Errorf("certificate = %v %v, want keytool's RSA for the persona hostname", c.Subject, c.PublicKeyAlgorithm)
			}
		}
	}

	// A plain request to the TLS port, or one to a port the persona leaves
	// unused, is dropped rather than answered.
	for _, ln := range []net.Listener{httpsLn, unusedLn} {
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err == nil {
			resp.Body.Close() //nolint:errcheck // test
			t.Errorf("plain GET to %s => %d, want the connection dropped", ln.Addr(), resp.StatusCode)
		}
	}
}

func TestWebDecoyDynamicPortLifecycle(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close() //nolint:errcheck // in-memory store

	p9, err := plan9.New(nil, plan9.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ubuntu, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatal(err)
	}

	// Reserve a free ephemeral port, then release it so webDecoy owns binding.
	probeLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpAddr, ok := probeLn.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener addr %T", probeLn.Addr())
	}
	listenPort := tcpAddr.Port
	_ = probeLn.Close() //nolint:errcheck // releasing ephemeral port for webDecoy
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort))

	h := holodeck.New(holodeck.Config{Store: st, Env: p9})
	wd := startWebDecoy(ctx, h, nil, "127.0.0.1", map[int]int{listenPort: 2375}, nil, t.TempDir())
	defer wd.close()

	// Plan 9 runs no Docker API: port must NOT be bound at all.
	if c, dialErr := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(ctx, "tcp", addr); dialErr == nil {
		_ = c.Close() //nolint:errcheck // test
		t.Fatalf("port %d unexpectedly listening while on plan9", listenPort)
	}

	// Rotate to ubuntu-amd64 (has Docker on 2375): port must bind and answer /version.
	h.SetEnv(ubuntu)
	wd.syncPersona(ctx, ubuntu)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/version", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /version after rotating to ubuntu: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close() //nolint:errcheck // test
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ApiVersion"`) {
		t.Fatalf("GET /version => %d %q, %v", resp.StatusCode, body, err)
	}

	// Rotate back to plan9: listener must close so port refuses connections again.
	h.SetEnv(p9)
	wd.syncPersona(ctx, p9)
	if c, dialErr := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(ctx, "tcp", addr); dialErr == nil {
		_ = c.Close() //nolint:errcheck // test
		t.Fatalf("port %d still listening after rotating back to plan9", listenPort)
	}
}
