package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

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
