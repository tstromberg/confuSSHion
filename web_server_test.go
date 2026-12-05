package main

import (
	"crypto/tls"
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
	startWebDecoy(ctx, h, "127.0.0.1", 0, 0, httpLn, httpsLn)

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
			if cn := resp.TLS.PeerCertificates[0].Subject.CommonName; cn != "bi-prod-02" {
				t.Errorf("certificate CN = %q, want the persona hostname", cn)
			}
		}
	}
}
