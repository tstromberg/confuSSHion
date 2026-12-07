package store

import (
	"slices"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/ingest"
)

func TestPersonalityProtocolsAcrossSessions(t *testing.T) {
	ctx := t.Context()
	st, err := Open(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	for i, tc := range []struct{ method, local string }{
		{"password", "127.0.0.1:22"}, {"telnet/password", "[::1]:23"},
		{"http/visit", "127.0.0.1:80"}, {"http/visit", "127.0.0.1:3000"},
		{"https/visit", "[::1]:443"}, {"pgsql/postgres", "127.0.0.1:5432"},
		{"docker/api", "127.0.0.1:2375"}, {"password", "malformed"},
	} {
		sensor := string(rune('a' + i))
		bundle := &ingest.SessionBundle{
			SID: sensor, Sensor: sensor, AuthMethod: tc.method, LocalAddr: tc.local,
			RemoteIP: sensor, StartTime: now.Add(time.Duration(i) * time.Minute), EndTime: now.Add(time.Duration(i)*time.Minute + time.Second),
			Events: []ingest.Event{{Kind: "cmd", Input: "uname -a", TS: now}},
		}
		if _, _, err := st.IngestSession(ctx, bundle); err != nil {
			t.Fatal(err)
		}
	}
	bots, err := st.ListPersonalitiesPage(ctx, "newest", 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(bots) != 1 {
		t.Fatalf("got %d personalities, want one", len(bots))
	}
	want := []string{"docker", "http", "http/3000", "https", "postgresql", "ssh", "telnet"}
	if !slices.Equal(bots[0].Protocols, want) {
		t.Fatalf("protocols = %v, want %v", bots[0].Protocols, want)
	}
}
