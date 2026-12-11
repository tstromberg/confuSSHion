package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/personality"
	"github.com/tstromberg/confuSSHion/pkg/store"
)

// TestShutdown checks that a stopping honeypot waits for a session that ends
// during the drain, disconnects one that does not, and that both are saved
// with an end time, so the shipper uploads them.
func TestShutdown(t *testing.T) {
	for _, tc := range []struct {
		name    string
		leaveIn time.Duration // when the client logs out; 0 stays connected
		drain   time.Duration
		maxStop time.Duration // how long shutdown may take
	}{
		{name: "logs out during drain", leaveIn: 200 * time.Millisecond, drain: 10 * time.Second, maxStop: 3 * time.Second},
		{name: "disconnected at deadline", drain: 300 * time.Millisecond, maxStop: 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			st, err := store.Open(ctx, filepath.Join(t.TempDir(), "honeypot.db"))
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			t.Cleanup(func() { closeQuietly(st) })
			persona, err := netbsdvax.New(nil, netbsdvax.Config{})
			if err != nil {
				t.Fatal(err)
			}
			deck := holodeck.New(holodeck.Config{
				Store:        st,
				Env:          persona,
				AuthBehavior: holodeck.AuthFirst,
				NodeConfig:   personality.NodeConfig{OS: "netbsd-vax"},
			})
			sshState := newSSHPersonaState(persona)
			srv, err := buildSSHServerWithState(deck, sshState, filepath.Join(t.TempDir(), "ssh_host_rsa_key"))
			if err != nil {
				t.Fatalf("buildSSHServerWithState: %v", err)
			}
			ln := newPipeListener()
			go func() { _ = srv.Serve(ln) }() //nolint:errcheck // ends with shutdown

			cfg := &gossh.ClientConfig{
				User:            "root",
				Auth:            []gossh.AuthMethod{gossh.Password("pass123")},
				HostKeyCallback: gossh.InsecureIgnoreHostKey(),
				Timeout:         5 * time.Second,
			}
			client, err := ln.dialSSH(cfg)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer closeQuietly(client)
			sess, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			stdin, err := sess.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := sess.Shell(); err != nil {
				t.Fatalf("shell: %v", err)
			}
			if _, err := stdin.Write([]byte("uname -a\n")); err != nil {
				t.Fatal(err)
			}
			if tc.leaveIn > 0 {
				time.AfterFunc(tc.leaveIn, func() { closeQuietly(client) })
			}

			serving, cancel := context.WithCancel(ctx)
			start := time.Now()
			shutdown(cancel, srv, nil, sshState, deck, tc.drain)
			took := time.Since(start)

			if took > tc.maxStop {
				t.Errorf("shutdown took %s, want at most %s", took, tc.maxStop)
			}
			if tc.leaveIn > 0 && took < tc.leaveIn {
				t.Errorf("shutdown took %s, returned before the client left at %s", took, tc.leaveIn)
			}
			if serving.Err() == nil {
				t.Error("shutdown left the serving context running")
			}
			if n := sshState.openConns(); n != 0 {
				t.Errorf("%d connections still open after shutdown", n)
			}
			if _, err := ln.dialSSH(cfg); err == nil {
				t.Error("dial after shutdown succeeded, want refused")
			}
			if open, err := st.EndOpenSessions(ctx); err != nil || open != 0 {
				t.Errorf("sessions left open after shutdown = %d, %v; want 0", open, err)
			}
			if sids, err := st.ListUnsyncedSessions(ctx, 10); err != nil || len(sids) != 1 {
				t.Errorf("sessions ready to upload = %v, %v; want 1", sids, err)
			}
		})
	}
}
