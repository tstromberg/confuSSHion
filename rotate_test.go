package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
	"github.com/tstromberg/confuSSHion/pkg/env/plan9"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/personality"
	"github.com/tstromberg/confuSSHion/pkg/store"
	gossh "golang.org/x/crypto/ssh"
)

func TestResolveStartupPersonaPersistenceAndRotation(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, "")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})

	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	const interval = 80 * time.Hour

	// 1. First boot with --dist=random --rotate=80h picks a valid persona.
	first, rotAt, err := resolveStartupPersona(ctx, st, "random", interval, t0)
	if err != nil {
		t.Fatalf("first resolveStartupPersona: %v", err)
	}
	if !isValidPersona(first) {
		t.Fatalf("invalid picked persona %q", first)
	}
	if !rotAt.IsZero() {
		t.Errorf("expected zero rotatedAt on first boot, got %v", rotAt)
	}
	if _, _, err := st.SyncPersonaState(ctx, first); err != nil {
		t.Fatal(err)
	}
	writeRotatedAt(ctx, st, t0)

	// 2. Reboot at 40h keeps the exact same persona and preserves rotatedAt.
	second, rotAt2, err := resolveStartupPersona(ctx, st, "random", interval, t0.Add(40*time.Hour))
	if err != nil {
		t.Fatalf("reboot resolveStartupPersona: %v", err)
	}
	if second != first {
		t.Errorf("reboot at 40h changed persona %q -> %q", first, second)
	}
	if !rotAt2.Equal(t0) {
		t.Errorf("reboot rotatedAt = %v, want %v", rotAt2, t0)
	}

	// 3. Boot after 81h triggers rotation to a different persona.
	third, rotAt3, err := resolveStartupPersona(ctx, st, "random", interval, t0.Add(81*time.Hour))
	if err != nil {
		t.Fatalf("overdue resolveStartupPersona: %v", err)
	}
	if third == first || !isValidPersona(third) {
		t.Errorf("overdue rotation got %q (prev %q)", third, first)
	}
	if !rotAt3.IsZero() {
		t.Errorf("expected zero rotatedAt on overdue rotation, got %v", rotAt3)
	}
}

func TestNativeLivePersonaRotationE2E(t *testing.T) {
	ctx := t.Context()
	tmpDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmpDir, "honeypot.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})

	vaxEnv, err := netbsdvax.New(nil, netbsdvax.Config{})
	if err != nil {
		t.Fatal(err)
	}
	p9Env, err := plan9.New(nil, plan9.Config{})
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := st.SyncPersonaState(ctx, "netbsd-vax"); err != nil {
		t.Fatal(err)
	}
	deck := holodeck.New(holodeck.Config{
		Store:        st,
		Env:          vaxEnv,
		AuthBehavior: holodeck.AuthFirst,
		AuthDelay:    false,
		NodeConfig:   personality.NodeConfig{OS: "netbsd-vax"},
	})
	baseKeyPath := filepath.Join(tmpDir, "ssh_host_rsa_key")
	sshState := newSSHPersonaState(vaxEnv)
	srv, err := buildSSHServerWithState(deck, sshState, personaHostKeyPath(baseKeyPath, "netbsd-vax", true))
	if err != nil {
		t.Fatalf("buildSSHServerWithState: %v", err)
	}
	ln := newPipeListener()
	go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
	t.Cleanup(func() { closeQuietly(srv) })

	// 1. Connect before rotation: NetBSD banner, write file to /tmp overlay.
	c1, err := ln.dialSSH(&gossh.ClientConfig{
		User:            "root",
		Auth:            []gossh.AuthMethod{gossh.Password("pass123")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial before rotation: %v", err)
	}
	if got := string(c1.ServerVersion()); got != netbsdvax.DefaultSSHBanner {
		t.Errorf("pre-rotation banner = %q, want %q", got, netbsdvax.DefaultSSHBanner)
	}
	sess1, err := c1.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var out1 bytes.Buffer
	sess1.Stdout = &out1
	if err := sess1.Run("echo marker > /tmp/before_rotation && uname -s"); err != nil {
		t.Fatalf("pre-rotation exec: %v", err)
	}
	closeQuietly(sess1)
	if !strings.Contains(out1.String(), "NetBSD") {
		t.Fatalf("pre-rotation uname = %q, want NetBSD", out1.String())
	}
	// Keep c1 connected across rotation to verify active clients are disconnected cleanly.
	c1Closed := make(chan error, 1)
	go func() { c1Closed <- c1.Wait() }()

	// 2. Rotate live (in-process, zero restart) to Plan 9.
	prevClosed := false
	rotator := &personaRotator{
		st:          st,
		deck:        deck,
		srv:         srv,
		sshState:    sshState,
		baseKeyPath: baseKeyPath,
		current:     "netbsd-vax",
		rotatedAt:   time.Now().UTC().Add(-80 * time.Hour),
		interval:    80 * time.Hour,
		loader: func(_ context.Context, _ string) (env.Persona, func() error, error) {
			return p9Env, nil, nil
		},
	}
	rotator.swapCloser(func() error { prevClosed = true; return nil })
	if err := rotator.rotateOnce(ctx); err != nil {
		t.Fatalf("rotateOnce: %v", err)
	}
	select {
	case waitErr := <-c1Closed:
		if waitErr == nil {
			t.Errorf("expected non-nil disconnect error from c1.Wait()")
		}
	case <-time.After(3 * time.Second):
		t.Errorf("expected active SSH client c1 to be disconnected on personality swap")
	}
	if !prevClosed {
		t.Errorf("expected previous persona base images to be closed immediately after swap")
	}

	// Verify per-persona host key was created and old SQLite overlay was wiped.
	if _, err := os.Stat(personaHostKeyPath(baseKeyPath, "plan9", true)); err != nil {
		t.Errorf("plan9 host key missing: %v", err)
	}
	if nodes, err := st.LoadNodes(ctx, "netbsd-vax", "198.51.100.42"); err != nil || len(nodes) != 0 {
		t.Errorf("netbsd-vax overlay nodes after rotation = %v, %v; want empty", nodes, err)
	}

	// 3. Reconnect to the same server: Plan 9 banner, fresh auth (glenda), new OS filesystem!
	c2, err := ln.dialSSH(&gossh.ClientConfig{
		User:            "glenda",
		Auth:            []gossh.AuthMethod{gossh.Password("newpass")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial after rotation: %v", err)
	}
	defer closeQuietly(c2)
	if got := string(c2.ServerVersion()); got != plan9.DefaultSSHBanner {
		t.Errorf("post-rotation banner = %q, want %q", got, plan9.DefaultSSHBanner)
	}
	sess2, err := c2.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var out2, err2 bytes.Buffer
	sess2.Stdout = &out2
	sess2.Stderr = &err2
	if runErr := sess2.Run("cat /dev/sysname; echo ''; cat /tmp/before_rotation"); runErr == nil {
		t.Errorf("expected non-zero exit when reading missing /tmp/before_rotation")
	}
	closeQuietly(sess2)
	if !strings.Contains(out2.String(), "glenda") {
		t.Errorf("post-rotation /dev/sysname = %q, want glenda", out2.String())
	}
	if !strings.Contains(err2.String(), "does not exist") {
		t.Errorf("old /tmp/before_rotation leaked after rotation: out=%q err=%q", out2.String(), err2.String())
	}
}
