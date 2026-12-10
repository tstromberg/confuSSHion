package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
	"github.com/tstromberg/confuSSHion/pkg/env/plan9"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/personality"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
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
	first, rotAt, err := resolveStartupPersona(ctx, st, "random", "", interval, t0)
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
	second, rotAt2, err := resolveStartupPersona(ctx, st, "random", "", interval, t0.Add(40*time.Hour))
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
	third, rotAt3, err := resolveStartupPersona(ctx, st, "random", "", interval, t0.Add(81*time.Hour))
	if err != nil {
		t.Fatalf("overdue resolveStartupPersona: %v", err)
	}
	if third == first || !isValidPersona(third) {
		t.Errorf("overdue rotation got %q (prev %q)", third, first)
	}
	if !rotAt3.IsZero() {
		t.Errorf("expected zero rotatedAt on overdue rotation, got %v", rotAt3)
	}

	// 4. Concrete deploy (--dist=openwrt --rotate=80h), live rotation to plan9,
	//    then reboot with SAME --dist=openwrt must preserve plan9; deploying a
	//    DIFFERENT --dist=fedora must switch immediately to fedora.
	if _, _, err := st.SyncPersonaState(ctx, "plan9"); err != nil {
		t.Fatal(err)
	}
	writeConfiguredDist(ctx, st, "openwrt")
	writeRotatedAt(ctx, st, t0)

	kept, rotKept, err := resolveStartupPersona(ctx, st, "openwrt", "", interval, t0.Add(10*time.Hour))
	if err != nil {
		t.Fatalf("reboot with same configured dist: %v", err)
	}
	if kept != "plan9" || !rotKept.Equal(t0) {
		t.Errorf("reboot with same configured dist got (%q, %v), want (plan9, %v)", kept, rotKept, t0)
	}

	switched, rotSwitched, err := resolveStartupPersona(ctx, st, "fedora", "", interval, t0.Add(10*time.Hour))
	if err != nil {
		t.Fatalf("explicit deploy to new dist: %v", err)
	}
	if switched != "fedora" || !rotSwitched.IsZero() {
		t.Errorf("explicit deploy to fedora got (%q, %v), want (fedora, zero)", switched, rotSwitched)
	}
}

func TestLinuxPoolRotationStaysOnLinux(t *testing.T) {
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
	first, _, err := resolveStartupPersona(ctx, st, "random", "linux", time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatalf("resolveStartupPersona: %v", err)
	}
	if !isLinuxPersona(first) {
		t.Fatalf("random linux startup picked %q", first)
	}

	for _, name := range linuxPersonas {
		if !isValidPersona(name) {
			t.Errorf("linux persona %q is not in allPersonas", name)
		}
	}
	seen := map[string]int{}
	for range 200 {
		got, err := pickRandomPersona("ubuntu-amd64", "linux")
		if err != nil {
			t.Fatalf("pickRandomPersona: %v", err)
		}
		if got == "ubuntu-amd64" || !isLinuxPersona(got) {
			t.Fatalf("linux pool returned %q", got)
		}
		seen[got]++
	}
	if len(seen) < 3 {
		t.Fatalf("linux pool collapsed to %v", seen)
	}

	winFirst, _, err := resolveStartupPersona(ctx, st, "random", "windows", time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatalf("resolveStartupPersona(windows): %v", err)
	}
	if !slices.Contains(windowsPersonas, winFirst) {
		t.Fatalf("random windows startup picked %q", winFirst)
	}
	for _, name := range windowsPersonas {
		if !isValidPersona(name) {
			t.Errorf("windows persona %q is not in allPersonas", name)
		}
	}
	seenWin := map[string]int{}
	for range 200 {
		got, err := pickRandomPersona("windows11", "windows")
		if err != nil {
			t.Fatalf("pickRandomPersona(windows): %v", err)
		}
		if got == "windows11" || !slices.Contains(windowsPersonas, got) {
			t.Fatalf("windows pool returned %q", got)
		}
		seenWin[got]++
	}
	if len(seenWin) != len(windowsPersonas)-1 {
		t.Fatalf("windows pool collapsed to %v", seenWin)
	}
	if _, err := pickRandomPersona("", "beos"); err == nil {
		t.Fatal("expected unknown persona pool to fail")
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

func TestLiveRotationToSolarisDropsStaleHostKeys(t *testing.T) {
	ctx := t.Context()
	tmpDir := t.TempDir()
	p9Env, err := plan9.New(nil, plan9.Config{})
	if err != nil {
		t.Fatal(err)
	}
	solNodes := map[string]*vfs.Node{
		"/":    {Mode: os.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/etc": {Mode: os.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/var": {Mode: os.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/tmp": {Mode: os.ModeDir | 0o1777, Owner: "root", Group: "root"},
		"/dev": {Mode: os.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr": {Mode: os.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/opt": {Mode: os.ModeDir | 0o755, Owner: "root", Group: "root"},
	}
	solEnv, err := solaris11.New(solNodes, solaris11.Config{})
	if err != nil {
		t.Fatalf("solaris11.New: %v", err)
	}

	deck := holodeck.New(holodeck.Config{
		Env:          p9Env,
		AuthBehavior: holodeck.AuthFirst,
		AuthDelay:    false,
		NodeConfig:   personality.NodeConfig{OS: "plan9"},
	})
	baseKeyPath := filepath.Join(tmpDir, "ssh_host_rsa_key")
	sshState := newSSHPersonaState(p9Env)
	srv, err := buildSSHServerWithState(deck, sshState, personaHostKeyPath(baseKeyPath, "plan9", true))
	if err != nil {
		t.Fatalf("buildSSHServerWithState: %v", err)
	}
	ln := newPipeListener()
	go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
	t.Cleanup(func() { closeQuietly(srv) })

	rotator := &personaRotator{
		deck:        deck,
		srv:         srv,
		sshState:    sshState,
		baseKeyPath: baseKeyPath,
		current:     "plan9",
		rotatedAt:   time.Now().UTC().Add(-80 * time.Hour),
		interval:    80 * time.Hour,
		loader: func(_ context.Context, _ string) (env.Persona, func() error, error) {
			return solEnv, nil, nil
		},
	}
	if err := rotator.rotateOnce(ctx); err != nil {
		t.Fatalf("rotateOnce to solaris11: %v", err)
	}

	// Requesting ONLY ssh-ed25519 must fail because Solaris 11 only serves RSA/DSA.
	if _, edErr := ln.dialSSH(&gossh.ClientConfig{
		User:              "root",
		Auth:              []gossh.AuthMethod{gossh.Password("pass")},
		HostKeyAlgorithms: []string{gossh.KeyAlgoED25519},
		HostKeyCallback:   gossh.InsecureIgnoreHostKey(),
		Timeout:           3 * time.Second,
	}); edErr == nil {
		t.Errorf("solaris11 accepted ssh-ed25519 after rotating from plan9; stale host key leaked")
	}
	// Requesting ssh-rsa must succeed with Solaris 11 banner.
	c, err := ln.dialSSH(&gossh.ClientConfig{
		User:              "root",
		Auth:              []gossh.AuthMethod{gossh.Password("pass")},
		HostKeyAlgorithms: []string{gossh.KeyAlgoRSA},
		HostKeyCallback:   gossh.InsecureIgnoreHostKey(),
		Timeout:           5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial solaris11 with ssh-rsa after rotation: %v", err)
	}
	defer closeQuietly(c)
	if got := string(c.ServerVersion()); got != solaris11.DefaultSSHBanner {
		t.Errorf("solaris11 banner = %q, want %q", got, solaris11.DefaultSSHBanner)
	}
}

func TestWorkstationStartupAliases(t *testing.T) {
	for _, tc := range []struct {
		name, alias string
		telnet      bool
	}{
		{"macos", "osx", false},
		{"rhapsody", "rhapsodyos", true},
		{"nextstep", "nextstep33", true},
		{"irix", "sgi", true},
		{"unixware", "uw7", true},
		{"raspios", "raspberry-pi-os", true},
		{"dragonflybsd", "dfly", true},
		{"hurd", "gnu-hurd", true},
		{"wolfi", "chainguard", false},
		{"endeavouros", "galadriel", true},
		{"nixos", "minas-tirith", true},
		{"debian-amd64", "gandalf", true},
		{"netlink-gpon", "gpon", true},
		{"hisilicon-dvr", "hisilicon", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !isValidPersona(tc.name) || canonicalPersona(tc.alias) != tc.name {
				t.Fatal("missing rotation registration")
			}
			p, err := loadSyntheticPersona(tc.alias, nil)
			if err != nil {
				t.Fatal(err)
			}
			if p == nil || p.Info().Name != tc.name || p.Info().SupportsTelnet() != tc.telnet {
				t.Fatalf("startup returned %#v", p)
			}
			legacy := personality.New(personality.NodeConfig{OS: tc.name})
			if legacy == nil || legacy.Arch() != p.Info().Arch || legacy.Hostname() != p.Info().Hostname {
				t.Fatalf("legacy metadata diverges for %s", tc.name)
			}
		})
	}
}
