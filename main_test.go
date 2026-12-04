package main

import (
	"os"
	"path/filepath"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

func TestLoadOrCreateHostKey(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "ssh_host_rsa_key")

	s1, err := loadOrCreateHostKey(keyPath)
	if err != nil {
		t.Fatalf("first loadOrCreateHostKey() error = %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat host key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("host key perm = %o, want 0600", perm)
	}

	s2, err := loadOrCreateHostKey(keyPath)
	if err != nil {
		t.Fatalf("second loadOrCreateHostKey() error = %v", err)
	}
	fp1 := gossh.FingerprintSHA256(s1.PublicKey())
	fp2 := gossh.FingerprintSHA256(s2.PublicKey())
	if fp1 != fp2 {
		t.Errorf("host key fingerprint changed across reload: %s != %s", fp1, fp2)
	}
}

func TestResolveHostKeyPath(t *testing.T) {
	if got, err := resolveHostKeyPath("/var/lib/x/key", "", ""); err != nil || got != "/var/lib/x/key" {
		t.Errorf("explicit path = %q, %v", got, err)
	}
	if got, err := resolveHostKeyPath("", "/tmp/cache", ""); err != nil || got != "/tmp/cache/ssh_host_rsa_key" {
		t.Errorf("cache-dir path = %q, %v", got, err)
	}
	if got, err := resolveHostKeyPath("", "", ""); err != nil || filepath.Base(got) != "ssh_host_rsa_key" {
		t.Errorf("default path = %q, %v", got, err)
	}
}

func TestSystemdListenerInactive(t *testing.T) {
	t.Setenv("LISTEN_PID", "")
	t.Setenv("LISTEN_FDS", "")
	ln, err := systemdListener()
	if err != nil || ln != nil {
		t.Errorf("systemdListener() = %v, %v; want nil, nil", ln, err)
	}
}
