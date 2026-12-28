package main

import (
	"archive/tar"
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
	gossh "golang.org/x/crypto/ssh"
)

func TestRouterAndWolfiUseSuppliedBaseImages(t *testing.T) {
	dir := t.TempDir()
	var image bytes.Buffer
	writer := tar.NewWriter(&image)
	binary := []byte("\x7fELF firmware test marker")
	for _, name := range []string{"bin/busybox", "usr/bin/busybox"} {
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(binary))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(binary); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rootfs.tar"), image.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	table := filepath.Join(dir, "base.mounts")
	if err := os.WriteFile(table, []byte("rootfs.tar / /\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ dist, path string }{
		{"netlink-gpon", "/bin/busybox"},
		{"hisilicon-dvr", "/bin/busybox"},
		{"wolfi", "/usr/bin/busybox"},
	} {
		t.Run(tc.dist, func(t *testing.T) {
			persona, closeImage, err := loadPersona(tc.dist, table)
			if err != nil {
				t.Fatal(err)
			}
			if closeImage == nil {
				t.Fatal("supplied base image was ignored")
			}
			t.Cleanup(func() {
				if err := closeImage(); err != nil {
					t.Error(err)
				}
			})
			fsys := &vfs.FS{Base: persona.Info().Base, Over: vfs.NewOverlay(nil), User: "root"}
			got, err := fsys.ReadFile(tc.path)
			if err != nil || !bytes.Equal(got, binary) {
				t.Fatalf("read %s = %d bytes, %v", tc.path, len(got), err)
			}
		})
	}
}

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
	sl, err := systemdListeners(22, 23, 5432, 6379, 6666, []int{80, 443})
	if err != nil || sl.ssh != nil || sl.telnet != nil || sl.web != nil {
		t.Errorf("systemdListeners() = %+v, %v; want none", sl, err)
	}
}

func TestParseWebPorts(t *testing.T) {
	got, err := parseWebPorts(8081, 443, "3000, 8000,18080:8080")
	want := map[int]int{8081: 80, 443: 443, 3000: 3000, 8000: 8000, 18080: 8080}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("parseWebPorts = %v, %v; want %v", got, err, want)
	}
	for _, bad := range []string{"x", "80:y", "0", "3000,3000", "70000"} {
		if _, err := parseWebPorts(0, 0, bad); err == nil {
			t.Errorf("parseWebPorts(%q) succeeded", bad)
		}
	}
}

func TestResolveAtomdriftToken(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("ATOMDRIFT_TOKEN", "")

	// Absent file and env returns empty without error.
	if got, err := resolveAtomdriftToken(""); err != nil || got != "" {
		t.Fatalf("absent token = %q, %v; want empty, nil", got, err)
	}

	tokDir := filepath.Join(home, ".tok")
	if err := os.MkdirAll(tokDir, 0o700); err != nil {
		t.Fatalf("mkdir .tok: %v", err)
	}
	defaultFile := filepath.Join(tokDir, "beamline-con")

	// Plain token with leading comment in ~/.tok/beamline-con.
	if err := os.WriteFile(defaultFile, []byte("# comment\n  file-tok-123  \n"), 0o600); err != nil {
		t.Fatalf("write beamline-con: %v", err)
	}
	if got, err := resolveAtomdriftToken(""); err != nil || got != "file-tok-123" {
		t.Fatalf("default file token = %q, %v; want file-tok-123", got, err)
	}

	// Base64-padded token ending in == is preserved intact.
	if err := os.WriteFile(defaultFile, []byte("dGVzdA==\n"), 0o600); err != nil {
		t.Fatalf("write base64 beamline-con: %v", err)
	}
	if got, err := resolveAtomdriftToken(""); err != nil || got != "dGVzdA==" {
		t.Fatalf("base64 default file token = %q, %v; want dGVzdA==", got, err)
	}

	// KEY=value format in ~/.tok/beamline-con extracts the value.
	if err := os.WriteFile(defaultFile, []byte("ATOMDRIFT_TOKEN=kv-tok==\n"), 0o600); err != nil {
		t.Fatalf("write kv beamline-con: %v", err)
	}
	if got, err := resolveAtomdriftToken(""); err != nil || got != "kv-tok==" {
		t.Fatalf("kv default file token = %q, %v; want kv-tok==", got, err)
	}

	// ATOMDRIFT_TOKEN env overrides ~/.tok/beamline-con.
	t.Setenv("ATOMDRIFT_TOKEN", "env-tok-456")
	if got, err := resolveAtomdriftToken(""); err != nil || got != "env-tok-456" {
		t.Fatalf("env token = %q, %v; want env-tok-456", got, err)
	}

	// Explicit file flag overrides both env and default file, and expands ~/.
	explicitFile := filepath.Join(home, "custom.tok")
	if err := os.WriteFile(explicitFile, []byte("explicit-tok-789\n"), 0o600); err != nil {
		t.Fatalf("write explicit token: %v", err)
	}
	if got, err := resolveAtomdriftToken("~/custom.tok"); err != nil || got != "explicit-tok-789" {
		t.Fatalf("explicit file token = %q, %v; want explicit-tok-789", got, err)
	}

	// Missing explicit file returns an error.
	if _, err := resolveAtomdriftToken(filepath.Join(home, "missing.tok")); err == nil {
		t.Fatal("missing explicit token file succeeded, want error")
	}
}
