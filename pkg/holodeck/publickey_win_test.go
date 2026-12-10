package holodeck

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/windows11"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	gossh "golang.org/x/crypto/ssh"
)

func TestAuthorizedKeysUserWindowsPaths(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		{"/C/Users/mreed/.ssh/authorized_keys", "mreed"},
		{"/c/users/ops/.ssh/authorized_keys", "ops"},
		{"/C/users/default/.ssh/authorized_keys", "Administrator"},
		{"/C/Documents and Settings/ops/.ssh/authorized_keys", "ops"},
		{"/C/Documents and Settings/Administrator/.ssh/authorized_keys", "Administrator"},
		{"/C/WINNT/Profiles/ops/.ssh/authorized_keys", "ops"},
		{"/C/WINNT/system32/.ssh/authorized_keys", "Administrator"},
		{"/C/WINNT35/system32/.ssh/authorized_keys", "Administrator"},
		{"/C/ProgramData/ssh/administrators_authorized_keys", "Administrator"},
	}
	for _, tc := range cases {
		if got := authorizedKeysUser(tc.path); got != tc.want {
			t.Errorf("authorizedKeysUser(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestWindowsPlantedAuthorizedKeys(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sshPub, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	keyLine := gossh.MarshalAuthorizedKey(sshPub)
	canonical := strings.TrimSpace(string(keyLine))

	win11Env, err := windows11.New(nil, windows11.Config{})
	if err != nil {
		t.Fatalf("windows11.New: %v", err)
	}
	h := New(Config{Env: win11Env})

	// Planting into administrators_authorized_keys authorizes both Administrator and ops,
	// but NOT non-admin mreed.
	h.syncPlantedKeys(t.Context(), "198.51.100.10", "/C/ProgramData/ssh/administrators_authorized_keys",
		&vfs.Node{Mode: 0o664, Data: keyLine}, false)

	if !h.hasPlantedKey(t.Context(), "Administrator", canonical) {
		t.Errorf("expected Administrator to match administrators_authorized_keys")
	}
	if !h.hasPlantedKey(t.Context(), "ops", canonical) {
		t.Errorf("expected ops (Administrators group) to match administrators_authorized_keys")
	}
	if h.hasPlantedKey(t.Context(), "mreed", canonical) {
		t.Errorf("expected non-admin mreed NOT to match administrators_authorized_keys")
	}

	// XP Documents and Settings path authorizes the matching user.
	xpEnv, err := windows11.NewXP(nil, windows11.Config{})
	if err != nil {
		t.Fatalf("NewXP: %v", err)
	}
	hXP := New(Config{Env: xpEnv})
	hXP.syncPlantedKeys(t.Context(), "198.51.100.11", "/C/Documents and Settings/ops/.ssh/authorized_keys",
		&vfs.Node{Mode: 0o600, Data: keyLine}, false)
	if !hXP.hasPlantedKey(t.Context(), "ops", canonical) {
		t.Errorf("expected XP ops to match Documents and Settings authorized_keys")
	}
	if hXP.hasPlantedKey(t.Context(), "Administrator", canonical) {
		t.Errorf("expected XP Administrator NOT to match ops authorized_keys")
	}
}
