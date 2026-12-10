package main

import (
	"io/fs"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// nonUnixPersonas have no /dev: their shells use NUL, NLA0: or \DEV\NUL.
var nonUnixPersonas = map[string]bool{
	"windows11":           true,
	"windows-xp":          true,
	"windows-server-2022": true,
	"windows-server-2025": true,
	"windows-311":         true,
	"windows-95":          true,
	"windows-nt-351":      true,
	"windows-nt-40":       true,
	"openvms":             true,
	"arcaos":              true,
	"multics":             true,
}

// TestEveryUnixHasDevNull checks that /dev/null on every UNIX-like persona is
// a world-writable character device that discards what is written to it.
// Bots redirect through it constantly; without the node a redirect fails, and
// a later write creates a regular file that reads back what was written.
func TestEveryUnixHasDevNull(t *testing.T) {
	solaris := testPersonas(t)["solaris11"] // the only persona that requires a base tree
	for _, dist := range allPersonas {
		if nonUnixPersonas[dist] {
			continue
		}
		t.Run(dist, func(t *testing.T) {
			if dist == "solaris11" {
				checkDevNull(t, solaris)
				return
			}
			persona, err := loadSyntheticPersona(dist, nil)
			if err != nil {
				t.Fatalf("loadSyntheticPersona(%q): %v", dist, err)
			}
			if persona == nil {
				persona, err = buildTreePersona(dist, nil, nil)
				if err != nil {
					t.Fatalf("buildTreePersona(%q): %v", dist, err)
				}
			}
			checkDevNull(t, persona)
		})
	}
}

func checkDevNull(t *testing.T, persona env.Persona) {
	t.Helper()
	// An unprivileged user, so that the permission bits are tested too.
	fsys := &vfs.FS{Base: persona.Info().Base, Over: vfs.NewOverlay(nil), User: "nobody", Group: "nobody"}
	node, err := fsys.Stat("/dev/null")
	if err != nil {
		t.Fatalf("stat /dev/null: %v", err)
	}
	if want := fs.ModeDevice | fs.ModeCharDevice; node.Mode&want != want {
		t.Errorf("/dev/null mode = %v, want a character device", node.Mode)
	}
	if perm := node.Mode.Perm(); perm&0o666 != 0o666 {
		t.Errorf("/dev/null permissions = %v, want rw for everyone", perm)
	}
	if err := fsys.WriteFile("/dev/null", []byte("leak"), 0o644, false); err != nil {
		t.Errorf("write /dev/null: %v", err)
	}
	if data, err := fsys.ReadFile("/dev/null"); err != nil || len(data) != 0 {
		t.Errorf("read /dev/null after write = %q, %v; want empty", data, err)
	}
}
