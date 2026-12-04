package mount

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// load writes a mount table, with IMG standing for the test image, and
// loads it.
func load(t *testing.T, table string) (*Tree, error) {
	t.Helper()
	img, err := filepath.Abs("../diskimage/testdata/tree.iso")
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "base.mounts")
	if err := os.WriteFile(name, []byte(strings.ReplaceAll(table, "IMG", img)), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := Load(name)
	if err == nil {
		t.Cleanup(func() {
			if err := tree.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	return tree, err
}

func TestLoad(t *testing.T) {
	tree, err := load(t, `# a comment

IMG /tree     /
IMG /tree/etc /deep
IMG /tree/etc /etc/abs
hide /etc/shadow
hide /deep/level0/level1/level2
hide /no/such/path
`)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	base, err := vfs.NewBase(tree.Nodes)
	if err != nil {
		t.Fatalf("NewBase() error = %v", err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "0"}

	for _, p := range []string{"/etc/shadow", "/deep/level0/level1/level2", "/deep/level0/level1/level2/level3"} {
		if _, err := fsys.Lstat(p); !errors.Is(err, vfs.ErrNotExist) {
			t.Errorf("Lstat(%s) error = %v, want ErrNotExist after hide", p, err)
		}
	}
	for _, p := range []string{
		"/etc/passwd",
		"/deep/passwd",        // merged into an existing directory
		"/deep/level0/level1", // which keeps what it had
		"/etc/abs/shadow",     // a directory replacing a link
	} {
		if _, err := fsys.Stat(p); err != nil {
			t.Errorf("Stat(%s) error = %v", p, err)
		}
	}

	// Owners are named from /etc/passwd; there is no /etc/group.
	if n, err := fsys.Stat("/etc/su"); err != nil || n.Owner != "root" || n.Group != "bin" && n.Group != "2" {
		t.Errorf("Stat(/etc/su) = %s:%s, %v", n.Owner, n.Group, err)
	}

	want, err := os.ReadFile("../diskimage/testdata/passwd")
	if err != nil {
		t.Fatal(err)
	}
	if err := fsys.Rename("/etc/passwd", "/deep/moved"); err != nil {
		t.Fatalf("Rename() error = %v", err)
	}
	if err := fsys.WriteFile("/deep/moved", []byte("more\n"), 0o644, true); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	got, err := fsys.ReadFile("/deep/moved")
	if err != nil || string(got) != string(want)+"more\n" {
		t.Errorf("moved and appended file = %q, %v", got, err)
	}
}

func TestLoadReplacesDirectory(t *testing.T) {
	tree, err := load(t, `IMG /tree/etc         /
IMG /tree/deep/level0 /passwd
IMG /tree/etc         /
`)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if n := tree.Nodes["/passwd"]; n == nil || !n.Mode.IsRegular() {
		t.Errorf("/passwd = %+v, want a file", n)
	}
	if _, err := vfs.NewBase(tree.Nodes); err != nil {
		t.Errorf("NewBase() error = %v; entries were left under a file", err)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct{ table, want string }{
		{"IMG /tree\n", ":1: want an image"},
		{"hide\n", ":1: want an image"},
		{"# ok\nnope.iso / /\n", ":2: open"},
		{"IMG /nope /\n", "no such directory"},
		{"IMG /tree /usr\n", "nothing is mounted on /"},
		{"", "nothing is mounted on /"},
	}
	for _, tt := range tests {
		if _, err := load(t, tt.table); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("Load(%q) error = %v, want it to contain %q", tt.table, err, tt.want)
		}
	}
}

// TestSolaris checks images made by hacks/import-solaris11.py. It runs when
// CONFUSSHION_BASE names their mount table.
func TestSolaris(t *testing.T) {
	table := os.Getenv("CONFUSSHION_BASE")
	if table == "" {
		t.Skip("CONFUSSHION_BASE is not set")
	}
	start := time.Now()
	tree, err := Load(table)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	defer tree.Close() //nolint:errcheck // read only
	base, err := vfs.NewBase(tree.Nodes)
	if err != nil {
		t.Fatalf("NewBase() error = %v", err)
	}
	t.Logf("loaded %d entries in %v", len(tree.Nodes), time.Since(start))
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}

	for p, want := range map[string]string{
		"/etc/release":      "Oracle Solaris 11.2 SPARC",
		"/etc/passwd":       "root:x:0:0:Super-User:/root:/usr/bin/bash",
		"/bin/ls":           "\x7fELF",
		"/bin/bash":         "\x7fELF",
		"/usr/lib/ssh/sshd": "\x7fELF",
	} {
		start := time.Now()
		data, err := fsys.ReadFile(p)
		if err != nil || !strings.Contains(string(data), want) {
			t.Errorf("ReadFile(%s) = %d bytes, %v; want it to contain %q", p, len(data), err, want)
			continue
		}
		t.Logf("read %s (%d bytes) in %v", p, len(data), time.Since(start))
	}

	for p, n := range tree.Nodes {
		if strings.Contains(n.Target, "mnt/misc") {
			t.Errorf("%s still points into the installer's tree: %s", p, n.Target)
		}
	}
	for _, p := range []string{"/.autoinstall", "/jack"} {
		if _, err := fsys.Lstat(p); !errors.Is(err, vfs.ErrNotExist) {
			t.Errorf("Lstat(%s) error = %v, want ErrNotExist", p, err)
		}
	}
	for _, p := range []string{"/", "/usr", "/var", "/etc", "/usr/bin/ls", "/var/adm"} {
		n, err := fsys.Lstat(p)
		if err != nil {
			t.Errorf("Lstat(%s) error = %v", p, err)
			continue
		}
		t.Logf("%-12s %v %s:%s %d %s", p, n.Mode, n.Owner, n.Group, n.Size, n.MTime.Format(time.DateOnly))
	}
}
