package vfs

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"
)

func testBase(t *testing.T) *Base {
	t.Helper()
	dir := func(mode fs.FileMode, owner string) *Node {
		return &Node{Mode: fs.ModeDir | mode, Owner: owner, Group: "sys", Size: 512}
	}
	b, err := NewBase(map[string]*Node{
		"/":             dir(0o755, "root"),
		"/etc":          dir(0o755, "root"),
		"/etc/motd":     {Mode: 0o644, Owner: "root", Data: []byte("Sun Microsystems Inc.\n")},
		"/etc/shadow":   {Mode: 0o400, Owner: "root", Data: []byte("root:x:6445::::::\n")},
		"/usr":          dir(0o755, "root"),
		"/usr/bin":      dir(0o755, "bin"),
		"/usr/bin/ls":   {Mode: 0o555, Owner: "bin", Size: 8, Source: strings.NewReader("EEEEEEEE")},
		"/bin":          {Mode: fs.ModeSymlink | 0o777, Owner: "root", Target: "./usr/bin"},
		"/tmp":          dir(0o777|fs.ModeSticky, "sys"),
		"/home":         dir(0o755, "root"),
		"/home/alice":   dir(0o755, "alice"),
		"/home/alice/x": {Mode: 0o644, Owner: "alice", Data: []byte("x")},
		"/loop":         {Mode: fs.ModeSymlink | 0o777, Target: "/loop"},
		"/dev":          dir(0o755, "root"),
		"/dev/null":     {Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, Owner: "root"},
	})
	if err != nil {
		t.Fatalf("NewBase() error = %v", err)
	}
	return b
}

func TestNewBaseRejectsOrphans(t *testing.T) {
	_, err := NewBase(map[string]*Node{
		"/":      {Mode: fs.ModeDir | 0o755},
		"/a/b/c": {Mode: 0o644},
	})
	if err == nil {
		t.Fatal("NewBase() accepted a path with no parent")
	}
}

func TestReadThroughBase(t *testing.T) {
	root := &FS{Base: testBase(t), Over: NewOverlay(nil), User: "root", Group: "root"}

	data, err := root.ReadFile("/bin/ls")
	if err != nil || string(data) != "EEEEEEEE" {
		t.Errorf("ReadFile(/bin/ls) = %q, %v; want the base content", data, err)
	}
	if rp, err := root.Real("/bin/ls"); err != nil || rp != "/usr/bin/ls" {
		t.Errorf("Real(/bin/ls) = %q, %v; want /usr/bin/ls", rp, err)
	}
	if n, err := root.Lstat("/bin"); err != nil || n.Mode&fs.ModeSymlink == 0 {
		t.Errorf("Lstat(/bin) = %v, %v; want a symbolic link", n.Mode, err)
	}
	if _, err := root.Stat("/loop"); !errors.Is(err, ErrLoop) {
		t.Errorf("Stat(/loop) error = %v, want ErrLoop", err)
	}
	if _, err := root.Stat("/etc/motd/x"); !errors.Is(err, ErrNotDir) {
		t.Errorf("Stat(/etc/motd/x) error = %v, want ErrNotDir", err)
	}
	if _, err := root.Stat("/../etc//motd"); err != nil {
		t.Errorf("Stat(/../etc//motd) error = %v", err)
	}
}

func TestPermissions(t *testing.T) {
	b := testBase(t)
	o := NewOverlay(nil)
	bob := &FS{Base: b, Over: o, User: "bob", Group: "staff"}

	if _, err := bob.ReadFile("/etc/shadow"); !errors.Is(err, ErrPerm) {
		t.Errorf("ReadFile(/etc/shadow) error = %v, want ErrPerm", err)
	}
	if err := bob.WriteFile("/etc/passwd", []byte("x"), 0o644, false); !errors.Is(err, ErrPerm) {
		t.Errorf("WriteFile(/etc/passwd) error = %v, want ErrPerm", err)
	}
	if err := bob.Remove("/etc/motd"); !errors.Is(err, ErrPerm) {
		t.Errorf("Remove(/etc/motd) error = %v, want ErrPerm", err)
	}
	if err := bob.Chmod("/etc/motd", 0o777); !errors.Is(err, ErrPerm) {
		t.Errorf("Chmod(/etc/motd) error = %v, want ErrPerm", err)
	}
	if err := bob.Chown("/tmp", "bob", ""); !errors.Is(err, ErrPerm) {
		t.Errorf("Chown() by a user error = %v, want ErrPerm", err)
	}
	if err := bob.WriteFile("/dev/null", []byte("gone"), 0, false); err != nil {
		t.Errorf("WriteFile(/dev/null) error = %v", err)
	}

	// The sticky bit stops bob removing alice's file in /tmp.
	alice := &FS{Base: b, Over: o, User: "alice", Group: "staff"}
	if err := alice.WriteFile("/tmp/a", []byte("a"), 0o666, false); err != nil {
		t.Fatalf("WriteFile(/tmp/a) error = %v", err)
	}
	if err := bob.Remove("/tmp/a"); !errors.Is(err, ErrPerm) {
		t.Errorf("Remove(/tmp/a) by bob error = %v, want ErrPerm", err)
	}
	if err := bob.WriteFile("/tmp/a", []byte("b"), 0o644, true); err != nil {
		t.Errorf("WriteFile(/tmp/a) by bob error = %v; the file is world-writable", err)
	}
	if err := alice.Remove("/tmp/a"); err != nil {
		t.Errorf("Remove(/tmp/a) by alice error = %v", err)
	}
}

func TestOverlay(t *testing.T) {
	b := testBase(t)
	o := NewOverlay(nil)
	root := &FS{Base: b, Over: o, User: "root", Group: "root"}

	steps := []struct {
		name string
		do   func() error
	}{
		{"mkdir", func() error { return root.Mkdir("/tmp/.x", 0o755) }},
		{"write", func() error { return root.WriteFile("/tmp/.x/bot", []byte("#!/bin/sh\n"), 0o644, false) }},
		{"append", func() error { return root.WriteFile("/tmp/.x/bot", []byte("id\n"), 0o644, true) }},
		{"chmod", func() error { return root.Chmod("/tmp/.x/bot", 0o755) }},
		{"symlink", func() error { return root.Symlink("/tmp/.x/bot", "/usr/bin/bot") }},
		{"remove base", func() error { return root.Remove("/etc/motd") }},
		{"rename base", func() error { return root.Rename("/usr/bin/ls", "/tmp/.x/ls") }},
	}
	for _, s := range steps {
		if err := s.do(); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
	}

	data, err := root.ReadFile("/usr/bin/bot")
	if err != nil || string(data) != "#!/bin/sh\nid\n" {
		t.Errorf("ReadFile(/usr/bin/bot) = %q, %v", data, err)
	}
	if n, err := root.Stat("/tmp/.x/bot"); err != nil || n.Mode.Perm() != 0o755 || n.Owner != "root" {
		t.Errorf("Stat(/tmp/.x/bot) = %+v, %v", n, err)
	}
	if data, err := root.ReadFile("/tmp/.x/ls"); err != nil || string(data) != "EEEEEEEE" {
		t.Errorf("renamed base file = %q, %v; want its content unchanged", data, err)
	}
	if _, err := root.Stat("/etc/motd"); !errors.Is(err, ErrNotExist) {
		t.Errorf("Stat(/etc/motd) after Remove error = %v, want ErrNotExist", err)
	}
	if names, err := root.ReadDir("/usr/bin"); err != nil || !slices.Equal(names, []string{"bot"}) {
		t.Errorf("ReadDir(/usr/bin) = %v, %v; want [bot]", names, err)
	}
	if names, err := root.ReadDir("/etc"); err != nil || !slices.Equal(names, []string{"shadow"}) {
		t.Errorf("ReadDir(/etc) = %v, %v; want [shadow]", names, err)
	}

	// A second overlay on the same base sees none of it.
	other := &FS{Base: b, Over: NewOverlay(nil), User: "root", Group: "root"}
	if _, err := other.Stat("/etc/motd"); err != nil {
		t.Errorf("other overlay Stat(/etc/motd) error = %v", err)
	}
	if _, err := other.Stat("/tmp/.x"); !errors.Is(err, ErrNotExist) {
		t.Errorf("other overlay Stat(/tmp/.x) error = %v, want ErrNotExist", err)
	}
}

func TestRemoveAndRename(t *testing.T) {
	root := &FS{Base: testBase(t), Over: NewOverlay(nil), User: "root", Group: "root"}

	tests := []struct {
		name string
		do   func() error
		want error
	}{
		{"non-empty dir", func() error { return root.Remove("/home/alice") }, ErrNotEmpty},
		{"root dir", func() error { return root.Remove("/") }, ErrInvalid},
		{"missing", func() error { return root.Remove("/nope") }, ErrNotExist},
		{"symlink not target", func() error { return root.Remove("/bin") }, nil},
		{"into itself", func() error { return root.Rename("/home", "/home/alice/h") }, ErrInvalid},
		{"onto dir", func() error { return root.Rename("/etc/motd", "/home") }, ErrIsDir},
		{"dir tree", func() error { return root.Rename("/home/alice", "/tmp/alice") }, nil},
		{"mkdir existing", func() error { return root.Mkdir("/tmp/alice", 0o755) }, ErrExist},
		{"missing parent", func() error { return root.WriteFile("/no/such/f", nil, 0o644, false) }, ErrNotExist},
		{"write dir", func() error { return root.WriteFile("/tmp", nil, 0o644, false) }, ErrIsDir},
	}
	for _, tt := range tests {
		if err := tt.do(); !errors.Is(err, tt.want) {
			t.Errorf("%s: error = %v, want %v", tt.name, err, tt.want)
		}
	}

	if _, err := root.Stat("/usr/bin/ls"); err != nil {
		t.Errorf("removing a symlink removed its target: %v", err)
	}
	if data, err := root.ReadFile("/tmp/alice/x"); err != nil || string(data) != "x" {
		t.Errorf("ReadFile(/tmp/alice/x) = %q, %v", data, err)
	}
	if _, err := root.Stat("/home/alice"); !errors.Is(err, ErrNotExist) {
		t.Errorf("Stat(/home/alice) after Rename error = %v, want ErrNotExist", err)
	}
}

func TestLimits(t *testing.T) {
	root := &FS{Base: testBase(t), Over: NewOverlay(nil), User: "root", Group: "root"}

	big := make([]byte, MaxBytes)
	if err := root.WriteFile("/tmp/big", big, 0o644, false); err != nil {
		t.Fatalf("WriteFile(MaxBytes) error = %v", err)
	}
	if err := root.WriteFile("/tmp/more", []byte("x"), 0o644, false); !errors.Is(err, ErrNoSpace) {
		t.Errorf("WriteFile() past MaxBytes error = %v, want ErrNoSpace", err)
	}
	if _, err := root.Stat("/tmp/more"); !errors.Is(err, ErrNotExist) {
		t.Errorf("a refused write left a file behind: %v", err)
	}
	if err := root.Remove("/tmp/big"); err != nil {
		t.Fatalf("Remove(/tmp/big) error = %v", err)
	}

	for i := range MaxNodes {
		if err := root.Mkdir("/tmp/d"+strings.Repeat("x", i), 0o755); err != nil {
			t.Fatalf("Mkdir #%d error = %v", i, err)
		}
	}
	if err := root.Mkdir("/tmp/one-too-many", 0o755); !errors.Is(err, ErrNoSpace) {
		t.Errorf("Mkdir() past MaxNodes error = %v, want ErrNoSpace", err)
	}
	// Changing a base node does not use up a node.
	if err := root.Chtimes("/etc/motd", time.Unix(0, 0)); err != nil {
		t.Errorf("Chtimes() on a base file at MaxNodes error = %v", err)
	}
}

// TestRepeatedPayloadFitsOverlay drops one payload under many names, as
// P2PInfect does on every visit, past what MaxBytes holds of full copies.
func TestRepeatedPayloadFitsOverlay(t *testing.T) {
	root := &FS{Base: testBase(t), Over: NewOverlay(nil), User: "root", Group: "root"}
	const size = 1_458_464
	payload := func(fill byte) []byte { return bytes.Repeat([]byte{fill}, size) }
	for i := range 2 * MaxBytes / size {
		p := fmt.Sprintf("/tmp/drop%d", i)
		if err := root.WriteFile(p, payload('a'), 0o644, false); err != nil {
			t.Fatalf("WriteFile(%s) error = %v", p, err)
		}
	}
	// Files that share content still change separately.
	if err := root.WriteFile("/tmp/drop0", []byte("b"), 0o644, true); err != nil {
		t.Fatal(err)
	}
	if data, err := root.ReadFile("/tmp/drop1"); err != nil || !bytes.Equal(data, payload('a')) {
		t.Errorf("appending to /tmp/drop0 changed /tmp/drop1: %d bytes, %v", len(data), err)
	}
	// Distinct content is still bounded.
	var err error
	for i := range MaxBytes/size + 1 {
		if err = root.WriteFile(fmt.Sprintf("/tmp/other%d", i), payload(byte(i)), 0o644, false); err != nil {
			break
		}
	}
	if !errors.Is(err, ErrNoSpace) {
		t.Errorf("distinct payloads past MaxBytes error = %v, want ErrNoSpace", err)
	}
}

func TestFullOverlayStillCapturesSample(t *testing.T) {
	var got []string
	over := NewOverlay(func(p string, data []byte, _ bool) { got = append(got, p+"="+string(data[:min(len(data), 8)])) })
	root := &FS{Base: testBase(t), Over: over, User: "root", Group: "root"}
	if err := root.WriteFile("/tmp/big", make([]byte, MaxBytes), 0o644, false); err != nil {
		t.Fatal(err)
	}
	got = nil
	if err := root.WriteFile("/tmp/bot", []byte("payload"), 0o644, false); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("WriteFile() on a full overlay error = %v, want ErrNoSpace", err)
	}
	if !slices.Equal(got, []string{"/tmp/bot=payload"}) {
		t.Errorf("samples = %q, want the refused payload", got)
	}
}

func TestOverlayHooksAndRestore(t *testing.T) {
	b := testBase(t)
	persisted := make(map[string]*Node)
	over := NewOverlay(nil)
	over.SetOnChange(func(p string, n *Node, removed bool) {
		if removed {
			delete(persisted, p)
			return
		}
		persisted[p] = n // nil marks whiteout
	})
	fsys := &FS{Base: b, Over: over, User: "root", Group: "root"}
	if err := fsys.WriteFile("/tmp/persist", []byte("saved"), 0o644, false); err != nil {
		t.Fatal(err)
	}
	if err := fsys.Remove("/etc/motd"); err != nil {
		t.Fatal(err)
	}

	// Restore into a brand-new overlay and verify both write and whiteout survived.
	restored := NewOverlay(nil)
	restored.Restore(persisted)
	fsys2 := &FS{Base: b, Over: restored, User: "root", Group: "root"}
	if data, err := fsys2.ReadFile("/tmp/persist"); err != nil || string(data) != "saved" {
		t.Errorf("restored /tmp/persist = %q, %v", data, err)
	}
	if _, err := fsys2.Stat("/etc/motd"); !errors.Is(err, ErrNotExist) {
		t.Errorf("restored whiteout /etc/motd = %v, want ErrNotExist", err)
	}
}

func TestSymlinkAndAppendLimits(t *testing.T) {
	root := &FS{Base: testBase(t), Over: NewOverlay(nil), User: "root", Group: "root"}

	if err := root.Symlink(strings.Repeat("a", maxPathBytes+1), "/tmp/huge-link"); !errors.Is(err, ErrInvalid) {
		t.Errorf("oversized Symlink error = %v, want ErrInvalid", err)
	}
	if err := root.WriteFile("/tmp/big", make([]byte, MaxBytes), 0o644, false); err != nil {
		t.Fatalf("WriteFile(MaxBytes) error = %v", err)
	}
	if err := root.WriteFile("/tmp/big", []byte("x"), 0o644, true); !errors.Is(err, ErrNoSpace) {
		t.Errorf("append past MaxBytes error = %v, want ErrNoSpace", err)
	}
	if err := root.Symlink("/etc/motd", "/tmp/link-at-full"); !errors.Is(err, ErrNoSpace) {
		t.Errorf("Symlink at MaxBytes error = %v, want ErrNoSpace", err)
	}
}

func TestChownNonRootSelfAllowed(t *testing.T) {
	b := testBase(t)
	over := NewOverlay(nil)
	user := &FS{Base: b, Over: over, User: "liqy", Group: "liqy"}
	if err := user.WriteFile("/tmp/owned", []byte("hi"), 0o600, false); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := user.Chown("/tmp/owned", "liqy", "liqy"); err != nil {
		t.Errorf("owner self-chown error = %v, want nil", err)
	}
	if err := user.Chown("/tmp/owned", "root", "liqy"); !errors.Is(err, ErrPerm) {
		t.Errorf("chown to root error = %v, want ErrPerm", err)
	}
	if err := user.Chown("/tmp/owned", "liqy", "wheel"); !errors.Is(err, ErrPerm) {
		t.Errorf("chown to foreign group error = %v, want ErrPerm", err)
	}
	if err := user.Chown("/etc/motd", "liqy", "liqy"); !errors.Is(err, ErrPerm) {
		t.Errorf("chown on root-owned file error = %v, want ErrPerm", err)
	}
}

type zeroSource struct{ header []byte }

func (z zeroSource) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	if off < int64(len(z.header)) {
		n = copy(p, z.header[off:])
	}
	clear(p[n:])
	return len(p), nil
}

func TestReadFileLimit(t *testing.T) {
	b, err := NewBase(map[string]*Node{
		"/":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/big": {Mode: 0o644, Owner: "root", Group: "root", Source: zeroSource{header: []byte("HDR!")}, Size: 512 << 20},
		"/txt": {Mode: 0o644, Owner: "root", Group: "root", Data: []byte("abcdef"), Size: 6},
	})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &FS{Base: b, Over: NewOverlay(nil), User: "root", Group: "root"}
	got, err := fsys.ReadFileLimit("/big", 16)
	if err != nil || len(got) != 16 || string(got[:4]) != "HDR!" {
		t.Fatalf("ReadFileLimit(/big, 16) = %q, %v", got, err)
	}
	got, err = fsys.ReadFileLimit("/txt", 3)
	if err != nil || string(got) != "abc" {
		t.Fatalf("ReadFileLimit(/txt, 3) = %q, %v", got, err)
	}
	got, err = fsys.ReadFileLimit("/txt", 0)
	if err != nil || string(got) != "abcdef" {
		t.Fatalf("ReadFileLimit(/txt, 0) = %q, %v", got, err)
	}
}

// TestSuperuserByRule checks that the overlay's superuser rule grants a
// differently named UID 0 account (IBM i QSECOFR) root's privilege, and only it.
func TestSuperuserByRule(t *testing.T) {
	b := testBase(t)
	o := NewOverlay(nil)
	secofr := &FS{Base: b, Over: o, User: "qsecofr", Group: "0"}
	bob := &FS{Base: b, Over: o, User: "bob", Group: "staff"}
	if secofr.Superuser() {
		t.Fatal("qsecofr is a superuser before any rule is set")
	}
	if _, err := secofr.ReadFile("/etc/shadow"); !errors.Is(err, ErrPerm) {
		t.Errorf("ReadFile(/etc/shadow) without a rule error = %v, want ErrPerm", err)
	}
	o.SetSuperuser(func(user string) bool { return user == "qsecofr" })
	if !secofr.Superuser() || bob.Superuser() {
		t.Fatalf("Superuser() = %t for qsecofr, %t for bob; want true, false", secofr.Superuser(), bob.Superuser())
	}
	if _, err := secofr.ReadFile("/etc/shadow"); err != nil {
		t.Errorf("ReadFile(/etc/shadow) as qsecofr error = %v", err)
	}
	if err := secofr.WriteFile("/etc/passwd", []byte("x"), 0o644, false); err != nil {
		t.Errorf("WriteFile(/etc/passwd) as qsecofr error = %v", err)
	}
	if err := secofr.Chown("/etc/motd", "bob", "staff"); err != nil {
		t.Errorf("Chown(/etc/motd) as qsecofr error = %v", err)
	}
	if err := bob.WriteFile("/etc/hosts", []byte("x"), 0o644, false); !errors.Is(err, ErrPerm) {
		t.Errorf("WriteFile(/etc/hosts) as bob error = %v, want ErrPerm", err)
	}
	if (*FS)(nil).Superuser() {
		t.Error("a nil view is a superuser")
	}
}

func TestBaseWithNodesBumpsParentMTime(t *testing.T) {
	old := time.Date(2022, time.March, 15, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2026, time.November, 21, 13, 27, 0, 0, time.UTC)
	orig, err := NewBase(map[string]*Node{
		"/":           {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: old},
		"/etc":        {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: old},
		"/etc/cron.d": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: old},
	})
	if err != nil {
		t.Fatal(err)
	}
	next, err := orig.WithNodes(map[string]*Node{
		"/etc/cron.d/docvault-sync": {Mode: 0o644, Owner: "root", Group: "root", MTime: newer, Data: []byte("x"), Size: 1},
		"/etc/sub/deep/file":        {Mode: 0o644, Owner: "root", Group: "root", MTime: newer, Data: []byte("y"), Size: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !orig.nodes["/etc/cron.d"].MTime.Equal(old) {
		t.Errorf("orig /etc/cron.d MTime mutated to %v", orig.nodes["/etc/cron.d"].MTime)
	}
	if !next.nodes["/etc/cron.d"].MTime.Equal(newer) {
		t.Errorf("next /etc/cron.d MTime = %v, want %v", next.nodes["/etc/cron.d"].MTime, newer)
	}
	if !next.nodes["/etc"].MTime.Equal(newer) {
		t.Errorf("next /etc MTime = %v, want %v (from synthesized /etc/sub)", next.nodes["/etc"].MTime, newer)
	}
}
