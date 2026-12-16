package holodeck

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestProvisionServiceAccount(t *testing.T) {
	text := func(s string) *vfs.Node {
		return &vfs.Node{Mode: 0o644, Owner: "root", Group: "root", Data: []byte(s), Size: int64(len(s))}
	}
	dir := &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/": dir, "/etc": dir, "/srv": dir,
		"/etc/passwd": text("root:x:0:0:root:/root:/bin/bash\nsshd:x:994:65534::/run/sshd:/usr/sbin/nologin\n"),
		"/etc/group":  text("root:x:0:\nsystemd-journal:x:999:\n"),
		"/etc/shadow": text("root:*:20000:0:99999:7:::\nsshd:!:20000::::::\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	root := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root", System: true}
	read := func(p string) string {
		t.Helper()
		data, err := root.ReadFile(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		return string(data)
	}

	// UID 994 belongs to sshd and GID 999 to a group, so the account takes
	// the next free system ID, as useradd --system would.
	portal := env.User{Name: "portal", Home: "/srv/portal", UID: 994, GID: 994}
	provisionServiceAccount(root, portal)
	if got := read("/etc/passwd"); !strings.Contains(got, "\nportal:x:998:998::/srv/portal:/usr/sbin/nologin\n") {
		t.Errorf("passwd =\n%s", got)
	}
	if got := read("/etc/group"); !strings.Contains(got, "portal:x:998:") {
		t.Errorf("group =\n%s", got)
	}
	if got := read("/etc/shadow"); !strings.Contains(got, "\nportal:*:") || !strings.Contains(got, "\nsshd:!:") {
		t.Errorf("shadow =\n%s", got)
	}
	if st, err := root.Stat("/srv/portal"); err != nil || !st.Mode.IsDir() || st.Owner != "portal" {
		t.Errorf("home = %+v, %v", st, err)
	}
	if _, err := root.Stat("/srv/portal/.bash_history"); err == nil {
		t.Error("service account got a shell history")
	}

	// A free UID is kept; a developer's login keeps its shell; a second
	// provisioning changes nothing.
	provisionServiceAccount(root, env.User{Name: "dev", Home: "/home/dev", Shell: "/bin/bash", UID: 1000, GID: 1000})
	provisionServiceAccount(root, env.User{Name: "portal", Home: "/elsewhere", UID: 500})
	got := read("/etc/passwd")
	if !strings.Contains(got, "\ndev:x:1000:1000::/home/dev:/bin/bash\n") || strings.Count(got, "\nportal:") != 1 {
		t.Errorf("passwd =\n%s", got)
	}
}

func TestProvisionUnixAccountInlineMD5Hash(t *testing.T) {
	text := func(s string) *vfs.Node {
		return &vfs.Node{Mode: 0o644, Owner: "root", Group: "root", Data: []byte(s), Size: int64(len(s))}
	}
	dir := &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/": dir, "/etc": dir, "/tmp": dir,
		"/etc/passwd": text("root:$1$hi3520d$k8N2pQ9xR4mV7wZ1bC5fT0:0:0:root:/root:/bin/sh\n"),
		"/etc/group":  text("root:x:0:root\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	root := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root", System: true}
	usr, home := provisionUnixAccount(root, env.User{Name: "azureuser", Shell: "/bin/sh"}, "azureuser")
	if home != "/tmp" || usr.Home != "/tmp" {
		t.Fatalf("home = (%q, %q), want /tmp", home, usr.Home)
	}
	raw, err := root.ReadFile("/etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "\nazureuser:$1$") || strings.Contains(string(raw), "\nazureuser:x:") {
		t.Errorf("expected inline $1$ MD5 hash in /etc/passwd when no /etc/shadow exists:\n%s", raw)
	}
}

func TestDetectHomeParentWorkstationDirs(t *testing.T) {
	dir := &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel"}
	for _, want := range []string{"/Users", "/usr/people"} {
		nodes := map[string]*vfs.Node{"/": dir, "/usr": dir, want: dir}
		base, err := vfs.NewBase(nodes)
		if err != nil {
			t.Fatal(err)
		}
		root := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel", System: true}
		if got := detectHomeParent(root); got != want {
			t.Errorf("detectHomeParent(%s) = %q, want %q", want, got, want)
		}
	}
}
