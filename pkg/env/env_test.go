package env

import (
	"errors"
	"io"
	"io/fs"
	"maps"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestLineReaderCRLFAndControls(t *testing.T) {
	// Bare \r (common from interactive SSH PTY clients), \r\n, \n, backspace,
	// Ctrl-C discard, and Ctrl-D EOF on an empty line.
	in := strings.NewReader("ver\rhostname\r\nwhoami\nabx\x7fc\rignored\x03next\r\x04trailing")
	lr := NewLineReader(in)

	want := []string{"ver", "hostname", "whoami", "abc", "next"}
	for i, w := range want {
		got, err := lr.ReadLine()
		if err != nil {
			t.Fatalf("ReadLine #%d: unexpected err %v (got %q)", i, err, got)
		}
		if got != w {
			t.Errorf("ReadLine #%d = %q, want %q", i, got, w)
		}
	}
	got, err := lr.ReadLine()
	if !errors.Is(err, io.EOF) || got != "" {
		t.Errorf("ReadLine after Ctrl-D = (%q, %v), want (\"\", io.EOF)", got, err)
	}
}

func TestResolveNumericOwners(t *testing.T) {
	nodes := map[string]*vfs.Node{
		"/etc":        {Mode: fs.ModeDir | 0o755, Owner: "0", Group: "0"},
		"/etc/passwd": {Mode: 0o644, Owner: "0", Group: "0", Data: []byte("root:*:0:0:Charlie &:/root:/bin/sh\ndeploy:*:1000:100:Deploy:/home/deploy:/bin/sh\n")},
		"/etc/group":  {Mode: 0o644, Owner: "0", Group: "0", Data: []byte("wheel:*:0:root\nusers:*:100:\n")},
		"/bin/ls":     {Mode: 0o555, Owner: "0", Group: "0", Size: 24576},
		"/home/a":     {Mode: 0o644, Owner: "1000", Group: "100"},
		"/home/b":     {Mode: 0o644, Owner: "9999", Group: "9999"},
		"/home/c":     {Mode: 0o644, Owner: "already", Group: "named"},
	}
	ResolveNumericOwners(nodes)

	if nodes["/bin/ls"].Owner != "root" || nodes["/bin/ls"].Group != "wheel" {
		t.Errorf("/bin/ls owner:group = %s:%s, want root:wheel", nodes["/bin/ls"].Owner, nodes["/bin/ls"].Group)
	}
	if nodes["/home/a"].Owner != "deploy" || nodes["/home/a"].Group != "users" {
		t.Errorf("/home/a owner:group = %s:%s, want deploy:users", nodes["/home/a"].Owner, nodes["/home/a"].Group)
	}
	if nodes["/home/b"].Owner != "9999" || nodes["/home/b"].Group != "9999" {
		t.Errorf("/home/b unknown IDs mutated to %s:%s", nodes["/home/b"].Owner, nodes["/home/b"].Group)
	}
	if nodes["/home/c"].Owner != "already" || nodes["/home/c"].Group != "named" {
		t.Errorf("/home/c named owner mutated to %s:%s", nodes["/home/c"].Owner, nodes["/home/c"].Group)
	}
}

func TestPasswordLocked(t *testing.T) {
	file := func(text string) *vfs.Node {
		return &vfs.Node{Mode: 0o600, Owner: "root", Group: "root", Data: []byte(text)}
	}
	dir := &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}
	for _, tc := range []struct {
		name   string
		nodes  map[string]*vfs.Node
		user   string
		field  string
		locked bool
	}{
		{"BSD master.passwd over /etc/passwd", map[string]*vfs.Node{
			"/etc/passwd":        file("root:*:0:0::/root:/bin/ksh\nadmin:*:1000:1000::/home/admin:/bin/ksh\n"),
			"/etc/master.passwd": file("root:$2b$10$abc:0:0::0:0::/root:/bin/ksh\nadmin:$2b$10$def:1000:1000::0:0::/home/admin:/bin/ksh\ndaemon:*:1:1::0:0::/root:/sbin/nologin\n"),
		}, "admin", "$2b$10$def", false},
		{"BSD locked", map[string]*vfs.Node{"/etc/master.passwd": file("daemon:*:1:1::0:0::/root:/sbin/nologin\n")}, "daemon", "*", true},
		{"Linux shadow !", map[string]*vfs.Node{
			"/etc/passwd": file("rgarcia:x:1001:1001::/home/rgarcia:/bin/bash\n"),
			"/etc/shadow": file("rgarcia:!$y$j9T$abc:19000:0:99999:7:::\n"),
		}, "rgarcia", "!$y$j9T$abc", true},
		{"Fedora !!", map[string]*vfs.Node{"/etc/shadow": file("bin:!!:19000::::::\n")}, "bin", "!!", true},
		{"UnixWare NP", map[string]*vfs.Node{"/etc/shadow": file("daemon:NP:6445::::::\n")}, "daemon", "NP", true},
		{"ULTRIX /etc/passwd", map[string]*vfs.Node{
			"/etc/passwd": file("root:k9mP2xQ7vL3wR:0:0::/:/bin/sh\ndaemon:*:1:1:daemon:/:\n"),
		}, "daemon", "*", true},
		{"ULTRIX hash", map[string]*vfs.Node{"/etc/passwd": file("ops:Jw4nR8tV2yA5b:101:15::/usr/users/ops:/bin/sh\n")}, "ops", "Jw4nR8tV2yA5b", false},
		{"AIX stanza", map[string]*vfs.Node{
			"/etc/passwd":          file("admin:!:208:1::/home/admin:/usr/bin/ksh\npostgres:!:213:213::/var/lib/pgsql:/usr/bin/ksh\n"),
			"/etc/security/passwd": file("admin:\n\tpassword = {ssha512}06$2b3c$x3Yz\n\tlastupdate = 1758326400\n"),
		}, "admin", "{ssha512}06$2b3c$x3Yz", false},
		{"AIX no stanza", map[string]*vfs.Node{
			"/etc/passwd":          file("postgres:!:213:213::/var/lib/pgsql:/usr/bin/ksh\n"),
			"/etc/security/passwd": file("admin:\n\tpassword = {ssha512}06$2b3c$x3Yz\n"),
		}, "postgres", "*", true},
		{"macOS Open Directory", map[string]*vfs.Node{
			"/etc/passwd": file("mara:*:501:20:Mara Ellis:/Users/mara:/bin/bash\n"), "/var/db": dir, "/var/db/dslocal": dir,
		}, "mara", "", false},
		{"unknown", map[string]*vfs.Node{"/etc/shadow": file("root:$6$x:1::::::\n")}, "ghost", "", false},
	} {
		nodes := map[string]*vfs.Node{"/": dir, "/etc": dir, "/etc/security": dir, "/var": dir}
		maps.Copy(nodes, tc.nodes)
		base, err := vfs.NewBase(nodes)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		if field, locked := PasswordLocked(fsys, tc.user); field != tc.field || locked != tc.locked {
			t.Errorf("%s: PasswordLocked(%q) = (%q, %t), want (%q, %t)", tc.name, tc.user, field, locked, tc.field, tc.locked)
		}
	}
}
