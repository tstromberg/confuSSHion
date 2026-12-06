package env

import (
	"errors"
	"io"
	"io/fs"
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
