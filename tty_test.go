package main

import (
	"strings"
	"testing"
)

// TestTerminalNames asks for the session's terminal, which each system names
// its own way and sshd puts in the environment.
func TestTerminalNames(t *testing.T) {
	t.Parallel()
	for dist, want := range map[string]string{
		"fedora": "/dev/pts/0", "freebsd-amd64": "/dev/pts/0", "netbsd-vax": "/dev/pts/0", "openbsd-arm64": "/dev/ttyp0",
		"ultrix": "/dev/ttyp0", "nextstep": "/dev/ttyp0", "irix": "/dev/ttyq0", "macos": "/dev/ttys000",
		"hurd": "/dev/ttyp0", "unicos": "/dev/ttyp004", "unixware": "/dev/pts/0",
		"haiku": "/dev/tt/p0", "zos": "/dev/ttyp0000", "aix": "/dev/pts/0", "ubuntu-amd64": "/dev/pts/0",
	} {
		t.Run(dist, func(t *testing.T) {
			t.Parallel()
			client, _ := dialPersona(t, dist, "root")
			sess, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			if err := sess.RequestPty("xterm", 24, 80, nil); err != nil {
				t.Fatal(err)
			}
			out, err := sess.CombinedOutput("tty; echo $SSH_TTY")
			if got := strings.Fields(string(out)); err != nil || len(got) != 2 || got[0] != want || got[1] != want {
				t.Errorf("printed %q (%v), want %s twice", out, err, want)
			}
		})
	}
}
