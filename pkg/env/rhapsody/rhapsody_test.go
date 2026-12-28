package rhapsody_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/rhapsody"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func runCmd(t *testing.T, e *rhapsody.Env, cmd string) (int, string, string) {
	t.Helper()
	fsys := &vfs.FS{Base: e.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	sh := shell.New(fsys, 200, "/var/root", e.InitialEnv("root"))
	var out, errOut bytes.Buffer
	sh.Stdin, sh.Stdout, sh.Stderr, sh.Cmds = strings.NewReader(""), &out, &errOut, e.Commands()
	rc := sh.RunCommand(t.Context(), cmd)
	return rc, out.String(), errOut.String()
}

func TestRhapsodyPersonaSmoke(t *testing.T) {
	e, err := rhapsody.New(nil, rhapsody.Config{Hostname: "yellowbox", IPv4: "10.51.0.18"})
	if err != nil {
		t.Fatalf("rhapsody.New: %v", err)
	}
	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{"uname -a", "Rhapsody yellowbox 5.1"},
		{"hostinfo", "i386"},
		{"sw_vers", "5.1"},
		{"ps aux", "/sbin/mach_init"},
		{"df", "/private/var"},
		{"cat /etc/fstab", "/dev/sd0a"},
		{"cat /etc/hostconfig", "HOSTNAME=yellowbox"},
		{"ifconfig -a", "en0:"},
	} {
		rc, out, errOut := runCmd(t, e, tc.cmd)
		if rc != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%q => rc=%d out=%q err=%q, want substring %q", tc.cmd, rc, out, errOut, tc.want)
		}
	}
	rc, out, _ := runCmd(t, e, "cat /etc/shells")
	if rc != 0 || strings.Count(out, "/bin/sh") != 1 {
		t.Errorf("/etc/shells = %q (rc=%d), want single /bin/sh entry", out, rc)
	}
}
