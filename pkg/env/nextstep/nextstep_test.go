package nextstep_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/nextstep"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func runCmd(t *testing.T, e *nextstep.Env, cmd string) (int, string, string) {
	t.Helper()
	fsys := &vfs.FS{Base: e.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	sh := shell.New(fsys, 200, "/", e.InitialEnv("root"))
	var out, errOut bytes.Buffer
	sh.Stdin, sh.Stdout, sh.Stderr, sh.Cmds = strings.NewReader(""), &out, &errOut, e.Commands()
	rc := sh.RunCommand(t.Context(), cmd)
	return rc, out.String(), errOut.String()
}

func TestNeXTSTEPPersonaSmoke(t *testing.T) {
	e, err := nextstep.New(nil, nextstep.Config{Hostname: "slab", IPv4: "10.33.0.40"})
	if err != nil {
		t.Fatalf("nextstep.New: %v", err)
	}
	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{"hostinfo", "MC680x0"},
		{"uname -a", "NEXTSTEP slab 3.3"},
		{"ps aux", "/etc/mach_init"},
		{"df", "/Projects"},
		{"cat /etc/fstab", "/dev/sd0a"},
		{"cat /etc/hostconfig", "HOSTNAME=slab"},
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
