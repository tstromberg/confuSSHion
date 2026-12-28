package irix_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env/irix"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func runCmd(t *testing.T, e *irix.Env, cmd string) (int, string, string) {
	t.Helper()
	fsys := &vfs.FS{Base: e.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "sys"}
	sh := shell.New(fsys, 200, "/", e.InitialEnv("root"))
	var out, errOut bytes.Buffer
	sh.Stdin, sh.Stdout, sh.Stderr, sh.Cmds = strings.NewReader(""), &out, &errOut, e.Commands()
	rc := sh.RunCommand(t.Context(), cmd)
	return rc, out.String(), errOut.String()
}

func TestIRIXPersonaSmoke(t *testing.T) {
	e, err := irix.New(nil, irix.Config{Hostname: "o2-edit", IPv4: "10.65.30.32"})
	if err != nil {
		t.Fatalf("irix.New: %v", err)
	}
	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{"uname -a", "IRIX o2-edit 6.5"},
		{"uname -R", "6.5 6.5.30f"},
		{"hinv", "MIPS R5000"},
		{"ps -ef", "/etc/init"},
		{"df", "/shots"},
		{"cat /etc/fstab", "/dev/root"},
		{"cat /etc/sys_id", "o2-edit"},
		{"ifconfig -a", "ec0:"},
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
