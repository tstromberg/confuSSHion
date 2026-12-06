package netlinkgpon

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestNetlinkGPONPersona(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 500, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &out
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q (args=%v)", p.Path, p.Args)
		return 127
	}

	cases := []struct {
		cmd  string
		want string
	}{
		{"uname -a", "Linux GPON-ONU 3.18.21"},
		{"uname -m", "mips"},
		{"cat /proc/cpuinfo", "Realtek RTL9607C"},
		{"cat /proc/mtd", "rootfs"},
		{"cat /proc/mounts", "tmpfs /tmp tmpfs rw"},
		{"cat /etc/version", "Netlink HG323RGW"},
		{"ps", "/bin/boa"},
		{"netstat -tlnp", "214/boa"},
		{"ifconfig", "192.168.1.1"},
		{"flash get HW_MODEL", "Netlink HG323RGW"},
		{"omcicli", "O5 (Operation)"},
		{"busybox", "BusyBox v1.22.1"},
		{"id", "uid=0(root)"},
		{"ping -c 1 127.0.0.1", "0% packet loss"},
		{"which sh", "/bin/sh"},
		// /dev/null must be a device: redirecting into it must not create a
		// readable file in the session overlay.
		{"true </dev/null; echo leak >/dev/null; cat /dev/null | wc -c; echo ok", "0\nok\n"},
	}
	for _, tc := range cases {
		out.Reset()
		errBuf.Reset()
		code := sh.RunCommand(t.Context(), tc.cmd)
		if code != 0 || errBuf.String() != "" || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want substring %q", tc.cmd, code, out.String(), errBuf.String(), tc.want)
		}
	}

	// Verify 32-bit big-endian MIPS ELF passes CheckELF while x86_64 ELF fails.
	mipsELF := make([]byte, 24)
	copy(mipsELF, "\x7fELF\x01\x02\x01\x00")
	mipsELF[19] = 8 // EM_MIPS
	if msg := e.CheckELF(mipsELF, "./bot"); msg != "" {
		t.Errorf("valid MIPS ELF rejected: %q", msg)
	}
	x86ELF := make([]byte, 24)
	copy(x86ELF, "\x7fELF\x02\x01\x01\x00")
	x86ELF[18] = 62 // EM_X86_64
	if msg := e.CheckELF(x86ELF, "./bot"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("x86_64 ELF error = %q, want Exec format error", msg)
	}
}
