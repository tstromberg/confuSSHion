package dragonflybsd

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestDragonFlyBSDCommandsAndHAMMER2(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	info := e.Info()
	if info.Name != "dragonflybsd" || info.Arch != "x86_64" || !info.SupportsTelnet() {
		t.Fatalf("unexpected Info: %+v", info)
	}

	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &out
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected fallback for %q", p.Path)
		return 127
	}

	checks := []struct {
		cmd     string
		wantOut string
		wantRC  int
	}{
		{"uname -a", "DragonFly dfly-01 6.4-RELEASE", 0},
		{"uname -m", "x86_64", 0},
		{"sysctl -n kern.ostype", "DragonFly", 0},
		{"sysctl -n hw.ncpu", "8", 0},
		{"hammer2 pfs-list", "ROOT", 0},
		{"disklabel64 nvme0s1", "HAMMER2", 0},
		{"kldstat", "hammer2.ko", 0},
		{"swapinfo", "/dev/nvme0s1b", 0},
		{"sockstat -4l", ":22", 0},
		{"pkg info", "postgresql15-server", 0},
		{"df -h", "nvme0s1d@ROOT", 0},
		{"mount", "hammer2", 0},
		{"cat /etc/rc.conf", "ifconfig_igb0", 0},
		{"curl -s http://localhost/api/session/properties", "v0.40.4", 0},
	}
	for _, tc := range checks {
		out.Reset()
		errBuf.Reset()
		rc := sh.RunCommand(t.Context(), tc.cmd)
		if rc != tc.wantRC {
			t.Errorf("%q: rc=%d want %d (out=%q err=%q)", tc.cmd, rc, tc.wantRC, out.String(), errBuf.String())
		}
		if tc.wantOut != "" && !strings.Contains(out.String(), tc.wantOut) {
			t.Errorf("%q: out=%q, want substring %q", tc.cmd, out.String(), tc.wantOut)
		}
	}
}
