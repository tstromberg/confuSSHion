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
		{"uname -a", "DragonFly dfly-01.corp.local 6.4-RELEASE", 0},
		{"uname -m", "x86_64", 0},
		{"sysctl -n kern.ostype", "DragonFly", 0},
		{"sysctl -n hw.ncpu", "8", 0},
		{"hammer2 pfs-list", "ROOT", 0},
		{"disklabel64 nvme0s1", "HAMMER2", 0},
		{"kldstat", "hammer2.ko", 0},
		{"swapinfo", "/dev/nvme0s1b", 0},
		{"sockstat -4l", ":22", 0},
		{"pkg info", "postgresql15-server", 0},
		{"df -h", "/dev/serno/S4P2NF0M318417.s1d@BUILD", 0},
		{"df -h", "8.0G", 0},
		{"hostname", "dfly-01.corp.local", 0},
		{"ls -l /etc/rc.conf", "-rw-r--r-- 1 root     wheel", 0},
		{"stat -f %Su:%Sg /etc/fstab", "root:wheel", 0},
		{"ps ax", "/sbin/devd", 0},
		{"ps aux", "USER", 0},
		{"pgrep sshd", "712", 0},
		{"w", "USER", 0},
		{"sysctl kern.hostname", "kern.hostname: dfly-01.corp.local", 0},
		{"sysctl -n vfs.hammer2.dedup_enable", "1", 0},
		{"sysctl kern.ipc.somaxconn=1024", "128 -> 1024", 0},
		{"sysctl -n kern.ipc.somaxconn", "1024", 0},
		{"pfctl -sr", "pass in on igb0", 0},
		{"pfctl -si", "Status: Enabled for 51 days", 0},
		{"hammer2 snapshot / ROOT.attacker && hammer2 pfs-list", "ROOT.attacker", 0},
		{"hammer2 bogus", "", 1},
		{"service sshd status", "sshd is running as pid 712.", 0},
		{"service nosuch status", "", 1},
		{"jls", "JID", 0},
		{"dmesg", "Mounting root from hammer2:serno/", 0},
		{"cat /var/run/dmesg.boot", "DragonFly/MP", 0},
		{"cat /var/cron/tabs/root", "h2snap.sh", 0},
		{"pkg -v", "1.19.2", 0},
		{"pkg audit", "CVE-2023-38545", 1},
		{"mount", "hammer2", 0},
		{"cat /etc/rc.conf", "ifconfig_igb0", 0},
		{"curl -s http://localhost/api/session/properties", "v0.58.23", 0},
		{"ps auxww", "/usr/local/bin/redis-server --protected-mode no --dir /var/db/redis --daemonize yes", 0},
		{"sockstat -4l", "root     redis-serv 931", 0},
		{"netstat -an", "*.6379 ", 0},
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
