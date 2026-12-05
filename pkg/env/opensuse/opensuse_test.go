package opensuse

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestOpenSUSECommandsLLMFree(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}

	cases := []struct{ cmd, want string }{
		{"uname -m", "x86_64"},
		{"uname -a", "150600.23.25-default"},
		{"uname --kernel-name --machine --operating-system", "Linux x86_64 GNU/Linux"},
		{"arch", "x86_64"},
		{"nproc", "16"},
		{"free -h", "62Gi"},
		{"lscpu", "Silver 4314"},
		{"cat /etc/os-release", `PRETTY_NAME="openSUSE Leap 15.6"`},
		{"zypper lr", "Haupt-Repository (OSS)"},
		{"rpm -qa", "openSUSE-release-15.6"},
		{"snapper list", "zypp(zypper)"},
		{"btrfs subvolume list /", "@/.snapshots"},
		{"aa-status", "apparmor module is loaded"},
		{"wicked show all", "ifcfg-eth0"},
		{"firewall-cmd --state", "running"},
		{"timedatectl", "Europe/Berlin (CET, +0100)"},
		{"systemctl status sshd", "active (running)"},
		{"systemctl status wicked", "active (exited)"},
		{"df -T", "btrfs"},
		{"lsblk", "nvme0n1p2"},
		{"lspci -nn -k", "Kernel driver in use: ice"},
		{"dmesg", "FUJITSU PRIMERGY RX2530 M6"},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}
}

func TestOpenSUSECheckELFAndPrompt(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.52.14.20"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	x86ELF := []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00")
	if msg := e.CheckELF(x86ELF, "./bot"); msg != "" {
		t.Errorf("CheckELF(x86_64) = %q, want empty", msg)
	}
	armELF := []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00")
	if msg := e.CheckELF(armELF, "./bot"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("CheckELF(aarch64) = %q, want Exec format error", msg)
	}
	if got := e.Prompt("root", "/root"); got != "nbg-suse-01:~ # " {
		t.Errorf("Prompt(root) = %q", got)
	}
	if got := e.Prompt("mweber", "/home/mweber"); got != "mweber@nbg-suse-01:~> " {
		t.Errorf("Prompt(mweber) = %q", got)
	}
	banner := e.LoginBanner(time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	if !strings.Contains(banner, "Rechenzentrum Nuernberg RZ2") || !strings.Contains(banner, "Have a lot of fun...") {
		t.Errorf("unexpected banner:\n%s", banner)
	}
}
