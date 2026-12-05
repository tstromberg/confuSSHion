package astralinux

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestAstraLinuxCommandsLLMFree(t *testing.T) {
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
		{"uname -a", "astra1+se16"},
		{"nproc", "16"},
		{"free -h", "62Gi"},
		{"lscpu", "Gold 5318Y"},
		{"cat /etc/astra_version", "1.7.5.16"},
		{"cat /etc/os-release", `PRETTY_NAME="Astra Linux 1.7.5 (Smolensk)"`},
		{"pdp-id", "целостность: 63"},
		{"pdp-id asokolov", "целостность: 0"},
		{"pdp-ls /etc/parsec", "mac_levels"},
		{"astra-modeswitch get", "2"},
		{"astra-modeswitch list", "Смоленск"},
		{"astra-mic-control status", "ACTIVE"},
		{"astra-mac-control status", "ACTIVE"},
		{"astra-digsig-control status", "ACTIVE"},
		{"/opt/cprocsp/bin/amd64/csptest -keyset -enum_cont -fqcn", "Rutoken ECP"},
		{"ufw status", "Status: active"},
		{"dpkg --print-architecture", "amd64"},
		{"dpkg -l", "cprocsp-base"},
		{"apt list --installed", "astra-digsig-control"},
		{"apt-cache policy astra-safepolicy", "1.7.5+se16"},
		{"timedatectl", "Europe/Moscow (MSK, +0300)"},
		{"systemctl status parsec-audit", "active (running)"},
		{"systemctl status pcscd", "active (running)"},
		{"ps aux", "pcscd"},
		{"cat /etc/fstab", "5a1d9c34-8e2b-4f61-b038-7c4e2a9d5f12"},
		{"cat /etc/ald/ald.conf", "msk-ald-01"},
		{"cat /etc/ssl/openssl.cnf", "gost_section"},
		{"cat /boot/grub/grub.cfg", "parsec.mac=1"},
		{"pg_lsclusters", "15"},
		{"lsmod", "parsec"},
		{"dmesg", "Aquarius Server T50"},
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

func TestAstraLinuxBannerAndPrompt(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.62.22.20"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	banner := e.LoginBanner(time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	if !strings.Contains(banner, "ЦОД Москва-М9") || !strings.Contains(banner, "Смоленск") {
		t.Errorf("unexpected banner:\n%s", banner)
	}
	if got := e.Prompt("root", "/root"); got != "root@msk-astra-01:~# " {
		t.Errorf("Prompt(root) = %q", got)
	}
}
