package redstar

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestRedStarCommandsLLMFree(t *testing.T) {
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
		{"uname -a", "2.6.32-358.18.1.el6.RSS3.x86_64"},
		{"nproc", "8"},
		{"free -m", "-/+ buffers/cache:"},
		{"cat /etc/redstar-release", "《붉은별》봉사용체계 3.0판"},
		{"date", "주체"},
		{"rtscan-ctl", "/dev/res major 249"},
		{"service opprc status", "opprc (pid  824) is running"},
		{"chkconfig --list", "rsbav"},
		{"getenforce", "Enforcing"},
		{"sestatus", "/selinux"},
		{"yum repolist", "repo.kcc.kp"},
		{"rpm -qa", "rs-rtscan-3.0.4"},
		{"rpm -q rs-rsbav", "rs-rsbav-3.0.1-4.RSS3.x86_64"},
		{"ntpstat", "10.76.1.10"},
		{"ntpq -p", ".GPS."},
		{"iptables -L -n", "10.76.0.0/16"},
		{"iptables -S", "--dport 22"},
		{"cat /etc/fstab", "vg_redstar-lv_root"},
		{"cat /etc/inittab", "id:3:initdefault:"},
		{"cat /etc/sysconfig/i18n", "ko_KP.UTF-8"},
		{"cat /etc/opprc.conf", "KCC-PYONGYANG-SRV01"},
		{"cat /etc/rsbav/rsbav.conf", "KCC-20261115"},
		{"cat /boot/grub/grub.conf", "Red Star OS 3.0 Server"},
		{"lsmod", "rtscan"},
		{"pvs", "vg_redstar"},
		{"lvs", "lv_root"},
		{"ps aux", "/usr/sbin/opprc -d /dev/res"},
		{"dmesg", "Red Star real-time file monitor"},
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

func TestRedStarBannerAndJucheYear(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.76.3.15"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	banner := e.LoginBanner(time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	for _, want := range []string{"조선콤퓨터쎈터", "주체115(2026)년", "광명망", "rtscan"} {
		if !strings.Contains(banner, want) {
			t.Errorf("banner missing %q:\n%s", want, banner)
		}
	}
	if got := e.Prompt("root", "/root"); got != "[root@pyongyang-srv01 ~]# " {
		t.Errorf("Prompt(root) = %q", got)
	}
}
