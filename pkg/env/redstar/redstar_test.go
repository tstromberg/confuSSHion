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
		{"uname -a", "2.6.32-358.18.1.el6.RSS3.x86_64 #1 SMP Thu Aug 15 11:20:04 KST 2013 x86_64 x86_64 x86_64 GNU/Linux"},
		{"uname -mpi", "x86_64 x86_64 x86_64"},
		{"nproc", "12"},
		{"lscpu", "Core(s) per socket:    6"},
		{"ls /lib64", "ld-linux-x86-64.so.2"},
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
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	banner := e.LoginBanner(now)
	for _, want := range []string{"Last login:", "조선콤퓨터쎈터", "주체115(2026)년", "광명망", "rtscan"} {
		if !strings.Contains(banner, want) {
			t.Errorf("banner missing %q:\n%s", want, banner)
		}
	}
	if !strings.HasPrefix(banner, "Last login:") {
		t.Errorf("Last login should precede MOTD, got:\n%s", banner)
	}
	if strings.Contains(banner, ":00:00 ") {
		t.Errorf("Last login timestamp should not mirror exact login minute/second:\n%s", banner)
	}
	if got := e.Prompt("root", "/root"); got != "[root@pyongyang-srv01 ~]# " {
		t.Errorf("Prompt(root) = %q", got)
	}
}

func TestRedStarRootFSAndCPUInfoAccuracy(t *testing.T) {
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

	if code := sh.RunCommand(context.Background(), "ls /"); code != 0 {
		t.Fatalf("ls / exit=%d stderr=%q", code, errBuf.String())
	}
	rootListing := outBuf.String()
	for _, dir := range []string{"lib", "lib64", "lost+found", "media", "mnt"} {
		if !strings.Contains("\n"+rootListing, "\n"+dir+"\n") {
			t.Errorf("ls / missing %q:\n%s", dir, rootListing)
		}
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "cat /proc/cpuinfo | head -30"); code != 0 {
		t.Fatalf("cat /proc/cpuinfo | head -30 exit=%d stderr=%q", code, errBuf.String())
	}
	cpuHead := outBuf.String()
	for _, want := range []string{
		"siblings\t: 12",
		"cpu cores\t: 6",
		"apicid\t\t: 0",
		"initial apicid\t: 0",
		"fpu\t\t: yes",
		"fpu_exception\t: yes",
		"cpuid level\t: 13",
		"wp\t\t: yes",
		"clflush size\t: 64",
		"cache_alignment\t: 64",
		"address sizes\t: 46 bits physical, 48 bits virtual",
		"power management:",
		"lahf_lm",
	} {
		if !strings.Contains(cpuHead, want) {
			t.Errorf("/proc/cpuinfo head -30 missing %q:\n%s", want, cpuHead)
		}
	}
	if strings.Count(cpuHead, "bogomips") != 1 {
		t.Errorf("head -30 should contain 1 full CPU stanza (not 2), got %d bogomips lines:\n%s",
			strings.Count(cpuHead, "bogomips"), cpuHead)
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "ls -lh $(which ls)"); code != 0 || !strings.Contains(outBuf.String(), "114K") {
		t.Errorf("ls -lh $(which ls) = %d %q %q, want ~114K", code, outBuf.String(), errBuf.String())
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "lscpu"); code != 0 || strings.Contains(outBuf.String(), "Model name:") {
		t.Errorf("RHEL 6 lscpu should not print Model name: %q", outBuf.String())
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "w"); code != 0 || strings.Contains(outBuf.String(), "pts/0") || !strings.Contains(outBuf.String(), " 0 users") {
		t.Errorf("non-PTY w = %d %q %q, want 0 users and no pts/0", code, outBuf.String(), errBuf.String())
	}

	userFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "kcc", Group: "kcc"}
	userSh := shell.New(userFS, 1201, "/home/kcc", e.InitialEnv("kcc"))
	userSh.Cmds = e.Commands()
	outBuf.Reset()
	errBuf.Reset()
	userSh.Stdout, userSh.Stderr = &outBuf, &errBuf
	if code := userSh.RunCommand(context.Background(), `echo -e "old\nnew\nnew" | passwd | bash`); code == 0 || !strings.Contains(errBuf.String(), "Changing: command not found") {
		t.Errorf("non-TTY passwd|bash = %d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
}

func TestFallbackLastLoginDoesNotTrackConnection(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	first, _, _ := strings.Cut(e.LoginBanner(now), "\n")
	next, _, _ := strings.Cut(e.LoginBanner(now.Add(53*time.Minute)), "\n")
	if first != next {
		t.Fatalf("last login changed with connection: %q -> %q", first, next)
	}
}
