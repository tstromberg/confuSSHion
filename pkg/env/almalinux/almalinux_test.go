package almalinux

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestAlmaLinuxCommandsLLMFree(t *testing.T) {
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
		{"uname -a", "el9_9.x86_64"},
		{"nproc", "16"},
		{"free -h", "62Gi"},
		{"lscpu", "Gold 6326"},
		{"cat /etc/almalinux-release", "AlmaLinux release 9.9 (Chartreuse Bobcat)"},
		{"cat /etc/os-release", `PRETTY_NAME="AlmaLinux 9.9 (Chartreuse Bobcat)"`},
		{"getenforce", "Enforcing"},
		{"sestatus", "targeted"},
		{"firewall-cmd --state", "running"},
		{"dnf repolist", "mirror.mirohost.net"},
		{"rpm -qa", "almalinux-release-9.9"},
		{"upsc apc-rack-ua07@localhost", "Smart-UPS SRT 5000"},
		{"timedatectl", "Europe/Kyiv (EET, +0200)"},
		{"systemctl status nut-monitor", "active (running)"},
		{"pvs", "almalinux"},
		{"lvs", "440.00g"},
		{"id", "unconfined_t"},
		{"dmesg", "Dell Inc. PowerEdge R650"},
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

func TestAlmaLinuxBannerAndPrompt(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.56.18.20"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	banner := e.LoginBanner(time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	if !strings.Contains(banner, "ДЦ Київ (Парковий)") || !strings.Contains(banner, "AlmaLinux 9.9") {
		t.Errorf("unexpected banner:\n%s", banner)
	}
	if got := e.Prompt("root", "/root"); got != "[root@kyiv-alma-01 ~]# " {
		t.Errorf("Prompt(root) = %q", got)
	}
}

func TestAlmaLinuxSharedCommands(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.56.18.20"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	for _, tc := range []struct{ cmd, want string }{
		{"uname -a", "x86_64 x86_64 x86_64 GNU/Linux\n"},
		{"uptime -V", "uptime from procps-ng 3.3.17\n"},
		{"vmstat", " cs us sy id wa st\n"},
	} {
		outBuf.Reset()
		errBuf.Reset()
		if code := sh.RunCommand(t.Context(), tc.cmd); code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q, want %q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}

	// utmp records only pty sessions: w and who see an interactive login,
	// not a non-interactive exec.
	outBuf.Reset()
	if code := sh.RunCommand(t.Context(), "who"); code != 0 || outBuf.String() != "" {
		t.Errorf("non-interactive who => code=%d stdout=%q, want empty", code, outBuf.String())
	}
	outBuf.Reset()
	if code := sh.RunCommand(t.Context(), "w"); code != 0 || strings.Contains(outBuf.String(), "pts/0") {
		t.Errorf("non-interactive w => code=%d stdout=%q, want no sessions", code, outBuf.String())
	}
	sh.TTY = nopTTY{}
	for _, cmd := range []string{"w", "who"} {
		outBuf.Reset()
		errBuf.Reset()
		sh.Run(t.Context(), cmd)
		if stdout := outBuf.String(); sh.Status != 0 || errBuf.String() != "" || !strings.Contains(stdout, "root     pts/0") ||
			!strings.Contains(stdout, "10.56.18.2") {
			t.Errorf("interactive %s => code=%d stderr=%q stdout=%q", cmd, sh.Status, errBuf.String(), stdout)
		}
	}
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}

func TestAlmaLinuxConsistencyAudit(t *testing.T) {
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
	runCmd := func(s *shell.Shell, ob, eb *bytes.Buffer, cmd string) (int, string, string) {
		ob.Reset()
		eb.Reset()
		c := s.RunCommand(t.Context(), cmd)
		return c, ob.String(), eb.String()
	}

	// /etc/fstab matches blkid UUIDs and LVM mapper devices.
	fstab, err := fsys.ReadFile("/etc/fstab")
	if err != nil {
		t.Fatalf("read /etc/fstab: %v", err)
	}
	for _, want := range []string{
		"/dev/mapper/almalinux-root",
		"UUID=4a2c8e10-9f3b-4d72-8c11-2e5a9b4f1d30",
		"UUID=5D9A-4E12",
		"/dev/mapper/almalinux-swap",
	} {
		if !strings.Contains(string(fstab), want) {
			t.Errorf("/etc/fstab missing %q:\n%s", want, string(fstab))
		}
	}

	// PCI sysfs includes 0000:03:00.0 (Matrox G200eW3) matching lspci, and referenced system binaries exist.
	for _, p := range []string{
		"/sys/bus/pci/devices/0000:03:00.0/vendor",
		"/sys/bus/pci/devices/0000:03:00.0/device",
		"/usr/bin/umount",
		"/usr/bin/perl",
		"/sbin/nologin",
		"/usr/sbin/nologin",
		"/usr/sbin/sshd",
		"/usr/sbin/upsmon",
	} {
		if _, statErr := fsys.Stat(p); statErr != nil {
			t.Errorf("missing %s: %v", p, statErr)
		}
	}

	// /proc/self/status PPid is session sshd (1199), not 905/812.
	statusRaw, err := fsys.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatalf("read /proc/self/status: %v", err)
	}
	if !strings.Contains(string(statusRaw), "PPid:\t1199\n") {
		t.Errorf("/proc/self/status PPid mismatch:\n%s", string(statusRaw))
	}

	// ss and netstat report session sshd PID 1198 matching ps.
	_, ssOut, _ := runCmd(sh, &outBuf, &errBuf, "ss -tanp")
	if !strings.Contains(ssOut, `"sshd",pid=1198`) || strings.Contains(ssOut, "pid=1440") {
		t.Errorf("ss -tanp session PID mismatch:\n%s", ssOut)
	}
	_, nsOut, _ := runCmd(sh, &outBuf, &errBuf, "netstat -tanp")
	if !strings.Contains(nsOut, "1198/sshd") || strings.Contains(nsOut, "1440/sshd") {
		t.Errorf("netstat -tanp session PID mismatch:\n%s", nsOut)
	}

	// perl and rpm -q work accurately, including redis.
	if code, stdout, _ := runCmd(sh, &outBuf, &errBuf, "perl -v"); code != 0 || !strings.Contains(stdout, "5.32.1") {
		t.Errorf("perl -v => code=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ := runCmd(sh, &outBuf, &errBuf, "rpm -q redis"); code != 0 || !strings.Contains(stdout, "redis-6.2.7") {
		t.Errorf("rpm -q redis => code=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ := runCmd(sh, &outBuf, &errBuf, "rpm -q nosuchpkg"); code != 1 || !strings.Contains(stdout, "is not installed") {
		t.Errorf("rpm -q nosuchpkg => code=%d stdout=%q", code, stdout)
	}

	// Root umount reports busy vs not mounted.
	if code, _, stderr := runCmd(sh, &outBuf, &errBuf, "umount /boot"); code != 32 || !strings.Contains(stderr, "target is busy") {
		t.Errorf("root umount /boot => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(sh, &outBuf, &errBuf, "umount /mnt"); code != 32 || !strings.Contains(stderr, "not mounted") {
		t.Errorf("root umount /mnt => code=%d stderr=%q", code, stderr)
	}

	// Non-root privilege checks for umount, dnf, setenforce, firewall-cmd.
	nrFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "ops", Group: "ops"}
	var nrOut, nrErr bytes.Buffer
	nrSh := shell.New(nrFS, 1201, "/home/ops", e.InitialEnv("ops"))
	nrSh.Cmds = e.Commands()
	nrSh.Stdout = &nrOut
	nrSh.Stderr = &nrErr

	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "umount /boot"); code != 32 || !strings.Contains(stderr, "must be superuser") {
		t.Errorf("non-root umount => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "dnf install vim"); code != 1 || !strings.Contains(stderr, "superuser privileges") {
		t.Errorf("non-root dnf install => code=%d stderr=%q", code, stderr)
	}
	if code, stdout, _ := runCmd(nrSh, &nrOut, &nrErr, "dnf repolist"); code != 0 || !strings.Contains(stdout, "mirror.mirohost.net") {
		t.Errorf("non-root dnf repolist => code=%d stdout=%q", code, stdout)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "setenforce 0"); code != 1 || !strings.Contains(stderr, "setenforce() failed") {
		t.Errorf("non-root setenforce 0 => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "firewall-cmd --state"); code != 254 || !strings.Contains(stderr, "Authorization failed") {
		t.Errorf("non-root firewall-cmd => code=%d stderr=%q", code, stderr)
	}
}
