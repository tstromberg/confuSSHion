package openeuler

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestOpenEulerCommandsLLMFree(t *testing.T) {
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
		{"uname -m", "loongarch64"},
		{"uname -a", "oe2403.loongarch64"},
		{"uname --kernel-name --machine --operating-system", "Linux loongarch64 GNU/Linux"},
		{"uname --", "Linux"},
		{"arch", "loongarch64"},
		{"hostid", "0c0a1430"},
		{"nproc", "16"},
		{"free -h", "62Gi"},
		{"free -m", "64145"},
		{"lscpu", "Loongson-3C5000"},
		{"cat /etc/openEuler-release", "openEuler release 24.03 (LTS)"},
		{"cat /etc/os-release", `PRETTY_NAME="openEuler 24.03 (LTS)"`},
		{"getenforce", "Enforcing"},
		{"sestatus", "targeted"},
		{"firewall-cmd --state", "running"},
		{"rpm -qa", "openEuler-release-24.03LTS"},
		{"dnf repolist", "Complete!"},
		{"isula ps", "loong-worker"},
		{"atune-adm list", "postgresql-2p-tpcc"},
		{"timedatectl", "Asia/Shanghai (CST, +0800)"},
		{"systemctl status atuned", "active (running)"},
		{"df -h | head -n 2 | awk 'FNR == 2 {print $2;}'", "440G"},
		{"systemctl status sshd", "active (running)"},
		{"systemctl status isulad", "active (running)"},
		{"id", "unconfined_t"},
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

func TestOpenEulerCheckELF(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// LoongArch64 ELF (e_machine = 0x0102 = 258) is accepted.
	loongELF := []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x02\x01")
	if msg := e.CheckELF(loongELF, "./bot"); msg != "" {
		t.Errorf("CheckELF(loongarch64) = %q, want empty", msg)
	}
	// x86_64 ELF (e_machine = 0x003e = 62) is rejected with Exec format error.
	x86ELF := []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00")
	if msg := e.CheckELF(x86ELF, "./bot"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("CheckELF(x86_64) = %q, want Exec format error", msg)
	}
}

func TestOpenEulerAntiVMProbe(t *testing.T) {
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

	probe := `for f in /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name ` +
		`/sys/class/dmi/id/bios_vendor /sys/class/dmi/id/board_vendor; ` +
		`do printf '%s=' "$f"; cat "$f" 2>/dev/null | head -c 64; echo; done; ` +
		`printf 'hypervisor_flag='; grep -m1 -o hypervisor /proc/cpuinfo 2>/dev/null; echo; ` +
		`printf 'block='; ls /sys/block 2>/dev/null | tr '\n' ',' | head -c 200; echo; ` +
		`printf 'detectvirt='; (systemd-detect-virt 2>/dev/null || echo '-'); echo; ` +
		`printf 'dockerenv='; ([ -f /.dockerenv ] && echo yes || echo no); echo; ` +
		`printf 'container='; cat /run/systemd/container 2>/dev/null; echo; ` +
		`printf 'cgroup='; head -1 /proc/1/cgroup 2>/dev/null | head -c 80; echo; ` +
		`printf 'proc='; grep -c ^processor /proc/cpuinfo 2>/dev/null; echo`

	if code := sh.RunCommand(t.Context(), probe); code != 0 {
		t.Fatalf("probe exit=%d stderr=%q", code, errBuf.String())
	}
	got := outBuf.String()
	for _, want := range []string{
		"/sys/class/dmi/id/sys_vendor=Loongson Technology LLC\n\n",
		"/sys/class/dmi/id/product_name=LS3C5000-7A2000-2W-V1.0\n\n",
		"/sys/class/dmi/id/bios_vendor=Loongson\n\n",
		"/sys/class/dmi/id/board_vendor=Loongson Technology LLC\n\n",
		"hypervisor_flag=\n",
		"block=dm-0,dm-1,nvme0n1,\n",
		"detectvirt=none\n-\n\n",
		"dockerenv=no\n\n",
		"container=\n",
		"cgroup=0::/init.scope\n\n",
		"proc=16\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("probe output missing %q\nfull output:\n%s", want, got)
		}
	}
}

func TestOpenEulerStorageAndDeviceConsistency(t *testing.T) {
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

	if link, lErr := fsys.Lstat("/dev/mapper/openeuler-root"); lErr != nil || link.Target != "../dm-0" {
		t.Errorf("/dev/mapper/openeuler-root = (%v, %v), want symlink -> ../dm-0", link, lErr)
	}
	if link, lErr := fsys.Lstat("/dev/mapper/openeuler-swap"); lErr != nil || link.Target != "../dm-1" {
		t.Errorf("/dev/mapper/openeuler-swap = (%v, %v), want symlink -> ../dm-1", link, lErr)
	}

	biosRaw, err := fsys.ReadFile("/sys/class/dmi/id/bios_version")
	if err != nil {
		t.Fatalf("ReadFile(bios_version): %v", err)
	}
	biosVer := strings.TrimSpace(string(biosRaw))
	if code, stdout, _ := runCmd(sh, &outBuf, &errBuf, "dmesg"); code != 0 || !strings.Contains(stdout, "BIOS "+biosVer) {
		t.Errorf("dmesg BIOS mismatch with /sys/class/dmi/id/bios_version (%q):\n%s", biosVer, stdout)
	}

	for _, tc := range []struct {
		cmd   string
		wants []string
	}{
		{"lsmod", []string{"nvme", "xfs", "dm_mod", "dwmac_loongson", "stmmac"}},
		{"df -h", []string{"440G", "48G", "392G", "/boot/efi", "/tmp"}},
		{"df -T", []string{"1K-blocks", "xfs", "ext4", "vfat", "tmpfs"}},
		{"mount", []string{"/dev/mapper/openeuler-root on / type xfs", "selinuxfs on /sys/fs/selinux type selinuxfs", "/dev/nvme0n1p1 on /boot/efi type vfat"}},
		{"lsblk", []string{"openeuler-root", "440G", "openeuler-swap", "16G", "[SWAP]"}},
		{"lspci -nn -k", []string{"0014:7a00", "0014:7a03", "Kernel driver in use: dwmac-loongson", "1344:51c1", "Kernel driver in use: nvme"}},
		{"fdisk -l", []string{"465.76 GiB", "976773168 sectors", "/dev/mapper/openeuler-root: 440 GiB"}},
		{"blkid", []string{`UUID="4C1E-9A2B"`, `TYPE="LVM2_member"`, `TYPE="xfs"`}},
		{"findmnt", []string{"TARGET", "/boot/efi", "/sys/fs/selinux"}},
		{"swapon --show", []string{"/dev/dm-1", "partition"}},
		{"pvs", []string{"/dev/nvme0n1p3", "openeuler"}},
		{"vgs", []string{"openeuler"}},
		{"lvs", []string{"root", "openeuler", "440.00g", "swap", "16.00g"}},
	} {
		code, stdout, stderr := runCmd(sh, &outBuf, &errBuf, tc.cmd)
		if code != 0 || stderr != "" {
			t.Errorf("%q => code=%d stderr=%q stdout=%q", tc.cmd, code, stderr, stdout)
		}
		for _, want := range tc.wants {
			if !strings.Contains(stdout, want) {
				t.Errorf("%q missing %q in:\n%s", tc.cmd, want, stdout)
			}
		}
	}

	nrFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "ops", Group: "ops"}
	var nrOut, nrErr bytes.Buffer
	nrSh := shell.New(nrFS, 1201, "/home/ops", e.InitialEnv("ops"))
	nrSh.Cmds = e.Commands()
	nrSh.Stdout = &nrOut
	nrSh.Stderr = &nrErr
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "fdisk -l"); code != 1 || !strings.Contains(stderr, "Permission denied") {
		t.Errorf("non-root fdisk -l => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "lvs"); code != 5 || !strings.Contains(stderr, "Permission denied") {
		t.Errorf("non-root lvs => code=%d stderr=%q", code, stderr)
	}
}

func TestOpenEulerMOTDAndDynamicUser(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.88.12.30"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	t1 := time.Date(2026, 7, 10, 14, 30, 0, 0, time.UTC)
	banner := e.LoginBanner(t1)
	for _, want := range []string{
		"Authorized users only.",
		"IDC: 北京亦庄机房 B04-U12", //nolint:gosmopolitan // authentic Beijing IDC banner
		"Welcome to " + kernelRelease,
		"CST 2026",
		"IP address: \t10.88.12.30",
		"Last login: Fri Jul 10 19:30:00 2026 from 10.88.12.2",
	} {
		if !strings.Contains(banner, want) {
			t.Errorf("LoginBanner missing %q:\n%s", want, banner)
		}
	}

	if got := e.Prompt("claude", "/home/claude"); got != "[claude@loong-srv-01 ~]$ " {
		t.Errorf("Prompt(claude, /home/claude) = %q", got)
	}
	if got := e.Prompt("root", "/root"); got != "[root@loong-srv-01 ~]# " {
		t.Errorf("Prompt(root, /root) = %q", got)
	}
}

func TestOpenEulerSharedCommands(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.88.12.30"})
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
		{"uname -a", "loongarch64 loongarch64 loongarch64 GNU/Linux\n"},
		{"uptime -V", "uptime from procps-ng 4.0.4\n"},
		{"vmstat", " cs us sy id wa st gu\n"},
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
			!strings.Contains(stdout, "10.88.12.2") {
			t.Errorf("interactive %s => code=%d stderr=%q stdout=%q", cmd, sh.Status, errBuf.String(), stdout)
		}
	}
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}

// TestSessionBanner follows the order of a real login: sshd's line, then
// /etc/motd, then the output of /etc/profile.d/system-info.sh.
func TestSessionBanner(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.88.12.30"})
	if err != nil {
		t.Fatal(err)
	}
	l := &env.Login{
		FS:   &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"},
		Now:  time.Date(2027, 1, 2, 0, 38, 46, 0, time.UTC),
		Last: time.Date(2027, 1, 1, 5, 6, 7, 0, time.UTC),
		From: "192.0.2.7",
	}
	load, err := l.FS.ReadFile("/proc/loadavg")
	if err != nil {
		t.Fatal(err)
	}
	one, _, _ := strings.Cut(string(load), " ")
	want := "Last login: Fri Jan  1 13:06:07 2027 from 192.0.2.7\n" + motd +
		"\n\nWelcome to " + kernelRelease + "\n\n" +
		"System information as of time: \tSat Jan  2 08:38:46 AM CST 2027\n\n" +
		"System load: \t\x1b[0;33;40m" + one + "\x1b[0m\n" +
		"Memory used: \t" + memoryUsed(l.FS) + "%\n" +
		"Swap used: \t0%\n" +
		"Usage On: \t11%\n" +
		"IP address: \t10.88.12.30\n" +
		"Users online: \t1\n\n\n\n"
	if got := e.SessionBanner(l); got != want {
		t.Errorf("SessionBanner = %q, want %q", got, want)
	}
	l.Telnet = true
	l.FS.User = "admin"
	got := e.SessionBanner(l)
	for _, s := range []string{"Last login: Fri Jan  1 13:06:07 CST 2027 from 192.0.2.7 on pts/0\n", "use \"sudo <command>\".\n"} {
		if !strings.Contains(got, s) {
			t.Errorf("SessionBanner over telnet = %q, want %q", got, s)
		}
	}
}
