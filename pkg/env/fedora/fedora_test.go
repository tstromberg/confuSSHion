package fedora

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestPID1Environ(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	const file = "/proc/1/environ"
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "opsportal", Group: "opsportal"}
	node, err := fsys.Stat(file)
	if err != nil {
		t.Fatalf("stat %s as opsportal: %v", file, err)
	}
	if node.Mode != 0o400 || node.Owner != "root" || node.Group != "root" || node.Size != 0 {
		t.Errorf("stat %s: mode=%v owner=%s group=%s size=%d, want 0400 root root 0", file, node.Mode, node.Owner, node.Group, node.Size)
	}
	if _, err := fsys.ReadFile(file); !errors.Is(err, vfs.ErrPerm) {
		t.Errorf("read %s as opsportal: %v, want permission denied", file, err)
	}

	fsys.User, fsys.Group = "root", "root"
	data, err := fsys.ReadFile(file)
	if err != nil || !bytes.Contains(data, []byte("=")) || !bytes.HasSuffix(data, []byte{0}) {
		t.Errorf("read %s as root: %q, %v, want a NUL-terminated environment", file, data, err)
	}
}

func TestFedoraCommandsLLMFree(t *testing.T) {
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
		{"uname -a", "fc42.x86_64"},
		{"cat /etc/fedora-release", "Fedora release 42"},
		{"getenforce", "Enforcing"},
		{"sestatus", "targeted"},
		{"firewall-cmd --state", "running"},
		{"rpm -qa", "fedora-release-server-42"},
		{"dnf repolist", "Repositories loaded"},
		{"podman ps", "api-worker"},
		{"df -h | head -n 2 | awk 'FNR == 2 {print $2;}'", "450G"},
		{"systemctl status sshd", "active (running)"},
		{"id", "unconfined_t"},
		{"command -v perl", "/usr/bin/perl"},
		{"perl -v", "5.40.1"},
		{"getcap -v /usr/bin/perl", "/usr/bin/perl\n"},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(t.Context(), "getcap -r /usr/bin"); code != 0 || outBuf.Len() != 0 || errBuf.Len() != 0 {
		t.Errorf("getcap: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
	}
	// pgrep must not match its own command line, or a bot checking for a
	// rival miner would find one.
	outBuf.Reset()
	if code := sh.RunCommand(context.Background(), "pgrep -f xmrig"); code != 1 || outBuf.String() != "" {
		t.Errorf("pgrep -f xmrig = %d %q, want 1 and no output", code, outBuf.String())
	}
}

func TestFedoraAntiVMProbe(t *testing.T) {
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
	t.Logf("Fedora probe output:\n%s", got)
	for _, want := range []string{
		"/sys/class/dmi/id/sys_vendor=Dell Inc.\n\n",
		"/sys/class/dmi/id/product_name=PowerEdge R6515\n\n",
		"/sys/class/dmi/id/bios_vendor=Dell Inc.\n\n",
		"/sys/class/dmi/id/board_vendor=Dell Inc.\n\n",
		"hypervisor_flag=\n",
		"block=dm-0,nvme0n1,zram0,\n",
		"detectvirt=none\n-\n\n",
		"dockerenv=no\n\n",
		"container=\n",
		"cgroup=0::/init.scope\n\n",
		"proc=8\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("probe output missing %q\nfull output:\n%s", want, got)
		}
	}
}

func TestFedoraStorageAndDeviceConsistency(t *testing.T) {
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

	// Verify /dev major:minor and symlinks.
	for _, wantDev := range []struct {
		path         string
		major, minor int
	}{
		{"/dev/null", 1, 3},
		{"/dev/zero", 1, 5},
		{"/dev/random", 1, 8},
		{"/dev/urandom", 1, 9},
		{"/dev/tty", 5, 0},
		{"/dev/nvme0", 242, 0},
		{"/dev/nvme0n1", 259, 0},
		{"/dev/nvme0n1p1", 259, 1},
		{"/dev/nvme0n1p2", 259, 2},
		{"/dev/nvme0n1p3", 259, 3},
		{"/dev/dm-0", 253, 0},
		{"/dev/zram0", 252, 0},
	} {
		st, statErr := fsys.Stat(wantDev.path)
		if statErr != nil {
			t.Fatalf("Stat(%s): %v", wantDev.path, statErr)
		}
		if st.Major != wantDev.major || st.Minor != wantDev.minor {
			t.Errorf("%s major:minor = %d:%d, want %d:%d", wantDev.path, st.Major, st.Minor, wantDev.major, wantDev.minor)
		}
	}
	if link, lErr := fsys.Lstat("/dev/mapper/fedora-root"); lErr != nil || link.Target != "../dm-0" {
		t.Errorf("/dev/mapper/fedora-root = (%v, %v), want symlink -> ../dm-0", link, lErr)
	}
	for _, p := range []string{
		"/boot/efi", "/proc/modules", "/proc/cmdline", "/proc/partitions", "/proc/swaps", "/proc/filesystems",
		"/sys/bus/pci/devices/0000:00:00.0/vendor", "/sys/bus/pci/devices/0000:01:00.0/device",
		"/sys/bus/pci/devices/0000:02:00.0/class", "/sys/block/nvme0n1/device/model",
	} {
		if _, statErr := fsys.Stat(p); statErr != nil {
			t.Errorf("missing %s: %v", p, statErr)
		}
	}

	// BIOS version consistency between DMI sysfs and dmesg.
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
		{"lsmod", []string{"nvme", "xfs", "dm_mod", "zram", "igb"}},
		{"df -h", []string{"450G", "42G", "408G", "/boot/efi", "/tmp"}},
		{"df -T", []string{"1K-blocks", "xfs", "ext4", "vfat", "tmpfs"}},
		{"df -m", []string{"1M-blocks", "/dev/mapper/fedora-root"}},
		{"df -h / /boot/efi", []string{"/dev/mapper/fedora-root", "/dev/nvme0n1p1"}},
		{"mount", []string{"/dev/mapper/fedora-root on / type xfs", "selinuxfs on /sys/fs/selinux type selinuxfs", "/dev/nvme0n1p1 on /boot/efi type vfat"}},
		{"lsblk", []string{"zram0", "8G", "[SWAP]", "fedora-root"}},
		{"lsblk -f", []string{"8F2A-4C19", "64e19a8c-3b12-4d7e-a890-1c2b3d4e5f6a", "9b4c2d10-7e3a-4f8b-9c12-3d4e5f6a7b8c"}},
		{"lsblk -p -d", []string{"/dev/nvme0n1", "/dev/zram0"}},
		{"lspci -nn -k", []string{"1344:51c1", "Kernel driver in use: nvme", "8086:1521", "Kernel driver in use: igb"}},
		{"fdisk -l", []string{"465.76 GiB", "976773168 sectors", "/dev/mapper/fedora-root: 450 GiB", "/dev/zram0: 8 GiB"}},
		{"blkid", []string{`UUID="8F2A-4C19"`, `UUID="64e19a8c-3b12-4d7e-a890-1c2b3d4e5f6a"`, `TYPE="LVM2_member"`, `TYPE="xfs"`}},
		{"findmnt", []string{"TARGET", "/boot/efi", "/sys/fs/selinux"}},
		{"swapon --show", []string{"/dev/zram0", "partition", "100"}},
		{"zramctl", []string{"/dev/zram0", "lzo-rle", "8G", "[SWAP]"}},
		{"pvs", []string{"/dev/nvme0n1p3", "fedora"}},
		{"vgs", []string{"fedora"}},
		{"lvs", []string{"root", "fedora", "450.00g"}},
		{"lsusb", []string{"Dell Computer Corp."}},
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
	if _, stdout, _ := runCmd(sh, &outBuf, &errBuf, "df -h / /boot/efi"); strings.Contains(stdout, "/tmp") {
		t.Errorf("df -h / /boot/efi should filter out /tmp:\n%s", stdout)
	}

	// Non-root checks: fdisk, mount, lvs.
	nrFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "ops", Group: "ops"}
	var nrOut, nrErr bytes.Buffer
	nrSh := shell.New(nrFS, 1201, "/home/ops", e.InitialEnv("ops"))
	nrSh.Cmds = e.Commands()
	nrSh.Stdout = &nrOut
	nrSh.Stderr = &nrErr
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "fdisk -l"); code != 1 || !strings.Contains(stderr, "Permission denied") {
		t.Errorf("non-root fdisk -l => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "mount /dev/nvme0n1p1 /mnt"); code != 1 || !strings.Contains(stderr, "superuser") {
		t.Errorf("non-root mount => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "lvs"); code != 5 || !strings.Contains(stderr, "Permission denied") {
		t.Errorf("non-root lvs => code=%d stderr=%q", code, stderr)
	}
}

func TestFedoraAuditFixes(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	delegated := false
	sh.Unknown = func(_ context.Context, _ *shell.Proc) int {
		delegated = true
		return 0
	}
	runCmd := func(s *shell.Shell, o, er *bytes.Buffer, cmd string) (int, string, string) {
		o.Reset()
		er.Reset()
		s.RunCommand(t.Context(), cmd)
		return s.Status, o.String(), er.String()
	}

	// which ls must resolve to /usr/bin/ls, not /usr/sbin/ls.
	if code, stdout, stderr := runCmd(sh, &outBuf, &errBuf, "which ls"); code != 0 || stderr != "" || stdout != "/usr/bin/ls\n" {
		t.Errorf("which ls => code=%d out=%q err=%q, want /usr/bin/ls", code, stdout, stderr)
	}
	// Fedora cpuinfo awk pipeline must return CPU model without LLM fallback.
	cmd := `cat /proc/cpuinfo 2>/dev/null | grep -m 1 'model name' | awk '{$1=$2=$3=""; sub(/^ */, ""); print}'`
	if code, stdout, stderr := runCmd(sh, &outBuf, &errBuf, cmd); code != 0 || stderr != "" || stdout != "AMD EPYC 72F3 8-Core Processor\n" {
		t.Errorf("cpuinfo awk => code=%d out=%q err=%q", code, stdout, stderr)
	}
	// uptime -p and pidof sshd.
	if code, stdout, stderr := runCmd(sh, &outBuf, &errBuf, "uptime -p"); code != 0 || stderr != "" || !strings.HasPrefix(stdout, "up ") {
		t.Errorf("uptime -p => code=%d out=%q err=%q", code, stdout, stderr)
	}
	if code, stdout, stderr := runCmd(sh, &outBuf, &errBuf, "pidof sshd"); code != 0 || stderr != "" || strings.TrimSpace(stdout) == "" {
		t.Errorf("pidof sshd => code=%d out=%q err=%q", code, stdout, stderr)
	}
	if code, stdout, stderr := runCmd(sh, &outBuf, &errBuf, "du -sh /etc && printenv HOSTNAME && echo ok | tee /tmp/ft.txt"); code != 0 || stderr != "" || !strings.Contains(stdout, "fedora-srv-01") {
		t.Errorf("fedora portable tools => code=%d out=%q err=%q", code, stdout, stderr)
	}
	if delegated {
		t.Errorf("Fedora audit commands unexpectedly delegated to LLM")
	}
}

func TestFedoraMOTDAndDynamicUser(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.88.5.30"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "claude", Group: "claude"}

	// /run/motd.d/cockpit and /etc/issue are seeded authentically; /etc/motd does not hold Last login.
	cockpitRaw, err := fsys.ReadFile("/run/motd.d/cockpit")
	if err != nil {
		t.Fatalf("ReadFile(/run/motd.d/cockpit): %v", err)
	}
	wantCockpit := "Web console: https://fedora-srv-01:9090/ or https://10.88.5.30:9090/\n"
	if string(cockpitRaw) != wantCockpit {
		t.Errorf("/run/motd.d/cockpit = %q, want %q", string(cockpitRaw), wantCockpit)
	}
	issueRaw, err := fsys.ReadFile("/etc/issue")
	if err != nil {
		t.Fatalf("ReadFile(/etc/issue): %v", err)
	}
	if string(issueRaw) != "\\S\nKernel \\r on an \\m (\\l)\n\n" {
		t.Errorf("/etc/issue = %q, want stock Fedora issue", string(issueRaw))
	}
	if _, err := fsys.Stat("/etc/motd"); err == nil {
		t.Errorf("/etc/motd unexpectedly seeded on Fedora 42")
	}

	// LoginBanner renders fresh timestamp, single newline before Last login, and SubnetJumpIP.
	t1 := time.Date(2026, 7, 10, 14, 30, 0, 0, time.UTC)
	t2 := time.Date(2026, 9, 15, 8, 15, 0, 0, time.UTC)
	want1 := wantCockpit + "Last login: Fri Jul 10 11:30:00 2026 from 10.88.5.2\n"
	want2 := wantCockpit + "Last login: Tue Sep 15 05:15:00 2026 from 10.88.5.2\n"
	if got := e.LoginBanner(t1); got != want1 {
		t.Errorf("LoginBanner(t1) = %q, want %q", got, want1)
	}
	if got := e.LoginBanner(t2); got != want2 {
		t.Errorf("LoginBanner(t2) = %q, want %q", got, want2)
	}

	// Prompt collapses /home/<user> to ~ for dynamic users.
	if got := e.Prompt("claude", "/home/claude"); got != "[claude@fedora-srv-01 ~]$ " {
		t.Errorf("Prompt(claude, /home/claude) = %q, want %q", got, "[claude@fedora-srv-01 ~]$ ")
	}
	if got := e.Prompt("claude", "/home/claude/src"); got != "[claude@fedora-srv-01 src]$ " {
		t.Errorf("Prompt(claude, /home/claude/src) = %q, want %q", got, "[claude@fedora-srv-01 src]$ ")
	}
	if got := e.Prompt("root", "/root"); got != "[root@fedora-srv-01 ~]# " {
		t.Errorf("Prompt(root, /root) = %q, want %q", got, "[root@fedora-srv-01 ~]# ")
	}

	// Dynamic user propagation through ps -ef (real PPIDs), top, w, who, last, id.
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/home/claude", e.InitialEnv("claude"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	runCmd := func(cmd string) (int, string, string) {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(t.Context(), cmd)
		return code, outBuf.String(), errBuf.String()
	}

	code, stdout, stderr := runCmd("ps -ef")
	if code != 0 || stderr != "" {
		t.Fatalf("ps -ef => code=%d stderr=%q", code, stderr)
	}
	var sawPriv, sawSSHD, sawPsUnderSSHD, sawBash bool
	for line := range strings.Lines(stdout) {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		if fields[0] == "root" && fields[1] == "1198" && fields[2] == "912" && strings.HasPrefix(fields[7], "sshd-session:") {
			sawPriv = true
		}
		if fields[0] == "claude" && fields[1] == "1199" && fields[2] == "1198" && strings.HasPrefix(fields[7], "sshd-session:") {
			sawSSHD = true
		}
		if fields[0] == "claude" && fields[2] == "1199" && fields[7] == "ps" {
			sawPsUnderSSHD = true
		}
		if fields[0] == "claude" && strings.Contains(fields[7], "bash") {
			sawBash = true
		}
	}
	if !sawPriv || !sawSSHD || !sawPsUnderSSHD || sawBash {
		t.Errorf("single-cmd ps -ef want sshd-session(912->1198->1199)->ps and no bash (priv=%v, sshd=%v, ps=%v, bash=%v):\n%s",
			sawPriv, sawSSHD, sawPsUnderSSHD, sawBash, stdout)
	}
	code, stdout, stderr = runCmd("ps -ef; true")
	if code != 0 || stderr != "" {
		t.Fatalf("ps -ef; true => code=%d stderr=%q", code, stderr)
	}
	var sawBashPPID1199, sawPsPPID1200 bool
	for line := range strings.Lines(stdout) {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		if fields[0] == "claude" && fields[1] == "1200" && fields[2] == "1199" && fields[7] == "bash" {
			sawBashPPID1199 = true
		}
		if fields[0] == "claude" && fields[2] == "1200" && fields[7] == "ps" {
			sawPsPPID1200 = true
		}
	}
	if !sawBashPPID1199 || !sawPsPPID1200 {
		t.Errorf("compound ps -ef missing real PPIDs for claude (bash=%v, ps=%v):\n%s", sawBashPPID1199, sawPsPPID1200, stdout)
	}

	if code, stdout, stderr = runCmd("top -b -n 1"); code != 0 || stderr != "" || !strings.Contains(stdout, "claude") {
		t.Errorf("top -b -n 1 => code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	if code, stdout, stderr = runCmd("top"); code != 1 || !strings.Contains(stderr, "failed tty get") {
		t.Errorf("non-TTY top => code=%d stderr=%q stdout=%q, want code=1 and failed tty get", code, stderr, stdout)
	}
	// utmp records only pty sessions: w and who see an interactive login,
	// not a non-interactive exec.
	if code, stdout, stderr = runCmd("last"); code != 0 || stderr != "" ||
		!strings.Contains(stdout, "claude") || !strings.Contains(stdout, "10.88.5.2") {
		t.Errorf("last => code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	if code, stdout, _ = runCmd("who"); code != 0 || stdout != "" {
		t.Errorf("non-interactive who => code=%d stdout=%q, want empty", code, stdout)
	}
	for _, cmd := range []string{"w", "who"} {
		outBuf.Reset()
		errBuf.Reset()
		sh.TTY = nopTTY{}
		sh.Run(t.Context(), cmd)
		if stdout, stderr := outBuf.String(), errBuf.String(); sh.Status != 0 || stderr != "" ||
			!strings.Contains(stdout, "claude") || !strings.Contains(stdout, "10.88.5.2") {
			t.Errorf("interactive %s => code=%d stderr=%q stdout=%q", cmd, sh.Status, stderr, stdout)
		}
	}
	if code, stdout, stderr = runCmd("id"); code != 0 || stderr != "" || !strings.Contains(stdout, "uid=1002(claude)") {
		t.Errorf("id => code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
}

func TestFedoraMntAndTildeKeyDrop(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.88.5.30"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	over := vfs.NewOverlay(nil)
	rootFS := &vfs.FS{Base: e.Base, Over: over, User: "root", Group: "root"}
	if err := rootFS.Mkdir("/home/claude", 0o750); err != nil {
		t.Fatalf("Mkdir /home/claude: %v", err)
	}
	if err := rootFS.Chown("/home/claude", "claude", "claude"); err != nil {
		t.Fatalf("Chown /home/claude: %v", err)
	}
	if pw, err := rootFS.ReadFile("/etc/passwd"); err == nil {
		if err := rootFS.WriteFile("/etc/passwd", append(pw, []byte("claude:x:1002:1002:claude:/home/claude:/bin/bash\n")...), 0o644, false); err != nil {
			t.Fatalf("update /etc/passwd: %v", err)
		}
	}

	fsys := &vfs.FS{Base: e.Base, Over: over, User: "claude", Group: "claude"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/home/claude", e.InitialEnv("claude"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	runCmd := func(cmd string) (int, string, string) {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(t.Context(), cmd)
		return code, outBuf.String(), errBuf.String()
	}

	if code, _, stderr := runCmd(">/mnt/.x"); code != 1 || !strings.Contains(stderr, "Permission denied") {
		t.Errorf(">/mnt/.x => code=%d stderr=%q, want Permission denied", code, stderr)
	}
	if code, stdout, stderr := runCmd("eval echo ~claude"); code != 0 || stderr != "" || stdout != "/home/claude\n" {
		t.Errorf("eval echo ~claude => code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	keyDrop := `mkdir -p ~claude/.ssh && chmod 700 ~claude/.ssh && echo 'ssh-ed25519 AAAATEST' >> ~claude/.ssh/authorized_keys && chown claude:claude ~claude/.ssh/authorized_keys && chown claude:claude ~claude/.ssh`
	if code, _, stderr := runCmd(keyDrop); code != 0 || stderr != "" {
		t.Errorf("ssh key drop via ~claude => code=%d stderr=%q", code, stderr)
	}
	if data, readErr := fsys.ReadFile("/home/claude/.ssh/authorized_keys"); readErr != nil || !strings.Contains(string(data), "AAAATEST") {
		t.Errorf("/home/claude/.ssh/authorized_keys => %q, err=%v", data, readErr)
	}
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}

func TestFedoraConsistencyAudit(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.88.5.30", Gateway: "10.88.5.1"})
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

	// Interface name eno1 is consistent across ip, ifconfig, firewall-cmd, and sysfs (no ens3).
	for _, cmd := range []string{"ip addr", "ip route", "ifconfig", "firewall-cmd --list-all"} {
		code, stdout, stderr := runCmd(sh, &outBuf, &errBuf, cmd)
		if code != 0 || stderr != "" || !strings.Contains(stdout, "eno1") || strings.Contains(stdout, "ens3") {
			t.Errorf("%q => code=%d stderr=%q stdout=%q; want eno1 without ens3", cmd, code, stderr, stdout)
		}
	}

	// /etc/fstab matches blkid UUIDs and root mapper device.
	fstab, err := fsys.ReadFile("/etc/fstab")
	if err != nil {
		t.Fatalf("read /etc/fstab: %v", err)
	}
	for _, want := range []string{"/dev/mapper/fedora-root", "UUID=64e19a8c-3b12-4d7e-a890-1c2b3d4e5f6a", "UUID=8F2A-4C19"} {
		if !strings.Contains(string(fstab), want) {
			t.Errorf("/etc/fstab missing %q:\n%s", want, string(fstab))
		}
	}

	// PCI sysfs includes 0000:03:00.0 (Matrox G200eW3) matching lspci.
	for _, p := range []string{
		"/sys/bus/pci/devices/0000:03:00.0/vendor",
		"/sys/bus/pci/devices/0000:03:00.0/device",
		"/usr/bin/umount",
		"/usr/sbin/nologin",
		"/bin/sync",
		"/usr/bin/dnf5",
	} {
		if _, statErr := fsys.Stat(p); statErr != nil {
			t.Errorf("missing %s: %v", p, statErr)
		}
	}

	// /proc/self/status PPid is session sshd-session (1199), not dockerd (905).
	statusRaw, err := fsys.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatalf("read /proc/self/status: %v", err)
	}
	if !strings.Contains(string(statusRaw), "PPid:\t1199\n") {
		t.Errorf("/proc/self/status PPid mismatch:\n%s", string(statusRaw))
	}

	// ss and netstat reflect SubnetJumpIP, session PID 1198, and cockpit port 9090.
	_, ssOut, _ := runCmd(sh, &outBuf, &errBuf, "ss -tanp")
	if !strings.Contains(ssOut, "10.88.5.2:50120") || !strings.Contains(ssOut, `"sshd-session",pid=1198`) {
		t.Errorf("ss -tanp mismatch:\n%s", ssOut)
	}
	_, nsOut, _ := runCmd(sh, &outBuf, &errBuf, "netstat -tanp")
	for _, want := range []string{":::9090", "1/systemd", "10.88.5.2:50120", "1198/sshd-session"} {
		if !strings.Contains(nsOut, want) {
			t.Errorf("netstat -tanp missing %q:\n%s", want, nsOut)
		}
	}

	// rpm -q queries specific packages accurately.
	if code, stdout, _ := runCmd(sh, &outBuf, &errBuf, "rpm -q httpd"); code != 0 || !strings.Contains(stdout, "httpd-2.4.63") {
		t.Errorf("rpm -q httpd => code=%d out=%q", code, stdout)
	}
	if code, stdout, _ := runCmd(sh, &outBuf, &errBuf, "rpm -q nosuchpkg"); code != 1 || !strings.Contains(stdout, "is not installed") {
		t.Errorf("rpm -q nosuchpkg => code=%d out=%q", code, stdout)
	}

	// Root umount reports busy vs not mounted.
	if code, _, stderr := runCmd(sh, &outBuf, &errBuf, "umount /boot"); code != 32 || !strings.Contains(stderr, "target is busy") {
		t.Errorf("root umount /boot => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(sh, &outBuf, &errBuf, "umount /mnt"); code != 32 || !strings.Contains(stderr, "not mounted") {
		t.Errorf("root umount /mnt => code=%d stderr=%q", code, stderr)
	}

	// Non-root privilege checks for umount, setenforce, firewall-cmd, and dnf.
	nrFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "ops", Group: "ops"}
	var nrOut, nrErr bytes.Buffer
	nrSh := shell.New(nrFS, 1201, "/home/ops", e.InitialEnv("ops"))
	nrSh.Cmds = e.Commands()
	nrSh.Stdout = &nrOut
	nrSh.Stderr = &nrErr

	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "umount /mnt"); code != 32 || !strings.Contains(stderr, "must be superuser") {
		t.Errorf("non-root umount => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "setenforce 0"); code != 1 || !strings.Contains(stderr, "setenforce() failed") {
		t.Errorf("non-root setenforce 0 => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "firewall-cmd --state"); code != 254 || !strings.Contains(stderr, "Authorization failed") {
		t.Errorf("non-root firewall-cmd => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "dnf install vim"); code != 1 || !strings.Contains(stderr, "superuser privileges") {
		t.Errorf("non-root dnf install => code=%d stderr=%q", code, stderr)
	}
	if code, stdout, _ := runCmd(nrSh, &nrOut, &nrErr, "dnf repolist"); code != 0 || !strings.Contains(stdout, "Fedora 42") {
		t.Errorf("non-root dnf repolist => code=%d stdout=%q", code, stdout)
	}
}

func TestIDServiceSELinuxContext(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "opsportal", Group: "opsportal"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1205, "/home/opsportal", e.InitialEnv("opsportal"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf

	fsys.SetMeta(env.MetaService, "ssh")
	if code := sh.RunCommand(t.Context(), "id"); code != 0 || !strings.Contains(outBuf.String(), "context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023") {
		t.Errorf("ssh id => code=%d out=%q", code, outBuf.String())
	}

	outBuf.Reset()
	errBuf.Reset()
	fsys.SetMeta(env.MetaService, "http")
	fsys.SetMeta(env.MetaEntryApp, "nextjs")
	if code := sh.RunCommand(t.Context(), "id"); code != 0 || !strings.Contains(outBuf.String(), "context=system_u:system_r:unconfined_service_t:s0") {
		t.Errorf("http service id => code=%d out=%q", code, outBuf.String())
	}
}
