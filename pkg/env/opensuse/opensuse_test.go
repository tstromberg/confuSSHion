package opensuse

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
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
		{"nproc --all", "16\n"},
		{"nproc --ignore=2", "14\n"},
		{"nproc --version", "nproc (GNU coreutils) 8.32"},
		{"echo $LANG", "en_US.UTF-8\n"},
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
		{"lspci -nn -k", "Kernel driver in use: mgag200"},
		{"lspci -nn -k", "Kernel driver in use: ice"},
		{"traceroute -n -m 2 198.51.100.1", "1  10.52.14.1"},
		{"cat /sys/bus/pci/devices/0000:02:00.0/vendor", "0x102b\n"},
		{"cat /sys/bus/pci/devices/0000:02:00.0/device", "0x0522\n"},
		{"cat /sys/bus/pci/devices/0000:02:00.0/class", "0x030000\n"},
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
	banner := e.SessionBanner(&env.Login{
		FS: &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}, From: "198.51.100.5",
		Last: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC),
	})
	if !strings.HasPrefix(banner, "Last login: Fri Nov 20 13:00:00 2026 from 198.51.100.5\nNur fuer autorisierte") ||
		!strings.HasSuffix(banner, "\n\nHave a lot of fun...\n") {
		t.Errorf("unexpected banner:\n%s", banner)
	}
}

func TestOpenSUSESharedCommands(t *testing.T) {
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
	jump := env.SubnetJumpIP(e.Config.IPv4, "10.52.14.2")

	cases := []struct{ cmd, want string }{
		{"uname -p", "x86_64\n"},
		{"uptime -V", "uptime from procps-ng 3.3.17\n"},
		{"w", "\nUSER     TTY      FROM              LOGIN@   IDLE   JCPU   PCPU WHAT\n"},
		{"who", ""},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.HasSuffix(outBuf.String(), tc.want) || (tc.want == "" && outBuf.Len() > 0) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want suffix %q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
		if tc.cmd == "w" && !strings.Contains(outBuf.String(), " 0 users,  load average: ") {
			t.Errorf("w: stdout=%q, want 0 users and load average", outBuf.String())
		}
	}
	outBuf.Reset()
	if code := sh.RunCommand(context.Background(), "vmstat"); code != 0 || strings.Contains(outBuf.String(), " gu") {
		t.Errorf("vmstat: code=%d stdout=%q, want procps-ng 3.3 columns", code, outBuf.String())
	}

	// utmp records only pty sessions: w and who see an interactive login.
	sh.TTY = nopTTY{}
	for _, cmd := range []string{"w", "who"} {
		outBuf.Reset()
		errBuf.Reset()
		sh.Run(t.Context(), cmd)
		if stdout := outBuf.String(); sh.Status != 0 || errBuf.Len() > 0 ||
			!strings.Contains(stdout, "root     pts/0") || !strings.Contains(stdout, jump) {
			t.Errorf("interactive %s: code=%d stdout=%q stderr=%q", cmd, sh.Status, stdout, errBuf.String())
		}
	}
}

// TestSessionAudit4922891002e5 replays the accuracy-sensitive commands from
// bots.atomdrift.org/s/4922891002e5-58e7.json against openSUSE Leap 15.6.
func TestSessionAudit4922891002e5(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Simulate an older base /etc/cron.d directory (e.g. from the RPM tarball)
	// receiving a newer canary file via Base.WithNodes.
	oldDir := time.Date(2022, time.March, 15, 0, 0, 0, 0, time.UTC)
	newFile := time.Date(2026, time.November, 21, 13, 27, 0, 0, time.UTC)
	base, err := e.Base.WithNodes(map[string]*vfs.Node{
		"/etc/cron.d": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: oldDir, Size: 4096},
	})
	if err != nil {
		t.Fatalf("WithNodes(oldDir): %v", err)
	}
	base, err = base.WithNodes(map[string]*vfs.Node{
		"/etc/cron.d/docvault-sync": {
			Mode: 0o644, Owner: "root", Group: "root", MTime: newFile,
			Data: []byte("30 2 * * * root /usr/local/bin/docvault-sync.sh >/var/log/docvault-sync.log 2>&1\n"),
			Size: 81,
		},
	})
	if err != nil {
		t.Fatalf("WithNodes(docvault-sync): %v", err)
	}

	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 23112, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}
	run := func(cmd string) (stdout, stderr string, code int) {
		outBuf.Reset()
		errBuf.Reset()
		code = sh.RunCommand(t.Context(), cmd)
		return outBuf.String(), errBuf.String(), code
	}

	// 1. top -bn1: Btrfs threads (no jbd2/sda2-8), all 16 cores, aligned scaled VIRT/RES, non-root memcached.
	topOut, topErr, code := run("LC_ALL=C top -bn1")
	if code != 0 || topErr != "" {
		t.Fatalf("top -bn1 failed: code=%d err=%q", code, topErr)
	}
	for _, want := range []string{"btrfs-cleaner", "btrfs-transacti", "migration/15", "ksoftirqd/15", "cpuhp/15", "kworker/u32:2", "21.8g", "1.2g", "1.0g"} {
		if !strings.Contains(topOut, want) {
			t.Errorf("top -bn1 missing %q:\n%s", want, topOut)
		}
	}
	if strings.Contains(topOut, "jbd2/sda2-8") {
		t.Errorf("top -bn1 leaked ext4/SATA thread jbd2/sda2-8 on Btrfs/NVMe openSUSE host")
	}
	var hdrStateCol int
	for line := range strings.Lines(topOut) {
		if strings.Contains(line, "PID USER") && strings.Contains(line, "COMMAND") {
			hdrStateCol = strings.Index(line, " S ")
			continue
		}
		if hdrStateCol > 0 && strings.TrimSpace(line) != "" {
			if len(line) <= hdrStateCol+2 || line[hdrStateCol] != ' ' || line[hdrStateCol+2] != ' ' {
				t.Errorf("top row misaligned around state col %d: %q", hdrStateCol, strings.TrimRight(line, "\n"))
			}
			if strings.Contains(line, " memcached") && !strings.Contains(line, " 11211 ") {
				t.Errorf("memcached container should run as UID 11211, got: %s", strings.TrimSpace(line))
			}
		}
	}

	// 2. GNU coreutils / grep error phrasing and exit codes (no Solaris leaks).
	if _, errStr, rc := run("LC_ALL=C mv /usr/bin/ips /usr/bin/ps"); rc != 1 || !strings.Contains(errStr, "mv: cannot stat '/usr/bin/ips': No such file or directory") {
		t.Errorf("mv missing = (rc=%d, err=%q), want GNU cannot stat / rc=1", rc, errStr)
	}
	if _, errStr, rc := run("LC_ALL=C rmdir /bin/dhpcd"); rc != 1 || !strings.Contains(errStr, "rmdir: failed to remove '/bin/dhpcd': No such file or directory") {
		t.Errorf("rmdir missing = (rc=%d, err=%q), want GNU failed to remove / rc=1", rc, errStr)
	}
	if _, errStr, rc := run("LC_ALL=C grep xmr /no/such/file"); rc != 2 || !strings.Contains(errStr, "grep: /no/such/file: No such file or directory") {
		t.Errorf("grep missing = (rc=%d, err=%q), want GNU grep error / rc=2", rc, errStr)
	}
	if _, errStr, rc := run("LC_ALL=C chattr -i -a /bin/dhpcd"); rc != 1 || !strings.Contains(errStr, "chattr: No such file or directory while trying to stat /bin/dhpcd") {
		t.Errorf("chattr missing = (rc=%d, err=%q)", rc, errStr)
	}

	// 3. /etc/crontab exists and crontab uses openSUSE's /var/spool/cron/tabs/root.
	if out, errStr, rc := run("LC_ALL=C cat /etc/crontab"); rc != 0 || errStr != "" || !strings.Contains(out, "run-crons") {
		t.Errorf("cat /etc/crontab = (rc=%d, out=%q, err=%q), want openSUSE /etc/crontab", rc, out, errStr)
	}
	if _, errStr, rc := run("LC_ALL=C crontab -l"); rc != 1 || !strings.Contains(errStr, "no crontab for root") {
		t.Errorf("initial crontab -l = (rc=%d, err=%q)", rc, errStr)
	}
	if _, errStr, rc := run("echo '*/5 * * * * /bin/true' | crontab -"); rc != 0 || errStr != "" {
		t.Fatalf("install crontab failed: rc=%d err=%q", rc, errStr)
	}
	if _, err := fsys.Stat("/var/spool/cron/tabs/root"); err != nil {
		t.Errorf("crontab did not write /var/spool/cron/tabs/root: %v", err)
	}
	if _, err := fsys.Stat("/var/spool/cron/crontabs"); err == nil {
		t.Errorf("crontab erroneously created Debian path /var/spool/cron/crontabs on openSUSE")
	}

	// 4. /etc/cron.d mtime was bumped to at least docvault-sync's mtime.
	cronDir, err := fsys.Stat("/etc/cron.d")
	if err != nil {
		t.Fatalf("stat /etc/cron.d: %v", err)
	}
	if cronDir.MTime.Before(newFile) {
		t.Errorf("/etc/cron.d mtime = %v, want >= %v", cronDir.MTime, newFile)
	}
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}

func TestOpenSUSEConsistencyAudit(t *testing.T) {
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

	// /etc/fstab matches blkid UUIDs and Btrfs subvolumes.
	fstab, err := fsys.ReadFile("/etc/fstab")
	if err != nil {
		t.Fatalf("read /etc/fstab: %v", err)
	}
	for _, want := range []string{
		"UUID=b4f91a2c-5e8d-41b3-90e1-7c3d2a6f8b10",
		"subvol=/@/.snapshots",
		"UUID=7A2E-1C4B",
		"UUID=e2c84d19-3a6b-4f0c-8d12-9a5e1b7c3f44",
	} {
		if !strings.Contains(string(fstab), want) {
			t.Errorf("/etc/fstab missing %q:\n%s", want, string(fstab))
		}
	}

	// wicked ifcfg-eth0 and routes exist and match configured IP/Gateway.
	ifcfg, err := fsys.ReadFile("/etc/sysconfig/network/ifcfg-eth0")
	if err != nil || !strings.Contains(string(ifcfg), e.Config.IPv4) {
		t.Errorf("/etc/sysconfig/network/ifcfg-eth0 = %q, %v", string(ifcfg), err)
	}
	routes, err := fsys.ReadFile("/etc/sysconfig/network/routes")
	if err != nil || !strings.Contains(string(routes), e.Config.Gateway) {
		t.Errorf("/etc/sysconfig/network/routes = %q, %v", string(routes), err)
	}

	// Referenced system binaries exist in VFS.
	for _, bin := range []string{"/usr/bin/umount", "/usr/bin/perl", "/sbin/nologin", "/usr/sbin/nologin", "/usr/sbin/sshd"} {
		if _, statErr := fsys.Stat(bin); statErr != nil {
			t.Errorf("missing %s: %v", bin, statErr)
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

	// perl and rpm -q work accurately.
	if code, stdout, _ := runCmd(sh, &outBuf, &errBuf, "perl -v"); code != 0 || !strings.Contains(stdout, "5.26.1") {
		t.Errorf("perl -v => code=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ := runCmd(sh, &outBuf, &errBuf, "rpm -q apache2"); code != 0 || !strings.Contains(stdout, "apache2-2.4.58") {
		t.Errorf("rpm -q apache2 => code=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ := runCmd(sh, &outBuf, &errBuf, "rpm -q nosuchpkg"); code != 1 || !strings.Contains(stdout, "is not installed") {
		t.Errorf("rpm -q nosuchpkg => code=%d stdout=%q", code, stdout)
	}

	// Root umount reports busy vs not mounted.
	if code, _, stderr := runCmd(sh, &outBuf, &errBuf, "umount /home"); code != 32 || !strings.Contains(stderr, "target is busy") {
		t.Errorf("root umount /home => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(sh, &outBuf, &errBuf, "umount /mnt"); code != 32 || !strings.Contains(stderr, "not mounted") {
		t.Errorf("root umount /mnt => code=%d stderr=%q", code, stderr)
	}

	// Non-root privilege checks for umount, zypper, firewall-cmd, snapper.
	nrFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "ops", Group: "ops"}
	var nrOut, nrErr bytes.Buffer
	nrSh := shell.New(nrFS, 1201, "/home/ops", e.InitialEnv("ops"))
	nrSh.Cmds = e.Commands()
	nrSh.Stdout = &nrOut
	nrSh.Stderr = &nrErr

	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "umount /home"); code != 32 || !strings.Contains(stderr, "must be superuser") {
		t.Errorf("non-root umount => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "zypper install vim"); code != 1 || !strings.Contains(stderr, "Root privileges are required") {
		t.Errorf("non-root zypper install => code=%d stderr=%q", code, stderr)
	}
	if code, stdout, _ := runCmd(nrSh, &nrOut, &nrErr, "zypper lr"); code != 0 || !strings.Contains(stdout, "repo-oss") {
		t.Errorf("non-root zypper lr => code=%d stdout=%q", code, stdout)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "firewall-cmd --state"); code != 254 || !strings.Contains(stderr, "Authorization failed") {
		t.Errorf("non-root firewall-cmd => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "snapper list"); code != 1 || !strings.Contains(stderr, "AccessDenied") {
		t.Errorf("non-root snapper list => code=%d stderr=%q", code, stderr)
	}
}
