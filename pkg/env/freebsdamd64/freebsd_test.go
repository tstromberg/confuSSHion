package freebsdamd64

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/mount"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func newTestEnv(t *testing.T) *Env {
	t.Helper()
	e, err := New(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel", Size: 512},
	}, Config{Hostname: "beastie-01"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	return e
}

func runShell(t *testing.T, e *Env, user, cmd string) (stdout, stderr string, code int) {
	t.Helper()
	return run(t, e, user, cmd, false)
}

// runInteractive runs cmd as if typed at a login shell's pty.
func runInteractive(t *testing.T, e *Env, user, cmd string) (stdout, stderr string, code int) {
	t.Helper()
	return run(t, e, user, cmd, true)
}

func run(t *testing.T, e *Env, user, cmd string, interactive bool) (stdout, stderr string, code int) {
	t.Helper()
	usr, _ := e.LookupPersonaUser(user)
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: usr.Name, Group: usr.Group}
	sh := shell.New(fsys, 1200, usr.Home, e.InitialEnv(usr.Name))
	var outBuf, errBuf bytes.Buffer
	sh.Stdin = strings.NewReader("")
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Cmds = e.Commands()
	if !interactive {
		code = sh.RunCommand(t.Context(), cmd)
		return outBuf.String(), errBuf.String(), code
	}
	sh.TTY = nopTTY{}
	sh.Run(t.Context(), cmd)
	return outBuf.String(), errBuf.String(), sh.Status
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}

func TestFreeBSDOd(t *testing.T) {
	e, err := New(map[string]*vfs.Node{
		"/":           {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel"},
		"/usr/bin/od": {Mode: 0o755, Owner: "root", Group: "wheel", Size: 1},
	}, Config{ReferenceHost: "smaug"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cmd, out, stderr string
		exit             int
	}{
		{"printf ABCD | od -c", "0000000    A   B   C   D" + strings.Repeat(" ", 48) + "\n0000004\n", "", 0},
		{"/usr/bin/od -An -tx1 -j1 -N2 /tmp/text", "           42  43" + strings.Repeat(" ", 56) + "\n", "", 0},
		{"od -Ax -tx1 -N1 /tmp/text", "0000000    41" + strings.Repeat(" ", 60) + "\n0000001\n", "", 0},
		{"od -j10 /tmp/text", "", "od: cannot skip past end of input\n", 1},
		{"od -j18014398509481984k /tmp/text", "", "od: 18014398509481984k: invalid skip amount\n", 1},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			out, stderr, exit := runShell(t, e, "root", "printf ABCD >/tmp/text; "+tc.cmd)
			if out != tc.out || stderr != tc.stderr || exit != tc.exit {
				t.Errorf("stdout=%q stderr=%q exit=%d, want %q %q %d", out, stderr, exit, tc.out, tc.stderr, tc.exit)
			}
		})
	}
}

func TestFreeBSDAmd64PersonaAndCommands(t *testing.T) {
	e := newTestEnv(t)

	tests := []struct {
		name    string
		user    string
		cmd     string
		wantOut string
		wantErr string
		code    int
	}{
		{"uname -a", "root", "uname -a", "FreeBSD beastie-01 15.1-RELEASE", "", 0},
		{"freebsd-version", "root", "freebsd-version", "15.1-RELEASE-p2", "", 0},
		{"sysctl model", "root", "sysctl -n hw.model", "Xeon(R) Silver 4210", "", 0},
		{"sysctl ncpu", "root", "sysctl hw.ncpu", "hw.ncpu: 8", "", 0},
		{"dmesg", "root", "dmesg", "Trying to mount root from zfs:zroot/ROOT/default", "", 0},
		{"ifconfig", "root", "ifconfig", "igb0:", "", 0},
		{"sockstat", "root", "sockstat -4l", "sshd", "", 0},
		{"zpool status", "root", "zpool status", "mirror-0", "", 0},
		{"zfs list", "root", "zfs list", "zroot/ROOT/default", "", 0},
		{"gpart show", "root", "gpart show", "freebsd-zfs", "", 0},
		{"service -e", "root", "service -e", "/etc/rc.d/sshd", "", 0},
		{"pkg info", "root", "pkg info", "ca_root_nss", "", 0},
		{"pfctl root", "root", "pfctl -si", "Status: Enabled", "", 0},
		{"pfctl nonroot", "ops", "pfctl -si", "", "Permission denied", 1},
		{"ps aux", "root", "ps aux", "/usr/sbin/sshd", "", 0},
		{"nvidia-smi query name", "root", "nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1", "NVIDIA L4\n", "", 0},
		{"nvidia-smi -q product name", "root", `nvidia-smi -q | grep "Product Name" | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}'`, "NVIDIA L4      \n", "", 0},
		{"file sh", "root", "file /bin/sh", "AMD64", "", 0},
		{"uptime", "root", "uptime", " 0 users, load averages: ", "", 0},
		{"uptime bad flag", "root", "uptime -p", "", "uptime: illegal option -- p\nusage: uptime", 1},
		{"su", "ops", "su", "", "su: Sorry", 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, errOut, code := runShell(t, e, tc.user, tc.cmd)
			if code != tc.code {
				t.Errorf("exit = %d, want %d (out=%q err=%q)", code, tc.code, out, errOut)
			}
			if tc.wantOut != "" && !strings.Contains(out, tc.wantOut) {
				t.Errorf("stdout = %q, want substring %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Errorf("stderr = %q, want substring %q", errOut, tc.wantErr)
			}
		})
	}

	if got := e.Prompt("root", "/root"); got != "root@beastie-01:~ # " {
		t.Errorf("Prompt(root) = %q, want 'root@beastie-01:~ # '", got)
	}
	if got := e.Prompt("ops", "/home/ops"); got != "ops@beastie-01:~ $ " {
		t.Errorf("Prompt(ops) = %q, want 'ops@beastie-01:~ $ '", got)
	}

	x86 := make([]byte, 32)
	copy(x86, "\x7fELF\x02\x01\x01")
	x86[18] = 62 // EM_X86_64
	if msg := e.CheckELF(x86, "./bin"); msg != "" {
		t.Errorf("CheckELF(amd64) = %q, want empty", msg)
	}
	arm64 := make([]byte, 32)
	copy(arm64, "\x7fELF\x02\x01\x01")
	arm64[18] = 183
	if msg := e.CheckELF(arm64, "./bin"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("CheckELF(arm64) = %q, want Exec format error", msg)
	}
}

func TestFreeBSDStorageConsistency(t *testing.T) {
	e := newTestEnv(t)
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}

	// Verify /dev nodes and /dev/console mode 0600.
	consoleSt, err := fsys.Stat("/dev/console")
	if err != nil {
		t.Fatalf("Stat(/dev/console): %v", err)
	}
	if consoleSt.Mode.Perm() != 0o600 {
		t.Errorf("/dev/console perm = %#o, want 0600", consoleSt.Mode.Perm())
	}
	for _, dev := range []string{
		"/dev/nvd0", "/dev/nvd0p1", "/dev/nvd0p2", "/dev/nvd0p3",
		"/dev/nvd1", "/dev/nvd1p1", "/dev/nvd1p2", "/dev/nvd1p3",
		"/dev/nvme0", "/dev/nvme0ns1", "/dev/nvme1", "/dev/nvme1ns1",
		"/dev/zfs", "/dev/pci", "/dev/pf",
	} {
		if st, stErr := fsys.Stat(dev); stErr != nil || st.Mode&fs.ModeCharDevice == 0 {
			t.Errorf("device %s missing or not char device: st=%v err=%v", dev, st, stErr)
		}
	}

	loaderConf, err := fsys.ReadFile("/boot/loader.conf")
	if err != nil {
		t.Fatalf("ReadFile(/boot/loader.conf): %v", err)
	}
	for _, want := range []string{`zfs_load="YES"`, `hw.nvme.use_nvd="1"`} {
		if !strings.Contains(string(loaderConf), want) {
			t.Errorf("/boot/loader.conf = %q, want %q", string(loaderConf), want)
		}
	}

	// Verify dmesg probes nvme1 on pci4 before nvd1, and pciconf uses vgapci0@pci0:1:0:0.
	dmesgOut, _, code := runShell(t, e, "root", "dmesg")
	if code != 0 {
		t.Fatalf("dmesg code=%d", code)
	}
	nvme1Idx := strings.Index(dmesgOut, "nvme1:")
	nvd1Idx := strings.Index(dmesgOut, "nvd1:")
	if nvme1Idx < 0 || nvd1Idx < 0 || nvme1Idx >= nvd1Idx || !strings.Contains(dmesgOut, "on pci4") {
		t.Errorf("dmesg missing nvme1 on pci4 before nvd1:\n%s", dmesgOut)
	}
	pciOut, _, code := runShell(t, e, "root", "pciconf -lv")
	if code != 0 || !strings.Contains(pciOut, "vgapci0@pci0:1:0:0:") || strings.Contains(pciOut, "nvidia0@pci0:1:0:0:") {
		t.Errorf("pciconf -lv GPU entry mismatch: code=%d out=%q", code, pciOut)
	}

	// Verify gpart, geom, nvmecontrol, camcontrol, fdisk, swapinfo, zfs, zpool, sysctl, df, mount, top.
	checks := []struct {
		user    string
		cmd     string
		wantOut []string
		wantErr string
		code    int
	}{
		{"root", "sysctl -n kern.disks", []string{"nvd1 nvd0"}, "", 0},
		{"root", "sysctl -n vm.swap_total", []string{"17179869184"}, "", 0},
		{"root", "gpart show", []string{"nvd0  GPT  (932G)", "nvd1  GPT  (932G)", "freebsd-swap  (8.0G)", "freebsd-zfs  (923G)"}, "", 0},
		{"root", "gpart show nvd1", []string{"nvd1  GPT  (932G)"}, "", 0},
		{"root", "gpart list nvd0", []string{"Geom name: nvd0", "Mediasize: 1000204886016 (932G)", "1. Name: nvd0p1", "3. Name: nvd0p3"}, "", 0},
		{"root", "geom disk list", []string{"Geom name: nvd0", "Geom name: nvd1", "INTEL SSDPE2KX010T8", "1000204886016"}, "", 0},
		{"root", "geom part list nvd1", []string{"Geom name: nvd1", "3. Name: nvd1p3"}, "", 0},
		{"root", "nvmecontrol devlist", []string{"nvme0: INTEL SSDPE2KX010T8", "nvme0ns1 (953869MB)", "nvme1: INTEL SSDPE2KX010T8", "nvme1ns1 (953869MB)"}, "", 0},
		{"root", "nvmecontrol identify nvme0", []string{"INTEL SSDPE2KX010T8", "1000204886016 bytes"}, "", 0},
		{"root", "nvmecontrol identify nvme1ns1", []string{"1953525168 blocks", "Data Size:   512"}, "", 0},
		{"root", "camcontrol devlist", nil, "", 0},
		{"root", "swapinfo", []string{"512-blocks", "/dev/nvd0p2", "/dev/nvd1p2", "33554432"}, "", 0},
		{"root", "swapinfo -k", []string{"1K-blocks", "8388608", "16777216"}, "", 0},
		{"root", "swapinfo -h", []string{"Size", "/dev/nvd0p2", "8.0G", "16G"}, "", 0},
		{"root", "top", []string{"Swap: 16G Total, 16G Free"}, "", 0},
		{"root", "fdisk nvd0", []string{"/dev/nvd0", "0xee", "1953525167", "953869 Meg"}, "", 0},
		{"ops", "fdisk nvd0", nil, "Permission denied", 1},
		{"root", "zpool status -x", []string{"all pools are healthy"}, "", 0},
		{"root", "zpool list", []string{"zroot", "920G", "14.2G", "ONLINE"}, "", 0},
		{"root", "zpool iostat -v", []string{"mirror-0", "nvd0p3", "nvd1p3"}, "", 0},
		{"root", "zpool history", []string{"zpool create", "zroot/data"}, "", 0},
		{"root", "zfs list", []string{"zroot/ROOT/default", "zroot/data", "zroot/usr/local", "zroot/var/log"}, "", 0},
		{"root", "zfs list -t snapshot", []string{"zroot/data@20261205", "zroot/ROOT/default@install"}, "", 0},
		{"root", "zfs get compression zroot/data", []string{"zroot/data", "compression", "lz4"}, "", 0},
		{"root", "df", []string{"512-blocks", "zroot/ROOT/default", "zroot/data"}, "", 0},
		{"root", "df -k", []string{"1K-blocks", "zroot/ROOT/default"}, "", 0},
		{"root", "df -hT /home", []string{"Type", "zfs", "zroot/home", "/home"}, "", 0},
		{"root", "mount", []string{"zroot/ROOT/default on /", "zroot/data on /data", "zroot/usr/local on /usr/local"}, "", 0},
	}
	for _, tc := range checks {
		out, errOut, rc := runShell(t, e, tc.user, tc.cmd)
		if rc != tc.code {
			t.Errorf("%s (%s): code=%d want=%d out=%q err=%q", tc.cmd, tc.user, rc, tc.code, out, errOut)
		}
		for _, w := range tc.wantOut {
			if !strings.Contains(out, w) {
				t.Errorf("%s (%s): out=%q missing %q", tc.cmd, tc.user, out, w)
			}
		}
		if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
			t.Errorf("%s (%s): err=%q missing %q", tc.cmd, tc.user, errOut, tc.wantErr)
		}
	}

	// Ensure gpart show nvd1 does NOT leak nvd0, and df -h /home does NOT leak /var/log.
	out, _, _ := runShell(t, e, "root", "gpart show nvd1")
	if strings.Contains(out, "nvd0") {
		t.Errorf("gpart show nvd1 leaked nvd0: %q", out)
	}
	out, _, _ = runShell(t, e, "root", "df -h /home")
	if strings.Contains(out, "/var/log") {
		t.Errorf("df -h /home leaked /var/log: %q", out)
	}
	// Ensure /zroot and /data mountpoint directories exist in VFS.
	for _, dir := range []string{"/zroot", "/data", "/usr/local", "/var/log", "/var/mail", "/var/tmp"} {
		if st, stErr := fsys.Stat(dir); stErr != nil || !st.Mode.IsDir() {
			t.Errorf("ZFS mountpoint %s missing in VFS: st=%v err=%v", dir, st, stErr)
		}
	}
}

func TestRealFreeBSDAmd64BaseImage(t *testing.T) {
	mountsPath := os.Getenv("CONFUSSHION_FREEBSD_AMD64_BASE")
	if mountsPath == "" {
		t.Skip("set CONFUSSHION_FREEBSD_AMD64_BASE to test against real FreeBSD 15.1 amd64 base.mounts")
	}
	tree, err := mount.Load(mountsPath)
	if err != nil {
		t.Fatalf("mount.Load(%s): %v", mountsPath, err)
	}
	defer tree.Close() //nolint:errcheck // test cleanup

	e, err := New(tree.Nodes, Config{})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	out, _, code := runShell(t, e, "root", "file /bin/sh && freebsd-version && uname -a")
	if code != 0 || !strings.Contains(out, "AMD64") || !strings.Contains(out, "15.1-RELEASE") {
		t.Fatalf("real FreeBSD amd64 check code=%d out=%q", code, out)
	}
}

func TestFreeBSDLoginBannerMOTDAndDynamicIdentity(t *testing.T) {
	e, err := New(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel", Size: 512},
	}, Config{Hostname: "beastie-01", IPv4: "192.168.50.14"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	now := time.Date(2026, 12, 5, 15, 30, 0, 0, time.UTC)
	banner := e.LoginBanner(now)
	wantPrefix := "Last login: Sat Dec  5 12:30:00 2026 from 192.168.50.2\n"
	if !strings.HasPrefix(banner, wantPrefix) {
		t.Errorf("LoginBanner = %q, want prefix %q", banner, wantPrefix)
	}
	motdPart := strings.TrimPrefix(banner, wantPrefix)
	if motdPart != e.MOTD {
		t.Errorf("LoginBanner MOTD portion mismatch:\ngot:  %q\nwant: %q", motdPart, e.MOTD)
	}
	for _, want := range []string{
		"FreeBSD 15.1-RELEASE (GENERIC) releng/15.1-n279124-8f3c2a1b9e0d",
		"Welcome to FreeBSD!",
		"Release Notes, Errata: https://www.FreeBSD.org/releases/",
		"Security Advisories:   https://www.FreeBSD.org/security/",
		"FreeBSD Handbook:      https://docs.freebsd.org/en/books/handbook/",
		"FreeBSD FAQ:           https://docs.freebsd.org/en/books/faq/",
		"FreeBSD Forums:        https://forums.FreeBSD.org/",
		"freebsd-version ; uname -a",
		"man man",
		"man hier",
		"To change this login announcement, see motd(5).",
	} {
		if !strings.Contains(e.MOTD, want) {
			t.Errorf("MOTD missing %q", want)
		}
	}

	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	link, err := fsys.Lstat("/etc/motd")
	if err != nil {
		t.Fatalf("Lstat(/etc/motd): %v", err)
	}
	if link.Mode&fs.ModeSymlink == 0 || link.Target != "/var/run/motd" {
		t.Errorf("/etc/motd = mode %v target %q, want symlink -> /var/run/motd", link.Mode, link.Target)
	}
	gotMOTD, err := fsys.ReadFile("/etc/motd")
	if err != nil || string(gotMOTD) != e.MOTD {
		t.Errorf("ReadFile(/etc/motd) = %q, %v", string(gotMOTD), err)
	}
	gotTmpl, err := fsys.ReadFile("/etc/motd.template")
	if err != nil || !strings.Contains(string(gotTmpl), "To change this login announcement, see motd(5).") {
		t.Errorf("ReadFile(/etc/motd.template) = %q, %v", string(gotTmpl), err)
	}

	// Dynamic identity in sockstat (session socket owned by current user, listener owned by root)
	// and subnet jump IP in who / w / last.
	out, _, code := runShell(t, e, "claude", "sockstat")
	if code != 0 {
		t.Fatalf("sockstat code=%d", code)
	}
	if !strings.Contains(out, "root     sshd       812") || !strings.Contains(out, "claude   sshd       1428") || !strings.Contains(out, "192.168.50.2:52418") {
		t.Errorf("sockstat output mismatch:\n%s", out)
	}
	// utmp records only pty sessions: w and who see an interactive login,
	// not a non-interactive exec.
	if out, _, code := runShell(t, e, "claude", "last"); code != 0 || !strings.Contains(out, "claude") || !strings.Contains(out, "192.168.50.2") {
		t.Errorf("last code=%d out=%q, want claude and 192.168.50.2", code, out)
	}
	if out, _, code := runShell(t, e, "claude", "who"); code != 0 || out != "" {
		t.Errorf("non-interactive who code=%d out=%q, want empty", code, out)
	}
	if out, _, code := runShell(t, e, "claude", "w"); code != 0 || strings.Contains(out, "claude") || !strings.Contains(out, " 0 users,") {
		t.Errorf("non-interactive w code=%d out=%q, want 0 users and no session", code, out)
	}
	for _, cmd := range []string{"who", "w"} {
		out, _, code := runInteractive(t, e, "claude", cmd)
		if code != 0 || !strings.Contains(out, "claude") || !strings.Contains(out, "192.168.50.2") {
			t.Errorf("interactive %s code=%d out=%q, want claude and 192.168.50.2", cmd, code, out)
		}
	}

	// nproc and ping run natively on FreeBSD 15.1 without falling through to LLM,
	// and nologin system accounts do not leak SHELL=/usr/sbin/nologin.
	if out, errOut, code := runShell(t, e, "root", "nproc"); code != 0 || out != "8\n" || errOut != "" {
		t.Errorf("nproc => code=%d out=%q err=%q, want 8", code, out, errOut)
	}
	if out, errOut, code := runShell(t, e, "root", "nproc --ignore=2"); code != 0 || out != "6\n" || errOut != "" {
		t.Errorf("nproc --ignore=2 => code=%d out=%q err=%q, want 6", code, out, errOut)
	}
	if out, errOut, code := runShell(t, e, "root", "ping -c 1 127.0.0.1"); code != 0 || !strings.Contains(out, "PING 127.0.0.1") {
		t.Errorf("ping => code=%d out=%q err=%q", code, out, errOut)
	}
	if shEnv := e.InitialEnv("daemon")["SHELL"]; shEnv != "/bin/sh" {
		t.Errorf("InitialEnv(daemon)[SHELL] = %q, want /bin/sh", shEnv)
	}
}

func TestFreeBSDConsistencyAuditFixes(t *testing.T) {
	e, err := New(nil, Config{Hostname: "beastie-01", IPv4: "10.81.3.14", Gateway: "10.81.3.1"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}

	// 1. Seeded daemon binaries, BSD checksums, libexec helpers, and /etc/rc.d scripts exist.
	for _, p := range []string{
		"/sbin/init", "/sbin/umount", "/sbin/md5", "/sbin/sha256",
		"/usr/sbin/syslogd", "/usr/sbin/ntpd", "/usr/sbin/nologin",
		"/usr/libexec/sftp-server", "/usr/libexec/atrun",
		"/etc/rc.d/sshd", "/etc/rc.d/pf", "/etc/rc.d/cron",
	} {
		if _, err := fsys.Stat(p); err != nil {
			t.Errorf("expected %s to exist: %v", p, err)
		}
	}

	// 2. Custom IPv4 reflected in ifconfig, route, netstat -i; interface filter & -l work.
	if out, _, code := runShell(t, e, "root", "ifconfig igb0"); code != 0 || !strings.Contains(out, "broadcast 10.81.3.255") || strings.Contains(out, "lo0:") {
		t.Errorf("ifconfig igb0 => code=%d out=%q", code, out)
	}
	if out, _, code := runShell(t, e, "root", "ifconfig -l"); code != 0 || out != "igb0 lo0 pflog0\n" {
		t.Errorf("ifconfig -l => code=%d out=%q", code, out)
	}
	if _, errOut, code := runShell(t, e, "root", "ifconfig eth0"); code == 0 || !strings.Contains(errOut, "does not exist") {
		t.Errorf("ifconfig eth0 => code=%d err=%q", code, errOut)
	}
	if out, _, code := runShell(t, e, "root", "route -n show"); code != 0 || !strings.Contains(out, "10.81.3.0/24") {
		t.Errorf("route -n show => code=%d out=%q", code, out)
	}
	if out, _, code := runShell(t, e, "root", "netstat -i"); code != 0 || !strings.Contains(out, "10.81.3.0/24") || !strings.Contains(out, "Ipkts") {
		t.Errorf("netstat -i => code=%d out=%q", code, out)
	}

	// 3. sockstat -4l hides connected sockets; sockstat -4c hides listening sockets.
	if out, _, code := runShell(t, e, "root", "sockstat -4l"); code != 0 || strings.Contains(out, ":52418") || !strings.Contains(out, "*:22") {
		t.Errorf("sockstat -4l => code=%d out=%q", code, out)
	}
	if out, _, code := runShell(t, e, "root", "sockstat -4c"); code != 0 || !strings.Contains(out, ":52418") || strings.Contains(out, "*:22") {
		t.Errorf("sockstat -4c => code=%d out=%q", code, out)
	}

	// 4. service uses real PIDs, rejects unknown services, and supports -l & pf status.
	if out, _, code := runShell(t, e, "root", "service syslogd status"); code != 0 || !strings.Contains(out, "pid 512.") {
		t.Errorf("service syslogd status => code=%d out=%q", code, out)
	}
	if out, _, code := runShell(t, e, "root", "service pf status"); code != 0 || !strings.Contains(out, "Status: Enabled") {
		t.Errorf("service pf status => code=%d out=%q", code, out)
	}
	if out, _, code := runShell(t, e, "root", "service -l"); code != 0 || !strings.Contains(out, "sshd") || !strings.Contains(out, "pf") {
		t.Errorf("service -l => code=%d out=%q", code, out)
	}
	if _, errOut, code := runShell(t, e, "root", "service nosuch status"); code == 0 || !strings.Contains(errOut, "does not exist") {
		t.Errorf("service nosuch status => code=%d err=%q", code, errOut)
	}

	// 5. pkg -v and pkg info <pkg> filtering.
	if out, _, code := runShell(t, e, "root", "pkg -v"); code != 0 || out != "2.1.2\n" {
		t.Errorf("pkg -v => code=%d out=%q", code, out)
	}
	if out, _, code := runShell(t, e, "root", "pkg info bash"); code != 0 || !strings.Contains(out, "bash-5.2.37") || strings.Contains(out, "wget") {
		t.Errorf("pkg info bash => code=%d out=%q", code, out)
	}
	if _, errOut, code := runShell(t, e, "root", "pkg info nosuchpkg"); code == 0 || !strings.Contains(errOut, "No package(s) matching") {
		t.Errorf("pkg info nosuchpkg => code=%d err=%q", code, errOut)
	}

	// 6. id resolves supplementary groups from /etc/group.
	if out, _, code := runShell(t, e, "root", "id ahansen"); code != 0 || !strings.Contains(out, "0(wheel)") || !strings.Contains(out, "20(staff)") {
		t.Errorf("id ahansen => code=%d out=%q", code, out)
	}

	// 7. umount reports Device busy for mounted ZFS datasets and unknown file system otherwise.
	if _, errOut, code := runShell(t, e, "root", "umount /data"); code == 0 || !strings.Contains(errOut, "Device busy") {
		t.Errorf("umount /data => code=%d err=%q", code, errOut)
	}
	if _, errOut, code := runShell(t, e, "root", "umount /mnt"); code == 0 || !strings.Contains(errOut, "unknown file system") {
		t.Errorf("umount /mnt => code=%d err=%q", code, errOut)
	}
}
