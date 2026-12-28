package openbsdarm64

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"net/netip"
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
	}, Config{Hostname: "puffy-arm64"})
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

func TestOpenBSDArm64PersonaAndCommands(t *testing.T) {
	e := newTestEnv(t)

	tests := []struct {
		name    string
		user    string
		cmd     string
		wantOut string
		wantErr string
		code    int
	}{
		{"uname -a", "root", "uname -a", "OpenBSD puffy-arm64 8.0 GENERIC.MP#0 arm64", "", 0},
		{"arch", "root", "arch", "OpenBSD.arm64\n", "", 0},
		{"machine", "root", "machine", "arm64\n", "", 0},
		{"sysctl model", "root", "sysctl -n hw.model", "Raspberry Pi 4 Model B", "", 0},
		{"sysctl ncpu", "root", "sysctl hw.ncpu", "hw.ncpu=4", "", 0},
		{"dmesg", "root", "dmesg", "ARM Cortex-A72", "", 0},
		{"ifconfig", "root", "ifconfig", "bse0:", "", 0},
		{"route", "root", "route -n show", "10.64.4.1", "", 0},
		{"pfctl root", "root", "pfctl -si", "Status: Enabled", "", 0},
		{"pfctl nonroot", "ops", "pfctl -si", "", "Permission denied", 1},
		{"rcctl", "root", "rcctl ls started", "sshd", "", 0},
		{"pkg_info", "root", "pkg_info", "quirks-", "", 0},
		{"ps aux", "root", "ps aux", "pflogd", "", 0},
		{"df", "root", "df -h", "/dev/sd0a", "", 0},
		{"doas nonroot", "ops", "doas id", "", "Authentication failed", 1},
		{"file ksh", "root", "file /bin/ksh", "AArch64", "", 0},
		{"uptime", "root", "uptime", " 0 users, load averages: ", "", 0},
		{"uptime bad flag", "root", "uptime -p", "", "uptime: unknown option -- p\nusage: uptime", 1},
		{"su", "ops", "su", "", "Sorry", 1},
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

	if got := e.Prompt("root", "/root"); got != "puffy-arm64# " {
		t.Errorf("Prompt(root) = %q, want 'puffy-arm64# '", got)
	}
	if got := e.Prompt("ops", "/home/ops"); got != "puffy-arm64$ " {
		t.Errorf("Prompt(ops) = %q, want 'puffy-arm64$ '", got)
	}

	arm64 := make([]byte, 32)
	copy(arm64, "\x7fELF\x02\x01\x01")
	arm64[18] = 183 // EM_AARCH64
	if msg := e.CheckELF(arm64, "./bin"); msg != "" {
		t.Errorf("CheckELF(arm64) = %q, want empty", msg)
	}
	x86 := make([]byte, 32)
	copy(x86, "\x7fELF\x02\x01\x01")
	x86[18] = 62
	if msg := e.CheckELF(x86, "./bin"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("CheckELF(x86_64) = %q, want Exec format error", msg)
	}
}

func TestOpenBSDStorageConsistency(t *testing.T) {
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
	for _, part := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		blk, bErr := fsys.Stat("/dev/sd0" + part)
		if bErr != nil || blk.Mode&fs.ModeDevice == 0 || blk.Mode&fs.ModeCharDevice != 0 {
			t.Errorf("/dev/sd0%s missing or not block device: st=%v err=%v", part, blk, bErr)
		}
		raw, rErr := fsys.Stat("/dev/rsd0" + part)
		if rErr != nil || raw.Mode&fs.ModeCharDevice == 0 {
			t.Errorf("/dev/rsd0%s missing or not char device: st=%v err=%v", part, raw, rErr)
		}
	}
	for _, dev := range []string{"/dev/pci0", "/dev/pf"} {
		if st, stErr := fsys.Stat(dev); stErr != nil || st.Mode&fs.ModeCharDevice == 0 {
			t.Errorf("%s missing or not char device: st=%v err=%v", dev, st, stErr)
		}
	}

	// Verify /var/run/dmesg.boot matches dmesg output and includes PCIe/USB probes.
	dmesgOut, _, code := runShell(t, e, "root", "dmesg")
	if code != 0 {
		t.Fatalf("dmesg code=%d", code)
	}
	dmesgBoot, err := fsys.ReadFile("/var/run/dmesg.boot")
	if err != nil {
		t.Fatalf("ReadFile(/var/run/dmesg.boot): %v", err)
	}
	if string(dmesgBoot) != dmesgOut {
		t.Errorf("/var/run/dmesg.boot does not match dmesg output")
	}
	for _, want := range []string{"brcmpcie0", "pci0 at brcmpcie0", "xhci0", "usb0 at xhci0"} {
		if !strings.Contains(dmesgOut, want) {
			t.Errorf("dmesg missing %q", want)
		}
	}

	checks := []struct {
		user    string
		cmd     string
		wantOut []string
		wantErr string
		code    int
	}{
		{"root", "sysctl hw.disknames hw.diskcount", []string{"hw.disknames=sd0:c4b81a92e0d412f1", "hw.diskcount=1"}, "", 0},
		{"root", "disklabel sd0", []string{"duid: c4b81a92e0d412f1", "total sectors: 124735488", "boundstart: 65536", "a:", "b:", "c:", "g:"}, "", 0},
		{"root", "disklabel -h sd0", []string{"1005.0M", "1024.0M", "2.0G", "4.0G", "12.0G", "38.0G"}, "", 0},
		{"ops", "disklabel sd0", nil, "Permission denied", 1},
		{"root", "fdisk sd0", []string{"124735488 Sectors", "A6", "65536:", "124669952", "OpenBSD"}, "", 0},
		{"ops", "fdisk sd0", nil, "Permission denied", 1},
		{"root", "swapctl -l", []string{"512-blocks", "/dev/sd0b", "2097152"}, "", 0},
		{"root", "swapctl -lk", []string{"1K-blocks", "/dev/sd0b", "1048576"}, "", 0},
		{"root", "swapctl -lh", []string{"Size", "/dev/sd0b", "1024M"}, "", 0},
		{"root", "swapctl -sh", []string{"total: 1024M allocated, 0B used, 1024M available"}, "", 0},
		{"root", "bioctl softraid0", nil, "", 0},
		{"root", "bioctl sd0", nil, "Can't locate sd0 device", 1},
		{"root", "usbdevs -v", []string{"Controller /dev/usb0:", "xHCI root hub", "uhub0"}, "", 0},
		{"root", "df", []string{"512-blocks", "/dev/sd0a", "/dev/sd0g"}, "", 0},
		{"root", "df -k", []string{"1K-blocks", "/dev/sd0a", "1029120"}, "", 0},
		{"root", "df -h /var", []string{"/dev/sd0e", "4.0G", "/var"}, "", 0},
		{"root", "mount", []string{"/dev/sd0a on / type ffs", "/dev/sd0g on /home type ffs"}, "", 0},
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

	out, _, _ := runShell(t, e, "root", "df -h /var")
	if strings.Contains(out, "/home") {
		t.Errorf("df -h /var leaked /home: %q", out)
	}
}

func TestRealOpenBSDArm64BaseImage(t *testing.T) {
	mountsPath := os.Getenv("CONFUSSHION_OPENBSD_ARM64_BASE")
	if mountsPath == "" {
		t.Skip("set CONFUSSHION_OPENBSD_ARM64_BASE to test against real OpenBSD 8.0 arm64 base.mounts")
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
	out, _, code := runShell(t, e, "root", "file /bin/ksh && uname -a && sysctl -n hw.model")
	if code != 0 || !strings.Contains(out, "AArch64") || !strings.Contains(out, "OpenBSD") {
		t.Fatalf("real OpenBSD arm64 check code=%d out=%q", code, out)
	}
}

func TestOpenBSDAuditFixes(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	// Shell errors must use ksh: prefix, not bash:.
	_, errOut, code := runShell(t, e, "root", "nosuchcmd")
	if code != 127 || !strings.Contains(errOut, "ksh: nosuchcmd: not found") {
		t.Errorf("nosuchcmd => code=%d err=%q, want ksh: not found", code, errOut)
	}
	// ls -lh must format human-readable size and lowercase symlink mode.
	out, errOut, code := runShell(t, e, "root", "ls -lh /bin/ls")
	if code != 0 || errOut != "" || strings.Contains(out, "Lrwx") || !strings.Contains(out, "root") {
		t.Errorf("ls -lh /bin/ls => code=%d out=%q err=%q", code, out, errOut)
	}
	// stat -f must format BSD stat specifiers.
	out, errOut, code = runShell(t, e, "root", "stat -f '%Su:%Sg:%Sp' /bin/ls")
	if code != 0 || errOut != "" || !strings.Contains(out, "root:") || strings.Contains(out, "Lrwx") {
		t.Errorf("stat -f => code=%d out=%q err=%q", code, out, errOut)
	}
	// Shebang-less script must execute via /bin/sh without bad interpreter error.
	out, errOut, code = runShell(t, e, "root", `printf 'echo ran-ok\n' > /tmp/upnpsetup && chmod 755 /tmp/upnpsetup && /tmp/upnpsetup`)
	if code != 0 || errOut != "" || out != "ran-ok\n" {
		t.Errorf("shebang-less script => code=%d out=%q err=%q", code, out, errOut)
	}
	// OpenBSD-native userinfo / groupinfo and sshd -V.
	out, errOut, code = runShell(t, e, "root", "userinfo root")
	if code != 0 || errOut != "" || !strings.Contains(out, "login\troot") || !strings.Contains(out, "shell\t/bin/ksh") {
		t.Errorf("userinfo root => code=%d out=%q err=%q", code, out, errOut)
	}
	out, errOut, code = runShell(t, e, "root", "groupinfo wheel")
	if code != 0 || errOut != "" || !strings.Contains(out, "name\twheel") {
		t.Errorf("groupinfo wheel => code=%d out=%q err=%q", code, out, errOut)
	}
	_, errOut, code = runShell(t, e, "root", "sshd -V")
	if code != 0 || !strings.Contains(errOut, "OpenSSH_") {
		t.Errorf("sshd -V => code=%d err=%q", code, errOut)
	}
}

func TestOpenBSDLoginBannerAndMOTD(t *testing.T) {
	e, err := New(nil, Config{Hostname: "puffy-arm64", IPv4: "172.16.20.12"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	if !strings.HasSuffix(e.MOTD, "include that as well.\n") || strings.HasSuffix(e.MOTD, "\n\n") {
		t.Errorf("MOTD trailing newline mismatch: %q", e.MOTD)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	gotMOTD, err := fsys.ReadFile("/etc/motd")
	if err != nil || string(gotMOTD) != e.MOTD {
		t.Errorf("/etc/motd = %q, %v", string(gotMOTD), err)
	}
	now := time.Date(2026, 12, 5, 15, 30, 0, 0, time.UTC)
	banner := e.LoginBanner(now)
	wantPrefix := "Last login: Sat Dec  5 13:30:00 2026 from 172.16.20.2\n"
	if banner != wantPrefix+e.MOTD {
		t.Errorf("LoginBanner = %q, want %q", banner, wantPrefix+e.MOTD)
	}
	// utmp records only pty sessions: w and who see an interactive login,
	// not a non-interactive exec.
	if out, _, code := runShell(t, e, "ops", "last"); code != 0 || !strings.Contains(out, "172.16.20.2") {
		t.Errorf("last code=%d out=%q, want 172.16.20.2", code, out)
	}
	if out, _, code := runShell(t, e, "ops", "who"); code != 0 || out != "" {
		t.Errorf("non-interactive who code=%d out=%q, want empty", code, out)
	}
	if out, _, code := runShell(t, e, "ops", "w"); code != 0 || strings.Contains(out, "172.16.20.2") || !strings.Contains(out, " 0 users,") {
		t.Errorf("non-interactive w code=%d out=%q, want 0 users and no session", code, out)
	}
	for _, cmd := range []string{"who", "w"} {
		out, _, code := runInteractive(t, e, "ops", cmd)
		if code != 0 || !strings.Contains(out, "172.16.20.2") {
			t.Errorf("interactive %s code=%d out=%q, want 172.16.20.2", cmd, code, out)
		}
	}
}

// TestConfig checks config(8) against usr.sbin/config/main.c: the Cisco-style
// `config terminal` probe gets the error real OpenBSD gives.
func TestConfig(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	usage := "usage: config [-p] [-b builddir] [-s srcdir] [config-file]\n" +
		"       config -e [-u] [-c cmdfile] [-f | -o outfile] infile\n"
	for _, tc := range []struct {
		cmd     string
		code    int
		wantErr string
	}{
		{"config terminal", 2, "config: cannot read terminal: No such file or directory\n"},
		{"config", 2, "config: cannot read CONFIG: No such file or directory\n"},
		{"config a b", 1, usage},
		{"config -x", 1, "config: unknown option -- x\n" + usage},
		{"config -b", 1, "config: option requires an argument -- b\n" + usage},
		{"config -e", 1, usage},
		{"config -b /tmp/build -s /usr/src/sys GENERIC", 2, "config: cannot read GENERIC: No such file or directory\n"},
	} {
		out, errOut, code := runShell(t, e, "root", tc.cmd)
		if code != tc.code || out != "" || errOut != tc.wantErr {
			t.Errorf("%q => code=%d out=%q err=%q, want code=%d err=%q", tc.cmd, code, out, errOut, tc.code, tc.wantErr)
		}
	}
}

// TestNslookup checks nslookup(1) against usr.bin/dig/nslookup.c: A records
// only, a single label tried in the search domain first, the site's hosts
// from its server, DNS for other names, and NXDOMAIN for the name as typed.
func TestNslookup(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	usr, _ := e.LookupPersonaUser("root")
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: usr.Name, Group: usr.Group}
	hosts, err := fsys.ReadFile("/etc/hosts")
	if err != nil {
		t.Fatal(err)
	}
	var local, localIP string
	for line := range strings.Lines(string(hosts)) {
		if f := strings.Fields(line); len(f) >= 2 && !strings.HasPrefix(f[0], "127.") && !strings.Contains(f[0], ":") && !strings.HasPrefix(f[0], "#") {
			local, localIP = f[len(f)-1], f[0]
		}
	}
	gw := e.Config.Gateway
	header := "Server:\t\t" + gw + "\nAddress:\t" + gw + "#53\n\n"
	for _, tc := range []struct {
		cmd, want string
		code      int
	}{
		{"nslookup example.com", header + "Non-authoritative answer:\nName:\texample.com\nAddress: 93.184.215.14\n\n", 0},
		{"nslookup " + local, header + "Non-authoritative answer:\nName:\t" + local + "." + e.Config.Domain + "\nAddress: " + localIP + "\n\n", 0},
		{"nslookup nosuch.invalid", header + "** server can't find nosuch.invalid: NXDOMAIN\n\n", 1},
		{"nslookup nosuch", header + "** server can't find nosuch: NXDOMAIN\n\n", 1},
	} {
		sh := shell.New(fsys, 1200, usr.Home, e.InitialEnv(usr.Name))
		var out, errOut bytes.Buffer
		sh.Stdout, sh.Stderr = &out, &errOut
		sh.Cmds = e.Commands()
		sh.Resolve = func(_ context.Context, name string) []netip.Addr {
			if name == "example.com" {
				return []netip.Addr{netip.MustParseAddr("2606:2800:21f:cb07:6820:80da:af6b:8b2c"), netip.MustParseAddr("93.184.215.14")}
			}
			return nil
		}
		if code := sh.RunCommand(t.Context(), tc.cmd); code != tc.code || out.String() != tc.want || errOut.String() != "" {
			t.Errorf("%q => code=%d out=%q err=%q, want code=%d out=%q", tc.cmd, code, out.String(), errOut.String(), tc.code, tc.want)
		}
	}
}

func TestOpenBSDConsistencyAuditFixes(t *testing.T) {
	boot := time.Now().UTC().Add(-(12*24*time.Hour + 3*time.Hour + 45*time.Minute))
	e, err := New(nil, Config{Hostname: "puffy-arm64", IPv4: "10.91.7.12", Gateway: "10.91.7.1", BootTime: boot})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}

	// 1. Seeded kernel, device nodes, daemons, and BSD checksum binaries exist.
	for _, p := range []string{
		"/bsd", "/dev/usb0", "/sbin/init", "/sbin/nologin", "/sbin/pflogd", "/sbin/umount",
		"/usr/sbin/syslogd", "/usr/sbin/ntpd", "/usr/libexec/sftp-server",
		"/bin/md5", "/bin/sha256",
	} {
		if _, err := fsys.Stat(p); err != nil {
			t.Errorf("expected %s to exist: %v", p, err)
		}
	}

	// 2. Custom IPv4 reflected in ifconfig broadcast, route subnet, and netstat -i; unknown iface fails.
	if out, _, code := runShell(t, e, "root", "ifconfig bse0"); code != 0 || !strings.Contains(out, "broadcast 10.91.7.255") || strings.Contains(out, "lo0:") {
		t.Errorf("ifconfig bse0 => code=%d out=%q", code, out)
	}
	if _, errOut, code := runShell(t, e, "root", "ifconfig eth0"); code == 0 || !strings.Contains(errOut, "no such interface") {
		t.Errorf("ifconfig eth0 => code=%d err=%q", code, errOut)
	}
	if out, _, code := runShell(t, e, "root", "route -n show"); code != 0 || !strings.Contains(out, "10.91.7/24") {
		t.Errorf("route -n show => code=%d out=%q", code, out)
	}
	if out, _, code := runShell(t, e, "root", "netstat -i"); code != 0 || !strings.Contains(out, "10.91.7/24") || !strings.Contains(out, "Ipkts") {
		t.Errorf("netstat -i => code=%d out=%q", code, out)
	}

	// 3. pfctl -si reflects dynamic BootTime.
	if out, _, code := runShell(t, e, "root", "pfctl -si"); code != 0 || !strings.Contains(out, "Enabled for 12 days 03:45:") {
		t.Errorf("pfctl -si => code=%d out=%q", code, out)
	}

	// 4. rcctl rejects unknown services and non-root mutating actions.
	if _, errOut, code := runShell(t, e, "root", "rcctl check nosuch"); code == 0 || !strings.Contains(errOut, "does not exist") {
		t.Errorf("rcctl check nosuch => code=%d err=%q", code, errOut)
	}
	if _, errOut, code := runShell(t, e, "ops", "rcctl restart sshd"); code == 0 || !strings.Contains(errOut, "need root privileges") {
		t.Errorf("rcctl restart as ops => code=%d err=%q", code, errOut)
	}

	// 5. pkg_info filters by package name and rejects missing packages.
	if out, _, code := runShell(t, e, "root", "pkg_info bash"); code != 0 || !strings.Contains(out, "bash-5.2.37") || strings.Contains(out, "wget") {
		t.Errorf("pkg_info bash => code=%d out=%q", code, out)
	}
	if _, errOut, code := runShell(t, e, "root", "pkg_info nosuchpkg"); code == 0 || !strings.Contains(errOut, "can't find package") {
		t.Errorf("pkg_info nosuchpkg => code=%d err=%q", code, errOut)
	}

	// 6. id resolves supplementary groups from /etc/group for mellis and ops.
	if out, _, code := runShell(t, e, "root", "id mellis"); code != 0 || !strings.Contains(out, "0(wheel)") || !strings.Contains(out, "20(staff)") {
		t.Errorf("id mellis => code=%d out=%q", code, out)
	}

	// 7. umount reports Device busy for mounted partitions and not currently mounted for others.
	if _, errOut, code := runShell(t, e, "root", "umount /var"); code == 0 || !strings.Contains(errOut, "Device busy") {
		t.Errorf("umount /var => code=%d err=%q", code, errOut)
	}
	if _, errOut, code := runShell(t, e, "root", "umount /mnt"); code == 0 || !strings.Contains(errOut, "not currently mounted") {
		t.Errorf("umount /mnt => code=%d err=%q", code, errOut)
	}
}
