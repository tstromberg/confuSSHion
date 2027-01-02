package haiku

import (
	"bytes"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/mount"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func newTestEnv(t *testing.T) *Env {
	t.Helper()
	e, err := New(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "user", Group: "root", Size: 2048},
	}, Config{Hostname: "shredder"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	return e
}

func runShell(t *testing.T, e *Env, cmd string) (stdout, stderr string, code int) {
	t.Helper()
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "user", Group: "root"}
	sh := shell.New(fsys, 1200, "/boot/home", e.InitialEnv("user"))
	var outBuf, errBuf bytes.Buffer
	sh.Stdin = strings.NewReader("")
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Cmds = e.Commands()
	exitCode := sh.RunCommand(t.Context(), cmd)
	return outBuf.String(), errBuf.String(), exitCode
}

func TestHaikuSuFromNonRootRequiresTerminal(t *testing.T) {
	e := newTestEnv(t)
	const targetPassword = "fixture"
	overlay := vfs.NewOverlay(nil)
	overlay.SetPasswordCheck(func(user, pw string) (bool, bool) {
		return user == "user" && pw == targetPassword, user == "user"
	})
	fsys := &vfs.FS{Base: e.Base, Over: overlay, User: "sshd", Group: "sshd"}
	sh := shell.New(fsys, 1200, "/boot/home", e.InitialEnv("sshd"))
	sh.Cmds = e.Commands()
	sh.Stdin = strings.NewReader(targetPassword + "\n")
	var stdout, stderr bytes.Buffer
	sh.Stdout, sh.Stderr = &stdout, &stderr
	code := sh.RunCommand(t.Context(), "su -c whoami")
	if code != 1 || stdout.Len() != 0 || stderr.String() != "Error: Failed to open tty: Device not found\n" {
		t.Errorf("su without terminal = %d, %q, %q", code, stdout.String(), stderr.String())
	}
}

func TestHaikuPersonaAndCommands(t *testing.T) {
	e := newTestEnv(t)

	tests := []struct {
		name string
		cmd  string
		want string
	}{
		{"uname -a", "uname -a", "Haiku shredder 1 hrev57937+129 Sep 11 2024 06:51:47 x86_64 x86_64 Haiku"},
		{"sysinfo", "sysinfo", "Haiku 1 (x86_64)"},
		{"pkgman list", "pkgman list", "haiku_datatranslators"},
		{"ps", "ps", "package_daemon"},
		{"df", "df", "/dev/disk/scsi/0/0/0/0"},
		{"ifconfig", "ifconfig", "/dev/net/ipro1000/0"},
		{"route", "route", "10.48.2.1"},
		{"listdev", "listdev", "82540EM Gigabit Ethernet"},
		{"listattr", "listattr /boot/home/Desktop/Welcome.txt", "BEOS:TYPE"},
		{"lsindex", "lsindex", "BEOS:TYPE"},
		{"id", "id", "uid=0(user)"},
		{"prompt", "pwd", "/boot/home"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, errOut, code := runShell(t, e, tc.cmd)
			if code != 0 {
				t.Errorf("exit = %d, want 0 (out=%q err=%q)", code, out, errOut)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("stdout = %q, want substring %q", out, tc.want)
			}
		})
	}

	if got := e.Prompt("user", "/boot/home"); got != "~> " {
		t.Errorf("Prompt(/boot/home) = %q, want '~> '", got)
	}

	// Verify ELF validation accepts x86_64 and rejects arm64.
	x86 := make([]byte, 32)
	copy(x86, "\x7fELF\x02\x01\x01")
	x86[18] = 62
	if msg := e.CheckELF(x86, "./app"); msg != "" {
		t.Errorf("CheckELF(x86_64) = %q, want empty", msg)
	}
	arm64 := make([]byte, 32)
	copy(arm64, "\x7fELF\x02\x01\x01")
	arm64[18] = 183
	if msg := e.CheckELF(arm64, "./app"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("CheckELF(arm64) = %q, want Exec format error", msg)
	}
}

func TestHaikuDiskAndDeviceConsistency(t *testing.T) {
	e := newTestEnv(t)

	// Verify authentic Haiku device nodes exist in VFS.
	for _, devPath := range []string{
		"/dev/disk/scsi/0/0/0/raw",
		"/dev/disk/scsi/0/0/0/0",
		"/dev/net/ipro1000/0",
		"/dev/bus/pci",
		"/dev/bus/usb",
		"/boot/system/bin/driveinfo",
		"/boot/system/bin/listusb",
		"/boot/system/bin/mountvolume",
	} {
		out, errOut, code := runShell(t, e, "stat "+devPath)
		if code != 0 {
			t.Errorf("stat %s failed: code=%d out=%q err=%q", devPath, code, out, errOut)
		}
	}

	// Verify df and mount never leak non-existent /dev/disk/ahci paths.
	for _, cmd := range []string{"df", "mount", "mountvolume"} {
		out, errOut, code := runShell(t, e, cmd)
		if code != 0 {
			t.Fatalf("%s exit=%d err=%q", cmd, code, errOut)
		}
		if strings.Contains(out, "/dev/disk/ahci") {
			t.Errorf("%s leaked non-existent /dev/disk/ahci path:\n%s", cmd, out)
		}
		if !strings.Contains(out, "/dev/disk/scsi/0/0/0/0") {
			t.Errorf("%s missing /dev/disk/scsi/0/0/0/0:\n%s", cmd, out)
		}
	}

	// Verify df -b and path filtering match driveinfo block count.
	dfBoot, errOut, code := runShell(t, e, "df -b /boot")
	if code != 0 {
		t.Fatalf("df -b /boot exit=%d err=%q", code, errOut)
	}
	if !strings.Contains(dfBoot, "134217728") || !strings.Contains(dfBoot, "/dev/disk/scsi/0/0/0/0") {
		t.Errorf("df -b /boot unexpected output:\n%s", dfBoot)
	}
	if strings.Contains(dfBoot, "packagefs") {
		t.Errorf("df -b /boot should only display /boot mount:\n%s", dfBoot)
	}

	diOut, errOut, code := runShell(t, e, "driveinfo")
	if code != 0 {
		t.Fatalf("driveinfo exit=%d err=%q", code, errOut)
	}
	for _, want := range []string{"/dev/disk/scsi/0/0/0/raw", "Crucial", "M4-CT064M4SSD2", "512 bytes", "134217728", "64.00 GiB"} {
		if !strings.Contains(diOut, want) {
			t.Errorf("driveinfo missing %q:\n%s", want, diOut)
		}
	}

	// Verify syslog contains matching AHCI/SCSI/BFS boot lines.
	sysOut, _, code := runShell(t, e, "cat /boot/system/var/log/syslog")
	if code != 0 {
		t.Fatalf("cat syslog failed: code=%d", code)
	}
	for _, want := range []string{"/dev/disk/scsi/0/0/0/raw", "/dev/disk/scsi/0/0/0/0", "Crucial M4-CT064M4SSD2", "64.00 GiB"} {
		if !strings.Contains(sysOut, want) {
			t.Errorf("syslog missing %q:\n%s", want, sysOut)
		}
	}

	// Verify listdev includes Host bridge, VGA/Display, USB xHCI, SATA/AHCI, Gigabit Ethernet, ISA bridge.
	ldOut, _, code := runShell(t, e, "listdev")
	if code != 0 {
		t.Fatalf("listdev failed: code=%d", code)
	}
	for _, want := range []string{"Host bridge", "VGA", "XHCI", "AHCI", "82540EM Gigabit Ethernet", "ISA bridge"} {
		if !strings.Contains(ldOut, want) {
			t.Errorf("listdev missing %q:\n%s", want, ldOut)
		}
	}

	usbOut, _, code := runShell(t, e, "listusb")
	if code != 0 || !strings.Contains(usbOut, "/dev/bus/usb/0/hub") {
		t.Errorf("listusb code=%d out=%q", code, usbOut)
	}
}

func TestRealHaikuBaseImage(t *testing.T) {
	mountsPath := os.Getenv("CONFUSSHION_HAIKU_BASE")
	if mountsPath == "" {
		t.Skip("set CONFUSSHION_HAIKU_BASE to test against real Haiku R1/beta5 base.mounts")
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
	out, _, code := runShell(t, e, "ls /boot/system/lib/libroot.so && file /boot/system/bin/sysinfo && sysinfo")
	if code != 0 || !strings.Contains(out, "libroot.so") || !strings.Contains(out, "AMD64") {
		t.Fatalf("real Haiku check code=%d out=%q", code, out)
	}
}

func TestHaikuAuditFixes(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	// ls -lh $(which ls) must show realistic size (139K, never 64 bytes).
	out, errOut, code := runShell(t, e, `ls -lh $(which ls)`)
	if code != 0 || errOut != "" || !strings.Contains(out, "139K") {
		t.Errorf("ls -lh $(which ls) => code=%d out=%q err=%q, want 139K", code, out, errOut)
	}
	// Symlinks must render with lowercase 'l', never Go's 'L'.
	out, _, code = runShell(t, e, `ls -la /`)
	if code != 0 || strings.Contains(out, "Lrwx") || !strings.Contains(out, "lrwx") {
		t.Errorf("ls -la / symlink mode wrong: %q", out)
	}
	// passwd runs natively, without LLM fallback. Haiku's reads only
	// /dev/tty, so with no terminal piped passwords never reach it.
	out, errOut, code = runShell(t, e, `echo -e "old\nNewPass123\nNewPass123" | passwd`)
	if code != 1 || errOut != "Error: Failed to open tty: Device not found\n" {
		t.Errorf("passwd via pipe => code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestHaikuDynamicUserAndProfile(t *testing.T) {
	e, err := New(nil, Config{Hostname: "shredder", IPv4: "10.77.5.19"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	if got := e.Info().MOTD; got != "Welcome to the Haiku shell.\n\n" {
		t.Errorf("Info().MOTD = %q", got)
	}

	over := vfs.NewOverlay(nil)
	rootFS := &vfs.FS{Base: e.Base, Over: over, User: "root", Group: "root"}
	fsys := &vfs.FS{Base: e.Base, Over: over, User: "claude", Group: "users"}
	home1 := e.ProvisionUser(rootFS, env.User{Name: "claude"})
	home2 := e.ProvisionUser(rootFS, env.User{Name: "second"})
	if home1 != "/boot/home" || home2 != "/boot/home" {
		t.Errorf("ProvisionUser homes = %q, %q; want /boot/home", home1, home2)
	}

	passwdRaw, err := fsys.ReadFile("/boot/system/settings/etc/passwd")
	if err != nil {
		t.Fatalf("ReadFile passwd: %v", err)
	}
	passwdText := string(passwdRaw)
	if !strings.Contains(passwdText, "claude:x:1000:100:claude:/boot/home:/bin/bash") {
		t.Errorf("passwd missing claude UID 1000:\n%s", passwdText)
	}
	if !strings.Contains(passwdText, "second:x:1001:100:second:/boot/home:/bin/bash") {
		t.Errorf("passwd missing collision-free UID 1001 for second user:\n%s", passwdText)
	}

	runAs := func(cmd string) (string, string, int) {
		sh := shell.New(fsys, 1200, "/boot/home", e.InitialEnv("claude"))
		var outBuf, errBuf bytes.Buffer
		sh.Stdin = strings.NewReader("")
		sh.Stdout = &outBuf
		sh.Stderr = &errBuf
		sh.Cmds = e.Commands()
		if cmd == "who" { // which lists logins on a terminal
			sh.AttachTerminal(&outBuf)
		}
		c := sh.RunCommand(t.Context(), cmd)
		return outBuf.String(), errBuf.String(), c
	}

	out, errOut, code := runAs("ps")
	if code != 0 || !strings.Contains(out, "claude   /bin/bash") {
		t.Errorf("ps as claude => code=%d out=%q err=%q", code, out, errOut)
	}

	out, errOut, code = runAs("who")
	if code != 0 || !strings.Contains(out, "claude") || !strings.Contains(out, "(10.77.5.2)") {
		t.Errorf("who as claude => code=%d out=%q err=%q (want claude and 10.77.5.2)", code, out, errOut)
	}

	out, errOut, code = runAs("cat /etc/profile")
	if code != 0 || !strings.Contains(out, `echo "Welcome to the Haiku shell."`) {
		t.Errorf("cat /etc/profile => code=%d out=%q err=%q", code, out, errOut)
	}

	// Haiku has no cron/crontab (uses launch_daemon).
	out, errOut, code = runAs("crontab -l")
	if code != 127 || !strings.Contains(errOut, "crontab: command not found") {
		t.Errorf("crontab -l on Haiku => code=%d out=%q err=%q, want 127 command not found", code, out, errOut)
	}
}

func TestHaikuConsistencyAuditFixes(t *testing.T) {
	e, err := New(nil, Config{Hostname: "shredder", IPv4: "10.99.4.21", Gateway: "10.99.4.1"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	// 1. Custom IPv4/Gateway reflected in resolv.conf, ifconfig, route, and netstat.
	if out, _, code := runShell(t, e, "cat /boot/system/settings/network/resolv.conf"); code != 0 || !strings.Contains(out, "nameserver 10.99.4.1") {
		t.Errorf("resolv.conf = %q (code=%d)", out, code)
	}
	if out, _, code := runShell(t, e, "ifconfig /dev/net/ipro1000/0"); code != 0 || !strings.Contains(out, "Bcast: 10.99.4.255") || strings.Contains(out, "Local Loopback") {
		t.Errorf("ifconfig /dev/net/ipro1000/0 = %q (code=%d)", out, code)
	}
	if _, errOut, code := runShell(t, e, "ifconfig eth0"); code == 0 || !strings.Contains(errOut, "Could not open interface") {
		t.Errorf("ifconfig eth0 => code=%d err=%q", code, errOut)
	}
	if out, _, code := runShell(t, e, "route"); code != 0 || !strings.Contains(out, "10.99.4.0") || !strings.Contains(out, "10.99.4.1") {
		t.Errorf("route = %q (code=%d)", out, code)
	}
	if out, _, code := runShell(t, e, "netstat"); code != 0 || !strings.Contains(out, "10.99.4.2:54112") {
		t.Errorf("netstat = %q (code=%d)", out, code)
	}

	// 2. Haiku server binaries, Tracker/Deskbar, sftp-server, and USB device node exist on disk.
	for _, p := range []string{
		"/boot/system/servers/launch_daemon",
		"/boot/system/servers/package_daemon",
		"/boot/system/servers/app_server",
		"/boot/system/servers/net_server",
		"/boot/system/Tracker",
		"/boot/system/Deskbar",
		"/boot/system/lib/sftp-server",
		"/dev/bus/usb/0/1",
	} {
		if _, errOut, code := runShell(t, e, "stat "+p); code != 0 {
			t.Errorf("stat %s failed: code=%d err=%q", p, code, errOut)
		}
	}

	// 3. nobody account in LookupPersonaUser matches /etc/passwd.
	if u, ok := e.LookupPersonaUser("nobody"); !ok || u.UID != 65534 || u.GID != 65534 {
		t.Errorf("LookupPersonaUser(nobody) = %+v (ok=%v)", u, ok)
	}

	// 4. pkgman list reflects running HaikuPorts services, and pkgman list-repos works.
	out, _, code := runShell(t, e, "pkgman list")
	if code != 0 {
		t.Fatalf("pkgman list failed: code=%d", code)
	}
	for _, pkg := range []string{"openjdk17", "nodejs20", "apache", "postgresql15", "redis", "perl", "vim"} {
		if !strings.Contains(out, pkg) {
			t.Errorf("pkgman list missing %q:\n%s", pkg, out)
		}
	}
	if out, _, code := runShell(t, e, "pkgman list-repos"); code != 0 || !strings.Contains(out, "HaikuPorts") {
		t.Errorf("pkgman list-repos => code=%d out=%q", code, out)
	}

	// 5. ps includes launch_daemon; sysinfo lists all 4 CPUs and supports -mem/-cpu.
	if out, _, code := runShell(t, e, "ps"); code != 0 || !strings.Contains(out, "launch_daemon") {
		t.Errorf("ps missing launch_daemon: code=%d out=%q", code, out)
	}
	if out, _, code := runShell(t, e, "sysinfo -cpu"); code != 0 || !strings.Contains(out, "CPU #3:") || strings.Contains(out, "total memory") {
		t.Errorf("sysinfo -cpu => code=%d out=%q", code, out)
	}

	// 6. listattr/catattr report file-type-accurate BEOS:TYPE and reject missing attributes.
	if out, _, code := runShell(t, e, "catattr BEOS:TYPE /boot/system/bin/ls"); code != 0 || !strings.Contains(out, "application/x-vnd.be-elfexecutable") {
		t.Errorf("catattr BEOS:TYPE ls => code=%d out=%q", code, out)
	}
	if out, _, code := runShell(t, e, "catattr BEOS:TYPE /boot/home"); code != 0 || !strings.Contains(out, "application/x-vnd.Be-directory") {
		t.Errorf("catattr BEOS:TYPE /boot/home => code=%d out=%q", code, out)
	}
	if _, errOut, code := runShell(t, e, "catattr NO_SUCH_ATTR /boot/home/Desktop/Welcome.txt"); code == 0 || !strings.Contains(errOut, "not found") {
		t.Errorf("catattr missing => code=%d err=%q", code, errOut)
	}
}
