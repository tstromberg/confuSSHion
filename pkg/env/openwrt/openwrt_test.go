package openwrt

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func newTestShell(t *testing.T) (envInst *Env, sh *shell.Shell, outBuf, errBuf *bytes.Buffer) {
	t.Helper()
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{
		Base:  e.Base,
		Over:  vfs.NewOverlay(nil),
		User:  "root",
		Group: "root",
	}
	outBuf = &bytes.Buffer{}
	errBuf = &bytes.Buffer{}
	sh = shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = outBuf
	sh.Stderr = errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q (args=%v)", p.Path, p.Args)
		return 127
	}
	return e, sh, outBuf, errBuf
}

func run(t *testing.T, sh *shell.Shell, outBuf, errBuf *bytes.Buffer, cmd string) (code int, stdout, stderr string) {
	t.Helper()
	outBuf.Reset()
	errBuf.Reset()
	code = sh.RunCommand(context.Background(), cmd)
	return code, outBuf.String(), errBuf.String()
}

func TestOpenWrtCommandsLLMFree(t *testing.T) {
	e, sh, outBuf, errBuf := newTestShell(t)
	if got := e.Info().SSHBanner; got != DefaultSSHBanner {
		t.Fatalf("SSHBanner = %q, want %q", got, DefaultSSHBanner)
	}

	cases := []struct {
		cmd  string
		want string
	}{
		{"uname -m", "mips"},
		{"uname -a", "Linux OpenWrt 6.6.86"},
		{"cat /etc/openwrt_release", "OpenWrt"},
		{"busybox", "BusyBox v1.36.1"},
		{"busybox uname -m", "mips"},
		{"uci show system", "hostname='OpenWrt'"},
		{"uci get system.@system[0].hostname", "OpenWrt"},
		{"opkg list-installed", "dropbear"},
		{"iwinfo", "OpenWrt-Office"},
		{"logread", "dropbear"},
		{"ubus list", "network.interface.wan"},
		{"ip addr", "br-lan"},
		{"ifconfig", "192.168.1.1"},
		{"route", "wan"},
		{"netstat -an", "dropbear"},
		{"free", "254784"},
		{"df -h", "/overlay"},
		{"ps", "/sbin/procd"},
		{"top", "Load average"},
		{"cat /proc/mtd", "u-boot"},
		{"cat /proc/cpuinfo", "MIPS 1004Kc"},
		{"iptables -L", "Chain INPUT"},
	}
	for _, tc := range cases {
		code, stdout, stderr := run(t, sh, outBuf, errBuf, tc.cmd)
		if code != 0 {
			t.Errorf("%q exit=%d stderr=%q stdout=%q", tc.cmd, code, stderr, stdout)
		}
		if !strings.Contains(stdout, tc.want) {
			t.Errorf("%q stdout = %q, want substring %q", tc.cmd, stdout, tc.want)
		}
	}

	// Mirai / IoT scanner BusyBox applet probe: must return authentic applet not found!
	code, _, stderr := run(t, sh, outBuf, errBuf, "/bin/busybox ECCHI")
	if code != 127 || !strings.Contains(stderr, "ECCHI: applet not found") {
		t.Errorf("busybox ECCHI: exit=%d stderr=%q, want 127 + applet not found", code, stderr)
	}
}

func TestOpenWrtCheckELF(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	makeELF := func(class elf.Class, machine elf.Machine) []byte {
		buf := make([]byte, 24)
		copy(buf[0:4], "\x7fELF")
		buf[4] = byte(class)
		buf[5] = byte(elf.ELFDATA2LSB)
		binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
		return buf
	}
	if msg := e.CheckELF(makeELF(elf.ELFCLASS32, elf.EM_MIPS), "./bot.mipsel"); msg != "" {
		t.Errorf("mipsel ELF rejected: %q", msg)
	}
	if msg := e.CheckELF(makeELF(elf.ELFCLASS64, elf.EM_X86_64), "./bot.x86"); !strings.Contains(msg, "./bot.x86: Exec format error") {
		t.Errorf("x86_64 ELF error = %q, want ash Exec format error", msg)
	}
}

func TestOpenWrtRealRootfsVarSymlink(t *testing.T) {
	// Official OpenWrt 24.10.1 rootfs symlinks /var -> tmp.
	baseNodes := map[string]*vfs.Node{
		"/":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/tmp": {Mode: fs.ModeDir | 0o1777, Owner: "root", Group: "root"},
		"/var": {Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root", Target: "tmp"},
	}
	e, err := New(baseNodes, Config{})
	if err != nil {
		t.Fatalf("New() with /var -> tmp symlink failed: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	for _, p := range []string{"/var/run", "/var/log"} {
		st, statErr := fsys.Stat(p)
		if statErr != nil || !st.Mode.IsDir() {
			t.Errorf("Stat(%q) = (%v, %v), want directory through /var -> tmp", p, st, statErr)
		}
	}
}

func TestOpenWrtStorageAndDeviceConsistency(t *testing.T) {
	e, sh, outBuf, errBuf := newTestShell(t)
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}

	for _, wantDev := range []struct {
		path         string
		major, minor int
	}{
		{"/dev/null", 1, 3},
		{"/dev/zero", 1, 5},
		{"/dev/random", 1, 8},
		{"/dev/urandom", 1, 9},
		{"/dev/tty", 5, 0},
		{"/dev/mtd0", 90, 0},
		{"/dev/mtd4", 90, 8},
		{"/dev/mtdblock0", 31, 0},
		{"/dev/mtdblock4", 31, 4},
		{"/dev/ubi0", 251, 0},
		{"/dev/ubi0_0", 251, 1},
		{"/dev/root", 254, 0},
	} {
		st, err := fsys.Stat(wantDev.path)
		if err != nil {
			t.Fatalf("Stat(%s): %v", wantDev.path, err)
		}
		if st.Major != wantDev.major || st.Minor != wantDev.minor {
			t.Errorf("%s major:minor = %d:%d, want %d:%d", wantDev.path, st.Major, st.Minor, wantDev.major, wantDev.minor)
		}
	}
	for _, p := range []string{
		"/overlay/upper", "/overlay/work", "/proc/partitions", "/proc/filesystems", "/proc/swaps",
		"/etc/config/fstab", "/sys/block/mtdblock0/size", "/sys/block/mtdblock4/size",
	} {
		if _, err := fsys.Stat(p); err != nil {
			t.Errorf("missing %s: %v", p, err)
		}
	}
	// Verify /sys/block/mtdblock4/size (514048 sectors) matches /proc/mtd (0x0fb00000 = 263192576 bytes).
	if raw, err := fsys.ReadFile("/sys/block/mtdblock4/size"); err != nil || strings.TrimSpace(string(raw)) != "514048" {
		t.Errorf("mtdblock4/size = %q (err=%v), want 514048", string(raw), err)
	}

	for _, tc := range []struct {
		cmd   string
		wants []string
	}{
		{"dmesg", []string{"mt7621-nand", "ubi0: attaching mtd4", "UBIFS"}},
		{"mount", []string{"/dev/root on /rom type squashfs", "tmpfs on /dev type tmpfs", "devpts on /dev/pts type devpts", "overlayfs:/overlay on / type overlay"}},
		{"df -T", []string{"1K-blocks", "squashfs", "ubifs", "overlay"}},
		{"df -k", []string{"1K-blocks", "219340"}},
		{"df -h / /overlay", []string{"overlayfs:/overlay", "ubi0:rootfs_data"}},
		{"du -sh /etc/config", []string{"/etc/config"}},
		{"lsmod", []string{"mt7603e", "nf_tables"}},
		{"block info", []string{"/dev/root:", `TYPE="squashfs"`, "/dev/ubi0_0:", `TYPE="ubifs"`}},
		{"block detect", []string{"config 'global'", "auto_mount"}},
		{"blkid", []string{"/dev/root:", "/dev/ubi0_0:", "8d4e2f1a-6c9b-4a3e-9f1d-2b3c4d5e6f7a"}},
		{"busybox --list", []string{"du", "umount", "lsmod", "blkid", "fdisk"}},
	} {
		code, stdout, stderr := run(t, sh, outBuf, errBuf, tc.cmd)
		if code != 0 || stderr != "" {
			t.Errorf("%q => code=%d stderr=%q stdout=%q", tc.cmd, code, stderr, stdout)
		}
		for _, want := range tc.wants {
			if !strings.Contains(stdout, want) {
				t.Errorf("%q missing %q in:\n%s", tc.cmd, want, stdout)
			}
		}
	}
	if _, stdout, _ := run(t, sh, outBuf, errBuf, "df -h / /overlay"); strings.Contains(stdout, "/rom") {
		t.Errorf("df -h / /overlay should filter out /rom:\n%s", stdout)
	}

	// umount on busy mount exits 1 with Resource busy.
	if code, _, stderr := run(t, sh, outBuf, errBuf, "umount /overlay"); code != 1 || !strings.Contains(stderr, "Resource busy") {
		t.Errorf("umount /overlay => code=%d stderr=%q", code, stderr)
	}

	// BusyBox fdisk -l as root on pure NAND/UBI flash exits 0 with empty stdout; non-root fails with Permission denied.
	if code, stdout, stderr := run(t, sh, outBuf, errBuf, "fdisk -l"); code != 0 || stdout != "" || stderr != "" {
		t.Errorf("root fdisk -l => code=%d stdout=%q stderr=%q, want 0 empty", code, stdout, stderr)
	}
	nrFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "nobody", Group: "nobody"}
	var nrOut, nrErr bytes.Buffer
	nrSh := shell.New(nrFS, 1201, "/tmp", e.InitialEnv("nobody"))
	nrSh.Cmds = e.Commands()
	nrSh.Stdout = &nrOut
	nrSh.Stderr = &nrErr
	if code, _, stderr := run(t, nrSh, &nrOut, &nrErr, "fdisk -l"); code != 1 || !strings.Contains(stderr, "Permission denied") {
		t.Errorf("non-root fdisk -l => code=%d stderr=%q", code, stderr)
	}
}

func TestOpenWrtMOTDAndDynamicUser(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "claude", Group: "claude"}

	// /etc/banner holds ONLY the OpenWrt ASCII art banner (no BusyBox line, no leading blank lines, no Last login).
	bannerRaw, err := fsys.ReadFile("/etc/banner")
	if err != nil {
		t.Fatalf("ReadFile(/etc/banner): %v", err)
	}
	banner := string(bannerRaw)
	if banner != openwrtBanner {
		t.Errorf("/etc/banner = %q, want %q", banner, openwrtBanner)
	}
	if strings.HasPrefix(banner, "\n") || strings.Contains(banner, "BusyBox") || strings.Contains(banner, "Last login:") {
		t.Errorf("/etc/banner has invalid header/footer:\n%q", banner)
	}

	// e.MOTD and LoginBanner prepend the BusyBox banner without leading blank lines or Last login.
	wantMOTD := "BusyBox v1.36.1 (2025-04-21 12:59:19 UTC) built-in shell (ash)\n\n" + openwrtBanner
	if e.Info().MOTD != wantMOTD {
		t.Errorf("Info().MOTD = %q, want %q", e.Info().MOTD, wantMOTD)
	}
	if got := e.LoginBanner(time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)); got != wantMOTD {
		t.Errorf("LoginBanner = %q, want %q", got, wantMOTD)
	}

	// LookupPersonaUser for unknown non-empty users returns non-root UID 1500 and /home/<user>.
	usr, known := e.LookupPersonaUser("claude")
	if known || usr.Name != "claude" || usr.Group != "claude" || usr.Home != "/home/claude" ||
		usr.Shell != "/bin/ash" || usr.UID != 1500 || usr.GID != 1500 {
		t.Errorf("LookupPersonaUser(claude) = (%+v, %v), want UID/GID 1500 /home/claude", usr, known)
	}
	emptyUsr, emptyKnown := e.LookupPersonaUser("")
	if emptyKnown || emptyUsr.UID != 0 || emptyUsr.Home != "/root" {
		t.Errorf("LookupPersonaUser(\"\") = (%+v, %v), want root fallback", emptyUsr, emptyKnown)
	}

	// Prompt collapses /home/<user> to ~ for dynamic users.
	if got := e.Prompt("claude", "/home/claude"); got != "claude@OpenWrt:~$ " {
		t.Errorf("Prompt(claude, /home/claude) = %q, want %q", got, "claude@OpenWrt:~$ ")
	}
	if got := e.Prompt("claude", "/home/claude/bin"); got != "claude@OpenWrt:~/bin$ " {
		t.Errorf("Prompt(claude, /home/claude/bin) = %q, want %q", got, "claude@OpenWrt:~/bin$ ")
	}
	if got := e.Prompt("root", "/root"); got != "root@OpenWrt:~# " {
		t.Errorf("Prompt(root, /root) = %q, want %q", got, "root@OpenWrt:~# ")
	}

	// Dynamic user propagation across ps, top (real PPIDs), and id.
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/home/claude", e.InitialEnv("claude"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf

	if code, stdout, stderr := run(t, sh, &outBuf, &errBuf, "ps; true"); code != 0 || stderr != "" ||
		!strings.Contains(stdout, "claude") || !strings.Contains(stdout, "ash -c ps; true") {
		t.Errorf("non-interactive ps => code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	code, stdout, stderr := run(t, sh, &outBuf, &errBuf, "top")
	if code != 0 || stderr != "" {
		t.Fatalf("top => code=%d stderr=%q", code, stderr)
	}
	var sawProcdPPID0, sawDropbearChild, sawTopPPID1199 bool
	for line := range strings.Lines(stdout) {
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		if fields[0] == "1" && fields[1] == "0" && fields[8] == "/sbin/procd" {
			sawProcdPPID0 = true
		}
		if fields[0] == "1199" && fields[1] == "912" && fields[2] == "root" && fields[8] == "/usr/sbin/dropbear" {
			sawDropbearChild = true
		}
		if fields[1] == "1199" && fields[2] == "claude" && fields[8] == "top" {
			sawTopPPID1199 = true
		}
	}
	if !sawProcdPPID0 || !sawDropbearChild || !sawTopPPID1199 {
		t.Errorf("top missing real PPIDs (procd=%v, dropbearChild=%v, top=%v):\n%s",
			sawProcdPPID0, sawDropbearChild, sawTopPPID1199, stdout)
	}

	if code, stdout, stderr = run(t, sh, &outBuf, &errBuf, "id"); code != 0 || stderr != "" ||
		!strings.Contains(stdout, "uid=1500(claude) gid=1500(claude)") {
		t.Errorf("id => code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
}

func TestOpenWrtProcSelfExeAndCustomHostname(t *testing.T) {
	e, err := New(nil, Config{Hostname: "gw-edge-01"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout, sh.Stderr = &outBuf, &errBuf

	// Replay incident 5abf0b610ee3-3ea7 probe: /bin/busybox cat /proc/self/exe || cat /proc/self/exe
	code, stdout, stderr := run(t, sh, &outBuf, &errBuf, "/bin/busybox cat /proc/self/exe || cat /proc/self/exe")
	if code != 0 || stderr != "" {
		t.Fatalf("cat /proc/self/exe => code=%d stderr=%q", code, stderr)
	}
	raw := []byte(stdout)
	if len(raw) < 52 || string(raw[:4]) != "\x7fELF" {
		t.Fatalf("cat /proc/self/exe invalid ELF: len=%d", len(raw))
	}
	if msg := e.CheckELF(raw, "./probe"); msg != "" {
		t.Errorf("CheckELF rejected /proc/self/exe: %s", msg)
	}

	// Verify dd + readlink applets exist on VFS and return authentic ELF/symlink info.
	code, stdout, stderr = run(t, sh, &outBuf, &errBuf, "readlink /proc/self/exe")
	if code != 0 || stderr != "" || strings.TrimSpace(stdout) != "/bin/busybox" {
		t.Errorf("readlink /proc/self/exe => code=%d out=%q err=%q", code, stdout, stderr)
	}
	code, stdout, stderr = run(t, sh, &outBuf, &errBuf, "dd bs=52 count=1 if=/proc/self/exe 2>/dev/null")
	if code != 0 || len(stdout) != 52 || !strings.HasPrefix(stdout, "\x7fELF") {
		t.Errorf("dd /proc/self/exe => code=%d len=%d stderr=%q", code, len(stdout), stderr)
	}

	// Verify ubus call system board honors custom hostname.
	code, stdout, stderr = run(t, sh, &outBuf, &errBuf, "ubus call system board")
	if code != 0 || stderr != "" || !strings.Contains(stdout, `"hostname": "gw-edge-01"`) {
		t.Errorf("ubus call system board => code=%d out=%q err=%q", code, stdout, stderr)
	}
}

func TestOpenWrtDocker(t *testing.T) {
	e, sh, outBuf, errBuf := newTestShell(t)
	if e.Docker() == nil || len(e.WebSites()) != 2 || e.WebSites()[1].Port != 2375 {
		t.Fatalf("unexpected OpenWrt Docker setup: docker=%v sites=%+v", e.Docker(), e.WebSites())
	}
	for _, tc := range []struct{ cmd, want string }{
		{"docker ps", "lan-probe"},
		{"docker info", "Docker Root Dir: /opt/docker"},
		{"wget -qO- http://127.0.0.1:2375/version", `"Arch":"mipsle"`},
		{"netstat -an", "0.0.0.0:2375"},
		{"ps", "containerd-shim"},
		{"opkg list-installed", "dockerd - 27.3.1-r1"},
		{"uci show dockerd", "dockerd.globals.data_root='/opt/docker/'"},
		{"cat /etc/config/dockerd", "tcp://0.0.0.0:2375"},
		{"cat /tmp/dockerd/daemon.json", `"data-root": "/opt/docker/"`},
		{"ip addr", "docker0"},
	} {
		code, stdout, stderr := run(t, sh, outBuf, errBuf, tc.cmd)
		if code != 0 || !strings.Contains(stdout, tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, stdout, stderr, tc.want)
		}
	}
}

func TestOpenWrtProcExeAndDaemons(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	over := vfs.NewOverlay(nil)
	over.Workload = vfs.NewWorkload(vfs.WorkloadSpec{
		User:        "root",
		Command:     "/usr/sbin/uhttpd -f -h /www",
		Workers:     2,
		CPUs:        cpuCores,
		WorkerCPU:   10,
		WorkerRSSKB: 1024,
	}, time.Now())
	fsys := &vfs.FS{Base: e.Base, Over: over, User: "root", Group: "root"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout, sh.Stderr = &outBuf, &errBuf

	// Replay incident d94bcfb20ab8-6a1e: scanning /proc/[0-9]*/exe must not
	// emit ENOENT errors for kernel threads, OpenWrt daemons, or workload PIDs.
	code, stdout, stderr := run(t, sh, &outBuf, &errBuf,
		"for pid in /proc/[0-9]*; do case $(ls -l $pid/exe) in *'(deleted)'*|*'/.'*) kill -9 ${pid##*/} ;; esac; done")
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("proc exe scan => code=%d out=%q err=%q", code, stdout, stderr)
	}

	// Verify authentic OpenWrt daemons and workload PIDs expose /proc/<pid>/exe.
	for pid, wantExe := range map[string]string{
		"1":     "/sbin/procd",
		"412":   "/sbin/ubusd",
		"912":   "/usr/sbin/dropbear",
		"1108":  "/usr/sbin/uhttpd",
		"18471": "/usr/sbin/uhttpd",
	} {
		code, stdout, stderr = run(t, sh, &outBuf, &errBuf, "readlink /proc/"+pid+"/exe")
		if code != 0 || stderr != "" || strings.TrimSpace(stdout) != wantExe {
			t.Errorf("readlink /proc/%s/exe => code=%d out=%q err=%q, want %q", pid, code, stdout, stderr, wantExe)
		}
	}

	// Kernel thread /proc/2/exe: lstat/ls -l succeeds without target, readlink
	// fails with exit 1, and following it returns No such file or directory.
	code, stdout, stderr = run(t, sh, &outBuf, &errBuf, "ls -l /proc/2/exe")
	if code != 0 || stderr != "" || !strings.HasPrefix(stdout, "lrwxrwxrwx") || strings.Contains(stdout, "->") {
		t.Errorf("ls -l /proc/2/exe => code=%d out=%q err=%q", code, stdout, stderr)
	}
	code, stdout, stderr = run(t, sh, &outBuf, &errBuf, "readlink /proc/2/exe")
	if code == 0 || stdout != "" {
		t.Errorf("readlink /proc/2/exe => code=%d out=%q err=%q, want non-zero and empty", code, stdout, stderr)
	}
	code, _, stderr = run(t, sh, &outBuf, &errBuf, "cat /proc/2/exe")
	if code == 0 || !strings.Contains(stderr, "No such file or directory") {
		t.Errorf("cat /proc/2/exe => code=%d err=%q, want ENOENT", code, stderr)
	}

	// Verify embedded MIPS router has ubi_bgt0d and no x86 server kthreads or sshd.
	code, stdout, stderr = run(t, sh, &outBuf, &errBuf, "cat /proc/[0-9]*/comm")
	if code != 0 || stderr != "" {
		t.Fatalf("cat /proc/[0-9]*/comm => code=%d err=%q", code, stderr)
	}
	for _, want := range []string{"procd", "ubusd", "dropbear", "uhttpd", "ubi_bgt0d"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("/proc/*/comm missing %q", want)
		}
	}
	for _, unwanted := range []string{"sshd", "acpi_thermal_pm", "tpm_dev_wq", "edac-poller", "scsi_eh_0", "jbd2/root-8"} {
		if strings.Contains(stdout, unwanted) {
			t.Errorf("/proc/*/comm unexpectedly contains %q", unwanted)
		}
	}
}
