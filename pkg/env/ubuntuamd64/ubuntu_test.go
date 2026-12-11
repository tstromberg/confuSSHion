package ubuntuamd64

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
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

func TestUbuntuGPUCommandsLLMFree(t *testing.T) {
	e, sh, outBuf, errBuf := newTestShell(t)
	if got := e.Info().SSHBanner; got != DefaultSSHBanner {
		t.Fatalf("SSHBanner = %q, want %q", got, DefaultSSHBanner)
	}

	cases := []struct {
		cmd  string
		want string
	}{
		{"uname -m", "x86_64"},
		{"uname -a", "6.8.0-57-generic"},
		{"lscpu | grep Model", "Intel(R) Xeon(R) Silver 4314"},
		{"nvidia-smi", "NVIDIA GeForce RTX 4090"},
		{"nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1", "NVIDIA GeForce RTX 4090\n"},
		{"nvcc --version", "release 12.4"},
		{"docker ps", "inference-worker"},
		{"docker images", "pytorch/pytorch"},
		{"python3 --version", "Python 3.12.3"},
		{"lspci", "GeForce RTX 4090"},
		{"dmidecode", "Supermicro"},
		{"free -m | grep Mem | awk '{print $2}'", "64270"},
		{"df -h | head -n 2 | awk 'FNR == 2 {print $2;}'", "938G"},
		{"cat /proc/cpuinfo | grep model | grep name | wc -l", "16"},
		{"ls -lh $(which ls)", "/usr/bin/ls"},
		{"systemctl status docker", "active (running)"},
		{"iptables -L", "Chain INPUT"},
		{"nft list ruleset", "table inet filter"},
		{"ufw status", "Status: active"},
		{"dpkg --print-architecture", "amd64"},
		{`echo "root:s3cr3t"|chpasswd`, ""},
	}
	for _, tc := range cases {
		code, stdout, stderr := run(t, sh, outBuf, errBuf, tc.cmd)
		if code != 0 {
			t.Errorf("%q exit=%d stderr=%q stdout=%q", tc.cmd, code, stderr, stdout)
		}
		if tc.want != "" && !strings.Contains(stdout, tc.want) {
			t.Errorf("%q stdout = %q, want substring %q", tc.cmd, stdout, tc.want)
		}
	}

	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{
			cmd:  `nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1`,
			want: "NVIDIA GeForce RTX 4090\n",
		},
		{
			cmd:  `nvidia-smi -q | grep "Product Name" | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}'`,
			want: "NVIDIA GeForce RTX 4090    \n",
		},
	} {
		code, stdout, stderr := run(t, sh, outBuf, errBuf, tc.cmd)
		if code != 0 || stdout != tc.want || stderr != "" {
			t.Errorf("%q => code=%d stdout=%q stderr=%q, want code=0 stdout=%q stderr=\"\"",
				tc.cmd, code, stdout, stderr, tc.want)
		}
	}
}

func TestUbuntuCheckELF(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	makeELF := func(machine elf.Machine) []byte {
		buf := make([]byte, 24)
		copy(buf[0:4], "\x7fELF")
		buf[4] = byte(elf.ELFCLASS64)
		buf[5] = byte(elf.ELFDATA2LSB)
		binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
		return buf
	}
	if msg := e.CheckELF(makeELF(elf.EM_X86_64), "./miner"); msg != "" {
		t.Errorf("x86_64 ELF rejected: %q", msg)
	}
	if msg := e.CheckELF(makeELF(elf.EM_RISCV), "./rvbin"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("riscv64 ELF error = %q, want Exec format error", msg)
	}
}

func TestUbuntuBotSessionFidelity(t *testing.T) {
	_, sh, outBuf, errBuf := newTestShell(t)

	// 1. Native getent pipeline from session 3a0663ffcbb2-2-8a07 (no LLM fallback).
	code, stdout, stderr := run(t, sh, outBuf, errBuf,
		`getent passwd | grep -E ':/bin/|:/usr/bin/|:/usr/sbin/' | cut -d: -f1,6 | grep -v '^root:'`)
	if code != 0 || stderr != "" {
		t.Fatalf("getent passwd pipeline => code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	for _, want := range []string{"ubuntu:/home/ubuntu", "mlops:/home/mlops"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("getent passwd pipeline missing %q in:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "root:/root") {
		t.Errorf("getent passwd pipeline should exclude root, got:\n%s", stdout)
	}

	// getent key lookups and error codes.
	if code, stdout, _ = run(t, sh, outBuf, errBuf, `getent passwd ubuntu`); code != 0 || !strings.HasPrefix(stdout, "ubuntu:x:1000:") {
		t.Errorf("getent passwd ubuntu => code=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ = run(t, sh, outBuf, errBuf, `getent passwd nonexistent`); code != 2 || stdout != "" {
		t.Errorf("getent passwd nonexistent => code=%d stdout=%q, want code=2 empty", code, stdout)
	}
	if code, stdout, _ = run(t, sh, outBuf, errBuf, `getent hosts ml-node-01`); code != 0 || !strings.Contains(stdout, "10.32.4.18") {
		t.Errorf("getent hosts ml-node-01 => code=%d stdout=%q", code, stdout)
	}
	if code, _, stderr = run(t, sh, outBuf, errBuf, `getent bogusdb`); code != 1 || !strings.Contains(stderr, "Unknown database") {
		t.Errorf("getent bogusdb => code=%d stderr=%q", code, stderr)
	}

	// 2. ls -la / and stat -c %A /tmp POSIX mode strings, total, . and ..
	code, stdout, stderr = run(t, sh, outBuf, errBuf, `ls -la /`)
	if code != 0 || stderr != "" {
		t.Fatalf("ls -la / => code=%d stderr=%q", code, stderr)
	}
	if !strings.HasPrefix(stdout, "total ") {
		t.Errorf("ls -la / missing 'total ' header:\n%s", stdout)
	}
	for _, bad := range []string{"Lrwx", "dtrwx"} {
		if strings.Contains(stdout, bad) {
			t.Errorf("ls -la / leaked Go FileMode artifact %q:\n%s", bad, stdout)
		}
	}
	for _, want := range []string{"lrwxrwxrwx", "drwxrwxrwt", " .\n", " ..\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("ls -la / missing %q:\n%s", want, stdout)
		}
	}
	if code, stdout, _ = run(t, sh, outBuf, errBuf, `stat -c %A /tmp`); code != 0 || stdout != "drwxrwxrwt\n" {
		t.Errorf("stat -c %%A /tmp => code=%d stdout=%q, want drwxrwxrwt", code, stdout)
	}

	// 3. Debian/Ubuntu which: silent exit 1 when missing.
	if code, stdout, stderr = run(t, sh, outBuf, errBuf, `which yum 2>/dev/null`); code != 1 || stdout != "" || stderr != "" {
		t.Errorf("which yum => code=%d stdout=%q stderr=%q, want code=1 empty", code, stdout, stderr)
	}
	if code, stdout, stderr = run(t, sh, outBuf, errBuf, `which apt 2>/dev/null`); code != 0 || stdout != "/usr/bin/apt\n" || stderr != "" {
		t.Errorf("which apt => code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 4. time dd if=/dev/zero of=/tmp/test bs=1M count=10 2>&1
	code, stdout, stderr = run(t, sh, outBuf, errBuf, `time dd if=/dev/zero of=/tmp/test bs=1M count=10 2>&1`)
	if code != 0 {
		t.Fatalf("time dd => code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, want := range []string{"10+0 records in", "10+0 records out", "10485760 bytes (10 MB, 10 MiB) copied,", " s, "} {
		if !strings.Contains(stdout, want) {
			t.Errorf("time dd stdout missing %q:\nstdout=%q\nstderr=%q", want, stdout, stderr)
		}
	}
	for _, want := range []string{"real\t0m", "user\t0m", "sys\t0m"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("time dd stderr missing %q:\nstderr=%q", want, stderr)
		}
	}
	if code, stdout, _ = run(t, sh, outBuf, errBuf, `stat -c %s /tmp/test && rm -f /tmp/test`); code != 0 || stdout != "10485760\n" {
		t.Errorf("dd file size => code=%d stdout=%q", code, stdout)
	}
	// dd status=noxfer omits throughput line.
	if code, _, stderr = run(t, sh, outBuf, errBuf, `dd if=/dev/zero of=/dev/null bs=1K count=4 status=noxfer`); code != 0 ||
		!strings.Contains(stderr, "4+0 records out") || strings.Contains(stderr, "copied") {
		t.Errorf("dd status=noxfer => code=%d stderr=%q", code, stderr)
	}

	// 5. netstat -tulpn respects -l (only servers, no ESTABLISHED) and matches ps/ss.
	code, stdout, stderr = run(t, sh, outBuf, errBuf, `netstat -tulpn`)
	if code != 0 || stderr != "" {
		t.Fatalf("netstat -tulpn => code=%d stderr=%q", code, stderr)
	}
	if strings.Contains(stdout, "ESTABLISHED") {
		t.Errorf("netstat -tulpn must not list ESTABLISHED:\n%s", stdout)
	}
	for _, want := range []string{"(only servers)", "0.0.0.0:22", "127.0.0.1:8000", "127.0.0.53:53", "618/systemd-resolve"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("netstat -tulpn missing %q:\n%s", want, stdout)
		}
	}
	if code, stdout, _ = run(t, sh, outBuf, errBuf, `netstat -an`); code != 0 || !strings.Contains(stdout, "ESTABLISHED") {
		t.Errorf("netstat -an missing ESTABLISHED:\n%s", stdout)
	}

	// 6. ps aux realism: truncated long username, matching PIDs, 0:00 for fresh ps, ? TTY on non-interactive exec.
	code, stdout, stderr = run(t, sh, outBuf, errBuf, `ps aux`)
	if code != 0 || stderr != "" {
		t.Fatalf("ps aux => code=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"systemd+", "1014", "1140", "0:00 ps aux"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("ps aux missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "pts/0") {
		t.Errorf("non-interactive ps aux should not claim pts/0:\n%s", stdout)
	}
}

func TestUbuntuTopWAndDf(t *testing.T) {
	_, sh, outBuf, errBuf := newTestShell(t)

	// Non-interactive top fails without -b; top -b -n 1 prints R state for top and real uptime.
	if code, _, stderr := run(t, sh, outBuf, errBuf, `top`); code != 1 || !strings.Contains(stderr, "top: failed tty get") {
		t.Errorf("non-tty top => code=%d stderr=%q, want code=1 failed tty get", code, stderr)
	}
	code, stdout, stderr := run(t, sh, outBuf, errBuf, `top -b -n 1`)
	if code != 0 || stderr != "" {
		t.Fatalf("top -b -n 1 => code=%d stderr=%q", code, stderr)
	}
	if !regexp.MustCompile(`(?m) R +[0-9.]+ +[0-9.]+ +[0-9:.]+ top$`).MatchString(stdout) {
		t.Errorf("top -b -n 1 should mark top process as state R:\n%s", stdout)
	}

	// w on non-interactive exec omits pts/0 and hardcoded 10.32.4.2; w -i adds FROM column.
	if code, stdout, stderr = run(t, sh, outBuf, errBuf, `w`); code != 0 || stderr != "" {
		t.Fatalf("w => code=%d stderr=%q", code, stderr)
	}
	if strings.Contains(stdout, "pts/0") || strings.Contains(stdout, "10.32.4.2") {
		t.Errorf("non-interactive w leaked pts/0 or 10.32.4.2:\n%s", stdout)
	}
	if code, stdout, _ = run(t, sh, outBuf, errBuf, `w -i`); code != 0 || !strings.Contains(stdout, "FROM") {
		t.Errorf("w -i missing FROM column:\n%s", stdout)
	}

	// df respects -h, -T, and default 1K-blocks while keeping / on line 2.
	if code, stdout, _ = run(t, sh, outBuf, errBuf, `df`); code != 0 || !strings.Contains(stdout, "1K-blocks") || !strings.Contains(stdout, "982874112") {
		t.Errorf("df without -h => code=%d stdout=%q", code, stdout)
	}
	if code, stdout, _ = run(t, sh, outBuf, errBuf, `df -hT`); code != 0 || !strings.Contains(stdout, "ext4") || !strings.Contains(stdout, "devtmpfs") {
		t.Errorf("df -hT => code=%d stdout=%q", code, stdout)
	}
}

func TestUbuntuUnknownNonRootHome(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	initEnv := e.InitialEnv("claude")
	if initEnv["HOME"] == "/root" || initEnv["HOME"] == "" {
		t.Fatalf("InitialEnv(claude) HOME = %q, must not be /root", initEnv["HOME"])
	}
	fsys := &vfs.FS{
		Base:  e.Base,
		Over:  vfs.NewOverlay(nil),
		User:  "claude",
		Group: "claude",
	}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, initEnv["HOME"], initEnv)
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	code, _, stderr := run(t, sh, &outBuf, &errBuf, `cd ~ && mkdir -p .ssh && echo "ssh-rsa AAAA test" >> .ssh/authorized_keys`)
	if code != 0 || stderr != "" {
		t.Fatalf("unknown non-root cd ~ key drop => code=%d stderr=%q", code, stderr)
	}
}

func TestUbuntuStorageAndDeviceConsistency(t *testing.T) {
	e, sh, outBuf, errBuf := newTestShell(t)
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}

	// Verify /dev block nodes, major:minor, symlinks, /boot/efi, /swap.img, /sys, /proc.
	for _, wantDev := range []struct {
		path         string
		major, minor int
	}{
		{"/dev/nvme0", 242, 0},
		{"/dev/nvme0n1", 259, 0},
		{"/dev/nvme0n1p1", 259, 1},
		{"/dev/nvme0n1p2", 259, 2},
		{"/dev/nvme1", 242, 1},
		{"/dev/nvme1n1", 259, 3},
		{"/dev/nvme1n1p1", 259, 4},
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
		"/dev/disk/by-uuid/A1B2-C3D4",
		"/dev/disk/by-uuid/a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
		"/dev/disk/by-uuid/88d1e420-1c7a-4b92-9f11-4c22e81b9a03",
		"/boot/efi", "/swap.img",
		"/proc/mounts", "/proc/partitions", "/proc/swaps", "/proc/filesystems",
		"/sys/bus/pci/devices/0000:03:00.0/vendor",
		"/sys/bus/pci/devices/0000:04:00.0/device",
		"/sys/block/nvme0n1/size", "/sys/block/nvme0n1/rotational", "/sys/block/nvme0n1/device/model",
		"/sys/block/nvme1n1/size", "/sys/block/nvme1n1/rotational", "/sys/block/nvme1n1/device/model",
	} {
		if _, err := fsys.Lstat(p); err != nil {
			t.Errorf("missing expected path %s: %v", p, err)
		}
	}

	// lspci + dmesg include 2nd NVMe controller 04:00.0 (nvme1).
	code, stdout, stderr := run(t, sh, outBuf, errBuf, "lspci -nn")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "04:00.0") || !strings.Contains(stdout, "144d:a80a") {
		t.Errorf("lspci -nn => code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	if code, stdout, _ = run(t, sh, outBuf, errBuf, "dmesg"); code != 0 || !strings.Contains(stdout, "nvme1: pci function 0000:04:00.0") {
		t.Errorf("dmesg missing nvme1: code=%d stdout=%q", code, stdout)
	}

	// fdisk -l as root matches /proc/partitions and /sys/block sizes.
	code, fdiskOut, stderr := run(t, sh, outBuf, errBuf, "fdisk -l")
	if code != 0 || stderr != "" {
		t.Fatalf("fdisk -l (root) => code=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"953.87 GiB", "2000409264 sectors", "1.82 TiB", "3907029168 sectors", "/dev/nvme0n1p1", "/dev/nvme1n1p1"} {
		if !strings.Contains(fdiskOut, want) {
			t.Errorf("fdisk -l missing %q:\n%s", want, fdiskOut)
		}
	}
	partsRaw, err := fsys.ReadFile("/proc/partitions")
	if err != nil {
		t.Fatalf("ReadFile(/proc/partitions): %v", err)
	}
	for _, want := range []string{"1000204632 nvme0n1", "1953514584 nvme1n1"} {
		if !strings.Contains(string(partsRaw), want) {
			t.Errorf("/proc/partitions missing %q:\n%s", want, string(partsRaw))
		}
	}

	// lsblk -f, -p, -d, -b, -J and blkid agree on UUIDs.
	for _, tc := range []struct {
		cmd   string
		wants []string
	}{
		{"lsblk -f", []string{"A1B2-C3D4", "a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d", "88d1e420-1c7a-4b92-9f11-4c22e81b9a03", "/boot/efi", "/srv/models"}},
		{"lsblk -p -d", []string{"/dev/nvme0n1", "/dev/nvme1n1"}},
		{"lsblk -b", []string{"1024209543168", "2000398934016"}},
		{"lsblk -o NAME,UUID", []string{"A1B2-C3D4"}},
		{"lsblk -J", []string{`"blockdevices"`, `"nvme0n1"`, `"children"`}},
		{"blkid", []string{`UUID="A1B2-C3D4"`, `UUID="a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d"`, `UUID="88d1e420-1c7a-4b92-9f11-4c22e81b9a03"`}},
		{"df -h / /srv/models", []string{"/dev/nvme0n1p2", "/dev/nvme1n1p1"}},
		{"mount", []string{"/dev/nvme0n1p1 on /boot/efi type vfat", "proc on /proc type proc", "sysfs on /sys type sysfs", "devtmpfs on /dev type devtmpfs"}},
		{"findmnt", []string{"TARGET", "/boot/efi", "/srv/models"}},
		{"swapon --show", []string{"/swap.img", "file"}},
		{"swapon -s", []string{"/swap.img", "8388604"}},
		{"lsusb", []string{"Linux Foundation", "American Megatrends"}},
	} {
		code, stdout, stderr = run(t, sh, outBuf, errBuf, tc.cmd)
		if code != 0 || stderr != "" {
			t.Errorf("%q => code=%d stderr=%q stdout=%q", tc.cmd, code, stderr, stdout)
		}
		for _, want := range tc.wants {
			if !strings.Contains(stdout, want) {
				t.Errorf("%q missing %q in:\n%s", tc.cmd, want, stdout)
			}
		}
	}
	// Verify df path filtering actually excludes unrequested mounts.
	if _, stdout, _ = run(t, sh, outBuf, errBuf, "df -h / /srv/models"); strings.Contains(stdout, "/boot/efi") {
		t.Errorf("df -h / /srv/models should not include /boot/efi:\n%s", stdout)
	}

	// Non-root checks for fdisk -l and mount.
	nonRootFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "mlops", Group: "mlops"}
	var nrOut, nrErr bytes.Buffer
	nrSh := shell.New(nonRootFS, 1201, "/home/mlops", e.InitialEnv("mlops"))
	nrSh.Cmds = e.Commands()
	nrSh.Stdout = &nrOut
	nrSh.Stderr = &nrErr
	if code, _, stderr = run(t, nrSh, &nrOut, &nrErr, "/usr/sbin/fdisk -l"); code != 1 || !strings.Contains(stderr, "Permission denied") {
		t.Errorf("non-root fdisk -l => code=%d stderr=%q, want code=1 Permission denied", code, stderr)
	}
	if code, _, stderr = run(t, nrSh, &nrOut, &nrErr, "mount /dev/nvme0n1p1 /mnt"); code != 1 || !strings.Contains(stderr, "superuser") {
		t.Errorf("non-root mount => code=%d stderr=%q, want code=1 superuser error", code, stderr)
	}
}

func TestUbuntuAuditFixes(t *testing.T) {
	_, sh, outBuf, errBuf := newTestShell(t)
	delegated := false
	sh.Unknown = func(_ context.Context, _ *shell.Proc) int {
		delegated = true
		return 0
	}

	// uptime -p must print pretty format.
	code, stdout, stderr := run(t, sh, outBuf, errBuf, "uptime -p")
	if code != 0 || stderr != "" || !strings.HasPrefix(stdout, "up ") || strings.Contains(stdout, "load average") {
		t.Errorf("uptime -p => code=%d out=%q err=%q", code, stdout, stderr)
	}

	// pidof matches sshd natively and returns 1 for absent miners.
	code, stdout, stderr = run(t, sh, outBuf, errBuf, "pidof sshd")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "812") {
		t.Errorf("pidof sshd => code=%d out=%q err=%q", code, stdout, stderr)
	}
	code, stdout, stderr = run(t, sh, outBuf, errBuf, "pidof xmrig")
	if code != 1 || stdout != "" || stderr != "" {
		t.Errorf("pidof xmrig => code=%d out=%q err=%q, want exit 1 empty", code, stdout, stderr)
	}

	// Real-world awk one-liners must run natively without LLM delegation.
	code, stdout, stderr = run(t, sh, outBuf, errBuf, `uname -m | awk '{printf $1}'`)
	if code != 0 || stderr != "" || stdout != "x86_64" {
		t.Errorf("uname -m | awk printf => code=%d out=%q err=%q", code, stdout, stderr)
	}
	code, stdout, stderr = run(t, sh, outBuf, errBuf, `uname -n | awk '{printf $1}'`)
	if code != 0 || stderr != "" || stdout != "ml-node-01" {
		t.Errorf("uname -n | awk printf => code=%d out=%q err=%q", code, stdout, stderr)
	}
	code, stdout, stderr = run(t, sh, outBuf, errBuf, `uptime | grep -ohe 'up .*' | sed 's/,//g' | awk '{ print $2" "$3 }'`)
	if code != 0 || stderr != "" || stdout != "27 days\n" {
		t.Errorf("uptime pipeline => code=%d out=%q err=%q", code, stdout, stderr)
	}
	code, stdout, stderr = run(t, sh, outBuf, errBuf, `ps aux | awk '$3 > 40.0 && $11 !~ /sshd/ {print $2}'`)
	if code != 0 || stderr != "" || stdout != "" {
		t.Errorf("ps aux awk predicate => code=%d out=%q err=%q", code, stdout, stderr)
	}
	// Previously unregistered Ubuntu PATH tools must work with Ubuntu-specific output.
	if code, stdout, stderr = run(t, sh, outBuf, errBuf, "last"); code != 0 || stderr != "" || !strings.Contains(stdout, "6.8.0-57-generic") {
		t.Errorf("last => code=%d out=%q err=%q", code, stdout, stderr)
	}
	if code, stdout, stderr = run(t, sh, outBuf, errBuf, "vmstat"); code != 0 || stderr != "" || !strings.Contains(stdout, "swpd") {
		t.Errorf("vmstat => code=%d out=%q err=%q", code, stdout, stderr)
	}
	if code, stdout, stderr = run(t, sh, outBuf, errBuf, "journalctl -n 2"); code != 0 || stderr != "" || stdout == "" {
		t.Errorf("journalctl => code=%d out=%q err=%q", code, stdout, stderr)
	}
	if code, stdout, stderr = run(t, sh, outBuf, errBuf, "python3 --version"); code != 0 || stderr != "" || stdout != "Python 3.12.3\n" {
		t.Errorf("python3 --version => code=%d out=%q err=%q", code, stdout, stderr)
	}
	if code, _, stderr = run(t, sh, outBuf, errBuf, "sshd -V"); code != 0 || !strings.Contains(stderr, "OpenSSH_9.6p1 Ubuntu") {
		t.Errorf("sshd -V => code=%d err=%q", code, stderr)
	}
	if delegated {
		t.Errorf("one or more audit commands unexpectedly delegated to LLM")
	}
}

type stubTTY struct {
	lines []string
}

func (s *stubTTY) ReadLine() (string, error) {
	if len(s.lines) == 0 {
		return "", io.EOF
	}
	line := s.lines[0]
	s.lines = s.lines[1:]
	return line, nil
}

func (*stubTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (*stubTTY) SetPrompt(string)                    {}

func TestUbuntuMOTDAndDynamicUser(t *testing.T) {
	baseNodes := map[string]*vfs.Node{
		"/etc/motd": {Mode: 0o644, Owner: "root", Group: "root", Data: []byte("stale\n"), Size: 6},
	}
	e, err := New(baseNodes, Config{IPv4: "10.99.7.42"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "claude", Group: "claude"}

	// /etc/motd must be absent on stock Ubuntu 24.04; /run/motd.dynamic carries dynamic MOTD without Last login.
	if _, err := fsys.Stat("/etc/motd"); err == nil {
		t.Errorf("/etc/motd unexpectedly exists on stock Ubuntu 24.04")
	}
	dynRaw, err := fsys.ReadFile("/run/motd.dynamic")
	if err != nil {
		t.Fatalf("ReadFile(/run/motd.dynamic): %v", err)
	}
	dynText := string(dynRaw)
	for _, want := range []string{
		"Welcome to Ubuntu 24.04.5 LTS",
		"IPv4 address for eno1: 10.99.7.42",
		"Expanded Security Maintenance for Applications is not enabled.\n\n0 updates can be applied immediately.\n",
	} {
		if !strings.Contains(dynText, want) {
			t.Errorf("/run/motd.dynamic missing %q:\n%s", want, dynText)
		}
	}
	if strings.Contains(dynText, "Last login:") {
		t.Errorf("/run/motd.dynamic must not contain Last login:\n%s", dynText)
	}

	// LoginBanner(now) renders fresh timestamps and SubnetJumpIP.
	t1 := time.Date(2026, 7, 10, 14, 30, 0, 0, time.UTC)
	t2 := time.Date(2026, 9, 15, 8, 15, 0, 0, time.UTC)
	b1 := e.LoginBanner(t1)
	b2 := e.LoginBanner(t2)
	if b1 == b2 {
		t.Errorf("LoginBanner did not update timestamps between calls")
	}
	for _, want := range []string{
		"System information as of Fri Jul 10 14:30:00 UTC 2026",
		"Expanded Security Maintenance for Applications is not enabled.\n\n0 updates can be applied immediately.\n",
		"Last login: Fri Jul 10 12:30:00 2026 from 10.99.7.2\n",
	} {
		if !strings.Contains(b1, want) {
			t.Errorf("LoginBanner(t1) missing %q:\n%s", want, b1)
		}
	}
	if !strings.Contains(b2, "Last login: Tue Sep 15 06:15:00 2026 from 10.99.7.2\n") {
		t.Errorf("LoginBanner(t2) missing dynamic timestamp:\n%s", b2)
	}

	// Prompt collapses /home/<user> to ~ for dynamic users.
	if got := e.Prompt("claude", "/home/claude"); got != "claude@ml-node-01:~$ " {
		t.Errorf("Prompt(claude, /home/claude) = %q, want %q", got, "claude@ml-node-01:~$ ")
	}
	if got := e.Prompt("claude", "/home/claude/work"); got != "claude@ml-node-01:~/work$ " {
		t.Errorf("Prompt(claude, /home/claude/work) = %q, want %q", got, "claude@ml-node-01:~/work$ ")
	}

	// Dynamic user propagation across interactive ps aux (sshd: claude@pts/0), top, w, who, last, id.
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/home/claude", e.InitialEnv("claude"))
	sh.TTY = &stubTTY{lines: []string{"ps aux"}}
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	code := sh.RunInteractive(t.Context(), nil, func(cur *shell.Shell) string {
		return e.Prompt(cur.FS.User, cur.Dir)
	})
	stdout, stderr := outBuf.String(), errBuf.String()
	if code != 0 || stderr != "" {
		t.Fatalf("interactive ps aux => code=%d stderr=%q", code, stderr)
	}
	var sawListenerRoot, sawSessionClaude bool
	for line := range strings.Lines(stdout) {
		if strings.Contains(line, "sshd: /usr/sbin/sshd -D [listener]") && strings.HasPrefix(line, "root ") {
			sawListenerRoot = true
		}
		if strings.Contains(line, "sshd: claude@pts/0") && strings.HasPrefix(line, "claude ") {
			sawSessionClaude = true
		}
	}
	if !sawListenerRoot || !sawSessionClaude {
		t.Errorf("interactive ps aux sshd ownership mismatch (listenerRoot=%v, sessionClaude=%v):\n%s",
			sawListenerRoot, sawSessionClaude, stdout)
	}

	if code, stdout, stderr = run(t, sh, &outBuf, &errBuf, "top -b -n 1"); code != 0 || stderr != "" || !strings.Contains(stdout, "claude") {
		t.Errorf("top -b -n 1 => code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	// utmp records only pty sessions: w and who see an interactive login,
	// not a non-interactive exec.
	if code, stdout, _ = run(t, sh, &outBuf, &errBuf, "who"); code != 0 || stdout != "" {
		t.Errorf("non-interactive who => code=%d stdout=%q, want empty", code, stdout)
	}
	for _, cmd := range []string{"w -i", "who"} {
		outBuf.Reset()
		errBuf.Reset()
		sh.TTY = &stubTTY{}
		sh.Run(t.Context(), cmd)
		if stdout, stderr := outBuf.String(), errBuf.String(); sh.Status != 0 || stderr != "" ||
			!strings.Contains(stdout, "claude") || !strings.Contains(stdout, "10.99.7.2") {
			t.Errorf("interactive %s => code=%d stderr=%q stdout=%q", cmd, sh.Status, stderr, stdout)
		}
	}
	if code, stdout, stderr = run(t, sh, &outBuf, &errBuf, "last"); code != 0 || stderr != "" ||
		!strings.Contains(stdout, "claude") || !strings.Contains(stdout, "10.99.7.2") {
		t.Errorf("last => code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	if code, stdout, stderr = run(t, sh, &outBuf, &errBuf, "id"); code != 0 || stderr != "" || !strings.Contains(stdout, "uid=1000(claude)") {
		t.Errorf("id => code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
}

// loginOverlay is an overlay for a session that logged in as user with
// password, reporting each password change to changed.
func loginOverlay(user, password string, changed func(user, pass string)) *vfs.Overlay {
	ov := vfs.NewOverlay(nil)
	ov.SetOnPasswordChange(func(u, pass string) {
		if u == user {
			password = pass
		}
		changed(u, pass)
	})
	ov.SetPasswordCheck(func(u, pass string) (match, known bool) {
		if u != user {
			return false, false
		}
		return pass == password, true
	})
	return ov
}

func TestUbuntuSimLog8b1c64531aaf(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var updatedUser, updatedPass string
	// deploy logged in with USER@1, which passwd checks as the current
	// password, as pam_unix would.
	ov := loginOverlay("deploy", "USER@1", func(user, pass string) {
		updatedUser = user
		updatedPass = pass
	})
	fsys := &vfs.FS{Base: e.Base, Over: ov, User: "deploy", Group: "deploy"}

	execCmd := func(cmd string) (code int, stdout, stderr string) {
		t.Helper()
		var outBuf, errBuf bytes.Buffer
		initEnv := e.InitialEnv("deploy")
		initEnv["SSH_CLIENT"] = "4.193.104.104 51234 22"
		sh := shell.New(fsys, 1200, "/home/deploy", initEnv)
		sh.Cmds = e.Commands()
		sh.Stdout = &outBuf
		sh.Stderr = &errBuf
		sh.Unknown = func(_ context.Context, p *shell.Proc) int {
			t.Errorf("unexpected LLM fallback for %q (args=%v)", p.Path, p.Args)
			return 127
		}
		code = sh.RunCommand(t.Context(), cmd)
		return code, outBuf.String(), errBuf.String()
	}

	// Event 1: chattr on missing .ssh + unknown lockr.
	code, stdout, stderr := execCmd(`cd ~; chattr -ia .ssh; lockr -ia .ssh`)
	if code != 127 || stdout != "" ||
		!strings.Contains(stderr, "chattr: No such file or directory while trying to stat .ssh") ||
		!strings.Contains(stderr, "lockr: command not found") {
		t.Errorf("event 1 => code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Event 2: plant authorized_keys and strip go perms.
	code, stdout, stderr = execCmd(`cd ~ && rm -rf .ssh && mkdir .ssh && echo "ssh-rsa AAAAB3NzaC1yc2EAAAABJQAAAQEATest mdrfckr">>.ssh/authorized_keys && chmod -R go= ~/.ssh && cd ~`)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("event 2 => code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if st, err := fsys.Stat("/home/deploy/.ssh"); err != nil || st.Mode.Perm() != 0o700 {
		t.Errorf("~/.ssh mode = %v err=%v, want 0700", st.Mode.Perm(), err)
	}
	if st, err := fsys.Stat("/home/deploy/.ssh/authorized_keys"); err != nil || st.Mode.Perm() != 0o600 {
		t.Errorf("authorized_keys mode = %v err=%v, want 0600", st.Mode.Perm(), err)
	}

	// Event 4: non-root passwd piped into bash updates password, prints prompts/status to stderr,
	// and pipes "Changing password for deploy." into bash which fails with exit 127.
	code, stdout, stderr = execCmd(`echo -e "USER@1\nGLudsA6Pdrro\nGLudsA6Pdrro"|passwd|bash`)
	if code != 127 || stdout != "" {
		t.Errorf("event 4 => code=%d stdout=%q stderr=%q, want code=127 empty stdout", code, stdout, stderr)
	}
	for _, want := range []string{
		"Current password: New password: Retype new password: passwd: password updated successfully",
		"Changing: command not found",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("event 4 stderr missing %q:\n%s", want, stderr)
		}
	}
	if updatedUser != "deploy" || updatedPass != "GLudsA6Pdrro" {
		t.Errorf("event 4 password hook = (%q, %q), want (deploy, GLudsA6Pdrro)", updatedUser, updatedPass)
	}

	// Event 5: literal \n (no echo -e) fails shadow passwd with exit 10 and Ubuntu wording.
	code, stdout, stderr = execCmd(`echo "USER@1\nGLudsA6Pdrro\nGLudsA6Pdrro\n"|passwd`)
	if code != 10 || stdout != "Changing password for deploy.\n" {
		t.Errorf("event 5 => code=%d stdout=%q stderr=%q, want code=10 stdout='Changing password for deploy.\\n'", code, stdout, stderr)
	}
	wantErr5 := "Current password: passwd: Authentication token manipulation error\npasswd: password unchanged\n"
	if stderr != wantErr5 {
		t.Errorf("event 5 stderr = %q, want %q", stderr, wantErr5)
	}

	// Events 3, 6, 7, 9, 11, 12, 13, 14, 16, 18: exact output; unchecked
	// streams are skipped.
	const unchecked = "\x00"
	for _, tc := range []struct {
		event, cmd     string
		code           int
		stdout, stderr string
	}{
		{"3", `cat /proc/cpuinfo | grep name | wc -l`, 0, "16\n", ""},
		{"12", `cat /proc/cpuinfo | grep model | grep name | wc -l`, 0, "16\n", ""},
		{"6", `cat /proc/cpuinfo | grep name | head -n 1 | awk '{print $4,$5,$6,$7,$8,$9;}'`, 0, "Intel(R) Xeon(R) Silver 4314 CPU @\n", unchecked},
		{"7", `free -m | grep Mem | awk '{print $2 ,$3, $4, $5, $6, $7}'`, 0, "64270 4228 52947 24 7651 60041\n", unchecked},
		{"9", `crontab -l`, 1, unchecked, "no crontab for deploy\n"},
		{"11", `uname -m`, 0, "x86_64\n", unchecked},
		{"13", `top`, 1, unchecked, "top: failed tty get\n"},
		{"14", `uname`, 0, "Linux\n", unchecked},
		{"16", `whoami`, 0, "deploy\n", unchecked},
		{"18", `df -h | head -n 2 | awk 'FNR == 2 {print $2;}'`, 0, "938G\n", unchecked},
	} {
		code, stdout, stderr = execCmd(tc.cmd)
		if code != tc.code || tc.stdout != unchecked && stdout != tc.stdout || tc.stderr != unchecked && stderr != tc.stderr {
			t.Errorf("event %s => code=%d stdout=%q stderr=%q", tc.event, code, stdout, stderr)
		}
	}
	if code, stdout, _ = execCmd(`ls -lh $(which ls)`); code != 0 || !strings.HasSuffix(stdout, " /usr/bin/ls\n") {
		t.Errorf("event 8 => code=%d stdout=%q", code, stdout)
	}

	// Event 10: w shows the FROM column by default; w -f toggles it off.
	// utmp records only pty sessions, so this non-interactive exec lists no
	// session, while an interactive login shows the peer address.
	code, stdout, stderr = execCmd(`w`)
	if code != 0 || stderr != "" {
		t.Fatalf("event 10 w => code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "USER     TTY      FROM") || strings.Contains(stdout, "deploy") {
		t.Errorf("event 10 non-interactive w want FROM header and no session:\n%s", stdout)
	}
	if strings.Contains(stdout, "sshd-session:") {
		t.Errorf("event 10 w leaked OpenSSH 9.8+ sshd-session on Ubuntu 24.04:\n%s", stdout)
	}
	fsys.SetMeta(env.MetaPeer, "4.193.104.104:51234")
	var wOut, wErr bytes.Buffer
	wSh := shell.New(fsys, 1200, "/home/deploy", e.InitialEnv("deploy"))
	wSh.Cmds = e.Commands()
	wSh.Stdout = &wOut
	wSh.Stderr = &wErr
	wSh.TTY = &stubTTY{}
	wSh.Run(t.Context(), "w")
	if wSh.Status != 0 || wErr.String() != "" || !strings.Contains(wOut.String(), "deploy") ||
		!strings.Contains(wOut.String(), "4.193.104.104") || strings.Contains(wOut.String(), "sshd-session:") {
		t.Errorf("event 10 interactive w => code=%d stderr=%q stdout=%q", wSh.Status, wErr.String(), wOut.String())
	}
	if code, stdout, _ = execCmd(`w -f`); code != 0 || strings.Contains(stdout, "FROM") {
		t.Errorf("w -f should hide FROM column:\n%s", stdout)
	}

	// Event 15: Ubuntu 24.04 coreutils uname -a prints x86_64 x86_64 x86_64 GNU/Linux.
	wantUnameA := "Linux ml-node-01 6.8.0-57-generic #59-Ubuntu SMP PREEMPT_DYNAMIC Sat Mar 15 17:40:59 UTC 2025 x86_64 x86_64 x86_64 GNU/Linux\n"
	if code, stdout, stderr = execCmd(`uname -a`); code != 0 || stderr != "" || stdout != wantUnameA {
		t.Errorf("event 15 uname -a => code=%d stderr=%q stdout=%q, want %q", code, stderr, stdout, wantUnameA)
	}

	checkLscpuLayout(t, e, fsys, execCmd)
}

// checkLscpuLayout covers event 17: piped lscpu prints flat (no leading
// indentation), while TTY lscpu prints the indented tree.
func checkLscpuLayout(t *testing.T, e *Env, fsys *vfs.FS, execCmd func(string) (int, string, string)) {
	t.Helper()
	code, stdout, stderr := execCmd(`lscpu | grep Model`)
	if code != 0 || stderr != "" {
		t.Fatalf("event 17 lscpu | grep Model => code=%d stderr=%q", code, stderr)
	}
	for line := range strings.Lines(stdout) {
		if strings.HasPrefix(line, " ") {
			t.Errorf("piped lscpu must not indent lines, got %q", line)
		}
	}
	if !strings.Contains(stdout, "Model name:") || !strings.Contains(stdout, "Model:") {
		t.Errorf("event 17 lscpu | grep Model missing Model lines:\n%s", stdout)
	}

	// Verify TTY lscpu still indents tree hierarchy.
	var ttyOut, ttyErr bytes.Buffer
	ttySh := shell.New(fsys, 1201, "/home/deploy", e.InitialEnv("deploy"))
	ttySh.TTY = &stubTTY{lines: []string{"lscpu"}}
	ttySh.Cmds = e.Commands()
	ttySh.Stdout = &ttyOut
	ttySh.Stderr = &ttyErr
	_ = ttySh.RunInteractive(t.Context(), nil, func(cur *shell.Shell) string { return "$ " })
	if !strings.Contains(ttyOut.String(), "  Model name:") || !strings.Contains(ttyOut.String(), "    Model:") {
		t.Errorf("TTY lscpu missing tree indentation:\n%s", ttyOut.String())
	}

	if code, statusOut, statusErr := execCmd("cat /proc/self/status"); code != 0 || statusErr != "" || !strings.Contains(statusOut, "TracerPid:\t0") {
		t.Errorf("cat /proc/self/status => code=%d out=%q err=%q", code, statusOut, statusErr)
	}
	if code, perlOut, perlErr := execCmd("perl -v"); code != 0 || perlErr != "" || !strings.Contains(perlOut, "5.38.2") {
		t.Errorf("perl -v => code=%d out=%q err=%q", code, perlOut, perlErr)
	}
}
