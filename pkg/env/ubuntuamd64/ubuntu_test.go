package ubuntuamd64

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"strings"
	"testing"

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
	if !strings.Contains(stdout, " R   0.0 ") {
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
