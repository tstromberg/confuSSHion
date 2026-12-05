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
