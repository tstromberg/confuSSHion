package hurd

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestHurdCommandsAndTranslators(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	info := e.Info()
	if info.Name != "hurd" || info.Arch != "i686-AT386" || !info.SupportsTelnet() {
		t.Fatalf("unexpected Info: %+v", info)
	}

	// Accept 32-bit i386 ELF, reject 64-bit x86_64 ELF.
	elf32 := []byte{
		0x7f, 'E', 'L', 'F', 0x01, 0x01, 0x01, 0x03,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x03, 0x00,
	}
	if msg := e.CheckELF(elf32, "./hurd32"); msg != "" {
		t.Errorf("CheckELF(i386) = %q, want empty", msg)
	}
	elf64 := []byte{
		0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x3e, 0x00,
	}
	if msg := e.CheckELF(elf64, "./miner64"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("CheckELF(x86_64) = %q, want Exec format error", msg)
	}

	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &out
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected fallback for %q", p.Path)
		return 127
	}

	checks := []struct {
		cmd     string
		wantOut string
		wantRC  int
	}{
		{"uname -a", "GNU wildebeest 0.9 GNU-Mach 1.8", 0},
		{"uname -s", "GNU", 0},
		{"dpkg --print-architecture", "hurd-i386", 0},
		{"showtrans /servers/socket/2", "/hurd/pfinet", 0},
		{"showtrans /dev/null", "/hurd/null", 0},
		{"fsysopts /", "/hurd/ext2fs.static", 0},
		{"settrans /tmp/missing /hurd/hello", "", 1},
		{"settrans -c /tmp/hello /hurd/hello && showtrans /tmp/hello", "/hurd/hello", 0},
		{"portinfo 1", "Mach port rights", 0},
		{"vminfo 1", "libc.so.0.3", 0},
		{"storeinfo /", "hd0s1", 0},
		{"devprobe hd0 eth0", "eth0", 0},
		{"service --status-all", "ssh", 0},
		{"dmesg", "GNU Mach 1.8", 0},
		{"ps aux", "/hurd/pfinet", 0},
	}
	for _, tc := range checks {
		out.Reset()
		errBuf.Reset()
		rc := sh.RunCommand(t.Context(), tc.cmd)
		if rc != tc.wantRC {
			t.Errorf("%q: rc=%d want %d (out=%q err=%q)", tc.cmd, rc, tc.wantRC, out.String(), errBuf.String())
		}
		if tc.wantOut != "" && !strings.Contains(out.String(), tc.wantOut) {
			t.Errorf("%q: out=%q, want substring %q", tc.cmd, out.String(), tc.wantOut)
		}
	}
}
