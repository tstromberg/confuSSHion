package unixware

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestUnixWarePersonaCommandsAndELF(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	info := e.Info()
	if info.Name != "unixware" || info.Arch != "i386" || !info.SupportsTelnet() {
		t.Fatalf("unexpected Info: %+v", info)
	}

	// CheckELF: accept 32-bit i386 ELF, reject 64-bit x86_64 ELF.
	elf32 := []byte{
		0x7f, 'E', 'L', 'F', 0x01, 0x01, 0x01, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x03, 0x00,
	}
	if msg := e.CheckELF(elf32, "./ok32"); msg != "" {
		t.Errorf("CheckELF(i386) = %q, want empty", msg)
	}
	elf64 := []byte{
		0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x3e, 0x00,
	}
	// The shell labels it: UX:sh: ERROR: ./miner64: Cannot execute.
	if msg := e.CheckELF(elf64, "./miner64"); msg != "./miner64: Cannot execute" {
		t.Errorf("CheckELF(x86_64) = %q, want ./miner64: Cannot execute", msg)
	}

	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "sys"}
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/", e.InitialEnv("root"))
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
		{"uname -a", "UnixWare uw7-srv01 5 7.1.4 i386 x86at SCO UNIX_SVR5", 0},
		{"uname -X", "NumCPU = 2", 0},
		{"memsize", "2147483648", 0},
		{"psrinfo -v", "1400 MHz", 0},
		{"pkginfo", "uw714m4", 0},
		{"sdiconfig", "Compaq Smart Array 5i", 0},
		{"hw", "Pentium(R) III-S", 0},
		{"vxdisk list", "rootdg", 0},
		{"swap -l", "/dev/swap", 0},
		{"idtune -g SHMMAX", "536870912", 0},
		{"rtpm", "Real-Time Performance Monitor", 0},
		{"df -k", "/dev/root", 0},
		{"ifconfig -a", "10.71.4.20", 0},
		{"netstat -rn", "10.71.4.1", 0},
		{"cat /etc/vfstab", "vxfs", 0},
		{"cat /var/adm/log/osmlog", "SCO UnixWare 7.1.4", 0},
		{"cat /proc/cpuinfo", "", 1},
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
