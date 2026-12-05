package netbsdvax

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

func TestNetBSDVaxCommandsLLMFree(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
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
		{"uname -m", "vax"},
		{"uname -a", "NetBSD vaxstation-01 10.1"},
		{"sysctl hw.model", "VAXstation 4000/90"},
		{"dmesg", "KA49, NVAX"},
		{"ifconfig", "le0:"},
		{"npfctl show", "group \"external\" on le0"},
		{"pkg_info", "pkgin-23.8.1"},
		{"df -h | head -n 2 | awk 'FNR == 2 {print $2;}'", "912M"},
		{"ps aux", "/sbin/init"},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}

	// Verify VAX ELF accepted and x86_64 ELF rejected with NetBSD sh message.
	makeELF := func(class elf.Class, machine elf.Machine) []byte {
		buf := make([]byte, 24)
		copy(buf[0:4], "\x7fELF")
		buf[4] = byte(class)
		buf[5] = byte(elf.ELFDATA2LSB)
		binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
		return buf
	}
	if msg := e.CheckELF(makeELF(elf.ELFCLASS32, elf.EM_VAX), "./vaxbin"); msg != "" {
		t.Errorf("VAX ELF rejected: %q", msg)
	}
	if msg := e.CheckELF(makeELF(elf.ELFCLASS64, elf.EM_X86_64), "./x86bin"); !strings.Contains(msg, "Cannot execute ELF binary") {
		t.Errorf("x86_64 ELF msg = %q", msg)
	}
}
