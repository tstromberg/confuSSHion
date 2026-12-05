package ultrix

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestUltrix45CommandsLLMFree(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}

	cases := []struct{ cmd, want string }{
		{"uname -a", "ULTRIX ds5000-01 4.5 0 RISC"},
		{"uname -m", "RISC"},
		{"cat /etc/version", "ULTRIX V4.5 (Rev. 47)"},
		{"cat /etc/fstab", "/dev/rz0a:/:rw:1:1:ufs::"},
		{"uerf -r 300", "ioasic0"},
		{"sizer -c", "DS5000_300"},
		{"setld -i", "UDTBASE450"},
		{"pstat -s", "48128k allocated"},
		{"ifconfig ln0", "ln0:"},
		{"netstat -rn", "Routing tables"},
		{"ls -l /vmunix", "1842176"},
		{"cat /etc/inetd.conf", "ftpd"},
		{"cat /usr/adm/messages", "DECstation 5000/240"},
		{"df", "/dev/rz0a"},
		{"ps aux", "/usr/local/sbin/sshd"},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}

	// Authentic ULTRIX quirks on Linux bot probes:
	// 1. df -h rejected with illegal option -- h.
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "df -h"); code == 0 || !strings.Contains(errBuf.String(), "illegal option -- h") {
		t.Errorf("df -h: code=%d stderr=%q", code, errBuf.String())
	}
	// 2. No /proc filesystem on ULTRIX 4.5.
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "cat /proc/cpuinfo"); code == 0 {
		t.Errorf("cat /proc/cpuinfo unexpectedly succeeded: %q", outBuf.String())
	}
	// 3. ECOFF accepted, Linux ELF rejected.
	if msg := e.CheckELF([]byte{0x62, 0x01, 0, 0}, "./ecoff"); msg != "" {
		t.Errorf("MIPS ECOFF rejected: %q", msg)
	}
	if msg := e.CheckELF([]byte("\x7fELF\x02\x01"), "./elfbin"); !strings.Contains(msg, "cannot execute") {
		t.Errorf("ELF msg = %q", msg)
	}
}
