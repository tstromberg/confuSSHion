package aix73

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestAIX73CommandsLLMFree(t *testing.T) {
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
		{"uname -a", "AIX p9-lpar01 3 7 00F8A41C4C00"},
		{"uname -p", "powerpc"},
		{"uname -M", "IBM,9009-42A"},
		{"uname -L", "1 p9-lpar01"},
		{"oslevel -s", "7300-02-01-2346"},
		{"lparstat", "Shared mode=Uncapped"},
		{"prtconf", "PowerPC_POWER9"},
		{"lsdev", "Virtual I/O Ethernet"},
		{"lsattr -El sys0", "realmem"},
		{"bootinfo -K", "64"},
		{"bindprocessor -q", "0 1 2 3"},
		{"svmon -G", "8388608"},
		{"lsvg", "rootvg"},
		{"lsvg -l rootvg", "hd4"},
		{"lsdev -Cc disk", "hdisk0"},
		{"lsuser ALL", "admin=true"},
		{"lsgroup ALL", "security"},
		{"cat /etc/security/passwd", "{ssha512}"},
		{"cat /etc/inittab", "srcmstr"},
		{"ls -l /unix", "/usr/lib/boot/unix_64"},
		{"netstat -rn", "Route Tree"},
		{"lslpp -l", "bos.mp64"},
		{"lssrc -a", "sshd"},
		{"ifconfig en0", "en0:"},
		{"id", "groups=2(bin),3(sys)"},
		{"ps aux", "USER"},
		{"df -g | head -n 2 | awk 'FNR == 2 {print $2;}'", "10.00"},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}

	// Real AIX df rejects GNU -h!
	outBuf.Reset()
	errBuf.Reset()
	code := sh.RunCommand(context.Background(), "df -h")
	if code == 0 || !strings.Contains(errBuf.String(), "df: Not a recognized flag: h") {
		t.Errorf("df -h: code=%d stderr=%q, want Not a recognized flag: h", code, errBuf.String())
	}

	// Real AIX has no /proc/cpuinfo (only numeric PID dirs under /proc).
	outBuf.Reset()
	errBuf.Reset()
	code = sh.RunCommand(context.Background(), "cat /proc/cpuinfo")
	if code == 0 {
		t.Errorf("cat /proc/cpuinfo unexpectedly succeeded: %q", outBuf.String())
	}

	if msg := e.CheckELF([]byte{0x01, 0xf7, 0, 0}, "./xcoff"); msg != "" {
		t.Errorf("XCOFF64 rejected: %q", msg)
	}
	if msg := e.CheckELF([]byte("\x7fELF\x02\x01"), "./elfbin"); !strings.Contains(msg, "0403-006") {
		t.Errorf("ELF msg = %q", msg)
	}
}
