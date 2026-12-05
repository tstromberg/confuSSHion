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
		{"oslevel -s", "7300-02-01-2346"},
		{"lparstat", "Shared mode=Uncapped"},
		{"prtconf", "PowerPC_POWER9"},
		{"lsdev", "Virtual I/O Ethernet"},
		{"lsvg", "rootvg"},
		{"lslpp -l", "bos.mp64"},
		{"lssrc -a", "sshd"},
		{"ifconfig -a", "en0:"},
		{"df -h | head -n 2 | awk 'FNR == 2 {print $2;}'", "10.00"},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}

	if msg := e.CheckELF([]byte{0x01, 0xf7, 0, 0}, "./xcoff"); msg != "" {
		t.Errorf("XCOFF64 rejected: %q", msg)
	}
	if msg := e.CheckELF([]byte("\x7fELF\x02\x01"), "./elfbin"); !strings.Contains(msg, "0403-006") {
		t.Errorf("ELF msg = %q", msg)
	}
}
