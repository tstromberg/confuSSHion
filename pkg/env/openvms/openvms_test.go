package openvms

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestOpenVMSDCL(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "SYSTEM", Group: "SYSTEM"}
	run := func(cmd string) (code int, stdout, stderr string) {
		var outBuf, errBuf bytes.Buffer
		code = e.RunExec(context.Background(), env.ExecRequest{
			FS: fsys, Home: "/SYS$SYSROOT/SYSMGR", Cmd: cmd,
			Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
		})
		return code, outBuf.String(), errBuf.String()
	}

	cases := []struct{ cmd, want string }{
		{"SHOW SYSTEM", "OpenVMS V9.2-3  on node VMSNODE"},
		{"sh users", "OpenVMS User Processes"},
		{"SHOW CPU", "HPE ProLiant DL380 Gen10"},
		{"SHOW MEMORY", "Main Memory (16.00GB)"},
		{"SHOW DEVICE", "DSA0:"},
		{"SHOW DEFAULT", "SYS$SYSROOT:[SYSMGR]"},
		{"DIR", "SYSTARTUP_VMS.COM;1"},
		{"TYPE WELCOME.TXT", "VSI OpenVMS V9.2-3"},
		{"TCPIP SHOW INTERFACE", "10.92.1.10"},
		{`WRITE SYS$OUTPUT "HELLO VMS"`, "HELLO VMS"},
	}
	for _, tc := range cases {
		code, stdout, stderr := run(tc.cmd)
		if code != 0 || !strings.Contains(stdout, tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, stdout, stderr, tc.want)
		}
	}

	// Unix command returns authentic DCL IVVERB error.
	code, _, stderr := run("uname -a")
	if code != 1 || !strings.Contains(stderr, "%DCL-W-IVVERB") {
		t.Errorf("uname -a: code=%d stderr=%q", code, stderr)
	}
}
