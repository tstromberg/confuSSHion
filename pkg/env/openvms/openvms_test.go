package openvms

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestOpenVMSDCL(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Verify MOTD date does NOT contain literal "JAN" when current month isn't January.
	wantMonth := strings.ToUpper(time.Now().UTC().Add(-6 * time.Hour).Format("Jan"))
	if !strings.Contains(e.MOTD, "-"+wantMonth+"-") {
		t.Errorf("MOTD timestamp month mismatch: %q (want -%s-)", e.MOTD, wantMonth)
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
		{"DIR/FULL WELCOME.TXT", "File organization:  Sequential"},
		{"DIR SYS$SYSTEM:", "AUTHORIZE.EXE;1"},
		{"TYPE SYS$MANAGER:SYLOGICALS.COM", "SYS$ANNOUNCE"},
		{"SHOW LICENSE", "OPENVMS-X86-BOE"},
		{"SHOW CLUSTER", "MEMBER"},
		{"SHOW QUEUE", "SYS$BATCH"},
		{"SHOW SYMBOL *", "$STATUS"},
		{`WRITE SYS$OUTPUT F$GETSYI("VERSION")`, "V9.2-3"},
		{`WRITE SYS$OUTPUT F$USER()`, "[000001,000004]"},
		{"@SYSTARTUP_VMS.COM", "Starting TCP/IP Services"},
		{"TYPE WELCOME.TXT", "VSI OpenVMS V9.2-3"},
		{"TCPIP SHOW INTERFACE", "10.92.1.10"},
		{`WRITE SYS$OUTPUT "HELLO VMS"`, "HELLO VMS"},
		{"PIPE SHOW SYSTEM | SEARCH SYS$INPUT SSH", "VSI$SSH_SSHD"},
		{"CREATE/DIR [.SUB]", ""},
	}
	for _, tc := range cases {
		code, stdout, stderr := run(tc.cmd)
		if code != 0 || (tc.want != "" && !strings.Contains(stdout, tc.want)) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, stdout, stderr, tc.want)
		}
	}

	// Linux bot commands must produce authentic OpenVMS DCL errors.
	errCases := []struct{ cmd, wantErr string }{
		{"uname -a", "%DCL-W-IVVERB"},
		{"cd ~; chattr -ia .ssh", "%DCL-W-IVVERB"},
		{"HISTFILE=/dev/null; set +o history", "%DCL-W-IVCHAR"},
		{"set +o history", "%DCL-W-IVKEYW"},
		{"sh -c id", "%DCL-W-IVKEYW"},
		{"SHOW S", "%DCL-W-ABKEYW"},
		{"DELETE WELCOME.TXT", "%DELETE-E-NOVER"},
		{"dir -la", "%DCL-W-PARMDEL"},
	}
	for _, tc := range errCases {
		code, _, stderr := run(tc.cmd)
		if code == 0 || !strings.Contains(stderr, tc.wantErr) {
			t.Errorf("%q: code=%d stderr=%q wantErr=%q", tc.cmd, code, stderr, tc.wantErr)
		}
	}
}
