package plan9

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestPlan9RCShell(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "glenda", Group: "sys"}
	run := func(cmd string) (code int, stdout, stderr string) {
		var outBuf, errBuf bytes.Buffer
		code = e.RunExec(context.Background(), env.ExecRequest{
			FS: fsys, Home: "/usr/glenda", Cmd: cmd,
			Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
		})
		return code, outBuf.String(), errBuf.String()
	}

	cases := []struct{ cmd, want string }{
		{"cat /dev/sysname", "glenda"},
		{"ns", "mount #s/cwfs /"},
		{"ps", "cwfs64x"},
		{"sysinfo", "Plan 9 (9front)"},
		{"ip/ipconfig", "10.9.9.9"},
		{"lc /dev", "sysname"},
		{"echo hi > /tmp/note; cat /tmp/note", "hi"},
	}
	for _, tc := range cases {
		code, stdout, stderr := run(tc.cmd)
		if code != 0 || !strings.Contains(stdout, tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, stdout, stderr, tc.want)
		}
	}

	// Linux command must fail with authentic Plan 9 rc error.
	code, _, stderr := run("uname -a")
	if code != 1 || !strings.Contains(stderr, "rc: uname: not found") {
		t.Errorf("uname -a: code=%d stderr=%q", code, stderr)
	}
}
