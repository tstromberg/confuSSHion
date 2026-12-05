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
		{"cat /dev/user", "glenda"},
		{"cat /dev/drivers", "#I"},
		{"cat /sys/log/ssh", "sshserve: listen on tcp!*!22"},
		{"ns", "mount #s/cwfs /"},
		{"ps", "sshserve"},
		{"sysinfo", "Plan 9 (9front)"},
		{"ip/ipconfig", "10.9.9.9"},
		{"lc /dev", "sysname"},
		{"lc /srv", "cwfs"},
		{"lc /amd64/bin", "rc"},
		{"lc /rc/bin", "sysinfo"},
		{"ls -l /amd64/9pc64", "--rwxr-xr-x"},
		{"ls -l /", "d-rwxr-xr-x"},
		{"whatis sysname", "sysname=glenda"},
		{"whatis ls", "/bin/ls"},
		{"FOO=bar; cat /env/FOO", "bar"},
		{"echo '$sysname'", "$sysname"},
		{"echo $sysname", "glenda"},
		{"echo hi > /tmp/note; cat /tmp/note", "hi"},
		// In real Plan 9 rc, double quotes are literal characters!
		{`echo "quoted"`, `"quoted"`},
		// Plan 9 idiom for head + awk + variable assignment.
		{"ps | sed 2q | awk 'FNR == 2 {print $2}'", "14"},
		{"HISTFILE=/dev/null echo ok", "ok"},
		{"cat /proc/1/status", "init"},
		{"grep -i bell /lib/fortunes", "Bell Labs"},
	}
	for _, tc := range cases {
		code, stdout, stderr := run(tc.cmd)
		if code != 0 || !strings.Contains(stdout, tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, stdout, stderr, tc.want)
		}
	}

	// Dynamic /dev/user and /env/user for non-glenda login.
	bootesFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "bootes", Group: "sys"}
	var bootesOut, bootesErr bytes.Buffer
	if code := e.RunExec(context.Background(), env.ExecRequest{
		FS: bootesFS, Home: "/usr/bootes", Cmd: "cat /dev/user; echo ''; cat /env/user",
		Stdin: strings.NewReader(""), Stdout: &bootesOut, Stderr: &bootesErr,
	}); code != 0 || !strings.Contains(bootesOut.String(), "bootes") || strings.Contains(bootesOut.String(), "glenda") {
		t.Errorf("bootes /dev/user = code=%d out=%q err=%q", code, bootesOut.String(), bootesErr.String())
	}

	// Verify /sys/log/ssh never leaks Linux 'sshd' and /amd64/9pc64 has realistic kernel size.
	if data, err := fsys.ReadFile("/sys/log/ssh"); err != nil || strings.Contains(string(data), "sshd") {
		t.Errorf("/sys/log/ssh = %q, %v", string(data), err)
	}
	if st, err := fsys.Stat("/amd64/9pc64"); err != nil || st.Size < 1000000 {
		t.Errorf("/amd64/9pc64 stat = %v, %v", st, err)
	}

	// Bot commands must fail authentically as Plan 9 rc!
	errCases := []struct{ cmd, wantErr string }{
		{"uname -a", "rc: uname: 'uname' does not exist"},
		{"head -n 2 /lib/fortunes", "rc: head: 'head' does not exist"},
		{"cd ~ && rm -rf .ssh && mkdir .ssh", "rc: syntax error"},
		{"cat /proc/cpuinfo", "file does not exist"},
		{"ls -lh /dev", "usage: ls"},
	}
	for _, tc := range errCases {
		code, _, stderr := run(tc.cmd)
		if code == 0 || !strings.Contains(stderr, tc.wantErr) {
			t.Errorf("%q: code=%d stderr=%q wantErr=%q", tc.cmd, code, stderr, tc.wantErr)
		}
	}
}
