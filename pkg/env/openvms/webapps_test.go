package openvms

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestOpenVMSWebApps(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "SYSTEM", Group: "SYSTEM"}
	run := func(cmd string) string {
		var out bytes.Buffer
		e.RunExec(context.Background(), env.ExecRequest{
			FS: fsys, Home: "/SYS$SYSROOT/SYSMGR", Cmd: cmd,
			Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out,
		})
		return out.String()
	}
	cases := []struct{ cmd, want string }{
		{"SHOW SYSTEM", "METABASE"},
		{"SHOW SYSTEM", "20200130 APACHE$WWW "},
		{"SHOW SYSTEM", "20200132 APACHE$WWW2"},
		{"TCPIP NETSTAT", "*.8000"},
		{"TCPIP NETSTAT", "*.443"},
		{"TCPIP SHOW DEVICE_SOCKET", "8000"},
		{"AUTHORIZE SHOW APACHE$WWW", "SYS$COMMON:[APACHE]"},
		{"AUTHORIZE SHOW METABASE", "DSA0:[METABASE]"},
		{"HTTPD -v", "Apache/2.4.58 (OpenVMS)"},
		{"CURL http://localhost:8000/cgi-bin/mt/mt-wizard.cgi", "Welcome to Movable Type"},
		{"CURL http://localhost/api/session/properties", "setup-token"},
		{"TYPE SYS$MANAGER:SYSTARTUP_VMS.COM", "APACHE$STARTUP.COM"},
		{"DIRECTORY SYS$COMMON:[APACHE.CGI-BIN.MT]", "MT-WIZARD.CGI"},
	}
	for _, tc := range cases {
		if out := run(tc.cmd); !strings.Contains(strings.ToUpper(out), strings.ToUpper(tc.want)) {
			t.Errorf("%s: want %q in:\n%s", tc.cmd, tc.want, out)
		}
	}
	// The wizard answers a submission from inside the node but runs nothing.
	if out := run("CURL http://localhost:8000/cgi-bin/mt/mt-wizard.cgi?sendmail_path=x%3Becho%20vms-local"); strings.HasPrefix(out, "vms-local") ||
		!strings.Contains(out, "Mail Configuration") {
		t.Errorf("local wizard submission:\n%s", out)
	}
}
