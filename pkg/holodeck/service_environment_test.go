package holodeck

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
)

func TestServiceCommandsInheritPersonaDaemonEnvironment(t *testing.T) {
	f, err := fedora.New(nil, fedora.Config{})
	if err != nil {
		t.Fatal(err)
	}
	u, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		p      env.Persona
		pid    int
		user   string
		method string
		key    string
		value  string
	}{
		{"Fedora Next.js", f, f.NextJS().PID, "opsportal", "https/nextjs-action", "NODE_ENV", "production"},
		{"Ubuntu Next.js", u, u.NextJS().PID, "portal", "https/nextjs-action", "NODE_ENV", "production"},
		{"Fedora Kestra", f, f.Kestra().PID, "kestra", "http/kestra-flow", "KESTRA_CONFIGURATION_PATH", "/opt/kestra/application.yaml"},
		{"Fedora GeoServer behind shared listener", f, f.GeoServer().PID, "metabase", "https/geoserver-exploit", "GEOSERVER_HOME", f.GeoServer().Dir},
		{"Ubuntu Vite", u, u.Vite().PID, "mchen", "http/vite-glob", "npm_lifecycle_event", "dev"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := New(Config{Env: tc.p})
			run := func(method, user, cmd string) ExecResult {
				return h.Exec(t.Context(), &ExecRequest{User: user, AuthMethod: method, RemoteAddr: "192.0.2.4:12345", Cmd: cmd})
			}
			for _, probe := range []struct{ cmd, suffix string }{
				{"env", "\n"},
				{"cat /proc/self/environ", "\x00"},
				{fmt.Sprintf("cat /proc/%d/environ", tc.pid), "\x00"},
			} {
				got := run(tc.method, tc.user, probe.cmd)
				if got.ExitCode != 0 || got.Stderr != "" || !strings.Contains(got.Stdout, tc.key+"="+tc.value+probe.suffix) {
					t.Errorf("%q exit=%d stdout=%d bytes stderr=%q, want inherited %s", probe.cmd, got.ExitCode, len(got.Stdout), got.Stderr, tc.key)
				}
				if tc.name == "Fedora Next.js" && strings.Contains(got.Stdout, "TERM=") {
					t.Errorf("%q added a terminal to the noninteractive service", probe.cmd)
				}
			}
			if got := run(tc.method, "root", "env"); got.ExitCode != 0 || strings.Contains(got.Stdout, tc.key+"=") {
				t.Errorf("unrelated identity inherited %s, exit=%d", tc.key, got.ExitCode)
			}
			if got := run("ssh/password", tc.user, "env"); got.ExitCode != 0 || strings.Contains(got.Stdout, tc.key+"=") {
				t.Errorf("non-service command inherited %s, exit=%d", tc.key, got.ExitCode)
			}
		})
	}
}
