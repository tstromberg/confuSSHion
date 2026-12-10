package haiku

import (
	"strings"
	"testing"
)

func TestWebApps(t *testing.T) {
	e := newTestEnv(t)
	cases := []struct{ cmd, want string }{
		{"ps", "/boot/system/bin/node /boot/home/gallery/node_modules/next/dist/bin/next start -p 3000"},
		{"ps", "338  338    user     /boot/system/bin/httpd -k start"},
		{"ps", "metabase.jar"},
		{"top", "node"},
		{"netstat", "*:3000"},
		{"netstat", "*:8000"},
		{"netstat", "*:443"},
		{"node -v", "v20.18.3"},
		{"httpd -v", "Server version: Apache/2.4.62 (Unix)"},
		{"cat /boot/home/gallery/.next/BUILD_ID", ""},
		{"cat /boot/home/config/settings/launch/gallery", "launch /boot/system/bin/node"},
		{"cat /boot/home/config/settings/launch/apache", "launch /boot/system/bin/httpd -k start"},
		{"curl -s http://localhost:3000/", "Shredder Photo Gallery"},
		{"curl -s http://shredder:8000/cgi-bin/mt/mt-wizard.cgi", "Welcome to Movable Type"},
		{"curl -s http://localhost/api/health", `"status":"ok"`},
		{"ps", "335  335    user     /boot/system/bin/redis-server /boot/system/settings/redis.conf"},
		{"top", "redis-server"},
		{"netstat", "*:6379 "},
		{"cat /boot/home/config/settings/launch/redis", "launch /boot/system/bin/redis-server /boot/system/settings/redis.conf"},
	}
	for _, tc := range cases {
		out, errOut, _ := runShell(t, e, tc.cmd)
		if got := out + errOut; !strings.Contains(got, tc.want) || got == "" {
			t.Errorf("%q = %.300q, want it to contain %q", tc.cmd, got, tc.want)
		}
	}

	// A request from inside the persona is answered but runs nothing.
	out, _, _ := runShell(t, e, "curl -s 'http://127.0.0.1:8000/cgi-bin/mt/mt-wizard.cgi?sendmail_path=%2Fbin%2Fsendmail%3Btouch%20%2Ftmp%2Fmt-probe'; ls /tmp")
	if !strings.HasPrefix(out, "<!DOCTYPE html>") || !strings.Contains(out, "Mail Configuration") || strings.Contains(out, "mt-probe\n") {
		t.Errorf("local injection = %.300q", out)
	}
}
