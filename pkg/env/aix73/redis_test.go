package aix73

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestRedis(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, tt := range []struct{ cmd, want string }{
		{"ps -ef", "    root  3670254        1"},
		{"ps -ef", "/opt/freeware/bin/redis-server /opt/freeware/etc/redis.conf"},
		{"netstat -an", "*.6379 "},
		{"cat /etc/inittab", "redis:2:once:/opt/freeware/bin/redis-server /opt/freeware/etc/redis.conf"},
		{"ls -d /var/spool/cron/crontabs", "/var/spool/cron/crontabs"},
	} {
		var out bytes.Buffer
		sh := shell.New(&vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}, 1200, "/", e.InitialEnv("root"))
		sh.Cmds = e.Commands()
		sh.Stdout, sh.Stderr = &out, &out
		if code := sh.RunCommand(t.Context(), tt.cmd); code != 0 || !strings.Contains(out.String(), tt.want) {
			t.Errorf("%s = %d %.800q, want %q", tt.cmd, code, out.String(), tt.want)
		}
	}
	if in := e.Redis(); in == nil || in.Kernel != "AIX 3 00F8A41C4C00" {
		t.Errorf("Redis() = %+v, want kernel AIX 3 00F8A41C4C00", in)
	}
}
