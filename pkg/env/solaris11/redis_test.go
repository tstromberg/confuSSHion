package solaris11

import (
	"strings"
	"testing"
)

func TestRedis(t *testing.T) {
	e, err := New(syntheticNodes(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		cmd  string
		args []string
		want string
	}{
		{"/usr/bin/ps", []string{"-ef"}, "/opt/redis/bin/redis-server /opt/redis/etc/redis.conf"},
		{"/usr/bin/netstat", []string{"-an"}, "*.6379 "},
		{"/usr/bin/svcs", nil, redisFMRI},
	} {
		out, errOut, code := runSolarisCmd(t, e, "root", "root", tt.cmd, tt.args...)
		if got := out + errOut; code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s %v = %d %.800q, want %q", tt.cmd, tt.args, code, got, tt.want)
		}
	}
	in := e.Redis()
	if in == nil || in.Kernel != "SunOS 5.11 sun4v" {
		t.Errorf("Redis() = %+v, want SunOS 5.11 sun4v", in)
	}
}
