package debianriscv

import (
	"strings"
	"testing"
)

func TestDebianRISCVWebApps(t *testing.T) {
	e := newTestEnv(t)
	exec := func(cmd string) (string, string, int) {
		t.Helper()
		return runShell(t, e, "root", cmd)
	}

	ps, _, _ := exec("ps aux")
	// procps-ng shortens user names over 8 characters, as in "systemd+".
	for _, want := range []string{"next-server (v15.2.2)", "/opt/kestra/kestra server standalone", "/usr/sbin/apache2 -k start", "dashboa+"} {
		if !strings.Contains(ps, want) {
			t.Errorf("ps aux lacks %q:\n%s", want, ps)
		}
	}
	ss, _, _ := exec("ss -tlnp")
	for _, want := range []string{`*:3000`, `*:8000`, `*:8080`, `*:8081`, `"java",pid=497,fd=38`} {
		if !strings.Contains(ss, want) {
			t.Errorf("ss -tlnp lacks %q:\n%s", want, ss)
		}
	}
	ns, _, _ := exec("netstat -tlnp")
	for _, want := range []string{":::3000", ":::8000", "529/apache2", ":::8081"} {
		if !strings.Contains(ns, want) {
			t.Errorf("netstat -tlnp lacks %q:\n%s", want, ns)
		}
	}
	for _, tt := range []struct{ cmd, want string }{
		{"curl -s http://localhost:3000/", "RISC-V Build Dashboard"},
		{"curl -s http://localhost:8080/api/v1/configs", `"version":"1.3.18"`},
		{"curl -s http://localhost:8000/", "Apache2 Debian Default Page"},
		{"node -v", "v20.19.2"},
		{"nodejs --version", "v20.19.2"},
		{"apache2 -v", "Apache/2.4.65 (Debian)"},
		{"systemctl status dashboard", "active (running)"},
	} {
		if got, stderr, code := exec(tt.cmd); code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s = %d %.200q %q, want %q", tt.cmd, code, got, stderr, tt.want)
		}
	}
	if _, ver, _ := exec("/usr/lib/jvm/java-21-openjdk-riscv64/bin/java -version"); !strings.Contains(ver, "21.0.8+9-Debian-1") {
		t.Errorf("kestra java -version = %q", ver)
	}
	// A local request carrying an injection runs nothing.
	if out, _, _ := exec("curl -s 'http://localhost:8000/cgi-bin/mt/mt-wizard.cgi?sendmail_path=x;echo%20mt-local-ran;' ; echo"); strings.Contains(out, "mt-local-ran\n") {
		t.Errorf("a local curl ran its payload: %.200q", out)
	}
}

func TestDebianRISCVDocker(t *testing.T) {
	e := newTestEnv(t)
	for _, tt := range []struct{ cmd, want string }{
		{"ps aux", "/usr/sbin/dockerd -H fd:// -H tcp://0.0.0.0:2375"},
		{"ps aux", "/usr/sbin/apt-cacher-ng -c /etc/apt-cacher-ng ForeGround=1"},
		{"ss -tlnp", `0.0.0.0:2375        0.0.0.0:*         users:(("dockerd",pid=489,`},
		{"netstat -tlnp", "489/dockerd"},
		{"systemctl status docker", "active (running)"},
		{"grep DOCKER_OPTS= /etc/default/docker", `DOCKER_OPTS="-H tcp://0.0.0.0:2375"`},
		{"grep EnvironmentFile /usr/lib/systemd/system/docker.service", "EnvironmentFile=-/etc/default/docker"},
		{"grep ^docker: /etc/group", "docker:x:119:"},
		{"docker ps", "apt-cacher"},
		{"docker version", "OS/Arch:          linux/riscv64"},
		{"docker info", "Architecture: riscv64"},
		{"curl -s http://127.0.0.1:2375/version", `"Version":"26.1.5+dfsg1"`},
	} {
		if got, stderr, code := runShell(t, e, "root", tt.cmd); code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s = %d %.600q %q, want %q", tt.cmd, code, got, stderr, tt.want)
		}
	}
	// Images not published for riscv64 fail to pull, and there is no GPU.
	const noManifest = "no matching manifest for linux/riscv64 in the manifest list entries"
	for _, tt := range []struct {
		cmd, want string
		code      int
	}{
		{"docker pull nvidia/cuda:12.2.0-runtime-ubuntu22.04", noManifest, 1},
		{"docker run --rm nvidia/cuda:12.2.0-runtime-ubuntu22.04 nvidia-smi", "docker: " + noManifest, 125},
		{"docker run --rm --gpus all busybox nvidia-smi -L", `could not select device driver "" with capabilities: [[gpu]]`, 125},
	} {
		if _, stderr, code := runShell(t, e, "root", tt.cmd); code != tt.code || !strings.Contains(stderr, tt.want) {
			t.Errorf("%s = %d %q, want %d %q", tt.cmd, code, stderr, tt.code, tt.want)
		}
	}
	if out, stderr, code := runShell(t, e, "root", "docker pull busybox"); code != 0 || !strings.Contains(out, "Downloaded newer image") {
		t.Errorf("docker pull busybox = %d %q %q", code, out, stderr)
	}
}

func TestDebianRISCVRedis(t *testing.T) {
	e := newTestEnv(t)
	for _, tt := range []struct{ cmd, want string }{
		{"ps aux", "/opt/redis-6.0.20/src/redis-server *:6379"},
		{"ss -tlnp", `0.0.0.0:6379        0.0.0.0:*         users:(("redis-server",pid=466,fd=7))`},
		{"ss -tlnp", `[::]:6379`},
		{"netstat -tlnp", "466/redis-server"},
		{"systemctl status rc-local", "active (running)"},
		{"ls /opt/redis-6.0.20", "dump.rdb"},
	} {
		if got, stderr, code := runShell(t, e, "root", tt.cmd); code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s = %d %.600q %q, want %q", tt.cmd, code, got, stderr, tt.want)
		}
	}
}
