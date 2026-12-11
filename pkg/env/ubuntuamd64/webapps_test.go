package ubuntuamd64

import (
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
)

func TestUbuntuWebApps(t *testing.T) {
	e, sh, out, errb := newTestShell(t)
	exec := func(cmd string) (int, string, string) {
		t.Helper()
		return run(t, sh, out, errb, cmd)
	}

	_, ps, _ := exec("ps aux")
	for _, want := range []string{
		"next-server (v15.2.2)", "/opt/kestra/kestra server standalone", "/usr/sbin/apache2 -k start",
		"metabase.jar", "www-data", "portal",
	} {
		if !strings.Contains(ps, want) {
			t.Errorf("ps aux lacks %q:\n%s", want, ps)
		}
	}
	_, ss, _ := exec("ss -tlnp")
	for _, want := range []string{`*:3000`, `"next-server (v1",pid=1071`, `*:8080`, `*:8081`, e.Config.IPv4 + ":8000", `"apache2",pid=1052`, "*:80 ", `"traefik",pid=1018`, "127.0.0.1:3001 ", "127.0.0.1:8088 ", `"redis-server",pid=1187`} {
		if !strings.Contains(ss, want) {
			t.Errorf("ss -tlnp lacks %q:\n%s", want, ss)
		}
	}
	_, ns, _ := exec("netstat -tlnp")
	for _, want := range []string{":::3000", "1071/next-server (v", ":::8080", "1120/java", e.Config.IPv4 + ":8000", "127.0.0.1:8000"} {
		if !strings.Contains(ns, want) {
			t.Errorf("netstat -tlnp lacks %q:\n%s", want, ns)
		}
	}
	if _, st, _ := exec("systemctl status kestra"); !strings.Contains(st, "active (running)") {
		t.Errorf("systemctl status kestra = %q", st)
	}

	for _, tt := range []struct{ cmd, want string }{
		{"curl -s http://localhost:3000/", "Model Registry Portal"},
		{"curl -s http://localhost:5173/", "<title>GPU Fleet Dashboard</title>"},
		{"ps aux", "/usr/bin/node /home/mchen/fleet-dash/node_modules/.bin/vite --host"},
		{"ss -tlnp", ":5173"},
		// /proc/self, as vite's /@fs/ reads it for CVE-2025-30208 probes.
		{"tr '\\0' '\\n' < /proc/48113/environ", "npm_lifecycle_script=vite --host\n"},
		{"tr '\\0' ' ' < /proc/48113/cmdline", "/usr/bin/node /home/mchen/fleet-dash/node_modules/.bin/vite --host"},
		{"cat /proc/48113/cwd/.env.local", "VITE_API_TOKEN="},
		{"cat /home/mchen/fleet-dash/node_modules/vite/package.json", `"version": "6.2.2"`},
		{"curl -s http://127.0.0.1:8080/api/v1/configs", `"edition":"OSS"`},
		{"curl -s http://" + e.Config.IPv4 + ":8000/cgi-bin/mt/mt-wizard.cgi", "Welcome to Movable Type"},
		{"curl -s http://localhost/api/health", `{"status":"ok"}`},
		{"node -v", "v22.21.1"},
		{"/opt/kestra/kestra --version", "1.3.18"},
		{"apache2 -v", "Server version: Apache/2.4.58 (Ubuntu)"},
		// The listing an intruder took on 2026-12-11 looking for the bundled
		// H2, which unzip refused while file called the jar a ZIP archive.
		{`unzip -l /opt/metabase/metabase.jar 2>/dev/null | grep -i "org/h2" | head -20`, "org/h2/Driver.class\n"},
		{"unzip -l /opt/metabase/metabase.jar", "2021-08-17 20:35   version.properties\n"},
		{"unzip -p /opt/metabase/metabase.jar META-INF/maven/com.h2database/h2/pom.properties", "version=1.4.197\n"},
		{"cd /tmp && unzip -o /opt/metabase/metabase.jar 'META-INF/*' && cat /tmp/META-INF/maven/com.h2database/h2/pom.properties", "artifactId=h2\n"},
		{"file /opt/metabase/metabase.jar", "metabase.jar: Java archive data (JAR)\n"},
	} {
		if code, got, stderr := exec(tt.cmd); code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s = %d %.200q %q, want %q", tt.cmd, code, got, stderr, tt.want)
		}
	}
	if _, _, ver := exec("/usr/lib/jvm/java-21-openjdk-amd64/bin/java -version"); !strings.Contains(ver, `openjdk version "21.0.8"`) {
		t.Errorf("kestra java -version = %q", ver)
	}

	// Apache binds only the host address: docker-proxy holds loopback.
	if code, got, _ := exec("curl -s http://127.0.0.1:8000/cgi-bin/mt/mt-wizard.cgi"); code == 0 || strings.Contains(got, "Movable Type") {
		t.Errorf("loopback :8000 reached Movable Type: %d %.100q", code, got)
	}

	// Requests from inside the persona run nothing.
	exec("curl -s 'http://" + e.Config.IPv4 + ":8000/cgi-bin/mt/mt-wizard.cgi?__mode=optional&sendmail_path=x;touch%20/tmp/mt-local'")
	if code, _, _ := exec("ls /tmp/mt-local"); code == 0 {
		t.Error("a local curl to the wizard ran its sendmail_path")
	}
	for _, f := range []string{
		"/srv/portal/.next/BUILD_ID", "/opt/kestra/application.yaml", "/usr/lib/cgi-bin/mt/mt-wizard.cgi",
		"/etc/apache2/sites-enabled/movabletype.conf", "/etc/systemd/system/portal.service",
	} {
		if code, _, _ := exec("test -e " + f); code != 0 {
			t.Errorf("%s is missing", f)
		}
	}
	if _, conf, _ := exec("cat /etc/apache2/sites-enabled/movabletype.conf"); !strings.Contains(conf, "Listen "+e.Config.IPv4+":8000") {
		t.Errorf("movabletype.conf = %q", conf)
	}
	if _, pw, _ := exec("getent passwd portal kestra"); !strings.Contains(pw, "portal:x:994:994") || !strings.Contains(pw, "kestra:x:993:993") {
		t.Errorf("getent passwd = %q", pw)
	}
}

func TestUbuntuDocker(t *testing.T) {
	e, sh, out, errb := newTestShell(t)
	exec := func(cmd string) (int, string, string) {
		t.Helper()
		return run(t, sh, out, errb, cmd)
	}
	for _, tt := range []struct{ cmd, want string }{
		{"ps aux", "/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock"},
		{"ps aux", "/usr/bin/containerd-shim-runc-v2 -namespace moby -id "},
		{"ps aux", "python3 -m vllm.entrypoints.openai.api_server"},
		{"ss -tlnp", `0.0.0.0:2375        0.0.0.0:*         users:(("dockerd",pid=944,`},
		{"netstat -tlnp", "0.0.0.0:2375            0.0.0.0:*               LISTEN      944/dockerd"},
		{"docker ps", "127.0.0.1:8000->8000/tcp   inference-worker"},
		{"docker images", "pytorch/pytorch   2.4.0-cuda12.4-cudnn9-runtime"},
		{"docker version", "API version:      1.47 (minimum version 1.24)"},
		{"docker info", "WARNING: API is accessible on http://0.0.0.0:2375 without encryption."},
		{"docker info", "Runtimes: io.containerd.runc.v2 nvidia runc"},
		{"docker --version", "Docker version 27.3.1, build ce12230"},
		{"curl -s http://localhost:2375/version", `"ApiVersion":"1.47"`},
		{"cat /etc/systemd/system/docker.service.d/override.conf", "-H tcp://0.0.0.0:2375"},
		{"ls -l /run/docker.sock", "srw-rw---- 1 root docker"},
		{"systemctl status containerd", "active (running)"},
		{"docker run --rm -v /:/mnt alpine chroot /mnt sh -c 'id -u'", "0\n"},
	} {
		if code, got, stderr := exec(tt.cmd); code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s = %d %.600q %q, want %q", tt.cmd, code, got, stderr, tt.want)
		}
	}
	// Only root and the docker group reach the socket.
	fsys := *sh.FS
	fsys.User, fsys.Group = "nobody", "nogroup"
	nobody := shell.New(&fsys, 1300, "/tmp", e.InitialEnv("nobody"))
	nobody.Cmds, nobody.Stdout, nobody.Stderr = sh.Cmds, out, errb
	if code, _, stderr := run(t, nobody, out, errb, "docker ps"); code == 0 || !strings.Contains(stderr, "permission denied while trying to connect to the Docker daemon socket") {
		t.Errorf("docker ps as nobody = %d %q", code, stderr)
	}
}
