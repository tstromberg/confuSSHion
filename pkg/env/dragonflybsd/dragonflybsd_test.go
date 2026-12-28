package dragonflybsd

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"golang.org/x/term"
)

func TestDragonFlyBSDCommandsAndHAMMER2(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	info := e.Info()
	if info.Name != "dragonflybsd" || info.Arch != "x86_64" || !info.SupportsTelnet() {
		t.Fatalf("unexpected Info: %+v", info)
	}

	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &out
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected fallback for %q", p.Path)
		return 127
	}

	checks := []struct {
		cmd     string
		wantOut string
		wantRC  int
	}{
		{"uname -a", "DragonFly dfly-01.corp.local 6.4-RELEASE", 0},
		{"uname -m", "x86_64", 0},
		{"sysctl -n kern.ostype", "DragonFly", 0},
		{"sysctl -n hw.ncpu", "8", 0},
		{"hammer2 pfs-list", "ROOT", 0},
		{"disklabel64 nvme0s1", "HAMMER2", 0},
		{"kldstat", "hammer2.ko", 0},
		{"swapinfo", "/dev/nvme0s1b", 0},
		{"sockstat -4l", ":22", 0},
		{"pkg info", "postgresql15-server", 0},
		{"df -h", "/dev/serno/S4P2NF0M318417.s1d@BUILD", 0},
		{"df -h", "8.0G", 0},
		{"hostname", "dfly-01.corp.local", 0},
		{"ls -l /etc/rc.conf", "-rw-r--r-- 1 root     wheel", 0},
		{"stat -f %Su:%Sg /etc/fstab", "root:wheel", 0},
		{"ps ax", "/sbin/devd", 0},
		{"ps aux", "USER", 0},
		{"pgrep sshd", "712", 0},
		{"w", "USER", 0},
		{"sysctl kern.hostname", "kern.hostname: dfly-01.corp.local", 0},
		{"sysctl -n vfs.hammer2.dedup_enable", "1", 0},
		{"sysctl kern.ipc.somaxconn=1024", "128 -> 1024", 0},
		{"sysctl -n kern.ipc.somaxconn", "1024", 0},
		{"pfctl -sr", "pass in on igb0", 0},
		{"pfctl -si", "Status: Enabled for 51 days", 0},
		{"hammer2 snapshot / ROOT.attacker && hammer2 pfs-list", "ROOT.attacker", 0},
		{"hammer2 bogus", "", 1},
		{"service sshd status", "sshd is running as pid 712.", 0},
		{"service nosuch status", "", 1},
		{"jls", "JID", 0},
		{"dmesg", "Mounting root from hammer2:serno/", 0},
		{"cat /var/run/dmesg.boot", "DragonFly/MP", 0},
		{"cat /var/cron/tabs/root", "h2snap.sh", 0},
		{"pkg -v", "1.19.2", 0},
		{"pkg audit", "CVE-2023-38545", 1},
		{"mount", "hammer2", 0},
		{"cat /etc/rc.conf", "ifconfig_igb0", 0},
		{"curl -s http://localhost/api/session/properties", "v0.58.23", 0},
		{"ps auxww", "/usr/local/bin/redis-server --protected-mode no --dir /var/db/redis --daemonize yes", 0},
		{"sockstat -4l", "root     redis-serv 931", 0},
		{"netstat -an", "*.6379 ", 0},
	}
	for _, tc := range checks {
		out.Reset()
		errBuf.Reset()
		rc := sh.RunCommand(t.Context(), tc.cmd)
		if rc != tc.wantRC {
			t.Errorf("%q: rc=%d want %d (out=%q err=%q)", tc.cmd, rc, tc.wantRC, out.String(), errBuf.String())
		}
		if tc.wantOut != "" && !strings.Contains(out.String(), tc.wantOut) {
			t.Errorf("%q: out=%q, want substring %q", tc.cmd, out.String(), tc.wantOut)
		}
	}
}

type noopRW struct{ bytes.Buffer }

func (*noopRW) Read([]byte) (int, error) { return 0, nil }

func TestDragonFlyTopAndSessionSSHD(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	fsys.SetMeta(env.MetaService, "ssh")
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 15213, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout, sh.Stderr = &out, &errBuf

	if rc := sh.RunCommand(t.Context(), "top"); rc != 0 {
		t.Fatalf("top exit=%d stderr=%q", rc, errBuf.String())
	}
	topOut := out.String()
	for _, want := range []string{
		"load averages:",
		"opsportal",
		"15212 root",
		"wait",
		"ttyin",
		"nanslp",
		"umtx",
		"kqread",
		"accept",
	} {
		if !strings.Contains(topOut, want) {
			t.Errorf("top output missing %q:\n%s", want, topOut)
		}
	}
	if strings.Contains(topOut, "load avg:") {
		t.Errorf("top output still contains 'load avg:':\n%s", topOut)
	}
	if strings.Contains(topOut, "opsporta ") {
		t.Errorf("top output truncated opsportal:\n%s", topOut)
	}
	// Verify CTIME is non-zero for busy daemons (e.g. java metabase / kestra).
	for line := range strings.Lines(topOut) {
		if strings.HasSuffix(strings.TrimSpace(line), "java") && strings.Contains(line, " 0:00 ") {
			t.Errorf("java row has zero CTIME: %q", line)
		}
	}

	// Non-root user sees both [priv] monitor and unprivileged session sshd.
	out.Reset()
	fsys.User, fsys.Group = "ops", "ops"
	shOps := shell.New(fsys, 15213, "/home/ops", e.InitialEnv("ops"))
	shOps.Cmds = e.Commands()
	shOps.Stdout, shOps.Stderr = &out, &errBuf
	if rc := shOps.RunCommand(t.Context(), "ps auxww"); rc != 0 {
		t.Fatalf("ps auxww exit=%d", rc)
	}
	for _, want := range []string{"sshd: ops [priv]", "sshd: ops@notty"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("ps auxww as ops missing %q:\n%s", want, out.String())
		}
	}
}

func TestDragonFlyLsColumnsOnTTY(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	if err := fsys.Mkdir("/root/Documents", 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 15213, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout, sh.Stderr = &out, &errBuf

	// Non-TTY: one entry per line.
	sh.RunCommand(t.Context(), "ls")
	if got := out.String(); got != "Documents\nbin\n" {
		t.Errorf("non-TTY ls = %q, want %q", got, "Documents\nbin\n")
	}

	// Interactive PTY: multi-column on one line; ls -1 forces single column.
	sh.TTY = term.NewTerminal(&noopRW{}, "")
	sh.Cols = 101
	out.Reset()
	sh.Run(t.Context(), "ls")
	if got := out.String(); got != "Documents  bin\n" {
		t.Errorf("TTY ls = %q, want %q", got, "Documents  bin\n")
	}
	out.Reset()
	sh.Run(t.Context(), "ls -1")
	if got := out.String(); got != "Documents\nbin\n" {
		t.Errorf("TTY ls -1 = %q, want %q", got, "Documents\nbin\n")
	}
}

func TestDragonFlyPkillAndKillSessionSSHD(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	run := func(user, svc, cmd string, interactive bool) (rc int, exited bool) {
		fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: user, Group: user}
		fsys.SetMeta(env.MetaService, svc)
		var out, errBuf bytes.Buffer
		sh := shell.New(fsys, 15213, "/root", e.InitialEnv(user))
		sh.Cmds = e.Commands()
		sh.Stdout, sh.Stderr = &out, &errBuf
		if interactive {
			sh.TTY = term.NewTerminal(&noopRW{}, "")
			sh.Run(t.Context(), cmd)
			return sh.Status, sh.Exited
		}
		rc = sh.RunCommand(t.Context(), cmd)
		return rc, sh.Exited
	}

	cases := []struct {
		name        string
		user, svc   string
		cmd         string
		interactive bool
		wantRC      int
		wantExited  bool
	}{
		{"root pkill sshd kills SSH session", "root", "ssh", "pkill sshd", true, 0, true},
		{"root killall sshd kills SSH session", "root", "ssh", "killall sshd", true, 0, true},
		{"non-root pkill sshd kills own session child", "ops", "ssh", "pkill sshd", true, 0, true},
		{"pkill -0 sshd probes without killing", "root", "ssh", "pkill -0 sshd", true, 0, false},
		{"pkill -u nobody sshd spares root session", "root", "ssh", "pkill -u nobody sshd", true, 1, false},
		{"telnet pkill sshd spares telnet session", "root", "telnet", "pkill sshd", true, 0, false},
		{"interactive pkill csh ignores SIGTERM", "root", "ssh", "pkill csh", true, 0, false},
		{"interactive pkill -9 csh kills shell", "root", "ssh", "pkill -9 csh", true, 0, true},
		{"kill session sshd pid drops SSH session", "root", "ssh", "kill 15212", true, 0, true},
		{"kill -0 session sshd pid probes cleanly", "root", "ssh", "kill -0 15212", true, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc, exited := run(tc.user, tc.svc, tc.cmd, tc.interactive)
			if rc != tc.wantRC || exited != tc.wantExited {
				t.Errorf("%q => rc=%d exited=%v, want rc=%d exited=%v", tc.cmd, rc, exited, tc.wantRC, tc.wantExited)
			}
		})
	}
}

func TestDragonFlyConsistencyAuditFixes(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout, sh.Stderr = &out, &errBuf
	run := func(cmd string) (string, string, int) {
		out.Reset()
		errBuf.Reset()
		rc := sh.RunCommand(t.Context(), cmd)
		return out.String(), errBuf.String(), rc
	}

	// 1. Seeded paths referenced by fstab, passwd, sshd_config, crontab, ps, and service -e.
	for _, p := range []string{
		"/proc", "/var/empty", "/dev/ttyv1", "/sbin/nologin",
		"/usr/libexec/sftp-server", "/usr/libexec/atrun",
		"/etc/rc.d/sshd", "/etc/rc.d/pf", "/etc/rc.d/cron",
	} {
		if _, err := fsys.Stat(p); err != nil {
			t.Errorf("expected %s to exist: %v", p, err)
		}
	}

	// 2. ifconfig filters interfaces and rejects unknown ones.
	if got, _, rc := run("ifconfig igb0"); rc != 0 || !strings.Contains(got, "igb0:") || strings.Contains(got, "lo0:") {
		t.Errorf("ifconfig igb0 = %q (rc=%d)", got, rc)
	}
	if _, errStr, rc := run("ifconfig eth0"); rc == 0 || !strings.Contains(errStr, "does not exist") {
		t.Errorf("ifconfig eth0 => rc=%d err=%q", rc, errStr)
	}

	// 3. sockstat -4l hides connected sockets; sockstat -4c hides listening sockets.
	if got, _, rc := run("sockstat -4l"); rc != 0 || strings.Contains(got, ":53122") || !strings.Contains(got, "*:22") {
		t.Errorf("sockstat -4l = %q (rc=%d)", got, rc)
	}
	if got, _, rc := run("sockstat -4c"); rc != 0 || !strings.Contains(got, ":53122") || strings.Contains(got, "*:22") {
		t.Errorf("sockstat -4c = %q (rc=%d)", got, rc)
	}

	// 4. netstat -i, service -l, service pf status, pkg info <pkg>, umount unknown.
	if got, _, rc := run("netstat -i"); rc != 0 || !strings.Contains(got, "igb0") || !strings.Contains(got, "Ipkts") {
		t.Errorf("netstat -i = %q (rc=%d)", got, rc)
	}
	if got, _, rc := run("service -l"); rc != 0 || !strings.Contains(got, "sshd") || !strings.Contains(got, "pf") {
		t.Errorf("service -l = %q (rc=%d)", got, rc)
	}
	if got, _, rc := run("service pf status"); rc != 0 || !strings.Contains(got, "Status: Enabled") {
		t.Errorf("service pf status = %q (rc=%d)", got, rc)
	}
	if got, _, rc := run("pkg info bash"); rc != 0 || !strings.Contains(got, "bash-5.2.21") || strings.Contains(got, "wget") {
		t.Errorf("pkg info bash = %q (rc=%d)", got, rc)
	}
	if _, errStr, rc := run("pkg info nosuchpkg"); rc == 0 || !strings.Contains(errStr, "No package(s) matching") {
		t.Errorf("pkg info nosuchpkg => rc=%d err=%q", rc, errStr)
	}
	if _, errStr, rc := run("umount /no/such/mount"); rc == 0 || !strings.Contains(errStr, "unknown file system") {
		t.Errorf("umount /no/such/mount => rc=%d err=%q", rc, errStr)
	}

	// 5. id resolves supplementary groups from /etc/group and newly created users.
	if got, _, rc := run("id ops"); rc != 0 || !strings.Contains(got, "0(wheel)") || !strings.Contains(got, "5(operator)") {
		t.Errorf("id ops = %q (rc=%d)", got, rc)
	}

	// 6. ps shows -csh (csh) for dillon (whose /etc/passwd shell is /bin/csh).
	dillonFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "dillon", Group: "dillon"}
	dillonSh := shell.New(dillonFS, 1205, "/home/dillon", e.InitialEnv("dillon"))
	dillonSh.Cmds = e.Commands()
	dillonSh.Stdout, dillonSh.Stderr = &out, &errBuf
	out.Reset()
	errBuf.Reset()
	if rc := dillonSh.RunCommand(t.Context(), "ps x"); rc != 0 || !strings.Contains(out.String(), " csh\n") {
		t.Errorf("dillon ps x = %q (rc=%d), want csh", out.String(), rc)
	}
}
