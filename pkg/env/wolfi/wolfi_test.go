package wolfi

import (
	"bytes"
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// newShell returns a shell logged in as user, failing the test on any LLM
// fallback.
func newShell(t *testing.T, user string) (sh *shell.Shell, out, errOut *bytes.Buffer) {
	t.Helper()
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	u, _ := e.LookupPersonaUser(user)
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: user, Group: u.Group}
	out, errOut = &bytes.Buffer{}, &bytes.Buffer{}
	sh = shell.New(fsys, 500, u.Home, e.InitialEnv(user))
	sh.Cmds = e.Commands()
	sh.Stdout, sh.Stderr = out, errOut
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q %v", p.Path, p.Args)
		return 0
	}
	return sh, out, errOut
}

func TestCommands(t *testing.T) {
	sh, out, errOut := newShell(t, "root")
	for _, tc := range []struct{ cmd, want string }{
		{"uname -a", "Linux build-runner-6c9f7d8b4-tq5zm 6.12.40-63.114.amzn2023.x86_64 #1 SMP PREEMPT_DYNAMIC"},
		{"uname -o", "GNU/Linux\n"},
		{"cat /etc/os-release", "ID=wolfi\nNAME=\"Wolfi\"\nPRETTY_NAME=\"Wolfi\"\nVERSION_ID=\"20230201\"\n"},
		{"id", "uid=0(root) gid=0(root) groups=0(root),1(bin),2(daemon),3(sys),4(adm),6(disk),10(wheel)"},
		{"ps", "PID   USER     TIME  COMMAND\n    1 root      0:00 sshd: /usr/bin/sshd -D -e [listener] 0 of 10-100 startups\n"},
		{"ps; true", "  500 root      0:00 ash -c ps; true\n"},
		{"top -bn1", "  PID  PPID USER     STAT   VSZ %VSZ CPU %CPU COMMAND\n"},
		{"uptime", " up 9 days,  7:00,  0 users,  load average: "},
		{"busybox", "BusyBox v1.38.0 (2026-11-23 14:24:12 UTC) multi-call binary.\n"},
		{"busybox --list | wc -l", "219\n"},
		{"curl -V", "curl 8.23.0 (x86_64-pc-linux-gnu) libcurl/8.23.0 OpenSSL/4.0.4"},
		{"curl --version", "Release-Date: 2026-10-14\n"},
		{"which curl apk sshd", "/usr/bin/curl\n/usr/bin/apk\n/usr/bin/sshd\n"},
		{"readlink /usr/bin/ls /bin /usr/sbin /lib", "/usr/bin/busybox\nusr/bin\nbin\nusr/lib\n"},
		{"apk --version", "apk-tools 2.14.13, compiled for x86_64.\n"},
		{"apk info | wc -l", "48\n"},
		{"apk info -v | grep '^glibc-2.44-'", "glibc-2.44-2.44-r32\n"},
		{"apk info curl", "curl-8.23.0-r5 installed size:\n420 KiB\n"},
		{"cat /etc/apk/repositories", "https://packages.wolfi.dev/os\n"},
		{"df", "overlay               83873772  21543120  62330652  26% /\n"},
		{"hostname", "build-runner-6c9f7d8b4-tq5zm\n"},
		{"hostname -i", "10.0.3.27 \n"},
		{"netstat -tln", "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      \n"},
		{"nproc", "4\n"},
		{"cat /etc/hosts", "# Kubernetes-managed hosts file.\n"},
		{"cat /run/secrets/kubernetes.io/serviceaccount/namespace", "ci"},
		{"echo $SHELL $LANG", "/bin/ash C.UTF-8\n"},
	} {
		out.Reset()
		errOut.Reset()
		if code := sh.RunCommand(t.Context(), tc.cmd); code != 0 || errOut.Len() != 0 || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, out.String(), errOut.String(), tc.want)
		}
	}
}

// TestMissingPrograms checks that what wolfi-base leaves out is not found:
// no bash, no ldd, and busybox built without wget, nc, ip, ifconfig, mount.
func TestMissingPrograms(t *testing.T) {
	sh, _, errOut := newShell(t, "root")
	for _, name := range []string{"wget", "nc", "ip", "ifconfig", "mount", "bash", "ldd", "git", "python3", "telnet"} {
		errOut.Reset()
		if code := sh.RunCommand(t.Context(), name); code != 127 || errOut.String() != "ash: "+name+": not found\n" {
			t.Errorf("%s => code=%d err=%q, want 127 and not found", name, code, errOut.String())
		}
	}
	errOut.Reset()
	if code := sh.RunCommand(t.Context(), "busybox wget http://x"); code != 127 || errOut.String() != "wget: applet not found\n" {
		t.Errorf("busybox wget => code=%d err=%q", code, errOut.String())
	}
}

// TestUnimplementedAppletsDelegate checks that an applet the build has but
// no handler implements reaches the fallback rather than "applet not found".
func TestUnimplementedAppletsDelegate(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 500, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	var delegated []string
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		delegated = append(delegated, p.Args[0])
		return 0
	}
	sh.Stdout, sh.Stderr = &bytes.Buffer{}, &bytes.Buffer{}
	for _, cmd := range []string{"lsof", "busybox lsof"} {
		delegated = nil
		if code := sh.RunCommand(t.Context(), cmd); code != 0 || len(delegated) != 1 || delegated[0] != "lsof" {
			t.Errorf("%q => code=%d delegated=%v", cmd, code, delegated)
		}
	}
}

func TestApk(t *testing.T) {
	sh, out, errOut := newShell(t, "root")
	for _, tc := range []struct {
		cmd      string
		code     int
		out, err string
	}{
		{
			"apk add curl", 0, "OK: 45 MiB in 48 packages\n",
			"WARNING: opening from cache https://packages.wolfi.dev/os: No such file or directory\n",
		},
		{
			"apk add git", 1, "",
			"WARNING: opening from cache https://packages.wolfi.dev/os: No such file or directory\n" +
				"ERROR: unable to select packages:\n  git (no such package):\n    required by: world[git]\n",
		},
		{
			"apk update", 2, "fetch https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz\n2 unavailable, 0 stale; 48 distinct packages available\n",
			"WARNING: updating and opening https://packages.wolfi.dev/os: temporary error (try again later)\n",
		},
		{
			"apk add --no-cache git", 1, "fetch https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz\n",
			"WARNING: fetching https://packages.wolfi.dev/os: temporary error (try again later)\n" +
				"ERROR: unable to select packages:\n  git (no such package):\n    required by: world[git]\n",
		},
	} {
		out.Reset()
		errOut.Reset()
		if code := sh.RunCommand(t.Context(), tc.cmd); code != tc.code || out.String() != tc.out || errOut.String() != tc.err {
			t.Errorf("%q => code=%d out=%q err=%q, want %d %q %q", tc.cmd, code, out.String(), errOut.String(), tc.code, tc.out, tc.err)
		}
	}

	sh, _, errOut = newShell(t, "nonroot")
	if code := sh.RunCommand(t.Context(), "apk add curl"); code != 99 ||
		errOut.String() != "ERROR: Unable to lock database: Permission denied\nERROR: Failed to open apk database: Permission denied\n" {
		t.Errorf("nonroot apk add => code=%d err=%q", code, errOut.String())
	}
}

func TestContainerLimits(t *testing.T) {
	sh, out, errOut := newShell(t, "root")
	for _, tc := range []struct {
		cmd, err string
		code     int
	}{
		{"dmesg", "dmesg: klogctl: Operation not permitted\n", 1},
		{"sshd", "sshd re-exec requires execution with an absolute path\n", 1},
		{"/usr/bin/sshd", "Bind to port 22 on 0.0.0.0 failed: Address in use.\nBind to port 22 on :: failed: Address in use.\nCannot bind any address.\n", 255},
	} {
		out.Reset()
		errOut.Reset()
		if code := sh.RunCommand(t.Context(), tc.cmd); code != tc.code || errOut.String() != tc.err {
			t.Errorf("%q => code=%d err=%q, want %d %q", tc.cmd, code, errOut.String(), tc.code, tc.err)
		}
	}
	out.Reset()
	sh.RunCommand(t.Context(), "who")
	if out.Len() != 0 {
		t.Errorf("who printed %q; the image has no utmp", out.String())
	}
}

func TestPromptAndUsers(t *testing.T) {
	e, err := New(nil, Config{Hostname: "runner.ci.svc"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ user, dir, want string }{
		{"root", "/root", "runner:~# "},
		{"root", "/etc", "runner:/etc# "},
		{"nonroot", "/home/nonroot/src", "runner:~/src$ "},
	} {
		if got := e.Prompt(tc.user, tc.dir); got != tc.want {
			t.Errorf("Prompt(%q, %q) = %q, want %q", tc.user, tc.dir, got, tc.want)
		}
	}
	if u, ok := e.LookupPersonaUser("root"); !ok || u.Shell != "/bin/ash" || u.Home != "/root" {
		t.Errorf("root = %+v, %v", u, ok)
	}
	if u, ok := e.LookupPersonaUser("nonroot"); !ok || u.UID != 65532 || u.Group != "nonroot" {
		t.Errorf("nonroot = %+v, %v", u, ok)
	}
	if got := e.Info().SSHBanner; got != "SSH-2.0-OpenSSH_10.6p2" {
		t.Errorf("SSHBanner = %q", got)
	}
}

func TestContainerProcAndRootfsAccuracy(t *testing.T) {
	sh, out, errOut := newShell(t, "root")

	run := func(cmd string) string {
		t.Helper()
		out.Reset()
		errOut.Reset()
		if code := sh.RunCommand(t.Context(), cmd); code != 0 || errOut.Len() != 0 {
			t.Fatalf("%q => code=%d out=%q err=%q", cmd, code, out.String(), errOut.String())
		}
		return strings.TrimSpace(out.String())
	}

	// The container's processes appear alongside the shell and its first child, ls.
	lsPID := sh.PID + 1
	wantPIDs := []int{1, containerdPID, dockerdPID, dockerShimPID, dockerAppPID, sshdMonitorPID, sshdSessionPID, 58, sh.PID, lsPID}
	var gotPIDs []int
	for _, entry := range strings.Fields(run(`ls /proc 2>/dev/null | grep -E '^[0-9]+$'`)) {
		if pid, err := strconv.Atoi(entry); err == nil {
			gotPIDs = append(gotPIDs, pid)
		}
	}
	slices.Sort(wantPIDs)
	slices.Sort(gotPIDs)
	if !slices.Equal(gotPIDs, wantPIDs) {
		t.Errorf("container /proc PIDs = %v, want %v", gotPIDs, wantPIDs)
	}
	if _, err := sh.FS.Stat("/proc/" + strconv.Itoa(lsPID)); err == nil {
		t.Errorf("/proc/%d still exists after ls exited", lsPID)
	}
	if _, err := sh.FS.Stat("/proc/2"); err == nil {
		t.Errorf("container /proc should not expose host kthreadd (/proc/2)")
	}
	if got := run(`cat /proc/41/comm`); got != "sshd-session" {
		t.Errorf("/proc/41/comm = %q, want sshd-session", got)
	}

	// Without MetaPeer, /proc/net/tcp has header + sshd LISTEN + dockerd LISTEN (3 lines).
	if got := run(`wc -l /proc/net/tcp | awk '{print $1}'`); got != "3" {
		t.Errorf("static /proc/net/tcp lines = %q, want 3", got)
	}

	// With an IPv4 SSH peer, /proc/net/tcp dynamically includes the ESTABLISHED socket (4 lines)
	// and agrees with netstat -tan.
	sh.FS.SetMeta(env.MetaPeer, "77.239.124.80:51234")
	sh.FS.SetMeta(env.MetaService, "ssh")
	if got := run(`wc -l /proc/net/tcp | awk '{print $1}'`); got != "4" {
		t.Errorf("live IPv4 /proc/net/tcp lines = %q, want 4", got)
	}
	tcpBody := run(`cat /proc/net/tcp`)
	// 10.0.3.27 = 1B03000A, 77.239.124.80 = 507CEF4D, port 22 = 0016, port 51234 = C822, ESTABLISHED = 01
	if !strings.Contains(tcpBody, "1B03000A:0016 507CEF4D:C822 01") {
		t.Errorf("/proc/net/tcp missing live SSH socket:\n%s", tcpBody)
	}
	netstatOut := run(`netstat -tan`)
	if !strings.Contains(netstatOut, "10.0.3.27:22") || !strings.Contains(netstatOut, "77.239.124.80:51234") {
		t.Errorf("netstat -tan missing live SSH socket:\n%s", netstatOut)
	}

	// With an IPv6 SSH peer, /proc/net/tcp6 dynamically includes the ESTABLISHED socket.
	sh.FS.SetMeta(env.MetaPeer, "[2001:db8::1]:54321")
	if got := run(`wc -l /proc/net/tcp6 | awk '{print $1}'`); got != "4" {
		t.Errorf("live IPv6 /proc/net/tcp6 lines = %q, want 4", got)
	}

	// Realistic Wolfi container rootfs file count (wolfi-base + openssh-server + curl).
	nStr := run(`find / -maxdepth 4 -xdev -type f 2>/dev/null | wc -l`)
	n, err := strconv.Atoi(nStr)
	if err != nil || n < 150 {
		t.Errorf("find / -maxdepth 4 -xdev -type f = %q (err=%v), want >= 150", nStr, err)
	}
	for _, p := range []string{
		"/etc/apko.json",
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/protocols",
		"/etc/services",
		"/usr/lib/libcrypto.so.4",
		"/usr/lib/security/pam_unix.so",
		"/var/lib/db/sbom/wolfi-base-1-r8.spdx.json",
	} {
		if _, statErr := sh.FS.Stat(p); statErr != nil {
			t.Errorf("missing expected Wolfi file %s: %v", p, statErr)
		}
	}
}

func TestContainerPID1Environ(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	host := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	const file = "/proc/1/environ"
	outerEnv, err := host.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		hostPID bool
		want    string
	}{
		{"private", false, "PATH=" + containerPath + "\x00HOSTNAME=child\x00HOME=/root\x00"},
		{"host", true, string(outerEnv)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := e.ContainerView(host, &env.ContainerConfig{
				Image: "alpine:latest", Hostname: "child", Argv: []string{"/bin/sh"}, HostPID: tc.hostPID,
			})
			if view == nil {
				t.Fatal("missing container view")
			}
			got, err := view.FS.ReadFile(file)
			if err != nil || string(got) != tc.want {
				t.Errorf("read %s = %q, %v, want %q", file, got, err, tc.want)
			}
		})
	}
}

func TestWolfiDocker(t *testing.T) {
	sh, out, errOut := newShell(t, "root")
	for _, tc := range []struct{ cmd, want string }{
		{"docker ps", "buildkitd"},
		{"docker info", "Operating System: Wolfi"},
		{"curl -s http://127.0.0.1:2375/version", `"Version":"28.5.1"`},
		{"netstat -tln", "0.0.0.0:2375"},
		{"ps", "/usr/bin/dockerd"},
		{"ps", "containerd-shim"},
		{"cat /etc/docker/daemon.json", "tcp://0.0.0.0:2375"},
	} {
		out.Reset()
		errOut.Reset()
		if code := sh.RunCommand(t.Context(), tc.cmd); code != 0 || errOut.Len() != 0 || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, out.String(), errOut.String(), tc.want)
		}
	}
}
