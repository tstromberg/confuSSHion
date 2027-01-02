package container

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/linuxcmd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// testMachine is a host much like the one testdata was recorded on.
func testMachine(t *testing.T) (*vfs.FS, *Machine) {
	t.Helper()
	now := time.Now().UTC()
	root := map[string]*vfs.Node{
		"/": dir(now, 0o755), "/proc": dir(now, 0o555), "/proc/1": dir(now, 0o555), "/etc": dir(now, 0o755), "/bin": dir(now, 0o755),
		"/bin/sh": program("/bin/sh", 100_000, now, "arm64"), "/bin/where": program("/bin/where", 30_000, now, "arm64"),
		"/etc/hostname":    file(now, "node\n", 0o644),
		"/etc/resolv.conf": file(now, "nameserver 10.43.0.10\n", 0o644),
		"/proc/meminfo": file(now, "MemTotal: 6030612 kB\nMemFree: 1830612 kB\nMemAvailable: 4630612 kB\nBuffers: 110612 kB\n"+
			"Cached: 2330612 kB\nShmem: 4612 kB\nSReclaimable: 130612 kB\n", 0o444),
		"/proc/1/status": file(now, "Name:\tsystemd\nState:\tS (sleeping)\nPid:\t1\nPPid:\t0\nUid:\t0\t0\t0\t0\n", 0o444),
	}
	base, err := vfs.NewBase(root)
	if err != nil {
		t.Fatal(err)
	}
	return &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}, &Machine{
		Boot: now.Add(-50 * time.Minute), Kernel: "6.17.0-14-generic", KernelVersion: "#14-Ubuntu SMP PREEMPT_DYNAMIC", Arch: "arm64", CPUs: 4,
		Disk: linuxcmd.MountInfo{
			Device: "/dev/vda1", FSType: "ext4", Options: "rw,relatime,discard,errors=remount-ro,commit=30", SizeKB: 29378688, UsedKB: 4397888,
			AvailKB: 24964416,
		},
	}
}

// run executes cmd in a container as its runtime does, returning what it
// prints and its exit status.
func run(t *testing.T, host *vfs.FS, cfg *env.ContainerConfig, m *Machine, cmd string) (output string, status int) {
	t.Helper()
	v := View(host, cfg, m)
	if v == nil {
		t.Fatalf("no view of %s", cfg.Image)
	}
	sh := shell.NewWithShell(v.FS, v.PID, "/", v.Env, v.Shell)
	var out bytes.Buffer
	sh.Cmds, sh.Stdin, sh.Stdout, sh.Stderr, sh.BusyBox = v.Commands, strings.NewReader(""), &out, &out, v.BusyBox
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		p.Errorf("unhandled %q", p.Args)
		return 1
	}
	status = sh.RunCommand(t.Context(), cmd)
	return out.String(), status
}

var (
	digits = regexp.MustCompile(`[0-9]+`)
	blanks = regexp.MustCompile(`[ \t]+`)
	// progress is dpkg's, over and over on one line.
	progress = regexp.MustCompile(`\(Reading database \.\.\. \r.*100%\r`)
)

// TestRecorded compares commands with those run in pods of k3s 1.34.9,
// save for figures and alignment.
func TestRecorded(t *testing.T) {
	var raw []byte
	for _, name := range []string{"testdata/commands.txt", "testdata/trixie.txt"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, data...)
	}
	byImage := map[string][][2]string{}
	for _, part := range strings.Split("\n"+string(raw), "\n### ")[1:] {
		head, want, _ := strings.Cut(part, "\n")
		image, cmd, _ := strings.Cut(head, "|")
		byImage[image] = append(byImage[image], [2]string{cmd, want})
	}
	for image, cmds := range byImage {
		t.Run(image, func(t *testing.T) {
			t.Parallel()
			host, m := testMachine(t)
			cfg := &env.ContainerConfig{
				Image: image, Hostname: "p25", IP: "10.42.0.23", Pod: true, Exec: true, Layer: vfs.NewOverlay(nil), Argv: []string{"sleep", "3000"},
				Files: map[string]string{secrets + "/token": "t", secrets + "/ca.crt": "c", secrets + "/namespace": "default"},
			}
			for _, c := range cmds {
				cmd, want := c[0], c[1]
				line := "exec " + cmd
				for _, sh := range []string{"sh -c ", "bash -c "} {
					if script, ok := strings.CutPrefix(cmd, sh); ok {
						line = script
					}
				}
				got, status := run(t, host, cfg, m, line)
				if want == "" {
					continue // it is only there for what follows
				}
				if status != 0 {
					got += fmt.Sprintf("command terminated with exit code %d\n", status)
				}
				got += fmt.Sprintf("[%d]", status)
				mask := func(s string) string {
					return strings.TrimSpace(blanks.ReplaceAllString(digits.ReplaceAllString(progress.ReplaceAllString(s, ""), "N"), " "))
				}
				if got, want := mask(got), mask(want); got != want {
					t.Errorf("%s: got:\n%s\nwant:\n%s", cmd, got, want)
				}
			}
		})
	}
}

// TestPackages checks that what a package manager adds runs, for as long as
// the container's layer is kept, and goes when it is removed.
func TestPackages(t *testing.T) {
	host, m := testMachine(t)
	for _, tc := range []struct{ image, add, remove, missing string }{
		{"alpine:3.20", "apk add --no-cache curl", "apk del curl", "sh: curl: not found\n"},
		{"alpine", "apk add curl", "apk del curl", "sh: line 0: curl: not found\n"},
		{"debian:12", "apt-get update; apt-get install -y curl", "apt-get remove -y curl", "sh: 1: curl: not found\n"},
		{"ubuntu:24.04", "apt update && apt install -y curl", "apt-get purge -y curl", "sh: 1: curl: not found\n"},
	} {
		t.Run(tc.image, func(t *testing.T) {
			t.Parallel()
			cfg := &env.ContainerConfig{Image: tc.image, Hostname: "c", Layer: vfs.NewOverlay(nil)}
			if got, status := run(t, host, cfg, m, "curl --version"); status != 127 || got != tc.missing {
				t.Errorf("before: %q, %d, want %q", got, status, tc.missing)
			}
			if got, status := run(t, host, cfg, m, tc.add); status != 0 {
				t.Fatalf("%s: %d: %s", tc.add, status, got)
			}
			if got, status := run(t, host, cfg, m, "which curl; curl -s http://192.0.2.1/"); status != 28 && status != 7 ||
				!strings.HasPrefix(got, "/usr/bin/curl\n") {
				t.Errorf("after: %q, %d", got, status)
			}
			if got, status := run(t, host, cfg, m, tc.remove+" >/dev/null; curl"); status != 127 || !strings.HasSuffix(got, tc.missing) {
				t.Errorf("removed: %q, %d", got, status)
			}
		})
	}
}

// TestHost checks the ways a container reaches its host.
func TestHost(t *testing.T) {
	host, m := testMachine(t)
	m.Commands = func() map[string]shell.Command {
		return map[string]shell.Command{"/bin/sh": shell.Bash, "/bin/where": func(_ context.Context, p *shell.Proc) int {
			p.Printf("on the host\n")
			return 0
		}}
	}
	cfg := &env.ContainerConfig{Image: "alpine", Hostname: "c", Mounts: []env.ContainerMount{{Source: "/", Target: "/host"}}}
	if got, _ := run(t, host, cfg, m, "echo owned > /host/etc/mark; chroot /host where"); got != "on the host\n" {
		t.Errorf("chroot: %q", got)
	}
	if data, err := host.ReadFile("/etc/mark"); err != nil || string(data) != "owned\n" {
		t.Errorf("host's file = %q, %v", data, err)
	}
	cfg.Mounts[0].ReadOnly = true
	if got, _ := run(t, host, cfg, m, "echo x > /host/etc/other"); !strings.Contains(got, "Read-only file system") {
		t.Errorf("read-only mount: %q", got)
	}
	cfg = &env.ContainerConfig{Image: "ubuntu", Hostname: "c", HostPID: true}
	const enter = "nsenter -t 1 -m -u -i -n where"
	if got, status := run(t, host, cfg, m, enter); status == 0 {
		t.Errorf("nsenter without privileges: %q", got)
	}
	cfg.Privileged = true
	if got, _ := run(t, host, cfg, m, enter); got != "on the host\n" {
		t.Errorf("nsenter: %q", got)
	}
	if got, _ := run(t, host, cfg, m, "ps -ef"); !strings.Contains(got, "systemd") {
		t.Errorf("ps with the host's processes: %q", got)
	}
}

// api answers like a service only some may ask.
type api struct{}

func (api) Respond(r *http.Request, body []byte, _ webapp.Runner) webapp.Response {
	return webapp.Response{Status: 200, Body: []byte(r.Method + " " + r.Header.Get("Authorization") + " " + string(body) + "\n")}
}

func TestPeers(t *testing.T) {
	host, m := testMachine(t)
	m.Peers = map[string][]webapp.Site{"kubernetes.default.svc": {{App: api{}, Port: 443, TLS: true}}}
	cfg := &env.ContainerConfig{Image: "alpine:3.20", Hostname: "c", Layer: vfs.NewOverlay(nil)}
	run(t, host, cfg, m, "apk add curl")
	for cmd, want := range map[string]string{
		`curl -sk -H "Authorization: Bearer x" https://kubernetes.default.svc/`:         "GET Bearer x \n",
		`curl -sk -X PATCH -d '{"a":1}' https://kubernetes.default.svc/`:                "PATCH  {\"a\":1}\n",
		`wget -qO- --no-check-certificate --post-data=b https://kubernetes.default.svc`: "POST  b\n",
	} {
		if got, status := run(t, host, cfg, m, cmd); got != want || status != 0 {
			t.Errorf("%s: %q, %d, want %q", cmd, got, status, want)
		}
	}
	if got, status := run(t, host, cfg, m, "curl https://kubernetes.default.svc/"); status != 60 {
		t.Errorf("untrusted: %q, %d", got, status)
	}
	if got, status := run(t, host, cfg, m, "curl -s http://kubernetes.default.svc:81/"); status != 7 {
		t.Errorf("closed port: %q, %d", got, status)
	}
}

// typist is a terminal at which lines are typed.
type typist struct {
	lines, prompts []string
}

func (t *typist) SetPrompt(p string) { t.prompts = append(t.prompts, p) }

func (t *typist) ReadLine() (string, error) {
	if len(t.lines) == 0 {
		return "", io.EOF
	}
	line := t.lines[0]
	t.lines = t.lines[1:]
	return line, nil
}

func (*typist) ReadPassword(string) (string, error) { return "", io.EOF }

type hostShell struct{}

func (hostShell) Bash() shell.BashInfo { return shell.BashInfo{Version: "5.2.37(1)-release"} }

func (hostShell) Prompt(user, dir string) string { return user + "@node:" + dir + "# " }

// TestEscape checks that shells started at a terminal, in the container and
// on the host it enters, read what is typed there.
func TestEscape(t *testing.T) {
	host, m := testMachine(t)
	m.Host = hostShell{}
	m.Commands = func() map[string]shell.Command {
		return map[string]shell.Command{"/bin/sh": shell.DashSh, "/bin/where": func(_ context.Context, p *shell.Proc) int {
			p.Printf("on the host\n")
			return 0
		}}
	}
	cfg := &env.ContainerConfig{
		Image: "alpine:3.20", Hostname: "c", Layer: vfs.NewOverlay(nil), Privileged: true, HostPID: true,
		Mounts: []env.ContainerMount{{Source: "/", Target: "/host"}},
	}
	v := View(host, cfg, m)
	sh := shell.NewWithShell(v.FS, v.PID, "/", v.Env, v.Shell)
	tty := &typist{lines: []string{"chroot /host", "where", "exit", "nsenter -t 1 -m sh", "where", "exit", "sh", "where", "exit", "exit"}}
	var out bytes.Buffer
	sh.Cmds, sh.Stdout, sh.Stderr, sh.BusyBox, sh.TTY = v.Commands, &out, &out, v.BusyBox, tty
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		p.Errorf("unhandled %q", p.Args)
		return 1
	}
	sh.RunInteractive(t.Context(), nil, func(*shell.Shell) string { return "/ # " })
	if got := strings.Count(out.String(), "on the host\n"); got != 2 || !strings.Contains(out.String(), "where: not found") {
		t.Errorf("output %q", out.String())
	}
	if len(tty.lines) != 0 {
		t.Errorf("not read: %q", tty.lines)
	}
	if want := "/ # "; len(tty.prompts) != 10 || tty.prompts[0] != want || tty.prompts[1] == want || tty.prompts[7] != want {
		t.Errorf("prompts %q", tty.prompts)
	}
}
