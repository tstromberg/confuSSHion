package fedora

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestFedoraCommandsLLMFree(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}

	cases := []struct{ cmd, want string }{
		{"uname -m", "x86_64"},
		{"uname -a", "fc42.x86_64"},
		{"cat /etc/fedora-release", "Fedora release 42"},
		{"getenforce", "Enforcing"},
		{"sestatus", "targeted"},
		{"firewall-cmd --state", "running"},
		{"rpm -qa", "fedora-release-server-42"},
		{"dnf repolist", "Repositories loaded"},
		{"podman ps", "api-worker"},
		{"df -h | head -n 2 | awk 'FNR == 2 {print $2;}'", "450G"},
		{"systemctl status sshd", "active (running)"},
		{"id", "unconfined_t"},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}
}

func TestFedoraAntiVMProbe(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}

	probe := `for f in /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name ` +
		`/sys/class/dmi/id/bios_vendor /sys/class/dmi/id/board_vendor; ` +
		`do printf '%s=' "$f"; cat "$f" 2>/dev/null | head -c 64; echo; done; ` +
		`printf 'hypervisor_flag='; grep -m1 -o hypervisor /proc/cpuinfo 2>/dev/null; echo; ` +
		`printf 'block='; ls /sys/block 2>/dev/null | tr '\n' ',' | head -c 200; echo; ` +
		`printf 'detectvirt='; (systemd-detect-virt 2>/dev/null || echo '-'); echo; ` +
		`printf 'dockerenv='; ([ -f /.dockerenv ] && echo yes || echo no); echo; ` +
		`printf 'container='; cat /run/systemd/container 2>/dev/null; echo; ` +
		`printf 'cgroup='; head -1 /proc/1/cgroup 2>/dev/null | head -c 80; echo; ` +
		`printf 'proc='; grep -c ^processor /proc/cpuinfo 2>/dev/null; echo`

	if code := sh.RunCommand(t.Context(), probe); code != 0 {
		t.Fatalf("probe exit=%d stderr=%q", code, errBuf.String())
	}
	got := outBuf.String()
	t.Logf("Fedora probe output:\n%s", got)
	for _, want := range []string{
		"/sys/class/dmi/id/sys_vendor=Dell Inc.\n\n",
		"/sys/class/dmi/id/product_name=PowerEdge R6515\n\n",
		"/sys/class/dmi/id/bios_vendor=Dell Inc.\n\n",
		"/sys/class/dmi/id/board_vendor=Dell Inc.\n\n",
		"hypervisor_flag=\n",
		"block=dm-0,nvme0n1,zram0,\n",
		"detectvirt=none\n-\n\n",
		"dockerenv=no\n\n",
		"container=\n",
		"cgroup=0::/init.scope\n\n",
		"proc=8\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("probe output missing %q\nfull output:\n%s", want, got)
		}
	}
}
