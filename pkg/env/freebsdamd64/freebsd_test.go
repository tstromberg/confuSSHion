package freebsdamd64

import (
	"bytes"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/mount"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func newTestEnv(t *testing.T) *Env {
	t.Helper()
	e, err := New(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel", Size: 512},
	}, Config{Hostname: "beastie-01"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	return e
}

func runShell(t *testing.T, e *Env, user, cmd string) (stdout, stderr string, code int) {
	t.Helper()
	usr, _ := e.LookupPersonaUser(user)
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: usr.Name, Group: usr.Group}
	sh := shell.New(fsys, 1200, usr.Home, e.InitialEnv(usr.Name))
	var outBuf, errBuf bytes.Buffer
	sh.Stdin = strings.NewReader("")
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Cmds = e.Commands()
	exitCode := sh.RunCommand(t.Context(), cmd)
	return outBuf.String(), errBuf.String(), exitCode
}

func TestFreeBSDAmd64PersonaAndCommands(t *testing.T) {
	e := newTestEnv(t)

	tests := []struct {
		name    string
		user    string
		cmd     string
		wantOut string
		wantErr string
		code    int
	}{
		{"uname -a", "root", "uname -a", "FreeBSD beastie-01 15.1-RELEASE", "", 0},
		{"freebsd-version", "root", "freebsd-version", "15.1-RELEASE-p2", "", 0},
		{"sysctl model", "root", "sysctl -n hw.model", "Xeon(R) Silver 4210", "", 0},
		{"sysctl ncpu", "root", "sysctl hw.ncpu", "hw.ncpu: 8", "", 0},
		{"dmesg", "root", "dmesg", "Trying to mount root from zfs:zroot/ROOT/default", "", 0},
		{"ifconfig", "root", "ifconfig", "igb0:", "", 0},
		{"sockstat", "root", "sockstat -4l", "sshd", "", 0},
		{"zpool status", "root", "zpool status", "mirror-0", "", 0},
		{"zfs list", "root", "zfs list", "zroot/ROOT/default", "", 0},
		{"gpart show", "root", "gpart show", "freebsd-zfs", "", 0},
		{"service -e", "root", "service -e", "/etc/rc.d/sshd", "", 0},
		{"pkg info", "root", "pkg info", "ca_root_nss", "", 0},
		{"pfctl root", "root", "pfctl -si", "Status: Enabled", "", 0},
		{"pfctl nonroot", "ops", "pfctl -si", "", "Permission denied", 1},
		{"ps aux", "root", "ps aux", "/usr/sbin/sshd", "", 0},
		{"nvidia-smi query name", "root", "nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1", "NVIDIA L4\n", "", 0},
		{"nvidia-smi -q product name", "root", `nvidia-smi -q | grep "Product Name" | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}'`, "NVIDIA L4      \n", "", 0},
		{"file sh", "root", "file /bin/sh", "AMD64", "", 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, errOut, code := runShell(t, e, tc.user, tc.cmd)
			if code != tc.code {
				t.Errorf("exit = %d, want %d (out=%q err=%q)", code, tc.code, out, errOut)
			}
			if tc.wantOut != "" && !strings.Contains(out, tc.wantOut) {
				t.Errorf("stdout = %q, want substring %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Errorf("stderr = %q, want substring %q", errOut, tc.wantErr)
			}
		})
	}

	if got := e.Prompt("root", "/root"); got != "root@beastie-01:~ # " {
		t.Errorf("Prompt(root) = %q, want 'root@beastie-01:~ # '", got)
	}
	if got := e.Prompt("ops", "/home/ops"); got != "ops@beastie-01:~ $ " {
		t.Errorf("Prompt(ops) = %q, want 'ops@beastie-01:~ $ '", got)
	}

	x86 := make([]byte, 32)
	copy(x86, "\x7fELF\x02\x01\x01")
	x86[18] = 62 // EM_X86_64
	if msg := e.CheckELF(x86, "./bin"); msg != "" {
		t.Errorf("CheckELF(amd64) = %q, want empty", msg)
	}
	arm64 := make([]byte, 32)
	copy(arm64, "\x7fELF\x02\x01\x01")
	arm64[18] = 183
	if msg := e.CheckELF(arm64, "./bin"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("CheckELF(arm64) = %q, want Exec format error", msg)
	}
}

func TestRealFreeBSDAmd64BaseImage(t *testing.T) {
	mountsPath := os.Getenv("CONFUSSHION_FREEBSD_AMD64_BASE")
	if mountsPath == "" {
		t.Skip("set CONFUSSHION_FREEBSD_AMD64_BASE to test against real FreeBSD 15.1 amd64 base.mounts")
	}
	tree, err := mount.Load(mountsPath)
	if err != nil {
		t.Fatalf("mount.Load(%s): %v", mountsPath, err)
	}
	defer tree.Close() //nolint:errcheck // test cleanup

	e, err := New(tree.Nodes, Config{})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	out, _, code := runShell(t, e, "root", "file /bin/sh && freebsd-version && uname -a")
	if code != 0 || !strings.Contains(out, "AMD64") || !strings.Contains(out, "15.1-RELEASE") {
		t.Fatalf("real FreeBSD amd64 check code=%d out=%q", code, out)
	}
}
