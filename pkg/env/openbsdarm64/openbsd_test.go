package openbsdarm64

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
	}, Config{Hostname: "puffy-arm64"})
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

func TestOpenBSDArm64PersonaAndCommands(t *testing.T) {
	e := newTestEnv(t)

	tests := []struct {
		name    string
		user    string
		cmd     string
		wantOut string
		wantErr string
		code    int
	}{
		{"uname -a", "root", "uname -a", "OpenBSD puffy-arm64 8.0 GENERIC.MP#0 arm64", "", 0},
		{"arch", "root", "arch", "OpenBSD.arm64\n", "", 0},
		{"machine", "root", "machine", "arm64\n", "", 0},
		{"sysctl model", "root", "sysctl -n hw.model", "Raspberry Pi 4 Model B", "", 0},
		{"sysctl ncpu", "root", "sysctl hw.ncpu", "hw.ncpu=4", "", 0},
		{"dmesg", "root", "dmesg", "ARM Cortex-A72", "", 0},
		{"ifconfig", "root", "ifconfig", "bse0:", "", 0},
		{"route", "root", "route -n show", "10.64.4.1", "", 0},
		{"pfctl root", "root", "pfctl -si", "Status: Enabled", "", 0},
		{"pfctl nonroot", "ops", "pfctl -si", "", "Permission denied", 1},
		{"rcctl", "root", "rcctl ls started", "sshd", "", 0},
		{"pkg_info", "root", "pkg_info", "quirks-", "", 0},
		{"ps aux", "root", "ps aux", "pflogd", "", 0},
		{"df", "root", "df -h", "/dev/sd0a", "", 0},
		{"doas nonroot", "ops", "doas id", "", "Authentication failed", 1},
		{"file ksh", "root", "file /bin/ksh", "AArch64", "", 0},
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

	if got := e.Prompt("root", "/root"); got != "puffy-arm64# " {
		t.Errorf("Prompt(root) = %q, want 'puffy-arm64# '", got)
	}
	if got := e.Prompt("ops", "/home/ops"); got != "puffy-arm64$ " {
		t.Errorf("Prompt(ops) = %q, want 'puffy-arm64$ '", got)
	}

	arm64 := make([]byte, 32)
	copy(arm64, "\x7fELF\x02\x01\x01")
	arm64[18] = 183 // EM_AARCH64
	if msg := e.CheckELF(arm64, "./bin"); msg != "" {
		t.Errorf("CheckELF(arm64) = %q, want empty", msg)
	}
	x86 := make([]byte, 32)
	copy(x86, "\x7fELF\x02\x01\x01")
	x86[18] = 62
	if msg := e.CheckELF(x86, "./bin"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("CheckELF(x86_64) = %q, want Exec format error", msg)
	}
}

func TestRealOpenBSDArm64BaseImage(t *testing.T) {
	mountsPath := os.Getenv("CONFUSSHION_OPENBSD_ARM64_BASE")
	if mountsPath == "" {
		t.Skip("set CONFUSSHION_OPENBSD_ARM64_BASE to test against real OpenBSD 8.0 arm64 base.mounts")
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
	out, _, code := runShell(t, e, "root", "file /bin/ksh && uname -a && sysctl -n hw.model")
	if code != 0 || !strings.Contains(out, "AArch64") || !strings.Contains(out, "OpenBSD") {
		t.Fatalf("real OpenBSD arm64 check code=%d out=%q", code, out)
	}
}
