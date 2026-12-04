package haiku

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
		"/": {Mode: fs.ModeDir | 0o755, Owner: "user", Group: "root", Size: 2048},
	}, Config{Hostname: "shredder"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	return e
}

func runShell(t *testing.T, e *Env, cmd string) (stdout, stderr string, code int) {
	t.Helper()
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "user", Group: "root"}
	sh := shell.New(fsys, 1200, "/boot/home", e.InitialEnv("user"))
	var outBuf, errBuf bytes.Buffer
	sh.Stdin = strings.NewReader("")
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Cmds = e.Commands()
	exitCode := sh.RunCommand(t.Context(), cmd)
	return outBuf.String(), errBuf.String(), exitCode
}

func TestHaikuPersonaAndCommands(t *testing.T) {
	e := newTestEnv(t)

	tests := []struct {
		name string
		cmd  string
		want string
	}{
		{"uname -a", "uname -a", "Haiku shredder 1 hrev57937+129 Sep 11 2024 06:51:47 x86_64 x86_64 Haiku"},
		{"sysinfo", "sysinfo", "Haiku 1 (x86_64)"},
		{"pkgman list", "pkgman list", "haiku_datatranslators"},
		{"ps", "ps", "package_daemon"},
		{"df", "df", "/dev/disk/ahci/0/master/0"},
		{"ifconfig", "ifconfig", "/dev/net/ipro1000/0"},
		{"route", "route", "10.48.2.1"},
		{"listdev", "listdev", "82540EM Gigabit Ethernet"},
		{"listattr", "listattr /boot/home/Desktop/Welcome.txt", "BEOS:TYPE"},
		{"lsindex", "lsindex", "BEOS:TYPE"},
		{"id", "id", "uid=0(user)"},
		{"prompt", "pwd", "/boot/home"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, errOut, code := runShell(t, e, tc.cmd)
			if code != 0 {
				t.Errorf("exit = %d, want 0 (out=%q err=%q)", code, out, errOut)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("stdout = %q, want substring %q", out, tc.want)
			}
		})
	}

	if got := e.Prompt("user", "/boot/home"); got != "~> " {
		t.Errorf("Prompt(/boot/home) = %q, want '~> '", got)
	}

	// Verify ELF validation accepts x86_64 and rejects arm64.
	x86 := make([]byte, 32)
	copy(x86, "\x7fELF\x02\x01\x01")
	x86[18] = 62
	if msg := e.CheckELF(x86, "./app"); msg != "" {
		t.Errorf("CheckELF(x86_64) = %q, want empty", msg)
	}
	arm64 := make([]byte, 32)
	copy(arm64, "\x7fELF\x02\x01\x01")
	arm64[18] = 183
	if msg := e.CheckELF(arm64, "./app"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("CheckELF(arm64) = %q, want Exec format error", msg)
	}
}

func TestRealHaikuBaseImage(t *testing.T) {
	mountsPath := os.Getenv("CONFUSSHION_HAIKU_BASE")
	if mountsPath == "" {
		t.Skip("set CONFUSSHION_HAIKU_BASE to test against real Haiku R1/beta5 base.mounts")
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
	out, _, code := runShell(t, e, "ls /boot/system/lib/libroot.so && file /boot/system/bin/sysinfo && sysinfo")
	if code != 0 || !strings.Contains(out, "libroot.so") || !strings.Contains(out, "AMD64") {
		t.Fatalf("real Haiku check code=%d out=%q", code, out)
	}
}
