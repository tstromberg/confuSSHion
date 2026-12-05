package openwrt

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func newTestShell(t *testing.T) (envInst *Env, sh *shell.Shell, outBuf, errBuf *bytes.Buffer) {
	t.Helper()
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{
		Base:  e.Base,
		Over:  vfs.NewOverlay(nil),
		User:  "root",
		Group: "root",
	}
	outBuf = &bytes.Buffer{}
	errBuf = &bytes.Buffer{}
	sh = shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = outBuf
	sh.Stderr = errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q (args=%v)", p.Path, p.Args)
		return 127
	}
	return e, sh, outBuf, errBuf
}

func run(t *testing.T, sh *shell.Shell, outBuf, errBuf *bytes.Buffer, cmd string) (code int, stdout, stderr string) {
	t.Helper()
	outBuf.Reset()
	errBuf.Reset()
	code = sh.RunCommand(context.Background(), cmd)
	return code, outBuf.String(), errBuf.String()
}

func TestOpenWrtCommandsLLMFree(t *testing.T) {
	e, sh, outBuf, errBuf := newTestShell(t)
	if got := e.Info().SSHBanner; got != DefaultSSHBanner {
		t.Fatalf("SSHBanner = %q, want %q", got, DefaultSSHBanner)
	}

	cases := []struct {
		cmd  string
		want string
	}{
		{"uname -m", "mips"},
		{"uname -a", "Linux OpenWrt 6.6.86"},
		{"cat /etc/openwrt_release", "OpenWrt"},
		{"busybox", "BusyBox v1.36.1"},
		{"busybox uname -m", "mips"},
		{"uci show system", "hostname='OpenWrt'"},
		{"uci get system.@system[0].hostname", "OpenWrt"},
		{"opkg list-installed", "dropbear"},
		{"iwinfo", "OpenWrt-Office"},
		{"logread", "dropbear"},
		{"ubus list", "network.interface.wan"},
		{"ip addr", "br-lan"},
		{"ifconfig", "192.168.1.1"},
		{"route", "wan"},
		{"netstat -an", "dropbear"},
		{"free", "254784"},
		{"df -h", "/overlay"},
		{"ps", "/sbin/procd"},
		{"top", "Load average"},
		{"cat /proc/mtd", "u-boot"},
		{"cat /proc/cpuinfo", "MIPS 1004Kc"},
		{"iptables -L", "Chain INPUT"},
	}
	for _, tc := range cases {
		code, stdout, stderr := run(t, sh, outBuf, errBuf, tc.cmd)
		if code != 0 {
			t.Errorf("%q exit=%d stderr=%q stdout=%q", tc.cmd, code, stderr, stdout)
		}
		if !strings.Contains(stdout, tc.want) {
			t.Errorf("%q stdout = %q, want substring %q", tc.cmd, stdout, tc.want)
		}
	}

	// Mirai / IoT scanner BusyBox applet probe: must return authentic applet not found!
	code, _, stderr := run(t, sh, outBuf, errBuf, "/bin/busybox ECCHI")
	if code != 127 || !strings.Contains(stderr, "ECCHI: applet not found") {
		t.Errorf("busybox ECCHI: exit=%d stderr=%q, want 127 + applet not found", code, stderr)
	}
}

func TestOpenWrtCheckELF(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	makeELF := func(class elf.Class, machine elf.Machine) []byte {
		buf := make([]byte, 24)
		copy(buf[0:4], "\x7fELF")
		buf[4] = byte(class)
		buf[5] = byte(elf.ELFDATA2LSB)
		binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
		return buf
	}
	if msg := e.CheckELF(makeELF(elf.ELFCLASS32, elf.EM_MIPS), "./bot.mipsel"); msg != "" {
		t.Errorf("mipsel ELF rejected: %q", msg)
	}
	if msg := e.CheckELF(makeELF(elf.ELFCLASS64, elf.EM_X86_64), "./bot.x86"); !strings.Contains(msg, "ash: ./bot.x86: Exec format error") {
		t.Errorf("x86_64 ELF error = %q, want ash Exec format error", msg)
	}
}

func TestOpenWrtRealRootfsVarSymlink(t *testing.T) {
	// Official OpenWrt 24.10.1 rootfs symlinks /var -> tmp.
	baseNodes := map[string]*vfs.Node{
		"/":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/tmp": {Mode: fs.ModeDir | 0o1777, Owner: "root", Group: "root"},
		"/var": {Mode: fs.ModeSymlink | fs.ModePerm, Owner: "root", Group: "root", Target: "tmp"},
	}
	e, err := New(baseNodes, Config{})
	if err != nil {
		t.Fatalf("New() with /var -> tmp symlink failed: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	for _, p := range []string{"/var/run", "/var/log"} {
		st, statErr := fsys.Stat(p)
		if statErr != nil || !st.Mode.IsDir() {
			t.Errorf("Stat(%q) = (%v, %v), want directory through /var -> tmp", p, st, statErr)
		}
	}
}
