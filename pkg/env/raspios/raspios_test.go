package raspios

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/mount"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestRaspiosCommandsAndHardware(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	info := e.Info()
	if info.Name != "raspios" || info.Arch != "aarch64" || !info.SupportsTelnet() {
		t.Fatalf("unexpected Info: %+v", info)
	}

	arm64ELF := []byte{
		0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, 0x00, 0xb7, 0x00,
	}
	if msg := e.CheckELF(arm64ELF, "./ok_arm64"); msg != "" {
		t.Errorf("CheckELF(arm64) = %q, want empty", msg)
	}
	x86ELF := []byte{
		0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, 0x00, 0x3e, 0x00,
	}
	if msg := e.CheckELF(x86ELF, "./miner_amd64"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("CheckELF(x86_64) = %q, want Exec format error", msg)
	}

	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "pi", Group: "pi"}
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/home/pi", e.InitialEnv("pi"))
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
		{"uname -a", "6.18.65+rpt-rpi-2712", 0},
		{"uname -m", "aarch64", 0},
		{"nproc", "4", 0},
		{"lscpu", "Cortex-A76", 0},
		{"lspci", "0002:01:00.0 Ethernet controller: Raspberry Pi Ltd RP1 PCIe 2.0 South Bridge", 0},
		{"lspci | grep VGA -c", "0\n", 1},
		{"vcgencmd measure_temp", "temp=46.2'C", 0},
		{"vcgencmd get_throttled", "throttled=0x0", 0},
		{"raspi-config nonint get_pi_type", "5", 0},
		{"pinctrl get", "SDA1", 0},
		{"gpiodetect", "pinctrl-rp1", 0},
		{"rpi-eeprom-update", "BOOTLOADER: up to date", 0},
		{"i2cdetect -y 1", "76", 0},
		{"dpkg --print-architecture", "arm64", 0},
		{"dpkg -l", "raspi-firmware             1:1.20261202-1", 0},
		{"apt list", "raspi-firmware/stable,now 1:1.20261202-1 all [installed]", 0},
		{"cat /proc/device-tree/model", "Raspberry Pi 5 Model B Rev 1.0", 0},
		{"cat /etc/rpi-issue", "2026-12-05", 0},
		{"cat /etc/debian_version", "13.8", 0},
		{"cat /etc/os-release", "Debian GNU/Linux 13 (trixie)", 0},
		{"cat /boot/firmware/config.txt", "dtparam=i2c_arm=on", 0},
		{"cat /sys/class/thermal/thermal_zone0/temp", "46200", 0},
		{"docker ps", "pihole", 0},
		{"curl -s http://localhost/api/session/properties", "v0.58.23", 0},
		{"ss -tlnp", `0.0.0.0:6379       0.0.0.0:*         users:(("redis-server",pid=851,`, 0},
		{"netstat -tlnp", "851/redis-server", 0},
		{"ps aux", "/usr/local/bin/redis-server *:6379", 0},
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

	fsys.User, fsys.Group = "root", "root"
	out.Reset()
	errBuf.Reset()
	if rc := sh.RunCommand(t.Context(), "dmesg"); rc != 0 || !strings.Contains(out.String(), "rp1 0002:01:00.0: enabling device") {
		t.Errorf("root dmesg: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
}

func TestRealRaspiosBaseImage(t *testing.T) {
	mountsPath := os.Getenv("CONFUSSHION_RASPIOS_BASE")
	if mountsPath == "" {
		t.Skip("set CONFUSSHION_RASPIOS_BASE to test against a converted Raspberry Pi OS rootfs.ext4")
	}
	tree, err := mount.Load(mountsPath)
	if err != nil {
		t.Fatalf("mount.Load(%s): %v", mountsPath, err)
	}
	defer tree.Close() //nolint:errcheck // test cleanup

	e, err := New(tree.Nodes, Config{})
	if err != nil {
		t.Fatalf("New(real base): %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "pi", Group: "pi"}

	// Real aarch64 ELF binary from rootfs.ext4 must be preserved intact (>1 MiB).
	bashBytes, err := fsys.ReadFile("/usr/bin/bash")
	if err != nil {
		t.Fatalf("ReadFile(/usr/bin/bash): %v", err)
	}
	if len(bashBytes) < 100_000 || !bytes.HasPrefix(bashBytes, []byte("\x7fELF")) {
		t.Fatalf("/usr/bin/bash looks synthetic: len=%d", len(bashBytes))
	}
	if msg := e.CheckELF(bashBytes, "/usr/bin/bash"); msg != "" {
		t.Fatalf("CheckELF rejected real /usr/bin/bash: %s", msg)
	}

	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/home/pi", e.InitialEnv("pi"))
	sh.Cmds = e.Commands()
	sh.Stdout, sh.Stderr = &out, &errBuf

	for _, tc := range []struct {
		cmd     string
		wantSub string
	}{
		{"cat /etc/os-release", "DEBIAN_VERSION_FULL=13.8"},
		{"cat /etc/rpi-issue", "Raspberry Pi reference 2026-12-05"},
		{"cat /etc/apt/sources.list.d/raspi.sources", "Suites: trixie"},
		{"vcgencmd measure_temp", "temp=46.2'C"},
		{"uname -r", "6.18.65+rpt-rpi-2712"},
		// Commands an LLM answered before they were native.
		{"head -c 4 /usr/bin/bash | od -An -tx1", " 7f 45 4c 46\n"},
		{"head -c 4 /usr/bin/bash | od -c", "0000000 177   E   L   F\n0000004\n"},
		{"head -c 4 /usr/bin/bash | hexdump -C", "00000000  7f 45 4c 46                                       |.ELF|\n"},
		{"busybox", "BusyBox v1.37.0 (Debian 1:1.37.0-6+b9) multi-call binary.\nBusyBox is copyrighted"},
		{"busybox echo hi", "hi\n"},
		{"busybox uname -m", "aarch64\n"},
		{"busybox --list | wc -l", "271\n"},
	} {
		out.Reset()
		errBuf.Reset()
		if rc := sh.RunCommand(t.Context(), tc.cmd); rc != 0 {
			t.Errorf("%q rc=%d err=%q", tc.cmd, rc, errBuf.String())
		}
		if !strings.Contains(out.String(), tc.wantSub) {
			t.Errorf("%q out=%q want %q", tc.cmd, out.String(), tc.wantSub)
		}
	}

	out.Reset()
	errBuf.Reset()
	if rc := sh.RunCommand(t.Context(), "busybox MIRAI"); rc != 127 || errBuf.String() != "MIRAI: applet not found\n" {
		t.Errorf("busybox MIRAI rc=%d err=%q, want 127 and applet not found", rc, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if rc := sh.RunCommand(t.Context(), "find / -maxdepth 4 -xdev -type f | wc -l"); rc != 0 {
		t.Fatalf("find rc=%d err=%q", rc, errBuf.String())
	}
	count, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil || count < 1000 {
		t.Fatalf("find / -maxdepth 4 -xdev -type f = %q (err=%v), want >= 1000 real files", out.String(), err)
	}
	t.Logf("mounted raspios rootfs.ext4: %d base nodes, find -maxdepth 4 = %d files", len(tree.Nodes), count)
}
