package raspios

import (
	"bytes"
	"context"
	"strings"
	"testing"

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
		{"uname -a", "6.6.62+rpt-rpi-2712", 0},
		{"uname -m", "aarch64", 0},
		{"nproc", "4", 0},
		{"lscpu", "Cortex-A76", 0},
		{"vcgencmd measure_temp", "temp=46.2'C", 0},
		{"vcgencmd get_throttled", "throttled=0x0", 0},
		{"raspi-config nonint get_pi_type", "5", 0},
		{"pinctrl get", "SDA1", 0},
		{"gpiodetect", "pinctrl-rp1", 0},
		{"rpi-eeprom-update", "BOOTLOADER: up to date", 0},
		{"i2cdetect -y 1", "76", 0},
		{"dpkg --print-architecture", "arm64", 0},
		{"cat /proc/device-tree/model", "Raspberry Pi 5 Model B Rev 1.0", 0},
		{"cat /etc/rpi-issue", "pi-gen", 0},
		{"cat /boot/firmware/config.txt", "dtparam=i2c_arm=on", 0},
		{"cat /sys/class/thermal/thermal_zone0/temp", "46200", 0},
		{"docker ps", "pihole", 0},
		{"curl -s http://localhost/api/session/properties", "v0.40.4", 0},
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
