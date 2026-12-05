package ultrix

import (
	"bytes"
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestUltrix45CommandsLLMFree(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}

	cases := []struct{ cmd, want string }{
		{"uname -a", "ULTRIX ds5000-01 4.5 0 RISC"},
		{"uname -m", "RISC"},
		{"cat /etc/version", "ULTRIX V4.5 (Rev. 47)"},
		{"cat /etc/fstab", "/dev/rz0a:/:rw:1:1:ufs::"},
		{"uerf -r 300", "ioasic0"},
		{"sizer -c", "DS5000_300"},
		{"setld -i", "UDTBASE450"},
		{"pstat -s", "48128k allocated"},
		{"ifconfig ln0", "ln0:"},
		{"netstat -rn", "Routing tables"},
		{"ls -l /vmunix", "1842176"},
		{"cat /etc/inetd.conf", "ftpd"},
		{"cat /usr/adm/messages", "DECstation 5000/240"},
		{"df", "/dev/rz0a"},
		{"ps aux", "/usr/local/sbin/sshd"},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}

	// Authentic ULTRIX quirks on Linux bot probes:
	// 1. df -h rejected with illegal option -- h.
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "df -h"); code == 0 || !strings.Contains(errBuf.String(), "illegal option -- h") {
		t.Errorf("df -h: code=%d stderr=%q", code, errBuf.String())
	}
	// 2. No /proc filesystem on ULTRIX 4.5.
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "cat /proc/cpuinfo"); code == 0 {
		t.Errorf("cat /proc/cpuinfo unexpectedly succeeded: %q", outBuf.String())
	}
	// 3. ECOFF accepted, Linux ELF rejected.
	if msg := e.CheckELF([]byte{0x62, 0x01, 0, 0}, "./ecoff"); msg != "" {
		t.Errorf("MIPS ECOFF rejected: %q", msg)
	}
	if msg := e.CheckELF([]byte("\x7fELF\x02\x01"), "./elfbin"); !strings.Contains(msg, "cannot execute") {
		t.Errorf("ELF msg = %q", msg)
	}
}

func TestUltrix45DiskDeviceConsistency(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}

	// Verify seeded swap fstab entry, raw disk & tape nodes, and /etc/disktab.
	fstab, err := fsys.ReadFile("/etc/fstab")
	if err != nil {
		t.Fatalf("ReadFile(/etc/fstab): %v", err)
	}
	for _, want := range []string{"/dev/rz0a:/:rw:1:1:ufs::", "/dev/rz0b::sw:0:0:ufs::", "/dev/rz0g:/usr:rw:1:2:ufs::"} {
		if !strings.Contains(string(fstab), want) {
			t.Errorf("/etc/fstab missing %q:\n%s", want, string(fstab))
		}
	}
	for _, raw := range []string{"/dev/rrz0a", "/dev/rrz0b", "/dev/rrz0c", "/dev/rrz0g", "/dev/rmt0h", "/dev/nrmt0h"} {
		st, err := fsys.Stat(raw)
		if err != nil || st.Mode&fs.ModeCharDevice == 0 {
			t.Errorf("Stat(%s) = %v, %v; want char device", raw, st.Mode, err)
		}
	}
	disktab, err := fsys.ReadFile("/etc/disktab")
	if err != nil {
		t.Fatalf("ReadFile(/etc/disktab): %v", err)
	}
	for _, want := range []string{"rz25", "ns#62:nt#9:nc#1492", "pa#65536", "pb#96256", "pc#832536", "pg#670744"} {
		if !strings.Contains(string(disktab), want) {
			t.Errorf("/etc/disktab missing %q:\n%s", want, string(disktab))
		}
	}

	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}
	run := func(cmd string) (string, string, int) {
		t.Helper()
		outBuf.Reset()
		errBuf.Reset()
		rc := sh.RunCommand(context.Background(), cmd)
		return outBuf.String(), errBuf.String(), rc
	}

	cases := []struct {
		cmd   string
		wants []string
	}{
		{"chpt -q /dev/rrz0c", []string{"65536", "96256", "832536", "670744"}},
		{"chpt -q /dev/rrz0a", []string{"Current partition table:", "a,b,g"}},
		{"rzdisk -g /dev/rrz0c", []string{"DEC RZ25", "1492", "832536"}},
		{"rzdisk -i /dev/rrz0c", []string{"Vendor ID:", "RZ25"}},
		{"dmesg", []string{"DECstation 5000/240", "DEC RZ25"}},
		{"swapon -a", []string{"/dev/rz0b"}},
		{"iostat", []string{"rz0", "bps tps"}},
		{"df -i", []string{"iused", "ifree", "%iused", "/dev/rz0a", "/dev/rz0g"}},
		{"pstat -s", []string{"48128k allocated", "12840k used"}},
		{"pstat -T", []string{"files", "gnode", "processes", "12840/48128 swap"}},
	}
	for _, tc := range cases {
		out, errOut, rc := run(tc.cmd)
		if rc != 0 {
			t.Errorf("%q: rc=%d stdout=%q stderr=%q", tc.cmd, rc, out, errOut)
			continue
		}
		for _, w := range tc.wants {
			if !strings.Contains(out, w) {
				t.Errorf("%q: stdout missing %q:\n%s", tc.cmd, w, out)
			}
		}
	}

	// umount busy mounted filesystem returns non-zero with Device busy.
	if _, errOut, rc := run("umount /usr"); rc == 0 || !strings.Contains(errOut, "Device busy") {
		t.Errorf("umount /usr: rc=%d stderr=%q, want Device busy", rc, errOut)
	}

	// Non-root permission checks for swapon and umount.
	opsFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "ops", Group: "users"}
	opsSh := shell.New(opsFS, 1201, "/usr/users/ops", e.InitialEnv("ops"))
	opsSh.Cmds = e.Commands()
	opsSh.Stdout = &outBuf
	opsSh.Stderr = &errBuf
	for _, tc := range []struct{ cmd, wantErr string }{
		{"swapon -a", "permission denied"},
		{"umount /usr", "must be super-user"},
	} {
		outBuf.Reset()
		errBuf.Reset()
		if rc := opsSh.RunCommand(context.Background(), tc.cmd); rc == 0 || !strings.Contains(errBuf.String(), tc.wantErr) {
			t.Errorf("non-root %q: rc=%d stderr=%q, want %q", tc.cmd, rc, errBuf.String(), tc.wantErr)
		}
	}
}
