package ultrix

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/clock"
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
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "ls -la /missing-ultrix-file"); code != 0 ||
		errBuf.String() != "/missing-ultrix-file: No such file or directory\n" {
		t.Errorf("ULTRIX ls: code=%d stderr=%q", code, errBuf.String())
	}
	for _, tt := range []struct {
		command string
		status  int
		output  string
	}{
		{"ping", 1, "Usage:  ping [-ldrv] host [data size [npackets]]\n"},
		{"/etc/ping 127.0.0.1", 0, "127.0.0.1 is alive\n"},
		{"/usr/etc/ping -l 127.0.0.1 64 2", 0, "PING 127.0.0.1: 64 data bytes\n72 bytes from 127.0.0.1: icmp_seq=0. time=0. ms"},
		{"ping 127.0.0.1 64 2", 0, "2 packets transmitted, 2 packets received, 0% packet loss"},
		{"ping 192.0.2.1", 1, "no answer from 192.0.2.1\n"},
	} {
		outBuf.Reset()
		errBuf.Reset()
		ctx, _ := clock.Detached(t.Context()) // ping gives up after 20 seconds
		if code := sh.RunCommand(ctx, tt.command); code != tt.status ||
			!strings.Contains(outBuf.String(), tt.output) || errBuf.Len() != 0 {
			t.Errorf("%s: code=%d stdout=%q stderr=%q", tt.command, code, outBuf.String(), errBuf.String())
		}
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

func TestUltrixLoginBannerAndMOTD(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.88.0.24"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	wantMOTD := "ULTRIX V4.5 (Rev. 47) System #1: Tue Nov 14 14:22:10 EST 1995\n"
	if e.MOTD != wantMOTD {
		t.Errorf("MOTD = %q, want %q", e.MOTD, wantMOTD)
	}
	if strings.Contains(e.MOTD, "DECstation") {
		t.Errorf("MOTD must not contain non-stock hardware line: %q", e.MOTD)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}
	gotMOTD, err := fsys.ReadFile("/etc/motd")
	if err != nil || string(gotMOTD) != wantMOTD {
		t.Errorf("/etc/motd = %q, %v", string(gotMOTD), err)
	}
	now := time.Date(2026, 12, 5, 15, 30, 0, 0, time.UTC)
	wantBanner := "Last login: Sat Dec  5 07:30:00 2026 from 10.88.0.2\n" + wantMOTD
	if got := e.LoginBanner(now); got != wantBanner {
		t.Errorf("LoginBanner = %q, want %q", got, wantBanner)
	}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	// utmp records only pty sessions: who sees an interactive login, not a
	// non-interactive exec.
	if rc := sh.RunCommand(t.Context(), "who"); rc != 0 || outBuf.String() != "" {
		t.Errorf("non-interactive who rc=%d out=%q, want empty", rc, outBuf.String())
	}
	sh.TTY = nopTTY{}
	sh.Run(t.Context(), "who")
	if sh.Status != 0 || !strings.Contains(outBuf.String(), "10.88.0.2") {
		t.Errorf("who rc=%d out=%q err=%q, want 10.88.0.2", sh.Status, outBuf.String(), errBuf.String())
	}
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}

func TestUltrixBourneShellVariants(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}
	sh := shell.New(fsys, 1200, "/", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	var out, stderr bytes.Buffer
	sh.Stdout, sh.Stderr = &out, &stderr
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected fallback for %q", p.Path)
		return 1
	}

	for _, tc := range []struct {
		cmd, output, diagnostic string
		status                  int
	}{
		{`sh -c 'echo "$((2+3))"'`, "$((2+3))\n", "", 0},
		{`sh -c 'echo "$(echo hello)"'`, "$(echo hello)\n", "", 0},
		{`sh -c 'value=$(echo hello)'`, "", "syntax error at line 1", 2},
		{`sh -c 'testfn() { echo hello; }; testfn'`, "", "syntax error at line 1", 2},
		{"sh -c 'echo \"`echo hello`\"'", "hello\n", "", 0},
		{`sh -c 'test -n hello && echo ok'`, "ok\n", "", 0},
		{`sh -c 'printf hello'`, "", "printf: not found", 1},
		{`sh5 -c 'testfn() { echo hello; }; testfn'`, "hello\n", "", 0},
		{`sh5 -c 'echo "$((2+3))"'`, "$((2+3))\n", "", 0},
		{`sh5 -c 'sh -c "testfn() { echo hello; }; testfn"'`, "", "syntax error at line 1", 2},
		{`csh -c 'set word = hello; echo $word'`, "hello\n", "", 0},
	} {
		out.Reset()
		stderr.Reset()
		code := sh.RunCommand(t.Context(), tc.cmd)
		if code != tc.status || out.String() != tc.output ||
			(tc.diagnostic == "" && stderr.Len() != 0) ||
			(tc.diagnostic != "" && !strings.Contains(stderr.String(), tc.diagnostic)) {
			t.Errorf("%s: code=%d stdout=%q stderr=%q, want %d, %q, %q",
				tc.cmd, code, &out, &stderr, tc.status, tc.output, tc.diagnostic)
		}
	}
}

func TestUltrixConsistencyAuditFixes(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.88.5.24", Gateway: "10.88.5.1"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// 1. Daemon binaries referenced by ps, /etc/inetd.conf, and /etc/ttys exist on disk.
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}
	for _, bin := range []string{
		"/etc/init", "/etc/update", "/etc/syslogd", "/etc/getty",
		"/usr/etc/inetd", "/usr/etc/ftpd", "/usr/etc/telnetd",
	} {
		if _, err := fsys.Stat(bin); err != nil {
			t.Errorf("expected daemon binary %s to exist: %v", bin, err)
		}
	}

	// 2. Primary groups from /etc/group and per-user SHELL in InitialEnv.
	if u, ok := e.LookupPersonaUser("operator"); !ok || u.Group != "operator" {
		t.Errorf("operator user = %+v (ok=%v), want group operator", u, ok)
	}
	if u, ok := e.LookupPersonaUser("daemon"); !ok || u.Group != "daemon" {
		t.Errorf("daemon user = %+v (ok=%v), want group daemon", u, ok)
	}
	if got := e.InitialEnv("dreed")["SHELL"]; got != "/bin/csh" {
		t.Errorf("dreed SHELL = %q, want /bin/csh", got)
	}

	// 3. Custom IPv4 reflected in ifconfig broadcast and netstat -rn subnet; unknown iface fails.
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout, sh.Stderr = &out, &errBuf
	run := func(cmd string) (string, string, int) {
		out.Reset()
		errBuf.Reset()
		rc := sh.RunCommand(t.Context(), cmd)
		return out.String(), errBuf.String(), rc
	}
	if got, _, rc := run("ifconfig ln0"); rc != 0 || !strings.Contains(got, "broadcast 10.88.5.255") {
		t.Errorf("ifconfig ln0 = %q (rc=%d), want broadcast 10.88.5.255", got, rc)
	}
	if _, errStr, rc := run("ifconfig eth0"); rc == 0 || !strings.Contains(errStr, "no such interface") {
		t.Errorf("ifconfig eth0 = rc=%d err=%q", rc, errStr)
	}
	if got, _, rc := run("netstat -rn"); rc != 0 || !strings.Contains(got, "10.88.5 ") {
		t.Errorf("netstat -rn = %q (rc=%d), want 10.88.5 subnet", got, rc)
	}

	// 4. df operands, sizer flags, setld subset filter, uerf EVENT TIME, dmesg real mem, route usage.
	if got, _, rc := run("df /usr"); rc != 0 || strings.Contains(got, "/dev/rz0a") || !strings.Contains(got, "/dev/rz0g") {
		t.Errorf("df /usr = %q (rc=%d)", got, rc)
	}
	if _, errStr, rc := run("df /no/such/path"); rc == 0 || !strings.Contains(errStr, "No such file or directory") {
		t.Errorf("df /no/such/path = rc=%d err=%q", rc, errStr)
	}
	if got, _, rc := run("sizer -v"); rc != 0 || !strings.Contains(got, "ULTRIX V4.5") {
		t.Errorf("sizer -v = %q (rc=%d)", got, rc)
	}
	if got, _, rc := run("setld -i UDTBASE450"); rc != 0 || !strings.Contains(got, "UDTBASE450") || strings.Contains(got, "UDTMAN450") {
		t.Errorf("setld -i UDTBASE450 = %q (rc=%d)", got, rc)
	}
	if got, _, rc := run("uerf -r 300"); rc != 0 || !strings.Contains(got, "EVENT TIME") {
		t.Errorf("uerf -r 300 = %q (rc=%d)", got, rc)
	}
	if got, _, rc := run("dmesg"); rc != 0 || !strings.Contains(got, "real mem  = 67108864") {
		t.Errorf("dmesg = %q (rc=%d)", got, rc)
	}
	if _, errStr, rc := run("route"); rc == 0 || !strings.Contains(errStr, "usage: route") {
		t.Errorf("bare route = rc=%d err=%q", rc, errStr)
	}

	// 5. ps shows -csh for dreed.
	dreedFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "dreed", Group: "users"}
	dreedSh := shell.New(dreedFS, 1205, "/usr/users/dreed", e.InitialEnv("dreed"))
	dreedSh.Cmds = e.Commands()
	dreedSh.Stdout, dreedSh.Stderr = &out, &errBuf
	out.Reset()
	errBuf.Reset()
	if rc := dreedSh.RunCommand(t.Context(), "ps"); rc != 0 || !strings.Contains(out.String(), "-csh") {
		t.Errorf("dreed ps = %q (rc=%d), want -csh", out.String(), rc)
	}
}
