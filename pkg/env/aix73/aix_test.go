package aix73

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestAIX73CommandsLLMFree(t *testing.T) {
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
		{"uname -a", "AIX p9-lpar01 3 7 00F8A41C4C00"},
		{"uname -p", "powerpc"},
		{"uname -M", "IBM,9009-42A"},
		{"uname -L", "1 p9-lpar01"},
		{"oslevel -s", "7300-02-01-2346"},
		{"lparstat", "Shared mode=Uncapped"},
		{"prtconf", "PowerPC_POWER9"},
		{"lsdev", "Virtual I/O Ethernet"},
		{"lsattr -El sys0", "realmem"},
		{"bootinfo -K", "64"},
		{"bindprocessor -q", "0 1 2 3"},
		{"svmon -G", "8388608"},
		{"lsvg", "rootvg"},
		{"lsvg -l rootvg", "hd4"},
		{"lsdev -Cc disk", "hdisk0"},
		{"lsuser ALL", "admin=true"},
		{"lsgroup ALL", "security"},
		{"cat /etc/security/passwd", "{ssha512}"},
		{"cat /etc/inittab", "srcmstr"},
		{"ls -l /unix", "/usr/lib/boot/unix_64"},
		{"netstat -rn", "Route Tree"},
		{"lslpp -l", "bos.mp64"},
		{"lssrc -a", "sshd"},
		{"ifconfig en0", "en0:"},
		{"id", "groups=2(bin),3(sys)"},
		{"ps aux", "USER"},
		{"df -g | head -n 2 | awk 'FNR == 2 {print $2;}'", "10.00"},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}

	// Real AIX df rejects GNU -h!
	outBuf.Reset()
	errBuf.Reset()
	code := sh.RunCommand(context.Background(), "df -h")
	if code == 0 || !strings.Contains(errBuf.String(), "df: Not a recognized flag: h") {
		t.Errorf("df -h: code=%d stderr=%q, want Not a recognized flag: h", code, errBuf.String())
	}

	// Real AIX has no /proc/cpuinfo (only numeric PID dirs under /proc).
	outBuf.Reset()
	errBuf.Reset()
	code = sh.RunCommand(context.Background(), "cat /proc/cpuinfo")
	if code == 0 {
		t.Errorf("cat /proc/cpuinfo unexpectedly succeeded: %q", outBuf.String())
	}

	if msg := e.CheckELF([]byte{0x01, 0xf7, 0, 0}, "./xcoff"); msg != "" {
		t.Errorf("XCOFF64 rejected: %q", msg)
	}
	if msg := e.CheckELF([]byte("\x7fELF\x02\x01"), "./elfbin"); !strings.Contains(msg, "0403-006") {
		t.Errorf("ELF msg = %q", msg)
	}
}

func TestAIX73DiskDeviceConsistency(t *testing.T) {
	e, err := New(nil, Config{Hostname: "core-lpar09", IPv4: "10.60.12.99"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}

	// Verify seeded block and raw character device nodes.
	for _, blk := range []string{"/dev/hd5", "/dev/ipldevice", "/dev/hdisk0", "/dev/hd4", "/dev/hd2", "/dev/hd9var", "/dev/hd3", "/dev/hd6", "/dev/hd8"} {
		st, err := fsys.Stat(blk)
		if err != nil || st.Mode&fs.ModeDevice == 0 || st.Mode&fs.ModeCharDevice != 0 {
			t.Errorf("Stat(%s) = %v, %v; want block device", blk, st.Mode, err)
		}
	}
	for _, raw := range []string{"/dev/rhdisk0", "/dev/rhd2", "/dev/rhd3", "/dev/rhd4", "/dev/rhd5", "/dev/rhd6", "/dev/rhd8", "/dev/rhd9var"} {
		st, err := fsys.Stat(raw)
		if err != nil || st.Mode&fs.ModeCharDevice == 0 {
			t.Errorf("Stat(%s) = %v, %v; want char device", raw, st.Mode, err)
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

	// No ghost datavg in lsvg.
	out, _, rc := run("lsvg")
	if rc != 0 || strings.TrimSpace(out) != "rootvg" || strings.Contains(out, "datavg") {
		t.Errorf("lsvg = %q (rc=%d), want only rootvg", out, rc)
	}

	// All 4 JFS2 filesystems consistent across /etc/filesystems, mount, lsfs, and all df modes.
	etcFS, err := fsys.ReadFile("/etc/filesystems")
	if err != nil {
		t.Fatalf("ReadFile(/etc/filesystems): %v", err)
	}
	for _, want := range []string{"/dev/hd4", "/dev/hd2", "/dev/hd9var", "/dev/hd3", "/dev/hd8", "/var:", "/tmp:"} {
		if !strings.Contains(string(etcFS), want) {
			t.Errorf("/etc/filesystems missing %q:\n%s", want, string(etcFS))
		}
	}
	for _, cmd := range []string{"mount", "lsfs", "df", "df -k", "df -m", "df -g"} {
		out, _, rc = run(cmd)
		if rc != 0 {
			t.Errorf("%q rc=%d", cmd, rc)
		}
		for _, dev := range []string{"/dev/hd4", "/dev/hd2", "/dev/hd9var", "/dev/hd3"} {
			if !strings.Contains(out, dev) {
				t.Errorf("%q missing %s:\n%s", cmd, dev, out)
			}
		}
	}

	// Consistent hd6 paging math (32 PPs * 256 MB = 8192 MB = 2097152 4KB pages) & rootvg PP totals (154 used, 245 free, 399 total).
	cases := []struct {
		cmd   string
		wants []string
	}{
		{"lsvg rootvg", []string{"399 (102144 megabytes)", "245 (62720 megabytes)", "154 (39424 megabytes)"}},
		{"lsvg -p rootvg", []string{"hdisk0", "399", "245"}},
		{"lsvg -l rootvg", []string{"hd6", "paging", "32", "hd9var", "hd3"}},
		{"lspv", []string{"hdisk0", "rootvg"}},
		{"lspv hdisk0", []string{"399 (102144 megabytes)", "245 (62720 megabytes)", "154 (39424 megabytes)"}},
		{"lspv -l hdisk0", []string{"hd6", "32", "/var", "/tmp"}},
		{"lslv hd4", []string{"LOGICAL VOLUME:     hd4", "LPs:                40", "MOUNT POINT:        /"}},
		{"lslv hd6", []string{"LOGICAL VOLUME:     hd6", "TYPE:               paging", "LPs:                32"}},
		{"lsps -a", []string{"hd6", "hdisk0", "rootvg", "8192MB"}},
		{"lsps -s", []string{"8192MB"}},
		{"lspath", []string{"Enabled hdisk0 vscsi0"}},
		{"bootlist -m normal -o", []string{"hdisk0 blv=hd5"}},
		{"iostat -d", []string{"hdisk0", "Kb_read"}},
		{"iostat -D", []string{"hdisk0", "avgserv"}},
		{"getconf DISK_SIZE /dev/hdisk0", []string{"102400"}},
		{"bootinfo -b", []string{"hdisk0"}},
		{"bootinfo -s hdisk0", []string{"102400"}},
		{"bootinfo -K", []string{"64"}},
		{"bootinfo -y", []string{"64"}},
		{"bootinfo -r", []string{"33554432"}},
		{"lsdev -Cc processor", []string{"proc0", "proc2", "proc4", "proc6"}},
		{"lparstat -i", []string{"core-lpar09", "Online Virtual CPUs                        : 4"}},
		{"lsattr -El hdisk0", []string{"size_in_mb", "102400", "pvid"}},
		{"lsattr -El en0", []string{"10.60.12.99", "netmask"}},
		{"lsattr -El ent0", []string{"Auto_Negotiation"}},
		{"lsattr -El proc0", []string{"PowerPC_POWER9"}},
		{"lsattr -El sys0", []string{"realmem", "33554432"}},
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
}

func TestAIX73LoginBannerAndMOTD(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.77.12.40"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}
	gotMOTD, err := fsys.ReadFile("/etc/motd")
	if err != nil || string(gotMOTD) != e.MOTD {
		t.Errorf("/etc/motd = %q, %v", string(gotMOTD), err)
	}
	if !strings.Contains(e.MOTD, "Welcome to AIX Version 7.3!") {
		t.Errorf("MOTD missing AIX banner: %q", e.MOTD)
	}
	now := time.Date(2026, 12, 5, 15, 30, 0, 0, time.UTC)
	wantBanner := "Last login: Sat Dec  5 09:30:00 2026 from 10.77.12.2\n" + e.MOTD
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
	if sh.Status != 0 || !strings.Contains(outBuf.String(), "10.77.12.2") {
		t.Errorf("who rc=%d out=%q err=%q, want 10.77.12.2", sh.Status, outBuf.String(), errBuf.String())
	}
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}
