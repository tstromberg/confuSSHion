package netlinkgpon

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}

func TestNetlinkGPONPersona(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 500, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &out
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q (args=%v)", p.Path, p.Args)
		return 127
	}

	cases := []struct {
		cmd  string
		want string
	}{
		{"uname -a", "Linux GPON-ONU 3.18.21 #1 SMP Thu Mar 19 14:22:08 CST 2020 mips GNU/Linux"},
		{"uname -m", "mips"},
		{"cat /proc/cpuinfo", "Realtek RTL9607C"},
		{"cat /proc/mtd", "rootfs"},
		{"cat /proc/mounts", "tmpfs /tmp tmpfs rw"},
		{"cat /etc/version", "Netlink HG323RGW"},
		{"ps", "/bin/boa"},
		{"netstat -tlnp", "214/boa"},
		{"ifconfig", "192.168.1.1"},
		{"flash get HW_MODEL", "Netlink HG323RGW"},
		{"omcicli", "O5 (Operation)"},
		{"busybox", "BusyBox v1.22.1"},
		{"id", "uid=0(root)"},
		{"ping -c 1 127.0.0.1", "0% packet loss"},
		{"traceroute -n -m 2 127.0.0.1", "1  127.0.0.1"},
		{"which sh", "/bin/sh"},
		// /dev/null must be a device: redirecting into it must not create a
		// readable file in the session overlay.
		{"true </dev/null; echo leak >/dev/null; cat /dev/null | wc -c; echo ok", "0\nok\n"},
	}
	for _, tc := range cases {
		out.Reset()
		errBuf.Reset()
		code := sh.RunCommand(t.Context(), tc.cmd)
		if code != 0 || errBuf.String() != "" || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want substring %q", tc.cmd, code, out.String(), errBuf.String(), tc.want)
		}
	}

	// Verify 32-bit big-endian MIPS ELF passes CheckELF while x86_64 ELF fails.
	mipsELF := make([]byte, 24)
	copy(mipsELF, "\x7fELF\x01\x02\x01\x00")
	mipsELF[19] = 8 // EM_MIPS
	if msg := e.CheckELF(mipsELF, "./bot"); msg != "" {
		t.Errorf("valid MIPS ELF rejected: %q", msg)
	}
	x86ELF := make([]byte, 24)
	copy(x86ELF, "\x7fELF\x02\x01\x01\x00")
	x86ELF[18] = 62 // EM_X86_64
	if msg := e.CheckELF(x86ELF, "./bot"); !strings.Contains(msg, "Exec format error") {
		t.Errorf("x86_64 ELF error = %q, want Exec format error", msg)
	}
}

// TestSessionAudit8faaa3ce32e1 replays all 18 commands from the audited
// Netlink GPON session (8faaa3ce32e1-8a07) as a dynamically provisioned
// non-root user ("marketing") and verifies authentic BusyBox 1.22.1 responses.
func TestSessionAudit8faaa3ce32e1(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ov := vfs.NewOverlay(nil)
	var changedUser, changedPass string
	ov.SetOnPasswordChange(func(u, p string) {
		changedUser, changedPass = u, p
	})

	// Provision non-root user "marketing" the same way holodeck does.
	rootFS := &vfs.FS{Base: e.Base, Over: ov, User: "root", Group: "root", System: true}
	if err := rootFS.Mkdir("/home/marketing", 0o750); err != nil {
		t.Fatalf("mkdir /home/marketing: %v", err)
	}
	_ = rootFS.Chown("/home/marketing", "marketing", "marketing")
	rawPasswd, err := rootFS.ReadFile("/etc/passwd")
	if err != nil {
		t.Fatalf("read /etc/passwd: %v", err)
	}
	if err := rootFS.WriteFile("/etc/passwd", append(rawPasswd, []byte("marketing:x:1842:1842:marketing:/home/marketing:/bin/sh\n")...), 0o644, false); err != nil {
		t.Fatalf("write /etc/passwd: %v", err)
	}
	rawGroup, err := rootFS.ReadFile("/etc/group")
	if err != nil {
		t.Fatalf("read /etc/group: %v", err)
	}
	if err := rootFS.WriteFile("/etc/group", append(rawGroup, []byte("marketing:x:1842:\n")...), 0o644, false); err != nil {
		t.Fatalf("write /etc/group: %v", err)
	}

	fsys := &vfs.FS{Base: e.Base, Over: ov, User: "marketing", Group: "marketing"}
	run := func(cmd string) (code int, stdout, stderr string) {
		t.Helper()
		initEnv := e.InitialEnv("marketing")
		initEnv["HOME"] = "/home/marketing"
		initEnv["PWD"] = "/home/marketing"
		initEnv["SSH_CLIENT"] = "186.96.158.180 54321 22"
		var out, errBuf bytes.Buffer
		sh := shell.New(fsys, 1200, "/home/marketing", initEnv)
		sh.Cmds = e.Commands()
		sh.Stdout = &out
		sh.Stderr = &errBuf
		sh.Unknown = func(_ context.Context, p *shell.Proc) int {
			t.Errorf("unexpected LLM fallback for %q (args=%v)", p.Path, p.Args)
			return 127
		}
		code = sh.RunCommand(t.Context(), cmd)
		return code, out.String(), errBuf.String()
	}

	// 1. chattr/lockr missing on BusyBox GPON router.
	code, out, errOut := run(`cd ~; chattr -ia .ssh; lockr -ia .ssh`)
	if code != 127 || out != "" || errOut != "sh: chattr: not found\nsh: lockr: not found\n" {
		t.Errorf("cmd 1 => code=%d out=%q err=%q", code, out, errOut)
	}

	// 2. The generated home directory is on the read-only root filesystem.
	code, out, errOut = run(`cd ~ && rm -rf .ssh && mkdir .ssh && echo "ssh-rsa AAAAB3NzaC1yc2EAAAABJQAAAQEAtest mdrfckr">>.ssh/authorized_keys && chmod -R go= ~/.ssh && cd ~`)
	if code != 2 || out != "" || !strings.Contains(errOut, "Read-only file system") {
		t.Errorf("cmd 2 => code=%d out=%q err=%q", code, out, errOut)
	}

	// 3, 6, 12. MIPS /proc/cpuinfo has "cpu model", not "model name".
	for _, cmd := range []string{
		`cat /proc/cpuinfo | grep name | wc -l`,
		`cat /proc/cpuinfo | grep model | grep name | wc -l`,
	} {
		code, out, errOut = run(cmd)
		if code != 0 || out != "0\n" || errOut != "" {
			t.Errorf("%q => code=%d out=%q err=%q", cmd, code, out, errOut)
		}
	}
	code, out, errOut = run(`cat /proc/cpuinfo | grep name | head -n 1 | awk '{print $4,$5,$6,$7,$8,$9;}'`)
	if code != 0 || out != "" || errOut != "" {
		t.Errorf("cmd 6 => code=%d out=%q err=%q", code, out, errOut)
	}

	// 4. BusyBox passwd prints errors for the read-only password database.
	// The missing bash command still determines the pipeline's exit status.
	code, out, errOut = run(`echo -e "123456\nV7MrPRz5w4Vs\nV7MrPRz5w4Vs"|passwd|bash`)
	if code != 127 || out != "" || !strings.Contains(errOut, "sh: bash: not found\n") ||
		!strings.Contains(errOut, "Read-only file system") {
		t.Errorf("cmd 4 => code=%d out=%q err=%q, want 127 and errors for bash and read-only passwd", code, out, errOut)
	}
	if changedUser != "" || changedPass != "" {
		t.Errorf("cmd 4 unexpectedly notified the password change hook")
	}
	// Direct piped passwd exits with the password database write error.
	code, out, errOut = run(`echo -e "123456\nNewPass2026\nNewPass2026"|passwd`)
	if code != 1 || !strings.Contains(errOut, "Read-only file system") ||
		!strings.Contains(out, "Changing password for marketing\n") {
		t.Errorf("direct passwd => code=%d out=%q err=%q", code, out, errOut)
	}

	// 5. echo without -e yields 1 line -> BusyBox passwd prints prompts on stdout and unchanged error on stderr.
	code, out, errOut = run(`echo "123456\nV7MrPRz5w4Vs\nV7MrPRz5w4Vs\n"|passwd`)
	if code != 1 || !strings.Contains(out, "Changing password for marketing\n") ||
		errOut != "passwd: password for marketing is unchanged\n" {
		t.Errorf("cmd 5 => code=%d out=%q err=%q", code, out, errOut)
	}

	// 7. free -m must scale KiB to MiB (60 MB, not 61440 MB!).
	code, out, errOut = run(`free -m | grep Mem | awk '{print $2 ,$3, $4, $5, $6, $7}'`)
	if code != 0 || errOut != "" || out != "60 35 24 0 3 \n" {
		t.Errorf("cmd 7 => code=%d out=%q err=%q, want %q", code, out, errOut, "60 35 24 0 3 \n")
	}

	// 8. ls -lh $(which ls) must show firmware build date (Mar 19  2020), not recent boot time.
	code, out, errOut = run(`ls -lh $(which ls)`)
	if code != 0 || errOut != "" || !strings.Contains(out, "Mar 19  2020 /bin/ls -> busybox\n") {
		t.Errorf("cmd 8 => code=%d out=%q err=%q, want Mar 19  2020 /bin/ls -> busybox", code, out, errOut)
	}

	// 9. crontab is not installed.
	code, out, errOut = run(`crontab -l`)
	if code != 127 || out != "" || errOut != "sh: crontab: not found\n" {
		t.Errorf("cmd 9 => code=%d out=%q err=%q", code, out, errOut)
	}

	// 10. BusyBox v1.22.1 does not have a `w` applet.
	code, out, errOut = run(`w`)
	if code != 127 || out != "" || errOut != "sh: w: not found\n" {
		t.Errorf("cmd 10 (w) => code=%d out=%q err=%q, want 127 + not found", code, out, errOut)
	}
	// Non-PTY SSH exec allocates no utmp entry, so `who` prints nothing.
	code, out, errOut = run(`who`)
	if code != 0 || out != "" || errOut != "" {
		t.Errorf("non-PTY who => code=%d out=%q err=%q, want empty output", code, out, errOut)
	}
	// Interactive TTY `who` uses the actual SSH client IP and pts/0 (never the WAN gateway).
	var whoOut, whoErr bytes.Buffer
	initEnv := e.InitialEnv("marketing")
	initEnv["HOME"] = "/home/marketing"
	initEnv["PWD"] = "/home/marketing"
	initEnv["SSH_CLIENT"] = "186.96.158.180 54321 22"
	ttySh := shell.New(fsys, 1200, "/home/marketing", initEnv)
	ttySh.TTY = nopTTY{}
	ttySh.Cmds = e.Commands()
	ttySh.Stdout = &whoOut
	ttySh.Stderr = &whoErr
	ttySh.Run(t.Context(), "who")
	if ttySh.Status != 0 || whoErr.String() != "" ||
		!strings.Contains(whoOut.String(), "pts/0") ||
		!strings.Contains(whoOut.String(), "186.96.158.180") ||
		strings.Contains(whoOut.String(), "10.64.12.1") {
		t.Errorf("interactive who => code=%d out=%q err=%q", ttySh.Status, whoOut.String(), whoErr.String())
	}

	// 11, 14, 15. uname variants (BusyBox 1.22.1 uname -a always includes GNU/Linux).
	for _, tc := range []struct{ cmd, want string }{
		{"uname", "Linux\n"},
		{"uname -m", "mips\n"},
		{"uname -a", "Linux GPON-ONU 3.18.21 #1 SMP Thu Mar 19 14:22:08 CST 2020 mips GNU/Linux\n"},
	} {
		code, out, errOut = run(tc.cmd)
		if code != 0 || errOut != "" || out != tc.want {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, out, errOut, tc.want)
		}
	}

	// 13. top includes the running daemons, the login process, and itself.
	// Its user column truncates the account name to eight characters.
	code, out, errOut = run(`top`)
	if code != 0 || errOut != "" ||
		!strings.Contains(out, "Load average: ") ||
		!strings.Contains(out, " 1/9 1201\n") ||
		!strings.Contains(out, " 1199   248 root     S     1520   2%   0% /usr/sbin/dropbear -p 22\n") ||
		!strings.Contains(out, " 1201  1199 marketin R     1380   2%   0% top\n") ||
		strings.Contains(out, "-sh") {
		t.Errorf("cmd 13 (top) => code=%d err=%q out:\n%s", code, errOut, out)
	}

	// 16. whoami.
	code, out, errOut = run(`whoami`)
	if code != 0 || errOut != "" || out != "marketing\n" {
		t.Errorf("cmd 16 => code=%d out=%q err=%q", code, out, errOut)
	}

	// 17. lscpu | grep Model -> not found on stderr, grep exits 1.
	code, out, errOut = run(`lscpu | grep Model`)
	if code != 1 || out != "" || errOut != "sh: lscpu: not found\n" {
		t.Errorf("cmd 17 => code=%d out=%q err=%q", code, out, errOut)
	}

	// 18. df -h must report human-readable 5.6M, not raw 1K-blocks 5760.
	code, out, errOut = run(`df -h | head -n 2 | awk 'FNR == 2 {print $2;}'`)
	if code != 0 || errOut != "" || out != "5.6M\n" {
		t.Errorf("cmd 18 => code=%d out=%q err=%q, want 5.6M", code, out, errOut)
	}
}
