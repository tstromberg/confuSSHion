package redstar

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

func TestRedStarCommandsLLMFree(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}

	cases := []struct{ cmd, want string }{
		{"uname -m", "i686"},
		{"uname -a", "2.6.32-201305.RSS3.i686 #1 SMP Thu Aug 8 16:59:51 KST 2013 i686 i686 i386 GNU/Linux"},
		{"uname -mpi", "i686 i686 i386"},
		{"nproc", "12"},
		{"lscpu", "Core(s) per socket:    6"},
		{"ls /lib", "ld-linux.so.2"},
		{"free -m", "-/+ buffers/cache:"},
		{"cat /etc/redstar-release", "《붉은별》봉사기용체계 3.0(갱신판 1)"},
		{"date", "주체"},
		{"rtscan-ctl", "/dev/res major 249"},
		{"service opprc status", "opprc (pid  824) is running"},
		{"chkconfig --list", "rsbav"},
		{"getenforce", "Enforcing"},
		{"sestatus", "/selinux"},
		{"yum repolist", "repo.kcc.kp"},
		{"rpm -qa", "intcheck-server-1.0-12.RSS3.i686"},
		{"rpm -q rs-rsbav", "rs-rsbav-3.0.1-4.RSS3.i686"},
		{"ntpstat", "10.76.1.10"},
		{"ntpq -p", ".GPS."},
		{"iptables -L -n", "10.76.0.0/16"},
		{"iptables -S", "--dport 22"},
		{"cat /etc/fstab", "vg_redstar-lv_root"},
		{"cat /etc/inittab", "id:3:initdefault:"},
		{"cat /etc/sysconfig/i18n", "ko_KP.UTF-8"},
		{"cat /etc/opprc.conf", "KCC-KAESONG-SRV01"},
		{"cat /etc/rsbav/rsbav.conf", "KCC-20261115"},
		{"cat /boot/grub/grub.conf", "Red Star OS 3.0 Server"},
		{"lsmod", "rtscan"},
		{"pvs", "vg_redstar"},
		{"lvs", "lv_root"},
		{"ps aux", "/usr/sbin/opprc -d /dev/res"},
		{"dmesg", "Red Star real-time file monitor"},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}
}

func TestRedStarBannerAndJucheYear(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.76.3.15"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	banner := e.LoginBanner(now)
	for _, want := range []string{"Last login:", "조선콤퓨터쎈터", "주체115(2026)년", "광명망", "rtscan"} {
		if !strings.Contains(banner, want) {
			t.Errorf("banner missing %q:\n%s", want, banner)
		}
	}
	if !strings.HasPrefix(banner, "Last login:") {
		t.Errorf("Last login should precede MOTD, got:\n%s", banner)
	}
	if strings.Contains(banner, ":00:00 ") {
		t.Errorf("Last login timestamp should not mirror exact login minute/second:\n%s", banner)
	}
	if got := e.Prompt("root", "/root"); got != "[root@kaesong-srv01 ~]# " {
		t.Errorf("Prompt(root) = %q", got)
	}
}

func TestRedStarRootFSAndCPUInfoAccuracy(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf

	if code := sh.RunCommand(context.Background(), "ls /"); code != 0 {
		t.Fatalf("ls / exit=%d stderr=%q", code, errBuf.String())
	}
	rootListing := outBuf.String()
	for _, dir := range []string{"lib", "lost+found", "media", "mnt"} {
		if !strings.Contains("\n"+rootListing, "\n"+dir+"\n") {
			t.Errorf("ls / missing %q:\n%s", dir, rootListing)
		}
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "cat /proc/cpuinfo | head -30"); code != 0 {
		t.Fatalf("cat /proc/cpuinfo | head -30 exit=%d stderr=%q", code, errBuf.String())
	}
	cpuHead := outBuf.String()
	for _, want := range []string{
		"siblings\t: 12",
		"cpu cores\t: 6",
		"apicid\t\t: 0",
		"initial apicid\t: 0",
		"fpu\t\t: yes",
		"fpu_exception\t: yes",
		"cpuid level\t: 13",
		"wp\t\t: yes",
		"clflush size\t: 64",
		"cache_alignment\t: 64",
		"address sizes\t: 46 bits physical, 48 bits virtual",
		"power management:",
		"lahf_lm",
	} {
		if !strings.Contains(cpuHead, want) {
			t.Errorf("/proc/cpuinfo head -30 missing %q:\n%s", want, cpuHead)
		}
	}
	if strings.Count(cpuHead, "bogomips") != 1 {
		t.Errorf("head -30 should contain 1 full CPU stanza (not 2), got %d bogomips lines:\n%s",
			strings.Count(cpuHead, "bogomips"), cpuHead)
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "ls -lh $(which ls)"); code != 0 || !strings.Contains(outBuf.String(), "110K") { // 112056 bytes, rounded up
		t.Errorf("ls -lh $(which ls) = %d %q %q, want 110K", code, outBuf.String(), errBuf.String())
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "lscpu"); code != 0 || strings.Contains(outBuf.String(), "Model name:") {
		t.Errorf("RHEL 6 lscpu should not print Model name: %q", outBuf.String())
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "w"); code != 0 || strings.Contains(outBuf.String(), "pts/0") || !strings.Contains(outBuf.String(), " 0 users") {
		t.Errorf("non-PTY w = %d %q %q, want 0 users and no pts/0", code, outBuf.String(), errBuf.String())
	}

	userFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "kcc", Group: "kcc"}
	userSh := shell.New(userFS, 1201, "/home/kcc", e.InitialEnv("kcc"))
	userSh.Cmds = e.Commands()
	outBuf.Reset()
	errBuf.Reset()
	userSh.Stdout, userSh.Stderr = &outBuf, &errBuf
	if code := userSh.RunCommand(context.Background(), `echo -e "old\nnew\nnew" | passwd | bash`); code == 0 || !strings.Contains(errBuf.String(), "Changing: command not found") {
		t.Errorf("non-TTY passwd|bash = %d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
}

func TestFallbackLastLoginDoesNotTrackConnection(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	first, _, _ := strings.Cut(e.LoginBanner(now), "\n")
	next, _, _ := strings.Cut(e.LoginBanner(now.Add(53*time.Minute)), "\n")
	if first != next {
		t.Fatalf("last login changed with connection: %q -> %q", first, next)
	}
}

func TestRedStarCheckELFAndBaseTreePreservation(t *testing.T) {
	base := map[string]*vfs.Node{
		"/etc/redstar-release": {Mode: 0o644, Owner: "root", Group: "root", Data: []byte("custom-iso-release\n"), Size: 19},
		"/bin/ls":              {Mode: 0o755, Owner: "root", Group: "root", Data: []byte("\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x03\x00real"), Size: 112056},
	}
	e, err := New(base, Config{})
	if err != nil {
		t.Fatalf("New(base): %v", err)
	}
	if msg := e.CheckELF([]byte("\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x03\x00"), "./i386bin"); msg != "" {
		t.Errorf("CheckELF(EM_386) = %q, want empty", msg)
	}
	if msg := e.CheckELF([]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x3e\x00"), "./amd64bin"); !strings.Contains(msg, "cannot execute binary file") {
		t.Errorf("CheckELF(EM_X86_64) = %q, want cannot execute binary file", msg)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	if got, err := fsys.ReadFile("/etc/redstar-release"); err != nil || string(got) != "custom-iso-release\n" {
		t.Errorf("/etc/redstar-release = %q (%v), want preserved base tree release", string(got), err)
	}
	if _, err := fsys.Stat("/usr/bin/ls"); err == nil {
		t.Errorf("/usr/bin/ls stub should not be synthesized when /bin/ls exists in base tree")
	}
	if tmpNode, err := fsys.Stat("/tmp"); err != nil || tmpNode.Mode&0o777 != 0o777 || tmpNode.Mode&(1<<20) == 0 {
		t.Errorf("/tmp mode = %v (%v), want sticky 01777", tmpNode, err)
	}
	if _, err := fsys.Stat("/etc/rc.d/rc3.d/S60geoserver"); err != nil {
		t.Errorf("/etc/rc.d/rc3.d/S60geoserver symlink broken: %v", err)
	}
	if pw, err := fsys.ReadFile("/etc/passwd"); err != nil || !strings.Contains(string(pw), "\nntp:") {
		t.Errorf("/etc/passwd missing ntp user (%v)", err)
	}

	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout, sh.Stderr = &outBuf, &errBuf

	if code := sh.RunCommand(context.Background(), "rpm --version"); code != 0 || !strings.Contains(outBuf.String(), "RPM version 4.8.0") {
		t.Errorf("rpm --version = %d %q", code, outBuf.String())
	}
	outBuf.Reset()
	if code := sh.RunCommand(context.Background(), "rpm -q kernel redstar-release-server"); code != 0 ||
		!strings.Contains(outBuf.String(), "kernel-2.6.32-201305.RSS3.i686") ||
		!strings.Contains(outBuf.String(), "redstar-release-server-1.0.0-0.RSS3.noarch") {
		t.Errorf("rpm -q multi = %d %q", code, outBuf.String())
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "sshd -V"); code != 0 || !strings.Contains(errBuf.String(), "OpenSSL 1.0.0-fips") {
		t.Errorf("sshd -V = %d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "ssh -V"); code != 0 || !strings.Contains(errBuf.String(), "OpenSSL 1.0.0-fips") {
		t.Errorf("ssh -V = %d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	outBuf.Reset()
	if code := sh.RunCommand(context.Background(), "who"); code != 0 || outBuf.String() != "" {
		t.Errorf("non-PTY who = %d %q, want empty", code, outBuf.String())
	}
	// utmp records pty sessions, so an interactive login sees itself.
	for _, cmd := range []string{"w", "who"} {
		outBuf.Reset()
		errBuf.Reset()
		sh.TTY = nopTTY{}
		sh.Run(context.Background(), cmd)
		if stdout := outBuf.String(); sh.Status != 0 || errBuf.String() != "" ||
			!strings.Contains(stdout, "root     pts/0") || !strings.Contains(stdout, "10.76.3.2") {
			t.Errorf("interactive %s = %d out=%q err=%q", cmd, sh.Status, stdout, errBuf.String())
		}
	}
	sh.TTY = nil
	outBuf.Reset()
	errBuf.Reset()
	// procps 3.2.8 uptime has no getopt: any option but -V prints usage.
	if code := sh.RunCommand(context.Background(), "uptime -p"); code != 1 || outBuf.String() != "" ||
		errBuf.String() != "usage: uptime [-V]\n    -V    display version\n" {
		t.Errorf("uptime -p = %d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	// EL6 leaves kernel.dmesg_restrict at 0, so any user may read the kernel log.
	outBuf.Reset()
	errBuf.Reset()
	fsys.User = "ntp"
	if code := sh.RunCommand(context.Background(), "dmesg"); code != 0 || !strings.Contains(outBuf.String(), "rtscan") {
		t.Errorf("non-root dmesg = %d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	fsys.User = "root"
	outBuf.Reset()
	if code := sh.RunCommand(context.Background(), "netstat -tlnp"); code != 0 || strings.Contains(outBuf.String(), "tcp6") {
		t.Errorf("RHEL 6 netstat -tlnp should not print tcp6: %q", outBuf.String())
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "java -version"); code != 0 || strings.Contains(errBuf.String(), "64-Bit") {
		t.Errorf("i686 java -version should not say 64-Bit: %q", errBuf.String())
	}
	// Verify crontab uses EL6 /var/spool/cron/<user>.
	if err := fsys.WriteFile("/var/spool/cron/root", []byte("0 2 * * * /home/ops/scripts/pg-backup.sh\n"), 0o600, false); err != nil {
		t.Fatalf("seed cron: %v", err)
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "crontab -l"); code != 0 || !strings.Contains(outBuf.String(), "pg-backup.sh") {
		t.Errorf("crontab -l = %d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}

// TestRedStarISOBinaryLayout boots the persona on the EL6 layout the real
// ISO has, where lspci and fuser live in /sbin and lsusb in /usr/sbin, and
// checks those paths run natively without a stray /usr/bin stub.
func TestRedStarISOBinaryLayout(t *testing.T) {
	elf := []byte{0x7f, 'E', 'L', 'F', 0x01, 0x01, 0x01, 0x00}
	bin := func() *vfs.Node {
		return &vfs.Node{Mode: 0o755, Owner: "root", Group: "root", Source: bytes.NewReader(elf), Size: int64(len(elf))}
	}
	base := map[string]*vfs.Node{
		"/":               {Mode: 0o755 | fs.ModeDir},
		"/sbin":           {Mode: 0o755 | fs.ModeDir},
		"/usr":            {Mode: 0o755 | fs.ModeDir},
		"/usr/sbin":       {Mode: 0o755 | fs.ModeDir},
		"/sbin/lspci":     bin(),
		"/sbin/fuser":     bin(),
		"/usr/sbin/lsusb": bin(),
	}
	e, err := New(base, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "oracle", Group: "oinstall"}
	for _, stub := range []string{"/usr/bin/lspci", "/usr/bin/lsusb", "/usr/bin/fuser"} {
		if _, err := fsys.Stat(stub); err == nil {
			t.Errorf("%s exists, but EL6 ships it only under sbin", stub)
		}
	}
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/tmp", e.InitialEnv("oracle"))
	sh.Cmds = e.Commands()
	sh.Stdout, sh.Stderr = &out, &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}
	for cmd, want := range map[string]string{
		"lspci | grep VGA | cut -f5- -d ' '": "Matrox Electronics Systems Ltd. MGA G200e [Pilot] ServerEngines (SEP1) (rev 02)\n",
		"/sbin/lspci -n":                     "06:00.0 0300: 102b:0522 (rev 02)",
		"lspci":                              "00:01.0 PCI bridge: Intel Corporation Device 0e02 (rev 04)",
		"lspci | wc -l":                      "48\n",
		"lspci -k | grep -c 'driver in use: ast\\|mgag200'; true": "0\n",
		"lspci -k | grep -A1 I350 | head -n 2":                    "Kernel driver in use: igb",
		"/usr/sbin/lsusb":                                         "Bus 001",
		"echo $PATH":                                              "/usr/local/bin:/bin:/usr/bin:/usr/local/sbin:/usr/sbin:/sbin:",
		"cat /sys/class/net/eth0/address":                         "a0:36:9f:",
		"cat /sys/class/net/eth1/operstate":                       "down\n",
		"cat /proc/modules":                                       "dca 4772 2 ioatdma,igb, Live",
	} {
		out.Reset()
		errBuf.Reset()
		sh.RunCommand(t.Context(), cmd)
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s = %q (stderr %q), want %q", cmd, out.String(), errBuf.String(), want)
		}
	}
}
