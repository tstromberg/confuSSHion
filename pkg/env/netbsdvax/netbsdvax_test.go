package netbsdvax

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestNetBSDVaxCommandsLLMFree(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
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
		{"uname -m", "vax"},
		{"uname -a", "NetBSD vaxstation-01 10.1"},
		{"sysctl hw.model", "VAXstation 4000/90"},
		{"sysctl -w kern.hostname=vax2 && sysctl -n kern.hostname", "vax2"},
		{"dmesg", "KA49, NVAX"},
		{"cat /var/run/dmesg.boot", "KA49, NVAX"},
		{"ifconfig", "le0:"},
		{"ifconfig -l", "le0 lo0"},
		{"ifconfig le0", "10.10.4.90"},
		{"netstat -rn", "default"},
		{"netstat -in", "08:00:2b:3c:49:10"},
		{"npfctl show", "group \"external\" on le0"},
		{"pkg_info", "pkgin-23.8.1"},
		{"service cron status", "pid 388"},
		{"id -u", "0"},
		{"id -un", "root"},
		{"df -h | head -n 2 | awk 'FNR == 2 {print $2;}'", "912M"},
		{"ps aux", "/sbin/init"},
		{"ls -l /netbsd /boot /dev/null /etc/rc.d/sshd", "/netbsd"},
		{"cat </dev/null >/dev/null 2>&1 && echo ok", "ok"},
	}
	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		code := sh.RunCommand(context.Background(), tc.cmd)
		if code != 0 || !strings.Contains(outBuf.String(), tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, outBuf.String(), errBuf.String(), tc.want)
		}
	}

	// ifconfig le0 must NOT include lo0; unknown interface must error.
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "ifconfig le0"); code != 0 || strings.Contains(outBuf.String(), "lo0:") {
		t.Errorf("ifconfig le0 leaked lo0: code=%d out=%q", code, outBuf.String())
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "ifconfig eth0"); code == 0 || !strings.Contains(errBuf.String(), "Device not configured") {
		t.Errorf("ifconfig eth0: code=%d stderr=%q", code, errBuf.String())
	}

	// NetBSD 10 which(1) is silent when a command is missing and exits 3.
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "which apt"); code != 3 || outBuf.String() != "" || errBuf.String() != "" {
		t.Errorf("which apt = %d out=%q err=%q, want 3 silent", code, outBuf.String(), errBuf.String())
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(context.Background(), "top -b -n 1 | head -1"); code != 0 || strings.Count(outBuf.String(), ":") < 5 {
		t.Errorf("top header missing trailing wall clock: %d %q", code, outBuf.String())
	}
	if banner := e.LoginBanner(time.Now()); !strings.Contains(banner, " on pts/0\n") {
		t.Errorf("NetBSD LoginBanner missing tty suffix: %q", banner)
	}

	// Verify /netbsd has realistic kernel size and /bin/sh has realistic binary size (> 10 KB).
	if st, err := fsys.Stat("/netbsd"); err != nil || st.Size < 1000000 {
		t.Errorf("/netbsd stat = %v, %v", st, err)
	}
	if st, err := fsys.Stat("/bin/sh"); err != nil || st.Size < 10000 {
		t.Errorf("/bin/sh stat = %v, %v", st, err)
	}

	// Verify VAX ELF accepted and x86_64 ELF rejected with NetBSD sh message.
	makeELF := func(class elf.Class, machine elf.Machine) []byte {
		buf := make([]byte, 24)
		copy(buf[0:4], "\x7fELF")
		buf[4] = byte(class)
		buf[5] = byte(elf.ELFDATA2LSB)
		binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
		return buf
	}
	if msg := e.CheckELF(makeELF(elf.ELFCLASS32, elf.EM_VAX), "./vaxbin"); msg != "" {
		t.Errorf("VAX ELF rejected: %q", msg)
	}
	if msg := e.CheckELF(makeELF(elf.ELFCLASS64, elf.EM_X86_64), "./x86bin"); !strings.Contains(msg, "Cannot execute ELF binary") {
		t.Errorf("x86_64 ELF msg = %q", msg)
	}
}

func TestNetBSDVaxStorageConsistency(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}

	// Verify /dev nodes and /etc/fstab tmpfs entry.
	for _, blk := range []string{"/dev/sd0a", "/dev/sd0b", "/dev/sd0c"} {
		if st, stErr := fsys.Stat(blk); stErr != nil || st.Mode&fs.ModeDevice == 0 || st.Mode&fs.ModeCharDevice != 0 {
			t.Errorf("%s missing or not block device: st=%v err=%v", blk, st, stErr)
		}
	}
	for _, raw := range []string{"/dev/rsd0a", "/dev/rsd0b", "/dev/rsd0c", "/dev/scsibus0"} {
		if st, stErr := fsys.Stat(raw); stErr != nil || st.Mode&fs.ModeCharDevice == 0 {
			t.Errorf("%s missing or not char device: st=%v err=%v", raw, st, stErr)
		}
	}
	if _, fErr := fsys.Stat("/sbin/fdisk"); fErr == nil {
		t.Errorf("NetBSD/vax should NOT seed x86 /sbin/fdisk")
	}
	if _, hasFdisk := e.Commands()["/sbin/fdisk"]; hasFdisk {
		t.Errorf("NetBSD/vax Commands() should NOT register /sbin/fdisk")
	}

	fstab, err := fsys.ReadFile("/etc/fstab")
	if err != nil {
		t.Fatalf("ReadFile(/etc/fstab): %v", err)
	}
	if !strings.Contains(string(fstab), "tmpfs\t/tmp\ttmpfs\trw,-m=1777,-s=16M") {
		t.Errorf("/etc/fstab missing tmpfs entry: %q", string(fstab))
	}

	run := func(user, cmd string) (string, string, int) {
		usr, _ := e.LookupPersonaUser(user)
		userFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: usr.Name, Group: usr.Group}
		var outBuf, errBuf bytes.Buffer
		sh := shell.New(userFS, 1200, usr.Home, e.InitialEnv(usr.Name))
		sh.Cmds = e.Commands()
		sh.Stdout = &outBuf
		sh.Stderr = &errBuf
		rc := sh.RunCommand(t.Context(), cmd)
		return outBuf.String(), errBuf.String(), rc
	}

	checks := []struct {
		user    string
		cmd     string
		wantOut []string
		wantErr string
		code    int
	}{
		{"root", "dmesg", []string{"scsibus0 at asc0: 8 targets, 8 luns per target", "2570 cyl, 14 head, 57 sec, 512 bytes/sect x 2050860 sectors"}, "", 0},
		{"root", "sysctl hw.disknames", []string{"hw.disknames = sd0"}, "", 0},
		{"root", "top", []string{"Swap: 89M Total, 89M Free"}, "", 0},
		{"root", "disklabel sd0", []string{"disk: RZ26", "cylinders: 2570", "tracks/cylinder: 14", "sectors/track: 57", "total sectors: 2050860", "1868118", "182742", "2050860"}, "", 0},
		{"root", "disklabel -h sd0", []string{"912M", "89M", "1001M"}, "", 0},
		{"root", "dkctl sd0 getcache", []string{"/dev/rsd0c: read cache enabled"}, "", 0},
		{"root", "dkctl sd0 listwedges", []string{"/dev/rsd0c: no wedges configured"}, "", 0},
		{"root", "swapctl -l", []string{"/dev/sd0b", "182742"}, "", 0},
		{"root", "swapctl -lk", []string{"1K-blocks", "91371"}, "", 0},
		{"root", "swapctl -lh", []string{"/dev/sd0b", "89M"}, "", 0},
		{"root", "swapctl -sh", []string{"total: 89M allocated, 0B used, 89M available"}, "", 0},
		{"root", "drvctl -lt", []string{"mainbus0", "vsbus0", "asc0", "scsibus0", "sd0"}, "", 0},
		{"root", "pstat -s", []string{"/dev/sd0b", "182742"}, "", 0},
		{"root", "pstat -T", []string{"0M/89M swap space"}, "", 0},
		{"root", "umount /", nil, "Device busy", 1},
		{"ops", "umount /", nil, "Operation not permitted", 1},
		{"root", "df -k", []string{"1K-blocks", "/dev/sd0a", "933888"}, "", 0},
		{"root", "df -h /tmp", []string{"tmpfs", "16M", "/tmp"}, "", 0},
		{"root", "mount", []string{"/dev/sd0a on / type ffs", "tmpfs on /tmp type tmpfs"}, "", 0},
	}
	for _, tc := range checks {
		out, errOut, rc := run(tc.user, tc.cmd)
		if rc != tc.code {
			t.Errorf("%s (%s): code=%d want=%d out=%q err=%q", tc.cmd, tc.user, rc, tc.code, out, errOut)
		}
		for _, w := range tc.wantOut {
			if !strings.Contains(out, w) {
				t.Errorf("%s (%s): out=%q missing %q", tc.cmd, tc.user, out, w)
			}
		}
		if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
			t.Errorf("%s (%s): err=%q missing %q", tc.cmd, tc.user, errOut, tc.wantErr)
		}
	}
}

func TestNetBSDVaxLoginBannerAndMOTD(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.99.4.90"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	wantMOTD := "NetBSD 10.1 (GENERIC) #0: Mon Dec 16 13:08:11 UTC 2024\n\nWelcome to NetBSD!\n"
	if e.MOTD != wantMOTD {
		t.Errorf("MOTD = %q, want %q", e.MOTD, wantMOTD)
	}
	if strings.Contains(e.MOTD, "VAXstation") {
		t.Errorf("MOTD must not contain non-stock hardware line: %q", e.MOTD)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	gotMOTD, err := fsys.ReadFile("/etc/motd")
	if err != nil || string(gotMOTD) != wantMOTD {
		t.Errorf("/etc/motd = %q, %v", string(gotMOTD), err)
	}
	now := time.Date(2026, 12, 5, 15, 30, 0, 0, time.UTC)
	wantBanner := "Last login: " + e.BootTime.UTC().Add(-(7*time.Hour + 23*time.Minute + 41*time.Second)).Format("Mon Jan _2 15:04:05 2006") + " from 10.99.4.2 on pts/0\n" + wantMOTD
	if got := e.LoginBanner(now); got != wantBanner {
		t.Errorf("LoginBanner = %q, want %q", got, wantBanner)
	}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	// utmp records only pty sessions: w and who see an interactive login,
	// not a non-interactive exec.
	if rc := sh.RunCommand(t.Context(), "who"); rc != 0 || outBuf.String() != "" {
		t.Errorf("non-interactive who rc=%d out=%q, want empty", rc, outBuf.String())
	}
	outBuf.Reset()
	if rc := sh.RunCommand(t.Context(), "w"); rc != 0 || strings.Contains(outBuf.String(), "10.99.4.2") ||
		!strings.Contains(outBuf.String(), " 0 users, load averages: ") {
		t.Errorf("non-interactive w rc=%d out=%q, want 0 users and no session", rc, outBuf.String())
	}
	for _, cmd := range []string{"who", "w"} {
		outBuf.Reset()
		errBuf.Reset()
		sh.TTY = nopTTY{}
		sh.Run(t.Context(), cmd)
		if sh.Status != 0 || !strings.Contains(outBuf.String(), "10.99.4.2") {
			t.Errorf("interactive %s rc=%d out=%q err=%q, want 10.99.4.2", cmd, sh.Status, outBuf.String(), errBuf.String())
		}
	}
	outBuf.Reset()
	errBuf.Reset()
	if rc := sh.RunCommand(t.Context(), "uptime -p"); rc != 1 || errBuf.String() != "uptime: unknown option -- p\nusage: uptime\n" {
		t.Errorf("uptime -p rc=%d err=%q, want unknown option", rc, errBuf.String())
	}
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}

func TestNetBSDResolvesNumericTarballOwners(t *testing.T) {
	base := map[string]*vfs.Node{
		"/":       {Mode: fs.ModeDir | 0o755, Owner: "0", Group: "0"},
		"/bin":    {Mode: fs.ModeDir | 0o755, Owner: "0", Group: "0"},
		"/bin/ls": {Mode: 0o555, Owner: "0", Group: "0", Size: 24576},
	}
	e, err := New(base, Config{Hostname: "vaxstation-01"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	if rc := sh.RunCommand(t.Context(), "ls -lh /bin/ls"); rc != 0 {
		t.Fatalf("ls -lh /bin/ls rc=%d err=%q", rc, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "root") || !strings.Contains(outBuf.String(), "wheel") {
		t.Errorf("ls -lh /bin/ls still shows numeric UID/GID: %q", outBuf.String())
	}
}

func TestNetBSDVaxConsistencyAudit(t *testing.T) {
	e, err := New(nil, Config{IPv4: "10.99.4.90", Gateway: "10.99.4.1"})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected LLM fallback for %q", p.Path)
		return 127
	}
	runCmd := func(s *shell.Shell, ob, eb *bytes.Buffer, cmd string) (int, string, string) {
		ob.Reset()
		eb.Reset()
		c := s.RunCommand(t.Context(), cmd)
		return c, ob.String(), eb.String()
	}

	// Custom subnet propagates to ifconfig broadcast, route, and netstat -in (no stale 10.10.4).
	for _, tc := range []struct{ cmd, want string }{
		{"ifconfig le0", "broadcast 10.99.4.255"},
		{"netstat -rn", "10.99.4/24"},
		{"netstat -in", "10.99.4/24"},
		{"last", "10.99.4.2"},
		{"perl -v", "5.40.0"},
		{"pkg_info apache", "apache-2.4.62"},
	} {
		code, stdout, stderr := runCmd(sh, &outBuf, &errBuf, tc.cmd)
		if code != 0 || stderr != "" || !strings.Contains(stdout, tc.want) {
			t.Errorf("%q => code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, stdout, stderr, tc.want)
		}
		if strings.Contains(stdout, "10.10.4") {
			t.Errorf("%q leaked default subnet 10.10.4:\n%s", tc.cmd, stdout)
		}
	}

	// Referenced system binaries exist in VFS.
	for _, bin := range []string{
		"/sbin/nologin", "/sbin/init", "/usr/bin/last", "/usr/sbin/syslogd", "/usr/sbin/cron",
		"/usr/libexec/sftp-server", "/usr/libexec/getty", "/usr/pkg/bin/perl",
	} {
		if _, statErr := fsys.Stat(bin); statErr != nil {
			t.Errorf("missing %s: %v", bin, statErr)
		}
	}

	// parseUsers resolves real primary group from /etc/group (e.g. www -> www, operator -> operator).
	if u, ok := e.LookupPersonaUser("www"); !ok || u.Group != "www" {
		t.Errorf("LookupPersonaUser(www) = %+v, %v; want group www", u, ok)
	}
	if u, ok := e.LookupPersonaUser("operator"); !ok || u.Group != "operator" {
		t.Errorf("LookupPersonaUser(operator) = %+v, %v; want group operator", u, ok)
	}

	// pkg_info missing package returns exit 1.
	if code, _, stderr := runCmd(sh, &outBuf, &errBuf, "pkg_info nosuchpkg"); code != 1 || !strings.Contains(stderr, "can't find package") {
		t.Errorf("pkg_info nosuchpkg => code=%d stderr=%q", code, stderr)
	}

	// Non-root privilege checks for sysctl -w, npfctl, and pkgin.
	nrFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "ops", Group: "users"}
	var nrOut, nrErr bytes.Buffer
	nrSh := shell.New(nrFS, 1201, "/home/ops", e.InitialEnv("ops"))
	nrSh.Cmds = e.Commands()
	nrSh.Stdout = &nrOut
	nrSh.Stderr = &nrErr

	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "sysctl -w kern.hostname=evil"); code != 1 || !strings.Contains(stderr, "Operation not permitted") {
		t.Errorf("non-root sysctl -w => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "npfctl show"); code != 1 || !strings.Contains(stderr, "Permission denied") {
		t.Errorf("non-root npfctl show => code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runCmd(nrSh, &nrOut, &nrErr, "pkgin install vim"); code != 1 || !strings.Contains(stderr, "enough rights") {
		t.Errorf("non-root pkgin install => code=%d stderr=%q", code, stderr)
	}
	if code, stdout, _ := runCmd(nrSh, &nrOut, &nrErr, "pkgin list"); code != 0 || !strings.Contains(stdout, "apache-2.4.62") {
		t.Errorf("non-root pkgin list => code=%d stdout=%q", code, stdout)
	}
}
