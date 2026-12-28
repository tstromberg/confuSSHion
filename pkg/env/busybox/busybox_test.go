package busybox

import (
	"bytes"
	"context"
	"debug/elf"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}

func TestBusyBoxDispatchAndCommands(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	nodes := map[string]*vfs.Node{
		"/":     {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now},
		"/bin":  {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now},
		"/sbin": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now},
		"/dev":  {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now},
		"/etc":  {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now},
		"/root": {Mode: fs.ModeDir | 0o700, Owner: "root", Group: "root", MTime: now},
		"/tmp":  {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Owner: "root", Group: "root", MTime: now},
		"/etc/passwd": {
			Mode: 0o644, Owner: "root", Group: "root", MTime: now,
			Data: []byte("root:x:0:0:root:/root:/bin/sh\nadmin:x:0:0:Admin:/root:/bin/sh\n"),
		},
		"/bin/busybox": {
			Mode: 0o755, Owner: "root", Group: "root", MTime: now,
			Source: &PaddedReader{Header: ELFHeader(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.EM_ARM), Size: 4096},
			Size:   4096,
		},
	}
	SeedDevices(nodes, now, 3)
	SeedSymlinks(nodes, now, []string{"sh", "ls", "cat", "uname", "hostname", "uptime", "free", "ps", "top", "pidof", "id", "who"}, []string{"reboot"})

	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatalf("NewBase: %v", err)
	}
	users := ParseUsers(nodes)
	if len(users) != 2 || users[0].Name != "root" || users[1].Name != "admin" {
		t.Fatalf("ParseUsers = %+v", users)
	}

	cfg := &Config{
		Version:       "1.20.2",
		BuildDate:     "2018-04-12 10:15:32 CST",
		Hostname:      "hi3520d",
		KernelRelease: "3.0.8",
		KernelVersion: "#12 SMP Thu Apr 12 10:12:41 CST 2018",
		Machine:       "armv7l",
		IPv4:          "192.168.1.10",
		Gateway:       "192.168.1.1",
		BootTime:      time.Now().UTC().Add(-48 * time.Hour),
		Load:          [3]float64{0.15, 0.12, 0.08},
		Applets:       []string{"ash", "free", "id", "ps", "sh", "uname"},
		Mem: Memory{
			TotalKB: 65536, UsedKB: 42100, FreeKB: 23436, BuffersKB: 4096, CachedKB: 12000,
		},
		Processes: []Process{
			{PID: 1, PPID: 0, User: "root", VSZ: 1200, Stat: "S", Cmd: "init", Args: "init"},
			{PID: 200, PPID: 1, User: "root", VSZ: 18400, Stat: "S", Cmd: "Sofia", Args: "/usr/bin/Sofia"},
		},
		LookupUser: func(name string) (env.User, bool) {
			for _, u := range users {
				if u.Name == name {
					return u, true
				}
			}
			return env.User{}, false
		},
		DropbearVersion: "Dropbear v2015.67",
	}

	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 900, "/root", map[string]string{"PATH": "/sbin:/bin:/usr/bin:/usr/sbin"})
	sh.Cmds = BaseCommands(cfg)
	sh.Stdout = &out
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected unknown fallback for %q", p.Path)
		return 127
	}

	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{"busybox", "BusyBox v1.20.2"},
		{"busybox --list", "uname\n"},
		{"busybox --list-full", "bin/uname\n"},
		{"/bin/busybox uname -a", "Linux hi3520d 3.0.8 #12 SMP Thu Apr 12 10:12:41 CST 2018 armv7l"},
		{"uname -m", "armv7l"},
		{"hostname", "hi3520d"},
		{"free", "65536"},
		{"free -m", "64"},
		{"free -b", "67108864"},
		{"uptime", "load average: "},
		{"ps", "/usr/bin/Sofia"},
		{"top", "Load average: "},
		{"pidof Sofia", "200"},
		{"id", "uid=0(root)"},
	} {
		out.Reset()
		errBuf.Reset()
		code := sh.RunCommand(t.Context(), tc.cmd)
		if code != 0 || errBuf.String() != "" || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, out.String(), errBuf.String(), tc.want)
		}
	}

	// Unknown applet returns 127 and authentic "<applet>: applet not found".
	out.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(t.Context(), "/bin/busybox HISILICON"); code != 127 || !strings.Contains(errBuf.String(), "HISILICON: applet not found") {
		t.Errorf("/bin/busybox HISILICON => code=%d err=%q, want 127 + applet not found", code, errBuf.String())
	}

	// CheckELF validates 32-bit LE ARM and rejects x86_64.
	armELF := ELFHeader(elf.ELFCLASS32, elf.ELFDATA2LSB, elf.EM_ARM)
	if msg := CheckELF(armELF, "./arm", elf.ELFCLASS32, elf.ELFDATA2LSB, elf.EM_ARM); msg != "" {
		t.Errorf("valid ARM ELF rejected: %q", msg)
	}
	x86ELF := ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_X86_64)
	if msg := CheckELF(x86ELF, "./x86", elf.ELFCLASS32, elf.ELFDATA2LSB, elf.EM_ARM); !strings.Contains(msg, "Exec format error") {
		t.Errorf("x86 ELF error = %q, want Exec format error", msg)
	}

	// BusyBox ls uses fixed-width columns and concise BusyBox missing-file errors.
	out.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(t.Context(), "ls -lh /bin/uname"); code != 0 || errBuf.String() != "" ||
		!strings.Contains(out.String(), "lrwxrwxrwx    1 root     root             7 ") {
		t.Errorf("ls -lh /bin/uname => code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(t.Context(), "ls /nope"); code != 1 || errBuf.String() != "ls: /nope: No such file or directory\n" {
		t.Errorf("ls /nope => code=%d err=%q, want 1 + BusyBox format", code, errBuf.String())
	}

	// BusyBox cat reports EISDIR at read() time ("cat: read error: Is a directory")
	// and BusyBox ash reports Permission denied (126) when executing a directory.
	sh.Dialect = shell.DialectBusyBox
	out.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(t.Context(), "cat /bin"); code != 1 || errBuf.String() != "cat: read error: Is a directory\n" {
		t.Errorf("cat /bin => code=%d err=%q, want 1 + BusyBox read error", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(t.Context(), "cat /nope"); code != 1 || errBuf.String() != "cat: can't open '/nope': No such file or directory\n" {
		t.Errorf("cat /nope => code=%d err=%q, want 1 + BusyBox can't open", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(t.Context(), "./"); code != 126 || !strings.HasSuffix(errBuf.String(), "./: Permission denied\n") {
		t.Errorf("./ => code=%d err=%q, want 126 + Permission denied", code, errBuf.String())
	}

	// BusyBox who omits rows without a PTY and prints 12-char TIME (no seconds) with a PTY.
	out.Reset()
	errBuf.Reset()
	if code := sh.RunCommand(t.Context(), "who"); code != 0 || out.String() != "" || errBuf.String() != "" {
		t.Errorf("non-PTY who => code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	sh.TTY = nopTTY{}
	sh.Login = time.Date(2026, time.December, 10, 1, 37, 29, 0, time.UTC)
	out.Reset()
	errBuf.Reset()
	sh.Run(t.Context(), "who")
	if sh.Status != 0 || errBuf.String() != "" ||
		!strings.Contains(out.String(), "Dec 10 01:37 ") || strings.Contains(out.String(), "01:37:29") {
		t.Errorf("TTY who => code=%d out=%q err=%q, want Dec 10 01:37 without seconds", sh.Status, out.String(), errBuf.String())
	}
}

func TestTopVSZ(t *testing.T) {
	for kb, want := range map[int]string{1380: " 1380", 99999: "99999", 100000: "97.6m", 1421680: "1388m", 104857600: " 100g"} {
		if got := topVSZ(kb); got != want {
			t.Errorf("topVSZ(%d) = %q, want %q", kb, got, want)
		}
	}
}

type textSite struct{}

func (textSite) Respond(*http.Request, []byte, webapp.Runner) webapp.Response {
	return webapp.Response{Status: http.StatusOK, Body: []byte("fixture\n")}
}

func TestBusyBox122WgetDownloadOutput(t *testing.T) {
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
	})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 500, "/", nil)
	cfg := &Config{
		Version: "1.22.1", BuildDate: "2020-03-19 14:18:02 CST",
		Sites: []webapp.Site{{Port: 80, App: textSite{}}},
	}
	var out, stderr bytes.Buffer
	wget := BaseCommands(cfg)["/bin/wget"]
	code := wget(t.Context(), &shell.Proc{
		Sh: sh, Stdout: &out, Stderr: &stderr, Args: []string{"wget", "http://localhost/readme.txt"},
	})
	if code != 0 || out.Len() != 0 || stderr.String() != "Connecting to localhost (127.0.0.1:80)\n" {
		t.Errorf("wget => code=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}
	if data, err := fsys.ReadFile("/readme.txt"); err != nil || string(data) != "fixture\n" {
		t.Errorf("download = %q, %v", data, err)
	}

	// Connecting to the host's own IPv4 literal must echo that IP, not 127.0.0.1.
	cfg.IPv4 = "192.168.1.1"
	out.Reset()
	stderr.Reset()
	wget = BaseCommands(cfg)["/bin/wget"]
	code = wget(t.Context(), &shell.Proc{
		Sh: sh, Stdout: &out, Stderr: &stderr, Args: []string{"wget", "-O-", "http://192.168.1.1/readme.txt"},
	})
	if code != 0 || stderr.String() != "Connecting to 192.168.1.1 (192.168.1.1:80)\n" {
		t.Errorf("wget IP literal => code=%d stderr=%q", code, stderr.String())
	}
}

func TestBusyBoxTopReflectsWorkloadCPU(t *testing.T) {
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
	})
	if err != nil {
		t.Fatal(err)
	}
	over := vfs.NewOverlay(nil)
	over.Workload = vfs.NewWorkload(vfs.WorkloadSpec{
		User:        "root",
		Command:     "/bin/busybox gzip -c",
		Workers:     4,
		CPUs:        4,
		WorkerCPU:   80,
		WorkerRSSKB: 2048,
	}, time.Now())
	fsys := &vfs.FS{Base: base, Over: over, User: "root", Group: "root"}
	sh := shell.New(fsys, 500, "/", nil)
	cfg := &Config{
		Version:       "1.36.1",
		BootTime:      time.Now().Add(-time.Hour),
		TopCPUSummary: "CPU:   0% usr   1% sys   0% nic  99% idle   0% io   0% irq   0% sirq",
		Mem:           Memory{TotalKB: 254784, FreeKB: 148204, ModernFree: true},
	}
	var out, stderr bytes.Buffer
	top := BaseCommands(cfg)["/bin/top"]
	code := top(t.Context(), &shell.Proc{
		Sh: sh, PID: 500, Stdout: &out, Stderr: &stderr, Args: []string{"top", "-bn1"},
	})
	if code != 0 {
		t.Fatalf("top -bn1 => code=%d stderr=%q", code, stderr.String())
	}
	got := out.String()
	if strings.Contains(got, "99% idle") {
		t.Errorf("top -bn1 reported 99%% idle despite active 4-worker workload:\n%s", got)
	}
	if !strings.Contains(got, "Load average:") || strings.Contains(got, " 1/") {
		t.Errorf("top -bn1 running-task count ignored active workload workers:\n%s", got)
	}
}
