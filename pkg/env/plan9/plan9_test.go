package plan9

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestPlan9RCShell(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "glenda", Group: "sys"}
	run := func(cmd string) (code int, stdout, stderr string) {
		var outBuf, errBuf bytes.Buffer
		code = e.RunExec(context.Background(), env.ExecRequest{
			FS: fsys, Home: "/usr/glenda", Cmd: cmd,
			Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
		})
		return code, outBuf.String(), errBuf.String()
	}

	cases := []struct{ cmd, want string }{
		{"cat /dev/sysname", "glenda"},
		{"cat /dev/user", "glenda"},
		{"cat /dev/drivers", "#I"},
		{"cat /sys/log/ssh", "sshserve: listen on tcp!*!22"},
		{"ns", "mount #s/cwfs /"},
		{"ps", "sshserve"},
		{"sysinfo", "Plan 9 (9front)"},
		{"ip/ipconfig", "10.9.9.9"},
		{"lc /dev", "sysname"},
		{"lc /srv", "cwfs"},
		{"lc /amd64/bin", "rc"},
		{"lc /rc/bin", "sysinfo"},
		{"ls -l /amd64/9pc64", "--rwxr-xr-x"},
		{"ls -l /", "d-rwxr-xr-x"},
		{"whatis sysname", "sysname=glenda"},
		{"whatis ls", "/bin/ls"},
		{"FOO=bar; cat /env/FOO", "bar"},
		{"echo '$sysname'", "$sysname"},
		{"echo $sysname", "glenda"},
		{"echo hi > /tmp/note; cat /tmp/note", "hi"},
		// In real Plan 9 rc, double quotes are literal characters!
		{`echo "quoted"`, `"quoted"`},
		// Plan 9 idiom for head + awk + variable assignment.
		{"ps | sed 2q | awk 'FNR == 2 {print $2}'", "14"},
		{"echo abc | tr a-z A-Z", "ABC"},
		{"HISTFILE=/dev/null echo ok", "ok"},
		{"cat /proc/1/status", "init"},
		{"grep -i bell /lib/fortunes", "Bell Labs"},
	}
	for _, tc := range cases {
		code, stdout, stderr := run(tc.cmd)
		if code != 0 || !strings.Contains(stdout, tc.want) {
			t.Errorf("%q: code=%d stdout=%q stderr=%q want=%q", tc.cmd, code, stdout, stderr, tc.want)
		}
	}

	// Dynamic /dev/user and /env/user for non-glenda login.
	bootesFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "bootes", Group: "sys"}
	var bootesOut, bootesErr bytes.Buffer
	if code := e.RunExec(context.Background(), env.ExecRequest{
		FS: bootesFS, Home: "/usr/bootes", Cmd: "cat /dev/user; echo ''; cat /env/user",
		Stdin: strings.NewReader(""), Stdout: &bootesOut, Stderr: &bootesErr,
	}); code != 0 || !strings.Contains(bootesOut.String(), "bootes") || strings.Contains(bootesOut.String(), "glenda") {
		t.Errorf("bootes /dev/user = code=%d out=%q err=%q", code, bootesOut.String(), bootesErr.String())
	}

	// Verify /sys/log/ssh never leaks Linux 'sshd' and /amd64/9pc64 has realistic kernel size.
	if data, err := fsys.ReadFile("/sys/log/ssh"); err != nil || strings.Contains(string(data), "sshd") {
		t.Errorf("/sys/log/ssh = %q, %v", string(data), err)
	}
	if st, err := fsys.Stat("/amd64/9pc64"); err != nil || st.Size < 1000000 {
		t.Errorf("/amd64/9pc64 stat = %v, %v", st, err)
	}

	// Bot commands must fail authentically as Plan 9 rc!
	errCases := []struct{ cmd, wantErr string }{
		{"uname -a", "rc: uname: 'uname' does not exist"},
		{"head -n 2 /lib/fortunes", "rc: head: 'head' does not exist"},
		{"cd ~ && rm -rf .ssh && mkdir .ssh", "rc: syntax error"},
		{"(uname; uname -m)", "rc: syntax error"},
		{"cat /proc/cpuinfo", "file does not exist"},
		{`cat /proc/1/environ 2>/dev/null | tr '\0' '\n'`, "cat: can't open 2"},
		{"cat ~/.bash_history ~/.zsh_history ~/.history ~/.sh_history 2>/dev/null", "cat: can't open ~/.bash_history"},
		{"ls -lh /dev", "usage: ls"},
	}
	for _, tc := range errCases {
		code, _, stderr := run(tc.cmd)
		if code == 0 || !strings.Contains(stderr, tc.wantErr) {
			t.Errorf("%q: code=%d stderr=%q wantErr=%q", tc.cmd, code, stderr, tc.wantErr)
		}
	}
}

func TestPlan9DiskDeviceAndMemoryConsistency(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "glenda", Group: "sys"}
	run := func(cmd string) (code int, stdout, stderr string) {
		var outBuf, errBuf bytes.Buffer
		code = e.RunExec(context.Background(), env.ExecRequest{
			FS: fsys, Home: "/usr/glenda", Cmd: cmd,
			Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
		})
		return code, outBuf.String(), errBuf.String()
	}

	// Verify VFS disk, PCI, and network files exist.
	for _, p := range []string{
		"/dev/sdctl",
		"/dev/sdE0/ctl", "/dev/sdE0/data", "/dev/sdE0/plan9",
		"/dev/sdE0/9fat", "/dev/sdE0/nvram", "/dev/sdE0/fscache", "/dev/sdE0/fsworm", "/dev/sdE0/other",
		"/net/ether0/addr", "/net/ether0/stats", "/net/ether0/ifstats",
		"/dev/pci",
	} {
		if _, statErr := fsys.Stat(p); statErr != nil {
			t.Errorf("missing expected Plan 9 file %s: %v", p, statErr)
		}
	}

	// Verify /dev/swap memory math matches sysinfo (4096M = 4294967296 bytes, 12840 + 1035736 = 1048576 pages).
	code, swapOut, _ := run("cat /dev/swap")
	if code != 0 {
		t.Fatalf("cat /dev/swap failed: code=%d", code)
	}
	for _, want := range []string{"4294967296 memory", "4096 pagesize", "12840 kernel", "48210/1035736 user"} {
		if !strings.Contains(swapOut, want) {
			t.Errorf("/dev/swap missing %q:\n%s", want, swapOut)
		}
	}

	cases := []struct {
		cmd   string
		wants []string
	}{
		{"cat /dev/drivers", []string{"#$", "pci", "#u", "usb", "#S", "#l"}},
		{"cat /dev/kprint", []string{"ether0: virtio", "sdE0: ahci"}},
		{"cat /dev/sdE0/ctl", []string{"geometry 67108864 512", "part fscache 206849 8595457", "part fsworm 8595457 58927105"}},
		{"cat /net/ether0/ifstats", []string{"type: virtio", "link: up"}},
		{"cat /rc/bin/sysinfo", []string{"memory: 4096M", "/amd64/9pc64", "10.9.9.9"}},
		{"ns", []string{"#e /env", "#S /dev", "#l /net"}},
		{"cat /lib/namespace", []string{"#e /env", "#S /dev", "#l /net"}},
		{"pci", []string{"1af4/1000", "8086/2922"}},
		{"pci -v", []string{"Virtio network device", "AHCI mode"}},
		{"disk/fdisk -p /dev/sdE0/data", []string{"part plan9 2048 67108864"}},
		{"disk/prep -p /dev/sdE0/plan9", []string{"part 9fat 0 204800", "part nvram 204800 204801", "part fscache 204801 8593409", "part fsworm 8593409 58925057", "part other 58925057 67106816"}},
		{"disk/parts", []string{"/dev/sdE0/data 0 67108864", "/dev/sdE0/fscache 206849 8595457"}},
	}
	for _, tc := range cases {
		c, out, errOut := run(tc.cmd)
		if c != 0 {
			t.Errorf("%q failed: code=%d err=%q out=%q", tc.cmd, c, errOut, out)
		}
		for _, want := range tc.wants {
			if !strings.Contains(out, want) {
				t.Errorf("%q stdout missing %q:\n%s", tc.cmd, want, out)
			}
		}
	}
}

func TestPlan9DynamicUserProvisioning(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if e.Info().MOTD != "" {
		t.Errorf("Info().MOTD = %q, want empty", e.Info().MOTD)
	}

	over := vfs.NewOverlay(nil)
	rootFS := &vfs.FS{Base: e.Base, Over: over, User: "root", Group: "root"}
	fsys := &vfs.FS{Base: e.Base, Over: over, User: "claude", Group: "sys"}
	home := e.ProvisionUser(rootFS, env.User{Name: "claude"})
	if home != "/usr/claude" {
		t.Fatalf("ProvisionUser home = %q, want /usr/claude", home)
	}

	// Non-cat readers of /dev/user and /env/user must see claude with no trailing newline.
	devUser, err := fsys.ReadFile("/dev/user")
	if err != nil || string(devUser) != "claude" {
		t.Errorf("/dev/user = %q, err=%v; want exact %q", string(devUser), err, "claude")
	}
	envUser, err := fsys.ReadFile("/env/user")
	if err != nil || string(envUser) != "claude" {
		t.Errorf("/env/user = %q, err=%v; want exact %q", string(envUser), err, "claude")
	}

	run := func(cmd string) (int, string, string) {
		var outBuf, errBuf bytes.Buffer
		c := e.RunExec(context.Background(), env.ExecRequest{
			FS: fsys, Home: home, Cmd: cmd,
			Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
		})
		return c, outBuf.String(), errBuf.String()
	}

	// grep and cat on /adm/users and /dev/user both see claude and seeded base users.
	cases := []struct {
		cmd   string
		wants []string
	}{
		{"cat /adm/users", []string{"adm:adm:adm:", "glenda:glenda:glenda:", "bootes:bootes:bootes:", "sys:sys:glenda,bootes,user,admin:", "claude:claude:claude:"}},
		{"grep claude /adm/users", []string{"claude:claude:claude:"}},
		{"grep claude /dev/user", []string{"claude"}},
		{"sed 1q /dev/user", []string{"claude"}},
		{"ps", []string{"claude"}},
	}
	for _, tc := range cases {
		code, out, errOut := run(tc.cmd)
		if code != 0 {
			t.Errorf("%q failed: code=%d err=%q out=%q", tc.cmd, code, errOut, out)
		}
		for _, want := range tc.wants {
			if !strings.Contains(out, want) {
				t.Errorf("%q missing %q:\n%s", tc.cmd, want, out)
			}
		}
	}
}
