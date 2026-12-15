package solaris11

import (
	"bytes"
	"context"
	"io/fs"
	"net/netip"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func newPortableTestShell(t *testing.T) (*shell.Shell, *vfs.FS, *bool) {
	t.Helper()
	nodes := map[string]*vfs.Node{
		"/":           {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/bin":        {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr":        {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/sbin":   {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/tmp":        {Mode: fs.ModeDir | 0o777, Owner: "root", Group: "root"},
		"/etc":        {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/etc/passwd": {Mode: 0o644, Owner: "root", Group: "root", Data: []byte("root:x:0:0:root:/root:/bin/bash\n")},
		"/tmp/a.txt":  {Mode: 0o644, Owner: "root", Group: "root", Data: []byte("alpha\nbeta\ngamma\n")},
		"/tmp/b.txt":  {Mode: 0o644, Owner: "root", Group: "root", Data: []byte("alpha\nbeta2\ngamma\n")},
		"/tmp/link":   {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "/tmp/a.txt"},
	}
	portable := PortableCommands()
	for name := range portable {
		nodes["/usr/bin/"+name] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "root", Size: 100}
	}
	for _, extra := range []string{"md5", "sha256", "sshd", "ping", "lsof", "fuser"} {
		nodes["/usr/bin/"+extra] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "root", Size: 100}
	}
	base, err := vfs.NewBase(nodes)
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 1200, "/tmp", map[string]string{
		"PATH":     "/usr/bin:/bin:/usr/sbin",
		"HOME":     "/tmp",
		"HOSTNAME": "testhost",
	})
	sh.Cmds = make(map[string]shell.Command, len(portable)+10)
	for name, fn := range portable {
		sh.Cmds["/usr/bin/"+name] = fn
	}
	sh.Cmds["/usr/bin/md5"] = CmdBSDChecksum
	sh.Cmds["/usr/bin/sha256"] = CmdBSDChecksum
	sh.Cmds["/usr/bin/sshd"] = NewSshdCommand("SSH-2.0-OpenSSH_9.9")
	sh.Cmds["/usr/bin/ping"] = NewPingCommand("10.0.0.5", "linux")
	listeners := []PortListener{{Command: "sshd", User: "root", Proto: "TCP", Addr: "*:22", Port: 22, PID: 812}}
	sh.Cmds["/usr/bin/lsof"] = NewLsofCommand(listeners)
	sh.Cmds["/usr/bin/fuser"] = NewFuserCommand(listeners)
	delegated := false
	sh.Unknown = func(_ context.Context, _ *shell.Proc) int {
		delegated = true
		return 0
	}
	return sh, fsys, &delegated
}

func TestSedExpandedNoDelegation(t *testing.T) {
	sh, _, delegated := newPortableTestShell(t)
	run := func(cmd string) (string, string, int) {
		var out, errs bytes.Buffer
		sh.Stdout, sh.Stderr = &out, &errs
		code := sh.RunCommand(t.Context(), cmd)
		return out.String(), errs.String(), code
	}

	cases := []struct {
		cmd  string
		want string
	}{
		{`printf 'a\nb\nc\n' | sed -rn 's/(b)/\1-hit/p'`, "b-hit\n"},
		{`printf 'a\nb\nc\n' | sed -n '$p'`, "c\n"},
		{`printf 'a\nb\nc\n' | sed '2q'`, "a\nb\n"},
		{`printf 'abc\n' | sed 'y/abc/XYZ/'`, "XYZ\n"},
		{`printf '/usr/bin/sh\n' | sed 's/\/usr\/bin/\/bin/g'`, "/bin/sh\n"},
		{`printf 'a;b\n' | sed 's/a;b/ok/'`, "ok\n"},
	}
	for _, tc := range cases {
		out, errs, code := run(tc.cmd)
		if code != 0 || errs != "" || out != tc.want {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, out, errs, tc.want)
		}
	}
	if *delegated {
		t.Errorf("sed unexpectedly delegated to LLM")
	}
}

func TestPortableCommandsAndOSHelpers(t *testing.T) {
	sh, fsys, delegated := newPortableTestShell(t)
	run := func(cmd string) (string, string, int) {
		var out, errs bytes.Buffer
		sh.Stdout, sh.Stderr = &out, &errs
		code := sh.RunCommand(t.Context(), cmd)
		return out.String(), errs.String(), code
	}

	// tee, du, printenv, mktemp, realpath, locate
	if out, _, code := run(`echo hi | tee /tmp/t.txt && cat /tmp/t.txt`); code != 0 || out != "hi\nhi\n" {
		t.Errorf("tee => code=%d out=%q", code, out)
	}
	if out, _, code := run(`du -sh /tmp`); code != 0 || !strings.Contains(out, "/tmp") {
		t.Errorf("du -sh => code=%d out=%q", code, out)
	}
	if out, _, code := run(`printenv HOSTNAME`); code != 0 || out != "testhost\n" {
		t.Errorf("printenv => code=%d out=%q", code, out)
	}
	if out, _, code := run(`p=$(mktemp -d /tmp/work.XXXXXX); test -d "$p" && echo "$p"`); code != 0 || !strings.HasPrefix(out, "/tmp/work.") {
		t.Errorf("mktemp -d => code=%d out=%q", code, out)
	}
	if out, _, code := run(`realpath /tmp/link`); code != 0 || out != "/tmp/a.txt\n" {
		t.Errorf("realpath => code=%d out=%q", code, out)
	}
	if out, _, code := run(`locate a.txt`); code != 0 || !strings.Contains(out, "/tmp/a.txt") {
		t.Errorf("locate => code=%d out=%q", code, out)
	}
	if _, _, code := run(`locate D877F783D5D3EF8Cs`); code != 1 {
		t.Errorf("locate missing => code=%d, want 1", code)
	}

	// Text & misc utils: expr, diff, cmp, nl, tac, rev, yes, stty
	if out, _, code := run(`expr 6 '*' 7`); code != 0 || out != "42\n" {
		t.Errorf("expr => code=%d out=%q", code, out)
	}
	if out, _, code := run(`diff -q /tmp/a.txt /tmp/b.txt`); code != 1 || !strings.Contains(out, "differ") {
		t.Errorf("diff -q => code=%d out=%q", code, out)
	}
	if _, _, code := run(`cmp -s /tmp/a.txt /tmp/a.txt`); code != 0 {
		t.Errorf("cmp -s identical => code=%d, want 0", code)
	}
	if out, _, code := run(`printf 'one\ntwo\n' | tac`); code != 0 || out != "two\none\n" {
		t.Errorf("tac => code=%d out=%q", code, out)
	}
	if out, _, code := run(`echo abc | rev`); code != 0 || out != "cba\n" {
		t.Errorf("rev => code=%d out=%q", code, out)
	}
	if out, _, code := run(`printf 'x\ny\n' | nl`); code != 0 || !strings.Contains(out, "2\ty") {
		t.Errorf("nl => code=%d out=%q", code, out)
	}
	if out, _, code := run(`yes ok | head -n 2`); code != 0 || out != "ok\nok\n" {
		t.Errorf("yes => code=%d out=%q", code, out)
	}
	if out, _, code := run(`stty size`); code != 0 || out != "24 80\n" {
		t.Errorf("stty size => code=%d out=%q", code, out)
	}

	// ssh-keygen creates key pair in VFS.
	if out, _, code := run(`ssh-keygen -t ed25519 -f /tmp/id_test -N ""`); code != 0 || !strings.Contains(out, "SHA256:") {
		t.Errorf("ssh-keygen => code=%d out=%q", code, out)
	}
	if _, err := fsys.Stat("/tmp/id_test.pub"); err != nil {
		t.Errorf("ssh-keygen did not create /tmp/id_test.pub: %v", err)
	}

	// BSD md5 / sha256 formatting.
	if out, _, code := run(`md5 /tmp/a.txt`); code != 0 || !strings.HasPrefix(out, "MD5 (/tmp/a.txt) = ") {
		t.Errorf("bsd md5 => code=%d out=%q", code, out)
	}
	if out, _, code := run(`sha256 /tmp/a.txt`); code != 0 || !strings.HasPrefix(out, "SHA256 (/tmp/a.txt) = ") {
		t.Errorf("bsd sha256 => code=%d out=%q", code, out)
	}

	// sshd -V, ping, lsof, fuser.
	if _, errs, code := run(`sshd -V`); code != 0 || !strings.Contains(errs, "OpenSSH_9.9") {
		t.Errorf("sshd -V => code=%d err=%q", code, errs)
	}
	if out, _, code := run(`ping -c 1 127.0.0.1`); code != 0 || !strings.Contains(out, "0% packet loss") {
		t.Errorf("ping localhost => code=%d out=%q", code, out)
	}
	if out, _, code := run(`ping -c 1 198.51.100.1`); code != 1 || !strings.Contains(out, "100% packet loss") {
		t.Errorf("ping external => code=%d out=%q", code, out)
	}
	if out, _, code := run(`lsof -i :22`); code != 0 || !strings.Contains(out, "sshd") || !strings.Contains(out, "812") {
		t.Errorf("lsof -i :22 => code=%d out=%q", code, out)
	}
	if out, _, code := run(`fuser 22/tcp`); code != 0 || !strings.Contains(out, "812") {
		t.Errorf("fuser 22/tcp => code=%d out=%q", code, out)
	}

	if *delegated {
		t.Errorf("portable/OS helper commands unexpectedly delegated to LLM")
	}
}

func TestPingStyles(t *testing.T) {
	for _, tc := range []struct {
		style      string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"linux", nil, 2, "", "ping: usage error: Destination address required"},
		{"bsd", nil, 64, "", "usage: ping"},
		{"solaris", nil, 1, "", "usage: ping host [timeout]"},
		{"busybox", nil, 1, "", "BusyBox"},
		{"bsd", []string{"-c", "1", "127.0.0.1"}, 0, "icmp_seq=0", ""},
		{"bsd", []string{"-c", "1", "127.0.0.1"}, 0, "0.0% packet loss", ""},
		{"busybox", []string{"-c", "1", "127.0.0.1"}, 0, "seq=0", ""},
		{"solaris", []string{"127.0.0.1"}, 0, "127.0.0.1 is alive", ""},
	} {
		cmd := NewPingCommand("10.0.0.5", tc.style)
		var outBuf, errBuf bytes.Buffer
		p := &shell.Proc{
			Args:   append([]string{"ping"}, tc.args...),
			Stdout: &outBuf,
			Stderr: &errBuf,
		}
		code := cmd(t.Context(), p)
		if code != tc.wantCode {
			t.Errorf("ping(%s %v) code=%d, want %d (out=%q err=%q)", tc.style, tc.args, code, tc.wantCode, outBuf.String(), errBuf.String())
		}
		if tc.wantStdout != "" && !strings.Contains(outBuf.String(), tc.wantStdout) {
			t.Errorf("ping(%s %v) stdout=%q, want substring %q", tc.style, tc.args, outBuf.String(), tc.wantStdout)
		}
		if tc.wantStderr != "" && !strings.Contains(errBuf.String(), tc.wantStderr) {
			t.Errorf("ping(%s %v) stderr=%q, want substring %q", tc.style, tc.args, errBuf.String(), tc.wantStderr)
		}
	}
}

func TestTracerouteCommandStyles(t *testing.T) {
	sh, _, _ := newPortableTestShell(t)
	for _, tc := range []struct {
		style      string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"linux", nil, 2, "", "Usage:"},
		{"bsd", nil, 1, "", "usage: traceroute"},
		{"solaris", nil, 1, "", "Usage: traceroute"},
		{"busybox", nil, 1, "", "Usage: traceroute"},
		{"linux", []string{"-V"}, 0, "Modern traceroute for Linux", ""},
		{"linux", []string{"127.0.0.1"}, 0, "1  localhost (127.0.0.1)", ""},
		{"linux", []string{"-n", "-m", "3", "8.8.8.8"}, 0, "1  10.0.0.1  0.412 ms", ""},
		{"linux", []string{"-n", "-m", "3", "8.8.8.8"}, 0, " 3  * * *\n", ""},
		{"linux", []string{"nc", "198.51.100.1", "4545"}, 2, "", "Extra arg `4545'"},
		{"linux", []string{"nc", "198.51.100.1"}, 2, "", "Cannot handle `packetlen'"},
		{"linux", []string{"nonexistent"}, 2, "", "nonexistent: Name or service not known"},
		{"busybox", []string{"nonexistent"}, 1, "", "traceroute: bad address 'nonexistent'"},
		{"bsd", []string{"nonexistent"}, 1, "", "traceroute: unknown host nonexistent"},
		{"solaris", []string{"nonexistent"}, 1, "", "traceroute: unknown host nonexistent"},
		{"bsd", []string{"-n", "10.0.0.1"}, 0, "64 hops max, 52 byte packets", ""},
	} {
		cmd := NewTracerouteCommand("10.0.0.5", "10.0.0.1", tc.style)
		var outBuf, errBuf bytes.Buffer
		p := &shell.Proc{
			Sh:     sh,
			Args:   append([]string{"traceroute"}, tc.args...),
			Stdout: &outBuf,
			Stderr: &errBuf,
		}
		code := cmd(t.Context(), p)
		if code != tc.wantCode {
			t.Errorf("traceroute(%s %v) code=%d, want %d (out=%q err=%q)", tc.style, tc.args, code, tc.wantCode, outBuf.String(), errBuf.String())
		}
		if tc.wantStdout != "" && !strings.Contains(outBuf.String(), tc.wantStdout) {
			t.Errorf("traceroute(%s %v) stdout=%q, want substring %q", tc.style, tc.args, outBuf.String(), tc.wantStdout)
		}
		if tc.wantStderr != "" && !strings.Contains(errBuf.String(), tc.wantStderr) {
			t.Errorf("traceroute(%s %v) stderr=%q, want substring %q", tc.style, tc.args, errBuf.String(), tc.wantStderr)
		}
	}
}

// TestGetentHostsResolve checks getent's hosts databases against glibc's
// getent on Fedora 44, for names /etc/hosts has and names only DNS knows.
func TestGetentHostsResolve(t *testing.T) {
	sh, fsys, _ := newPortableTestShell(t)
	hosts := "127.0.0.1 localhost localhost.localdomain\n::1 localhost\n10.0.0.5 testhost.example testhost\n"
	if err := fsys.WriteFile("/etc/hosts", []byte(hosts), 0o644, false); err != nil {
		t.Fatal(err)
	}
	dns := map[string][]netip.Addr{
		"raw.githubusercontent.com": {
			netip.MustParseAddr("2606:50c0:8000::154"), netip.MustParseAddr("185.199.108.133"),
			netip.MustParseAddr("185.199.109.133"),
		},
		"github.com": {netip.MustParseAddr("140.82.114.4")},
	}
	var looked []string
	sh.Resolve = func(_ context.Context, name string) []netip.Addr {
		looked = append(looked, name)
		return dns[name]
	}
	var out, errOut bytes.Buffer
	sh.Stdout, sh.Stderr = &out, &errOut
	for _, tc := range []struct {
		cmd  string
		code int
		want string
	}{
		{"getent ahosts localhost", 0, "127.0.0.1       STREAM localhost\n127.0.0.1       DGRAM  \n127.0.0.1       RAW    \n" +
			"::1             STREAM \n::1             DGRAM  \n::1             RAW    \n"},
		{"getent ahostsv4 localhost", 0, "127.0.0.1       STREAM localhost\n127.0.0.1       DGRAM  \n127.0.0.1       RAW    \n"},
		{
			"getent ahosts raw.githubusercontent.com", 0,
			"185.199.108.133 STREAM raw.githubusercontent.com\n185.199.108.133 DGRAM  \n185.199.108.133 RAW    \n" +
				"185.199.109.133 STREAM \n185.199.109.133 DGRAM  \n185.199.109.133 RAW    \n" +
				"2606:50c0:8000::154 STREAM \n2606:50c0:8000::154 DGRAM  \n2606:50c0:8000::154 RAW    \n",
		},
		{"getent hosts raw.githubusercontent.com", 0, "2606:50c0:8000::154 raw.githubusercontent.com\n"},
		{"getent hosts github.com", 0, "140.82.114.4    github.com\n"},
		{"getent ahostsv6 github.com", 0, "::ffff:140.82.114.4 STREAM github.com\n::ffff:140.82.114.4 DGRAM  \n::ffff:140.82.114.4 RAW    \n"},
		{"getent ahosts 8.8.8.8", 0, "8.8.8.8         STREAM 8.8.8.8\n8.8.8.8         DGRAM  \n8.8.8.8         RAW    \n"},
		{"getent hosts nonexist.invalid", 2, ""},
		{"getent ahosts", 0, "127.0.0.1       localhost localhost.localdomain\n::1             localhost\n10.0.0.5        testhost.example testhost\n"},
		{"ping -c1 raw.githubusercontent.com", 1, "PING raw.githubusercontent.com (185.199.108.133) 56(84) bytes of data.\n"},
		{"ping -c1 testhost", 0, "PING testhost (10.0.0.5) 56(84) bytes of data.\n64 bytes from 10.0.0.5: icmp_seq=1 ttl=64 time=0.041 ms\n\n" +
			"--- testhost ping statistics ---\n1 packets transmitted, 1 received,"},
		{"ping -c1 nonexist.invalid", 2, ""},
	} {
		out.Reset()
		errOut.Reset()
		code := sh.RunCommand(t.Context(), tc.cmd)
		if code != tc.code || !strings.HasPrefix(out.String(), tc.want) || (tc.want == "" && out.Len() > 0) {
			t.Errorf("%q => code=%d stdout=%q stderr=%q, want code=%d stdout=%q", tc.cmd, code, out.String(), errOut.String(), tc.code, tc.want)
		}
	}
	if want := "ping: nonexist.invalid: Name or service not known\n"; errOut.String() != want {
		t.Errorf("ping nonexist.invalid stderr=%q, want %q", errOut.String(), want)
	}
	for _, name := range looked {
		if name == "localhost" || name == "testhost" || name == "8.8.8.8" {
			t.Errorf("looked up %q in DNS, which /etc/hosts or a numeric address answers", name)
		}
	}
}
