package solaris11

import (
	"bytes"
	"context"
	"io/fs"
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
