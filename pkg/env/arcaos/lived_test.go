package arcaos

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/livedin"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestLivedInHost(t *testing.T) {
	e, _ := newTestEnv(t)
	fsys := &vfs.FS{Base: livedin.SeedBase(e.Info()), Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	fsys.SetMeta(env.MetaPeer, "203.0.113.77:50222")
	fsys.SetMeta(env.MetaService, "telnet")
	for _, tt := range []struct{ cmd, want string }{
		{`type \popuplog.os2 | find "SYS3175"`, "SYS3175  PID 000d"},
		{`C:\programs\hostlink\chklink.cmd`, "2 packets received"},
		{`\PROGRAMS\HOSTLINK\STATUS`, "HOSTLINK status for plant 2 on "},
		{`dir /s /b \home\mhoang`, `C:\home\mhoang\projects\mesbridge\mesbridge.c`},
		{"netstat -s", "50222       telnet..23   203.0.113.77"},
		{"pstat", `C:\TCPIP\BIN\TELNETD.EXE`},
		{"df -h", "20.0G"},
		{"rpm -q openssh", "openssh-8.8p1"},
		{"cat /@unixroot/etc/passwd", "jkrueger"},
		{`echo x> \tmp\a & type C:\VAR\TEMP\A`, "x"},
		{"chkdsk", "6211584 kilobytes are available"},
		{"date", "Current date is:"},
		{"ping -c 1 as400", "1 packets received"},
		{`\PROGRAMS\HOSTLINK\CLEANSPL.CMD`, "spool cleared"},
		{`\PROGRAMS\HOSTLINK\CLEANSPL.CMD`, "nothing to do"},
		{`bash -c "ifconfig lan0; pstat | grep -c HOSTLINK"`, "inet 10.42.8.20"},
		{`bash -c "cat /CONFIG.sys /Mptn/Etc/hosts >/dev/null && echo folded"`, "folded"},
	} {
		got, stderr, code := run(t, e, fsys, tt.cmd)
		if code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s = %d %q %q, want %q", tt.cmd, code, got, stderr, tt.want)
		}
	}
}

// TestBashAccounts checks that accounts whose passwd shell is bash get bash.
func TestBashAccounts(t *testing.T) {
	e, _ := newTestEnv(t)
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "jkrueger", Group: "users"}
	var out, errOut bytes.Buffer
	code := e.RunExec(t.Context(), env.ExecRequest{
		FS: fsys, Home: "/home/jkrueger", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut,
		Cmd: "pwd; sh projects/spoolrpt/spoolrpt.sh && pstat | grep bash",
	})
	for _, want := range []string{"/home/jkrueger\n", "records forwarded", `bash.exe`} {
		if code != 0 || !strings.Contains(out.String(), want) {
			t.Errorf("exec = %d %q %q, want %q", code, out.String(), errOut.String(), want)
		}
	}
}

// TestHistoryDates checks that file times are in the past, spread over
// months, and that no home holds another user's files.
func TestHistoryDates(t *testing.T) {
	e, fsys := newTestEnv(t)
	months := map[string]bool{}
	var walk func(dir string)
	walk = func(dir string) {
		names, err := fsys.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", dir, err)
		}
		for _, name := range names {
			p := strings.TrimSuffix(dir, "/") + "/" + name
			st, err := fsys.Lstat(p)
			if err != nil {
				t.Fatalf("Lstat(%s): %v", p, err)
			}
			if st.MTime.After(e.BootTime.AddDate(0, 0, 43)) {
				t.Errorf("%s is dated %v, in the future", p, st.MTime)
			}
			months[st.MTime.Format("2006-01")] = true
			if rest, ok := strings.CutPrefix(p, "/home/"); ok {
				if user, _, below := strings.Cut(rest, "/"); below && st.Owner != user {
					t.Errorf("%s is owned by %s", p, st.Owner)
				}
			}
			if st.Mode.IsDir() {
				walk(p)
			}
		}
	}
	walk("/")
	if len(months) < 6 {
		t.Errorf("file times span only %d months", len(months))
	}
}

// TestBashStartup checks that jkrueger's startup files apply at a terminal
// and that history holds both the saved and the session's commands.
func TestBashStartup(t *testing.T) {
	e, _ := newTestEnv(t)
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "jkrueger", Group: "users"}
	var out bytes.Buffer
	rw := struct {
		io.Reader
		io.Writer
	}{strings.NewReader("ll\recho \"$EDITOR $PAGER\"\rtype hl\rifconfig lan0\rhistory\rexit\r"), &out}
	e.RunInteractive(t.Context(), fsys, "/home/jkrueger", rw, nil, nil, nil)
	for _, want := range []string{
		"todo.txt", "vi less", "hl is aliased to", "inet 10.42.8.20",
		"  1  cd /home/jkrueger/projects/spoolrpt", "  13  ll", "  17  history",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("session output lacks %q:\n%s", want, out.String())
		}
	}

	// sshd's command shell reads .bashrc but expands no aliases.
	out.Reset()
	code := e.RunExec(t.Context(), env.ExecRequest{
		FS: fsys, Home: "/home/jkrueger", Cmd: "echo $PAGER; ll", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out,
	})
	if code != 127 || !strings.Contains(out.String(), "less\n") || !strings.Contains(out.String(), "ll: command not found") {
		t.Errorf("exec = %d %q", code, out.String())
	}
}

// TestNoProc checks that OS/2 has no /proc and that no port of procps is
// installed to provide free.
func TestNoProc(t *testing.T) {
	e, _ := newTestEnv(t)
	for _, tt := range []struct{ user, cmd, want string }{
		{"jkrueger", "free", "free: command not found"},
		{"jkrueger", "cat /proc/cpuinfo", "/proc/cpuinfo: No such file or directory"},
		{"jkrueger", "cat /proc/meminfo", "/proc/meminfo: No such file or directory"},
		{"operator", "free", "SYS1041: The name free is not recognized"},
	} {
		fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: tt.user, Group: "users"}
		var out bytes.Buffer
		code := e.RunExec(t.Context(), env.ExecRequest{
			FS: fsys, Home: "/home/" + tt.user, Cmd: tt.cmd, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out,
		})
		if code == 0 || !strings.Contains(out.String(), tt.want) {
			t.Errorf("%s: %s = %d %q, want %q", tt.user, tt.cmd, code, out.String(), tt.want)
		}
	}
}
