package shell

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// TestRedirectToFullDevice checks that the program writing, rather than the
// shell, reports a full disk. The wording is that of bash 5.3, dash, and
// coreutils 9.
func TestRedirectToFullDevice(t *testing.T) {
	dir := &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}
	dev := &vfs.Node{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, Owner: "root", Group: "root"}
	bin := &vfs.Node{Mode: 0o755, Owner: "root", Group: "root", Size: 64}
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/": dir, "/dev": dir, "/bin": dir, "/dev/full": dev, "/dev/null": dev, "/bin/cat": bin, "/bin/ls": bin, "/bin/quiet": bin,
	})
	if err != nil {
		t.Fatal(err)
	}
	say := func(_ context.Context, p *Proc) int { p.Printf("x\n"); return 0 }
	for _, tt := range []struct {
		dialect   Dialect
		cmd, want string
		code      int
	}{
		{DialectBash, "echo hi > /dev/full", "bash: line 1: echo: write error: No space left on device\n", 1},
		{DialectBash, "{ echo a; echo b; } > /dev/full", strings.Repeat("bash: line 1: echo: write error: No space left on device\n", 2), 1},
		{DialectBash, "cat > /dev/full", "cat: write error: No space left on device\n", 1},
		{DialectBash, "ls > /dev/full", "ls: write error: No space left on device\n", 2},
		{DialectBash, "quiet > /dev/full", "", 0},
		{DialectBash, ": > /dev/full", "", 0},
		{DialectBash, "echo hi > /dev/null", "", 0},
		{DialectDash, "echo hi > /dev/full", "bash: 1: echo: echo: I/O error\n", 1},
		{DialectDash, "cat > /dev/full", "cat: write error: No space left on device\n", 1},
	} {
		sh := New(&vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}, 100, "/", map[string]string{"PATH": "/bin"})
		sh.Params = []string{"bash"}
		sh.Dialect = tt.dialect
		sh.Cmds = map[string]Command{
			"/bin/cat": say, "/bin/ls": say, "/bin/quiet": func(context.Context, *Proc) int { return 0 },
		}
		var out, errs strings.Builder
		sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &errs
		if code := sh.RunCommand(t.Context(), tt.cmd); code != tt.code || errs.String() != tt.want || out.Len() > 0 {
			t.Errorf("%q = %d %q %q, want %d %q", tt.cmd, code, &out, &errs, tt.code, tt.want)
		}
	}
}

// TestConnectFailure checks that bash's report of a failed connect(2) has no
// line number, unlike that of the redirection.
func TestConnectFailure(t *testing.T) {
	base, err := vfs.NewBase(map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}})
	if err != nil {
		t.Fatal(err)
	}
	sh := New(&vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}, 100, "/", nil)
	sh.Params = []string{"bash"}
	sh.OpenTCP = func(context.Context, *vfs.FS, string, string) (io.ReadWriteCloser, error) {
		return nil, errors.New("Connection refused")
	}
	var errs strings.Builder
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), io.Discard, &errs
	const want = "bash: connect: Connection refused\nbash: line 1: /dev/tcp/127.0.0.1/1: Connection refused\n"
	if code := sh.RunCommand(t.Context(), "exec 6<>/dev/tcp/127.0.0.1/1"); code != 1 || errs.String() != want {
		t.Errorf("connect = %d %q, want 1 %q", code, &errs, want)
	}
}

// TestExecRedirectsShell checks that exec without a command redirects the
// shell's own streams for the commands after it. The cases were run in bash.
func TestExecRedirectsShell(t *testing.T) {
	dir := &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}
	dev := &vfs.Node{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, Owner: "root", Group: "root"}
	base, err := vfs.NewBase(map[string]*vfs.Node{"/": dir, "/dev": dir, "/dev/null": dev, "/t": dir})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ cmd, out, errs, file string }{
		{"exec 2>&1; echo a; echo b >&2", "a\nb\n", "", ""},
		{"exec >/t/log 2>&1; echo a; echo b >&2; echo c", "", "", "a\nb\nc\n"},
		{"exec >/t/log; echo a; exec >>/t/log; echo b", "", "", "a\nb\n"},
		{"echo a; { exec >/t/log; echo b; }; echo c", "a\n", "", "b\nc\n"},
		{"(exec >/t/log; echo a); echo b", "b\n", "", "a\n"},
		{"exec 2>/dev/null; echo a >&2; echo b", "b\n", "", ""},
		{"x=$(exec 2>&1; echo a >&2); echo [$x]", "[a]\n", "", ""},
		{"exec 2>&1; { echo a >&2; } 2>/t/log; echo b >&2", "b\n", "", "a\n"},
	} {
		sh := New(&vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}, 100, "/", nil)
		sh.Params = []string{"bash"}
		var out, errs strings.Builder
		sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &errs
		sh.RunCommand(t.Context(), tt.cmd)
		file, _ := sh.FS.ReadFile("/t/log") //nolint:errcheck // missing is empty
		if out.String() != tt.out || errs.String() != tt.errs || string(file) != tt.file {
			t.Errorf("%q = %q %q, file %q; want %q %q, file %q", tt.cmd, &out, &errs, file, tt.out, tt.errs, tt.file)
		}
	}
}
