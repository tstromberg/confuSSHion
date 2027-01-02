package inferno

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/fetch"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func newTestEnv(t *testing.T) (*Env, *vfs.FS) {
	t.Helper()
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "inferno", Group: "inferno"}
	return e, fsys
}

// run runs cmd as sh -c does and returns its output and exit status.
func run(t *testing.T, e *Env, fsys *vfs.FS, cmd string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = e.RunExec(t.Context(), env.ExecRequest{FS: fsys, Home: "/usr/inferno", Cmd: cmd, Stdout: &out, Stderr: &errOut})
	return out.String(), errOut.String(), code
}

func TestIdentity(t *testing.T) {
	e, _ := newTestEnv(t)
	if got := e.Prompt("inferno", "/usr/inferno"); got != "; " {
		t.Errorf("Prompt = %q, want \"; \"", got)
	}
	info := e.Info()
	if info.Name != "inferno" || info.SSHBanner != DefaultSSHBanner || !strings.HasPrefix(info.SSHBanner, "SSH-2.0-OpenSSH_") {
		t.Errorf("Info = %+v", info)
	}
	if b := e.LoginBanner(time.Now()); !strings.HasPrefix(b, "Linux virgil "+release) || !strings.Contains(b, "Debian GNU/Linux") {
		t.Errorf("LoginBanner = %q", b)
	}
	if got := e.CheckELF([]byte("\x7fELF\x02\x01\x01"), "/tmp/x"); got == "" {
		t.Error("CheckELF accepted an ELF binary")
	}
	if got := e.CheckELF(disMagic, "/dis/ls.dis"); got != "" {
		t.Errorf("CheckELF(dis) = %q", got)
	}
}

func TestShell(t *testing.T) {
	e, fsys := newTestEnv(t)
	for _, tt := range []struct {
		cmd, want, wantErr string
		code               int
	}{
		{cmd: "ls /dis", want: "/dis/ls.dis\n"},
		{cmd: "ls /dis/sh", want: "/dis/sh/std.dis\n"},
		{cmd: "cd /dis; ls", want: "\nwebgrab.dis\n"},
		{cmd: "cat /dev/sysname", want: "virgil"},
		{cmd: "cat /dev/user", want: "inferno"},
		{cmd: "cat /dev/sysctl", want: "Fourth Edition (20151010)"},
		{cmd: "cat /env/cputype", want: "386"},
		{cmd: "ps", want: "       1        1    inferno    0:00.1    release    73K Sh[$Sys]\n"},
		{cmd: "ps", want: "       7        5    inferno    0:00.0        alt    22K Cs\n"},
		{cmd: "ns", want: "bind -ac '#U' /\n"},
		{cmd: "ns", want: "bind -a /dev /dev\n"},
		{cmd: "ns", want: "cd /usr/inferno\n"},
		{cmd: "pwd", want: "/usr/inferno\n"},
		{cmd: "echo hello world", want: "hello world\n"},
		{cmd: "x=(a b c); echo $#x $x", want: "3 a b c\n"},
		{cmd: "x=foo; echo $x^.c pre^$x", want: "foo.c prefoo\n"},
		{cmd: "echo `{echo a b} \"{echo c d}", want: "a b c d\n\n"},
		{cmd: "echo ${quote 'a b' c}", want: "'a b' c\n"},
		{cmd: "{echo in block}", want: "in block\n"},
		{cmd: "load std; for i in 1 2 3 {echo n$i}", want: "n1\nn2\nn3\n"},
		{cmd: "load std; if {~ a b} {echo yes} {echo no}", want: "no\n"},
		{cmd: "load std; x=1; while {! ~ $x 111} {x=1^$x}; echo $x", want: "111\n"},
		{cmd: "load std; true && echo and", wantErr: "sh: true: './true' file does not exist\n"},
		{cmd: "load std; ls /nonexistent || echo or", want: "or\n"},
		{cmd: "lc /dis/ndb", want: "cs.dis"},
		{cmd: "date", want: " 20"},
		{cmd: "echo hi > /tmp/f; cat /tmp/f; wc /tmp/f", want: "hi\n      1       1       3 /tmp/f\n"},
		{cmd: "wc -b /tmp/f; wc -e /tmp/f", want: "      3 /tmp/f\n      0 /tmp/f\n"},
		{cmd: "cd /; run /lib/sh/profile; pwd", want: "/usr/inferno\n"},
		{cmd: "mkdir /tmp/d; ls -l /tmp", want: "d-rwxrwxr-x U 0 inferno inferno 0 "},
		{cmd: "ls -l /dev/sysname", want: "--rw-r--r-- c 0 inferno inferno 0 "},
		{cmd: "grep styx /lib/ndb/services", want: "styx\t\t6666/tcp\t# Main file service\n"},
		{cmd: "whatis ls", want: "/dis/ls.dis\n"},
		{cmd: "bind -a '#C' /n; ns", want: "bind -a '#C' /n\n"},
	} {
		got, gotErr, _ := run(t, e, fsys, tt.cmd)
		if !strings.Contains(got, tt.want) || tt.wantErr != "" && !strings.Contains(gotErr, tt.wantErr) {
			t.Errorf("%s = %q, %q; want %q, %q", tt.cmd, got, gotErr, tt.want, tt.wantErr)
		}
	}
}

// TestErrors checks errors against the wording of sh.y, emu's namec, and
// the commands' sources.
func TestErrors(t *testing.T) {
	e, fsys := newTestEnv(t)
	for _, tt := range []struct{ cmd, wantErr string }{
		{"wget http://example.com/x", "sh: wget: './wget' file does not exist\n"},
		{"/bin/sh", "sh: /bin/sh: '/bin' file does not exist\n"},
		{"cd /tmp && ls", "sh: and: './and' file does not exist\n"},
		{"echo \"hello world\"", "sh: internal: parse error: syntax error\n"},
		{"echo a=b", "sh: internal: parse error: syntax error\n"},
		{"echo 'unterminated", "sh: internal: parse error: unterminated string literal\n"},
		{"echo 'hi", "sh: internal: parse error: unterminated string literal\n"},
		{"echo a=b 'hi", "sh: internal: parse error: unterminated string literal\n"},
		{"echo a=b\necho 'hi", "sh: internal: parse error: syntax error\n"},
		{"echo a=b >[x]", "sh: internal: parse error: syntax error in redirection\n"},
		{"echo hi # done", "sh: internal: parse error: syntax error\n"},
		{"sh -c 'echo ''a'", "sh: internal: parse error: unterminated string literal\n"},
		{"sh -c", "usage: sh [-ilexn] [-c command] [file [arg...]]\n"},
		{"echo 'echo a=b' | sh", "sh: stdin:1: syntax error\n"},
		{"{echo echo one; echo; echo 'echo a )'} > /tmp/s; sh /tmp/s", "sh: /tmp/s:3: syntax error\n"},
		{"cat /etc/passwd", "cat: cannot open /etc/passwd: '/etc' file does not exist\n"},
		{"cat /etc/passwd 2>/dev/null", "cat: cannot open /etc/passwd: '/etc' file does not exist\n"},
		{"history | tail -5", "sh: history: './history' file does not exist\n"},
		{"ss -tuln 2>/dev/null | wc -l", "sh: ss: './ss' file does not exist\n"},
		{"ls /nope/x", "ls: /nope/x: '/nope' file does not exist\n"},
		{"cd /nope", "cd: /nope: '/nope' file does not exist\n"},
		{"if {} {}", "sh: if: './if' file does not exist\n"},
		{"load nope", "sh: load: cannot load /dis/sh/nope.dis: '/dis/sh/nope.dis' file does not exist\n"},
		{"x=(a b); y=(c d e); echo $x^$y", "sh: lists of differing sizes can't be concatenated\n"},
		{"mkdir /tmp", "mkdir: /tmp already exists\n"},
		{"kill 99", "kill: cannot open /prog/99/ctl: '/prog/99' file does not exist\n"},
		{"os", "usage: os [-d dir] [-m mount] [-n] [-N nice] [-b] command [arg...]\n"},
		{"os nmap -sS 10.0.0.1", "os: cannot exec: exec failed: No such file or directory\n"},
		{"styxlisten -A tcp!*!styx export /", "styxlisten: cannot announce on tcp!*!styx: Address already in use\n"},
	} {
		_, gotErr, code := run(t, e, fsys, tt.cmd)
		if gotErr != tt.wantErr || code == 0 {
			t.Errorf("%s = %d %q, want %q", tt.cmd, code, gotErr, tt.wantErr)
		}
	}
	if out, gotErr, code := run(t, e, fsys, "ss -tuln 2>/dev/null | wc -l"); code == 0 || out != "      0\n" || gotErr != "sh: ss: './ss' file does not exist\n" {
		t.Errorf("ss | wc -l = %d %q %q", code, out, gotErr)
	}
	if out, _, _ := run(t, e, fsys, "history | tail -5; echo $status"); out != "'./history' file does not exist|\n" {
		t.Errorf("pipeline $status = %q, want %q", out, "'./history' file does not exist|\n")
	}
	if out, gotErr, code := run(t, e, fsys, `sh -c 'printf '"'"'x'"'"''`); code == 0 || strings.Contains(gotErr, "bad command substitution") || !strings.Contains(gotErr, `sh: ": './"' file does not exist`) {
		t.Errorf("sh -c with \" operand = %d %q %q", code, out, gotErr)
	}
}

func TestInteractive(t *testing.T) {
	e, fsys := newTestEnv(t)
	in := strings.NewReader("echo one\nfor i in a\nload std; for i in a b {\necho x$i\n}\necho 'm|'\n\"$((1+1))\"\necho after\nexit\necho never\n")
	var out bytes.Buffer
	rw := struct {
		io.Reader
		io.Writer
	}{in, &out}
	var cmds []string
	e.RunInteractive(t.Context(), fsys, "/usr/inferno", rw, nil, func(cmd, _ string, _ int) { cmds = append(cmds, cmd) }, nil)
	got := out.String()
	for _, want := range []string{"; one\n", "; sh: for: './for' file does not exist\n", "; xa\nxb\n", "; after\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("transcript %q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "never") || len(cmds) != 7 {
		t.Errorf("commands = %q, transcript %q", cmds, got)
	}
	// A dangling operator at EOL must fail immediately rather than swallowing the next line.
	in2 := strings.NewReader("echo 'm|'\"$((1+1))\"\necho kept\nexit\n")
	out.Reset()
	cmds = nil
	e.RunInteractive(t.Context(), fsys, "/usr/inferno", struct {
		io.Reader
		io.Writer
	}{in2, &out}, nil, func(cmd, _ string, _ int) { cmds = append(cmds, cmd) }, nil)
	if !strings.Contains(out.String(), "sh: stdin: parse error: syntax error\n") || !strings.Contains(out.String(), "kept\n") || len(cmds) != 3 {
		t.Errorf("dangling op swallowed next line: cmds=%q out=%q", cmds, out.String())
	}

	// Bare sh reads piped stdin when non-interactive, and spawns an interactive
	// subshell when connected to the terminal (exit returns to the parent).
	if pipedOut, pipedErr, code := run(t, e, fsys, "echo 'echo from-pipe' | sh"); code != 0 || pipedOut != "from-pipe\n" || pipedErr != "" {
		t.Errorf("piped sh = %d %q %q, want 0 from-pipe", code, pipedOut, pipedErr)
	}
	in3 := strings.NewReader("sh\necho inner\nexit\necho outer\nexit\n")
	out.Reset()
	cmds = nil
	e.RunInteractive(t.Context(), fsys, "/usr/inferno", struct {
		io.Reader
		io.Writer
	}{in3, &out}, nil, func(cmd, _ string, _ int) { cmds = append(cmds, cmd) }, nil)
	if !strings.Contains(out.String(), "inner\n") || !strings.Contains(out.String(), "outer\n") || len(cmds) != 5 {
		t.Errorf("interactive subshell: cmds=%q out=%q", cmds, out.String())
	}
}

func TestHost(t *testing.T) {
	e, fsys := newTestEnv(t)
	for _, tt := range []struct{ cmd, want string }{
		{"os uname -a", "Linux virgil " + release + " " + kversion + " x86_64 GNU/Linux\n"},
		{"os id", "uid=1000(inferno) gid=1000(inferno) groups=1000(inferno),24(cdrom)"},
		{"os cat /etc/os-release", `PRETTY_NAME="Debian GNU/Linux 13 (trixie)"`},
		{"os pwd", emuRoot + "/usr/inferno\n"},
		{"os ps aux", "inferno     1919  0.0  0.4"},
		{"os ps aux", emuBin + " -r" + emuRoot + " -c1 /dis/sh.dis -l\n"},
		{"os sh -c 'cd /tmp; pwd'", "/tmp\n"},
		{"os ss -tlnp", "0.0.0.0:6666"},
	} {
		got, gotErr, code := run(t, e, fsys, tt.cmd)
		if code != 0 || !strings.Contains(got, tt.want) {
			t.Errorf("%s = %d %q %q, want %q", tt.cmd, code, got, gotErr, tt.want)
		}
	}
	if _, gotErr, code := run(t, e, fsys, "os cat /etc/shadow"); code == 0 || gotErr != "cat: /etc/shadow: Permission denied\n" {
		t.Errorf("os cat /etc/shadow = %d %q", code, gotErr)
	}
}

// fakeGetter serves an inert payload, or a 404, without a network.
type fakeGetter struct{ agents []string }

const payload = "#!/bin/sh\necho inert test payload\n"

func (g *fakeGetter) Get(_ context.Context, rawURL, ua string) (*fetch.Response, error) {
	g.agents = append(g.agents, ua)
	if strings.HasSuffix(rawURL, "/missing") {
		return &fetch.Response{URL: rawURL, Status: "404 Not Found", Code: 404, Addr: "203.0.113.9"}, nil
	}
	return &fetch.Response{URL: rawURL, Status: "200 OK", Code: 200, Addr: "203.0.113.9", Body: []byte(payload)}, nil
}

func TestDownloads(t *testing.T) {
	const site = "http://203.0.113.9"
	e, fsys := newTestEnv(t)
	g := &fakeGetter{}
	e.Fetcher = g

	_, gotErr, code := run(t, e, fsys, "webgrab "+site+"/bins/x86.sh")
	if code != 0 || gotErr != "created x86, 34 bytes\n" {
		t.Fatalf("webgrab = %d %q", code, gotErr)
	}
	if data, err := fsys.ReadFile("/usr/inferno/x86"); err != nil || string(data) != payload {
		t.Errorf("webgrab saved %q, %v", data, err)
	}
	if got := fsys.SourceURL("/usr/inferno/x86"); got != site+"/bins/x86.sh" {
		t.Errorf("webgrab source = %q", got)
	}
	if _, gotErr, _ := run(t, e, fsys, "webgrab "+site+"/missing"); gotErr != "status not ok: HTTP/1.1 404 Not Found\n" {
		t.Errorf("webgrab 404 = %q", gotErr)
	}

	// os wget runs in emu's host directory, the account's Inferno home,
	// whatever Inferno's dot is.
	if _, gotErr, code := run(t, e, fsys, "cd /tmp; os wget -q "+site+"/a.sh"); code != 0 {
		t.Fatalf("os wget = %d %q", code, gotErr)
	}
	if data, err := fsys.ReadFile("/usr/inferno/a.sh"); err != nil || string(data) != payload {
		t.Errorf("os wget saved %q, %v", data, err)
	}
	if _, gotErr, code := run(t, e, fsys, "os curl -o /tmp/b "+site+"/b"); code != 0 {
		t.Fatalf("os curl = %d %q", code, gotErr)
	}
	if got := fsys.SourceURL(hostLocal + "/tmp/b"); got != site+"/b" {
		t.Errorf("os curl source = %q", got)
	}
	want := []string{"Inferno/webgrab", "Inferno/webgrab", "Wget/1.25.0", "curl/8.14.1"}
	if strings.Join(g.agents, ",") != strings.Join(want, ",") {
		t.Errorf("user agents = %q, want %q", g.agents, want)
	}
}

func TestBounds(t *testing.T) {
	e, fsys := newTestEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var out, errOut bytes.Buffer
	code := e.RunExec(ctx, env.ExecRequest{FS: fsys, Cmd: "load std; x=0; while {} {x=$x}; echo done", Stdout: &out, Stderr: &errOut})
	if ctx.Err() != nil || code == 0 || strings.Contains(out.String(), "done") {
		t.Errorf("endless while loop: code %d, out %q, ctx %v", code, out.String(), ctx.Err())
	}
	out.Reset()
	e.RunExec(ctx, env.ExecRequest{FS: fsys, Cmd: "fn f {f}; load std; fn f {f}; f", Stdout: &out, Stderr: &errOut})
	if ctx.Err() != nil {
		t.Errorf("recursion did not stop: %v", ctx.Err())
	}
}

func TestProvisionUser(t *testing.T) {
	e, fsys := newTestEnv(t)
	if home := e.ProvisionUser(fsys, env.User{Name: "admin"}); home != "/usr/admin" {
		t.Fatalf("ProvisionUser = %q", home)
	}
	if n, err := fsys.Stat("/usr/admin/lib"); err != nil || !n.Mode.IsDir() {
		t.Errorf("/usr/admin/lib: %v", err)
	}
	if home := e.ProvisionUser(fsys, env.User{Name: "../x"}); home != "/usr/inferno" {
		t.Errorf("ProvisionUser(../x) = %q", home)
	}
}
