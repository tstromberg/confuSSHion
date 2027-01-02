package shell

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// newTestShell returns a non-interactive bash shell for root over a small tree,
// with cat, sh (ksh93), and bash as native programs and an Unknown that names
// what it ran.
func newTestShell(t *testing.T) (sh *Shell, stdout, stderr *strings.Builder) {
	t.Helper()
	dir := func() *vfs.Node { return &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512} }
	bin := func() *vfs.Node {
		return &vfs.Node{Mode: 0o555, Owner: "bin", Group: "bin", Size: 100, Source: bytes.NewReader(make([]byte, 100))}
	}
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":                      dir(),
		"/bin":                   {Mode: fs.ModeSymlink | 0o777, Target: "usr/bin"},
		"/usr":                   dir(),
		"/usr/bin":               dir(),
		"/usr/bin/cat":           bin(),
		"/usr/bin/vi":            bin(),
		"/usr/bin/bash":          bin(),
		"/usr/bin/sparcv7":       dir(),
		"/usr/bin/sparcv7/ksh93": bin(),
		"/usr/bin/sh":            {Mode: fs.ModeSymlink | 0o777, Target: "sparcv7/ksh93"},
		"/root":                  {Mode: fs.ModeDir | 0o700, Owner: "root", Group: "root", Size: 512},
		"/root/.bash_history":    {Mode: 0o600, Owner: "root", Group: "root", Data: []byte("zpool status\nsvcs -xv\n"), Size: 22},
		"/tmp":                   {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Owner: "root", Group: "sys", Size: 512},
		"/etc":                   dir(),
		"/dev":                   dir(),
		"/dev/null":              {Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666, Owner: "root", Group: "sys"},
		"/etc/motd":              {Mode: 0o644, Owner: "root", Group: "sys", Data: []byte("Oracle Corporation\tSunOS 5.11\t11.2\tJune 2014\n"), Size: 45},
		"/etc/.hidden":           {Mode: 0o644, Owner: "root", Group: "sys", Data: []byte("x"), Size: 1},
		"/etc/inet":              dir(),
		"/etc/inet/hosts":        {Mode: 0o444, Owner: "root", Group: "sys", Data: []byte("127.0.0.1 localhost\n"), Size: 20},
		"/etc/hosts":             {Mode: fs.ModeSymlink | 0o777, Target: "./inet/hosts"},
	})
	if err != nil {
		t.Fatalf("NewBase() error = %v", err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	s := New(fsys, 100, "/root", map[string]string{"PATH": "/usr/bin:/usr/sbin", "HOME": "/root"})
	var out, errs strings.Builder
	s.Stdin, s.Stdout, s.Stderr = strings.NewReader(""), &out, &errs
	cat := func(_ context.Context, p *Proc) int {
		if len(p.Args) == 1 {
			io.Copy(p.Stdout, p.Stdin) //nolint:errcheck // test helper
			return 0
		}
		for _, a := range p.Args[1:] {
			data, err := p.Sh.FS.ReadFile(p.Abs(a))
			if err != nil {
				p.Errorf("cat: cannot open %s", a)
				return 2
			}
			p.Stdout.Write(data) //nolint:errcheck // test helper
		}
		return 0
	}
	s.Cmds = map[string]Command{
		"/usr/bin/cat":           cat,
		"/usr/bin/bash":          Bash,
		"/usr/bin/sparcv7/ksh93": Sh,
	}
	s.Unknown = func(_ context.Context, p *Proc) int {
		printf(p.Stdout, "unknown %s %q\n", p.Path, p.Args)
		return 0
	}
	return s, &out, &errs
}

func TestRunBash(t *testing.T) {
	tests := []struct {
		name, src, out, err string
		status              int
	}{
		{"echo default", `echo hello   world; echo 'a\tb'`, "hello world\na\\tb\n", "", 0},
		{"echo flags", `echo -n hi; echo -e '!\t\x41\c'; echo -E '\n'`, "hi!\tA\\n\n", "", 0},
		{"quoting", `x='a  b'; echo $x "$x" '$x' \$x`, "a b a  b $x $x\n", "", 0},
		{"ansi c quote", `echo $'a\tb\x21'`, "a\tb!\n", "", 0},
		{"cmd subst", "echo $(echo hi) `echo there`", "hi there\n", "", 0},
		{"arith exp", `x=3; echo $((1 + x * 4)) $((x += 2)) $((x++)) $x $((10 > 2 ? 7 : 9))`, "13 5 5 6 7\n", "", 0},
		{"arith cmd", `x=0; (( x++ )); echo $?; (( x == 1 )) && echo ok`, "1\nok\n", "", 0},
		{"c style for", `for ((i=0; i<4; i++)); do echo -n $i; done; echo`, "0123\n", "", 0},
		{"negation", `! true; echo $?; ! false; echo $?`, "1\n0\n", "", 0},
		{"status not found", `true; echo $?; nosuch; echo $?`, "0\n127\n", "bash: line 1: nosuch: command not found\n", 0},
		{"and or", `true && echo y || echo n; nosuch 2>/dev/null || echo n`, "y\nn\n", "", 0},
		{"redirect after failure", `false; > /tmp/f && test -f /tmp/f`, "", "", 0},
		{"assignment after failure", `false; saved=$? && echo "$saved"`, "1\n", "", 0},
		{"assignment with substitution", `first=$(false) last=$(exit 7)`, "", "", 7},
		{"assignment with empty substitution", `false; empty=$()`, "", "", 0},
		{"redirect with substitution", `>"$(echo /tmp/f; exit 7)"`, "", "", 7},
		{"failed redirect stops and list", `> /nodir/f && echo wrong; echo "$?"`, "1\n", "bash: line 1: /nodir/f: No such file or directory\n", 0},
		{"if elif", `if [ a == b ]; then echo 1; elif test 1 -lt 2; then echo 2; else echo 3; fi`, "2\n", "", 0},
		{"double bracket", `s="solaris-11.2"; [[ $s == sol* && -e /etc/motd && ! -z $s && $s =~ 11\.[0-9]+ ]] && echo ok`, "ok\n", "", 0},
		{"double bracket var set", `unset FOO; [[ -v FOO ]] && echo bad; FOO=""; [[ -v FOO ]] && echo set`, "set\n", "", 0},
		{"for break", `for i in 1 2 3; do for j in x y; do echo $i$j; break 2; done; done`, "1x\n", "", 0},
		{"while continue", `n=0; while ((n < 4)); do ((n++)); ((n == 2)) && continue; echo $n; done`, "1\n3\n4\n", "", 0},
		{"case", `case foo.tar in *.gz) echo gz;; *.tar|*.tgz) echo tar;; esac`, "tar\n", "", 0},
		{"function local", `x=outer; f() { local x=inner; echo "$# $1 $x"; return 3; }; f a b; echo "$? $x"`, "2 a inner\n3 outer\n", "", 0},
		{"param ops", `s="/usr/bin/bash"; echo ${#s} ${s#*/} ${s##*/} ${s%/*} "[${s%%/*}]" ${s/bin/sbin} ${s:1:3}`, "13 usr/bin/bash bash /usr/bin [] /usr/sbin/bash usr\n", "", 0},
		{"param case", `v=hello; echo ${v^} ${v^^}`, "Hello HELLO\n", "", 0},
		{"default assign", `echo ${U:-dflt} ${U-unset} ${A:=set}; echo $A`, "dflt unset set\nset\n", "", 0},
		{"error unset", `echo ${Q:?}; echo after`, "", "bash: line 1: Q: parameter null or not set\n", 127},
		{"tilde", `cd /tmp; cd ~; pwd; echo ~/sub`, "/root\n/root/sub\n", "", 0},
		{"cd dash", `cd /tmp; cd -; pwd`, "/root\n/root\n", "", 0},
		{"export assign", `export FOO=bar; bash -c 'echo $FOO'`, "bar\n", "", 0},
		{"typeset ps1", `typeset +x PS1='\u@\h:\w\$ '; echo "$PS1"`, `\u@\h:\w\$ ` + "\n", "", 0},
		{"test -e", `[ -e /etc/motd -a -L /bin -a -O /root ] && echo ok`, "ok\n", "", 0},
		{"braces", `echo a{b,c}d {1..3} '{x,y}' {lone}; {echo,hi}|cat`, "abd acd 1 2 3 {x,y} {lone}\nhi\n", "", 0},
		{"brace bomb", `echo {1..9999}{1..9999}{1..9999}; echo after`, "after\n", "bash: line 1: expansion would exceed 1048576 fields\n", 0},
		{"glob", `cd /etc; echo *; echo .h*; echo /usr/*/c?t; echo none*`, "hosts inet motd\n.hidden\n/usr/bin/cat\nnone*\n", "", 0},
		{"at", `set -- 'a b' c; for i in "$@"; do echo "<$i>"; done; echo $#`, "<a b>\n<c>\n2\n", "", 0},
		{"pipe and pipeall", `echo piped | cat; cat /nope |& cat`, "piped\ncat: cannot open /nope\n", "", 0},
		{"redirect and herestring", `cat <<< "hello $HOME"; echo one > /tmp/f; echo two >> /tmp/f; cat < /tmp/f`, "hello /root\none\ntwo\n", "", 0},
		{"redirect both", `cat /nope &> /tmp/both; cat /tmp/both`, "cat: cannot open /nope\n", "", 0},
		{"cannot create", `echo x > /nodir/f`, "", "bash: line 1: /nodir/f: No such file or directory\n", 1},
		{"heredoc", "x=v\ncat <<EOF\n$x\nEOF\ncat <<'EOF'\n$x\nEOF\n", "v\n$x\n", "", 0},
		{"read", "read -r x y <<< 'a b c'; echo $y", "b c\n", "", 0},
		{"subshell", `x=1; (x=2; cd /tmp); echo $x; pwd`, "1\n/root\n", "", 0},
		{"command -v", `command -v cd cat nosuch; echo $?`, "cd\n/usr/bin/cat\n1\n", "", 0},
		{"type", `type cd cat nosuch`, "cd is a shell builtin\ncat is /usr/bin/cat\n", "bash: line 1: type: nosuch: not found\n", 1},
		{"printf", `printf '%s=%02d\n' n 7`, "n=07\n", "", 0},
		{"umask", `umask; umask 077; umask`, "0022\n0077\n", "", 0},
		{"syntax error", `fi`, "", "bash: -c: line 1: syntax error near unexpected token `fi'\nbash: -c: line 1: `fi'\n", 2},
		{"unterminated", `if true; then`, "", "bash: -c: line 2: syntax error: unexpected end of file from `if' command on line 1\n", 2},
		{"unknown program", `vi /etc/motd`, "unknown /usr/bin/vi [\"vi\" \"/etc/motd\"]\n", "", 0},
		{"exit status", `echo a; exit 42; echo b`, "a\n", "", 42},
		{"endless loop", `while true; do :; done; echo done`, "", "", 0},
		{"endless arith loop", `while ((1)); do ((1)); done`, "", "", 0},
		{"recursive func", `f() { f; }; f`, "", "bash: line 1: f: maximum function nesting level exceeded\n", 1},
		{"recursive arith", `a=b; b=a; echo $((a))`, "", "bash: line 1: expression recursion level exceeded\n", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, out, errs := newTestShell(t)
			gotStatus := s.RunCommand(t.Context(), tt.src)
			if out.String() != tt.out {
				t.Errorf("stdout = %q, want %q", out, tt.out)
			}
			if errs.String() != tt.err {
				t.Errorf("stderr = %q, want %q", errs, tt.err)
			}
			if gotStatus != tt.status {
				t.Errorf("status = %d, want %d", gotStatus, tt.status)
			}
		})
	}
}

func TestKsh93Dialect(t *testing.T) {
	s, out, errs := newTestShell(t)
	s.RunCommand(t.Context(), `sh -c 'echo "a\tb\c"; echo -n X; umask; nosuch; echo $?'`)
	if want := "a\tbX0022\n127\n"; out.String() != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if want := "sh: nosuch: not found\n"; errs.String() != want {
		t.Errorf("stderr = %q, want %q", errs, want)
	}
}

func TestEchoDialects(t *testing.T) {
	miraiCmd := `echo -en "\x48\x45\x4c\x4c\x4f\x57\x4f\x52\x4c\x44"`
	cases := []struct {
		name    string
		shell   string
		busybox bool
		cmd     string
		want    string
	}{
		{"bash-mirai", "/bin/bash", false, miraiCmd, "HELLOWORLD"},
		{"busybox-ash-mirai", "/bin/ash", false, miraiCmd, "HELLOWORLD"},
		{"busybox-sh-mirai", "/bin/sh", true, miraiCmd, "HELLOWORLD"},
		{"bsd-sh-mirai", "/bin/sh", false, miraiCmd, `-en \x48\x45\x4c\x4c\x4f\x57\x4f\x52\x4c\x44` + "\n"},
		{"openbsd-ksh-mirai", "/bin/ksh", false, miraiCmd, `-en \x48\x45\x4c\x4c\x4f\x57\x4f\x52\x4c\x44` + "\n"},
		{"bsd-sh-separate-flags", "/bin/sh", false, `echo -n -e 'a\tb\x48'`, "a\tb\\x48"},
		{"solaris-ksh93", "/usr/bin/sh", false, `echo "a\tb\c"`, "a\tb"},
		{"aix-ksh", "/usr/bin/ksh", false, `echo "a\tb\c"`, "a\tb"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nodes := map[string]*vfs.Node{
				"/":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
				"/bin": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
			}
			if tc.busybox {
				nodes["/bin/busybox"] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "root"}
			}
			base, err := vfs.NewBase(nodes)
			if err != nil {
				t.Fatalf("vfs.NewBase: %v", err)
			}
			fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			sh := New(fsys, 100, "/", map[string]string{"SHELL": tc.shell, "PATH": "/bin:/usr/bin"})
			var out bytes.Buffer
			sh.Stdout = &out
			sh.RunCommand(t.Context(), tc.cmd)
			if out.String() != tc.want {
				t.Errorf("%s (%s): got %q, want %q", tc.name, tc.cmd, out.String(), tc.want)
			}
		})
	}
}

func TestScripts(t *testing.T) {
	s, out, errs := newTestShell(t)
	steps := []string{
		`printf '#!/usr/bin/sh\necho script $1\n' > /tmp/a`,
		`/tmp/a x`, // not executable
		`printf 'echo plain\n' > /tmp/b`,
		`printf '#!/usr/bin/nope\n' > /tmp/c`,
	}
	for _, src := range steps {
		s.Run(t.Context(), src)
	}
	if want := "bash: line 1: /tmp/a: Permission denied\n"; errs.String() != want {
		t.Errorf("stderr = %q, want %q", errs, want)
	}
	errs.Reset()

	for _, p := range []string{"/tmp/a", "/tmp/b", "/tmp/c"} {
		if err := s.FS.Chmod(p, 0o755); err != nil {
			t.Fatalf("Chmod(%s) error = %v", p, err)
		}
	}
	s.Run(t.Context(), `/tmp/a x; cd /tmp; ./b; ./c`)
	if want := "script x\nplain\n"; out.String() != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if want := "bash: line 1: ./c: /usr/bin/nope: bad interpreter: No such file or directory\n"; errs.String() != want {
		t.Errorf("stderr = %q, want %q", errs, want)
	}
}

func TestInteractiveSession(t *testing.T) {
	s, out, _ := newTestShell(t)
	tty := &scriptTTY{
		lines: []string{
			"if true",
			"then",
			"echo multi",
			"fi",
			"history",
			"exit 7",
		},
	}
	s.TTY = tty
	status := s.RunInteractive(t.Context(), nil, func(sh *Shell) string {
		return "root@t4:" + sh.Dir + "# "
	})
	if status != 7 {
		t.Errorf("RunInteractive() status = %d, want 7", status)
	}
	if !strings.Contains(out.String(), "multi\n") {
		t.Errorf("stdout missing multi-line output: %q", out.String())
	}
	// History should include entries loaded from /root/.bash_history plus session commands.
	if !strings.Contains(out.String(), "zpool status") || !strings.Contains(out.String(), "history") {
		t.Errorf("history output missing expected entries: %q", out.String())
	}
	if len(tty.prompts) < 4 || tty.prompts[0] != "root@t4:/root# " || tty.prompts[1] != "> " {
		t.Errorf("prompts = %q", tty.prompts)
	}
}

func TestInteractiveTerminal(t *testing.T) {
	s, _, _ := newTestShell(t)
	// Send "echo hexx\b\bllo\r" (backspace editing), then up-arrow + enter (history), then Ctrl-D (EOF).
	in := bytes.NewBufferString("echo hexx\x7f\x7fllo\r\x1b[A\r\x04")
	var out bytes.Buffer
	rw := struct {
		io.Reader
		io.Writer
	}{in, &out}
	status := s.RunInteractive(t.Context(), rw, func(*Shell) string { return "# " })
	if status != 0 {
		t.Errorf("RunInteractive(term) status = %d, want 0", status)
	}
	if strings.Count(out.String(), "hello") < 2 {
		t.Errorf("terminal output did not echo edited + recalled command:\n%q", out.String())
	}
}

func TestUnsupportedLogging(t *testing.T) {
	s, _, _ := newTestShell(t)
	s.Dialect = DialectPOSIX // whose shells have neither of these
	var kinds []string
	s.OnUnsupported = func(kind, _ string) {
		kinds = append(kinds, kind)
	}
	s.RunCommand(t.Context(), `echo ${!a}; echo ${!b*}`)
	if len(kinds) < 2 {
		t.Errorf("OnUnsupported recorded %v, want at least 2 entries", kinds)
	}
}

func TestJobs(t *testing.T) {
	s, out, _ := newTestShell(t)
	s.Run(t.Context(), `true & true & jobs`)
	jobs := s.Jobs()
	if len(jobs) != 2 || jobs[0].Cmd != "true" {
		t.Fatalf("Jobs() = %+v, want two jobs running true", jobs)
	}
	// A non-interactive bash does not announce background jobs, and marks
	// the current job + and the previous one -.
	want := "[1]-  Running                    true &\n[2]+  Running                    true &\n"
	if out.String() != want {
		t.Errorf("jobs output = %q, want %q", out.String(), want)
	}
	pid := jobs[0].PID
	if !s.Kill(pid) || s.Kill(pid) {
		t.Errorf("Kill() should succeed once")
	}
	if got := s.Vars["?"]; got != "" {
		t.Errorf("$? leaked into Vars: %q", got)
	}
}

func TestBackgroundFailedExecNotRegistered(t *testing.T) {
	s, _, _ := newTestShell(t)
	s.Dir = "/tmp"

	// Missing binary: background command still sets $? = 0, but must not
	// leave a ghost job or virtual process for pgrep/ps to match.
	s.Run(t.Context(), `./missing >/dev/null 2>&1 &`)
	if s.Status != 0 {
		t.Fatalf("background missing status = %d, want 0", s.Status)
	}
	if jobs := s.Jobs(); len(jobs) != 0 {
		t.Errorf("Jobs() after missing bg = %+v, want empty", jobs)
	}
	if procs := ListProcs(s.FS); len(procs) != 0 {
		t.Errorf("ListProcs() after missing bg = %+v, want empty", procs)
	}

	// Executable whose handler rejects it (e.g. wrong ELF arch -> exit 126).
	if err := s.FS.WriteFile("/tmp/.sysd", []byte("\x7fELF\x02\x01\x01\x00"), 0o755, false); err != nil {
		t.Fatal(err)
	}
	s.Unknown = func(_ context.Context, _ *Proc) int { return 126 }
	s.Run(t.Context(), `./.sysd >/dev/null 2>&1 &`)
	if len(s.Jobs()) != 0 || len(ListProcs(s.FS)) != 0 {
		t.Errorf("failed ELF bg left jobs=%+v procs=%+v", s.Jobs(), ListProcs(s.FS))
	}

	// Succeeding background binary stays registered.
	s.Unknown = func(_ context.Context, _ *Proc) int { return 0 }
	s.Run(t.Context(), `./.sysd >/dev/null 2>&1 &`)
	if len(s.Jobs()) != 1 || len(ListProcs(s.FS)) != 1 {
		t.Errorf("running ELF bg got jobs=%+v procs=%+v, want 1 each", s.Jobs(), ListProcs(s.FS))
	}
}

type scriptTTY struct {
	lines   []string
	prompts []string
	idx     int
}

func (t *scriptTTY) SetPrompt(p string) {
	t.prompts = append(t.prompts, p)
}

func (t *scriptTTY) ReadLine() (string, error) {
	if t.idx >= len(t.lines) {
		return "", io.EOF
	}
	line := t.lines[t.idx]
	t.idx++
	return line, nil
}

func (t *scriptTTY) ReadPassword(string) (string, error) { return "", io.EOF }

func TestRunInteractiveCallbacks(t *testing.T) {
	s, out, _ := newTestShell(t)
	s.TTY = &scriptTTY{lines: []string{"echo hello world", "false"}}
	var started []string
	type recorded struct {
		cmd, output string
		exitCode    int
	}
	var done []recorded
	s.OnCommandStart = func(cmd string) {
		started = append(started, cmd)
	}
	s.OnCommand = func(cmd, output string, exitCode int) {
		done = append(done, recorded{cmd: cmd, output: output, exitCode: exitCode})
	}
	status := s.RunInteractive(t.Context(), nil, func(*Shell) string { return "$ " })
	if status != 1 {
		t.Fatalf("RunInteractive status = %d, want 1", status)
	}
	if len(started) != 2 || started[0] != "echo hello world" || started[1] != "false" {
		t.Errorf("OnCommandStart = %v", started)
	}
	if len(done) != 2 || done[0].output != "hello world\n" || done[0].exitCode != 0 || done[1].exitCode != 1 {
		t.Errorf("OnCommand = %+v", done)
	}
	if out.String() != "hello world\nexit\n" {
		t.Errorf("stdout = %q, want %q", out.String(), "hello world\nexit\n")
	}
}

func TestInteractiveStdinTerminatesOnEOF(t *testing.T) {
	s, _, _ := newTestShell(t)
	s.TTY = &scriptTTY{lines: []string{"cat > /tmp/pasted", "line one", "line two"}}
	s.RunInteractive(t.Context(), nil, func(*Shell) string { return "$ " })
	got, err := s.FS.ReadFile("/tmp/pasted")
	if err != nil || string(got) != "line one\nline two\n" {
		t.Errorf("/tmp/pasted = %q, %v; want line one\\nline two\\n", got, err)
	}
}

func TestExecDelayOnlyForExternalCommands(t *testing.T) {
	s, _, _ := newTestShell(t)
	var delayed []string
	s.ExecDelay = func(_ context.Context, p string) {
		delayed = append(delayed, p)
	}
	s.Run(t.Context(), "echo builtin; cat /etc/motd")
	if len(delayed) != 1 || delayed[0] != "/usr/bin/cat" {
		t.Errorf("delayed = %v, want [/usr/bin/cat]", delayed)
	}
}

func TestMatch(t *testing.T) {
	tests := []struct {
		pat, s string
		want   bool
	}{
		{"*.c", "a.c", true},
		{"*", "a/b", true},
		{"?", "ab", false},
		{"[a-c]x", "bx", true},
		{"[!a-c]x", "bx", false},
		{"[^a-c]x", "bx", false},
		{"[]]", "]", true},
		{`\*`, "*", true},
		{`\*`, "a", false},
		{"[", "[", true},
		{"a.b", "axb", false},
	}
	for _, tt := range tests {
		if got := match(tt.pat, tt.s); got != tt.want {
			t.Errorf("match(%q, %q) = %v, want %v", tt.pat, tt.s, got, tt.want)
		}
	}
}

func TestAtExpansionEmptyAfterShift(t *testing.T) {
	s, out, errBuf := newTestShell(t)
	script := `
count_args() { printf 'argc=%d' "$#"; for a in "$@"; do printf '|%s' "$a"; done; printf '\n'; }
_try() { "$@" </dev/null; }
_find() { name=$1; shift; _try "$name" "$@"; }
_find count_args
_find count_args a b
_find count_args ""
_find cat && printf 'cat-ok\n'
`
	s.Run(t.Context(), script)
	if s.Status != 0 {
		t.Fatalf("status=%d stderr=%q", s.Status, errBuf.String())
	}
	want := "argc=0\nargc=2|a|b\nargc=1|\ncat-ok\n"
	if out.String() != want {
		t.Errorf("stdout = %q, want %q", out.String(), want)
	}
}

func TestPrintfAdvanced(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{`printf '%s,' a b c`, "a,b,c,"},
		{`printf -- '-n %s\n' ok`, "-n ok\n"},
		{`printf -v out '%d|%s' 42 hi; printf '%s' "$out"`, "42|hi"},
		{`printf '%i|%u|%x|%X|%o' -7 42 255 255 64`, "-7|42|ff|FF|100"},
		{`printf '%u' -1`, "18446744073709551615"},
		{`printf '%d' "'A"`, "65"},
		{`printf '%*s|%0*d' 5 hi 4 7`, "   hi|0007"},
		{`printf '%.2f' 3.14159`, "3.14"},
		{`printf '%b' 'a\nb\cignored'`, "a\nb"},
		{`printf '%q' "a b'c"`, `a\ b\'c`},
		{`printf '\n%s|%s\n' small_math "$((295*949+64))"`, "\nsmall_math|280019\n"},
	}
	for _, tc := range cases {
		s, out, errBuf := newTestShell(t)
		s.Run(t.Context(), tc.cmd)
		if s.Status != 0 {
			t.Errorf("%q: status=%d stderr=%q", tc.cmd, s.Status, errBuf.String())
			continue
		}
		if out.String() != tc.want {
			t.Errorf("%q: stdout = %q, want %q", tc.cmd, out.String(), tc.want)
		}
	}
}

func TestArithAdvanced(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{`x="2+3"; echo $((x*4))`, "20\n"},
		{`echo $((295*949+64)) $((604*670+73))`, "280019 404753\n"},
		{`echo $((16#ff)) $((2#101010)) $((64#10)) $((64#_))`, "255 42 64 63\n"},
		{`a="1+2"; a=$((a+3)); echo $((++a)) $a`, "7 7\n"},
	}
	for _, tc := range cases {
		s, out, errBuf := newTestShell(t)
		s.Run(t.Context(), tc.cmd)
		if s.Status != 0 {
			t.Errorf("%q: status=%d stderr=%q", tc.cmd, s.Status, errBuf.String())
			continue
		}
		if out.String() != tc.want {
			t.Errorf("%q: stdout = %q, want %q", tc.cmd, out.String(), tc.want)
		}
	}
}

func TestShellPrefixAndShebangFallback(t *testing.T) {
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":       {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel"},
		"/bin":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel"},
		"/bin/sh": {Mode: 0o555, Owner: "root", Group: "wheel", Size: 100},
		"/tmp":    {Mode: fs.ModeDir | 0o777, Owner: "root", Group: "wheel"},
	})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	if err := fsys.WriteFile("/tmp/upnpsetup", []byte("echo ok\n"), 0o755, false); err != nil {
		t.Fatal(err)
	}

	s := New(fsys, 200, "/tmp", map[string]string{"PATH": "/bin", "HOME": "/root", "SHELL": "/bin/ksh"})
	var out, errs bytes.Buffer
	s.Stdout = &out
	s.Stderr = &errs
	s.Cmds = map[string]Command{"/bin/sh": Sh}

	s.RunCommand(t.Context(), `nosuchcmd`)
	if errs.String() != "ksh: nosuchcmd: not found\n" {
		t.Errorf("ksh stderr = %q, want %q", errs.String(), "ksh: nosuchcmd: not found\n")
	}
	errs.Reset()
	s.RunCommand(t.Context(), `./upnpsetup`)
	if s.Status != 0 || out.String() != "ok\n" || errs.String() != "" {
		t.Errorf("./upnpsetup status=%d out=%q err=%q, want 0/ok/empty", s.Status, out.String(), errs.String())
	}
}

func TestInteractiveSubshellAndPipedSh(t *testing.T) {
	s, out, errBuf := newTestShell(t)
	s.FS.User = "enable"
	s.FS.Group = "enable"
	s.Cmds["/usr/bin/sparcv7/ksh93"] = POSIXSh
	s.Cmds["/usr/bin/sh"] = POSIXSh

	tty := &scriptTTY{lines: []string{
		"echo 'echo piped-ok' | sh",
		"sh",
		"nosuchcmd",
		"exit",
		"echo back-in-bash",
	}}
	s.TTY = tty

	type rec struct {
		cmd, output string
		exitCode    int
	}
	var events []rec
	s.OnCommand = func(cmd, output string, exitCode int) {
		events = append(events, rec{cmd: cmd, output: output, exitCode: exitCode})
	}

	s.RunInteractive(t.Context(), nil, func(*Shell) string { return "enable@ml-node-01:~$ " })

	// Piped sh must run its stdin script even in an interactive session.
	if !strings.Contains(out.String(), "piped-ok\n") {
		t.Errorf("piped sh did not run; stdout=%q", out.String())
	}
	// After `exit` inside child sh, parent bash stays alive and runs `echo back-in-bash`.
	if !strings.Contains(out.String(), "back-in-bash\n") {
		t.Errorf("exit inside child sh killed parent shell; stdout=%q", out.String())
	}
	// Error inside child sh uses POSIX `sh:` prefix, not `bash:`.
	if !strings.Contains(errBuf.String(), "sh: nosuchcmd:") {
		t.Errorf("expected sh: error prefix, got stderr=%q", errBuf.String())
	}
	// Prompts should switch from bash prompt to `$ ` inside sh, then back to bash prompt after exit.
	wantPrompts := []string{
		"enable@ml-node-01:~$ ",
		"enable@ml-node-01:~$ ",
		"$ ",
		"$ ",
		"enable@ml-node-01:~$ ",
		"enable@ml-node-01:~$ ",
	}
	if !slices.Equal(tty.prompts, wantPrompts) {
		t.Errorf("prompts = %q, want %q", tty.prompts, wantPrompts)
	}
	// OnCommand order: piped cmd, sh (flushed with empty output BEFORE child cmds), nosuchcmd, exit, back-in-bash.
	wantCmds := []string{"echo 'echo piped-ok' | sh", "sh", "nosuchcmd", "exit", "echo back-in-bash"}
	if len(events) != len(wantCmds) {
		t.Fatalf("events = %+v, want %d cmds", events, len(wantCmds))
	}
	for i, w := range wantCmds {
		if events[i].cmd != w {
			t.Errorf("events[%d].cmd = %q, want %q", i, events[i].cmd, w)
		}
	}
	if events[1].output != "" || events[1].exitCode != 0 {
		t.Errorf("sh event = %+v, want empty output and exit 0", events[1])
	}
}

func TestBashIndexedArraysAndNologinGuard(t *testing.T) {
	s, out, errBuf := newTestShell(t)
	var unsupported []string
	s.OnUnsupported = func(kind, detail string) {
		unsupported = append(unsupported, kind+":"+detail)
	}
	script := `
MALWARE_DIRS=("/usr/.work" "/usr/bin/dpkgd" "/usr/bin/bsd-port")
MALWARE_DIRS+=("/tmp/extra")
echo "count=${#MALWARE_DIRS[@]} second=${MALWARE_DIRS[1]} last=${MALWARE_DIRS[-1]}"
for d in "${MALWARE_DIRS[@]}"; do
    echo "dir=$d"
done
unset MALWARE_DIRS
echo "after=${#MALWARE_DIRS[@]}"
`
	s.Run(t.Context(), script)
	if len(unsupported) != 0 {
		t.Errorf("unexpected OnUnsupported calls: %v", unsupported)
	}
	if errBuf.Len() != 0 {
		t.Errorf("unexpected stderr: %q", errBuf.String())
	}
	want := "count=4 second=/usr/bin/dpkgd last=/tmp/extra\ndir=/usr/.work\ndir=/usr/bin/dpkgd\ndir=/usr/bin/bsd-port\ndir=/tmp/extra\nafter=0\n"
	if out.String() != want {
		t.Errorf("stdout = %q, want %q", out.String(), want)
	}

	// Non-shell SHELL values such as /usr/sbin/nologin must never leak "nologin:" as $0.
	var nlErr strings.Builder
	nlSh := New(s.FS, 101, "/tmp", map[string]string{"PATH": "/usr/bin", "SHELL": "/usr/sbin/nologin"})
	nlSh.Stdout = io.Discard
	nlSh.Stderr = &nlErr
	nlSh.Run(t.Context(), "nosuchcmd")
	if strings.HasPrefix(nlErr.String(), "nologin:") {
		t.Errorf("nologin shell leaked into error prefix: %q", nlErr.String())
	}
}

func TestBashEnableBuiltin(t *testing.T) {
	s, out, errBuf := newTestShell(t)
	if rc := s.RunCommand(t.Context(), "enable"); rc != 0 || errBuf.Len() != 0 {
		t.Fatalf("bash enable => rc=%d err=%q", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "enable cd\n") || !strings.Contains(out.String(), "enable enable\n") {
		t.Errorf("bash enable missing expected builtins:\n%s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if rc := s.RunCommand(t.Context(), "enable bogus"); rc != 1 || !strings.Contains(errBuf.String(), "not a shell builtin") {
		t.Errorf("bash enable bogus => rc=%d err=%q", rc, errBuf.String())
	}

	// POSIX / BSD sh does not have an enable builtin.
	posixSh := New(s.FS, 102, "/tmp", map[string]string{"PATH": "/usr/bin", "SHELL": "/bin/sh"})
	var pOut, pErr strings.Builder
	posixSh.Stdout = &pOut
	posixSh.Stderr = &pErr
	if rc := posixSh.RunCommand(t.Context(), "enable"); rc != 127 || !strings.Contains(pErr.String(), "not found") {
		t.Errorf("POSIX enable => rc=%d out=%q err=%q, want 127 not found", rc, pOut.String(), pErr.String())
	}
}

// TestSystemDirFallback checks that a stock binary found via PATH in one
// system directory runs the native program registered under a sibling one,
// while binaries elsewhere still go to Unknown.
func TestSystemDirFallback(t *testing.T) {
	dir := func() *vfs.Node { return &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", Size: 4096} }
	bin := func() *vfs.Node {
		return &vfs.Node{Mode: 0o755, Owner: "root", Group: "root", Size: 100, Source: bytes.NewReader(make([]byte, 100))}
	}
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":               dir(),
		"/sbin":           dir(),
		"/sbin/lspci":     bin(),
		"/opt":            dir(),
		"/opt/bin":        dir(),
		"/opt/bin/lspci2": bin(),
		"/usr":            dir(),
		"/usr/bin":        dir(),
		"/root":           dir(),
	})
	if err != nil {
		t.Fatalf("NewBase() error = %v", err)
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	s := New(fsys, 100, "/root", map[string]string{"PATH": "/usr/bin:/sbin:/opt/bin", "HOME": "/root"})
	var out strings.Builder
	s.Stdin, s.Stdout, s.Stderr = strings.NewReader(""), &out, io.Discard
	native := func(_ context.Context, p *Proc) int {
		printf(p.Stdout, "native %s\n", p.Path)
		return 0
	}
	s.Cmds = map[string]Command{"/usr/bin/lspci": native, "/usr/bin/lspci2": native}
	s.Unknown = func(_ context.Context, p *Proc) int {
		printf(p.Stdout, "unknown %s\n", p.Path)
		return 0
	}
	tests := []struct{ cmd, want string }{
		{"lspci", "native /sbin/lspci\n"},
		{"/sbin/lspci", "native /sbin/lspci\n"},
		{"lspci2", "unknown /opt/bin/lspci2\n"},
	}
	for _, tt := range tests {
		out.Reset()
		s.Run(context.Background(), tt.cmd)
		if out.String() != tt.want {
			t.Errorf("Run(%q) output = %q, want %q", tt.cmd, out.String(), tt.want)
		}
	}
}

// TestDashDialect checks dash wording against dash 0.5 output.
func TestDashDialect(t *testing.T) {
	tests := []struct {
		src, out, err string
	}{
		{"nope", "", "sh: 1: nope: not found\n"},
		{"true\nnope", "", "sh: 2: nope: not found\n"},
		{"/tmp", "", "sh: 1: /tmp: Permission denied\n"},
		{"./nope", "", "sh: 1: ./nope: not found\n"},
		{"cd /etc/motd", "", "sh: 1: cd: can't cd to /etc/motd\n"},
		{"[ a", "", "sh: 1: [: missing ]\n"},
		{"[ a -eq 1 ]", "", "sh: 1: [: Illegal number: a\n"},
		{"exit x", "", "sh: 1: exit: Illegal number: x\n"},
		{"cd /tmp b; pwd", "/tmp\n", ""},
		{"shift 3", "", "sh: 1: shift: can't shift that many\n"},
		{". ./nope", "", "sh: 1: .: cannot open ./nope: No such file\n"},
		{"umask", "0022\n", ""},
		{"echo )", "", "sh: 1: Syntax error: \")\" unexpected\n"},
		{`echo -e "a\tb\x41\101\c"; echo z`, "-e a\tb\\x41Az\n", ""},
		{`echo -n x; echo -n -e y; echo`, "x-e y\n", ""},
		{`echo "[\e][\0101][\08]"`, "[\\e][A][\x008]\n", ""},
		{`echo -en "\x48\x49"`, "-en \\x48\\x49\n", ""},
	}
	for _, tt := range tests {
		s, out, errs := newTestShell(t)
		s.Dialect = DialectDash
		s.Params = []string{"sh"}
		s.Run(t.Context(), tt.src)
		if out.String() != tt.out || errs.String() != tt.err {
			t.Errorf("dash %q: stdout = %q, stderr = %q; want %q, %q", tt.src, out, errs, tt.out, tt.err)
		}
	}
}

// TestDashBuiltins checks dash's builtin and redirection errors, as dash
// 0.5 prints them.
func TestDashBuiltins(t *testing.T) {
	tests := []struct {
		src, out, err string
	}{
		{"readonly x=1; x=2; echo after", "", "sh: 1: x: is read only\n"},
		{"readonly x=1; unset x; echo after", "", "sh: 1: unset: x: is read only\n"},
		{"readonly x=1; readonly x=3; echo after", "", "sh: 1: readonly: x: is read only\n"},
		{"local x", "", "sh: 1: local: not in a function\n"},
		{`printf "%d|\n" abc 12`, "0|\n12|\n", "sh: 1: printf: abc: expected numeric value\n"},
		{"echo x >&5; echo $?", "2\n", "sh: 1: 5: Bad file descriptor\n"},
		{"cat </nonexist; echo $?", "2\n", "sh: 1: cannot open /nonexist: No such file\n"},
		{"echo y >/nonexist/f; echo $?", "2\n", "sh: 1: cannot create /nonexist/f: Directory nonexistent\n"},
		{"true & echo done", "done\n", ""},
		{"if true", "", "sh: 1: Syntax error: end of file unexpected (expecting \"then\")\n"},
		{"while true; do", "", "sh: 1: Syntax error: end of file unexpected (expecting \"done\")\n"},
		{"case x in", "", "sh: 1: Syntax error: end of file unexpected (expecting \")\")\n"},
		{"echo ${x", "", "sh: 1: Syntax error: Missing '}'\n"},
		{`echo "abc`, "", "sh: 1: Syntax error: Unterminated quoted string\n"},
		{"echo ;;", "", "sh: 1: Syntax error: \";;\" unexpected\n"},
		{"if true; then fi", "", "sh: 1: Syntax error: \"fi\" unexpected\n"},
		{"echo $((1/0)); echo after", "", "sh: 1: arithmetic expression: division by zero: \"1/0\"\n"},
		{"export A='a b' B=\"it's\"; export -p", "export A='a b'\nexport B='it'\"'\"'s'\n", ""},
		{"readonly R Q=1; readonly -p", "readonly Q='1'\nreadonly R\n", ""},
		{"set -o", "Current option settings\nerrexit         off\nnoglob          off\nignoreeof       off\n" +
			"interactive     off\nmonitor         off\nnoexec          off\nstdin           off\nxtrace          off\n" +
			"verbose         off\nvi              off\nemacs           off\nnoclobber       off\nallexport       off\n" +
			"notify          off\nnounset         off\nnolog           off\ndebug           off\n", ""},
		{"command -v nope; echo $?", "127\n", ""},
	}
	for _, tt := range tests {
		s, out, errs := newTestShell(t)
		s.Dialect = DialectDash
		s.Params = []string{"sh"}
		s.Export = map[string]bool{}
		s.Bash = BashInfo{MachType: "x86_64-pc-linux-gnu"}
		s.Run(t.Context(), tt.src)
		if out.String() != tt.out || errs.String() != tt.err {
			t.Errorf("dash %q: stdout = %q, stderr = %q; want %q, %q", tt.src, out, errs, tt.out, tt.err)
		}
	}
	// dash numbers the signals it cannot name, Linux's STKFLT among them.
	s, out, _ := newTestShell(t)
	s.Dialect = DialectDash
	s.Bash = BashInfo{MachType: "x86_64-pc-linux-gnu"}
	s.Run(t.Context(), "kill -l")
	if got := out.String(); !strings.HasPrefix(got, "0\nHUP\nINT\n") ||
		!strings.Contains(got, "\nTERM\n16\nCHLD\n") || !strings.Contains(got, "\nSYS\n32\n33\nRTMIN\n") ||
		!strings.HasSuffix(got, "\nRTMAX-1\nRTMAX\n") {
		t.Errorf("dash kill -l = %q", got)
	}
}

// TestAshDialect checks the FreeBSD shell against FreeBSD 15.1's /bin/sh,
// whose builtins report errors without the shell's name.
func TestAshDialect(t *testing.T) {
	tests := []struct {
		src, out, err string
	}{
		{"nope", "", "/bin/sh: nope: not found\n"},
		{"/tmp", "", "/bin/sh: /tmp: Permission denied\n"},
		{"cd /etc/motd", "", "cd: /etc/motd: Not a directory\n"},
		{"cd /nonexist", "", "cd: /nonexist: No such file or directory\n"},
		{"cd a b", "", "cd: too many arguments\n"},
		{"[ a -eq 1 ]", "", "[: a: bad number\n"},
		{"[ a", "", "[: missing ']'\n"},
		{"exit x", "", "exit: Illegal number: x\n"},
		{"ulimit -z", "", "ulimit: Illegal option -z\n"},
		{". ./nope", "", ".: cannot open ./nope: No such file or directory\n"},
		{"local x", "", "local: Not in a function\n"},
		{`printf "%d\n" abc`, "0\n", "printf: abc: expected numeric value\n"},
		{"shift 3; echo $?", "1\n", ""},
		{"umask", "0022\n", ""},
		{"type nope; echo $?", "nope: not found\n127\n", ""},
		{"readonly x=1; x=2; echo after", "", "/bin/sh: x: is read only\n"},
		{"readonly x=1; unset x; echo $?", "1\n", ""},
		{"echo x >&5", "", "/bin/sh: 5: Bad file descriptor\n"},
		{"echo )", "", "/bin/sh: Syntax error: \")\" unexpected\n"},
		{"if true", "", "/bin/sh: Syntax error: end of file unexpected (expecting \"then\")\n"},
		{"case x in", "", "/bin/sh: Syntax error: end of file unexpected (expecting \")\")\n"},
		{"echo ${x", "", "/bin/sh: Syntax error: Unexpected end of line in substitution\n"},
		{"echo `ls", "", "/bin/sh: Syntax error: EOF in backquote substitution\n/bin/sh: Syntax error: Error in command substitution\n"},
		{"echo $((1/0))", "", "/bin/sh: arithmetic expression: division by zero: \"1/0\"\n"},
		{`echo -e "a\tb\x41\101"; echo "a\tb"; echo -en x`, "a\tb\\x41\\101\na\\tb\n-en x\n", ""},
		{
			"export A='a b' B=\"it's\" C=plain D='$x'; export -p",
			"export A='a b'\nexport B=$'it\\'s'\nexport C=plain\nexport D='$x'\n", "",
		},
		{"kill -l", "HUP INT QUIT ILL TRAP ABRT EMT FPE KILL BUS SEGV SYS PIPE ALRM TERM URG\n" +
			"STOP TSTP CONT CHLD TTIN TTOU IO XCPU XFSZ VTALRM PROF WINCH INFO USR1 USR2\n", ""},
	}
	for _, tt := range tests {
		s, out, errs := newTestShell(t)
		s.Dialect = DialectAsh
		s.Params = []string{"/bin/sh"}
		s.Export = map[string]bool{}
		s.Bash = BashInfo{MachType: "amd64-portbld-freebsd15.0", PhysMem: 68047937536}
		s.Run(t.Context(), tt.src)
		if out.String() != tt.out || errs.String() != tt.err {
			t.Errorf("ash %q: stdout = %q, stderr = %q; want %q, %q", tt.src, out, errs, tt.out, tt.err)
		}
	}
}

// TestFreeBSDLimits checks the limits against a FreeBSD 15.1 host with
// 64 GiB, whose sysctls and sh's ulimit -a they reproduce.
func TestFreeBSDLimits(t *testing.T) {
	got := NewFreeBSDTunables(68047937536)
	want := FreeBSDTunables{MaxProc: 70276, MaxProcPerUID: 63248, MaxFiles: 2076658, MaxFilesPerProc: 1868985}
	if got != want {
		t.Errorf("NewFreeBSDTunables = %+v, want %+v", got, want)
	}
	s, out, _ := newTestShell(t)
	s.Dialect = DialectAsh
	s.Bash = BashInfo{MachType: "amd64-portbld-freebsd15.1", PhysMem: 68047937536}
	s.Run(t.Context(), "ulimit -a")
	const table = `cpu time               (seconds, -t)  unlimited
file size           (512-blocks, -f)  unlimited
data seg size           (kbytes, -d)  33554432
stack size              (kbytes, -s)  524288
core file size      (512-blocks, -c)  unlimited
max memory size         (kbytes, -m)  unlimited
locked memory           (kbytes, -l)  64
max user processes              (-u)  63248
open files                      (-n)  1868985
virtual mem size        (kbytes, -v)  unlimited
swap limit              (kbytes, -w)  unlimited
socket buffer size       (bytes, -b)  unlimited
pseudo-terminals                (-p)  unlimited
kqueues                         (-k)  unlimited
umtx shared locks               (-o)  unlimited
pipebuf                         (-y)  unlimited
`
	if out.String() != table {
		t.Errorf("ulimit -a = %q, want %q", out, table)
	}
	s, out, errs := newTestShell(t)
	s.Dialect = DialectCsh
	s.Bash = BashInfo{MachType: "amd64-portbld-freebsd15.1", PhysMem: 68047937536}
	s.Run(t.Context(), "limit des; limit nosuch; limit datasize; limit pseudoterminals")
	const limits = "descriptors  1868985 \ndatasize     33554432 kbytes\npseudoterminaunlimited\n"
	if out.String() != limits || errs.String() != "limit: No such limit.\n" {
		t.Errorf("tcsh limit: stdout = %q, stderr = %q; want %q", out, errs, limits)
	}
}

// TestBashReadonly checks bash's handling of readonly variables against bash
// 5.3: a plain assignment ends a non-interactive shell (with 127 in POSIX
// mode), while builtins and command prefixes only fail.
func TestBashReadonly(t *testing.T) {
	tests := []struct {
		arg0, src, out, err string
		status              int
	}{
		{"bash", "readonly R=1; R=2; echo after", "", "bash: line 1: R: readonly variable\n", 1},
		{"sh", "readonly R=1; R=2; echo after", "", "sh: line 1: R: readonly variable\n", 127},
		{"bash", "readonly R=1; R=2 true; echo after", "after\n", "bash: line 1: R: readonly variable\n", 0},
		{"bash", "readonly R=1; readonly R=3; echo after", "after\n", "bash: line 1: R: readonly variable\n", 0},
		{"bash", "readonly R=1; f() { local R=2; }; f; echo after $?", "after 1\n", "bash: line 1: local: R: readonly variable\n", 0},
		{"bash", "readonly R=1; unset R", "", "bash: line 1: unset: R: cannot unset: readonly variable\n", 1},
		{"bash", "readonly R Q=1; readonly -p", "declare -r BASHOPTS=\"checkwinsize:cmdhist:complete_fullquote:extquote:force_fignore:globasciiranges:globskipdots:hostcomplete:interactive_comments:patsub_replacement:progcomp:promptvars:sourcepath\"\ndeclare -ir PPID=\"1\"\n" +
			"declare -r Q=\"1\"\ndeclare -r R\ndeclare -r SHELLOPTS=\"braceexpand:hashall:interactive-comments\"\n", "", 0},
		{"bash", "local x", "", "bash: line 1: local: can only be used in a function\n", 1},
		{"bash", `printf "%d|\n" abc 12`, "0|\n12|\n", "bash: line 1: printf: abc: invalid number\n", 1},
		{"bash", `export D='$x' B="it's"; export -p`, "declare -x B=\"it's\"\ndeclare -x D=\"\\$x\"\ndeclare -x OLDPWD\n", "", 0},
		{"sh", `export E; readonly R=1; export -p; readonly -p`, "export E\nexport OLDPWD\n" +
			"readonly BASHOPTS=\"checkwinsize:cmdhist:complete_fullquote:extquote:force_fignore:globasciiranges:globskipdots:hostcomplete:interactive_comments:patsub_replacement:progcomp:promptvars:sourcepath\"\nreadonly PPID=\"1\"\n" +
			"readonly R=\"1\"\nreadonly SHELLOPTS=\"braceexpand:hashall:interactive-comments:posix\"\n", "", 0},
	}
	for _, tt := range tests {
		s, out, errs := newTestShell(t)
		s.Params = []string{tt.arg0}
		s.Export = map[string]bool{}
		s.Run(t.Context(), tt.src)
		if out.String() != tt.out || errs.String() != tt.err || s.Status != tt.status {
			t.Errorf("%s %q: stdout = %q, stderr = %q, status %d; want %q, %q, %d",
				tt.arg0, tt.src, out, errs, s.Status, tt.out, tt.err, tt.status)
		}
	}
}

// TestKillList checks kill -l against bash on Linux (5.3) and macOS (3.2),
// in and out of POSIX mode, and Solaris 11.2's bash signal table.
func TestKillList(t *testing.T) {
	tests := []struct {
		bash      BashInfo
		arg0      string
		first     string // the first line of kill -l
		lines     int
		lastField string
	}{
		{
			BashInfo{Version: "5.3.0", MachType: "x86_64-pc-linux-gnu"},
			"bash",
			" 1) SIGHUP\t 2) SIGINT\t 3) SIGQUIT\t 4) SIGILL\t 5) SIGTRAP", 13, "64) SIGRTMAX",
		},
		{
			BashInfo{Version: "3.2.57", MachType: "x86_64-apple-darwin21"},
			"bash",
			" 1) SIGHUP\t 2) SIGINT\t 3) SIGQUIT\t 4) SIGILL", 8, "31) SIGUSR2",
		},
		{
			BashInfo{Version: "3.2.57", MachType: "x86_64-apple-darwin21"},
			"sh",
			"HUP INT QUIT ILL TRAP ABRT EMT FPE KILL BUS SEGV SYS PIPE ALRM TERM URG STOP TSTP CONT CHLD " +
				"TTIN TTOU IO XCPU XFSZ VTALRM PROF WINCH INFO USR1 USR2", 1, "USR2",
		},
		{
			BashInfo{Version: "4.1.11", MachType: "sparc-sun-solaris2.11"},
			"bash",
			" 1) SIGHUP\t 2) SIGINT\t 3) SIGQUIT\t 4) SIGILL\t 5) SIGTRAP", 15, "72) SIGRTMAX",
		},
	}
	for _, tt := range tests {
		s, out, _ := newTestShell(t)
		s.Params = []string{tt.arg0}
		s.Bash = tt.bash
		s.Run(t.Context(), "kill -l")
		lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		fields := strings.Fields(out.String())
		last := fields[len(fields)-1]
		if tt.lastField != "USR2" {
			last = strings.Join(fields[len(fields)-2:], " ")
		}
		if strings.TrimRight(lines[0], "\t") != tt.first || len(lines) != tt.lines || last != tt.lastField {
			t.Errorf("%s %s kill -l = %q", tt.bash.MachType, tt.arg0, out)
		}
	}
}

// TestCshDialect checks the csh layer against tcsh 6.22.04 on FreeBSD 15.1.
func TestCshDialect(t *testing.T) {
	tests := []struct {
		src, out, err string
	}{
		{"nope", "", "nope: Command not found.\n"},
		{"echo hi 2>&1; cat 1", "hi 2\n", ""},
		{"echo a >/dev/null 2>&1", "", "Ambiguous output redirect.\n"},
		{"echo hi >& /tmp/zz; cat /tmp/zz", "hi\n", ""},
		{"echo -n x; echo", "x\n", ""},
		{`echo "a\tb" -e`, "a\\tb -e\n", ""},
		{"export FOO=bar", "", "export: Command not found.\n"},
		{"setenv FOO bar; echo $FOO", "bar\n", ""},
		{"set x = 5; echo $x", "5\n", ""},
		{"set y = (a b); echo $y", "a b\n", ""},
		{"x=5", "", "x=5: Command not found.\n"},
		{"echo $nosuch", "", "nosuch: Undefined variable.\n"},
		{`echo 'a'"'"'$nosuch'"'"'b'`, "a'$nosuch'b\n", ""},
		{`echo "'"$nosuch`, "", "nosuch: Undefined variable.\n"},
		{"cd /nonexist", "", "/nonexist: No such file or directory.\n"},
		{"cd /etc/motd", "", "/etc/motd: Not a directory.\n"},
		{"cd a b", "", "cd: Too many arguments.\n"},
		{"true && echo yes || echo no", "yes\n", ""},
		{"false; echo $?", "1\n", ""},
		{"echo *.nomatch", "", "echo: No match.\n"},
		{"echo `echo inner`", "inner\n", ""},
		{"echo $(echo inner)", "", "Illegal variable name.\n"},
		{"if (1) echo yes", "yes\n", ""},
		{"if [ 1 ]; then echo y; fi", "", "if: Expression Syntax.\nthen: Command not found.\nfi: Command not found.\n"},
		{"for i in 1 2; do echo $i; done", "", "for: Command not found.\ni: Undefined variable.\n"},
		{"while true", "", "while: Expression Syntax.\n"},
		{"exit x", "", "exit: Expression Syntax.\n"},
		{"/tmp", "", "/tmp: Permission denied.\n"},
		{"./nope", "", "./nope: Command not found.\n"},
		{"echo a | nope", "", "nope: Command not found.\n"},
		{"umask", "22\n", ""},
		{"source /nonexist", "", "/nonexist: No such file or directory.\n"},
		{"alias ll ls -l; alias x pwd; alias; alias ll", "ll\t(ls -l)\nx\tpwd\nls -l\n", ""},
		{"which cd nope", "cd: shell built-in command.\nnope: Command not found.\n", ""},
		{"echo a; nope; echo b", "a\nb\n", "nope: Command not found.\n"},
		{"echo hi!", "hi!\n", ""},
		{"echo $shell $tcsh $echo_style", "/bin/csh 6.22.04 bsd\n", ""},
		{"echo $version", "tcsh 6.22.04 (Astron) 2021-04-26 (x86_64-amd-FreeBSD) options wide,nls,dl,al,kan,sm,rh,color,filec\n", ""},
		{"set y=1 z = 2; echo $y$z", "12\n", ""},
	}
	for _, tt := range tests {
		s, out, errs := newTestShell(t)
		s.Dialect = DialectCsh
		s.Params = []string{"/bin/tcsh"}
		s.Bash = BashInfo{MachType: "amd64-portbld-freebsd15.0"}
		s.Run(t.Context(), tt.src)
		if out.String() != tt.out || errs.String() != tt.err {
			t.Errorf("tcsh %q: stdout = %q, stderr = %q; want %q, %q", tt.src, out, errs, tt.out, tt.err)
		}
	}
}

// TestBashVersionFormats checks how bash -c numbers its errors: from line 1
// since bash 5.1, and from line 0 (which it omits) before.
func TestBashVersionFormats(t *testing.T) {
	tests := []struct {
		version, src, err string
	}{
		{"5.2.37", "nope", "bash: line 1: nope: command not found\n"},
		{"5.2.37", "true\nnope", "bash: line 2: nope: command not found\n"},
		{"5.2.37", "echo )", "bash: -c: line 1: syntax error near unexpected token `)'\nbash: -c: line 1: `echo )'\n"},
		{"5.2.37", "if true", "bash: -c: line 2: syntax error: unexpected end of file\n"},
		{"4.1.2", "nope", "bash: nope: command not found\n"},
		{"4.1.2", "true\nnope", "bash: line 1: nope: command not found\n"},
		{"5.0.3", "echo )", "bash: -c: line 0: syntax error near unexpected token `)'\nbash: -c: line 0: `echo )'\n"},
		{"4.4.23", "if true", "bash: -c: line 1: syntax error: unexpected end of file\n"},
	}
	for _, tt := range tests {
		s, _, errs := newTestShell(t)
		s.SetBash(BashInfo{Version: tt.version, MachType: "x86_64-pc-linux-gnu"}, "/bin/bash")
		s.RunCommand(t.Context(), tt.src)
		if errs.String() != tt.err {
			t.Errorf("bash %s -c %q: stderr = %q, want %q", tt.version, tt.src, errs, tt.err)
		}
	}
}

func TestBashVersionText(t *testing.T) {
	s, out, _ := newTestShell(t)
	s.SetBash(BashInfo{Version: "4.1.2", MachType: "i686-redstar-linux-gnu"}, "/bin/bash")
	s.Cmds["/usr/bin/bash"] = Bash
	s.RunCommand(t.Context(), "bash --version")
	want := "GNU bash, version 4.1.2(1)-release (i686-redstar-linux-gnu)\n" +
		"Copyright (C) 2009 Free Software Foundation, Inc.\n" +
		"License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n\n" +
		"This is free software; you are free to change and redistribute it.\n" +
		"There is NO WARRANTY, to the extent permitted by law.\n"
	if out.String() != want {
		t.Errorf("bash --version = %q, want %q", out, want)
	}
}

// TestBashExitWord checks that interactive bash announces its end as a login
// shell does (logout) or as any other (exit), and that a subshell is silent.
func TestBashExitWord(t *testing.T) {
	for _, login := range []bool{false, true} {
		s, out, errs := newTestShell(t)
		if login {
			s.SetLoginShell()
		}
		s.TTY = &scriptTTY{lines: []string{"(exit 3)", "exit"}}
		s.RunInteractive(t.Context(), nil, func(*Shell) string { return "$ " })
		want := "exit\n"
		if login {
			want = "logout\n"
		}
		if errs.String() != want || out.String() != "" {
			t.Errorf("login=%v: stdout = %q, stderr = %q; want stderr %q", login, out, errs, want)
		}
	}
}

// TestLinuxUlimit checks ulimit's layout against bash 5.3, bash 4.4, and
// dash on Linux, with limits derived from /proc/meminfo.
func TestLinuxUlimit(t *testing.T) {
	setup := func(t *testing.T, version string, d Dialect) (*Shell, *strings.Builder, *strings.Builder) {
		t.Helper()
		s, out, errs := newTestShell(t)
		s.Dialect = d
		s.SetBash(BashInfo{Version: version, MachType: "x86_64-pc-linux-gnu"}, "/bin/bash")
		if err := s.FS.Mkdir("/proc", 0o555); err != nil {
			t.Fatalf("Mkdir: %v", err)
		}
		if err := s.FS.WriteFile("/proc/meminfo", []byte("MemTotal:        8021504 kB\nMemFree:  100 kB\n"), 0o444, false); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		return s, out, errs
	}

	s, out, _ := setup(t, "5.2.37", DialectBash)
	s.RunCommand(t.Context(), "ulimit -u; ulimit -n; ulimit -a")
	want := "31334\n1024\n" +
		"real-time non-blocking time  (microseconds, -R) unlimited\n" +
		"core file size              (blocks, -c) 0\n" +
		"data seg size               (kbytes, -d) unlimited\n"
	if !strings.HasPrefix(out.String(), want) || strings.Count(out.String(), "\n") != 19 {
		t.Errorf("bash 5.2 ulimit = %q, want %q", out, want)
	}

	s, out, _ = setup(t, "4.4.23", DialectBash)
	s.RunCommand(t.Context(), "ulimit -a")
	if want := "core file size          (blocks, -c) 0\ndata seg size           (kbytes, -d) unlimited\n"; !strings.HasPrefix(out.String(), want) || strings.Count(out.String(), "\n") != 16 {
		t.Errorf("bash 4.4 ulimit = %q, want %q", out, want)
	}

	s, out, errs := setup(t, "5.2.37", DialectDash)
	s.Params = []string{"sh"}
	s.RunCommand(t.Context(), "ulimit -p; ulimit -z; ulimit -a")
	if want := "31334\ntime(seconds)        unlimited\n"; !strings.HasPrefix(out.String(), want) || errs.String() != "sh: 1: ulimit: Illegal option -z\n" {
		t.Errorf("dash ulimit = %q, stderr %q", out, errs)
	}
}

func TestTildeUserExpansion(t *testing.T) {
	s, out, errs := newTestShell(t)
	if err := s.FS.WriteFile("/etc/passwd", []byte("root:x:0:0:root:/root:/bin/bash\nliqy:x:1005:1005:liqy:/home/liqy:/bin/bash\n"), 0o644, false); err != nil {
		t.Fatalf("WriteFile /etc/passwd: %v", err)
	}
	if err := s.FS.Mkdir("/home", 0o755); err != nil {
		t.Fatalf("Mkdir /home: %v", err)
	}
	if err := s.FS.Mkdir("/home/liqy", 0o750); err != nil {
		t.Fatalf("Mkdir /home/liqy: %v", err)
	}
	if err := s.FS.Mkdir("/home/liqy/.ssh", 0o700); err != nil {
		t.Fatalf("Mkdir /home/liqy/.ssh: %v", err)
	}

	rc := s.RunCommand(t.Context(), `eval echo ~liqy; echo ~root/.ssh; echo ~nosuch/x; echo "ssh-ed25519 KEY" >> ~liqy/.ssh/authorized_keys; echo ~liqy/.ssh/*`)
	if rc != 0 || errs.Len() != 0 {
		t.Fatalf("rc=%d stderr=%q stdout=%q", rc, errs.String(), out.String())
	}
	want := "/home/liqy\n/root/.ssh\n~nosuch/x\n/home/liqy/.ssh/authorized_keys\n"
	if out.String() != want {
		t.Fatalf("stdout = %q, want %q", out.String(), want)
	}
	data, err := s.FS.ReadFile("/home/liqy/.ssh/authorized_keys")
	if err != nil || string(data) != "ssh-ed25519 KEY\n" {
		t.Fatalf("authorized_keys = %q, err = %v", data, err)
	}
}

// TestBashReleaseQuirks checks behaviour that differs by bash release,
// against Apple's bash 3.2.57 and bash 5.3 output.
func TestBashReleaseQuirks(t *testing.T) {
	tests := []struct {
		name, version, machType, arg0, src, out, err string
		status                                       int
	}{
		{"argv0 as invoked", "5.2.37", "x86_64-pc-linux-gnu", "/usr/bin/bash", "nope", "", "/usr/bin/bash: line 1: nope: command not found\n", 127},
		{"builtin line 0", "3.2.57", "x86_64-apple-darwin21", "bash", "cd /nope", "", "bash: line 0: cd: /nope: No such file or directory\n", 1},
		{"shell error omits line 0", "3.2.57", "x86_64-apple-darwin21", "bash", "nope", "", "bash: nope: command not found\n", 127},
		{"exit status 255", "3.2.57", "x86_64-apple-darwin21", "bash", "exit x", "", "bash: line 0: exit: x: numeric argument required\n", 255},
		{"is a directory", "5.2.37", "x86_64-pc-linux-gnu", "bash", "/tmp", "", "bash: line 1: /tmp: is a directory\n", 126},
		{"Is a directory", "5.3.3", "x86_64-pc-linux-gnu", "bash", "/tmp", "", "bash: line 1: /tmp: Is a directory\n", 126},
		{"bash 3 echo has no \\e", "3.2.57", "x86_64-apple-darwin21", "bash", `echo -e "[\e]"`, "[\\e]\n", "", 0},
		{"Apple sh echo", "3.2.57", "x86_64-apple-darwin21", "/bin/sh", `echo -en "\x48\x49\101\0101"; echo -n x`, "-en HI\\101A\n-n x\n", "", 0},
		{
			"bash 3 version", "3.2.57", "x86_64-apple-darwin21", "bash", "bash --version",
			"GNU bash, version 3.2.57(1)-release (x86_64-apple-darwin21)\nCopyright (C) 2007 Free Software Foundation, Inc.\n", "", 0,
		},
		{"build number", "4.1.11", "sparc-sun-solaris2.11", "bash", `echo $BASH_VERSION ${BASH_VERSINFO[3]}`, "4.1.11(2)-release 2\n", "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, out, errs := newTestShell(t)
			s.Cmds["/usr/bin/bash"] = Bash
			s.Params = []string{tt.arg0}
			b := BashInfo{Version: tt.version, MachType: tt.machType}
			if tt.machType == "sparc-sun-solaris2.11" {
				b.Build = "2"
			}
			s.SetBash(b, "/usr/bin/bash")
			status := s.RunCommand(t.Context(), tt.src)
			if out.String() != tt.out || errs.String() != tt.err || status != tt.status {
				t.Errorf("%q: stdout = %q, stderr = %q, status %d; want %q, %q, %d", tt.src, out, errs, status, tt.out, tt.err, tt.status)
			}
		})
	}
}

// TestStdinScriptArgs checks that sh -s reads its script from stdin and
// gives it the operands as arguments, as droppers run
// `curl URL | sh -s -- x86_64 tag`, rather than opening the first as a file.
func TestStdinScriptArgs(t *testing.T) {
	s, out, errs := newTestShell(t)
	s.Cmds["/usr/bin/bash"] = Bash
	s.RunCommand(t.Context(), `echo 'echo "$# $1 $2"' | bash -s -- x86_64 tag; echo 'echo "[$1]"' | bash -s amd64`)
	if out.String() != "2 x86_64 tag\n[amd64]\n" || errs.String() != "" {
		t.Errorf("stdout = %q, stderr = %q", out, errs)
	}
}

// TestNestedSubshells checks bash's reading of a "((" that does not form an
// arithmetic command as two subshells, as a miner dropper seen on
// 2026-12-07 relies on. The expected output is bash 5.3's, while "((x=5))"
// and "$((1+2))" stay arithmetic.
func TestNestedSubshells(t *testing.T) {
	s, out, errs := newTestShell(t)
	s.RunCommand(t.Context(), `((X=/nonexistent; [ -f $X ] && echo found) || ((echo a; false) || echo b) && echo c)
((echo inner) )
((x=5)); echo x=$x $((1+2))`)
	if out.String() != "a\nb\nc\ninner\nx=5 3\n" || errs.String() != "" {
		t.Errorf("stdout = %q, stderr = %q", out, errs)
	}
}

// TestKillInit checks that init, which every system runs, refuses signals
// from an ordinary user, while an unknown PID is reported as missing.
func TestKillInit(t *testing.T) {
	s, _, errs := newTestShell(t)
	if code := s.RunCommand(context.Background(), "kill -9 1"); code != 0 || errs.Len() != 0 {
		t.Errorf("root kill -9 1 = %d, stderr %q; want silent success", code, errs.String())
	}
	s.FS.User = "nobody"
	for _, tc := range []struct {
		dialect Dialect
		cmd     string
		want    string
	}{
		{DialectBash, "kill -9 1", "kill: (1) - Operation not permitted"},
		{DialectBash, "kill 4242", "kill: (4242) - No such process"},
		{DialectCsh, "kill -9 1", "1: Operation not permitted."},
		{DialectCsh, "kill 4242", "4242: No such process."},
	} {
		errs.Reset()
		s.Dialect = tc.dialect
		if code := s.RunCommand(context.Background(), tc.cmd); code != 1 || !strings.Contains(errs.String(), tc.want) {
			t.Errorf("dialect %d %q = %d, stderr %q; want %q", tc.dialect, tc.cmd, code, errs.String(), tc.want)
		}
	}
}

// TestKornBuiltins checks ksh's whence and its history alias, which list
// earlier sessions from ~/.sh_history.
func TestKornBuiltins(t *testing.T) {
	s, out, errs := newTestShell(t)
	s.Dialect, s.korn = DialectKsh, true
	if err := s.FS.WriteFile("/root/.sh_history", []byte("uname -a\nzpool status\n"), 0o600, false); err != nil {
		t.Fatal(err)
	}
	s.RunCommand(context.Background(), "whence cat cd nosuch; history")
	want := "/usr/bin/cat\ncd\n1\tuname -a\n2\tzpool status\n"
	if out.String() != want || errs.Len() != 0 {
		t.Errorf("ksh output = %q, stderr %q; want %q", out.String(), errs.String(), want)
	}
	out.Reset()
	s.Dialect, s.korn = DialectBash, false
	s.RunCommand(context.Background(), "whence cat")
	if !strings.Contains(errs.String(), "whence: command not found") {
		t.Errorf("bash whence = %q, stderr %q; want not found", out.String(), errs.String())
	}
}

// TestZOSUlimit checks that the z/OS UNIX shell reports BPXPRMxx limits with
// its own labels, not ksh's.
func TestZOSUlimit(t *testing.T) {
	s, out, _ := newTestShell(t)
	s.Dialect, s.zos = DialectPOSIX, true
	s.RunCommand(context.Background(), "ulimit -a; ulimit -n")
	if got := out.String(); !strings.HasPrefix(got, "core file         8192b\n") ||
		!strings.Contains(got, "file descriptors  65535\n") || !strings.HasSuffix(got, "memory above bar  2048m\n65535\n") {
		t.Errorf("z/OS ulimit = %q", got)
	}
}

func TestPATHSkipsNonExecutableMatch(t *testing.T) {
	sh, out, stderr := newTestShell(t)
	for _, dir := range []string{"/tmp/first", "/tmp/second"} {
		if err := sh.FS.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []struct {
		path string
		mode fs.FileMode
	}{
		{"/tmp/first/probe", 0o644},
		{"/tmp/second/probe", 0o755},
	} {
		if err := sh.FS.WriteFile(file.path, []byte("#!/bin/bash\necho ran\n"), file.mode, false); err != nil {
			t.Fatal(err)
		}
	}

	sh.Vars["PATH"] = "/tmp/first:/tmp/second"
	for _, tc := range []struct {
		cmd    string
		stdout string
		stderr string
		status int
	}{
		{"probe", "ran\n", "", 0},
		{"command -v probe", "/tmp/second/probe\n", "", 0},
		{"PATH=/tmp/first probe", "", "bash: line 1: probe: Permission denied\n", 126},
		{"/tmp/first/probe", "", "bash: line 1: /tmp/first/probe: Permission denied\n", 126},
		{"probe", "ran\n", "", 0},
	} {
		out.Reset()
		stderr.Reset()
		if code := sh.RunCommand(t.Context(), tc.cmd); code != tc.status || out.String() != tc.stdout || stderr.String() != tc.stderr {
			t.Errorf("%q returned %d, stdout %q, stderr %q", tc.cmd, code, out.String(), stderr.String())
		}
	}
}
