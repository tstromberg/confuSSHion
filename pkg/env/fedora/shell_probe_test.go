package fedora

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// scriptTTY is an interactive terminal that reads its lines from a script
// and records the prompts it shows.
type scriptTTY struct {
	lines   []string
	prompts []string
}

func (t *scriptTTY) ReadLine() (string, error) {
	if len(t.lines) == 0 {
		return "", io.EOF
	}
	line := t.lines[0]
	t.lines = t.lines[1:]
	return line, nil
}
func (*scriptTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (t *scriptTTY) SetPrompt(p string)                { t.prompts = append(t.prompts, p) }

// TestShellProbe checks that /bin/sh is bash in POSIX mode, as on a real
// Fedora 42 system: a telnet bot's HELLOWORLD probe succeeds, errors use
// bash's wording, and the prompt is bash's default for sh.
func TestShellProbe(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	sh.SetLoginShell()
	sh.SetBash(e.Bash(), "/bin/bash")
	var out bytes.Buffer
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &out
	tty := &scriptTTY{lines: []string{
		"sh", "shell", `echo -en "\x48\x45\x4c\x4c\x4f"`, "echo $BASH_VERSION $POSIXLY_CORRECT $BASH", "exit",
		"sh -c nope", "bash --version | head -1", `echo "${BASH_VERSINFO[0]} $MACHTYPE $HOSTTYPE $OSTYPE"`, "exit",
	}}
	sh.TTY = tty
	sh.RunInteractive(t.Context(), nil, func(*shell.Shell) string { return "[root@fedora ~]# " })

	want := "sh: shell: command not found\n" +
		"HELLO5.2.37(1)-release y /usr/bin/sh\n" +
		"exit\n" +
		"sh: line 1: nope: command not found\n" +
		"GNU bash, version 5.2.37(1)-release (x86_64-redhat-linux-gnu)\n" +
		"5 x86_64-redhat-linux-gnu x86_64 linux-gnu\n" +
		"logout\n"
	if got := out.String(); got != want {
		t.Errorf("transcript =\n%s\nwant\n%s", got, want)
	}
	if !slices.Contains(tty.prompts, "sh-5.2# ") {
		t.Errorf("prompts = %q, want one of sh-5.2# ", tty.prompts)
	}
}

func TestInteractiveFileAndCurlProbes(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "admin", Group: "admin"}
	sh := shell.New(fsys, 1200, "/tmp", e.InitialEnv("admin"))
	sh.Cmds = e.Commands()
	sh.SetLoginShell()
	sh.SetBash(e.Bash(), "/bin/bash")
	sh.Stdout, sh.Stderr = io.Discard, io.Discard
	const curl = "curl http://localhost/api/health -o-"
	const health = `"status":"ok"`
	const meter = "% Total"
	cases := []struct {
		cmd, want, absent string
		exit              int
	}{
		{"> /var/0 && echo unexpected; rm 0", "rm: cannot remove '0': No such file or directory", "unexpected", 1},
		{"> /var/tmp/0 && chmod 777 /var/tmp/0 && /var/tmp/0 && cd /var/tmp/; rm 0", "", "", 0},
		{"> /dev/0 && echo unexpected; rm 0", "rm: cannot remove '0': No such file or directory", "unexpected", 1},
		{"> /dev/shm/0 && chmod 777 /dev/shm/0 && /dev/shm/0 && cd /dev/shm/; rm 0", "", "", 0},
		{curl, health, meter, 0},
		{"sh -c '" + curl + "'", health, meter, 0},
		{curl + " | cat", meter, "", 0},
		{curl + " --silent | cat", health, meter, 0},
		{curl + " --no-progress-meter | cat", health, meter, 0},
		{curl + " > /tmp/health", meter, health, 0},
	}
	tty := &scriptTTY{}
	for _, tc := range cases {
		tty.lines = append(tty.lines, tc.cmd)
	}
	sh.TTY = tty
	checked := 0
	sh.OnCommand = func(cmd, output string, exit int) {
		tc := cases[checked]
		checked++
		if cmd != tc.cmd || exit != tc.exit || !strings.Contains(output, tc.want) ||
			(tc.absent != "" && strings.Contains(output, tc.absent)) || (tc.want == "" && output != "") {
			t.Errorf("%q: exit=%d output=%q, want exit=%d containing %q without %q", cmd, exit, output, tc.exit, tc.want, tc.absent)
		}
	}
	sh.RunInteractive(t.Context(), nil, nil)
	if checked != len(cases) {
		t.Errorf("ran %d commands, want %d", checked, len(cases))
	}
	for _, p := range []string{"/var/tmp/0", "/dev/shm/0"} {
		if _, err := fsys.Stat(p); err != vfs.ErrNotExist {
			t.Errorf("stat %s: got %v, want a removed file", p, err)
		}
	}
	if body, err := fsys.ReadFile("/tmp/health"); err != nil || !bytes.Contains(body, []byte(health)) || bytes.Contains(body, []byte(meter)) {
		t.Errorf("redirected curl body = %q, err = %v", body, err)
	}
}
