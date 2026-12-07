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
