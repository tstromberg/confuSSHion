package holodeck

import (
	"bytes"
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/dragonflybsd"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/hisilicon"
	"github.com/tstromberg/confuSSHion/pkg/env/openbsdarm64"
	"github.com/tstromberg/confuSSHion/pkg/env/openwrt"
	"github.com/tstromberg/confuSSHion/pkg/env/ultrix"
	"github.com/tstromberg/confuSSHion/pkg/env/unixware"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// TestShellErrorWording checks that the shell, not the persona, words the
// prefix of its errors, so that a foreign binary, a failed cd, and a failed
// redirection read alike whether typed, piped into sh, or run as a script:
// bash's line numbers, BusyBox ash's ash_vmsg (whose cd wording changed in
// 1.28), pdksh's error_prefix, FreeBSD sh as bilbo prints it, and UnixWare's
// pfmt label.
func TestShellErrorWording(t *testing.T) {
	const piped = "cd /tmp; printf './x\\ncd /nonexist\\necho a > /nonexist/f\\n' | sh"
	const script = "cd /tmp; sh /tmp/s"
	for _, tc := range []struct {
		build func() (env.Persona, error)
		cmd   string
		want  string
	}{
		{
			func() (env.Persona, error) { return fedora.New(nil, fedora.Config{}) }, piped,
			"sh: line 1: ./x: cannot execute binary file: Exec format error\n" +
				"sh: line 2: cd: /nonexist: No such file or directory\n" +
				"sh: line 3: /nonexist/f: No such file or directory\n",
		},
		{
			func() (env.Persona, error) { return openwrt.New(nil, openwrt.Config{}) }, piped,
			"sh: ./x: Exec format error\n" +
				"sh: cd: line 2: can't cd to /nonexist: No such file or directory\n" +
				"sh: can't create /nonexist/f: nonexistent directory\n",
		},
		{
			func() (env.Persona, error) { return openwrt.New(nil, openwrt.Config{}) }, script,
			"/tmp/s: line 1: ./x: Exec format error\n" +
				"/tmp/s: cd: line 2: can't cd to /nonexist: No such file or directory\n" +
				"/tmp/s: line 3: can't create /nonexist/f: nonexistent directory\n",
		},
		{
			func() (env.Persona, error) { return hisilicon.New(nil, hisilicon.Config{}) }, piped,
			"sh: ./x: Exec format error\n" +
				"sh: cd: line 2: can't cd to /nonexist\n" +
				"sh: can't create /nonexist/f: nonexistent directory\n",
		},
		{
			func() (env.Persona, error) { return openbsdarm64.New(nil, openbsdarm64.Config{}) }, "cd /nonexist; echo a >/nonexist/f",
			"ksh: cd: /nonexist - No such file or directory\n" +
				"ksh: cannot create /nonexist/f: No such file or directory\n",
		},
		{
			func() (env.Persona, error) { return openbsdarm64.New(nil, openbsdarm64.Config{}) }, piped,
			"sh: <stdin>[1]: ./x: cannot execute - Exec format error\n" +
				"sh: <stdin>[2]: cd: /nonexist - No such file or directory\n" +
				"sh: <stdin>[3]: cannot create /nonexist/f: No such file or directory\n",
		},
		{
			func() (env.Persona, error) { return openbsdarm64.New(nil, openbsdarm64.Config{}) }, script,
			"/tmp/s[1]: ./x: cannot execute - Exec format error\n" +
				"/tmp/s[2]: cd: /nonexist - No such file or directory\n" +
				"/tmp/s[3]: cannot create /nonexist/f: No such file or directory\n",
		},
		{
			func() (env.Persona, error) { return freebsdamd64.New(nil, freebsdamd64.Config{}) }, "cd /tmp; echo ./x | sh",
			"sh: ./x: Exec format error\n",
		},
		{
			func() (env.Persona, error) { return unixware.New(nil, unixware.Config{}) }, "cd /tmp; ./x",
			"UX:sh (sh): ERROR: ./x: Cannot execute\n",
		},
	} {
		p, err := tc.build()
		if err != nil {
			t.Fatal(err)
		}
		h := New(Config{Env: p})
		usr, _ := p.LookupPersonaUser("root")
		fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: usr.Group}
		foreign := make([]byte, 64) // an ELF for a machine no persona has
		copy(foreign, "\x7fELF\x02\x01\x01")
		foreign[16], foreign[18] = 2, 0x99
		if err := fsys.WriteFile("/tmp/x", foreign, 0o755, false); err != nil {
			t.Fatal(err)
		}
		if err := fsys.WriteFile("/tmp/s", []byte("./x\ncd /nonexist\necho a > /nonexist/f\n"), 0o755, false); err != nil {
			t.Fatal(err)
		}
		initEnv := p.InitialEnv("root")
		sh := shell.New(fsys, 100, "/tmp", initEnv)
		equip(p, sh, initEnv["SHELL"])
		sh.Cmds = p.Commands()
		var calls atomic.Int32
		sh.Unknown = func(ctx context.Context, proc *shell.Proc) int {
			return h.handleUnknownProgramEnv(ctx, nil, proc, &calls, p)
		}
		var out bytes.Buffer
		sh.Stdout, sh.Stderr = &out, &out
		sh.RunCommand(t.Context(), tc.cmd)
		if got := out.String(); got != tc.want {
			t.Errorf("%s %q:\n got %q\nwant %q", p.Info().Name, tc.cmd, got, tc.want)
		}
		if calls.Load() != 0 {
			t.Errorf("%s %q made %d LLM calls, want 0", p.Info().Name, tc.cmd, calls.Load())
		}
	}
}

func TestUltrixBourneExecFailureStatus(t *testing.T) {
	persona, err := ultrix.New(nil, ultrix.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{Env: persona})
	fsys := &vfs.FS{Base: persona.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "system"}
	foreign := make([]byte, 64)
	copy(foreign, "\x7fELF\x02\x01\x01")
	foreign[16], foreign[18] = 2, 62 // ET_EXEC, EM_X86_64
	if err := fsys.WriteFile("/tmp/foreign", foreign, 0o755, false); err != nil {
		t.Fatal(err)
	}
	if err := fsys.WriteFile("/tmp/no-exec", []byte("echo hello\n"), 0o644, false); err != nil {
		t.Fatal(err)
	}
	sh := shell.New(fsys, 100, "/tmp", persona.InitialEnv("root"))
	sh.Cmds = persona.Commands()
	var calls atomic.Int32
	sh.Unknown = func(ctx context.Context, proc *shell.Proc) int {
		return h.handleUnknownProgramEnv(ctx, nil, proc, &calls, persona)
	}
	var out bytes.Buffer
	sh.Stdout, sh.Stderr = &out, &out
	for _, tc := range []struct {
		input  string
		output string
		status int
	}{
		{"missing-command", "sh: missing-command: not found\n", 1},
		{"./missing-file", "sh: ./missing-file: not found\n", 1},
		{"./foreign", "sh: ./foreign: cannot execute\n", 1},
		{"./no-exec", "sh: ./no-exec: cannot execute\n", 1},
		{"sh -c 'missing-command'", "sh: missing-command: not found\n", 1},
		{"sh -c 'exit 126'", "", 126},
	} {
		out.Reset()
		if got := sh.RunCommand(t.Context(), tc.input); got != tc.status || out.String() != tc.output {
			t.Errorf("%q returned %d and %q, want %d and %q", tc.input, got, out.String(), tc.status, tc.output)
		}
	}
	if calls.Load() != 0 {
		t.Errorf("made %d LLM calls, want 0", calls.Load())
	}
}

func TestBSDCshExecFailureStatus(t *testing.T) {
	for _, tc := range []struct {
		name string
		new  func() (env.Persona, error)
	}{
		{"FreeBSD", func() (env.Persona, error) { return freebsdamd64.New(nil, freebsdamd64.Config{}) }},
		{"DragonFlyBSD", func() (env.Persona, error) { return dragonflybsd.New(nil, dragonflybsd.Config{}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			persona, err := tc.new()
			if err != nil {
				t.Fatal(err)
			}
			h := New(Config{Env: persona})
			const remote = "192.0.2.1:1234"
			foreign := make([]byte, 64)
			copy(foreign, "\x7fELF\x02\x01\x01")
			foreign[16], foreign[18] = 2, 0x99
			if err := h.WriteOverlayFileInternal(t.Context(), remote, "root", "/tmp/foreign", foreign, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				command string
				status  int
			}{
				{"/bin/csh -c './foreign'", 1},
				{"/bin/sh -c './foreign'", 126},
			} {
				result := h.Exec(t.Context(), &ExecRequest{RemoteAddr: remote, User: "root", Dir: "/tmp", Cmd: tc.command})
				if result.ExitCode != tc.status || !strings.Contains(result.Stderr, "Exec format error") {
					t.Errorf("%q returned %d and %q, want status %d with an exec format error", tc.command, result.ExitCode, result.Stderr, tc.status)
				}
			}
		})
	}
}
