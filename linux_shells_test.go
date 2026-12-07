package main

import (
	"bytes"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/almalinux"
	"github.com/tstromberg/confuSSHion/pkg/env/astralinux"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/hurd"
	"github.com/tstromberg/confuSSHion/pkg/env/macos"
	"github.com/tstromberg/confuSSHion/pkg/env/nixos"
	"github.com/tstromberg/confuSSHion/pkg/env/openeuler"
	"github.com/tstromberg/confuSSHion/pkg/env/opensuse"
	"github.com/tstromberg/confuSSHion/pkg/env/raspios"
	"github.com/tstromberg/confuSSHion/pkg/env/redstar"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// lineTTY is an interactive terminal that reads its lines from a script.
type lineTTY struct {
	lines   []string
	prompts []string
}

func (t *lineTTY) ReadLine() (string, error) {
	if len(t.lines) == 0 {
		return "", io.EOF
	}
	line := t.lines[0]
	t.lines = t.lines[1:]
	return line, nil
}
func (*lineTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (t *lineTTY) SetPrompt(p string)                { t.prompts = append(t.prompts, p) }

// TestLinuxShellIdentity replays a telnet bot's honeypot probe, then the
// usual version checks, on each Linux persona's root login shell. /bin/sh is
// dash on the Debian family and bash in POSIX mode on the Red Hat and SUSE
// families, and each reports its distribution's own bash build.
func TestLinuxShellIdentity(t *testing.T) {
	root := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", Size: 4096}}
	must := func(p env.Persona, err error) env.Persona {
		t.Helper()
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return p
	}
	personas := []struct {
		name, banner, sh string
		p                env.Persona
	}{
		{"fedora", "GNU bash, version 5.2.37(1)-release (x86_64-redhat-linux-gnu)", "bash", must(fedora.New(nil, fedora.Config{}))},
		{"almalinux", "GNU bash, version 5.1.8(1)-release (x86_64-redhat-linux-gnu)", "bash", must(almalinux.New(nil, almalinux.Config{}))},
		{"openeuler", "GNU bash, version 5.2.15(1)-release (loongarch64-openEuler-linux-gnu)", "bash", must(openeuler.New(nil, openeuler.Config{}))},
		{"opensuse", "GNU bash, version 4.4.23(1)-release (x86_64-suse-linux-gnu)", "bash", must(opensuse.New(nil, opensuse.Config{}))},
		{"redstar", "GNU bash, version 4.1.2(1)-release (i686-redstar-linux-gnu)", "bash", must(redstar.New(nil, redstar.Config{}))},
		{"debianriscv", "GNU bash, version 5.2.37(1)-release (riscv64-unknown-linux-gnu)", "dash", must(debianriscv.New(root, debianriscv.Config{}))},
		{"ubuntu", "GNU bash, version 5.2.21(1)-release (x86_64-pc-linux-gnu)", "dash", must(ubuntuamd64.New(nil, ubuntuamd64.Config{}))},
		{"raspios", "GNU bash, version 5.2.15(1)-release (aarch64-unknown-linux-gnu)", "dash", must(raspios.New(nil, raspios.Config{}))},
		{"hurd", "GNU bash, version 5.2.32(1)-release (i686-pc-gnu)", "dash", must(hurd.New(nil, hurd.Config{}))},
		{"astralinux", "GNU bash, version 5.0.3(1)-release (x86_64-pc-linux-gnu)", "dash", must(astralinux.New(nil, astralinux.Config{}))},
		{"nixos", "GNU bash, version 5.3.9(1)-release (x86_64-pc-linux-gnu)", "bash", must(nixos.New(nil, nixos.Config{}))},
	}
	for _, tc := range personas {
		t.Run(tc.name, func(t *testing.T) {
			usr, _ := tc.p.LookupPersonaUser("root")
			fsys := &vfs.FS{Base: tc.p.Info().Base, Over: vfs.NewOverlay(nil), User: usr.Name, Group: usr.Group}
			initEnv := tc.p.InitialEnv(usr.Name)
			sh := shell.New(fsys, 1200, usr.Home, initEnv)
			sh.Cmds = tc.p.Commands()
			bp, ok := tc.p.(env.BashProvider)
			if !ok {
				t.Fatalf("%s does not name its bash build", tc.name)
			}
			sh.SetBash(bp.Bash(), initEnv["SHELL"])
			sh.SetLoginShell()
			var out bytes.Buffer
			sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &out
			tty := &lineTTY{lines: []string{
				"sh", "shell", `echo -en "\x48\x45\x4c\x4c\x4f"`, "exit",
				"bash --version | head -1", "echo $BASH_VERSION", "sh -c nope", "ulimit -a",
			}}
			sh.TTY = tty
			sh.RunInteractive(t.Context(), nil, func(*shell.Shell) string { return "# " })
			version := strings.Fields(tc.banner)[3] // as 5.2.37(1)-release
			want := "sh: 1: shell: not found\n" + `-en \x48\x45\x4c\x4c\x4f` + "\n"
			nope := "sh: 1: nope: not found\n"
			if tc.sh == "bash" {
				want = "sh: shell: command not found\nHELLOexit\n"
				nope = "sh: line 1: nope: command not found\n"
				if version < "5.1" {
					nope = "sh: nope: command not found\n" // bash -c numbered from line 0
				}
				short, _, _ := strings.Cut(version, "(")
				if prompt := "sh-" + short[:strings.LastIndex(short, ".")] + "# "; !slices.Contains(tty.prompts, prompt) {
					t.Errorf("prompts = %q, want %q", tty.prompts, prompt)
				}
			}
			want += tc.banner + "\n" + version + "\n" + nope
			got := out.String()
			if !strings.HasPrefix(got, want) || !strings.Contains(got, "open files") || !strings.HasSuffix(got, "logout\n") {
				t.Errorf("transcript =\n%s\nwant prefix\n%s", got, want)
			}
		})
	}
}

// TestBashIdentityElsewhere checks the bash builds of the personas whose
// bash is not their only shell or not GNU/Linux: each reports its own
// release and host triplet, and /bin/sh is bash in POSIX mode where the
// system makes it so (macOS, Haiku).
func TestBashIdentityElsewhere(t *testing.T) {
	personas := testPersonas(t)
	mac, err := macos.New(map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel"}}, macos.Config{Hostname: "archive-mac"})
	if err != nil {
		t.Fatalf("macos.New: %v", err)
	}
	personas["macos"] = mac
	tests := []struct {
		persona, bash, version, extra, want string
	}{
		{"solaris11", "/usr/bin/bash", "4.1.11(2)-release (sparc-sun-solaris2.11)", "", ""},
		{"freebsd-amd64", "/usr/local/bin/bash", "5.2.37(1)-release (amd64-portbld-freebsd15.0)", "", ""},
		{"openbsd-arm64", "/usr/local/bin/bash", "5.2.37(1)-release (aarch64-unknown-openbsd8.0)", "", ""},
		{"haiku", "bash", "5.2.37(1)-release (x86_64-unknown-haiku)", "sh -c 'echo $POSIXLY_CORRECT'", "y\n"},
		{"macos", "/bin/bash", "3.2.57(1)-release (x86_64-apple-darwin21)", `/bin/sh -c 'echo -en "\x48\x49"; nope'`, "-en HI\n/bin/sh: nope: command not found\n"},
	}
	for _, tc := range tests {
		t.Run(tc.persona, func(t *testing.T) {
			p := personas[tc.persona]
			bp, ok := p.(env.BashProvider)
			if !ok {
				t.Fatalf("%s does not name its bash build", tc.persona)
			}
			usr, _ := p.LookupPersonaUser("root")
			fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: usr.Name, Group: usr.Group}
			initEnv := p.InitialEnv(usr.Name)
			sh := shell.New(fsys, 1200, usr.Home, initEnv)
			sh.Cmds = p.Commands()
			sh.SetBash(bp.Bash(), initEnv["SHELL"])
			var out bytes.Buffer
			sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &out
			sh.RunCommand(t.Context(), tc.bash+" --version")
			if first, _, _ := strings.Cut(out.String(), "\n"); first != "GNU bash, version "+tc.version {
				t.Errorf("%s --version = %q, want version %s", tc.bash, out.String(), tc.version)
			}
			if tc.extra == "" {
				return
			}
			out.Reset()
			sh.RunCommand(t.Context(), tc.extra)
			if out.String() != tc.want {
				t.Errorf("%s = %q, want %q", tc.extra, out.String(), tc.want)
			}
		})
	}
}
