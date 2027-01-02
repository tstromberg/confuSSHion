package main

import (
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/almalinux"
	"github.com/tstromberg/confuSSHion/pkg/env/astralinux"
	"github.com/tstromberg/confuSSHion/pkg/env/debianamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/dragonflybsd"
	"github.com/tstromberg/confuSSHion/pkg/env/endeavouros"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/haiku"
	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
	"github.com/tstromberg/confuSSHion/pkg/env/nixos"
	"github.com/tstromberg/confuSSHion/pkg/env/openbsdarm64"
	"github.com/tstromberg/confuSSHion/pkg/env/openeuler"
	"github.com/tstromberg/confuSSHion/pkg/env/opensuse"
	"github.com/tstromberg/confuSSHion/pkg/env/openwrt"
	"github.com/tstromberg/confuSSHion/pkg/env/raspios"
	"github.com/tstromberg/confuSSHion/pkg/env/redstar"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// TestWrappersRunProgramsOnPersonas checks that programs which run others
// find the usual ones on each persona's own PATH, with no shell builtin to
// fall back on.
func TestWrappersRunProgramsOnPersonas(t *testing.T) {
	for name, build := range map[string]func() (env.Persona, error){
		"almalinux":    func() (env.Persona, error) { return almalinux.New(nil, almalinux.Config{}) },
		"astralinux":   func() (env.Persona, error) { return astralinux.New(nil, astralinux.Config{}) },
		"debianamd64":  func() (env.Persona, error) { return debianamd64.New(nil, debianamd64.Config{}) },
		"debianriscv":  func() (env.Persona, error) { return debianriscv.New(nil, debianriscv.Config{}) },
		"dragonflybsd": func() (env.Persona, error) { return dragonflybsd.New(nil, dragonflybsd.Config{}) },
		"endeavouros":  func() (env.Persona, error) { return endeavouros.New(nil, endeavouros.Config{}) },
		"fedora":       func() (env.Persona, error) { return fedora.New(nil, fedora.Config{}) },
		"freebsdamd64": func() (env.Persona, error) { return freebsdamd64.New(nil, freebsdamd64.Config{}) },
		"haiku":        func() (env.Persona, error) { return haiku.New(nil, haiku.Config{}) },
		"netbsdvax":    func() (env.Persona, error) { return netbsdvax.New(nil, netbsdvax.Config{}) },
		"nixos":        func() (env.Persona, error) { return nixos.New(nil, nixos.Config{}) },
		"openbsdarm64": func() (env.Persona, error) { return openbsdarm64.New(nil, openbsdarm64.Config{}) },
		"openeuler":    func() (env.Persona, error) { return openeuler.New(nil, openeuler.Config{}) },
		"opensuse":     func() (env.Persona, error) { return opensuse.New(nil, opensuse.Config{}) },
		"openwrt":      func() (env.Persona, error) { return openwrt.New(nil, openwrt.Config{}) },
		"raspios":      func() (env.Persona, error) { return raspios.New(nil, raspios.Config{}) },
		"redstar":      func() (env.Persona, error) { return redstar.New(nil, redstar.Config{}) },
		"ubuntuamd64":  func() (env.Persona, error) { return ubuntuamd64.New(nil, ubuntuamd64.Config{}) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, err := build()
			if err != nil {
				t.Fatal(err)
			}
			for _, tt := range []struct{ cmd, want string }{
				{"env echo a", "a\n"},
				{"env printf 'b\\n'", "b\n"},
				{"env pwd", "/tmp\n"},
				{"env test 1 = 1 && echo c", "c\n"},
				{"env [ 1 = 1 ] && echo d", "d\n"},
				{"env true && echo e", "e\n"},
				{"env false || echo f", "f\n"},
				{"nohup sh -c 'echo g'", "g\n"},
				{"nice echo h", "h\n"},
				{"echo i | nohup cat", "i\n"},
				{"echo j | xargs echo", "j\n"},
				{"echo echo k | env sh", "k\n"},
			} {
				sh := shell.New(&vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}, 4000, "/tmp", p.InitialEnv("root"))
				sh.Cmds = p.Commands()
				var out strings.Builder
				sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &out
				sh.RunCommand(t.Context(), tt.cmd)
				if out.String() != tt.want {
					t.Errorf("%q = %q, want %q", tt.cmd, &out, tt.want)
				}
			}
		})
	}
}
