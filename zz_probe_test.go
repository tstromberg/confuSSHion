package main

// Temporary: replays a probe script's cases through a persona for diffing.

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/dragonflybsd"
	"github.com/tstromberg/confuSSHion/pkg/env/macos"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestZZProbe(t *testing.T) {
	name, file := os.Getenv("PROBE_PERSONA"), os.Getenv("PROBE_CASES")
	if name == "" {
		t.Skip()
	}
	ps := testPersonas(t)
	root := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel"}}
	if m, err := macos.New(root, macos.Config{Hostname: "mac"}); err == nil {
		ps["macos"] = m
	}
	if d, err := dragonflybsd.New(nil, dragonflybsd.Config{}); err == nil {
		ps["dragonfly"] = d
	}
	p := ps[name]
	data, _ := os.ReadFile(file)
	user := os.Getenv("PROBE_USER")
	if user == "" {
		user = "root"
	}
	var report strings.Builder
	for _, c := range strings.Split(string(data), "\n@@\n") {
		usr, _ := p.LookupPersonaUser(user)
		fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: usr.Name, Group: usr.Group}
		initEnv := p.InitialEnv(usr.Name)
		if s := os.Getenv("PROBE_SHELL"); s != "" {
			initEnv["SHELL"] = s
		}
		sh := shell.New(fsys, 1200, "/tmp", initEnv)
		sh.Cmds = p.Commands()
		if bp, ok := p.(env.BashProvider); ok {
			sh.SetBash(bp.Bash(), initEnv["SHELL"])
		}
		if a0 := os.Getenv("PROBE_ARG0"); a0 != "" {
			sh.Params[0] = a0
		}
		var out bytes.Buffer
		sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &out, &out
		code := sh.RunCommand(t.Context(), c)
		fmt.Fprintf(&report, "--- %s\n%src=%d\n", c, out.String(), code)
	}
	os.WriteFile(os.Getenv("PROBE_OUT"), []byte(report.String()), 0o644)
}
