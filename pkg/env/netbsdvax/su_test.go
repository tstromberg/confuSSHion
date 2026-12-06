package netbsdvax

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestSuCommands(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		user, command, want string
		code                int
	}{
		{"root", `su root -c 'id -u; pwd'`, "0\n/root\n", 0},
		{"root", `su ops -c 'id -u; pwd'`, "1000\n/root\n", 0},
		{"root", `su - ops -c 'id -u; pwd'`, "1000\n/home/ops\n", 0},
		{"root", `su -d ops -c 'pwd'`, "/root\n", 0},
		{"root", `su root -c 'exit 23'`, "", 23},
		{"root", `su missing-user`, "su: unknown login missing-user\n", 1},
		{"ops", `su`, "su: Sorry\n", 1},
		{"toor", `su root -c 'id -u'`, "0\n", 0},
	} {
		t.Run(tt.user+"/"+tt.command, func(t *testing.T) {
			usr, _ := e.LookupPersonaUser(tt.user)
			fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: usr.Name, Group: usr.Group}
			sh := shell.New(fsys, 1200, "/root", e.InitialEnv(usr.Name))
			sh.Cmds = e.Commands()
			var out bytes.Buffer
			sh.Stdin = strings.NewReader("")
			sh.Stdout, sh.Stderr = &out, &out
			code := sh.RunCommand(t.Context(), tt.command)
			if code != tt.code || out.String() != tt.want {
				t.Fatalf("exit %d output %q; want %d %q", code, out.String(), tt.code, tt.want)
			}
			if sh.FS.User != usr.Name || sh.Dir != "/root" {
				t.Fatalf("su changed parent: user=%s dir=%s", sh.FS.User, sh.Dir)
			}
		})
	}
}

func TestRootSuInteractive(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
	sh := shell.New(fsys, 1200, "/root", e.InitialEnv("root"))
	sh.Cmds = e.Commands()
	var out bytes.Buffer
	rw := struct {
		io.Reader
		io.Writer
	}{strings.NewReader("su\rid -u\rexit\rwhoami\rexit\r"), &out}
	var commands []string
	sh.OnCommand = func(cmd, _ string, _ int) { commands = append(commands, cmd) }
	sh.RunInteractive(t.Context(), rw, ePrompt)
	if strings.Join(commands, ",") != "su,id -u,exit,whoami,exit" {
		t.Fatalf("command sequence %q", commands)
	}
	if strings.Contains(out.String(), "Sorry") || strings.Contains(out.String(), "Password:") || !strings.Contains(out.String(), "0\r\n") {
		t.Fatalf("root su interaction: %q", out.String())
	}
}
func ePrompt(*shell.Shell) string { return "# " }

func TestFallbackLastLoginIsStable(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if e.LoginBanner(now) != e.LoginBanner(now.Add(47*time.Minute)) {
		t.Fatal("last login moves with the new connection")
	}
}
