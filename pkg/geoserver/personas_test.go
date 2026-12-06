package geoserver_test

import (
	"context"
	"io/fs"
	"path"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/aix73"
	"github.com/tstromberg/confuSSHion/pkg/env/almalinux"
	"github.com/tstromberg/confuSSHion/pkg/env/astralinux"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/dragonflybsd"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/haiku"
	"github.com/tstromberg/confuSSHion/pkg/env/openbsdarm64"
	"github.com/tstromberg/confuSSHion/pkg/env/openeuler"
	"github.com/tstromberg/confuSSHion/pkg/env/opensuse"
	"github.com/tstromberg/confuSSHion/pkg/env/openvms"
	"github.com/tstromberg/confuSSHion/pkg/env/raspios"
	"github.com/tstromberg/confuSSHion/pkg/env/redstar"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/windows11"
	"github.com/tstromberg/confuSSHion/pkg/geoserver"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

type host interface {
	env.Persona
	webapp.Host
	GeoServer() *geoserver.App
}

func TestPersonas(t *testing.T) {
	must := func(p host, err error) host {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	tests := []struct {
		name       string
		p          host
		user, home string
	}{
		{"solaris11", must(solaris11.New(solarisRoot(t), solaris11.Config{})), "root", "/root"},
		{"ubuntu", must(ubuntuamd64.New(root(), ubuntuamd64.Config{})), "root", "/root"},
		{"debianriscv", must(debianriscv.New(root(), debianriscv.Config{})), "root", "/root"},
		{"fedora", must(fedora.New(root(), fedora.Config{})), "root", "/root"},
		{"openeuler", must(openeuler.New(root(), openeuler.Config{})), "root", "/root"},
		{"opensuse", must(opensuse.New(root(), opensuse.Config{})), "root", "/root"},
		{"almalinux", must(almalinux.New(root(), almalinux.Config{})), "root", "/root"},
		{"astralinux", must(astralinux.New(root(), astralinux.Config{})), "root", "/root"},
		{"redstar", must(redstar.New(root(), redstar.Config{})), "root", "/root"},
		{"freebsd", must(freebsdamd64.New(root(), freebsdamd64.Config{})), "root", "/root"},
		{"dragonflybsd", must(dragonflybsd.New(root(), dragonflybsd.Config{})), "root", "/root"},
		{"raspios", must(raspios.New(root(), raspios.Config{})), "root", "/root"},
		{"openbsd", must(openbsdarm64.New(root(), openbsdarm64.Config{})), "root", "/root"},
		{"aix", must(aix73.New(root(), aix73.Config{})), "root", "/"},
		{"haiku", must(haiku.New(root(), haiku.Config{})), "user", "/boot/home"},
		{"windows11", must(windows11.New(root(), windows11.Config{})), "Administrator", "/C/Users/Administrator"},
		{"openvms", must(openvms.New(root(), openvms.Config{})), "SYSTEM", "/SYS$SYSROOT/SYSMGR"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := tt.p.GeoServer()
			if a == nil {
				t.Fatal("missing GeoServer")
			}
			if _, ok := tt.p.LookupPersonaUser(a.User); !ok {
				t.Fatalf("missing account %s", a.User)
			}
			counts := map[int]int{}
			for _, site := range tt.p.WebSites() {
				counts[site.Port]++
			}
			if counts[8080] != 1 {
				t.Fatalf("port 8080 has %d listeners", counts[8080])
			}
			info := tt.p.Info()
			fsys := &vfs.FS{Base: info.Base, Over: vfs.NewOverlay(nil), User: tt.user, Group: "root"}
			if _, err := fsys.Stat(webapp.VFSPath(a.Dir)); err != nil {
				t.Fatalf("missing install directory: %v", err)
			}
			cmd := "curl -s 'http://localhost:8080/geoserver/wfs?service=WFS&request=GetCapabilities'"
			if tt.name == "openvms" {
				cmd = "CURL http://localhost:8080/geoserver/wfs?service=WFS&request=GetCapabilities"
			}
			if tt.name == "windows11" {
				cmd = `curl -s "http://localhost:8080/geoserver/wfs?service=WFS&request=GetCapabilities"`
			}
			out, code := runPersona(t, tt.p, fsys, tt.user, tt.home, cmd)
			if code != 0 || !strings.Contains(out, "topp:states") {
				t.Fatalf("local capabilities exit %d: %s", code, out)
			}
		})
	}
}

// root is a minimal base tree; each persona synthesizes the rest.
func root() map[string]*vfs.Node {
	return map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", Size: 4096}}
}

// solarisRoot adds stub executables for the Solaris commands, which the
// persona otherwise takes from its install media.
func solarisRoot(t *testing.T) map[string]*vfs.Node {
	t.Helper()
	probe, err := solaris11.New(root(), solaris11.Config{})
	if err != nil {
		t.Fatal(err)
	}
	nodes := root()
	for p := range probe.Commands() {
		for d := path.Dir(p); d != "/"; d = path.Dir(d) {
			nodes[d] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512}
		}
		nodes[p] = &vfs.Node{Mode: 0o555, Owner: "root", Group: "bin", Size: 4096, Source: strings.NewReader(strings.Repeat("\x00", 4096))}
	}
	return nodes
}

func runPersona(t *testing.T, p env.Persona, fsys *vfs.FS, user, home, cmd string) (out string, code int) {
	t.Helper()
	var buf strings.Builder
	if r, ok := p.(env.ShellRunner); ok {
		code = r.RunExec(context.Background(), env.ExecRequest{
			FS: fsys, Home: home, Cmd: cmd, Stdin: strings.NewReader(""), Stdout: &buf, Stderr: &buf,
		})
		return buf.String(), code
	}
	sh := shell.New(fsys, 4242, home, p.InitialEnv(user))
	sh.Cmds = p.Commands()
	sh.Stdin, sh.Stdout, sh.Stderr = strings.NewReader(""), &buf, &buf
	sh.Unknown = func(_ context.Context, pr *shell.Proc) int {
		t.Errorf("%q fell through to the LLM for %q", cmd, pr.Path)
		return 127
	}
	code = sh.RunCommand(context.Background(), cmd)
	return buf.String(), code
}
