package metabase_test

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
	"github.com/tstromberg/confuSSHion/pkg/metabase"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

type metabaseHost interface {
	env.Persona
	Metabase() *metabase.App
}

// TestPersonas checks that every persona running Metabase agrees on it:
// the process, the listeners, the account, the files, the java launcher,
// and the server answering curl on localhost with its setup token.
func TestPersonas(t *testing.T) {
	must := func(p metabaseHost, err error) metabaseHost {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	const props = "curl -s http://localhost/api/session/properties"
	tests := []struct {
		name string
		p    metabaseHost
		user string
		home string
		cmds map[string]string // command => output it must contain; TOKEN is the setup token
	}{
		{"solaris11", must(solaris11.New(solarisRoot(t), solaris11.Config{})), "root", "/root", map[string]string{
			"ps -ef":                      "-jar /opt/metabase/metabase.jar",
			"netstat -an":                 "*.443",
			"grep metabase /etc/passwd":   "metabase:x:121:121:",
			"svcs metabase":               "svc:/application/metabase:default",
			props:                         "RELEASE",
			"wget -qO- http://127.0.0.1/": "<title>Metabase</title>",
			"/usr/jdk/instances/jdk-11.0.20/bin/java -version": `java version "11.0.20"`,
			"ls /opt/metabase": "metabase.jar",
		}},
		{"ubuntu", must(ubuntuamd64.New(root(), ubuntuamd64.Config{})), "root", "/root", map[string]string{
			"ps aux":                    "metabase.jar",
			"ss -tlnp":                  "0.0.0.0:443",
			"id metabase":               "uid=995(metabase)",
			"systemctl status metabase": "active (running)",
			props:                       "RELEASE",
			"java -version":             "11.0",
			"cat /etc/default/metabase": "MB_JETTY_SSL_PORT=443",
		}},
		{"debianriscv", must(debianriscv.New(root(), debianriscv.Config{})), "root", "/root", map[string]string{
			"ps aux":                 "metabase.jar",
			"netstat -tlnp":          ":443",
			"getent passwd metabase": "metabase:x:111:116:",
			props:                    "RELEASE",
			"java -version":          "Temurin",
		}},
		{"fedora", must(fedora.New(root(), fedora.Config{})), "root", "/root", map[string]string{
			"ps aux":        "metabase.jar",
			"ss -tlnp":      ":443",
			"id metabase":   "uid=985(metabase)",
			props:           "RELEASE",
			"java -version": "Temurin",
		}},
		{"openeuler", must(openeuler.New(root(), openeuler.Config{})), "root", "/root", map[string]string{
			"ps aux":        "metabase.jar",
			"ss -tlnp":      ":443",
			"id metabase":   "uid=985(metabase)",
			props:           "RELEASE",
			"java -version": "17.0.11+9-oe2403",
		}},
		{"opensuse", must(opensuse.New(root(), opensuse.Config{})), "root", "/root", map[string]string{
			"ps aux":        "metabase.jar",
			"ss -tlnp":      ":443",
			"id metabase":   "uid=485(metabase)",
			props:           "RELEASE",
			"java -version": "17.0.13+11-suse",
		}},
		{"almalinux", must(almalinux.New(root(), almalinux.Config{})), "root", "/root", map[string]string{
			"ps aux":        "metabase.jar",
			"ss -tlnp":      ":443",
			"id metabase":   "uid=985(metabase)",
			props:           "RELEASE",
			"java -version": "17.0.13+11-LTS",
		}},
		{"astralinux", must(astralinux.New(root(), astralinux.Config{})), "root", "/root", map[string]string{
			"ps aux":        "metabase.jar",
			"ss -tlnp":      ":443",
			"id metabase":   "uid=985(metabase)",
			props:           "RELEASE",
			"java -version": "17.0.12+7-astra1",
		}},
		{"redstar", must(redstar.New(root(), redstar.Config{})), "root", "/root", map[string]string{
			"ps aux":        "metabase.jar",
			"ss -tlnp":      ":443",
			"id metabase":   "uid=495(metabase)",
			props:           "RELEASE",
			"java -version": "11.0.21",
		}},
		{"freebsd", must(freebsdamd64.New(root(), freebsdamd64.Config{})), "root", "/root", map[string]string{
			"ps aux":                           "metabase.jar",
			"sockstat -4l":                     ":443",
			"service metabase status":          "metabase is running as pid",
			"grep metabase /etc/master.passwd": "metabase:*:877:877:",
			props:                              "RELEASE",
			"java -version":                    "17.0",
		}},
		{"dragonflybsd", must(dragonflybsd.New(root(), dragonflybsd.Config{})), "root", "/root", map[string]string{
			"ps aux":                           "metabase.jar",
			"sockstat -4l":                     ":443",
			"service metabase status":          "metabase is running as pid",
			"grep metabase /etc/master.passwd": "metabase:*:877:877:",
			props:                              "RELEASE",
			"java -version":                    "17.0",
		}},
		{"raspios", must(raspios.New(root(), raspios.Config{})), "root", "/root", map[string]string{
			"ps aux":        "metabase.jar",
			"ss -tlnp":      ":443",
			"id metabase":   "uid=985(metabase)",
			props:           "RELEASE",
			"java -version": "17.0.13",
		}},
		{"openbsd", must(openbsdarm64.New(root(), openbsdarm64.Config{})), "root", "/root", map[string]string{
			"ps aux":                              "metabase.jar",
			"netstat -an":                         "*.443",
			"rcctl ls on":                         "metabase",
			props:                                 "RELEASE",
			"/usr/local/jdk-17/bin/java -version": "17.0",
		}},
		{"aix", must(aix73.New(root(), aix73.Config{})), "root", "/", map[string]string{
			"ps -ef":                     "metabase.jar",
			"netstat -an":                "*.443",
			"grep metabase /etc/inittab": "metabase:2:once:",
			props:                        "RELEASE",
			"java -version":              "Semeru",
		}},
		{"haiku", must(haiku.New(root(), haiku.Config{})), "user", "/boot/home", map[string]string{
			"ps":                     "java",
			"netstat":                "443",
			props:                    "RELEASE",
			"java -version":          "17.0",
			"ls /boot/home/metabase": "metabase.jar",
		}},
		{"windows11", must(windows11.New(root(), windows11.Config{})), "Administrator", "/C/Users/Administrator", map[string]string{
			"tasklist":          "java.exe",
			"netstat -ano":      "0.0.0.0:443",
			"sc query metabase": "RUNNING",
			props:               "RELEASE",
			"java -version":     "Temurin-17",
			`dir C:\metabase`:   "metabase.jar",
		}},
		{"openvms", must(openvms.New(root(), openvms.Config{})), "SYSTEM", "/SYS$SYSROOT/SYSMGR", map[string]string{
			"SHOW SYSTEM":                                  "METABASE",
			"TCPIP SHOW DEVICE_SOCKET":                     "443",
			"TCPIP NETSTAT":                                "*.80",
			"AUTHORIZE SHOW METABASE":                      "DSA0:[METABASE]",
			"CURL http://localhost/api/session/properties": "RELEASE",
			"JAVA -version":                                "17.0.17",
			"DIRECTORY DSA0:[METABASE]":                    "METABASE.JAR",
			"TYPE SYS$MANAGER:SYSTARTUP_VMS.COM":           "METABASE$STARTUP.COM",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mb := tt.p.Metabase()
			if mb == nil {
				t.Fatal("Metabase() = nil")
			}
			if _, ok := tt.p.LookupPersonaUser(mb.User); !ok {
				t.Errorf("service account %q is not in the user database", mb.User)
			}
			info := tt.p.Info()
			group := "root"
			if u, ok := tt.p.LookupPersonaUser(tt.user); ok {
				group = u.Group
			}
			fsys := &vfs.FS{Base: info.Base, Over: vfs.NewOverlay(nil), User: tt.user, Group: group}
			for cmd, want := range tt.cmds {
				want = strings.ReplaceAll(want, "RELEASE", `"tag":"`+metabase.Version+`"`)
				out, code := runPersona(t, tt.p, fsys, tt.user, tt.home, cmd)
				if !strings.Contains(out, want) {
					t.Errorf("%q: exit %d, output lacks %q:\n%s", cmd, code, want, out)
				}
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
