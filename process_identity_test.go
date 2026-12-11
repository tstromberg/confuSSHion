package main

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/aix73"
	"github.com/tstromberg/confuSSHion/pkg/env/almalinux"
	"github.com/tstromberg/confuSSHion/pkg/env/arcaos"
	"github.com/tstromberg/confuSSHion/pkg/env/astralinux"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/dragonflybsd"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/haiku"
	"github.com/tstromberg/confuSSHion/pkg/env/hurd"
	"github.com/tstromberg/confuSSHion/pkg/env/multics"
	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
	"github.com/tstromberg/confuSSHion/pkg/env/nixos"
	"github.com/tstromberg/confuSSHion/pkg/env/openbsdarm64"
	"github.com/tstromberg/confuSSHion/pkg/env/openeuler"
	"github.com/tstromberg/confuSSHion/pkg/env/opensuse"
	"github.com/tstromberg/confuSSHion/pkg/env/openvms"
	"github.com/tstromberg/confuSSHion/pkg/env/openwrt"
	"github.com/tstromberg/confuSSHion/pkg/env/plan9"
	"github.com/tstromberg/confuSSHion/pkg/env/raspios"
	"github.com/tstromberg/confuSSHion/pkg/env/redstar"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/ultrix"
	"github.com/tstromberg/confuSSHion/pkg/env/unixware"
	"github.com/tstromberg/confuSSHion/pkg/env/windows11"
	"github.com/tstromberg/confuSSHion/pkg/holodeck"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/store"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	gossh "golang.org/x/crypto/ssh"
)

func buildTestSolaris(t *testing.T) env.Persona {
	t.Helper()
	nodes := map[string]*vfs.Node{
		"/":                {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/etc":             {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/var":             {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/tmp":             {Mode: fs.ModeDir | 0o1777, Owner: "root", Group: "root"},
		"/dev":             {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr":             {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin":         {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/opt":             {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin/ps":      {Mode: 0o755, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/prstat":  {Mode: 0o755, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/id":      {Mode: 0o755, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/whoami":  {Mode: 0o755, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/logname": {Mode: 0o755, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/groups":  {Mode: 0o755, Owner: "root", Group: "bin", Size: 64},
		"/usr/bin/who":     {Mode: 0o755, Owner: "root", Group: "bin", Size: 64},
	}
	p, err := solaris11.New(nodes, solaris11.Config{})
	if err != nil {
		t.Fatalf("solaris11.New: %v", err)
	}
	return p
}

func TestAllPOSIXPersonasProcessMonitorsAndLoginIdentity(t *testing.T) {
	mustNew := func(p env.Persona, err error) env.Persona {
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	type tc struct {
		p         env.Persona
		name      string
		wantUser  string
		wantPsAFE string
		wantPsAux string
		topCmd    string
		wantTop   string
		checkWho  bool
	}
	cases := []tc{
		{
			name: "solaris11", p: buildTestSolaris(t), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "USER", topCmd: "prstat 1 1", wantTop: "PID USERNAME", checkWho: true,
		},
		{
			name: "debian-riscv", p: mustNew(debianriscv.New(nil, debianriscv.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "top -bn1", wantTop: "COMMAND", checkWho: true,
		},
		{
			name: "ubuntu-amd64", p: mustNew(ubuntuamd64.New(nil, ubuntuamd64.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "top -bn1", wantTop: "COMMAND", checkWho: true,
		},
		{
			name: "fedora", p: mustNew(fedora.New(nil, fedora.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "top -bn1", wantTop: "%Cpu(s):", checkWho: true,
		},
		{
			name: "openeuler-loongarch", p: mustNew(openeuler.New(nil, openeuler.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "top -bn1", wantTop: "%Cpu(s):", checkWho: true,
		},
		{
			name: "opensuse-leap", p: mustNew(opensuse.New(nil, opensuse.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "top -bn1", wantTop: "%Cpu(s):", checkWho: true,
		},
		{
			name: "almalinux-ua", p: mustNew(almalinux.New(nil, almalinux.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "top -bn1", wantTop: "%Cpu(s):", checkWho: true,
		},
		{
			name: "astra-linux", p: mustNew(astralinux.New(nil, astralinux.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "top -bn1", wantTop: "%Cpu(s):", checkWho: true,
		},
		{
			name: "redstar", p: mustNew(redstar.New(nil, redstar.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "top -bn1", wantTop: "Cpu(s):", checkWho: true,
		},
		{
			name: "openwrt", p: mustNew(openwrt.New(nil, openwrt.Config{})), wantUser: "deploy",
			wantPsAFE: "PID", wantPsAux: "PID", topCmd: "top -bn1", wantTop: "Load average:",
		},
		{
			name: "freebsd-amd64", p: mustNew(freebsdamd64.New(nil, freebsdamd64.Config{})), wantUser: "deploy",
			wantPsAFE: "PID", wantPsAux: "%CPU", topCmd: "top -b", wantTop: "USERNAME", checkWho: true,
		},
		{
			name: "openbsd-arm64", p: mustNew(openbsdarm64.New(nil, openbsdarm64.Config{})), wantUser: "deploy",
			wantPsAFE: "PID", wantPsAux: "%CPU", topCmd: "top -b", wantTop: "USERNAME", checkWho: true,
		},
		{
			name: "netbsd-vax", p: mustNew(netbsdvax.New(nil, netbsdvax.Config{})), wantUser: "deploy",
			wantPsAFE: "PID", wantPsAux: "%CPU", topCmd: "top -b", wantTop: "USERNAME", checkWho: true,
		},
		{
			name: "aix", p: mustNew(aix73.New(nil, aix73.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "topas", wantTop: "Topas Monitor", checkWho: true,
		},
		{
			name: "ultrix", p: mustNew(ultrix.New(nil, ultrix.Config{})), wantUser: "deploy",
			wantPsAFE: "PID", wantPsAux: "%CPU", checkWho: true,
		},
		{
			name: "unixware", p: mustNew(unixware.New(nil, unixware.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "rtpm", wantTop: "Real-Time Performance Monitor", checkWho: true,
		},
		{
			name: "raspios", p: mustNew(raspios.New(nil, raspios.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "top -bn1", wantTop: "%Cpu(s):", checkWho: true,
		},
		{
			name: "dragonflybsd", p: mustNew(dragonflybsd.New(nil, dragonflybsd.Config{})), wantUser: "deploy",
			wantPsAFE: "PID", wantPsAux: "%CPU", topCmd: "top -b", wantTop: "USERNAME", checkWho: true,
		},
		{
			name: "hurd", p: mustNew(hurd.New(nil, hurd.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "top -bn1", wantTop: "%Cpu(s):", checkWho: true,
		},
		{
			name: "haiku", p: mustNew(haiku.New(nil, haiku.Config{})), wantUser: "deploy",
			wantPsAFE: "Team", wantPsAux: "Team", topCmd: "top -n 1", wantTop: "THREAD NAME", checkWho: true,
		},
		{
			name: "nixos", p: mustNew(nixos.New(nil, nixos.Config{})), wantUser: "deploy",
			wantPsAFE: "PPID", wantPsAux: "%CPU", topCmd: "top -bn1", wantTop: "%Cpu(s):", checkWho: true,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			usr, ok := c.p.LookupPersonaUser("deploy")
			home := usr.Home
			if !ok {
				home = "/tmp"
			}
			fsys := &vfs.FS{
				Base:  c.p.Info().Base,
				Over:  vfs.NewOverlay(nil),
				User:  usr.Name,
				Group: usr.Group,
			}
			var outBuf, errBuf bytes.Buffer
			sh := shell.New(fsys, 1200, home, c.p.InitialEnv(usr.Name))
			sh.Cmds = c.p.Commands()
			sh.Stdout = &outBuf
			sh.Stderr = &errBuf
			sh.Unknown = func(_ context.Context, p *shell.Proc) int {
				t.Errorf("%s: unexpected LLM fallback for %q (args=%v)", c.name, p.Path, p.Args)
				return 127
			}

			run := func(cmd string) string {
				outBuf.Reset()
				errBuf.Reset()
				code := sh.RunCommand(t.Context(), cmd)
				if code != 0 {
					t.Errorf("%s %q: exit=%d stderr=%q stdout=%q", c.name, cmd, code, errBuf.String(), outBuf.String())
				}
				return outBuf.String()
			}

			if got := strings.TrimSpace(run("whoami")); got != c.wantUser {
				t.Errorf("whoami = %q, want %q", got, c.wantUser)
			}
			if got := strings.TrimSpace(run("logname")); got != c.wantUser {
				t.Errorf("logname = %q, want %q", got, c.wantUser)
			}
			if got := strings.TrimSpace(run("id -un")); got != c.wantUser {
				t.Errorf("id -un = %q, want %q", got, c.wantUser)
			}
			if got := run("id"); !strings.Contains(got, "("+c.wantUser+")") {
				t.Errorf("id = %q, want (%s)", got, c.wantUser)
			}
			if c.checkWho {
				// utmp records only pty logins, so who lists an interactive session.
				outBuf.Reset()
				errBuf.Reset()
				sh.TTY = nopTTY{}
				sh.Run(t.Context(), "who")
				if got := outBuf.String(); sh.Status != 0 || !strings.Contains(got, c.wantUser) {
					t.Errorf("interactive who = (%d, %q), want %q", sh.Status, got, c.wantUser)
				}
			}
			if got := run("ps -afe"); !strings.Contains(got, c.wantPsAFE) {
				t.Errorf("ps -afe = %q, want %q", got, c.wantPsAFE)
			}
			if got := run("ps -auxwm"); !strings.Contains(got, c.wantPsAux) {
				t.Errorf("ps -auxwm = %q, want %q", got, c.wantPsAux)
			}
			if c.topCmd != "" {
				if got := run(c.topCmd); !strings.Contains(got, c.wantTop) {
					t.Errorf("%s = %q, want %q", c.topCmd, got, c.wantTop)
				}
			}
		})
	}
}

func TestNonPOSIXPersonasProcessMonitorsAndLoginIdentity(t *testing.T) {
	// Windows 11
	winEnv, err := windows11.New(nil, windows11.Config{})
	if err != nil {
		t.Fatal(err)
	}
	winUsr, _ := winEnv.LookupPersonaUser("deploy")
	winFS := &vfs.FS{Base: winEnv.Info().Base, Over: vfs.NewOverlay(nil), User: winUsr.Name, Group: winUsr.Group}
	var out, errB bytes.Buffer
	winEnv.RunExec(t.Context(), env.ExecRequest{FS: winFS, Home: winUsr.Home, Cmd: "whoami", Stdout: &out, Stderr: &errB})
	if !strings.Contains(strings.ToLower(out.String()), `\deploy`) {
		t.Errorf("windows whoami = %q, want \\deploy", out.String())
	}

	// ArcaOS
	arcaEnv, err := arcaos.New(nil, arcaos.Config{})
	if err != nil {
		t.Fatal(err)
	}
	arcaUsr, _ := arcaEnv.LookupPersonaUser("deploy")
	arcaFS := &vfs.FS{Base: arcaEnv.Info().Base, Over: vfs.NewOverlay(nil), User: arcaUsr.Name, Group: arcaUsr.Group}
	out.Reset()
	errB.Reset()
	arcaEnv.RunExec(t.Context(), env.ExecRequest{FS: arcaFS, Home: arcaUsr.Home, Cmd: "whoami & id & pstat & ps -ef", Stdout: &out, Stderr: &errB})
	for _, want := range []string{"deploy\r\n", "(deploy)", `C:\OS2\CMD.EXE`, "deploy      43"} {
		if !strings.Contains(strings.ReplaceAll(out.String(), "\n", "\r\n"), want) {
			t.Errorf("arcaos identity = %q, want %q (stderr %q)", out.String(), want, errB.String())
		}
	}

	// Plan 9
	p9Env, err := plan9.New(nil, plan9.Config{})
	if err != nil {
		t.Fatal(err)
	}
	p9Usr, _ := p9Env.LookupPersonaUser("deploy")
	p9FS := &vfs.FS{Base: p9Env.Info().Base, Over: vfs.NewOverlay(nil), User: p9Usr.Name, Group: p9Usr.Group}
	out.Reset()
	errB.Reset()
	p9Env.RunExec(t.Context(), env.ExecRequest{FS: p9FS, Home: p9Usr.Home, Cmd: "cat /dev/user; ps", Stdout: &out, Stderr: &errB})
	if !strings.Contains(out.String(), "deploy") || !strings.Contains(out.String(), "sshserve") {
		t.Errorf("plan9 user/ps = %q", out.String())
	}

	// OpenVMS
	vmsEnv, err := openvms.New(nil, openvms.Config{})
	if err != nil {
		t.Fatal(err)
	}
	vmsUsr, _ := vmsEnv.LookupPersonaUser("deploy")
	vmsFS := &vfs.FS{Base: vmsEnv.Info().Base, Over: vfs.NewOverlay(nil), User: vmsUsr.Name, Group: vmsUsr.Group}
	for _, tc := range []struct{ cmd, want string }{
		{"MONITOR SYSTEM", "SYSTEM STATISTICS"},
		{"MONITOR PROCESSES", "DEPLOY"},
	} {
		out.Reset()
		errB.Reset()
		if code := vmsEnv.RunExec(t.Context(), env.ExecRequest{FS: vmsFS, Home: vmsUsr.Home, Cmd: tc.cmd, Stdout: &out, Stderr: &errB}); code != 0 {
			t.Errorf("openvms %q exit=%d stderr=%q", tc.cmd, code, errB.String())
		}
		if !strings.Contains(out.String(), tc.want) {
			t.Errorf("openvms %q = %q, want %q", tc.cmd, out.String(), tc.want)
		}
	}

	// Multics: an unknown login lands in the Guest project.
	mxEnv, err := multics.New(nil, multics.Config{})
	if err != nil {
		t.Fatal(err)
	}
	mxUsr, _ := mxEnv.LookupPersonaUser("deploy")
	mxFS := &vfs.FS{Base: mxEnv.Info().Base, Over: vfs.NewOverlay(nil), User: mxUsr.Name, Group: mxUsr.Group}
	mxHome := mxEnv.ProvisionUser(mxFS, mxUsr)
	out.Reset()
	errB.Reset()
	mxEnv.RunExec(t.Context(), env.ExecRequest{FS: mxFS, Home: mxHome, Cmd: "pwd; who; uname -a", Stdout: &out, Stderr: &errB})
	for _, want := range []string{">user_dir_dir>Guest>deploy", "deploy.Guest", "Segment uname not found."} {
		if !strings.Contains(out.String()+errB.String(), want) {
			t.Errorf("multics identity = %q, want %q (stderr %q)", out.String(), want, errB.String())
		}
	}
}

func TestRenamedAndCopiedNativeToolsWorkAcrossRestarts(t *testing.T) {
	ctx := t.Context()
	tmpDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmpDir, "tools.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})

	obsdEnv, err := openbsdarm64.New(nil, openbsdarm64.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.SyncPersonaState(ctx, "openbsd-arm64"); err != nil {
		t.Fatal(err)
	}

	startServer := func() *pipeListener {
		deck := holodeck.New(holodeck.Config{
			Store:        st,
			Env:          obsdEnv,
			AuthBehavior: holodeck.AuthFirst,
			AuthDelay:    false,
		})
		sshState := newSSHPersonaState(obsdEnv)
		srv, srvErr := buildSSHServerWithState(deck, sshState, filepath.Join(tmpDir, "ssh_host_rsa_key"))
		if srvErr != nil {
			t.Fatalf("buildSSHServerWithState: %v", srvErr)
		}
		ln := newPipeListener()
		go func() { _ = srv.Serve(ln) }() //nolint:errcheck // closed at cleanup
		t.Cleanup(func() { closeQuietly(srv) })
		return ln
	}

	execSSH := func(ln *pipeListener, cmd string) (stdout, stderr string, runErr error) {
		c, dialErr := ln.dialSSH(&gossh.ClientConfig{
			User:            "root",
			Auth:            []gossh.AuthMethod{gossh.Password("root")},
			HostKeyCallback: gossh.InsecureIgnoreHostKey(),
			Timeout:         5 * time.Second,
		})
		if dialErr != nil {
			t.Fatalf("dialSSH: %v", dialErr)
		}
		defer closeQuietly(c)
		sess, sessErr := c.NewSession()
		if sessErr != nil {
			t.Fatalf("NewSession: %v", sessErr)
		}
		defer closeQuietly(sess)
		var outBuf, errBuf bytes.Buffer
		sess.Stdout = &outBuf
		sess.Stderr = &errBuf
		runErr = sess.Run(cmd)
		return outBuf.String(), errBuf.String(), runErr
	}

	// 1. Rename wget -> good and curl -> cool (exact lock_tools pattern), plus copy good -> /tmp/dl.
	ln1 := startServer()
	lockCmd := `w=$(which wget); mv "$w" "$(dirname "$w")/good"; c=$(which curl); mv "$c" "$(dirname "$c")/cool"; cp /usr/local/bin/good /tmp/dl`
	if out, errOut, runErr := execSSH(ln1, lockCmd); runErr != nil {
		t.Fatalf("lock_tools failed: %v (out=%q err=%q)", runErr, out, errOut)
	}

	// 2. Verify renamed `good`, `cool`, and copied `/tmp/dl` still dispatch native wget/curl handlers!
	_, errGood, runErr := execSSH(ln1, `good`)
	if runErr == nil || !strings.Contains(errGood, "wget: missing URL") {
		t.Errorf("good: err=%v stderr=%q, want non-zero native wget handler", runErr, errGood)
	}
	_, errCool, runErr := execSSH(ln1, `cool`)
	if runErr == nil || !strings.Contains(errCool, "curl: try 'curl --help'") {
		t.Errorf("cool: err=%v stderr=%q, want non-zero native curl handler", runErr, errCool)
	}
	_, errCopy, runErr := execSSH(ln1, `/tmp/dl`)
	if runErr == nil || !strings.Contains(errCopy, "wget: missing URL") {
		t.Errorf("/tmp/dl: err=%v stderr=%q, want non-zero native wget handler", runErr, errCopy)
	}

	// 3. Restart server over same SQLite DB: persisted Origin must still dispatch `good` as wget!
	ln2 := startServer()
	_, errAfterRestart, runErr := execSSH(ln2, `good`)
	if runErr == nil || !strings.Contains(errAfterRestart, "wget: missing URL") {
		t.Errorf("good after restart: err=%v stderr=%q, want non-zero native wget handler", runErr, errAfterRestart)
	}

	// 4. Overwriting `/tmp/dl` with a custom script clears Origin and executes the script instead.
	outScript, errScript, runErr := execSSH(ln2, `printf '#!/bin/sh\necho custom-ok\n' > /tmp/dl && chmod +x /tmp/dl && /tmp/dl`)
	if runErr != nil || strings.TrimSpace(outScript) != "custom-ok" {
		t.Errorf("overwritten /tmp/dl: err=%v out=%q stderr=%q, want custom-ok", runErr, outScript, errScript)
	}
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}
