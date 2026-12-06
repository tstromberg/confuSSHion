package livedin

import (
	"bytes"
	"context"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/aix73"
	"github.com/tstromberg/confuSSHion/pkg/env/almalinux"
	"github.com/tstromberg/confuSSHion/pkg/env/astralinux"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/dragonflybsd"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/haiku"
	"github.com/tstromberg/confuSSHion/pkg/env/hurd"
	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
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
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func runPOSIXSession(t *testing.T, p env.Persona, user, group string, cmds ...string) (fsys *vfs.FS, lastOut, lastErr string, lastRC int) {
	t.Helper()
	fsys = &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: user, Group: group}
	initEnv := p.InitialEnv(user)
	var out, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, initEnv["HOME"], initEnv)
	sh.Cmds = p.Commands()
	sh.Stdout = &out
	sh.Stderr = &errBuf
	for _, c := range cmds {
		out.Reset()
		errBuf.Reset()
		lastRC = sh.RunCommand(context.Background(), c)
		lastOut = out.String()
		lastErr = errBuf.String()
	}
	return fsys, lastOut, lastErr, lastRC
}

type posixUseraddCase struct {
	name      string
	persona   env.Persona
	runUser   string
	runGroup  string
	addCmds   []string
	verifyCmd string
	wants     []string
	wantHome  string
	wantAuth  string // secondary auth file expected to contain the new user
}

func posixUseraddCases(t *testing.T) []posixUseraddCase {
	t.Helper()
	refNow := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
	must := func(p env.Persona, err error) env.Persona {
		t.Helper()
		if err != nil {
			t.Fatalf("new persona: %v", err)
		}
		return p
	}
	solBase := map[string]*vfs.Node{
		"/":                  {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: refNow, Size: 512},
		"/usr":               {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", MTime: refNow, Size: 512},
		"/usr/bin":           {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", MTime: refNow, Size: 512},
		"/usr/sbin":          {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", MTime: refNow, Size: 512},
		"/usr/share":         {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", MTime: refNow, Size: 512},
		"/usr/share/man":     {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", MTime: refNow, Size: 512},
		"/usr/bin/id":        {Mode: 0o555, Owner: "root", Group: "bin", MTime: refNow, Size: 64},
		"/usr/bin/groups":    {Mode: 0o555, Owner: "root", Group: "bin", MTime: refNow, Size: 64},
		"/usr/bin/getent":    {Mode: 0o555, Owner: "root", Group: "bin", MTime: refNow, Size: 64},
		"/usr/sbin/useradd":  {Mode: 0o555, Owner: "root", Group: "bin", MTime: refNow, Size: 64},
		"/usr/sbin/usermod":  {Mode: 0o555, Owner: "root", Group: "bin", MTime: refNow, Size: 64},
		"/usr/sbin/userdel":  {Mode: 0o555, Owner: "root", Group: "bin", MTime: refNow, Size: 64},
		"/usr/sbin/groupadd": {Mode: 0o555, Owner: "root", Group: "bin", MTime: refNow, Size: 64},
	}

	return []posixUseraddCase{
		{
			name:      "ubuntu-amd64",
			persona:   must(ubuntuamd64.New(nil, ubuntuamd64.Config{})),
			runUser:   "root",
			runGroup:  "root",
			addCmds:   []string{"useradd -m -s /bin/bash -G sudo,docker alice", "usermod -aG video alice"},
			verifyCmd: "id alice && groups alice && getent passwd alice",
			wants:     []string{"(alice)", "(sudo)", "(docker)", "(video)", "/home/alice:/bin/bash"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/shadow",
		},
		{
			name:      "debian-riscv",
			persona:   must(debianriscv.New(nil, debianriscv.Config{})),
			runUser:   "root",
			runGroup:  "root",
			addCmds:   []string{"adduser --disabled-password alice", "adduser alice sudo"},
			verifyCmd: "id alice && getent passwd alice",
			wants:     []string{"(alice)", "(sudo)", "/home/alice"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/shadow",
		},
		{
			name:      "fedora",
			persona:   must(fedora.New(nil, fedora.Config{})),
			runUser:   "root",
			runGroup:  "root",
			addCmds:   []string{"useradd -m -G wheel alice"},
			verifyCmd: "id alice && getent group wheel",
			wants:     []string{"(alice)", "(wheel)", "context=unconfined_u:"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/shadow",
		},
		{
			name:      "openeuler-loongarch",
			persona:   must(openeuler.New(nil, openeuler.Config{})),
			runUser:   "root",
			runGroup:  "root",
			addCmds:   []string{"useradd -m -G wheel alice"},
			verifyCmd: "id alice && getent group wheel",
			wants:     []string{"(alice)", "(wheel)", "context=unconfined_u:"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/shadow",
		},
		{
			name:      "opensuse-leap",
			persona:   must(opensuse.New(nil, opensuse.Config{})),
			runUser:   "root",
			runGroup:  "root",
			addCmds:   []string{"useradd -m -G wheel alice"},
			verifyCmd: "id alice && getent group wheel",
			wants:     []string{"(alice)", "(wheel)"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/shadow",
		},
		{
			name:      "almalinux-ua",
			persona:   must(almalinux.New(nil, almalinux.Config{})),
			runUser:   "root",
			runGroup:  "root",
			addCmds:   []string{"useradd -m -G wheel alice"},
			verifyCmd: "id alice && getent group wheel",
			wants:     []string{"(alice)", "(wheel)", "context=unconfined_u:"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/shadow",
		},
		{
			name:      "astra-linux",
			persona:   must(astralinux.New(nil, astralinux.Config{})),
			runUser:   "root",
			runGroup:  "root",
			addCmds:   []string{"useradd -m -G sudo alice"},
			verifyCmd: "id alice && getent group sudo",
			wants:     []string{"(alice)", "(sudo)"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/shadow",
		},
		{
			name:      "redstar",
			persona:   must(redstar.New(nil, redstar.Config{})),
			runUser:   "root",
			runGroup:  "root",
			addCmds:   []string{"useradd -m -G wheel alice"},
			verifyCmd: "id alice && getent group wheel",
			wants:     []string{"(alice)", "(wheel)", "context=unconfined_u:"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/shadow",
		},
		{
			name:      "solaris11",
			persona:   must(solaris11.New(solBase, solaris11.Config{})),
			runUser:   "root",
			runGroup:  "root",
			addCmds:   []string{"useradd -m -G sysadmin alice"},
			verifyCmd: "id -a alice && getent passwd alice",
			wants:     []string{"(alice)", "(staff)", "(sysadmin)", "/export/home/alice"},
			wantHome:  "/export/home/alice",
			wantAuth:  "/etc/shadow",
		},
		{
			name:      "openbsd-arm64",
			persona:   must(openbsdarm64.New(nil, openbsdarm64.Config{})),
			runUser:   "root",
			runGroup:  "wheel",
			addCmds:   []string{"user add -m -G wheel alice"},
			verifyCmd: "id alice && groups alice",
			wants:     []string{"(alice)", "(wheel)"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/master.passwd",
		},
		{
			name:      "freebsd-amd64",
			persona:   must(freebsdamd64.New(nil, freebsdamd64.Config{})),
			runUser:   "root",
			runGroup:  "wheel",
			addCmds:   []string{"pw useradd -n alice -m -G wheel -s /bin/sh"},
			verifyCmd: "pw usershow alice && id alice && getent passwd alice",
			wants:     []string{"alice:", "(wheel)", "/home/alice"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/master.passwd",
		},
		{
			name:      "netbsd-vax",
			persona:   must(netbsdvax.New(nil, netbsdvax.Config{})),
			runUser:   "root",
			runGroup:  "wheel",
			addCmds:   []string{"useradd -m -G wheel alice"},
			verifyCmd: "id alice && groups alice",
			wants:     []string{"(alice)", "(wheel)", "(users)"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/master.passwd",
		},
		{
			name:      "aix",
			persona:   must(aix73.New(nil, aix73.Config{})),
			runUser:   "root",
			runGroup:  "system",
			addCmds:   []string{"mkuser pgrp=staff groups=system,staff alice"},
			verifyCmd: "lsuser alice && id alice && groups alice",
			wants:     []string{"alice id=", "pgrp=staff", "system"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/security/passwd",
		},
		{
			name:      "openwrt",
			persona:   must(openwrt.New(nil, openwrt.Config{})),
			runUser:   "root",
			runGroup:  "root",
			addCmds:   []string{"adduser -D alice"},
			verifyCmd: "id alice && groups alice",
			wants:     []string{"(alice)", "alice"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/shadow",
		},
		{
			name:      "ultrix",
			persona:   must(ultrix.New(nil, ultrix.Config{})),
			runUser:   "root",
			runGroup:  "system",
			addCmds:   []string{"adduser -p secret alice"},
			verifyCmd: "id alice && groups alice",
			wants:     []string{"(alice)", "users"},
			wantHome:  "/usr/users/alice",
			wantAuth:  "/etc/passwd",
		},
		{
			name:      "haiku",
			persona:   must(haiku.New(nil, haiku.Config{})),
			runUser:   "user",
			runGroup:  "root",
			addCmds:   []string{"useradd alice"},
			verifyCmd: "id alice && groups alice",
			wants:     []string{"(alice)", "users"},
			wantAuth:  "/etc/passwd",
		},
	}
}

func extraPOSIXUseraddCases(t *testing.T) []posixUseraddCase {
	t.Helper()
	must := func(p env.Persona, err error) env.Persona {
		t.Helper()
		if err != nil {
			t.Fatalf("new persona: %v", err)
		}
		return p
	}
	return []posixUseraddCase{
		{
			name:      "unixware",
			persona:   must(unixware.New(nil, unixware.Config{})),
			runUser:   "root",
			runGroup:  "sys",
			addCmds:   []string{"useradd -m alice"},
			verifyCmd: "id alice && groups alice",
			wants:     []string{"(alice)", "other"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/shadow",
		},
		{
			name:      "raspios",
			persona:   must(raspios.New(nil, raspios.Config{})),
			runUser:   "root",
			runGroup:  "root",
			addCmds:   []string{"useradd -m -G sudo,gpio alice"},
			verifyCmd: "id alice && groups alice && getent passwd alice",
			wants:     []string{"(alice)", "(sudo)", "(gpio)", "/home/alice:/bin/bash"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/shadow",
		},
		{
			name:      "dragonflybsd",
			persona:   must(dragonflybsd.New(nil, dragonflybsd.Config{})),
			runUser:   "root",
			runGroup:  "wheel",
			addCmds:   []string{"pw useradd alice -m -G wheel"},
			verifyCmd: "id alice && groups alice",
			wants:     []string{"(alice)", "(wheel)"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/master.passwd",
		},
		{
			name:      "hurd",
			persona:   must(hurd.New(nil, hurd.Config{})),
			runUser:   "root",
			runGroup:  "root",
			addCmds:   []string{"useradd -m -G sudo alice"},
			verifyCmd: "id alice && groups alice && getent passwd alice",
			wants:     []string{"(alice)", "(sudo)", "/home/alice:/bin/bash"},
			wantHome:  "/home/alice",
			wantAuth:  "/etc/shadow",
		},
	}
}

func TestAddUserReflectedAcrossAllPOSIXPersonas(t *testing.T) {
	cases := append(posixUseraddCases(t), extraPOSIXUseraddCases(t)...)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			allCmds := append(append([]string{}, tc.addCmds...), tc.verifyCmd)
			fsys, out, errOut, rc := runPOSIXSession(t, tc.persona, tc.runUser, tc.runGroup, allCmds...)
			if rc != 0 {
				t.Fatalf("commands failed rc=%d stdout=%q stderr=%q", rc, out, errOut)
			}
			for _, w := range tc.wants {
				if !strings.Contains(out, w) {
					t.Errorf("verify output = %q, want substring %q", out, w)
				}
			}
			if tc.wantHome != "" {
				st, err := fsys.Stat(tc.wantHome)
				if err != nil || !st.Mode.IsDir() {
					t.Errorf("expected home dir %s to exist (err=%v)", tc.wantHome, err)
				}
			}
			if tc.wantAuth != "" {
				raw, err := fsys.ReadFile(tc.wantAuth)
				if err != nil || !strings.Contains(string(raw), "alice:") {
					t.Errorf("%s missing alice entry (err=%v)", tc.wantAuth, err)
				}
			}
		})
	}
}

func TestUseraddNonRootRejectedAndOverlayIsolated(t *testing.T) {
	uEnv, err := ubuntuamd64.New(nil, ubuntuamd64.Config{})
	if err != nil {
		t.Fatalf("ubuntuamd64.New: %v", err)
	}
	_, _, errOut, rc := runPOSIXSession(t, uEnv, "ubuntu", "ubuntu", "/usr/sbin/useradd -m hacker")
	if rc == 0 || !strings.Contains(errOut, "Permission denied") {
		t.Fatalf("non-root useradd rc=%d stderr=%q, want permission denied", rc, errOut)
	}

	// Root creates UID 0 backdoor in overlay 1; overlay 2 must NOT see it.
	_, out1, err1, rc1 := runPOSIXSession(t, uEnv, "root", "root",
		"useradd -o -u 0 -g 0 backdoor", "id backdoor")
	if rc1 != 0 || !strings.Contains(out1, "uid=0(backdoor)") {
		t.Fatalf("UID 0 useradd failed rc=%d out=%q err=%q", rc1, out1, err1)
	}
	_, out2, _, rc2 := runPOSIXSession(t, uEnv, "root", "root", "getent passwd backdoor")
	if rc2 == 0 || strings.Contains(out2, "backdoor") {
		t.Errorf("overlay leaked backdoor account to fresh session: rc=%d out=%q", rc2, out2)
	}
}

func TestAddUserNonPOSIXPersonas(t *testing.T) {
	// Windows 11: net user /add, net localgroup /add, PowerShell LocalUser cmdlets, overlay isolation.
	t.Run("windows11", func(t *testing.T) {
		wEnv, err := windows11.New(nil, windows11.Config{})
		if err != nil {
			t.Fatalf("windows11.New: %v", err)
		}
		fsys1 := &vfs.FS{Base: wEnv.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
		runWin := func(fsys *vfs.FS, cmd string) (string, int) {
			var out, errBuf bytes.Buffer
			rc := wEnv.RunExec(context.Background(), env.ExecRequest{
				FS: fsys, Stdout: &out, Stderr: &errBuf, Home: "/C/Users/Administrator", Cmd: cmd,
			})
			return out.String() + errBuf.String(), rc
		}

		if out, rc := runWin(fsys1, "net user svc_backdoor P@ss123 /add"); rc != 0 {
			t.Fatalf("net user /add failed rc=%d out=%q", rc, out)
		}
		if out, rc := runWin(fsys1, "net localgroup Administrators svc_backdoor /add"); rc != 0 {
			t.Fatalf("net localgroup /add failed rc=%d out=%q", rc, out)
		}
		out, rc := runWin(fsys1, "net user")
		if rc != 0 || !strings.Contains(out, "svc_backdoor") {
			t.Errorf("net user = %q (rc=%d), want svc_backdoor", out, rc)
		}
		out, rc = runWin(fsys1, "net localgroup Administrators")
		if rc != 0 || !strings.Contains(out, "svc_backdoor") {
			t.Errorf("net localgroup Administrators = %q (rc=%d), want svc_backdoor", out, rc)
		}
		out, rc = runWin(fsys1, `powershell -Command "New-LocalUser -Name psuser -Description 'PS Added'; Get-LocalUser"`)
		if rc != 0 || !strings.Contains(out, "psuser") || !strings.Contains(out, "svc_backdoor") {
			t.Errorf("powershell LocalUser = %q (rc=%d)", out, rc)
		}
		if st, err := fsys1.Stat("/C/Users/svc_backdoor"); err != nil || !st.Mode.IsDir() {
			t.Errorf("expected /C/Users/svc_backdoor dir, err=%v", err)
		}
		// Fresh overlay must not see svc_backdoor.
		fsys2 := &vfs.FS{Base: wEnv.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
		if out2, _ := runWin(fsys2, "net user"); strings.Contains(out2, "svc_backdoor") {
			t.Errorf("windows overlay leaked svc_backdoor to fresh overlay: %q", out2)
		}
	})

	// Plan 9: newuser updates /adm/users and creates /usr/<name>.
	t.Run("plan9", func(t *testing.T) {
		pEnv, err := plan9.New(nil, plan9.Config{})
		if err != nil {
			t.Fatalf("plan9.New: %v", err)
		}
		info := pEnv.Info()
		base := SeedBaseAt(info, time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC))
		fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "glenda", Group: "sys"}
		var out, errBuf bytes.Buffer
		rc := pEnv.RunExec(context.Background(), env.ExecRequest{
			FS: fsys, Stdout: &out, Stderr: &errBuf, Home: "/usr/glenda", Cmd: "newuser alice; cat /adm/users",
		})
		if rc != 0 || !strings.Contains(out.String(), ":alice:alice:") {
			t.Fatalf("plan9 newuser failed rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
		}
		if st, err := fsys.Stat("/usr/alice"); err != nil || !st.Mode.IsDir() {
			t.Errorf("plan9 expected /usr/alice dir, err=%v", err)
		}
	})

	// OpenVMS: MCR AUTHORIZE ADD updates SYSUAF.DAT and AUTHORIZE SHOW reflects it.
	t.Run("openvms", func(t *testing.T) {
		vEnv, err := openvms.New(nil, openvms.Config{})
		if err != nil {
			t.Fatalf("openvms.New: %v", err)
		}
		fsys := &vfs.FS{Base: vEnv.Base, Over: vfs.NewOverlay(nil), User: "SYSTEM", Group: "SYSTEM"}
		runVMS := func(cmd string) (string, int) {
			var out, errBuf bytes.Buffer
			rc := vEnv.RunExec(context.Background(), env.ExecRequest{
				FS: fsys, Stdout: &out, Stderr: &errBuf, Home: "/SYS$SYSROOT/SYSMGR", Cmd: cmd,
			})
			return out.String() + errBuf.String(), rc
		}
		if out, rc := runVMS("MCR AUTHORIZE ADD ALICE"); rc != 0 || !strings.Contains(out, "ADDMSG") {
			t.Fatalf("openvms AUTHORIZE ADD failed rc=%d out=%q", rc, out)
		}
		if out, rc := runVMS("AUTHORIZE SHOW ALICE"); rc != 0 || !strings.Contains(out, "Username: ALICE") {
			t.Errorf("openvms AUTHORIZE SHOW ALICE = %q (rc=%d)", out, rc)
		}
		if st, err := fsys.Stat("/DSA0/USERS/ALICE/LOGIN.COM"); err != nil || st.Size == 0 {
			t.Errorf("openvms expected /DSA0/USERS/ALICE/LOGIN.COM, err=%v", err)
		}
	})
}
