package main

import (
	"bytes"
	"context"
	"io/fs"
	"strconv"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const stagingProbeInitCmd = `id -u; echo "@"; cd && pwd; command -v base64 >/dev/null && echo B64; command -v gzip >/dev/null && echo GZ; S=""; [ "$(id -u)" = 0 ] || { sudo -n true 2>/dev/null && S="sudo -n"; } || { sudo true </dev/null 2>/dev/null && S="sudo"; }; echo "S=$S"`

// stagingProbeErrors are the complaints of the Bourne shells, which know no
// command builtin.
var stagingProbeErrors = map[string]string{
	"ultrix":   strings.Repeat("sh: command: not found\n", 2),
	"nextstep": strings.Repeat("sh: command: not found\n", 2),
	"unixware": strings.Repeat("UX:sh (sh): ERROR: command: Not found\n", 2),
}

var stagingCandidateDirs = []string{
	"/jffs/.x",
	"/usr/lib/.cache/.sd",
	"/var/.cache/.sd",
	"/tmp/.x",
}

// nonPOSIXDfPersonas are Unix personas whose authentic df(1) predates or does
// not implement POSIX `df -Pk` tabular output.
var nonPOSIXDfPersonas = map[string]bool{
	"ultrix": true, // ULTRIX 4.5 (1995) df predates POSIX -P/-k
	"haiku":  true, // Haiku's native df prints its own volume table, not POSIX -Pk
	"unicos": true, // Cray UNICOS df prints NC1FS "dir (dev): N 1K blocks ..." format
}

func newSolaris11ForStagingProbe(t *testing.T) env.Persona {
	t.Helper()
	solNodes := map[string]*vfs.Node{
		"/":            {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/bin":         {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "usr/bin"},
		"/tmp":         {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Owner: "root", Group: "sys", Size: 512},
		"/var":         {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/usr":         {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/usr/bin":     {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/sbin":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/gnu":     {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/gnu/bin": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/bin/sh":  {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "ksh93"},
	}
	for _, bin := range []string{
		"/usr/bin/id", "/usr/bin/base64", "/usr/bin/gzip", "/usr/bin/mkdir",
		"/usr/bin/sudo", "/usr/bin/bash", "/usr/bin/ksh93", "/usr/sbin/df",
	} {
		solNodes[bin] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "bin", Size: 64, Source: bytes.NewReader(make([]byte, 64))}
	}
	sol, err := solaris11.New(solNodes, solaris11.Config{Hostname: "sparky-t4"})
	if err != nil {
		t.Fatalf("solaris11.New: %v", err)
	}
	return sol
}

func stagingProbeSuperuser(persona env.Persona) (env.User, bool) {
	if usr, ok := persona.LookupPersonaUser("root"); ok && usr.UID == 0 {
		if !strings.HasSuffix(persona.InitialEnv(usr.Name)["SHELL"], "csh") {
			return usr, true
		}
	}
	// DragonFly BSD ships "toor" (UID 0, /bin/sh) alongside root (/bin/csh).
	if usr, ok := persona.LookupPersonaUser("toor"); ok && usr.UID == 0 {
		if !strings.HasSuffix(persona.InitialEnv(usr.Name)["SHELL"], "csh") {
			return usr, true
		}
	}
	// z/OS (OMVSKERN/IBMUSER) and IBM i PASE (QSECOFR) name UID 0 differently.
	if usr, ok := persona.LookupPersonaUID(0); ok {
		if !strings.HasSuffix(persona.InitialEnv(usr.Name)["SHELL"], "csh") {
			return usr, true
		}
	}
	return env.User{}, false
}

// TestStagingProbeSessionB22B8316 replays the multi-exec SSH staging-directory
// probe from session b22b8316e225-6a1e across every POSIX-shell persona.
func TestStagingProbeSessionB22B8316(t *testing.T) {
	solaris := newSolaris11ForStagingProbe(t)
	for _, dist := range allPersonas {
		t.Run(dist, func(t *testing.T) {
			var persona env.Persona
			var err error
			if dist == "solaris11" {
				persona = solaris
			} else {
				persona, err = loadSyntheticPersona(dist, nil)
				if err != nil {
					t.Fatalf("loadSyntheticPersona(%q): %v", dist, err)
				}
				if persona == nil {
					persona, err = buildTreePersona(dist, nil, nil)
					if err != nil {
						t.Fatalf("buildTreePersona(%q): %v", dist, err)
					}
				}
			}
			// Skip non-POSIX ShellRunner personas (Windows, OpenVMS, Plan 9, Inferno, ArcaOS, Multics).
			if _, ok := persona.(env.ShellRunner); ok {
				t.Skip("non-POSIX ShellRunner persona")
			}
			usr, ok := stagingProbeSuperuser(persona)
			if !ok {
				t.Skip("no POSIX-shell UID 0 account")
			}

			over := vfs.NewOverlay(nil)
			over.SetSuperuser(func(name string) bool {
				u, known := persona.LookupPersonaUser(name)
				return known && u.UID == 0
			})
			runExec := func(cmd string) (string, string, int) {
				fsys := &vfs.FS{
					Base:  persona.Info().Base,
					Over:  over,
					User:  usr.Name,
					Group: usr.Group,
				}
				var outBuf, errBuf bytes.Buffer
				sh := shell.New(fsys, 1200, usr.Home, persona.InitialEnv(usr.Name))
				sh.Cmds = persona.Commands()
				sh.Stdout = &outBuf
				sh.Stderr = &errBuf
				sh.Unknown = func(_ context.Context, proc *shell.Proc) int {
					t.Errorf("[%s] unexpected LLM fallback for cmd=%q path=%q args=%q", dist, cmd, proc.Path, proc.Args)
					return 99
				}
				rc := sh.RunCommand(t.Context(), cmd)
				return outBuf.String(), errBuf.String(), rc
			}

			// Step 1: initial recon probe.
			out, errOut, rc := runExec(stagingProbeInitCmd)
			if rc != 0 || errOut != stagingProbeErrors[dist] {
				t.Errorf("init probe: rc=%d stderr=%q stdout=%q", rc, errOut, out)
			}
			lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
			if len(lines) < 4 || lines[0] != "0" || lines[1] != "@" || !strings.HasPrefix(lines[2], "/") || lines[len(lines)-1] != "S=" {
				t.Errorf("init probe unexpected output: %q", out)
			}
			if dist == "hurd" && out != "0\n@\n/root\nB64\nGZ\nS=\n" {
				t.Errorf("hurd init probe = %q, want exact b22b8316e225 output", out)
			}

			// Step 2: probe each candidate staging directory across separate SSH execs.
			usable := 0
			for _, dir := range stagingCandidateDirs {
				_, _, _ = runExec(" mkdir -p " + dir + " 2>/dev/null")
				_, _, wRC := runExec("test -w " + dir)
				if wRC != 0 {
					continue
				}
				dfOut, dfErr, dfRC := runExec(" df -Pk " + dir + " 2>/dev/null")
				if nonPOSIXDfPersonas[dist] {
					usable++
					continue
				}
				if dfRC != 0 || dfErr != "" {
					t.Errorf("df -Pk %s: rc=%d stderr=%q stdout=%q", dir, dfRC, dfErr, dfOut)
					continue
				}
				dfLines := strings.Split(strings.TrimSpace(dfOut), "\n")
				if len(dfLines) != 2 {
					t.Errorf("df -Pk %s: got %d lines, want 2 (header + single mount):\n%s", dir, len(dfLines), dfOut)
					continue
				}
				hdr := dfLines[0]
				if !strings.Contains(hdr, "Filesystem") ||
					!strings.Contains(hdr, "1024-blocks") ||
					!strings.Contains(hdr, "Capacity") ||
					!strings.Contains(hdr, "Mounted on") {
					t.Errorf("df -Pk %s: non-POSIX header %q", dir, hdr)
				}
				fields := strings.Fields(dfLines[1])
				if len(fields) != 6 {
					t.Errorf("df -Pk %s: expected 6 fields in %q, got %d", dir, dfLines[1], len(fields))
					continue
				}
				totalKB, err1 := strconv.ParseInt(fields[1], 10, 64)
				usedKB, err2 := strconv.ParseInt(fields[2], 10, 64)
				availKB, err3 := strconv.ParseInt(fields[3], 10, 64)
				if err1 != nil || err2 != nil || err3 != nil || totalKB <= 0 || usedKB < 0 || availKB < 0 {
					t.Errorf("df -Pk %s: invalid KB columns in %q", dir, dfLines[1])
					continue
				}
				if !strings.HasSuffix(fields[4], "%") {
					t.Errorf("df -Pk %s: expected percentage in col 5 of %q", dir, dfLines[1])
				}
				mnt := fields[5]
				if mnt != "/" && dir != mnt && !strings.HasPrefix(dir, mnt+"/") {
					t.Errorf("df -Pk %s: mountpoint %q does not contain %q", dir, mnt, dir)
					continue
				}
				if dist == "hurd" {
					wantFS, wantMnt := "/dev/wd0s1", "/"
					if dir == "/tmp/.x" {
						wantFS, wantMnt = "none", "/tmp"
					}
					if fields[0] != wantFS || mnt != wantMnt {
						t.Errorf("hurd df -Pk %s: got fs=%q mnt=%q, want fs=%q mnt=%q", dir, fields[0], mnt, wantFS, wantMnt)
					}
				}
				if availKB > 0 {
					usable++
				}
			}
			if usable == 0 {
				t.Errorf("no usable writable staging directory with free space found among %v", stagingCandidateDirs)
			}

			// Step 3: nonexistent path must fail with non-zero exit code on POSIX df.
			if !nonPOSIXDfPersonas[dist] {
				_, _, badRC := runExec("df -Pk /nonexistent-staging-probe-path")
				if badRC == 0 {
					t.Errorf("df -Pk /nonexistent-staging-probe-path: rc=0, want non-zero")
				}
			}
		})
	}
}

// TestStagingProbeSessionB22B8316NonRoot verifies the non-root sudo-detection
// branch and /tmp/.x staging fallback of session b22b8316e225-6a1e.
func TestStagingProbeSessionB22B8316NonRoot(t *testing.T) {
	cases := []struct {
		dist string
		user string
	}{
		{"hurd", "gnu"},
		{"debian-amd64", "ops"},
		{"debian-riscv", "ops"},
		{"ubuntu-amd64", "mlops"},
		{"endeavouros", "alex"},
		{"raspios", "pi"},
		{"freebsd-amd64", "ops"},
		{"dragonflybsd", "ops"},
		{"macos", "mara"},
		{"aix", "ops"},
	}
	for _, tc := range cases {
		t.Run(tc.dist+"/"+tc.user, func(t *testing.T) {
			persona, err := loadSyntheticPersona(tc.dist, nil)
			if err != nil {
				t.Fatalf("loadSyntheticPersona(%q): %v", tc.dist, err)
			}
			if persona == nil {
				persona, err = buildTreePersona(tc.dist, nil, nil)
				if err != nil {
					t.Fatalf("buildTreePersona(%q): %v", tc.dist, err)
				}
			}
			usr, ok := persona.LookupPersonaUser(tc.user)
			if !ok || usr.UID == 0 {
				t.Fatalf("expected non-root user %q on %s, got %+v (ok=%v)", tc.user, tc.dist, usr, ok)
			}
			over := vfs.NewOverlay(nil)
			runExec := func(cmd string) (string, string, int) {
				fsys := &vfs.FS{Base: persona.Info().Base, Over: over, User: usr.Name, Group: usr.Group}
				var outBuf, errBuf bytes.Buffer
				sh := shell.New(fsys, 1200, usr.Home, persona.InitialEnv(usr.Name))
				sh.Cmds = persona.Commands()
				sh.Stdout = &outBuf
				sh.Stderr = &errBuf
				sh.Unknown = func(_ context.Context, proc *shell.Proc) int {
					t.Errorf("[%s/%s] unexpected LLM fallback for cmd=%q path=%q args=%q", tc.dist, tc.user, cmd, proc.Path, proc.Args)
					return 99
				}
				rc := sh.RunCommand(t.Context(), cmd)
				return outBuf.String(), errBuf.String(), rc
			}

			out, errOut, rc := runExec(stagingProbeInitCmd)
			if rc != 0 || errOut != "" {
				t.Fatalf("init probe: rc=%d stderr=%q stdout=%q", rc, errOut, out)
			}
			lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
			if len(lines) < 4 || lines[0] != strconv.Itoa(usr.UID) || lines[1] != "@" || lines[len(lines)-1] != "S=" {
				t.Errorf("init probe unexpected output: %q", out)
			}

			// Non-root cannot create /jffs/.x, but /tmp/.x must succeed cleanly.
			_, _, _ = runExec(" mkdir -p /jffs/.x 2>/dev/null")
			if _, _, wRC := runExec("test -w /jffs/.x"); wRC == 0 {
				t.Errorf("non-root unexpectedly had write access to /jffs/.x")
			}
			if _, _, mkRC := runExec(" mkdir -p /tmp/.x 2>/dev/null"); mkRC != 0 {
				t.Fatalf("mkdir -p /tmp/.x rc=%d", mkRC)
			}
			if _, _, wRC := runExec("test -w /tmp/.x"); wRC != 0 {
				t.Fatalf("test -w /tmp/.x rc=%d", wRC)
			}
			dfOut, dfErr, dfRC := runExec(" df -Pk /tmp/.x 2>/dev/null")
			if dfRC != 0 || dfErr != "" {
				t.Fatalf("df -Pk /tmp/.x: rc=%d stderr=%q stdout=%q", dfRC, dfErr, dfOut)
			}
			dfLines := strings.Split(strings.TrimSpace(dfOut), "\n")
			if len(dfLines) != 2 || !strings.Contains(dfLines[0], "1024-blocks") || !strings.Contains(dfLines[0], "Capacity") {
				t.Errorf("df -Pk /tmp/.x unexpected output:\n%s", dfOut)
			}
		})
	}
}
