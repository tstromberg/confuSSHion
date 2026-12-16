package workstation_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env/irix"
	"github.com/tstromberg/confuSSHion/pkg/env/macos"
	"github.com/tstromberg/confuSSHion/pkg/env/nextstep"
	"github.com/tstromberg/confuSSHion/pkg/env/rhapsody"
	"github.com/tstromberg/confuSSHion/pkg/env/workstation"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func profiles(t *testing.T) []*workstation.Env {
	t.Helper()
	m, err := macos.New(nil, macos.Config{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := rhapsody.New(nil, rhapsody.Config{})
	if err != nil {
		t.Fatal(err)
	}
	n, err := nextstep.New(nil, nextstep.Config{})
	if err != nil {
		t.Fatal(err)
	}
	i, err := irix.New(nil, irix.Config{})
	if err != nil {
		t.Fatal(err)
	}
	return []*workstation.Env{m.Env, r.Env, n.Env, i.Env}
}

func run(t *testing.T, e *workstation.Env, user, cmd string) (output string, code int) {
	t.Helper()
	u, _ := e.LookupPersonaUser(user)
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: user, Group: u.Group}
	initEnv := e.InitialEnv(user)
	sh := shell.New(fsys, 1200, u.Home, initEnv)
	sh.Cmds = e.Commands()
	sh.SetBash(e.Bash(), initEnv["SHELL"])
	var out bytes.Buffer
	sh.Stdin = strings.NewReader("")
	sh.Stdout, sh.Stderr = &out, &out
	sh.Unknown = func(_ctx context.Context, p *shell.Proc) int {
		t.Errorf("unexpected fallback for %s in %s", p.Path, cmd)
		return 127
	}
	returnCode := sh.RunCommand(t.Context(), cmd)
	return out.String(), returnCode
}

func TestReleaseAndLivedInConsistency(t *testing.T) {
	for _, e := range profiles(t) {
		t.Run(e.Info().Name, func(t *testing.T) {
			for _, tt := range []struct{ cmd, want string }{
				{"uname -s", e.Profile.Sysname},
				{"uname -r", e.Profile.Release},
				{"hostname", e.Config.Hostname},
				{"id -u", "0\n"},
				{"file /bin/sh", map[bool]string{true: "ELF", false: "Mach-O"}[e.Profile.Name == "irix"]},
				{"cat /etc/passwd", e.Profile.UserHome},
				{"cat /etc/hosts", e.Config.IPv4},
				{"ifconfig -a", e.Profile.Interface},
				{"netstat -an", "22"},
				{"ps -ef", e.Profile.Processes[0].Command},
				{"df", strings.Split(e.Profile.DF, "\n")[1]},
				{"ls -l /bin/sh", "root"},
			} {
				out, code := run(t, e, "root", tt.cmd)
				if code != 0 || !strings.Contains(out, tt.want) {
					t.Errorf("%s exit=%d output=%q want=%q", tt.cmd, code, out, tt.want)
				}
			}
			fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: "wheel"}
			if _, err := fsys.Stat("/proc"); err == nil {
				t.Error("Linux procfs leaked into workstation")
			}
			for _, f := range e.Profile.Files {
				f.Path = strings.ReplaceAll(f.Path, "@HOST@", e.Config.Hostname)
				n, err := fsys.Stat(f.Path)
				if err != nil {
					t.Errorf("missing lived-in file %s: %v", f.Path, err)
					continue
				}
				if n.MTime.After(time.Now()) {
					t.Errorf("future mtime %s", f.Path)
				}
				data, err := fsys.ReadFile(f.Path)
				if err != nil || strings.Contains(string(data), "@HOST@") {
					t.Errorf("bad seeded file %s", f.Path)
				}
			}
			if e.Profile.Name != "irix" {
				out, code := run(t, e, "root", "ls -ld /etc")
				if code != 0 || !strings.Contains(out, "/etc -> private/etc") {
					t.Errorf("symlink listing: %d %q", code, out)
				}
			}
			out, code := run(t, e, e.Profile.User, "id -un")
			if code != 0 || out != e.Profile.User+"\n" {
				t.Errorf("ordinary account identity: %d %q", code, out)
			}
			if !e.Info().SupportsTelnet() {
				t.Error("expected Telnet enabled on all workstation personas")
			}
			if e.LoginBanner(time.Now()) != e.LoginBanner(time.Now().Add(time.Hour)) {
				t.Error("moving last-login timestamp")
			}
		})
	}
}

func TestNativeReleaseCommands(t *testing.T) {
	cases := map[string][]struct{ cmd, want string }{
		"macos": {
			{
				"sw_vers",
				"21H1320",
			},
			{
				"sw_vers -productVersion",
				"12.7.6",
			},
			{
				"sysctl -n hw.memsize",
				"8589934592",
			},
			{
				"system_profiler SPHardwareDataType",
				"Macmini6,2",
			},
			{
				"diskutil list",
				"Apple_APFS",
			},
			{
				"launchctl print system/local.studio.scanarchive",
				"pid = 411",
			},
			{
				"dscl . -read /Users/mara",
				"UserShell: /bin/bash",
			},
			{
				"plutil -lint /Library/LaunchDaemons/local.studio.scanarchive.plist",
				"OK",
			},
		},

		"rhapsody": {{"hostinfo", "kernel-105.6"}, {"niutil -read . /users/mara", "uid: 100"}, {"nidump passwd .", "/Users/mara"}},
		"nextstep": {{"hostinfo", "33 MHz"}, {"arch", "m68k"}, {"which uname", "/usr/local/bin/uname"}, {"niutil -list . /users", "mara"}},
		"irix": {
			{
				"hinv -c processor",
				"R5000",
			},
			{
				"hinv -c memory",
				"256 Mbytes",
			},
			{
				"uname -R",
				"6.5.30f",
			},
			{
				"versions -b eoe.sw.base",
				"IRIX Base Execution Environment",
			},
			{
				"/usr/gfx/gfxinfo",
				"CRM",
			},
			{
				"nvram netaddr",
				"10.65.30.32",
			},
			{
				"chkconfig",
				"network",
			},
		},
	}
	for _, e := range profiles(t) {
		for _, tc := range cases[e.Profile.Name] {
			t.Run(e.Profile.Name+"/"+tc.cmd, func(t *testing.T) {
				out, code := run(t, e, "root", tc.cmd)
				if code != 0 || !strings.Contains(out, tc.want) {
					t.Fatalf("exit %d output %q want %q", code, out, tc.want)
				}
			})
		}
	}
}

func TestBinaryArchitectureValidation(t *testing.T) {
	for _, e := range profiles(t) {
		if msg := e.CheckELF(e.Profile.Header, "./native"); msg != "" {
			t.Errorf("%s rejects native: %s", e.Profile.Name, msg)
		}
		linux := make([]byte, 64)
		copy(linux, "\x7fELF\x02\x01\x01")
		binary.LittleEndian.PutUint16(linux[18:], 62)
		if e.CheckELF(linux, "./linux") == "" {
			t.Errorf("%s accepted Linux x86-64 ELF", e.Profile.Name)
		}
		if e.CheckELF([]byte("#!/bin/sh\necho test\n"), "./script") != "" {
			t.Errorf("%s rejected shell script", e.Profile.Name)
		}
	}
}

func TestSessionMutationsAndPrivateAliases(t *testing.T) {
	for _, e := range profiles(t) {
		t.Run(e.Info().Name, func(t *testing.T) {
			user, _ := e.LookupPersonaUser(e.Profile.User)
			fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: user.Name, Group: user.Group}
			sh := shell.New(fsys, 1200, user.Home, e.InitialEnv(user.Name))
			sh.Cmds = e.Commands()
			var out bytes.Buffer
			sh.Stdin = strings.NewReader("")
			sh.Stdout, sh.Stderr = &out, &out
			if code := sh.RunCommand(t.Context(), "printf session-marker > /tmp/stage; chmod 700 /tmp/stage; cat /tmp/stage"); code != 0 || out.String() != "session-marker" {
				t.Fatalf("session write: exit %d %q", code, out.String())
			}
			if e.Profile.Name != "irix" {
				data, err := fsys.ReadFile("/private/tmp/stage")
				if err != nil || string(data) != "session-marker" {
					t.Fatalf("private alias: %q %v", data, err)
				}
			}
			if e.Profile.Name == "irix" {
				out.Reset()
				fsys.User, fsys.Group = "root", "sys"
				code := sh.RunCommand(t.Context(), "chkconfig nfs off; cat /etc/config/nfs; chkconfig nfs")
				if code != 1 || out.String() != "off\n" {
					t.Fatalf("chkconfig did not persist state: %d %q", code, out.String())
				}
			}
		})
	}
}

func TestHostOverridesAndInputIsolation(t *testing.T) {
	nodes := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel"}, "/Users": {Mode: fs.ModeDir | 0o755}, "/Users/Shared": {Mode: fs.ModeDir | 0o755}}
	e, err := macos.New(nodes, macos.Config{Hostname: "archive-mac", Domain: "example.test", IPv4: "192.0.2.34", Gateway: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 3 || nodes["/Users/Shared"].Mode.Perm() != 0o755 {
		t.Fatal("constructor mutated caller's nodes")
	}
	for _, tc := range []struct{ cmd, want string }{{"hostname", "archive-mac"}, {"cat /etc/hosts", "192.0.2.34 archive-mac.example.test"}, {"ifconfig en0", "192.0.2.34"}, {"/bin/bash --version", "3.2.57"}} {
		out, code := run(t, e.Env, "root", tc.cmd)
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%s: %d %q", tc.cmd, code, out)
		}
	}
}

func TestWorkstationSu(t *testing.T) {
	for _, e := range profiles(t) {
		t.Run(e.Info().Name, func(t *testing.T) {
			want := "su: Sorry"
			if e.Profile.Name == "macos" {
				want = "su: Authentication failed"
			}
			if out, code := run(t, e, e.Profile.User, "su"); code != 1 || !strings.Contains(out, want) {
				t.Errorf("su: code=%d out=%q, want code=1 and %q", code, out, want)
			}
		})
	}
}

// TestWorkstationPasswd checks each historical release's passwd(1) over a
// session with no terminal, as bots run it; TestMacOSPasswd covers macOS.
func TestWorkstationPasswd(t *testing.T) {
	type check struct {
		user, cmd, want string
		code            int
		changed         string // password the overlay should receive
	}
	cases := map[string][]check{
		// Rhapsody's NetInfo getpasswd(): 4.4BSD getpass(3) reads stdin without a
		// tty and writes a trailing newline to stderr after each prompt.
		"rhapsody": {
			{"root", "passwd", "Changing password for root.\nNew password:\nPassword unchanged.\n", 0, ""},
			{"root", "passwd admin", "passwd: Unknown user name 'admin'.\n", 1, ""},
			{"mara", "passwd root", "passwd: you may only change your own password\n", 1, ""},
			{"root", `printf 'NewPass99\nNewPass99\n' | passwd`, "Changing password for root.\nNew password:\nRetype new password:\n", 0, "NewPass99"},
			{"root", `printf 'abc\n' | passwd`, "Changing password for root.\nNew password:\nPassword must be at least 5 characters long.\nNew password:\nPassword unchanged.\n", 0, ""},
		},
		// NeXTSTEP's 4.3BSD passwd.
		"nextstep": {
			{"root", "passwd", "Changing password for root.\nNew password:Password unchanged.\n", 1, ""},
			{"root", "passwd admin", "passwd: admin: unknown user.\n", 1, ""},
			{"mara", "passwd root", "Permission denied.\n", 1, ""},
			{"root", `printf 'NewPass99\nNewPass99\n' | passwd mara`, "Changing password for mara.\nNew password:Retype new password:", 0, "NewPass99"},
			{"root", `printf 'abc\nabc\nabc\nabcX\n' | passwd`, "Changing password for root.\nNew password:Please use a longer password.\nNew password:Please use a longer password.\nNew password:Retype new password:Mismatch - password unchanged.\n", 1, ""},
		},
		// IRIX's System V getpass(3) reads only /dev/tty.
		"irix": {
			{"root", `printf 'NewPass99\nNewPass99\n' | passwd`, "passwd: Permission denied\n", 1, ""},
			{"root", "passwd admin", "passwd: User admin does not exist.\n", 1, ""},
			{"mara", "passwd root", "passwd: Permission denied\n", 1, ""},
		},
	}
	for _, e := range profiles(t) {
		checks, ok := cases[e.Profile.Name]
		if !ok {
			continue
		}
		t.Run(e.Info().Name, func(t *testing.T) {
			wantPath := "/usr/bin/passwd\n"
			if e.Profile.Name == "nextstep" {
				wantPath = "/bin/passwd\n"
			}
			if out, code := run(t, e, "root", "which passwd"); code != 0 || out != wantPath {
				t.Errorf("which passwd: code=%d out=%q, want code=0 %q", code, out, wantPath)
			}
			for _, c := range checks {
				u, _ := e.LookupPersonaUser(c.user)
				var changed string
				over := vfs.NewOverlay(nil)
				over.SetOnPasswordChange(func(_, p string) { changed = p })
				fsys := &vfs.FS{Base: e.Base, Over: over, User: c.user, Group: u.Group}
				initEnv := e.InitialEnv(c.user)
				sh := shell.New(fsys, 1200, u.Home, initEnv)
				sh.Cmds = e.Commands()
				sh.SetBash(e.Bash(), initEnv["SHELL"])
				var out bytes.Buffer
				sh.Stdin = strings.NewReader("")
				sh.Stdout, sh.Stderr = &out, &out
				if code := sh.RunCommand(t.Context(), c.cmd); code != c.code || out.String() != c.want {
					t.Errorf("%s as %s: code=%d out=%q, want code=%d %q", c.cmd, c.user, code, out.String(), c.code, c.want)
				}
				if changed != c.changed {
					t.Errorf("%s as %s: password changed to %q, want %q", c.cmd, c.user, changed, c.changed)
				}
			}
		})
	}
}

// TestUtmpSessions checks that w(1) and who(1) list only a pty session, as
// utmp does, and that each release prints its own w.c uptime line.
func TestUtmpSessions(t *testing.T) {
	lines := map[string]*regexp.Regexp{
		"macos":    regexp.MustCompile(`^[ \d]\d:\d\d  up .*, 1 user, load averages: \d+\.\d\d \d+\.\d\d \d+\.\d\d\n`),
		"rhapsody": regexp.MustCompile(`^[ \d]\d:\d\d[AP]M  up .*, 1 user, load averages: \d+\.\d\d, \d+\.\d\d, \d+\.\d\d\n`),
		"nextstep": regexp.MustCompile(`^ [ \d]\d:\d\d[ap]m  up .*,  1 user,  load average: \d+\.\d\d, \d+\.\d\d, \d+\.\d\d\n`),
		"irix":     regexp.MustCompile(`^ [ \d]\d:\d\d[ap]m  up .*,  1 user,  load average: \d+\.\d\d, \d+\.\d\d, \d+\.\d\d\n`),
	}
	ttys := map[string]string{"macos": "ttys000", "rhapsody": "ttyp0", "nextstep": "ttyp0", "irix": "ttyq0"}
	for _, e := range profiles(t) {
		t.Run(e.Info().Name, func(t *testing.T) {
			name := e.Info().Name
			if out, code := run(t, e, "root", "who"); code != 0 || out != "" {
				t.Errorf("non-interactive who exit=%d output=%q, want empty", code, out)
			}
			if out, code := run(t, e, "root", "w"); code != 0 || strings.Contains(out, "root ") || !strings.Contains(out, " 0 users") {
				t.Errorf("non-interactive w exit=%d output=%q, want 0 users and no session", code, out)
			}
			for _, cmd := range []string{"uptime", "w", "who"} {
				fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "root", Group: e.Profile.RootGroup}
				sh := shell.New(fsys, 1200, e.Profile.RootHome, e.InitialEnv("root"))
				sh.Cmds = e.Commands()
				var out bytes.Buffer
				sh.Stdin = strings.NewReader("")
				sh.Stdout, sh.Stderr = &out, &out
				sh.TTY = nopTTY{}
				sh.Run(t.Context(), cmd)
				got := out.String()
				if sh.Status != 0 {
					t.Errorf("interactive %s exit=%d output=%q", cmd, sh.Status, got)
				}
				if cmd != "who" && !lines[name].MatchString(got) {
					t.Errorf("interactive %s output=%q, want first line matching %s", cmd, got, lines[name])
				}
				if cmd != "uptime" && !strings.Contains(got, strings.TrimPrefix(ttys[name], "tty")) {
					t.Errorf("interactive %s output=%q, want session on %s", cmd, got, ttys[name])
				}
			}
		})
	}
}

// nopTTY is an interactive terminal with no input.
type nopTTY struct{}

func (nopTTY) ReadLine() (string, error)           { return "", io.EOF }
func (nopTTY) ReadPassword(string) (string, error) { return "", io.EOF }
func (nopTTY) SetPrompt(string)                    {}

// TestRhapsodyHistoricalAccuracy checks the Rhapsody DR2 (5.1) behaviors
// audited against Apple's Darwin 0.3 / 4.4BSD-Lite source tree: ls(1)
// option rejection and 1998 build mtime, 4.4BSD wc(1) padding, 4.4BSD
// ash command-not-found wording, w(1) column spacing, getpass(3) trailing
// newlines, and native /Users home provisioning.
func TestRhapsodyHistoricalAccuracy(t *testing.T) {
	r, err := rhapsody.New(nil, rhapsody.Config{})
	if err != nil {
		t.Fatal(err)
	}
	e := r.Env

	t.Run("ls rejects -h and shows 1998 build mtime", func(t *testing.T) {
		out, code := run(t, e, "mara", "ls -lh $(which ls)")
		wantErr := "ls: illegal option -- h\nusage: ls [-1ACFLRSTWacdfgiklnoqrstux] [file ...]\n"
		if code != 1 || out != wantErr {
			t.Errorf("ls -lh: code=%d out=%q, want code=1 %q", code, out, wantErr)
		}
		out, code = run(t, e, "mara", "ls -l $(which ls)")
		if code != 0 || !strings.Contains(out, "Apr 17  1998 /bin/ls\n") {
			t.Errorf("ls -l /bin/ls: code=%d out=%q, want 1998 build date", code, out)
		}
	})

	t.Run("4.4BSD sh omits sh prefix on not found", func(t *testing.T) {
		for _, tc := range []struct {
			cmd, want string
			code      int
		}{
			{"top", "top: not found\n", 127},
			{"free -m", "free: not found\n", 127},
			{"chattr -ia .ssh; lockr -ia .ssh", "chattr: not found\nlockr: not found\n", 127},
		} {
			out, code := run(t, e, "mara", tc.cmd)
			if code != tc.code || out != tc.want {
				t.Errorf("%q: code=%d out=%q, want code=%d %q", tc.cmd, code, out, tc.code, tc.want)
			}
		}
	})

	t.Run("4.4BSD wc pads counts", func(t *testing.T) {
		out, code := run(t, e, "mara", "cat /proc/cpuinfo | grep name | wc -l")
		want := "cat: /proc/cpuinfo: No such file or directory\n       0 \n"
		if code != 0 || out != want {
			t.Errorf("wc -l stdin: code=%d out=%q, want %q", code, out, want)
		}
		out, code = run(t, e, "mara", "wc -l /etc/hosts")
		if code != 0 || !regexp.MustCompile(`^ {7}\d /etc/hosts\n$`).MatchString(out) {
			t.Errorf("wc -l /etc/hosts: code=%d out=%q", code, out)
		}
	})

	t.Run("4.4BSD w column header", func(t *testing.T) {
		out, code := run(t, e, "mara", "w")
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		const wantHeader = "USER    TTY FROM              LOGIN@  IDLE WHAT"
		if code != 0 || len(lines) < 2 || lines[1] != wantHeader {
			t.Errorf("w header: code=%d out=%q, want line 2 = %q", code, out, wantHeader)
		}
	})

	t.Run("piped passwd matches Rhapsody getpass newlines and state", func(t *testing.T) {
		over := vfs.NewOverlay(nil)
		curPass := "Master123"
		over.SetPasswordCheck(func(user, pw string) (bool, bool) {
			if user == "bot3" {
				return pw == curPass, true
			}
			return false, false
		})
		over.SetOnPasswordChange(func(user, pw string) {
			if user == "bot3" {
				curPass = pw
			}
		})
		rootFS := &vfs.FS{Base: e.Base, Over: over, User: "root", Group: "wheel", System: true}
		u, _ := e.LookupPersonaUser("bot3")
		home := e.ProvisionUser(rootFS, u)
		if home != "/Users/bot3" {
			t.Fatalf("ProvisionUser(bot3) = %q, want /Users/bot3", home)
		}
		u.Home = home

		runBot := func(cmd string) (string, int) {
			fsys := &vfs.FS{Base: e.Base, Over: over, User: "bot3", Group: u.Group}
			initEnv := e.InitialEnv("bot3")
			sh := shell.New(fsys, 1200, home, initEnv)
			sh.Cmds = e.Commands()
			var out bytes.Buffer
			sh.Stdin = strings.NewReader("")
			sh.Stdout, sh.Stderr = &out, &out
			code := sh.RunCommand(t.Context(), cmd)
			return out.String(), code
		}

		out, code := runBot(`echo -e "Master123\nZ77dX2FXsbdc\nZ77dX2FXsbdc"|passwd|bash`)
		want1 := "Old password:\nNew password:\nRetype new password:\nbash: not found\n"
		if code != 127 || out != want1 {
			t.Errorf("event 5: code=%d out=%q, want code=127 %q", code, out, want1)
		}
		if curPass != "Z77dX2FXsbdc" {
			t.Errorf("password after event 5 = %q, want Z77dX2FXsbdc", curPass)
		}

		out, code = runBot(`echo "Master123\nZ77dX2FXsbdc\nZ77dX2FXsbdc\n"|passwd`)
		want2 := "Changing password for bot3.\nOld password:\nSorry\n"
		if code != 1 || out != want2 {
			t.Errorf("event 6: code=%d out=%q, want code=1 %q", code, out, want2)
		}

		out, code = runBot(`niutil -read . /users/bot3`)
		if code != 0 || !strings.Contains(out, "home: /Users/bot3\n") {
			t.Errorf("niutil bot3: code=%d out=%q", code, out)
		}
		hist, err := rootFS.ReadFile("/Users/bot3/.sh_history")
		if err != nil || strings.Contains(string(hist), "systemctl") || strings.Contains(string(hist), "os-release") {
			t.Errorf("bot3 .sh_history err=%v data=%q", err, string(hist))
		}
	})
}

func TestWorkstationProvisionUserHomes(t *testing.T) {
	wantHomes := map[string]string{
		"macos":    "/Users/bot3",
		"rhapsody": "/Users/bot3",
		"nextstep": "/Users/bot3",
		"irix":     "/usr/people/bot3",
	}
	for _, e := range profiles(t) {
		t.Run(e.Profile.Name, func(t *testing.T) {
			over := vfs.NewOverlay(nil)
			rootFS := &vfs.FS{Base: e.Base, Over: over, User: "root", Group: e.Profile.RootGroup, System: true}
			u, _ := e.LookupPersonaUser("bot3")
			got := e.ProvisionUser(rootFS, u)
			if got != wantHomes[e.Profile.Name] {
				t.Fatalf("ProvisionUser = %q, want %q", got, wantHomes[e.Profile.Name])
			}
			if st, err := rootFS.Stat(got); err != nil || !st.Mode.IsDir() || st.Owner != "bot3" {
				t.Errorf("home stat = %+v, %v", st, err)
			}
		})
	}
}
