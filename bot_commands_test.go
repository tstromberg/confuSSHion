package main

import (
	"bytes"
	"context"
	"io/fs"
	"path"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/haiku"
	"github.com/tstromberg/confuSSHion/pkg/env/openbsdarm64"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func testPersonas(t *testing.T) map[string]env.Persona {
	t.Helper()
	solNodes := map[string]*vfs.Node{
		"/":            {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/usr":         {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/usr/bin":     {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/sbin":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/gnu":     {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/gnu/bin": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
	}
	// Populate minimal Solaris bin stubs matching the real ISO for unit tests.
	for _, bin := range []string{
		"/usr/bin/uname", "/usr/sbin/uname", "/usr/gnu/bin/uname", "/usr/bin/hostname", "/usr/bin/cat",
		"/usr/bin/echo", "/usr/bin/head", "/usr/bin/grep", "/usr/bin/ls",
		"/usr/bin/tr", "/usr/bin/awk", "/usr/bin/wc", "/usr/bin/rm",
		"/usr/bin/mkdir", "/usr/bin/chmod", "/usr/bin/pkill", "/usr/bin/pgrep",
		"/usr/bin/sudo", "/usr/bin/pfexec",
	} {
		solNodes[bin] = &vfs.Node{Mode: 0o755, Owner: "root", Group: "bin", Size: 64, Source: bytes.NewReader(make([]byte, 64))}
	}
	sol, err := solaris11.New(solNodes, solaris11.Config{Hostname: "sparky-t4"})
	if err != nil {
		t.Fatalf("solaris11.New: %v", err)
	}

	deb, err := debianriscv.New(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", Size: 512},
	}, debianriscv.Config{Hostname: "rv64-01"})
	if err != nil {
		t.Fatalf("debianriscv.New: %v", err)
	}

	hai, err := haiku.New(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "user", Group: "root", Size: 512},
	}, haiku.Config{Hostname: "shredder"})
	if err != nil {
		t.Fatalf("haiku.New: %v", err)
	}

	obsd, err := openbsdarm64.New(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel", Size: 512},
	}, openbsdarm64.Config{Hostname: "puffy-arm64"})
	if err != nil {
		t.Fatalf("openbsdarm64.New: %v", err)
	}

	fbsd, err := freebsdamd64.New(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "wheel", Size: 512},
	}, freebsdamd64.Config{Hostname: "beastie-01"})
	if err != nil {
		t.Fatalf("freebsdamd64.New: %v", err)
	}

	return map[string]env.Persona{
		"solaris11":     sol,
		"debian-riscv":  deb,
		"haiku":         hai,
		"openbsd-arm64": obsd,
		"freebsd-amd64": fbsd,
	}
}

func runNoLLM(t *testing.T, p env.Persona, user, cmd string) (stdout string, exit int) {
	t.Helper()
	usr, ok := p.LookupPersonaUser(user)
	home := usr.Home
	if !ok {
		home = "/tmp"
	}
	fsys := &vfs.FS{
		Base:  p.Info().Base,
		Over:  vfs.NewOverlay(nil),
		User:  usr.Name,
		Group: usr.Group,
	}
	var outBuf, errBuf bytes.Buffer
	sh := shell.New(fsys, 1200, home, p.InitialEnv(usr.Name))
	sh.Cmds = p.Commands()
	sh.Stdout = &outBuf
	sh.Stderr = &errBuf
	sh.Unknown = func(_ context.Context, proc *shell.Proc) int {
		t.Errorf("[%s] unexpected LLM fallback for path=%q args=%q", p.Info().Name, proc.Path, proc.Args)
		return 99
	}
	code := sh.RunCommand(t.Context(), cmd)
	return outBuf.String(), code
}

func TestBotCommandsAcrossAllDistrosNoLLM(t *testing.T) {
	const (
		antiVMOneLiner = `for f in /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name ` +
			`/sys/class/dmi/id/bios_vendor /sys/class/dmi/id/board_vendor; do ` +
			`printf '%s=' "$f"; cat "$f" 2>/dev/null | head -c 64; echo; done; ` +
			`printf 'hypervisor_flag='; grep -m1 -o hypervisor /proc/cpuinfo 2>/dev/null; echo; ` +
			`printf 'block='; ls /sys/block 2>/dev/null | tr '\n' ',' | head -c 200; echo; ` +
			`printf 'detectvirt='; (systemd-detect-virt 2>/dev/null || echo '-'); echo; ` +
			`printf 'dockerenv='; ([ -f /.dockerenv ] && echo yes || echo no); echo; ` +
			`printf 'container='; cat /run/systemd/container 2>/dev/null; echo; ` +
			`printf 'cgroup='; head -1 /proc/1/cgroup 2>/dev/null | head -c 80; echo; ` +
			`printf 'proc='; grep -c ^processor /proc/cpuinfo 2>/dev/null; echo`

		hwReconOneLiner = `(uname; uname -m; cat /proc/cpuinfo | grep name | head -n 1 | ` +
			`awk '{print $4,$5,$6,$7,$8,$9}'; free -m | grep Mem | awk '{print $2,$3,$4,$5,$6,$7}'; ` +
			`cat /proc/cpuinfo | grep model | grep name | wc -l) | tr '\n' ' '`

		sshDropCmd = `cd ~ && rm -rf .ssh && mkdir .ssh && ` +
			`echo "ssh-rsa AAAAB3NzaC1yc2EAAAABJQAAAQEATestKey mdrfckr">>.ssh/authorized_keys && ` +
			`chmod -R go= ~/.ssh && cd ~`
	)

	botCmds := []string{
		`sudo pkill upnpsetup`,
		`uname -m&&pkill upnpsetup`,
		`hostname`,
		`uname -a`,
		`uname -s -m -r 2>/dev/null`,
		`cat /proc/loadavg`,
		`cat /etc/issue 2>/dev/null`,
		`echo ___GSCAN_END___`,
		`cat /proc/uptime 2>/dev/null`,
		`cat /etc/os-release 2>/dev/null`,
		`cat /proc/cpuinfo 2>/dev/null`,
		`cat /proc/meminfo 2>/dev/null`,
		`cat /proc/version 2>/dev/null`,
		antiVMOneLiner,
		hwReconOneLiner,
		sshDropCmd,
		`cd ~; chattr -ia .ssh; lockr -ia .ssh`,
	}

	personas := testPersonas(t)
	for name, persona := range personas {
		t.Run(name, func(t *testing.T) {
			user := "root"
			if name == "haiku" {
				user = "user"
			}
			for _, cmd := range botCmds {
				runNoLLM(t, persona, user, cmd)
			}

			// Verify key per-distro outputs explicitly.
			out, code := runNoLLM(t, persona, user, `uname -s -m -r 2>/dev/null`)
			if code != 0 || strings.TrimSpace(out) == "" {
				t.Errorf("%s: uname -s -m -r => code=%d out=%q", name, code, out)
			}

			out, code = runNoLLM(t, persona, user, `echo ___GSCAN_END___`)
			if code != 0 || out != "___GSCAN_END___\n" {
				t.Errorf("%s: echo marker => code=%d out=%q", name, code, out)
			}

			out, _ = runNoLLM(t, persona, user, antiVMOneLiner)
			if !strings.Contains(out, "dockerenv=no\n") {
				t.Errorf("%s: antiVM output missing dockerenv=no:\n%s", name, out)
			}
			if name == "debian-riscv" {
				for _, want := range []string{
					"block=mmcblk0,nvme0n1,",
					"detectvirt=none\n",
					"cgroup=0::/init.scope",
					"proc=4\n",
				} {
					if !strings.Contains(out, want) {
						t.Errorf("debian-riscv antiVM output missing %q:\n%s", want, out)
					}
				}
			}

			// Verify SSH authorized_keys drop persists and chmod -R go= clears group/other bits.
			usr, _ := persona.LookupPersonaUser(user)
			over := vfs.NewOverlay(nil)
			fsys := &vfs.FS{Base: persona.Info().Base, Over: over, User: usr.Name, Group: usr.Group}
			sh := shell.New(fsys, 1200, usr.Home, persona.InitialEnv(usr.Name))
			sh.Cmds = persona.Commands()
			sh.Stdout = &bytes.Buffer{}
			sh.Stderr = &bytes.Buffer{}
			sh.Unknown = func(_ context.Context, proc *shell.Proc) int {
				t.Errorf("[%s] unexpected LLM fallback during ssh drop: %q %q", name, proc.Path, proc.Args)
				return 99
			}
			if rc := sh.RunCommand(t.Context(), sshDropCmd); rc != 0 {
				t.Fatalf("%s: sshDropCmd exit = %d", name, rc)
			}
			authPath := path.Join(usr.Home, ".ssh/authorized_keys")
			data, err := fsys.ReadFile(authPath)
			if err != nil || !strings.Contains(string(data), "mdrfckr") {
				t.Fatalf("%s: authorized_keys read=%q err=%v", name, string(data), err)
			}
			info, err := fsys.Stat(authPath)
			if err != nil {
				t.Fatalf("%s: stat authorized_keys: %v", name, err)
			}
			if info.Mode.Perm()&0o077 != 0 {
				t.Errorf("%s: chmod -R go= did not clear group/other bits: mode=%o", name, info.Mode.Perm())
			}
			if rc := sh.RunCommand(t.Context(), `cd ~; chattr -ia .ssh`); name == "debian-riscv" && rc != 0 {
				t.Errorf("debian-riscv: chattr -ia .ssh exit = %d, want 0", rc)
			}
		})
	}
}

func TestUnameVariationsAcrossAllDistros(t *testing.T) {
	personas := testPersonas(t)

	type expect struct {
		wantSys  string
		wantHost string
		wantArch string
		hasO     bool
		hasI     bool
		hasGNU   bool
	}
	expectations := map[string]expect{
		"solaris11":     {wantSys: "SunOS", wantHost: "sparky-t4", wantArch: "sun4v", hasO: false, hasI: true, hasGNU: false},
		"debian-riscv":  {wantSys: "Linux", wantHost: "rv64-01", wantArch: "riscv64", hasO: true, hasI: true, hasGNU: true},
		"haiku":         {wantSys: "Haiku", wantHost: "shredder", wantArch: "x86_64", hasO: true, hasI: true, hasGNU: true},
		"openbsd-arm64": {wantSys: "OpenBSD", wantHost: "puffy-arm64", wantArch: "arm64", hasO: false, hasI: false, hasGNU: false},
		"freebsd-amd64": {wantSys: "FreeBSD", wantHost: "beastie-01", wantArch: "amd64", hasO: true, hasI: true, hasGNU: false},
	}

	for name, persona := range personas {
		exp := expectations[name]
		t.Run(name, func(t *testing.T) {
			user := "root"
			if name == "haiku" {
				user = "user"
			}

			// Bare `uname` and `uname --` both output the kernel/OS name.
			for _, cmd := range []string{"uname", "uname --"} {
				out, code := runNoLLM(t, persona, user, cmd)
				if code != 0 || strings.TrimSpace(out) != exp.wantSys {
					t.Errorf("%s: %q => code=%d out=%q, want %q", name, cmd, code, out, exp.wantSys)
				}
			}

			// Arbitrary flag orders and duplicates produce identical canonical s n r v m output.
			wantShuffled, code := runNoLLM(t, persona, user, "uname -s -n -r -v -m")
			if code != 0 || !strings.HasPrefix(wantShuffled, exp.wantSys+" "+exp.wantHost+" ") ||
				!strings.HasSuffix(strings.TrimSpace(wantShuffled), " "+exp.wantArch) {
				t.Fatalf("%s: uname -s -n -r -v -m => code=%d out=%q", name, code, wantShuffled)
			}
			for _, cmd := range []string{
				"uname -s -v -n -r -m",
				"uname -m -r -v -n -s",
				"uname -svnrm",
				"uname -mrnvs",
				"uname -s -s -v -n -r -m -m",
			} {
				out, rc := runNoLLM(t, persona, user, cmd)
				if rc != 0 || out != wantShuffled {
					t.Errorf("%s: %q => code=%d out=%q, want %q", name, cmd, rc, out, wantShuffled)
				}
			}

			// Linux-valid -o and -i match each OS's real uname(1) behavior.
			if out, rc := runNoLLM(t, persona, user, "uname -o"); (rc == 0) != exp.hasO {
				t.Errorf("%s: uname -o => code=%d out=%q, want success=%v", name, rc, out, exp.hasO)
			}
			if out, rc := runNoLLM(t, persona, user, "uname -i"); (rc == 0) != exp.hasI {
				t.Errorf("%s: uname -i => code=%d out=%q, want success=%v", name, rc, out, exp.hasI)
			}

			// GNU long flags succeed on GNU coreutils OSes (Debian, Haiku) and fail natively elsewhere.
			for _, cmd := range []string{"uname --all", "uname --kernel-name --machine --operating-system"} {
				if out, rc := runNoLLM(t, persona, user, cmd); (rc == 0) != exp.hasGNU {
					t.Errorf("%s: %q => code=%d out=%q, want success=%v", name, cmd, rc, out, exp.hasGNU)
				}
			}

			// Extra positional operand fails natively with exit 1 on all OSes.
			if out, rc := runNoLLM(t, persona, user, "uname extra-arg"); rc != 1 {
				t.Errorf("%s: uname extra-arg => code=%d out=%q, want exit 1", name, rc, out)
			}

			// Solaris /usr/gnu/bin/uname supports GNU flags (-o, --all).
			if name == "solaris11" {
				out, rc := runNoLLM(t, persona, user, "/usr/gnu/bin/uname --kernel-name --operating-system")
				if rc != 0 || strings.TrimSpace(out) != "SunOS Solaris" {
					t.Errorf("solaris /usr/gnu/bin/uname => code=%d out=%q, want 'SunOS Solaris'", rc, out)
				}
			}
		})
	}
}
