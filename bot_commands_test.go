package main

import (
	"archive/zip"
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
		"/bin":         {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "usr/bin"},
		"/tmp":         {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Owner: "root", Group: "sys", Size: 512},
		"/var":         {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/var/tmp":     {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Owner: "root", Group: "sys", Size: 512},
		"/usr":         {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "sys", Size: 512},
		"/usr/bin":     {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/sbin":    {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/gnu":     {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/gnu/bin": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "bin", Size: 512},
		"/usr/bin/sh":  {Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "ksh93"},
	}
	// Populate minimal Solaris bin stubs matching the real ISO for unit tests.
	for _, bin := range []string{
		"/usr/bin/uname", "/usr/sbin/uname", "/usr/gnu/bin/uname", "/usr/bin/hostname", "/usr/bin/cat",
		"/usr/bin/echo", "/usr/bin/head", "/usr/bin/grep", "/usr/bin/egrep", "/usr/bin/ls",
		"/usr/bin/tr", "/usr/bin/awk", "/usr/bin/wc", "/usr/bin/rm",
		"/usr/bin/mkdir", "/usr/bin/chmod", "/usr/bin/pkill", "/usr/bin/pgrep",
		"/usr/bin/sudo", "/usr/bin/pfexec", "/usr/bin/crontab",
		"/usr/bin/setsid", "/usr/bin/nice", "/usr/bin/timeout",
		"/usr/bin/screen", "/usr/bin/tmux", "/usr/bin/unzip", "/usr/bin/scanpci",
		"/usr/sbin/ipfstat", "/usr/sbin/ipf",
		"/usr/bin/which", "/usr/bin/base64", "/usr/sbin/tar", "/usr/sbin/df",
		"/usr/bin/mv", "/usr/bin/sleep", "/usr/bin/nohup", "/usr/bin/w",
		"/usr/bin/whoami", "/usr/bin/bash", "/usr/bin/ksh93", "/usr/bin/uptime", "/usr/bin/nproc",
		"/usr/bin/passwd", "/usr/bin/ps",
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
		`nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1`,
		`nvidia-smi -q | grep "Product Name" | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}'`,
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

type testShell struct {
	sh     *shell.Shell
	fsys   *vfs.FS
	stdout *bytes.Buffer
	stderr *bytes.Buffer
}

func newTestShell(t *testing.T, p env.Persona, user string) testShell {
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
	return testShell{sh: sh, fsys: fsys, stdout: &outBuf, stderr: &errBuf}
}

func TestDebianSysctlAndMinerPrep(t *testing.T) {
	personas := testPersonas(t)
	ts := newTestShell(t, personas["debian-riscv"], "root")

	if rc := ts.sh.RunCommand(t.Context(), `sysctl -w vm.nr_hugepages=1280`); rc != 0 {
		t.Fatalf("sysctl -w exit=%d out=%q", rc, ts.stdout.String())
	}
	if !strings.Contains(ts.stdout.String(), "vm.nr_hugepages = 1280") {
		t.Errorf("sysctl -w output = %q", ts.stdout.String())
	}
	ts.stdout.Reset()
	if rc := ts.sh.RunCommand(t.Context(), `sysctl -n vm.nr_hugepages`); rc != 0 || strings.TrimSpace(ts.stdout.String()) != "1280" {
		t.Errorf("sysctl -n vm.nr_hugepages => rc=%d out=%q", rc, ts.stdout.String())
	}
	raw, err := ts.fsys.ReadFile("/proc/sys/vm/nr_hugepages")
	if err != nil || strings.TrimSpace(string(raw)) != "1280" {
		t.Errorf("/proc/sys/vm/nr_hugepages => %q err=%v", string(raw), err)
	}

	ts.stdout.Reset()
	if rc := ts.sh.RunCommand(t.Context(), `sysctl -a`); rc != 0 || !strings.Contains(ts.stdout.String(), "vm.nr_hugepages = 1280") {
		t.Errorf("sysctl -a => rc=%d out=%q", rc, ts.stdout.String())
	}

	// Non-root cannot write sysctl keys (Debian non-root PATH omits /sbin).
	tsUser := newTestShell(t, personas["debian-riscv"], "debian")
	if rc := tsUser.sh.RunCommand(t.Context(), `/sbin/sysctl -w vm.nr_hugepages=1280`); rc == 0 {
		t.Errorf("non-root sysctl -w unexpectedly succeeded")
	}
	if !strings.Contains(tsUser.stderr.String(), "permission denied") {
		t.Errorf("non-root sysctl stderr = %q", tsUser.stderr.String())
	}

	// Hardware & module probes.
	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{`lspci -nn`, "NVMe"},
		{`lsmod`, "nvme"},
		{`modprobe msr`, ""},
		{`dmidecode`, "dmidecode"},
		{`grep HugePages_Total /proc/meminfo`, "HugePages_Total"},
	} {
		ts.stdout.Reset()
		if rc := ts.sh.RunCommand(t.Context(), tc.cmd); rc != 0 || !strings.Contains(ts.stdout.String(), tc.want) {
			t.Errorf("%q => rc=%d out=%q want=%q", tc.cmd, rc, ts.stdout.String(), tc.want)
		}
	}

	// Dropped systemd unit lifecycle.
	if err := ts.fsys.WriteFile("/etc/systemd/system/worker.service", []byte("[Unit]\nDescription=worker\n"), 0o644, false); err != nil {
		t.Fatalf("write unit: %v", err)
	}
	ts.stdout.Reset()
	if rc := ts.sh.RunCommand(t.Context(),
		`systemctl daemon-reload && systemctl enable --now worker.service && systemctl is-active worker`,
	); rc != 0 || !strings.Contains(ts.stdout.String(), "active\n") {
		t.Errorf("systemctl custom unit => rc=%d out=%q", rc, ts.stdout.String())
	}
}

func TestBSDAndSolarisSysctlAndPCI(t *testing.T) {
	personas := testPersonas(t)

	t.Run("freebsd-amd64", func(t *testing.T) {
		ts := newTestShell(t, personas["freebsd-amd64"], "root")
		for _, tc := range []struct {
			cmd  string
			want string
		}{
			{`sysctl -n kern.vm_guest`, "none"},
			{`sysctl hw`, "hw.model:"},
			{`sysctl net.inet.ip.forwarding=1 && sysctl -n net.inet.ip.forwarding`, "0 -> 1\n1\n"},
			{`pciconf -lv`, "NVIDIA"},
			{`nvidia-smi`, "NVIDIA L4"},
			{`nvidia-smi -L`, "GPU 0: NVIDIA L4"},
			{`nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1`, "NVIDIA L4\n"},
			{`nvidia-smi -q | grep "Product Name" | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}'`, "NVIDIA L4      \n"},
			{`nvidia-smi --query-gpu=name,memory.total,utilization.gpu --format=csv,noheader`, "NVIDIA L4, 24576 MiB"},
		} {
			ts.stdout.Reset()
			if rc := ts.sh.RunCommand(t.Context(), tc.cmd); rc != 0 || !strings.Contains(ts.stdout.String(), tc.want) {
				t.Errorf("%q => rc=%d out=%q want=%q", tc.cmd, rc, ts.stdout.String(), tc.want)
			}
		}
	})

	t.Run("openbsd-arm64", func(t *testing.T) {
		ts := newTestShell(t, personas["openbsd-arm64"], "root")
		for _, tc := range []struct {
			cmd  string
			want string
		}{
			{`sysctl hw`, "hw.product=Raspberry Pi 4 Model B"},
			{`sysctl net.inet.ip.forwarding=1 && sysctl -n net.inet.ip.forwarding`, "0 -> 1\n1\n"},
			{`pcidump -v`, "Broadcom BCM2711"},
		} {
			ts.stdout.Reset()
			if rc := ts.sh.RunCommand(t.Context(), tc.cmd); rc != 0 || !strings.Contains(ts.stdout.String(), tc.want) {
				t.Errorf("%q => rc=%d out=%q want=%q", tc.cmd, rc, ts.stdout.String(), tc.want)
			}
		}
	})

	t.Run("solaris11", func(t *testing.T) {
		out, rc := runNoLLM(t, personas["solaris11"], "root", `scanpci`)
		if rc != 0 || !strings.Contains(out, "Oracle Corporation") {
			t.Errorf("scanpci => rc=%d out=%q", rc, out)
		}
	})
}

func TestCrossDistroLaunchersCrontabAndUnzip(t *testing.T) {
	personas := testPersonas(t)

	// Build a zip containing a normal file and a path-traversal attempt.
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w1, err := zw.Create("miner/config.json")
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, wErr := w1.Write([]byte(`{"pool":"stratum+tcp://example.invalid:3333"}`)); wErr != nil {
		t.Fatalf("zip write: %v", wErr)
	}
	w2, err := zw.Create("../../etc/evil")
	if err != nil {
		t.Fatalf("zip create traversal: %v", err)
	}
	if _, wErr := w2.Write([]byte("nope")); wErr != nil {
		t.Fatalf("zip write traversal: %v", wErr)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}

	for name, persona := range personas {
		t.Run(name, func(t *testing.T) {
			user := "root"
			if name == "haiku" {
				user = "user"
			}
			ts := newTestShell(t, persona, user)

			for _, cmd := range []string{
				`setsid echo setsid-ok`,
				`nice -n 10 echo nice-ok`,
				`timeout 5 echo timeout-ok`,
				`screen -dmS m echo screen-ok`,
				`tmux new-session -d -s m echo tmux-ok`,
			} {
				ts.stdout.Reset()
				if rc := ts.sh.RunCommand(t.Context(), cmd); rc != 0 {
					t.Errorf("%s: %q => rc=%d out=%q", name, cmd, rc, ts.stdout.String())
				}
			}

			// Piped crontab installation and read-back. Haiku has no cron:
			// launch_daemon schedules its jobs.
			ts.stdout.Reset()
			if name == "haiku" {
				if rc := ts.sh.RunCommand(t.Context(), `crontab -l`); rc != 127 {
					t.Errorf("haiku: crontab -l => rc=%d, want 127", rc)
				}
			} else if rc := ts.sh.RunCommand(t.Context(),
				`echo "* * * * * /tmp/miner" | crontab - && crontab -l`,
			); rc != 0 || !strings.Contains(ts.stdout.String(), "/tmp/miner") {
				t.Errorf("%s: crontab pipe => rc=%d out=%q", name, rc, ts.stdout.String())
			}

			// Zip extraction with path-traversal containment.
			if err := ts.fsys.WriteFile("/tmp/payload.zip", zipBuf.Bytes(), 0o644, false); err != nil {
				t.Fatalf("%s: write zip: %v", name, err)
			}
			ts.stdout.Reset()
			if rc := ts.sh.RunCommand(t.Context(), `unzip -q -o /tmp/payload.zip -d /tmp/unpacked`); rc != 0 {
				t.Fatalf("%s: unzip => rc=%d out=%q", name, rc, ts.stdout.String())
			}
			cfg, err := ts.fsys.ReadFile("/tmp/unpacked/miner/config.json")
			if err != nil || !strings.Contains(string(cfg), "stratum+tcp") {
				t.Errorf("%s: extracted config.json => %q err=%v", name, string(cfg), err)
			}
			if _, err := ts.fsys.Stat("/etc/evil"); err == nil {
				t.Errorf("%s: unzip path traversal escaped to /etc/evil!", name)
			}
		})
	}
}

func TestFirewallCommandsAcrossDistros(t *testing.T) {
	personas := testPersonas(t)

	t.Run("debian-riscv", func(t *testing.T) {
		ts := newTestShell(t, personas["debian-riscv"], "root")
		for _, tc := range []struct {
			cmd  string
			want string
		}{
			{`iptables -L -n`, "Chain INPUT (policy ACCEPT)"},
			{`iptables -A INPUT -p tcp --dport 3333 -j ACCEPT && iptables -S`, "--dport 3333"},
			{`iptables-save`, "*filter"},
			{`iptables -F && iptables -S`, "-P INPUT ACCEPT"},
			{`ip6tables -V`, "ip6tables v1.8.11"},
			{`nft list ruleset`, "table inet filter"},
			{`nft flush ruleset && nft list ruleset`, ""},
			{`ufw status`, "Status: active"},
			{`ufw allow 8080/tcp && ufw status`, "8080/tcp"},
			{`ufw disable && ufw status`, "Status: inactive"},
		} {
			ts.stdout.Reset()
			if rc := ts.sh.RunCommand(t.Context(), tc.cmd); rc != 0 || !strings.Contains(ts.stdout.String(), tc.want) {
				t.Errorf("%q => rc=%d out=%q want=%q", tc.cmd, rc, ts.stdout.String(), tc.want)
			}
		}
		tsUser := newTestShell(t, personas["debian-riscv"], "debian")
		if rc := tsUser.sh.RunCommand(t.Context(), `/sbin/iptables -L -n`); rc == 0 {
			t.Error("non-root iptables should fail")
		}
		if rc := tsUser.sh.RunCommand(t.Context(), `/sbin/ufw status`); rc == 0 {
			t.Error("non-root ufw should fail")
		}
	})

	t.Run("freebsd-amd64", func(t *testing.T) {
		ts := newTestShell(t, personas["freebsd-amd64"], "root")
		for _, tc := range []struct {
			cmd  string
			want string
		}{
			{`pfctl -sr`, "port = ssh"},
			{`pfctl -d && pfctl -si`, "Status: Disabled"},
			{`pfctl -e && pfctl -si`, "Status: Enabled"},
			{`ipfw list`, "65535 allow ip from any to any"},
			{`ipfw add 100 allow tcp from any to any 3333 && ipfw list`, "100 allow tcp"},
		} {
			ts.stdout.Reset()
			if rc := ts.sh.RunCommand(t.Context(), tc.cmd); rc != 0 || !strings.Contains(ts.stdout.String(), tc.want) {
				t.Errorf("%q => rc=%d out=%q want=%q", tc.cmd, rc, ts.stdout.String(), tc.want)
			}
		}
	})

	t.Run("openbsd-arm64", func(t *testing.T) {
		ts := newTestShell(t, personas["openbsd-arm64"], "root")
		for _, tc := range []struct {
			cmd  string
			want string
		}{
			{`pfctl -sr`, "port = 22"},
			{`pfctl -d && pfctl -si`, "Status: Disabled"},
			{`pfctl -F rules && pfctl -sr`, ""},
		} {
			ts.stdout.Reset()
			if rc := ts.sh.RunCommand(t.Context(), tc.cmd); rc != 0 || !strings.Contains(ts.stdout.String(), tc.want) {
				t.Errorf("%q => rc=%d out=%q want=%q", tc.cmd, rc, ts.stdout.String(), tc.want)
			}
		}
	})

	t.Run("solaris11", func(t *testing.T) {
		ts := newTestShell(t, personas["solaris11"], "root")
		for _, tc := range []struct {
			cmd  string
			want string
		}{
			{`ipf -V`, "IP Filter: v4.1.9"},
			{`ipfstat -io`, "port = 22"},
			{`ipf -Fa && ipfstat -io`, ""},
		} {
			ts.stdout.Reset()
			if rc := ts.sh.RunCommand(t.Context(), tc.cmd); rc != 0 || !strings.Contains(ts.stdout.String(), tc.want) {
				t.Errorf("%q => rc=%d out=%q want=%q", tc.cmd, rc, ts.stdout.String(), tc.want)
			}
		}
	})
}

func TestDota3BotAuditAcrossAllDistros(t *testing.T) {
	// Verify Debian symlinked binaries (/usr/bin/awk -> /usr/bin/mawk and
	// /usr/bin/which -> /usr/bin/which.debianutils) still invoke native handlers
	// with zero LLM calls and never fall back to running Debian's getopts script.
	t.Run("debian-symlinked-alternatives", func(t *testing.T) {
		nodes := map[string]*vfs.Node{
			"/":                 {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", Size: 512},
			"/etc":              {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", Size: 512},
			"/etc/alternatives": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", Size: 512},
			"/usr":              {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", Size: 512},
			"/usr/bin":          {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", Size: 512},
			"/usr/bin/mawk": {
				Mode: 0o755, Owner: "root", Group: "root", Size: 64,
				Source: bytes.NewReader(make([]byte, 64)),
			},
			"/etc/alternatives/awk": {
				Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "/usr/bin/mawk", Size: 13,
			},
			"/usr/bin/awk": {
				Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "/etc/alternatives/awk", Size: 21,
			},
			"/usr/bin/which.debianutils": {
				Mode: 0o755, Owner: "root", Group: "root", Size: 32,
				Source: bytes.NewReader([]byte("#!/bin/sh\ngetopts as opt\n")),
			},
			"/usr/bin/which": {
				Mode: fs.ModeSymlink | 0o777, Owner: "root", Group: "root", Target: "which.debianutils", Size: 17,
			},
		}
		deb, err := debianriscv.New(nodes, debianriscv.Config{Hostname: "rv64-01"})
		if err != nil {
			t.Fatalf("debianriscv.New: %v", err)
		}
		ts := newTestShell(t, deb, "root")

		if rc := ts.sh.RunCommand(t.Context(), `free -m | grep Mem | awk '{print $2 ,$3, $4, $5, $6, $7}'`); rc != 0 || strings.TrimSpace(ts.stdout.String()) == "" {
			t.Errorf("free|awk via mawk symlink => rc=%d out=%q err=%q", rc, ts.stdout.String(), ts.stderr.String())
		}
		ts.stdout.Reset()
		ts.stderr.Reset()
		if rc := ts.sh.RunCommand(t.Context(), `ls -lh $(which ls)`); rc != 0 || !strings.Contains(ts.stdout.String(), "/usr/bin/ls") || ts.stderr.String() != "" {
			t.Errorf("ls -lh $(which ls) => rc=%d out=%q err=%q", rc, ts.stdout.String(), ts.stderr.String())
		}
		ts.stdout.Reset()
		ts.stderr.Reset()
		if rc := ts.sh.RunCommand(t.Context(), `df -h | head -n 2 | awk 'FNR == 2 {print $2;}'`); rc != 0 || strings.TrimSpace(ts.stdout.String()) == "" {
			t.Errorf("df|awk FNR==2 => rc=%d out=%q err=%q", rc, ts.stdout.String(), ts.stderr.String())
		}
		ts.stdout.Reset()
		if rc := ts.sh.RunCommand(t.Context(), `echo "root:vO9jfeXrmwtb"|chpasswd|bash`); rc != 0 {
			t.Errorf("chpasswd pipe => rc=%d err=%q", rc, ts.stderr.String())
		}
	})

	personas := testPersonas(t)
	const b64Payload = `IyEvYmluL2Jhc2gKY2QgL3RtcAp0b3VjaCAuZDAtb2sKZXhpdCAwCg==`
	for name, persona := range personas {
		t.Run(name, func(t *testing.T) {
			user := "root"
			if name == "haiku" {
				user = "user"
			}
			ts := newTestShell(t, persona, user)

			// df -h | head -n 2 | awk 'FNR == 2 {print $2;}' works natively on all 5 OSes.
			if rc := ts.sh.RunCommand(t.Context(), `df -h | head -n 2 | awk 'FNR == 2 {print $2;}'`); rc != 0 || strings.TrimSpace(ts.stdout.String()) == "" {
				t.Errorf("%s: df|awk FNR==2 => rc=%d out=%q err=%q", name, rc, ts.stdout.String(), ts.stderr.String())
			}

			// OS-authentic missing-file cat error & exit code.
			ts.stdout.Reset()
			ts.stderr.Reset()
			rc := ts.sh.RunCommand(t.Context(), `cat /var/tmp/.systemcache436621`)
			if name == "solaris11" {
				if rc != 2 || !strings.Contains(ts.stderr.String(), "cannot open") {
					t.Errorf("solaris11 cat missing => rc=%d err=%q", rc, ts.stderr.String())
				}
			} else if rc != 1 || strings.Contains(ts.stderr.String(), "cannot open") {
				t.Errorf("%s cat missing => rc=%d err=%q", name, rc, ts.stderr.String())
			}

			// OS-authentic empty crontab -l message (Solaris ships a root crontab, so probe -u nobody).
			ts.stdout.Reset()
			ts.stderr.Reset()
			if name == "solaris11" {
				rc = ts.sh.RunCommand(t.Context(), `crontab -u nobody -l`)
				if rc != 1 || !strings.Contains(ts.stderr.String(), "can't open your crontab file") {
					t.Errorf("solaris11 crontab -u nobody -l => rc=%d err=%q", rc, ts.stderr.String())
				}
			} else if name != "haiku" {
				rc = ts.sh.RunCommand(t.Context(), `crontab -l`)
				if rc != 1 || !strings.Contains(ts.stderr.String(), "no crontab for "+user) {
					t.Errorf("%s crontab -l => rc=%d err=%q", name, rc, ts.stderr.String())
				}
			}

			// All remaining observed bot commands execute with zero LLM calls.
			for _, cmd := range []string{
				`rm -rf /tmp/secure.sh; rm -rf /tmp/auth.sh; pkill -9 secure.sh; pkill -9 sleep;`,
				`ls -lh $(which ls)`,
				`w`,
				`whoami`,
				`uname`,
				`uname -a`,
				`uname -m`,
				`echo "1" > /var/tmp/.systemcache436621 && cat /var/tmp/.systemcache436621`,
				`sleep 15s && echo "` + b64Payload + `" | base64 --decode | bash`,
			} {
				ts.stdout.Reset()
				ts.stderr.Reset()
				ts.sh.RunCommand(t.Context(), cmd)
			}
		})
	}
}

type platformExpect struct {
	uname         string
	unameM        string
	unameR        string
	unameA        string
	unameSMR      string
	hostname      string
	dfSize        string
	lsPath        string
	hasLscpu      bool
	lscpuModel    string
	hasTop        bool
	hasW          bool
	hasFree       bool
	freeMemPrefix string
	hasNproc      bool
	nprocWant     string
	hasDebianVer  bool
	hasOSRelease  bool
	osReleaseWant string
	hasLinuxProc  bool
	hasPasswd     bool
	hasChpasswd   bool
	gpuName       string
}

func assertCmd(t *testing.T, ts testShell, label, cmd string, wantRC int, wantOut, wantErr string) {
	t.Helper()
	ts.stdout.Reset()
	ts.stderr.Reset()
	rc := ts.sh.RunCommand(t.Context(), cmd)
	if wantRC >= 0 && rc != wantRC {
		t.Errorf("%s (%s): exit=%d, want %d (stdout=%q stderr=%q)", label, cmd, rc, wantRC, ts.stdout.String(), ts.stderr.String())
	}
	if wantOut != "" && !strings.Contains(ts.stdout.String(), wantOut) {
		t.Errorf("%s (%s): stdout=%q, want substring %q (stderr=%q)", label, cmd, ts.stdout.String(), wantOut, ts.stderr.String())
	}
	if wantErr != "" && !strings.Contains(ts.stderr.String(), wantErr) {
		t.Errorf("%s (%s): stderr=%q, want substring %q (stdout=%q)", label, cmd, ts.stderr.String(), wantErr, ts.stdout.String())
	}
}

func TestObservedBotSessionOutputsPerPlatform(t *testing.T) {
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

		chpasswdHeredoc = "HISTFILE=/dev/null HISTSIZE=0 HISTFILESIZE=0; " +
			"set +o history 2>/dev/null; unset HISTFILE HISTSIZE HISTFILESIZE 2>/dev/null; " +
			"chpasswd 2>/dev/null <<'__GPW__'\nroot:KvV8R93brLec\n__GPW__\necho __RP_A__"

		combinedSSHDrop = `cd ~; chattr -ia .ssh; lockr -ia .ssh; cd ~ && rm -rf .ssh && mkdir .ssh && ` +
			`echo "ssh-rsa AAAAB3NzaC1yc2EAAAABJQAAAQEATestKey mdrfckr">>.ssh/authorized_keys && ` +
			`chmod -R go= ~/.ssh && cd ~`
	)

	expects := map[string]platformExpect{
		"debian-riscv": {
			uname: "Linux\n", unameM: "riscv64\n", unameR: "6.12.27-riscv64\n",
			unameA:   "Linux rv64-01 6.12.27-riscv64 #1 SMP Debian 6.12.27-1 (2025-05-06) riscv64 GNU/Linux\n",
			unameSMR: "Linux 6.12.27-riscv64 riscv64\n",
			hostname: "rv64-01\n", dfSize: "3.9G\n", lsPath: "/usr/bin/ls",
			hasLscpu: true, lscpuModel: "Model name:          SiFive U74-MC\n", // piped: flat, not the tree
			hasTop: true, hasW: true, hasFree: true, freeMemPrefix: "7869 1215 4805 1 2027 6654\n",
			hasNproc: true, nprocWant: "4\n",
			hasDebianVer: true, hasOSRelease: true, osReleaseWant: "Debian GNU/Linux 13",
			hasLinuxProc: true, hasPasswd: true, hasChpasswd: true,
		},
		"solaris11": {
			uname: "SunOS\n", unameM: "sun4v\n", unameR: "5.11\n",
			unameA: "SunOS sparky-t4 5.11", unameSMR: "SunOS 5.11 sun4v\n",
			hostname: "sparky-t4\n", dfSize: "273.4G\n", lsPath: "/usr/bin/ls",
			hasW: true, hasNproc: true, nprocWant: "64\n", hasPasswd: true,
		},
		"freebsd-amd64": {
			uname: "FreeBSD\n", unameM: "amd64\n", unameR: "15.1-RELEASE\n",
			unameA: "FreeBSD beastie-01 15.1-RELEASE", unameSMR: "FreeBSD 15.1-RELEASE amd64\n",
			hostname: "beastie-01.", dfSize: "886G\n", lsPath: "/bin/ls",
			hasTop: true, hasW: true, hasOSRelease: true, osReleaseWant: "FreeBSD", hasPasswd: true,
			hasNproc: true, nprocWant: "8\n", // in base since 13.2
			gpuName: "NVIDIA L4\n",
		},
		"openbsd-arm64": {
			uname: "OpenBSD\n", unameM: "arm64\n", unameR: "8.0\n",
			unameA: "OpenBSD puffy-arm64 8.0", unameSMR: "OpenBSD 8.0 arm64\n",
			hostname: "puffy-arm64.", dfSize: "1005M\n", lsPath: "/bin/ls",
			hasTop: true, hasW: true, hasPasswd: true,
		},
		"haiku": {
			uname: "Haiku\n", unameM: "x86_64\n", unameR: "1\n",
			unameA: "Haiku shredder 1", unameSMR: "Haiku 1 x86_64\n",
			hostname: "shredder\n", dfSize: "---------------\n", lsPath: "/bin/ls",
			hasTop: true,
		},
	}

	personas := testPersonas(t)
	for name, exp := range expects {
		t.Run(name, func(t *testing.T) {
			user := "root"
			if name == "haiku" {
				user = "user"
			}
			ts := newTestShell(t, personas[name], user)

			// Core identity, uname, hostname, uptime, echo, df|awk, ls -lh $(which ls).
			assertCmd(t, ts, name, `echo 'SSH check'`, 0, "SSH check\n", "")
			assertCmd(t, ts, name, `whoami`, 0, user+"\n", "")
			assertCmd(t, ts, name, `uname`, 0, exp.uname, "")
			assertCmd(t, ts, name, `uname -m`, 0, exp.unameM, "")
			assertCmd(t, ts, name, `uname -r`, 0, exp.unameR, "")
			assertCmd(t, ts, name, `uname -a`, 0, exp.unameA, "")
			assertCmd(t, ts, name, `uname -s -m -r 2>/dev/null`, 0, exp.unameSMR, "")
			assertCmd(t, ts, name, `hostname`, 0, exp.hostname, "")
			assertCmd(t, ts, name, `uptime`, 0, "up ", "")
			assertCmd(t, ts, name, `df -h | head -n 2 | awk 'FNR == 2 {print $2;}'`, 0, exp.dfSize, "")
			assertCmd(t, ts, name, `ls -lh $(which ls)`, 0, exp.lsPath, "")
			if ts.stderr.String() != "" {
				t.Errorf("%s: ls -lh $(which ls) unexpected stderr=%q", name, ts.stderr.String())
			}

			// Optional / platform-specific commands.
			assertPlatformOptionalCmds(t, ts, name, &exp)
			assertPlatformProcAndFiles(t, ts, name, &exp, antiVMOneLiner)
			assertPlatformCredAndPersistCmds(t, ts, name, &exp, chpasswdHeredoc, combinedSSHDrop)
		})
	}

	// Non-root unknown user ("admin") running the observed password/SSH drop probes on Debian.
	t.Run("debian-riscv-admin-nonroot", func(t *testing.T) {
		ts := newTestShell(t, personas["debian-riscv"], "admin")
		assertCmd(t, ts, "admin", chpasswdHeredoc, 0, "__RP_A__\n", "")
		// shadow's passwd exits 10 on a PAM failure, and pam_unix's
		// "Changing password for admin." goes to stdout, which |bash runs.
		assertCmd(t, ts, "admin", `echo "P@$$w0rd@123\nA6mLumnnQnvU\nA6mLumnnQnvU\n"|passwd`, 10, "", "unchanged")
		assertCmd(t, ts, "admin", `echo -e "P@$$w0rd@123\nA6mLumnnQnvU\nA6mLumnnQnvU"|passwd|bash`, 127, "", "password updated successfully")
		assertCmd(t, ts, "admin", combinedSSHDrop, 0, "", "")
		data, err := ts.fsys.ReadFile("/tmp/.ssh/authorized_keys")
		if err != nil || !strings.Contains(string(data), "mdrfckr") {
			t.Errorf("admin /tmp/.ssh/authorized_keys => %q err=%v", string(data), err)
		}
	})
}

func assertPlatformOptionalCmds(t *testing.T, ts testShell, name string, exp *platformExpect) {
	t.Helper()
	if exp.hasLscpu {
		assertCmd(t, ts, name, `lscpu | grep Model`, 0, exp.lscpuModel, "")
	} else {
		assertCmd(t, ts, name, `lscpu | grep Model`, 1, "", "")
	}
	if exp.hasTop {
		wantTop := "load average"
		if name == "haiku" {
			wantTop = "THREAD NAME" // src/bin/top.cpp's thread table header
		}
		if name == "debian-riscv" {
			// procps-ng top needs a terminal unless run in batch mode, which
			// is what bots without a pty use.
			assertCmd(t, ts, name, `top`, 1, "", "top: failed tty get")
			assertCmd(t, ts, name, `top -bn1`, 0, wantTop, "")
		} else {
			assertCmd(t, ts, name, `top`, 0, wantTop, "")
		}
		if name == "debian-riscv" && (!strings.Contains(ts.stdout.String(), "MiB Mem") || !strings.Contains(ts.stdout.String(), "PID USER")) {
			t.Errorf("debian-riscv top output missing expected procps-ng headers:\n%s", ts.stdout.String())
		}
	} else {
		assertCmd(t, ts, name, `top`, 127, "", "")
	}
	if exp.hasW {
		assertCmd(t, ts, name, `w`, 0, "up ", "")
		if name == "debian-riscv" && !strings.Contains(ts.stdout.String(), "USER     TTY") {
			t.Errorf("debian-riscv w output missing USER TTY header:\n%s", ts.stdout.String())
		}
	} else {
		assertCmd(t, ts, name, `w`, 127, "", "")
	}
	if exp.hasFree {
		assertCmd(t, ts, name, `free -m | grep Mem | awk '{print $2 ,$3, $4, $5, $6, $7}'`, 0, exp.freeMemPrefix, "")
		if ts.stdout.String() != exp.freeMemPrefix {
			t.Errorf("%s free|awk exact stdout = %q, want %q", name, ts.stdout.String(), exp.freeMemPrefix)
		}
	} else {
		assertCmd(t, ts, name, `free -m | grep Mem | awk '{print $2 ,$3, $4, $5, $6, $7}'`, 0, "", "")
	}
	if exp.hasNproc {
		assertCmd(t, ts, name, `nproc 2>/dev/null`, 0, exp.nprocWant, "")
	} else {
		assertCmd(t, ts, name, `nproc 2>/dev/null`, 127, "", "")
	}
	assertCmd(t, ts, name, `nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1`, 0, exp.gpuName, "")
	if ts.stdout.String() != exp.gpuName || ts.stderr.String() != "" {
		t.Errorf("%s nvidia-smi query => stdout=%q stderr=%q, want stdout=%q stderr=\"\"",
			name, ts.stdout.String(), ts.stderr.String(), exp.gpuName)
	}
	assertCmd(t, ts, name, `nvidia-smi -q | grep "Product Name" | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}'`, 0, strings.TrimSpace(exp.gpuName), "")
	if strings.TrimSpace(ts.stdout.String()) != strings.TrimSpace(exp.gpuName) {
		t.Errorf("%s nvidia-smi -q product name => stdout=%q, want trimmed %q",
			name, ts.stdout.String(), strings.TrimSpace(exp.gpuName))
	}
	if exp.gpuName != "" && ts.stderr.String() != "" {
		t.Errorf("%s nvidia-smi -q product name unexpected stderr=%q", name, ts.stderr.String())
	}
}

func assertPlatformProcAndFiles(t *testing.T, ts testShell, name string, exp *platformExpect, antiVMOneLiner string) {
	t.Helper()
	if exp.hasDebianVer {
		assertCmd(t, ts, name, `cat /etc/debian_version`, 0, "13.", "")
	} else {
		assertCmd(t, ts, name, `cat /etc/debian_version`, -1, "", "No such file")
	}
	if exp.hasOSRelease {
		assertCmd(t, ts, name, `cat /etc/os-release`, 0, exp.osReleaseWant, "")
		assertCmd(t, ts, name, `cat /etc/os-release 2>/dev/null`, 0, exp.osReleaseWant, "")
	} else {
		assertCmd(t, ts, name, `cat /etc/os-release 2>/dev/null`, -1, "", "")
	}
	if exp.hasLinuxProc {
		assertCmd(t, ts, name, `cat /proc/meminfo`, 0, "MemTotal:", "")
		assertCmd(t, ts, name, `cat /proc/meminfo 2>/dev/null`, 0, "MemTotal:", "")
		assertCmd(t, ts, name, `cat /proc/cpuinfo`, 0, "processor", "")
		assertCmd(t, ts, name, `cat /proc/cpuinfo 2>/dev/null`, 0, "processor", "")
		assertCmd(t, ts, name, `cat /proc/cpuinfo | grep name | wc -l`, 0, "0\n", "")
		assertCmd(t, ts, name, `cat /proc/cpuinfo | grep model | grep name | wc -l`, 0, "0\n", "")
		assertCmd(t, ts, name, `cat /proc/cpuinfo | grep name | head -n 1 | awk '{print $4,$5,$6,$7,$8,$9;}'`, 0, "", "")
		assertCmd(t, ts, name, `cat /proc/version`, 0, "Linux version 6.12.27-riscv64", "")
		assertCmd(t, ts, name, `cat /proc/version 2>/dev/null`, 0, "Linux version 6.12.27-riscv64", "")
		assertCmd(t, ts, name, `cat /proc/uptime`, 0, ".", "")
		assertCmd(t, ts, name, `cat /proc/uptime 2>/dev/null`, 0, ".", "")
		assertCmd(t, ts, name, `cat /proc/loadavg`, 0, "/", "")
		assertCmd(t, ts, name, `cat /proc/sys/kernel/hostname`, 0, "rv64-01\n", "")
		assertCmd(t, ts, name, `cat /proc/sys/kernel/osrelease`, 0, "6.12.27-riscv64\n", "")
		assertCmd(t, ts, name, antiVMOneLiner, 0, "detectvirt=none\n", "")
	} else {
		assertCmd(t, ts, name, `cat /proc/cpuinfo | grep name | wc -l`, 0, "0\n", "")
		assertCmd(t, ts, name, `cat /proc/cpuinfo | grep model | grep name | wc -l`, 0, "0\n", "")
		assertCmd(t, ts, name, `cat /proc/cpuinfo | grep name | head -n 1 | awk '{print $4,$5,$6,$7,$8,$9;}'`, 0, "", "")
		assertCmd(t, ts, name, antiVMOneLiner, 0, "dockerenv=no\n", "")
	}
}

func assertPlatformCredAndPersistCmds(t *testing.T, ts testShell, name string, exp *platformExpect, chpasswdHeredoc, combinedSSHDrop string) {
	t.Helper()
	if name == "freebsd-amd64" { // whose sh has no history option, and ends over it
		assertCmd(t, ts, name, chpasswdHeredoc, 2, "", "")
		ts.sh.Exited = false // as in the next session
	} else {
		assertCmd(t, ts, name, chpasswdHeredoc, 0, "__RP_A__\n", "")
	}
	assertCmd(t, ts, name, `echo "root:3cj7XJuuYWsQ"|chpasswd|bash`, 0, "", "")
	if exp.hasChpasswd && ts.stderr.String() != "" {
		t.Errorf("%s: chpasswd unexpected stderr=%q", name, ts.stderr.String())
	}
	if exp.hasPasswd {
		assertCmd(t, ts, name, `echo "P@$$w0rd@123\nA6mLumnnQnvU\nA6mLumnnQnvU\n"|passwd`, -1, "", "")
		wantPipeRC := 0
		if name == "freebsd-amd64" {
			// With no terminal, OpenPAM prompts on stdout, which |bash runs.
			wantPipeRC = 127
		}
		assertCmd(t, ts, name, `echo -e "P@$$w0rd@123\nA6mLumnnQnvU\nA6mLumnnQnvU"|passwd|bash`, wantPipeRC, "", "")
	}
	assertCmd(t, ts, name, `rm -rf /tmp/secure.sh; rm -rf /tmp/auth.sh; pkill -9 secure.sh; pkill -9 auth.sh; echo > /etc/hosts.deny; pkill -9 sleep;`, -1, "", "")
	assertCmd(t, ts, name, `cd ~; chattr -ia .ssh; lockr -ia .ssh`, 127, "", "lockr")
	assertCmd(t, ts, name, combinedSSHDrop, 0, "", "")
	assertCmd(t, ts, name, `crontab -l`, -1, "", "")
}

func TestVirtualProcessAndSystemdVisibilityAcrossSessions(t *testing.T) {
	personas := testPersonas(t)

	// 1. Cross-distro: background process started in one exec shell stays
	// visible in ps / pgrep / nvidia-smi in a fresh exec shell on the same IP
	// overlay, and disappears after pkill.
	for name, persona := range personas {
		t.Run("bg-proc/"+name, func(t *testing.T) {
			user := "root"
			if name == "haiku" {
				user = "user"
			}
			usr, _ := persona.LookupPersonaUser(user)
			over := vfs.NewOverlay(nil)
			newExecShell := func() testShell {
				fsys := &vfs.FS{Base: persona.Info().Base, Over: over, User: usr.Name, Group: usr.Group}
				var outBuf, errBuf bytes.Buffer
				sh := shell.New(fsys, 1200, usr.Home, persona.InitialEnv(usr.Name))
				sh.Cmds = persona.Commands()
				sh.Stdout = &outBuf
				sh.Stderr = &errBuf
				return testShell{sh: sh, fsys: fsys, stdout: &outBuf, stderr: &errBuf}
			}

			// Session 1: launch a background command.
			s1 := newExecShell()
			if err := s1.fsys.WriteFile("/tmp/xmrig", []byte("#!/bin/sh\n"), 0o755, false); err != nil {
				t.Fatalf("%s: write /tmp/xmrig: %v", name, err)
			}
			if rc := s1.sh.RunCommand(t.Context(), `nohup /tmp/xmrig -o pool.example:3333 &`); rc != 0 {
				t.Fatalf("%s: launch bg => rc=%d err=%q", name, rc, s1.stderr.String())
			}

			// Session 2 (fresh shell, same per-IP overlay): ps shows the running process.
			s2 := newExecShell()
			psCmd := "ps aux"
			if name == "haiku" {
				psCmd = "ps"
			}
			assertCmd(t, s2, name, psCmd, 0, "xmrig", "")
			if name == "freebsd-amd64" {
				assertCmd(t, s2, name, "nvidia-smi", 0, "xmrig", "")
			}
			if name != "haiku" {
				assertCmd(t, s2, name, "pgrep -f xmrig", 0, "", "")
				assertCmd(t, s2, name, "pkill xmrig", 0, "", "")

				// Session 3: process is gone after pkill.
				s3 := newExecShell()
				s3.sh.RunCommand(t.Context(), psCmd)
				if strings.Contains(s3.stdout.String(), "xmrig") {
					t.Errorf("%s: xmrig still present in ps after pkill:\n%s", name, s3.stdout.String())
				}
			}
		})
	}

	// 2. Debian: starting a dropped systemd .service unit shows it in
	// systemctl list-units, systemctl status (with Main PID), ps aux, top, and
	// pgrep across separate exec shells, and stops cleanly on systemctl stop.
	t.Run("debian-systemd-service-in-ps", func(t *testing.T) {
		persona := personas["debian-riscv"]
		usr, _ := persona.LookupPersonaUser("root")
		over := vfs.NewOverlay(nil)
		newExecShell := func() testShell {
			fsys := &vfs.FS{Base: persona.Info().Base, Over: over, User: usr.Name, Group: usr.Group}
			var outBuf, errBuf bytes.Buffer
			sh := shell.New(fsys, 1200, usr.Home, persona.InitialEnv(usr.Name))
			sh.Cmds = persona.Commands()
			sh.Stdout = &outBuf
			sh.Stderr = &errBuf
			sh.Unknown = func(_ context.Context, proc *shell.Proc) int {
				t.Errorf("unexpected LLM fallback for %q %q", proc.Path, proc.Args)
				return 99
			}
			return testShell{sh: sh, fsys: fsys, stdout: &outBuf, stderr: &errBuf}
		}

		s1 := newExecShell()
		unitBody := "[Unit]\nDescription=XMRig Worker\n[Service]\nUser=ops\nExecStart=/tmp/xmrig --coin xmr\n"
		if err := s1.fsys.WriteFile("/etc/systemd/system/xmr-worker.service", []byte(unitBody), 0o644, false); err != nil {
			t.Fatalf("write unit: %v", err)
		}
		assertCmd(t, s1, "systemd-start", `systemctl daemon-reload && systemctl enable --now xmr-worker`, 0, "Created symlink", "")

		// Fresh exec shell sees the service running in systemctl, ps aux, top, and pgrep.
		s2 := newExecShell()
		assertCmd(t, s2, "list-units", `systemctl list-units`, 0, "xmr-worker.service", "")
		assertCmd(t, s2, "status", `systemctl status xmr-worker`, 0, "Main PID:", "")
		assertCmd(t, s2, "ps-aux", `ps aux`, 0, "/tmp/xmrig --coin xmr", "")
		assertCmd(t, s2, "ps-user", `ps aux`, 0, "ops", "")
		assertCmd(t, s2, "top", `top -bn1`, 0, "xmrig", "") // exec has no terminal
		assertCmd(t, s2, "pgrep", `pgrep -f xmrig`, 0, "", "")

		// Stopping the service removes it from ps and marks status inactive.
		s3 := newExecShell()
		assertCmd(t, s3, "stop", `systemctl stop xmr-worker`, 0, "", "")
		assertCmd(t, s3, "status-stopped", `systemctl status xmr-worker`, 3, "inactive (dead)", "")
		s3.stdout.Reset()
		s3.sh.RunCommand(t.Context(), `ps aux`)
		if strings.Contains(s3.stdout.String(), "xmrig") {
			t.Errorf("xmrig still present in ps after systemctl stop:\n%s", s3.stdout.String())
		}
	})
}

func TestMinerLspciVGAAnd3DAcrossPersonas(t *testing.T) {
	const cmd = "lspci | egrep VGA && lspci | grep 3D"
	cases := []struct {
		dist       string
		wantStdout string
		wantStderr string
		forbidErr  string
		wantExit   int
	}{
		{
			dist:       "ubuntu-amd64",
			wantStdout: "VGA compatible controller: NVIDIA Corporation AD102 [GeForce RTX 4090]",
			wantStderr: "egrep: warning: egrep is obsolescent; using grep -E",
			wantExit:   1,
		},
		{
			dist:       "fedora",
			wantStdout: "VGA compatible controller: Matrox Electronics Systems Ltd. Integrated Matrox G200eW3",
			wantStderr: "egrep: warning: egrep is obsolescent; using grep -E",
			wantExit:   1,
		},
		{
			dist:       "openeuler-loongarch",
			wantStdout: "VGA compatible controller: Loongson Technology LLC 7A2000 Display Controller",
			wantStderr: "egrep: warning: egrep is obsolescent; using grep -E",
			wantExit:   1,
		},
		{
			dist:       "debian-riscv",
			wantStderr: "egrep: warning: egrep is obsolescent; using grep -E",
			wantExit:   1,
		},
		{
			dist:       "almalinux-ua",
			wantStdout: "VGA compatible controller: Matrox Electronics Systems Ltd. Integrated Matrox G200eW3",
			forbidErr:  "obsolescent",
			wantExit:   0, // grep 3D authentically matches Intel NVMe "[3DNAND, Beta Rock]"
		},
		{
			dist:       "opensuse-leap",
			wantStdout: "VGA compatible controller: Matrox Electronics Systems Ltd. MGA G200e [Pilot] ServerEngines (SEP1)",
			forbidErr:  "obsolescent",
			wantExit:   1,
		},
		{
			dist:       "astra-linux",
			wantStdout: "VGA compatible controller: ASPEED Technology, Inc. ASPEED Graphics Family",
			forbidErr:  "obsolescent",
			wantExit:   1,
		},
		{
			dist:       "redstar",
			wantStdout: "VGA compatible controller: Matrox Electronics Systems Ltd. MGA G200e [Pilot] ServerEngines (SEP1)",
			forbidErr:  "obsolescent",
			wantExit:   1,
		},
		{
			dist:       "solaris11",
			wantStderr: "lspci",
			forbidErr:  "obsolescent",
			wantExit:   1,
		},
		{
			dist:       "freebsd-amd64",
			wantStderr: "lspci",
			forbidErr:  "obsolescent",
			wantExit:   1,
		},
	}

	solarisPersona := testPersonas(t)["solaris11"]
	for _, tc := range cases {
		t.Run(tc.dist, func(t *testing.T) {
			var persona env.Persona
			var err error
			if tc.dist == "solaris11" {
				persona = solarisPersona
			} else {
				persona, err = loadSyntheticPersona(tc.dist, nil)
				if err != nil {
					t.Fatalf("loadSyntheticPersona(%q): %v", tc.dist, err)
				}
				if persona == nil {
					persona, err = buildTreePersona(tc.dist, nil, nil)
					if err != nil {
						t.Fatalf("buildTreePersona(%q): %v", tc.dist, err)
					}
				}
			}
			over := vfs.NewOverlay(nil)
			usr, _ := persona.LookupPersonaUser("root")
			if usr.Name == "" {
				usr.Name, usr.Group, usr.Home = "root", "root", "/root"
			}
			fsys := &vfs.FS{Base: persona.Info().Base, Over: over, User: usr.Name, Group: usr.Group}
			var outBuf, errBuf bytes.Buffer
			sh := shell.New(fsys, 1200, usr.Home, persona.InitialEnv(usr.Name))
			sh.Cmds = persona.Commands()
			sh.Stdout = &outBuf
			sh.Stderr = &errBuf
			sh.Unknown = func(_ context.Context, proc *shell.Proc) int {
				t.Errorf("unexpected LLM fallback on %s for %q %q", tc.dist, proc.Path, proc.Args)
				return 99
			}

			gotExit := sh.RunCommand(t.Context(), cmd)
			stdout, stderr := outBuf.String(), errBuf.String()
			if gotExit != tc.wantExit {
				t.Errorf("exit = %d, want %d (stdout=%q stderr=%q)", gotExit, tc.wantExit, stdout, stderr)
			}
			if tc.wantStdout != "" && !strings.Contains(stdout, tc.wantStdout) {
				t.Errorf("stdout missing %q:\nstdout=%q\nstderr=%q", tc.wantStdout, stdout, stderr)
			}
			if tc.wantStderr != "" && !strings.Contains(stderr, tc.wantStderr) {
				t.Errorf("stderr missing %q:\nstdout=%q\nstderr=%q", tc.wantStderr, stdout, stderr)
			}
			if tc.forbidErr != "" && strings.Contains(stderr, tc.forbidErr) {
				t.Errorf("stderr unexpectedly contained %q:\nstderr=%q", tc.forbidErr, stderr)
			}
		})
	}
}

func TestMinerGPUProbeSessionE5989733(t *testing.T) {
	type step struct {
		cmd      string
		wantOut  string
		wantErr  string
		wantExit int
	}
	suites := []struct {
		dist  string
		steps []step
	}{
		{
			dist: "ubuntu-amd64",
			steps: []step{
				{cmd: `/bin/./uname -s -v -n -r -m`, wantOut: "Linux", wantExit: 0},
				{cmd: `uptime -p`, wantOut: "up ", wantExit: 0},
				{cmd: `lspci | grep VGA | cut -f5- -d ' '`, wantOut: "NVIDIA Corporation AD102 [GeForce RTX 4090]", wantExit: 0},
				{cmd: `lspci | grep VGA -c`, wantOut: "1\n", wantExit: 0},
				{cmd: `nvidia-smi -q | grep "Product Name" | head -n 1 | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}'`, wantOut: "NVIDIA GeForce RTX 4090", wantExit: 0},
				{cmd: `lspci | grep "3D controller" | cut -f5- -d ' '`, wantOut: "", wantExit: 0},
				{cmd: `nvidia-smi -q | grep "Product Name" | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}' | grep . -c `, wantOut: "1\n", wantExit: 0},
			},
		},
		{
			dist: "endeavouros",
			steps: []step{
				{cmd: `/bin/./uname -s -v -n -r -m`, wantOut: "Linux galadriel 6.18.64-1-lts", wantExit: 0},
				{cmd: `uptime -p`, wantOut: "up ", wantExit: 0},
				{cmd: `lspci | grep VGA | cut -f5- -d ' '`, wantOut: "NVIDIA Corporation GB202GL [RTX PRO 6000 Blackwell Workstation Edition]", wantExit: 0},
				{cmd: `lspci | grep VGA -c`, wantOut: "1\n", wantExit: 0},
				{cmd: `nvidia-smi -q | grep "Product Name" | head -n 1 | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}'`, wantOut: "NVIDIA RTX PRO 6000 Blackwell Workstation Edition", wantExit: 0},
				{cmd: `lspci | grep "3D controller" | cut -f5- -d ' '`, wantOut: "", wantExit: 0},
				{cmd: `nvidia-smi -q | grep "Product Name" | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}' | grep . -c `, wantOut: "1\n", wantExit: 0},
			},
		},
		{
			dist: "fedora",
			steps: []step{
				{cmd: `/bin/./uname -s -v -n -r -m`, wantOut: "Linux", wantExit: 0},
				{cmd: `uptime -p`, wantOut: "up ", wantExit: 0},
				{cmd: `lspci | grep VGA | cut -f5- -d ' '`, wantOut: "Matrox Electronics Systems Ltd. Integrated Matrox G200eW3", wantExit: 0},
				{cmd: `lspci | grep VGA -c`, wantOut: "1\n", wantExit: 0},
				{cmd: `nvidia-smi -q | grep "Product Name" | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}' | grep . -c `, wantOut: "0\n", wantErr: "nvidia-smi", wantExit: 1},
			},
		},
		{
			dist: "debian-amd64",
			steps: []step{
				{cmd: `/bin/./uname -s -v -n -r -m`, wantOut: "Linux gandalf 7.2.12+deb14-amd64", wantExit: 0},
				{cmd: `uptime -p`, wantOut: "up ", wantExit: 0},
				{cmd: `lspci | grep VGA | cut -f5- -d ' '`, wantOut: "NVIDIA Corporation GM204 [GeForce GTX 970]", wantExit: 0},
				{cmd: `lspci | grep VGA -c`, wantOut: "1\n", wantExit: 0},
				{cmd: `nvidia-smi -q | grep "Product Name" | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}' | grep . -c `, wantOut: "0\n", wantErr: "nvidia-smi", wantExit: 1},
			},
		},
		{
			dist: "freebsd-amd64",
			steps: []step{
				{cmd: `uptime -p`, wantErr: "illegal option -- p", wantExit: 1},
				{cmd: `nvidia-smi -q | grep "Product Name" | awk '{print $4, $5, $6, $7, $8, $9, $10, $11}' | grep . -c `, wantOut: "0\n", wantErr: "nvidia-smi", wantExit: 1},
			},
		},
		{
			dist: "solaris11",
			steps: []step{
				{cmd: `/bin/./uname -s -v -n -r -m`, wantOut: "SunOS sparky-t4 5.11 11.2 sun4v", wantExit: 0},
				{cmd: `uptime -p`, wantErr: "illegal option -- p", wantExit: 1},
				{cmd: `lspci | grep VGA -c`, wantOut: "0\n", wantErr: "lspci", wantExit: 1},
			},
		},
		{
			dist: "redstar",
			steps: []step{
				{cmd: `/bin/./uname -s -v -n -r -m`, wantOut: "Linux", wantExit: 0},
				// procps 3.2.8 uptime has no getopt; anything but -V prints its usage.
				{cmd: `uptime -p`, wantErr: "usage: uptime [-V]\n    -V    display version\n", wantExit: 1},
				{cmd: `lspci | grep VGA | cut -f5- -d ' '`, wantOut: "Matrox Electronics Systems Ltd. MGA G200e [Pilot] ServerEngines (SEP1) (rev 02)\n", wantExit: 0},
				{cmd: `lspci | grep VGA -c`, wantOut: "1\n", wantExit: 0},
			},
		},
	}

	solarisPersona := testPersonas(t)["solaris11"]
	for _, suite := range suites {
		t.Run(suite.dist, func(t *testing.T) {
			var persona env.Persona
			var err error
			if suite.dist == "solaris11" {
				persona = solarisPersona
			} else {
				persona, err = loadSyntheticPersona(suite.dist, nil)
				if err != nil {
					t.Fatalf("loadSyntheticPersona(%q): %v", suite.dist, err)
				}
				if persona == nil {
					persona, err = buildTreePersona(suite.dist, nil, nil)
					if err != nil {
						t.Fatalf("buildTreePersona(%q): %v", suite.dist, err)
					}
				}
			}
			over := vfs.NewOverlay(nil)
			usr, _ := persona.LookupPersonaUser("root")
			if usr.Name == "" {
				usr.Name, usr.Group, usr.Home = "root", "root", "/root"
			}
			for _, stp := range suite.steps {
				fsys := &vfs.FS{Base: persona.Info().Base, Over: over, User: usr.Name, Group: usr.Group}
				var outBuf, errBuf bytes.Buffer
				sh := shell.New(fsys, 1200, usr.Home, persona.InitialEnv(usr.Name))
				sh.Cmds = persona.Commands()
				sh.Stdout = &outBuf
				sh.Stderr = &errBuf
				sh.Unknown = func(_ context.Context, proc *shell.Proc) int {
					t.Errorf("unexpected LLM fallback on %s for %q %q", suite.dist, proc.Path, proc.Args)
					return 99
				}
				gotExit := sh.RunCommand(t.Context(), stp.cmd)
				stdout, stderr := outBuf.String(), errBuf.String()
				if gotExit != stp.wantExit {
					t.Errorf("%s [%s]: exit=%d want %d (stdout=%q stderr=%q)", suite.dist, stp.cmd, gotExit, stp.wantExit, stdout, stderr)
				}
				if stp.wantOut != "" && !strings.Contains(stdout, stp.wantOut) {
					t.Errorf("%s [%s]: stdout=%q missing %q (stderr=%q)", suite.dist, stp.cmd, stdout, stp.wantOut, stderr)
				}
				if stp.wantErr != "" && !strings.Contains(stderr, stp.wantErr) {
					t.Errorf("%s [%s]: stderr=%q missing %q", suite.dist, stp.cmd, stderr, stp.wantErr)
				}
			}
		})
	}
}
