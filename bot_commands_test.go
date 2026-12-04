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
		"/tmp":         {Mode: fs.ModeDir | fs.ModeSticky | 0o777, Owner: "root", Group: "sys", Size: 512},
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
		"/usr/bin/sudo", "/usr/bin/pfexec", "/usr/bin/crontab",
		"/usr/bin/setsid", "/usr/bin/nice", "/usr/bin/timeout",
		"/usr/bin/screen", "/usr/bin/tmux", "/usr/bin/unzip", "/usr/bin/scanpci",
		"/usr/sbin/ipfstat", "/usr/sbin/ipf",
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

			// Piped crontab installation and read-back.
			ts.stdout.Reset()
			if rc := ts.sh.RunCommand(t.Context(),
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
