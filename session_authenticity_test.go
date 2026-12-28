package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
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
	"github.com/tstromberg/confuSSHion/pkg/env/macos"
	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
	"github.com/tstromberg/confuSSHion/pkg/env/openbsdarm64"
	"github.com/tstromberg/confuSSHion/pkg/env/openeuler"
	"github.com/tstromberg/confuSSHion/pkg/env/opensuse"
	"github.com/tstromberg/confuSSHion/pkg/env/raspios"
	"github.com/tstromberg/confuSSHion/pkg/env/redstar"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/ultrix"
	"github.com/tstromberg/confuSSHion/pkg/env/unixware"
	"github.com/tstromberg/confuSSHion/pkg/env/workstation"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

type stubTTY struct{}

func (stubTTY) ReadLine() (string, error)             { return "", nil }
func (stubTTY) ReadPassword(_ string) (string, error) { return "", nil }
func (stubTTY) SetPrompt(_ string)                    {}

func TestPersonaMountWritePermissions(t *testing.T) {
	cases := []struct {
		dist, user, path string
		want             error
	}{
		{"netlink-gpon", "root", "/etc/.probe", vfs.ErrReadOnly},
		{"netlink-gpon", "nobody", "/usr/.probe", vfs.ErrReadOnly},
		{"netlink-gpon", "root", "/tmp/.probe", nil},
		{"netlink-gpon", "nobody", "/tmp/.probe", nil},
		{"netlink-gpon", "root", "/var/config/.probe", nil},
		{"netlink-gpon", "nobody", "/var/config/.probe", vfs.ErrPerm},
		{"netlink-gpon", "root", "/var/tmp/.probe", vfs.ErrNotExist},
		{"netlink-gpon", "root", "/dev/null", nil},
		{"hisilicon-dvr", "root", "/etc/.probe", vfs.ErrReadOnly},
		{"hisilicon-dvr", "root", "/tmp/.probe", nil},
		{"openwrt", "root", "/rom/.probe", vfs.ErrReadOnly},
		{"openwrt", "root", "/etc/.probe", nil},
		{"nixos", "root", "/nix/store/.probe", vfs.ErrReadOnly},
		{"nixos", "root", "/nix/var/.probe", nil},
		{"wolfi", "root", "/sys/.probe", vfs.ErrReadOnly},
		{"wolfi", "root", "/run/secrets/kubernetes.io/serviceaccount/.probe", vfs.ErrReadOnly},
		{"wolfi", "root", "/run/.probe", nil},
		{"haiku", "root", "/bin/.probe", vfs.ErrReadOnly},
		{"haiku", "root", "/boot/home/config/lib/.probe", vfs.ErrReadOnly},
		{"haiku", "root", "/etc/.probe", nil},
		{"haiku", "root", "/tmp/.probe", nil},
		{"macos", "root", "/.probe", vfs.ErrReadOnly},
		{"macos", "root", "/usr/bin/.probe", vfs.ErrReadOnly},
		{"macos", "root", "/tmp/.probe", nil},
		{"macos", "root", "/System/Volumes/Data/Users/Shared/.probe", nil},
		{"freebsd-amd64", "root", "/usr/local/bastille/jails/bots/root/.bastille/.probe", vfs.ErrReadOnly},
		{"freebsd-amd64", "root", "/usr/local/bastille/jails/bots/root/.probe", nil},
	}
	for _, tc := range cases {
		t.Run(tc.dist+"/"+tc.user+tc.path, func(t *testing.T) {
			p, err := loadSyntheticPersona(tc.dist, nil)
			if err == nil && p == nil {
				p, err = buildTreePersona(tc.dist, nil, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			fsys := &vfs.FS{Base: p.Info().Base, Over: vfs.NewOverlay(nil), User: tc.user, Group: tc.user}
			if got := fsys.WriteFile(tc.path, []byte("probe"), 0o644, false); !errors.Is(got, tc.want) {
				t.Errorf("write = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestSessionAuthenticityScenario replays the interactive inspection sequence
// (w, ps x, ps aux, entry-aware shared-port daemon visibility, sleep infinity
// CPU realism) across simulated POSIX environments as dynamic non-root user y.
func TestSessionAuthenticityScenario(t *testing.T) {
	must := func(p env.Persona, err error) env.Persona {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	root := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}}

	cases := []struct {
		name           string
		p              env.Persona
		forbidInPsX    []string
		sharedPort8080 bool
		hasSleepDocker bool
	}{
		{"opensuse-leap", must(opensuse.New(nil, opensuse.Config{})), []string{"systemd", "kthreadd", "dockerd", "postgres", "kestra", "geoserver"}, true, true},
		{"almalinux-ua", must(almalinux.New(nil, almalinux.Config{})), []string{"systemd", "kthreadd", "dockerd", "postmaster", "kestra"}, true, true},
		{"astra-linux", must(astralinux.New(nil, astralinux.Config{})), []string{"systemd", "kthreadd", "dockerd", "postgres", "kestra"}, true, true},
		{"openeuler-loongarch", must(openeuler.New(nil, openeuler.Config{})), []string{"systemd", "kthreadd", "dockerd", "postmaster", "kestra"}, true, true},
		{"fedora", must(fedora.New(nil, fedora.Config{})), []string{"systemd", "kthreadd", "dockerd", "postmaster", "kestra"}, true, false},
		{"ubuntu-amd64", must(ubuntuamd64.New(nil, ubuntuamd64.Config{})), []string{"/sbin/init", "systemd-", "kthreadd", "dockerd", "postgres", "kestra"}, true, false},
		{"debian-riscv", must(debianriscv.New(nil, debianriscv.Config{})), []string{"systemd", "kthreadd", "dockerd", "postgres", "kestra"}, true, false},
		{"raspios", must(raspios.New(nil, raspios.Config{})), []string{"systemd", "kthreadd", "dockerd", "postgres", "kestra"}, true, false},
		{"redstar-os", must(redstar.New(nil, redstar.Config{})), []string{"/sbin/init", "kthreadd", "postmaster", "geoserver"}, false, false},
		{"freebsd-amd64", must(freebsdamd64.New(nil, freebsdamd64.Config{})), []string{"/sbin/init", "kestra", "geoserver"}, true, false},
		{"openbsd-arm64", must(openbsdarm64.New(nil, openbsdarm64.Config{})), []string{"/sbin/init", "kestra", "geoserver"}, true, false},
		{"dragonflybsd", must(dragonflybsd.New(nil, dragonflybsd.Config{})), []string{"/sbin/init", "kestra", "geoserver"}, true, false},
		{"netbsd-vax", must(netbsdvax.New(root, netbsdvax.Config{})), []string{"/sbin/init", "syslogd"}, false, false},
		{"macos", must(macos.New(root, workstation.Config{})), []string{"/sbin/launchd", "syslogd"}, false, false},
		{"solaris11", buildTestSolaris(t), []string{"/sbin/init", "/usr/lib/ssh/sshd", "metabase"}, false, false},
		{"aix73", must(aix73.New(root, aix73.Config{})), []string{"/etc/init", "syslogd", "kestra"}, true, false},
		{"ultrix", must(ultrix.New(root, ultrix.Config{})), []string{"/etc/init", "/etc/syslogd"}, false, false},
		{"unixware", must(unixware.New(root, unixware.Config{})), []string{"/sbin/init", "vxconfigd"}, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ov := vfs.NewOverlay(nil)
			fsys := &vfs.FS{Base: tc.p.Info().Base, Over: ov, User: "y", Group: "users"}
			fsys.SetMeta(env.MetaService, "ssh")

			run := func(cmd string) string {
				var out, errOut bytes.Buffer
				sh := shell.New(fsys, 14820, "/tmp", tc.p.InitialEnv("y"))
				sh.Cmds = tc.p.Commands()
				sh.Stdout, sh.Stderr = &out, &errOut
				sh.TTY = stubTTY{}
				sh.RunCommand(context.Background(), cmd)
				return out.String() + errOut.String()
			}

			// 1. ps x as non-root user y must never leak root/kernel/system daemons.
			psX := run("ps x")
			for _, bad := range tc.forbidInPsX {
				if strings.Contains(psX, bad) {
					t.Errorf("ps x as y leaked root/system daemon %q:\n%s", bad, psX)
				}
			}

			// 2. Shared port 8080 (kestra vs geoserver): SSH shows kestra only;
			//    entering via geoserver switches ps aux to geoserver only.
			if tc.sharedPort8080 {
				psAll := run("ps aux")
				if strings.Contains(psAll, "geoserver") && strings.Contains(psAll, "kestra") {
					t.Errorf("SSH ps aux showed both port-8080 sharers (kestra and geoserver):\n%s", psAll)
				}
				if !strings.Contains(psAll, "kestra") {
					t.Errorf("SSH ps aux missing primary port-8080 daemon kestra:\n%s", psAll)
				}

				fsys.SetMeta(env.MetaEntryApp, "geoserver")
				psGeo := run("ps aux")
				if !strings.Contains(psGeo, "geoserver") || strings.Contains(psGeo, "kestra") {
					t.Errorf("GeoServer-entry ps aux want geoserver and no kestra:\n%s", psGeo)
				}
				fsys.SetMeta(env.MetaEntryApp, "")
			}

			// 3. Idle /bin/sleep infinity container must have 0:00 CPU time, not Sl / 198:36.
			if tc.hasSleepDocker {
				psAll := run("ps aux")
				for line := range strings.Lines(psAll) {
					if !strings.Contains(line, "/bin/sleep infinity") {
						continue
					}
					if !strings.Contains(line, " 0:00 ") {
						t.Errorf("/bin/sleep infinity should have 0:00 CPU time, got: %s", strings.TrimSpace(line))
					}
					if strings.Contains(line, " Sl ") {
						t.Errorf("/bin/sleep infinity should not be multi-threaded Sl, got: %s", strings.TrimSpace(line))
					}
				}
			}
		})
	}
}

// TestCrossPersonaAccuracyAudit verifies across all GNU/Linux, BSD, and BusyBox
// personas that coreutils/grep error messages match the host OS (never leaking
// Solaris phrasing), crontab writes to the OS's authentic spool directory, and
// non-ext4/NVMe Linux personas never leak jbd2/sda2-8 in top.
func TestCrossPersonaAccuracyAudit(t *testing.T) {
	must := func(p env.Persona, err error) env.Persona {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	root := map[string]*vfs.Node{"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"}}

	cases := []struct {
		name           string
		p              env.Persona
		wantMvErr      string
		wantRmdirErr   string
		wantGrepErr    string
		wantCronPath   string
		wantEtcCrontab bool
		forbidTop      []string
	}{
		{"opensuse-leap", must(opensuse.New(nil, opensuse.Config{})), "mv: cannot stat '/no/src': No such file or directory", "rmdir: failed to remove '/no/dir': No such file or directory", "grep: /no/file: No such file or directory", "/var/spool/cron/tabs/root", true, []string{"jbd2/sda2-8"}},
		{"almalinux-ua", must(almalinux.New(nil, almalinux.Config{})), "mv: cannot stat '/no/src': No such file or directory", "rmdir: failed to remove '/no/dir': No such file or directory", "grep: /no/file: No such file or directory", "/var/spool/cron/root", true, []string{"jbd2/sda2-8"}},
		{"fedora", must(fedora.New(nil, fedora.Config{})), "mv: cannot stat '/no/src': No such file or directory", "rmdir: failed to remove '/no/dir': No such file or directory", "grep: /no/file: No such file or directory", "/var/spool/cron/root", true, []string{"jbd2/sda2-8"}},
		{"openeuler-loongarch", must(openeuler.New(nil, openeuler.Config{})), "mv: cannot stat '/no/src': No such file or directory", "rmdir: failed to remove '/no/dir': No such file or directory", "grep: /no/file: No such file or directory", "/var/spool/cron/root", true, []string{"jbd2/sda2-8"}},
		{"astra-linux", must(astralinux.New(nil, astralinux.Config{})), "mv: cannot stat '/no/src': No such file or directory", "rmdir: failed to remove '/no/dir': No such file or directory", "grep: /no/file: No such file or directory", "/var/spool/cron/crontabs/root", true, []string{"jbd2/sda2-8"}},
		{"ubuntu-amd64", must(ubuntuamd64.New(nil, ubuntuamd64.Config{})), "mv: cannot stat '/no/src': No such file or directory", "rmdir: failed to remove '/no/dir': No such file or directory", "grep: /no/file: No such file or directory", "/var/spool/cron/crontabs/root", true, nil},
		{"debian-riscv", must(debianriscv.New(nil, debianriscv.Config{})), "mv: cannot stat '/no/src': No such file or directory", "rmdir: failed to remove '/no/dir': No such file or directory", "grep: /no/file: No such file or directory", "/var/spool/cron/crontabs/root", true, nil},
		{"raspios", must(raspios.New(nil, raspios.Config{})), "mv: cannot stat '/no/src': No such file or directory", "rmdir: failed to remove '/no/dir': No such file or directory", "grep: /no/file: No such file or directory", "/var/spool/cron/crontabs/root", true, nil},
		{"redstar-os", must(redstar.New(nil, redstar.Config{})), "mv: cannot stat '/no/src': No such file or directory", "rmdir: failed to remove '/no/dir': No such file or directory", "grep: /no/file: No such file or directory", "/var/spool/cron/root", true, nil},
		{"freebsd-amd64", must(freebsdamd64.New(nil, freebsdamd64.Config{})), "mv: rename /no/src to /tmp/dst: No such file or directory", "rmdir: /no/dir: No such file or directory", "grep: /no/file: No such file or directory", "/var/cron/tabs/root", true, nil},
		{"openbsd-arm64", must(openbsdarm64.New(nil, openbsdarm64.Config{})), "mv: rename /no/src to /tmp/dst: No such file or directory", "rmdir: /no/dir: No such file or directory", "grep: /no/file: No such file or directory", "/var/cron/tabs/root", false, nil},
		{"dragonflybsd", must(dragonflybsd.New(nil, dragonflybsd.Config{})), "mv: rename /no/src to /tmp/dst: No such file or directory", "rmdir: /no/dir: No such file or directory", "grep: /no/file: No such file or directory", "/var/cron/tabs/root", true, nil},
		{"netbsd-vax", must(netbsdvax.New(root, netbsdvax.Config{})), "mv: rename /no/src to /tmp/dst: No such file or directory", "rmdir: /no/dir: No such file or directory", "grep: /no/file: No such file or directory", "/var/cron/tabs/root", false, nil},
		{"macos", must(macos.New(root, workstation.Config{})), "mv: rename /no/src to /tmp/dst: No such file or directory", "rmdir: /no/dir: No such file or directory", "grep: /no/file: No such file or directory", "/usr/lib/cron/tabs/root", false, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsys := &vfs.FS{Base: tc.p.Info().Base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			run := func(cmd string) (string, string, int) {
				var out, errOut bytes.Buffer
				sh := shell.New(fsys, 14820, "/root", tc.p.InitialEnv("root"))
				sh.Cmds = tc.p.Commands()
				sh.Stdout, sh.Stderr = &out, &errOut
				code := sh.RunCommand(t.Context(), cmd)
				return out.String(), errOut.String(), code
			}

			if _, errStr, rc := run("mv /no/src /tmp/dst"); rc != 1 || !strings.Contains(errStr, tc.wantMvErr) {
				t.Errorf("mv = (rc=%d, err=%q), want rc=1 err=%q", rc, errStr, tc.wantMvErr)
			}
			if _, errStr, rc := run("rmdir /no/dir"); rc != 1 || !strings.Contains(errStr, tc.wantRmdirErr) {
				t.Errorf("rmdir = (rc=%d, err=%q), want rc=1 err=%q", rc, errStr, tc.wantRmdirErr)
			}
			if _, errStr, _ := run("grep foo /no/file"); !strings.Contains(errStr, tc.wantGrepErr) {
				t.Errorf("grep = %q, want %q", errStr, tc.wantGrepErr)
			}
			if tc.wantEtcCrontab {
				if _, err := fsys.Stat("/etc/crontab"); err != nil {
					t.Errorf("missing /etc/crontab: %v", err)
				}
			}
			if tc.wantCronPath != "" {
				if _, errStr, rc := run("echo '0 * * * * /bin/true' | crontab -"); rc != 0 || errStr != "" {
					t.Errorf("crontab install failed: rc=%d err=%q", rc, errStr)
				} else if _, err := fsys.Stat(tc.wantCronPath); err != nil {
					t.Errorf("crontab did not write expected spool %s: %v", tc.wantCronPath, err)
				}
			}
			if len(tc.forbidTop) > 0 {
				topOut, _, rc := run("top -bn1")
				if rc != 0 {
					t.Errorf("top -bn1 failed: rc=%d", rc)
				}
				for _, bad := range tc.forbidTop {
					if strings.Contains(topOut, bad) {
						t.Errorf("top -bn1 leaked %q", bad)
					}
				}
			}
		})
	}
}
