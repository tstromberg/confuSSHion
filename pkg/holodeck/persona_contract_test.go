package holodeck

import (
	"bytes"
	"context"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/aix73"
	"github.com/tstromberg/confuSSHion/pkg/env/almalinux"
	"github.com/tstromberg/confuSSHion/pkg/env/astralinux"
	"github.com/tstromberg/confuSSHion/pkg/env/debianamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/debianriscv"
	"github.com/tstromberg/confuSSHion/pkg/env/dragonflybsd"
	"github.com/tstromberg/confuSSHion/pkg/env/endeavouros"
	"github.com/tstromberg/confuSSHion/pkg/env/fedora"
	"github.com/tstromberg/confuSSHion/pkg/env/freebsdamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/haiku"
	"github.com/tstromberg/confuSSHion/pkg/env/hurd"
	"github.com/tstromberg/confuSSHion/pkg/env/irix"
	"github.com/tstromberg/confuSSHion/pkg/env/macos"
	"github.com/tstromberg/confuSSHion/pkg/env/netbsdvax"
	"github.com/tstromberg/confuSSHion/pkg/env/nextstep"
	"github.com/tstromberg/confuSSHion/pkg/env/nixos"
	"github.com/tstromberg/confuSSHion/pkg/env/openbsdarm64"
	"github.com/tstromberg/confuSSHion/pkg/env/openeuler"
	"github.com/tstromberg/confuSSHion/pkg/env/opensuse"
	"github.com/tstromberg/confuSSHion/pkg/env/openwrt"
	"github.com/tstromberg/confuSSHion/pkg/env/raspios"
	"github.com/tstromberg/confuSSHion/pkg/env/redstar"
	"github.com/tstromberg/confuSSHion/pkg/env/rhapsody"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/env/ubuntuamd64"
	"github.com/tstromberg/confuSSHion/pkg/env/ultrix"
	"github.com/tstromberg/confuSSHion/pkg/env/unicos"
	"github.com/tstromberg/confuSSHion/pkg/env/unixware"
	"github.com/tstromberg/confuSSHion/pkg/env/wolfi"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// TestPersonaContracts enforces cross-command and VFS consistency invariants
// across all major Linux, BSD, and Unix personas so regressions cannot creep back in.
func TestPersonaContracts(t *testing.T) {
	must := func(p env.Persona, err error) env.Persona {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	solBase := map[string]*vfs.Node{
		"/":                 {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr":              {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin":          {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root"},
		"/usr/bin/uname":    {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
		"/usr/bin/id":       {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
		"/usr/bin/hostname": {Mode: 0o755, Owner: "root", Group: "root", Size: 64},
	}
	type entry struct {
		name      string
		p         env.Persona
		linux     bool
		mountFile string // expected mount table path, e.g. /etc/fstab, /etc/vfstab, /etc/filesystems, or ""
		rootUser  string // defaults to "root"
	}
	personas := []entry{
		{"almalinux", must(almalinux.New(nil, almalinux.Config{})), true, "/etc/fstab", "root"},
		{"astralinux", must(astralinux.New(nil, astralinux.Config{})), true, "/etc/fstab", "root"},
		{"debianamd64", must(debianamd64.New(nil, debianamd64.Config{})), true, "/etc/fstab", "root"},
		{"debianriscv", must(debianriscv.New(nil, debianriscv.Config{})), true, "/etc/fstab", "root"},
		{"endeavouros", must(endeavouros.New(nil, endeavouros.Config{})), true, "/etc/fstab", "root"},
		{"fedora", must(fedora.New(nil, fedora.Config{})), true, "/etc/fstab", "root"},
		{"nixos", must(nixos.New(nil, nixos.Config{})), true, "/etc/fstab", "root"},
		{"openeuler", must(openeuler.New(nil, openeuler.Config{})), true, "/etc/fstab", "root"},
		{"opensuse", must(opensuse.New(nil, opensuse.Config{})), true, "/etc/fstab", "root"},
		{"openwrt", must(openwrt.New(nil, openwrt.Config{})), true, "", "root"},
		{"raspios", must(raspios.New(nil, raspios.Config{})), true, "/etc/fstab", "root"},
		{"redstar", must(redstar.New(nil, redstar.Config{})), true, "/etc/fstab", "root"},
		{"ubuntuamd64", must(ubuntuamd64.New(nil, ubuntuamd64.Config{})), true, "/etc/fstab", "root"},
		{"wolfi", must(wolfi.New(nil, wolfi.Config{})), true, "", "root"},
		{"dragonflybsd", must(dragonflybsd.New(nil, dragonflybsd.Config{})), false, "/etc/fstab", "root"},
		{"freebsdamd64", must(freebsdamd64.New(nil, freebsdamd64.Config{})), false, "/etc/fstab", "root"},
		{"netbsdvax", must(netbsdvax.New(nil, netbsdvax.Config{})), false, "/etc/fstab", "root"},
		{"openbsdarm64", must(openbsdarm64.New(nil, openbsdarm64.Config{})), false, "/etc/fstab", "root"},
		{"aix73", must(aix73.New(nil, aix73.Config{})), false, "/etc/filesystems", "root"},
		{"solaris11", must(solaris11.New(solBase, solaris11.Config{})), false, "/etc/vfstab", "root"},
		{"macos", must(macos.New(nil, macos.Config{})), false, "", "root"},
		{"irix", must(irix.New(nil, irix.Config{})), false, "/etc/fstab", "root"},
		{"nextstep", must(nextstep.New(nil, nextstep.Config{})), false, "/etc/fstab", "root"},
		{"rhapsody", must(rhapsody.New(nil, rhapsody.Config{})), false, "/etc/fstab", "root"},
		{"unixware", must(unixware.New(nil, unixware.Config{})), false, "/etc/vfstab", "root"},
		{"ultrix", must(ultrix.New(nil, ultrix.Config{})), false, "/etc/fstab", "root"},
		{"unicos", must(unicos.New(nil, unicos.Config{})), false, "/etc/fstab", "root"},
		{"haiku", must(haiku.New(nil, haiku.Config{})), false, "", "user"},
		{"hurd", must(hurd.New(nil, hurd.Config{})), false, "/etc/fstab", "root"},
	}

	pidRe := regexp.MustCompile(`pid=(\d+)`)

	for _, tc := range personas {
		t.Run(tc.name, func(t *testing.T) {
			info := tc.p.Info()
			rootFS := &vfs.FS{Base: info.Base, Over: vfs.NewOverlay(nil), User: tc.rootUser, Group: tc.rootUser}
			var outBuf, errBuf bytes.Buffer
			home := "/root"
			if u, ok := tc.p.LookupPersonaUser(tc.rootUser); ok && u.Home != "" {
				home = u.Home
			}
			sh := shell.New(rootFS, 1200, home, tc.p.InitialEnv(tc.rootUser))
			sh.Cmds = tc.p.Commands()
			sh.Stdout = &outBuf
			sh.Stderr = &errBuf
			run := func(s *shell.Shell, ob, eb *bytes.Buffer, cmd string) (int, string, string) {
				ob.Reset()
				eb.Reset()
				rc := s.RunCommand(context.Background(), cmd)
				return rc, ob.String(), eb.String()
			}

			// 1. Mount table exists when expected for the OS family.
			if tc.mountFile != "" {
				if _, err := rootFS.Stat(tc.mountFile); err != nil {
					t.Errorf("missing %s: %v", tc.mountFile, err)
				}
			}

			// 2. uname -s succeeds and returns non-empty output.
			if rc, unameOut, errOut := run(sh, &outBuf, &errBuf, "uname -s"); rc != 0 || strings.TrimSpace(unameOut) == "" {
				t.Errorf("uname -s => rc=%d out=%q err=%q", rc, unameOut, errOut)
			}

			// 3. id succeeds and reports uid=0 for superuser.
			if rc, idOut, errOut := run(sh, &outBuf, &errBuf, "id"); rc != 0 || !strings.Contains(idOut, "uid=0(") {
				t.Errorf("id => rc=%d out=%q err=%q, want uid=0(", rc, idOut, errOut)
			}

			// 4. hostname matches info.Hostname (exact or FQDN prefix, as BSDs use FQDN).
			if rc, hostOut, errOut := run(sh, &outBuf, &errBuf, "hostname"); rc != 0 {
				t.Errorf("hostname => rc=%d out=%q err=%q", rc, hostOut, errOut)
			} else {
				got := strings.TrimSpace(hostOut)
				if got != info.Hostname && !strings.HasPrefix(got, info.Hostname+".") {
					t.Errorf("hostname => %q, want %q or %q.*", got, info.Hostname, info.Hostname)
				}
			}

			if !tc.linux {
				return
			}

			// 5. dmesg BIOS version matches /sys/class/dmi/id/bios_version when both exist.
			if biosRaw, err := rootFS.ReadFile("/sys/class/dmi/id/bios_version"); err == nil {
				biosVer := strings.TrimSpace(string(biosRaw))
				if biosVer != "" {
					if rc, dmesgOut, _ := run(sh, &outBuf, &errBuf, "dmesg"); rc == 0 && strings.Contains(dmesgOut, "BIOS ") {
						if !strings.Contains(dmesgOut, "BIOS "+biosVer) {
							t.Errorf("dmesg BIOS version does not match /sys/class/dmi/id/bios_version (%q)", biosVer)
						}
					}
				}
			}

			// 6. Interface names reported by ip addr match /sys/class/net/* (excluding lo/docker0/wlan0).
			if netDirs, err := rootFS.ReadDir("/sys/class/net"); err == nil {
				if rc, ipOut, _ := run(sh, &outBuf, &errBuf, "ip addr"); rc == 0 {
					for _, dev := range netDirs {
						if dev == "lo" || dev == "docker0" || dev == "wlan0" || strings.HasPrefix(dev, "veth") {
							continue
						}
						if !strings.Contains(ipOut, dev+":") {
							t.Errorf("/sys/class/net/%s not shown in ip addr:\n%s", dev, ipOut)
						}
					}
				}
			}

			// 7. Every listener PID in ss -tlnp exists in ps -e.
			if rc, ssOut, _ := run(sh, &outBuf, &errBuf, "ss -tlnp"); rc == 0 {
				_, psOut, _ := run(sh, &outBuf, &errBuf, "ps -e")
				for _, m := range pidRe.FindAllStringSubmatch(ssOut, -1) {
					pid := m[1]
					if !strings.Contains(psOut, " "+pid+" ") && !strings.HasPrefix(psOut, pid+" ") && !strings.Contains(psOut, "\n"+pid+" ") && !strings.Contains(psOut, "\n "+pid+" ") && !strings.Contains(psOut, "\n  "+pid+" ") {
						t.Errorf("ss -tlnp references PID %s not present in ps -e", pid)
					}
				}
			}

			// 8. Non-root umount is denied (exit != 0) when umount is registered.
			if _, hasUmount := sh.Cmds["/usr/bin/umount"]; hasUmount {
				nrFS := &vfs.FS{Base: info.Base, Over: vfs.NewOverlay(nil), User: "nobody", Group: "nobody"}
				var nrOut, nrErr bytes.Buffer
				nrSh := shell.New(nrFS, 1201, "/tmp", tc.p.InitialEnv("nobody"))
				nrSh.Cmds = tc.p.Commands()
				nrSh.Stdout = &nrOut
				nrSh.Stderr = &nrErr
				if rc, _, _ := run(nrSh, &nrOut, &nrErr, "umount /"); rc == 0 {
					t.Errorf("non-root umount / unexpectedly succeeded")
				}
			}
		})
	}
}
