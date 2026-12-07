package livedin

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/dragonflybsd"
	"github.com/tstromberg/confuSSHion/pkg/env/hurd"
	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// walk logs in to a seeded persona as root and checks that each command's
// output contains what an intruder poking around would expect to find.
func walk(t *testing.T, info env.Info, cmds map[string]shell.Command, envv map[string]string, home, group string, want map[string]string) {
	t.Helper()
	base := SeedBaseAt(info, time.Now().UTC())
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: group}
	var out, errOut bytes.Buffer
	sh := shell.New(fsys, 1200, home, envv)
	sh.Cmds = cmds
	sh.Stdout, sh.Stderr = &out, &errOut
	sh.Unknown = func(_ context.Context, p *shell.Proc) int {
		t.Errorf("unexpected fallback for %q", p.Path)
		return 127
	}
	for cmd, w := range want {
		out.Reset()
		errOut.Reset()
		if rc := sh.RunCommand(t.Context(), cmd); rc != 0 {
			t.Errorf("%s: exit %d: %s", cmd, rc, errOut.String())
		}
		if !strings.Contains(out.String(), w) {
			t.Errorf("%s = %q, want %q", cmd, out.String(), w)
		}
	}
}

func TestDragonFlyBSDWalk(t *testing.T) {
	e, err := dragonflybsd.New(nil, dragonflybsd.Config{})
	if err != nil {
		t.Fatal(err)
	}
	walk(t, e.Info(), e.Commands(), e.InitialEnv("root"), "/root", "wheel", map[string]string{
		"tail -n 1 /root/.history":             "mail\n",
		"cat /root/.cshrc":                     "set prompt",
		"cat /root/bin/h2snap.sh":              "hammer2 snapshot",
		"grep h2snap /var/log/cron":            "/root/bin/h2snap.sh",
		"grep -c BUILD /etc/fstab":             "1",
		"cat /home/dillon/hammer2-notes.txt":   "BUILD PFS",
		"cat /home/dillon/.history":            "hammer2 bulkfree",
		"cat /home/deploy/deploy-opsportal.sh": "service opsportal restart",
		"head -n 3 /var/mail/root":             "daily run output",
		"grep igb1 /etc/rc.conf":               "backup VLAN",
		"ifconfig":                             "igb1",
		"ls /var/backups":                      "hammer_meta.sql.gz",
		"cat /etc/fstab.20261012":              "BUILD PFS",
		"grep opsportal /var/log/messages":     "service opsportal restart",
		"service -e":                           "/usr/local/etc/rc.d/opsportal",
		"hammer2 pfs-list":                     "SNAPSHOT",
	})
}

func TestHurdWalk(t *testing.T) {
	e, err := hurd.New(nil, hurd.Config{})
	if err != nil {
		t.Fatal(err)
	}
	walk(t, e.Info(), e.Commands(), e.InitialEnv("root"), "/root", "root", map[string]string{
		"tail -n 1 /root/.bash_history":          "tail -n 25 /var/log/auth.log\n",
		"cat /home/gnu/hurd-notes.txt":           "rumpdisk",
		"cat /home/gnu/src/hurd/.git/config":     "git.savannah.gnu.org",
		"cat /home/gnu/build.log":                "ext2fs",
		"grep check-translators /var/log/syslog": "check-translators.sh",
		"cat /var/spool/cron/crontabs/gnu":       "check-translators.sh",
		"grep hd0 /etc/fstab.hd0":                "/dev/hd0s1",
		"cat /var/log/apt/history.log":           "gnumach-image-1.8-486",
		"cat /var/log/dmesg":                     "rumpdisk",
		"showtrans /dev/eth0":                    "/hurd/devnode",
		"sh /home/gnu/check-translators.sh":      "/servers/socket/2 -> /hurd/pfinet",
		"grep sshd /var/log/syslog":              "sshd[248]",
		"ps ax":                                  "248",
	})
}
