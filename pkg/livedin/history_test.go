package livedin

import (
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestSeededHistoriesForActiveAccounts(t *testing.T) {
	type check struct{ user, file, command string }
	want := map[string][]check{
		"almalinux-ua":  {{"alma", ".bash_history", "dnf repolist"}},
		"aix":           {{"nimadm", ".sh_history", "lsnim -t mksysb\n\x00"}},
		"freebsd-amd64": {{"admin", ".sh_history", "_HiStOrY_V2_\nfreebsd-version -ku"}},
		"freebsd-arm64": {{"deploy", ".sh_history", "_HiStOrY_V2_\nsockstat -4 -l"}},
		"irix":          {{"mara", ".history", "df -k /shots"}},
		"macos":         {{"root", ".bash_history", "softwareupdate --history"}},
		"netbsd-vax":    {{"pberg", ".ksh_history", "\xab\xcd\xff\x00\x00\x00\x01uname -a\x00"}},
		"openbsd-arm64": {{"admin", ".ksh_history", "doas pfctl -s info"}},
		"opensuse-leap": {{"suse", ".bash_history", "zypper lr -u"}},
		"openwrt":       {{"admin", ".ash_history", "ubus call system board"}},
		"solaris11":     {{"oracle", ".bash_history", "ps -ef | grep ora_"}},
		"ultrix":        {{"dreed", ".history", "more README"}},
		"unixware":      {{"deploy", ".sh_history", "pkginfo\n\x00"}},
	}
	for _, p := range allRealPersonas(t) {
		info := p.Info()
		for _, tc := range want[info.Name] {
			t.Run(info.Name+"/"+tc.user, func(t *testing.T) {
				user, ok := p.LookupPersonaUser(tc.user)
				if !ok {
					t.Fatalf("unknown account %s", tc.user)
				}
				file := user.Home + "/" + tc.file
				fsys := &vfs.FS{Base: SeedBase(info), Over: vfs.NewOverlay(nil), User: user.Name, Group: user.Group}
				node, err := fsys.Stat(file)
				if err != nil || node.Mode != 0o600 || node.Owner != user.Name || node.Group != user.Group {
					t.Fatalf("stat %s = mode %v owner %q group %q, err %v", file, node.Mode, node.Owner, node.Group, err)
				}
				data, err := fsys.ReadFile(file)
				if err != nil || !strings.Contains(string(data), tc.command) {
					t.Errorf("read %s = %q, %v, want %q", file, data, err, tc.command)
				}
			})
		}
	}
}
