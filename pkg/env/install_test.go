package env

import (
	"debug/elf"
	"io/fs"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestInstallationDate(t *testing.T) {
	t.Parallel()
	boot := time.Date(2026, 12, 13, 1, 2, 3, 0, time.UTC)
	built, installed := time.Date(2024, 4, 8, 0, 0, 0, 0, time.UTC), boot.AddDate(0, 0, -100)
	earlier := boot.AddDate(0, 0, -7)
	img := CommandImage{Header: ELFHeader(elf.ELFCLASS64, elf.ELFDATA2LSB, elf.ET_DYN, elf.EM_X86_64), Group: "root", Mode: 0o755}
	nodes := map[string]*vfs.Node{
		"/usr/bin":         {Mode: fs.ModeDir | 0o755, MTime: boot},
		"/usr/bin/ls":      img.Node("/usr/bin/ls", boot),
		"/bin/ls":          img.Node("/bin/ls", boot),
		"/usr/bin/sudo":    img.Node("/usr/bin/sudo", boot),
		"/usr/bin/sh":      img.Node("/usr/bin/sh", boot),
		"/usr/bin/other":   img.Node("/usr/bin/other", boot),
		"/usr/bin/new":     img.Node("/usr/bin/new", boot),
		"/usr/bin/webapp":  {Mode: 0o755, MTime: earlier},
		"/etc/profile":     {Mode: 0o644, MTime: boot, Data: []byte("umask 022\n"), Size: 10},
		"/etc/hosts":       {Mode: 0o644, MTime: boot},
		"/etc/resolv.conf": {Mode: 0o644, MTime: boot},
		"/proc/version":    {Mode: 0o444, MTime: boot},
		"/var/log/syslog":  {Mode: 0o640, MTime: boot},
	}
	(&Installation{
		Packaged: "100755 142312 1712300000 /usr/bin/ls\n120777 11 1712300000 /bin/ls /usr/bin/ls\n" +
			"104755 277936 1712400000 /usr/bin/sudo\n120777 4 1712500000 /usr/bin/sh bash\n" +
			"100755 51200 1900000000 /usr/bin/new\n100644 582 1712600000 /etc/profile\n100644 9 1712600000 /etc/hosts\n",
		Built: built, Installed: installed, Commands: img,
	}).Date(nodes, boot)

	for p, want := range map[string]time.Time{
		"/usr/bin": installed, "/usr/bin/ls": time.Unix(1712300000, 0), "/bin/ls": time.Unix(1712300000, 0),
		"/usr/bin/sudo": time.Unix(1712400000, 0), "/usr/bin/sh": time.Unix(1712500000, 0), "/usr/bin/other": built,
		"/usr/bin/new": built, "/usr/bin/webapp": earlier, "/etc/profile": time.Unix(1712600000, 0),
		"/etc/resolv.conf": boot, "/proc/version": boot, "/var/log/syslog": boot,
	} {
		if got := nodes[p].MTime; !got.Equal(want) {
			t.Errorf("%s is dated %v, want %v", p, got, want)
		}
	}
	if got := nodes["/etc/hosts"].MTime; got.Before(installed) || got.Sub(installed) > time.Hour {
		t.Errorf("/etc/hosts is dated %v, want the hour after %v", got, installed)
	}
	if n := nodes["/usr/bin/ls"]; n.Size != 142312 || n.Mode != 0o755 {
		t.Errorf("ls is %v of %d bytes", n.Mode, n.Size)
	}
	if n := nodes["/usr/bin/sudo"]; n.Mode != fs.ModeSetuid|0o755 {
		t.Errorf("sudo is %v", n.Mode)
	}
	if n := nodes["/bin/ls"]; n.Mode&fs.ModeSymlink == 0 || n.Target != "/usr/bin/ls" {
		t.Errorf("/bin/ls is %v to %q, want a link", n.Mode, n.Target)
	}
	if n := nodes["/usr/bin/sh"]; !n.Mode.IsRegular() {
		t.Errorf("sh is %v, want the command that it was", n.Mode)
	}
	if n := nodes["/etc/profile"]; n.Size != int64(len(n.Data)) {
		t.Errorf("/etc/profile has %d bytes of %d", len(n.Data), n.Size)
	}
}
