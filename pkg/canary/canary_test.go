package canary

import (
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func minimalBase(t *testing.T) *vfs.Base {
	t.Helper()
	b, err := vfs.NewBase(map[string]*vfs.Node{
		"/": {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: time.Now().UTC(), Size: 512},
	})
	if err != nil {
		t.Fatalf("NewBase() error = %v", err)
	}
	return b
}

func TestSeedBaseAddsConfidentialWebBugHTML(t *testing.T) {
	tests := []struct {
		persona  string
		hostname string
		wantPath string
		wantUser string
	}{
		{"windows11", "WORKSTATION-01", "/C/Users/Administrator/Documents/Internal-Access-Roster.html", "Administrator"},
		{"haiku", "shredder", "/boot/home/Documents/Internal-Access-Roster.html", "user"},
		{"ubuntu-amd64", "ml-node-01", "/home/ubuntu/Documents/Internal-Access-Roster.html", "ubuntu"},
		{"fedora", "fedora-srv-01", "/home/fedora/Documents/Internal-Access-Roster.html", "fedora"},
		{"debian-riscv", "rv64-01", "/home/debian/Documents/Internal-Access-Roster.html", "debian"},
		{"freebsd-amd64", "beastie-01", "/home/ops/Documents/Internal-Access-Roster.html", "ops"},
		{"openbsd-arm64", "puffy-arm64", "/home/ops/Documents/Internal-Access-Roster.html", "ops"},
		{"solaris11", "sparky-t4", "/export/home/jwalsh/Documents/Internal-Access-Roster.html", "jwalsh"},
		{"aix", "p9-lpar01", "/home/ops/Documents/Internal-Access-Roster.html", "ops"},
	}

	for _, tc := range tests {
		t.Run(tc.persona, func(t *testing.T) {
			orig := minimalBase(t)
			seeded := SeedBase(env.Info{
				Base:          orig,
				Name:          tc.persona,
				Hostname:      tc.hostname,
				OSDisplayName: tc.persona,
				IPv4:          "10.0.0.10",
			})
			if seeded == orig {
				t.Fatalf("SeedBase(%s) returned unmodified base", tc.persona)
			}

			fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			st, err := fsys.Stat(tc.wantPath)
			if err != nil {
				t.Fatalf("Stat(%s) error = %v", tc.wantPath, err)
			}
			if st.Owner != tc.wantUser {
				t.Errorf("owner(%s) = %q, want %q", tc.wantPath, st.Owner, tc.wantUser)
			}
			data, err := fsys.ReadFile(tc.wantPath)
			if err != nil {
				t.Fatalf("ReadFile(%s) error = %v", tc.wantPath, err)
			}
			content := string(data)
			if !strings.Contains(content, WebBugURL) {
				t.Errorf("%s missing WebBugURL %q", tc.wantPath, WebBugURL)
			}
			if !strings.Contains(content, tc.hostname) {
				t.Errorf("%s missing hostname %q", tc.wantPath, tc.hostname)
			}

			// Verify original base was NOT mutated.
			origFS := &vfs.FS{Base: orig, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			if _, err := origFS.Stat(tc.wantPath); err == nil {
				t.Errorf("original base was mutated with %s", tc.wantPath)
			}
		})
	}
}

func TestSeedBaseSkipsHTMLWebBugOnRetroAndAppliancePersonas(t *testing.T) {
	for _, name := range []string{"openwrt", "netbsd-vax", "plan9", "openvms", "ultrix"} {
		orig := minimalBase(t)
		seeded := SeedBase(env.Info{Base: orig, Name: name})
		fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		if _, err := fsys.Stat("/root/Documents/" + webBugFilename); err == nil {
			t.Errorf("SeedBase(%s) unexpectedly added HTML web-bug doc", name)
		}
	}
}

func TestSeedBaseAddsDNSDecoysAll14Personas(t *testing.T) {
	tests := []struct {
		persona  string
		wantPath string
		wantSub  string
	}{
		{"ubuntu-amd64", "/srv/models/.env", "pg-mlops.ubuntu." + DNSTokenDomain},
		{"fedora", "/home/ops/.env", "pg-prod.fedora." + DNSTokenDomain},
		{"debian-riscv", "/home/ops/.ssh/config", "ci-jump.debian." + DNSTokenDomain},
		{"freebsd-amd64", "/home/ops/zfs-replicate.sh", "zfs-dr.freebsd." + DNSTokenDomain},
		{"openbsd-arm64", "/home/ops/pf-backup.sh", "fw-backup.openbsd." + DNSTokenDomain},
		{"solaris11", "/export/home/jwalsh/scripts/zfs-offsite.sh", "zfs-dr.solaris." + DNSTokenDomain},
		{"aix", "/home/ops/mksysb-offsite.sh", "nim-dr.aix." + DNSTokenDomain},
		{"windows11", "/C/Users/ops/Documents/db-sync.ps1", "sql-prod.windows11." + DNSTokenDomain},
		{"haiku", "/boot/home/config/settings/ssh/config", "git-mirror.haiku." + DNSTokenDomain},
		{"openwrt", "/root/backup-upload.sh", "cfg-backup.openwrt." + DNSTokenDomain},
		{"netbsd-vax", "/root/archive-sync.sh", "archive.netbsd." + DNSTokenDomain},
		{"plan9", "/usr/glenda/lib/ndb", "auth.plan9." + DNSTokenDomain},
		{"openvms", "/SYS$SYSROOT/SYSMGR/BACKUP_OFFSITE.COM", "vms-vault.openvms." + DNSTokenDomain},
		{"ultrix", "/usr/adm/backup-offsite.sh", "tape-srv.ultrix." + DNSTokenDomain},
	}

	for _, tc := range tests {
		t.Run(tc.persona, func(t *testing.T) {
			orig := minimalBase(t)
			seeded := SeedBase(env.Info{Base: orig, Name: tc.persona, Hostname: "host-1"})
			fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			data, err := fsys.ReadFile(tc.wantPath)
			if err != nil {
				t.Fatalf("ReadFile(%s) error = %v", tc.wantPath, err)
			}
			if !strings.Contains(string(data), tc.wantSub) {
				t.Errorf("%s = %q, want substring %q", tc.wantPath, string(data), tc.wantSub)
			}
		})
	}
}

func TestSeedBaseAddsMySQLDumps(t *testing.T) {
	tests := []struct {
		persona  string
		wantPath string
	}{
		{"ubuntu-amd64", "/var/backups/mysql/" + mysqlDumpFilename},
		{"fedora", "/home/ops/" + mysqlDumpFilename},
		{"debian-riscv", "/var/backups/mysql/" + mysqlDumpFilename},
		{"freebsd-amd64", "/var/backups/mysql/" + mysqlDumpFilename},
		{"solaris11", "/export/home/jwalsh/" + mysqlDumpFilename},
		{"aix", "/var/backups/mysql/" + mysqlDumpFilename},
		{"windows11", "/C/Users/Administrator/Documents/" + mysqlDumpFilename},
	}

	for _, tc := range tests {
		t.Run(tc.persona, func(t *testing.T) {
			orig := minimalBase(t)
			seeded := SeedBase(env.Info{Base: orig, Name: tc.persona, Hostname: "db-01"})
			fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			data, err := fsys.ReadFile(tc.wantPath)
			if err != nil {
				t.Fatalf("ReadFile(%s) error = %v", tc.wantPath, err)
			}
			s := string(data)
			if !strings.Contains(s, MySQLCanarySnippet) {
				t.Errorf("%s missing MySQLCanarySnippet", tc.wantPath)
			}
			if !strings.Contains(s, "CREATE TABLE `accounts`") {
				t.Errorf("%s missing fake tables", tc.wantPath)
			}
		})
	}

	// Non-MySQL personas must not get a MySQL dump.
	for _, name := range []string{"openwrt", "haiku", "openbsd-arm64", "netbsd-vax", "plan9", "openvms", "ultrix"} {
		orig := minimalBase(t)
		seeded := SeedBase(env.Info{Base: orig, Name: name})
		fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		if _, err := fsys.Stat("/var/backups/mysql/" + mysqlDumpFilename); err == nil {
			t.Errorf("SeedBase(%s) unexpectedly added MySQL dump", name)
		}
	}
}

func TestSeedBaseAddsWireGuardConfigs(t *testing.T) {
	tests := []struct {
		persona  string
		wantPath string
		wantSub  string
	}{
		{"ubuntu-amd64", "/etc/wireguard/wg0.conf", "52.18.63.80:51820"},
		{"fedora", "/etc/wireguard/wg0.conf", "kbgit4JMl+fNy+mL5jv8XACVbxYmM7I86BOlXPRmevY="},
		{"debian-riscv", "/home/ops/corp-vpn.conf", "JqXkBEBY8IQE5ZSwHhijEXtDkWEt68hShoJZ8WDaHB4="},
		{"openwrt", "/etc/wireguard/wg0.conf", "52.18.63.80:51820"},
		{"freebsd-amd64", "/usr/local/etc/wireguard/wg0.conf", "52.18.63.80:51820"},
		{"openbsd-arm64", "/etc/hostname.wg0", "wgendpoint 52.18.63.80 51820"},
		{"windows11", "/C/Users/Administrator/Documents/corp-vpn.conf", "52.18.63.80:51820"},
	}

	for _, tc := range tests {
		t.Run(tc.persona, func(t *testing.T) {
			orig := minimalBase(t)
			seeded := SeedBase(env.Info{Base: orig, Name: tc.persona})
			fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			data, err := fsys.ReadFile(tc.wantPath)
			if err != nil {
				t.Fatalf("ReadFile(%s) error = %v", tc.wantPath, err)
			}
			if !strings.Contains(string(data), tc.wantSub) {
				t.Errorf("%s missing %q", tc.wantPath, tc.wantSub)
			}
		})
	}

	for _, name := range []string{"solaris11", "aix", "haiku", "netbsd-vax", "plan9", "openvms", "ultrix"} {
		orig := minimalBase(t)
		seeded := SeedBase(env.Info{Base: orig, Name: name})
		fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		if _, err := fsys.Stat("/etc/wireguard/wg0.conf"); err == nil {
			t.Errorf("SeedBase(%s) unexpectedly added WireGuard config", name)
		}
	}
}

func TestSeedBaseAddsKubeconfigs(t *testing.T) {
	tests := []struct {
		persona  string
		wantPath string
	}{
		{"ubuntu-amd64", "/root/.kube/config"},
		{"fedora", "/home/ops/.kube/config"},
		{"debian-riscv", "/root/.kube/config"},
		{"freebsd-amd64", "/home/ops/.kube/config"},
		{"openbsd-arm64", "/home/ops/.kube/config"},
		{"windows11", "/C/Users/Administrator/.kube/config"},
	}

	for _, tc := range tests {
		t.Run(tc.persona, func(t *testing.T) {
			orig := minimalBase(t)
			seeded := SeedBase(env.Info{Base: orig, Name: tc.persona})
			fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			data, err := fsys.ReadFile(tc.wantPath)
			if err != nil {
				t.Fatalf("ReadFile(%s) error = %v", tc.wantPath, err)
			}
			s := string(data)
			if !strings.Contains(s, "k8s-prod-cluster") || !strings.Contains(s, "https://52.18.63.80:6443") {
				t.Errorf("%s missing expected kubeconfig cluster details", tc.wantPath)
			}
		})
	}

	for _, name := range []string{"solaris11", "aix", "haiku", "openwrt", "netbsd-vax", "plan9", "openvms", "ultrix"} {
		orig := minimalBase(t)
		seeded := SeedBase(env.Info{Base: orig, Name: name})
		fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		if _, err := fsys.Stat("/root/.kube/config"); err == nil {
			t.Errorf("SeedBase(%s) unexpectedly added kubeconfig", name)
		}
	}
}

func TestSeedBaseAddsWebDAVDecoys(t *testing.T) {
	tests := []struct {
		persona  string
		wantPath string
		wantSub  string
	}{
		{"windows11", "/C/Users/Administrator/_netrc", WebDAVPassword},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/rclone/rclone.conf", WebDAVIdentityURL},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", "cmdkey /generic:" + WebDAVHost},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/mount-docvault.cmd", "net use Z: " + WebDAVURL},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/Network Shortcuts/DocVault Storage/target.url", WebDAVURL},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/Microsoft/Credentials/DFBE70A7E5CC19A398EBF1B96859CE5D", WebDAVHost},
		{"windows11", "/C/Users/Administrator/AppData/Local/Microsoft/Vault/4BF4C442-9B8A-41A0-B380-DD4A704DDB28/Policy.vpol", "Web Credentials"},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/WinSCP.ini", "FSProtocol=6"},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/Cyberduck/Bookmarks/DocVault-Storage.duck", WebDAVIdentityURL},
		{"windows11", "/C/Users/ops/Documents/sync-docvault.ps1", WebDAVIdentityURL},
		{"windows11", "/C/Users/Administrator/Documents/docvault-webdav.reg", "BasicAuthLevel"},
		{"ubuntu-amd64", "/etc/davfs2/secrets", WebDAVPassword},
		{"ubuntu-amd64", "/etc/systemd/system/mnt-docvault.mount", "Type=davfs"},
		{"ubuntu-amd64", "/home/mlops/.davfs2/secrets", WebDAVPassword},
		{"ubuntu-amd64", "/home/mlops/.config/rclone/rclone.conf", WebDAVIdentityURL},
		{"ubuntu-amd64", "/home/mlops/.config/gtk-3.0/bookmarks", "davs://user@" + WebDAVHost},
		{"ubuntu-amd64", "/usr/local/bin/docvault-sync.sh", WebDAVIdentityURL},
		{"fedora", "/etc/davfs2/secrets", WebDAVPassword},
		{"fedora", "/home/ops/.netrc", WebDAVPassword},
		{"fedora", "/home/ops/.local/share/lftp/bookmarks", WebDAVIdentityURL},
		{"debian-riscv", "/etc/davfs2/secrets", WebDAVPassword},
		{"debian-riscv", "/root/.config/rclone/rclone.conf", WebDAVIdentityURL},
		{"freebsd-amd64", "/usr/local/etc/davfs2/secrets", WebDAVPassword},
		{"freebsd-amd64", "/home/ops/.config/rclone/rclone.conf", WebDAVIdentityURL},
		{"openbsd-arm64", "/home/ops/docvault-sync.sh", WebDAVIdentityURL},
		{"solaris11", "/export/home/jwalsh/.netrc", WebDAVPassword},
		{"solaris11", "/export/home/jwalsh/scripts/docvault-upload.sh", WebDAVIdentityURL},
		{"aix", "/home/ops/.netrc", WebDAVPassword},
		{"aix", "/home/ops/docvault-archive.sh", WebDAVIdentityURL},
		{"haiku", "/boot/home/.netrc", WebDAVPassword},
		{"haiku", "/boot/home/config/settings/rclone/rclone.conf", WebDAVIdentityURL},
		{"openwrt", "/root/.netrc", WebDAVPassword},
		{"openwrt", "/root/docvault-sync.sh", WebDAVIdentityURL},
	}

	for _, tc := range tests {
		t.Run(tc.persona+":"+tc.wantPath, func(t *testing.T) {
			orig := minimalBase(t)
			seeded := SeedBase(env.Info{Base: orig, Name: tc.persona, Hostname: "host-1"})
			fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			data, err := fsys.ReadFile(tc.wantPath)
			if err != nil {
				t.Fatalf("ReadFile(%s) error = %v", tc.wantPath, err)
			}
			if !strings.Contains(string(data), tc.wantSub) {
				t.Errorf("%s missing %q", tc.wantPath, tc.wantSub)
			}
		})
	}

	// Verify private directories created for .davfs2 and rclone get 0o700 mode.
	seeded := SeedBase(env.Info{Base: minimalBase(t), Name: "ubuntu-amd64"})
	fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	for _, dir := range []string{"/home/mlops/.davfs2", "/home/mlops/.config/rclone"} {
		st, err := fsys.Stat(dir)
		if err != nil {
			t.Fatalf("Stat(%s) error = %v", dir, err)
		}
		if got := st.Mode.Perm(); got != 0o700 {
			t.Errorf("mode(%s) = %o, want 700", dir, got)
		}
	}

	// Retro/legacy personas must not get WebDAV decoys.
	for _, name := range []string{"netbsd-vax", "plan9", "openvms", "ultrix"} {
		orig := minimalBase(t)
		seeded := SeedBase(env.Info{Base: orig, Name: name})
		fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		if _, err := fsys.Stat("/root/.netrc"); err == nil {
			t.Errorf("SeedBase(%s) unexpectedly added WebDAV .netrc", name)
		}
	}
}

func TestSeedBaseAppendsExistingFstabAndHistory(t *testing.T) {
	now := time.Now().UTC()
	origFstab := "UUID=abc / ext4 defaults 0 1\n"
	origHist := "uname -a\ndf -h\n"
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":                   {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now, Size: 512},
		"/etc":                {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now, Size: 512},
		"/etc/fstab":          {Mode: 0o644, Owner: "root", Group: "root", MTime: now, Data: []byte(origFstab), Size: int64(len(origFstab))},
		"/root":               {Mode: fs.ModeDir | 0o700, Owner: "root", Group: "root", MTime: now, Size: 512},
		"/root/.bash_history": {Mode: 0o600, Owner: "root", Group: "root", MTime: now, Data: []byte(origHist), Size: int64(len(origHist))},
	})
	if err != nil {
		t.Fatalf("NewBase() error = %v", err)
	}

	seeded := SeedBase(env.Info{Base: base, Name: "ubuntu-amd64"})
	fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}

	fstab, err := fsys.ReadFile("/etc/fstab")
	if err != nil {
		t.Fatalf("ReadFile(/etc/fstab) error = %v", err)
	}
	if !strings.Contains(string(fstab), "UUID=abc") || !strings.Contains(string(fstab), WebDAVURL+"/") {
		t.Errorf("/etc/fstab = %q, want original entry + WebDAV davfs mount", string(fstab))
	}

	hist, err := fsys.ReadFile("/root/.bash_history")
	if err != nil {
		t.Fatalf("ReadFile(/root/.bash_history) error = %v", err)
	}
	if !strings.Contains(string(hist), "uname -a") || !strings.Contains(string(hist), WebDAVIdentityURL) {
		t.Errorf("/root/.bash_history = %q, want original entries + WebDAV command", string(hist))
	}
}
