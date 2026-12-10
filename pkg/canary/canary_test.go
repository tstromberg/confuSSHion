package canary

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const (
	testWebBugURL      = "http://webbug.example.invalid/traffic/testtoken/contact.php"
	testDNSDomain      = "testtoken.dns.example.invalid"
	testMySQLSnippet   = "SET @canary_test = 'example.invalid';\nSTART REPLICA;"
	testWGPrivateKey   = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	testWGPublicKey    = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	testWGEndpoint     = "198.51.100.20:51820"
	testWebDAVHost     = "webdav.example.invalid"
	testWebDAVUser     = "testuser"
	testWebDAVPassword = "test-webdav-password-token"
	testWebDAVURL      = "https://" + testWebDAVHost
	testWebDAVIdentURL = "https://" + testWebDAVUser + ":" + testWebDAVPassword + "@" + testWebDAVHost
)

const testWireGuardConf = `# Corporate internal split-tunnel VPN (test)
[Interface]
PrivateKey = ` + testWGPrivateKey + `
Address = 192.0.2.107/32

[Peer]
PublicKey = ` + testWGPublicKey + `
AllowedIPs = 192.0.2.0/24
Endpoint = ` + testWGEndpoint + `
PersistentKeepalive = 60
`

const testKubeconfig = "apiVersion: v1\nkind: Config\nclusters:\n- name: k8s-prod-cluster\n  cluster:\n    server: https://198.51.100.10:6443\n"

const testPDFBytes = "%PDF-1.4\n% synthetic canary test fixture\n%%EOF\n"

// setupTestCanaries populates a temporary canary directory with RFC 2606 /
// RFC 5737 safe synthetic token files and points pkg/canary at it for the test.
func setupTestCanaries(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		webBugAssetFilename:      testWebBugURL + "\n",
		pdfCanaryFilename:        testPDFBytes,
		dnsAssetFilename:         testDNSDomain + "\n",
		mysqlAssetFilename:       testMySQLSnippet + "\n",
		wireGuardAssetFilename:   testWireGuardConf,
		kubeconfigCanaryFilename: testKubeconfig,
		webDAVAssetFilename:      testWebDAVIdentURL + "\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	SetAssetDir(dir)
	t.Cleanup(func() { SetAssetDir("") })
}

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

func TestSeedBaseSkipsAllWhenAssetDirEmpty(t *testing.T) {
	SetAssetDir(t.TempDir())
	t.Cleanup(func() { SetAssetDir("") })

	orig := minimalBase(t)
	seeded := SeedBase(env.Info{Base: orig, Name: "ubuntu-amd64", Hostname: "host-1"})
	if seeded != orig {
		t.Fatalf("SeedBase with empty canary dir modified base")
	}
	if _, ok := WebDAV(); ok {
		t.Fatalf("WebDAV() returned ok=true with empty canary dir")
	}
}

func TestSeedBaseAddsConfidentialWebBugHTML(t *testing.T) {
	setupTestCanaries(t)

	tests := []struct {
		persona  string
		hostname string
		wantPath string
		wantUser string
	}{
		{"windows11", "WORKSTATION-01", "/C/Users/Administrator/Documents/Internal-Access-Roster.html", "Administrator"},
		{"windows-xp", "OFFICE-XP01", "/C/Documents and Settings/Administrator/My Documents/Internal-Access-Roster.html", "Administrator"},
		{"windows-server-2022", "APP-SRV01", "/C/Users/Administrator/Documents/Internal-Access-Roster.html", "Administrator"},
		{"windows-server-2025", "WEB-DC02", "/C/Users/Administrator/Documents/Internal-Access-Roster.html", "Administrator"},
		{"windows-311", "WORKGRP-486", "/C/DOCS/Internal-Access-Roster.html", "user"},
		{"windows-95", "DESKTOP-95", "/C/My Documents/Internal-Access-Roster.html", "user"},
		{"windows-nt-351", "NT351-SRV01", "/C/users/default/Internal-Access-Roster.html", "Administrator"},
		{"windows-nt-40", "NT4-PDC01", "/C/WINNT/Profiles/Administrator/Personal/Internal-Access-Roster.html", "Administrator"},
		{"haiku", "shredder", "/boot/home/Documents/Internal-Access-Roster.html", "user"},
		{"ubuntu-amd64", "ml-node-01", "/home/ubuntu/Documents/Internal-Access-Roster.html", "ubuntu"},
		{"fedora", "fedora-srv-01", "/home/fedora/Documents/Internal-Access-Roster.html", "fedora"},
		{"openeuler-loongarch", "loong-srv-01", "/home/openeuler/Documents/Internal-Access-Roster.html", "openeuler"},
		{"opensuse-leap", "nbg-suse-01", "/home/suse/Documents/Internal-Access-Roster.html", "suse"},
		{"almalinux-ua", "kyiv-alma-01", "/home/alma/Documents/Internal-Access-Roster.html", "alma"},
		{"astra-linux", "msk-astra-01", "/home/astra/Documents/Internal-Access-Roster.html", "astra"},
		{"redstar", "kaesong-srv01", "/home/kcc/Documents/Internal-Access-Roster.html", "kcc"},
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
			if !strings.Contains(content, testWebBugURL) {
				t.Errorf("%s missing WebBugURL %q", tc.wantPath, testWebBugURL)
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
	setupTestCanaries(t)

	for _, name := range []string{"openwrt", "netbsd-vax", "plan9", "openvms", "ultrix"} {
		orig := minimalBase(t)
		seeded := SeedBase(env.Info{Base: orig, Name: name})
		fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		if _, err := fsys.Stat("/root/Documents/" + webBugFilename); err == nil {
			t.Errorf("SeedBase(%s) unexpectedly added HTML web-bug doc", name)
		}
	}
}

func TestSeedBaseAddsPDFCanary(t *testing.T) {
	setupTestCanaries(t)

	tests := []struct {
		persona  string
		wantPath string
		wantUser string
	}{
		{"windows11", "/C/Users/Administrator/Documents/" + pdfCanaryFilename, "Administrator"},
		{"windows-xp", "/C/Documents and Settings/Administrator/My Documents/" + pdfCanaryFilename, "Administrator"},
		{"windows-server-2022", "/C/Users/Administrator/Documents/" + pdfCanaryFilename, "Administrator"},
		{"windows-server-2025", "/C/Users/Administrator/Documents/" + pdfCanaryFilename, "Administrator"},
		{"haiku", "/boot/home/Documents/" + pdfCanaryFilename, "user"},
		{"ubuntu-amd64", "/home/mlops/Documents/" + pdfCanaryFilename, "mlops"},
		{"fedora", "/home/ops/Documents/" + pdfCanaryFilename, "ops"},
		{"debian-riscv", "/home/debian/Documents/" + pdfCanaryFilename, "debian"},
		{"freebsd-amd64", "/home/ops/Documents/" + pdfCanaryFilename, "ops"},
		{"openbsd-arm64", "/home/ops/Documents/" + pdfCanaryFilename, "ops"},
		{"solaris11", "/export/home/jwalsh/Documents/" + pdfCanaryFilename, "jwalsh"},
		{"aix", "/home/ops/Documents/" + pdfCanaryFilename, "ops"},
		{"arcaos", "/home/operator/Documents/" + pdfCanaryFilename, "operator"},
	}

	for _, tc := range tests {
		t.Run(tc.persona, func(t *testing.T) {
			seeded := SeedBase(env.Info{Base: minimalBase(t), Name: tc.persona})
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
			if string(data) != testPDFBytes {
				t.Errorf("%s content = %q, want %q", tc.wantPath, string(data), testPDFBytes)
			}
		})
	}

	// Retro/appliance personas omit the PDF canary.
	for _, name := range []string{"openwrt", "netbsd-vax", "plan9", "openvms", "ultrix"} {
		seeded := SeedBase(env.Info{Base: minimalBase(t), Name: name})
		fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		if _, err := fsys.Stat("/root/Documents/" + pdfCanaryFilename); err == nil {
			t.Errorf("SeedBase(%s) unexpectedly added PDF canary", name)
		}
	}
}

func TestSeedBaseAddsDNSDecoysAll14Personas(t *testing.T) {
	setupTestCanaries(t)

	tests := []struct {
		persona  string
		wantPath string
		wantSub  string
	}{
		{"ubuntu-amd64", "/srv/models/.env", "pg-mlops.ubuntu." + testDNSDomain},
		{"fedora", "/home/ops/.env", "pg-prod.fedora." + testDNSDomain},
		{"openeuler-loongarch", "/home/ops/.env", "pg-euler.openeuler." + testDNSDomain},
		{"openeuler-loongarch", "/home/ops/scripts/alert.env", "wecom-gw.openeuler." + testDNSDomain},
		{"debian-riscv", "/home/ops/.ssh/config", "ci-jump.debian." + testDNSDomain},
		{"freebsd-amd64", "/home/ops/zfs-replicate.sh", "zfs-dr.freebsd." + testDNSDomain},
		{"openbsd-arm64", "/home/ops/pf-backup.sh", "fw-backup.openbsd." + testDNSDomain},
		{"solaris11", "/export/home/jwalsh/scripts/zfs-offsite.sh", "zfs-dr.solaris." + testDNSDomain},
		{"aix", "/home/ops/mksysb-offsite.sh", "nim-dr.aix." + testDNSDomain},
		{"windows11", "/C/Users/ops/Documents/db-sync.ps1", "sql-prod.windows11." + testDNSDomain},
		{"windows-xp", "/C/Documents and Settings/ops/My Documents/backup-htdocs.bat", "smb-dr.windows-xp." + testDNSDomain},
		{"windows-server-2022", "/C/Users/ops/Documents/db-sync.ps1", "sql-prod.windows-server-2022." + testDNSDomain},
		{"windows-server-2025", "/C/Users/ops/Documents/db-sync.ps1", "sql-prod.windows-server-2025." + testDNSDomain},
		{"windows-311", "/C/DOCS/BACKUP.BAT", "smb-dr.windows-311." + testDNSDomain},
		{"windows-95", "/C/My Documents/backup.bat", "smb-dr.windows-95." + testDNSDomain},
		{"windows-nt-351", "/C/users/ops/backup.bat", "smb-dr.windows-nt-351." + testDNSDomain},
		{"windows-nt-40", "/C/WINNT/Profiles/ops/Personal/backup.bat", "smb-dr.windows-nt-40." + testDNSDomain},
		{"haiku", "/boot/home/config/settings/ssh/config", "git-mirror.haiku." + testDNSDomain},
		{"openwrt", "/root/backup-upload.sh", "cfg-backup.openwrt." + testDNSDomain},
		{"netbsd-vax", "/root/archive-sync.sh", "archive.netbsd." + testDNSDomain},
		{"plan9", "/usr/glenda/lib/ndb", "auth.plan9." + testDNSDomain},
		{"inferno", "/usr/inferno/lib/gridsync", "build.inferno." + testDNSDomain},
		{"inferno", "/n/local/home/inferno/.netrc", "ftp-images.inferno." + testDNSDomain},
		{"inferno", "/n/local/home/inferno/.ssh/authorized_keys", "inferno." + testDNSDomain},
		{"openvms", "/SYS$SYSROOT/SYSMGR/BACKUP_OFFSITE.COM", "vms-vault.openvms." + testDNSDomain},
		{"ultrix", "/usr/adm/backup-offsite.sh", "tape-srv.ultrix." + testDNSDomain},
		{"arcaos", "/home/operator/BACKUP.CMD", "hl-backup.arcaos." + testDNSDomain},
		{"unicos", "/home/dkowalsk/bin/acct-offsite.sh", "archive.unicos." + testDNSDomain},
		{"unicos", "/home/mrivera/.netrc", "mss.unicos." + testDNSDomain},
		{"unicos", "/home/dkowalsk/.ssh/authorized_keys", "unicos." + testDNSDomain},
		{"zos", "/u/kmorgan/bin/drftp.jcl", "drftp.zos." + testDNSDomain},
		{"zos", "/u/kmorgan/.ssh/authorized_keys", "zos." + testDNSDomain},
		{"os400", "/home/DMUELLER/.ssh/config", "dr-lpar.os400." + testDNSDomain},
		{"os400", "/home/DMUELLER/.ssh/authorized_keys", "os400." + testDNSDomain},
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
	setupTestCanaries(t)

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
		{"windows-xp", "/C/Documents and Settings/Administrator/My Documents/" + mysqlDumpFilename},
		{"windows-server-2022", "/C/Users/Administrator/Documents/" + mysqlDumpFilename},
		{"windows-server-2025", "/C/Users/Administrator/Documents/" + mysqlDumpFilename},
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
			if !strings.Contains(s, testMySQLSnippet) {
				t.Errorf("%s missing MySQL canary snippet", tc.wantPath)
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
	setupTestCanaries(t)

	tests := []struct {
		persona  string
		wantPath string
		wantSub  string
	}{
		{"ubuntu-amd64", "/etc/wireguard/wg0.conf", testWGEndpoint},
		{"fedora", "/etc/wireguard/wg0.conf", testWGPrivateKey},
		{"debian-riscv", "/home/ops/corp-vpn.conf", testWGPublicKey},
		{"openwrt", "/etc/wireguard/wg0.conf", testWGEndpoint},
		{"freebsd-amd64", "/usr/local/etc/wireguard/wg0.conf", testWGEndpoint},
		{"openbsd-arm64", "/etc/hostname.wg0", "wgendpoint 198.51.100.20 51820 wgaip 192.0.2.0/24 wgpka 60"},
		{"windows11", "/C/Users/Administrator/Documents/corp-vpn.conf", testWGEndpoint},
		{"windows-server-2022", "/C/Users/Administrator/Documents/corp-vpn.conf", testWGEndpoint},
		{"windows-server-2025", "/C/Users/Administrator/Documents/corp-vpn.conf", testWGEndpoint},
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
				t.Errorf("%s = %q, missing %q", tc.wantPath, string(data), tc.wantSub)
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
	setupTestCanaries(t)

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
		{"windows-server-2022", "/C/Users/Administrator/.kube/config"},
		{"windows-server-2025", "/C/Users/Administrator/.kube/config"},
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
			if !strings.Contains(s, "k8s-prod-cluster") || !strings.Contains(s, "https://198.51.100.10:6443") {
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
	setupTestCanaries(t)

	tests := []struct {
		persona  string
		wantPath string
		wantSub  string
	}{
		{"windows11", "/C/Users/Administrator/_netrc", testWebDAVPassword},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/rclone/rclone.conf", testWebDAVIdentURL},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", "cmdkey /generic:" + testWebDAVHost},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/mount-docvault.cmd", "net use Z: " + testWebDAVURL},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/Network Shortcuts/DocVault Storage/target.url", testWebDAVURL},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/Microsoft/Credentials/DFBE70A7E5CC19A398EBF1B96859CE5D", testWebDAVHost},
		{"windows11", "/C/Users/Administrator/AppData/Local/Microsoft/Vault/4BF4C442-9B8A-41A0-B380-DD4A704DDB28/Policy.vpol", "Web Credentials"},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/WinSCP.ini", "FSProtocol=6"},
		{"windows11", "/C/Users/Administrator/AppData/Roaming/Cyberduck/Bookmarks/DocVault-Storage.duck", testWebDAVIdentURL},
		{"windows11", "/C/Users/ops/Documents/sync-docvault.ps1", testWebDAVIdentURL},
		{"windows11", "/C/Users/Administrator/Documents/docvault-webdav.reg", "BasicAuthLevel"},
		{"windows-server-2022", "/C/Users/ops/Documents/sync-docvault.ps1", testWebDAVIdentURL},
		{"windows-server-2025", "/C/Users/ops/Documents/sync-docvault.ps1", testWebDAVIdentURL},
		{"ubuntu-amd64", "/etc/davfs2/secrets", testWebDAVPassword},
		{"ubuntu-amd64", "/etc/systemd/system/mnt-docvault.mount", "Type=davfs"},
		{"ubuntu-amd64", "/home/mlops/.davfs2/secrets", testWebDAVPassword},
		{"ubuntu-amd64", "/home/mlops/.config/rclone/rclone.conf", testWebDAVIdentURL},
		{"ubuntu-amd64", "/home/mlops/.config/gtk-3.0/bookmarks", "davs://" + testWebDAVUser + "@" + testWebDAVHost},
		{"ubuntu-amd64", "/usr/local/bin/docvault-sync.sh", testWebDAVIdentURL},
		{"fedora", "/etc/davfs2/secrets", testWebDAVPassword},
		{"fedora", "/home/ops/.netrc", testWebDAVPassword},
		{"fedora", "/home/ops/.local/share/lftp/bookmarks", testWebDAVIdentURL},
		{"debian-riscv", "/etc/davfs2/secrets", testWebDAVPassword},
		{"debian-riscv", "/root/.config/rclone/rclone.conf", testWebDAVIdentURL},
		{"freebsd-amd64", "/usr/local/etc/davfs2/secrets", testWebDAVPassword},
		{"freebsd-amd64", "/home/ops/.config/rclone/rclone.conf", testWebDAVIdentURL},
		{"openbsd-arm64", "/home/ops/docvault-sync.sh", testWebDAVIdentURL},
		{"solaris11", "/export/home/jwalsh/.netrc", testWebDAVPassword},
		{"solaris11", "/export/home/jwalsh/scripts/docvault-upload.sh", testWebDAVIdentURL},
		{"aix", "/home/ops/.netrc", testWebDAVPassword},
		{"aix", "/home/ops/docvault-archive.sh", testWebDAVIdentURL},
		{"haiku", "/boot/home/.netrc", testWebDAVPassword},
		{"haiku", "/boot/home/config/settings/rclone/rclone.conf", testWebDAVIdentURL},
		{"openwrt", "/root/.netrc", testWebDAVPassword},
		{"openwrt", "/root/docvault-sync.sh", testWebDAVIdentURL},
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
	setupTestCanaries(t)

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
	if !strings.Contains(string(fstab), "UUID=abc") || !strings.Contains(string(fstab), testWebDAVURL+"/") {
		t.Errorf("/etc/fstab = %q, want original entry + WebDAV davfs mount", string(fstab))
	}

	hist, err := fsys.ReadFile("/root/.bash_history")
	if err != nil {
		t.Fatalf("ReadFile(/root/.bash_history) error = %v", err)
	}
	if !strings.Contains(string(hist), "uname -a") || !strings.Contains(string(hist), testWebDAVIdentURL) {
		t.Errorf("/root/.bash_history = %q, want original entries + WebDAV command", string(hist))
	}
}

func TestSeedBaseAddsDNSAuthorizedKeys(t *testing.T) {
	setupTestCanaries(t)

	tests := []struct {
		persona  string
		wantPath string
		wantHost string
		wantFrom bool
	}{
		{"ubuntu-amd64", "/root/.ssh/authorized_keys", "authkey.ubuntu." + testDNSDomain, true},
		{"ubuntu-amd64", "/home/mlops/.ssh/authorized_keys", "authkey.ubuntu." + testDNSDomain, true},
		{"fedora", "/home/ops/.ssh/authorized_keys", "authkey.fedora." + testDNSDomain, true},
		{"debian-riscv", "/home/ops/.ssh/authorized_keys", "authkey.debian." + testDNSDomain, true},
		{"freebsd-amd64", "/home/ops/.ssh/authorized_keys", "authkey.freebsd." + testDNSDomain, true},
		{"openbsd-arm64", "/home/ops/.ssh/authorized_keys", "authkey.openbsd." + testDNSDomain, true},
		{"solaris11", "/export/home/jwalsh/.ssh/authorized_keys", "authkey.solaris." + testDNSDomain, true},
		{"aix", "/home/ops/.ssh/authorized_keys", "authkey.aix." + testDNSDomain, true},
		{"windows11", "/C/ProgramData/ssh/administrators_authorized_keys", "authkey.windows11." + testDNSDomain, true},
		{"windows11", "/C/Users/ops/.ssh/authorized_keys", "authkey.windows11." + testDNSDomain, true},
		{"haiku", "/boot/home/config/settings/ssh/authorized_keys", "authkey.haiku." + testDNSDomain, true},
		{"openwrt", "/etc/dropbear/authorized_keys", "authkey.openwrt." + testDNSDomain, false},
		{"netbsd-vax", "/home/ops/.ssh/authorized_keys", "authkey.netbsd." + testDNSDomain, true},
		{"ultrix", "/usr/users/ops/.ssh/authorized_keys", "authkey.ultrix." + testDNSDomain, true},
	}

	for _, tc := range tests {
		t.Run(tc.persona+":"+tc.wantPath, func(t *testing.T) {
			seeded := SeedBase(env.Info{Base: minimalBase(t), Name: tc.persona, Hostname: "host-1"})
			fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			raw, err := fsys.ReadFile(tc.wantPath)
			if err != nil {
				t.Fatalf("ReadFile(%s) error = %v", tc.wantPath, err)
			}
			got := string(raw)
			if !strings.Contains(got, "ssh-ed25519 ") || !strings.Contains(got, tc.wantHost) {
				t.Errorf("%s = %q, want ssh-ed25519 key referencing %q", tc.wantPath, got, tc.wantHost)
			}
			hasFrom := strings.Contains(got, `from="`+tc.wantHost+`"`)
			if hasFrom != tc.wantFrom {
				t.Errorf("%s has from= option %v, want %v (content=%q)", tc.wantPath, hasFrom, tc.wantFrom, got)
			}
		})
	}

	// Verify pre-existing authorized_keys entries are preserved rather than overwritten.
	now := time.Now().UTC()
	existingKey := "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQExisting jwalsh@jump01\n"
	base, err := vfs.NewBase(map[string]*vfs.Node{
		"/":                          {Mode: fs.ModeDir | 0o755, Owner: "root", Group: "root", MTime: now, Size: 512},
		"/root":                      {Mode: fs.ModeDir | 0o700, Owner: "root", Group: "root", MTime: now, Size: 512},
		"/root/.ssh":                 {Mode: fs.ModeDir | 0o700, Owner: "root", Group: "root", MTime: now, Size: 512},
		"/root/.ssh/authorized_keys": {Mode: 0o600, Owner: "root", Group: "root", MTime: now, Data: []byte(existingKey), Size: int64(len(existingKey))},
	})
	if err != nil {
		t.Fatalf("NewBase() error = %v", err)
	}
	seeded := SeedBase(env.Info{Base: base, Name: "solaris11"})
	fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	merged, err := fsys.ReadFile("/root/.ssh/authorized_keys")
	if err != nil {
		t.Fatalf("ReadFile(/root/.ssh/authorized_keys) error = %v", err)
	}
	if !strings.Contains(string(merged), "jwalsh@jump01") || !strings.Contains(string(merged), "authkey.solaris."+testDNSDomain) {
		t.Errorf("authorized_keys = %q, want both existing key and DNS canary key", string(merged))
	}
}

func TestSeedBaseMergesDNSAndWebDAVNetrc(t *testing.T) {
	setupTestCanaries(t)

	modern := []struct {
		persona  string
		wantPath string
		wantDNS  string
	}{
		{"ubuntu-amd64", "/home/mlops/.netrc", "artifacts.ubuntu." + testDNSDomain},
		{"fedora", "/home/ops/.netrc", "repo-sync.fedora." + testDNSDomain},
		{"debian-riscv", "/home/ops/.netrc", "artifacts.debian." + testDNSDomain},
		{"freebsd-amd64", "/home/ops/.netrc", "ftp-dr.freebsd." + testDNSDomain},
		{"openbsd-arm64", "/home/ops/.netrc", "ftp-cfg.openbsd." + testDNSDomain},
		{"solaris11", "/export/home/jwalsh/.netrc", "ftp-dr.solaris." + testDNSDomain},
		{"aix", "/home/ops/.netrc", "ftp-nim.aix." + testDNSDomain},
		{"windows11", "/C/Users/Administrator/_netrc", "artifacts.windows11." + testDNSDomain},
		{"haiku", "/boot/home/.netrc", "pkg-mirror.haiku." + testDNSDomain},
		{"openwrt", "/root/.netrc", "ftp-cfg.openwrt." + testDNSDomain},
	}

	for _, tc := range modern {
		t.Run(tc.persona, func(t *testing.T) {
			seeded := SeedBase(env.Info{Base: minimalBase(t), Name: tc.persona, Hostname: "host-1"})
			fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			raw, err := fsys.ReadFile(tc.wantPath)
			if err != nil {
				t.Fatalf("ReadFile(%s) error = %v", tc.wantPath, err)
			}
			got := string(raw)
			if !strings.Contains(got, tc.wantDNS) || !strings.Contains(got, testWebDAVHost) {
				t.Errorf("%s = %q, want both DNS (%s) and WebDAV (%s) stanzas", tc.wantPath, got, tc.wantDNS, testWebDAVHost)
			}
		})
	}

	// Retro BSD/Unix FTP-native personas get operator .netrc without WebDAV.
	retro := []struct {
		persona  string
		wantPath string
		wantDNS  string
	}{
		{"netbsd-vax", "/home/ops/.netrc", "ftp-archive.netbsd." + testDNSDomain},
		{"ultrix", "/usr/users/ops/.netrc", "ftp-archive.ultrix." + testDNSDomain},
	}
	for _, tc := range retro {
		t.Run(tc.persona, func(t *testing.T) {
			seeded := SeedBase(env.Info{Base: minimalBase(t), Name: tc.persona})
			fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
			raw, err := fsys.ReadFile(tc.wantPath)
			if err != nil {
				t.Fatalf("ReadFile(%s) error = %v", tc.wantPath, err)
			}
			got := string(raw)
			if !strings.Contains(got, tc.wantDNS) || strings.Contains(got, testWebDAVHost) {
				t.Errorf("%s = %q, want DNS stanza (%s) without WebDAV", tc.wantPath, got, tc.wantDNS)
			}
		})
	}

	// Plan 9 and OpenVMS do not use .netrc.
	for _, name := range []string{"plan9", "openvms"} {
		seeded := SeedBase(env.Info{Base: minimalBase(t), Name: name})
		fsys := &vfs.FS{Base: seeded, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		for _, p := range []string{"/root/.netrc", "/usr/glenda/.netrc", "/DSA0/USERS/OPS/.netrc"} {
			if _, err := fsys.Stat(p); err == nil {
				t.Errorf("SeedBase(%s) unexpectedly created %s", name, p)
			}
		}
	}
}
