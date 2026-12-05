package canary

import (
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const (
	// WebDAVHost is the Canarytokens WebDAV hostname.
	WebDAVHost = "docvaultstorage.com"

	// WebDAVUser is the Canarytokens WebDAV username.
	WebDAVUser = "user"

	// WebDAVPassword is the Canarytokens WebDAV authentication token.
	WebDAVPassword = "303a89b7e6f6707e626e6e022efce54e78d114cc" //nolint:gosec // intentional honeypot WebDAV canary credential

	// WebDAVURL is the bare HTTPS endpoint for the WebDAV Canarytoken.
	WebDAVURL = "https://" + WebDAVHost

	// WebDAVIdentityURL is the full embedded-credential WebDAV Canarytoken URL.
	WebDAVIdentityURL = "https://" + WebDAVUser + ":" + WebDAVPassword + "@" + WebDAVHost

	// WebDAVWinUNC is the Windows WebClient Mini-Redirector UNC path for the WebDAV share.
	WebDAVWinUNC = `\\` + WebDAVHost + `@SSL\DavWWWRoot`
)

var webDAVMTime = time.Date(2026, 11, 21, 13, 27, 0, 0, time.UTC)

func putWebDAVFile(dst map[string]*vfs.Node, p, owner, group string, mode fs.FileMode, content string) {
	b := []byte(content)
	dst[p] = &vfs.Node{
		Mode:  mode,
		Owner: owner,
		Group: group,
		MTime: webDAVMTime,
		Data:  b,
		Size:  int64(len(b)),
	}
}

// appendBaseFile appends suffix to an existing regular file in base (preserving
// its original contents, owner, group, and mode). If the path does not exist in
// base, it is left untouched.
func appendBaseFile(dst map[string]*vfs.Node, base *vfs.Base, p, suffix string) {
	if base == nil {
		return
	}
	fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
	st, err := fsys.Stat(p)
	if err != nil || st.Mode.IsDir() {
		return
	}
	orig, err := fsys.ReadFile(p)
	if err != nil {
		return
	}
	if strings.Contains(string(orig), WebDAVHost) {
		return
	}
	var sb strings.Builder
	sb.Write(orig)
	if len(orig) > 0 && orig[len(orig)-1] != '\n' {
		sb.WriteByte('\n')
	}
	sb.WriteString(suffix)
	merged := []byte(sb.String())
	dst[p] = &vfs.Node{
		Mode:  st.Mode,
		Owner: st.Owner,
		Group: st.Group,
		MTime: webDAVMTime,
		Data:  merged,
		Size:  int64(len(merged)),
	}
}

func renderNetrc(crlf bool) string {
	nl := "\n"
	if crlf {
		nl = "\r\n"
	}
	return fmt.Sprintf("machine %s%s  login %s%s  password %s%s",
		WebDAVHost, nl, WebDAVUser, nl, WebDAVPassword, nl)
}

func renderRcloneConf(crlf bool) string {
	nl := "\n"
	if crlf {
		nl = "\r\n"
	}
	return fmt.Sprintf("[docvault]%stype = webdav%surl = %s%svendor = other%suser = %s%s",
		nl, nl, WebDAVIdentityURL, nl, nl, WebDAVUser, nl)
}

func renderDavfs2Secrets() string {
	return fmt.Sprintf(
		"# davfs2 secrets file (mountpoint or URL, username, password)\n"+
			"%s/  %s  %s\n"+
			"/mnt/docvault  %s  %s\n",
		WebDAVURL, WebDAVUser, WebDAVPassword,
		WebDAVUser, WebDAVPassword,
	)
}

func renderDavfs2Conf() string {
	return "# davfs2 configuration for corporate DocVault share\n" +
		"secrets ~/.davfs2/secrets\n" +
		"use_locks 0\n" +
		"cache_size 128\n" +
		"table_size 4096\n"
}

func renderSystemdDavMount(uid, gid int) string {
	return fmt.Sprintf(`[Unit]
Description=Corporate DocVault WebDAV Share
After=network-online.target
Wants=network-online.target

[Mount]
What=%s/
Where=/mnt/docvault
Type=davfs
Options=_netdev,rw,uid=%d,gid=%d

[Install]
WantedBy=multi-user.target
`, WebDAVURL, uid, gid)
}

func renderUnixSyncScript(shellPath, srcDir string) string {
	return fmt.Sprintf(`#!%s
# Nightly document & backup archive sync to Corporate DocVault (WebDAV)
set -eu
WEBDAV_URL="%s"
STAMP="$(date -u +%%Y%%m%%d)"
ARCHIVE="/tmp/docvault-${STAMP}.tar.gz"
tar czf "$ARCHIVE" %s
curl -fsS -T "$ARCHIVE" "${WEBDAV_URL}/backups/$(hostname)/docvault-${STAMP}.tar.gz"
rm -f "$ARCHIVE"
`, shellPath, WebDAVIdentityURL, srcDir)
}

func renderLftpBookmarks() string {
	return fmt.Sprintf("docvault\t%s/\n", WebDAVIdentityURL)
}

func renderGTKBookmarks() string {
	return fmt.Sprintf("davs://%s@%s/ Corporate DocVault\n", WebDAVUser, WebDAVHost)
}

func addWebDAVDecoys(dst map[string]*vfs.Node, info env.Info) {
	switch info.Name {
	case "windows11":
		addWindowsWebDAVDecoys(dst)
	case "ubuntu-amd64":
		addLinuxWebDAVDecoys(dst, info.Base, "mlops", 1001, []string{"mlops", "ubuntu"}, "/srv/models", true)
	case "fedora":
		addLinuxWebDAVDecoys(dst, info.Base, "ops", 1001, []string{"ops", "fedora"}, "/var/backups", true)
	case "debian-riscv":
		addLinuxWebDAVDecoys(dst, info.Base, "ops", 1001, []string{"ops", "debian"}, "/srv/build", false)
	case "freebsd-amd64":
		addFreeBSDWebDAVDecoys(dst, info.Base)
	case "openbsd-arm64":
		addOpenBSDWebDAVDecoys(dst)
	case "solaris11":
		addSolarisWebDAVDecoys(dst, info.Base)
	case "aix":
		addAIXWebDAVDecoys(dst)
	case "haiku":
		addHaikuWebDAVDecoys(dst, info.Base)
	case "openwrt":
		addOpenWrtWebDAVDecoys(dst)
	default:
		// Retro/legacy personas (NetBSD/vax, Plan 9, OpenVMS, ULTRIX) omit WebDAV decoys.
	}
}

func addWindowsWebDAVDecoys(dst map[string]*vfs.Node) {
	netrc := renderNetrc(true)
	rclone := renderRcloneConf(true)

	// _netrc (curl.exe / Git / Python on Windows).
	putWebDAVFile(dst, "/C/Users/Administrator/_netrc", "Administrator", "Administrators", 0o600, netrc)
	putWebDAVFile(dst, "/C/Users/ops/_netrc", "ops", "Administrators", 0o600, netrc)

	// rclone WebDAV remote config.
	putWebDAVFile(dst, "/C/Users/Administrator/AppData/Roaming/rclone/rclone.conf", "Administrator", "Administrators", 0o600, rclone)
	putWebDAVFile(dst, "/C/Users/ops/AppData/Roaming/rclone/rclone.conf", "ops", "Administrators", 0o600, rclone)

	// PowerShell PSReadLine history showing Credential Manager + mapped drive setup.
	adminPSHistory := fmt.Sprintf(
		"Get-Service WebClient\r\n"+
			"cmdkey /generic:%s /user:%s /pass:%s\r\n"+
			"net use Z: %s /user:%s %s /persistent:yes\r\n"+
			"cmdkey /list\r\n"+
			"dir Z:\\\r\n"+
			"curl.exe -fsSI %s/\r\n",
		WebDAVHost, WebDAVUser, WebDAVPassword,
		WebDAVURL, WebDAVUser, WebDAVPassword,
		WebDAVIdentityURL,
	)
	putWebDAVFile(dst,
		"/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
		"Administrator", "Administrators", 0o600, adminPSHistory)

	opsPSHistory := fmt.Sprintf(
		"Get-PSDrive -PSProvider FileSystem\r\n"+
			"net use Z: %s /user:%s %s /persistent:yes\r\n"+
			"rclone lsd docvault:\r\n",
		WebDAVURL, WebDAVUser, WebDAVPassword,
	)
	putWebDAVFile(dst,
		"/C/Users/ops/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
		"ops", "Administrators", 0o600, opsPSHistory)

	// Startup logon batch script re-seeding Windows Credential Manager + Z: WebDAV drive.
	startupCmd := fmt.Sprintf(
		"@echo off\r\n"+
			"REM Reconnect Corporate DocVault WebDAV drive at logon\r\n"+
			"cmdkey /generic:%s /user:%s /pass:%s >nul 2>&1\r\n"+
			"net use Z: %s /user:%s %s /persistent:yes >nul 2>&1\r\n",
		WebDAVHost, WebDAVUser, WebDAVPassword,
		WebDAVURL, WebDAVUser, WebDAVPassword,
	)
	putWebDAVFile(dst,
		"/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/mount-docvault.cmd",
		"Administrator", "Administrators", 0o644, startupCmd)

	// Windows Explorer Network Shortcuts ("My Network Places").
	putWebDAVFile(dst,
		"/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/Network Shortcuts/DocVault Storage/Desktop.ini",
		"Administrator", "Administrators", 0o644,
		"[.ShellClassInfo]\r\nCLSID2={0AFACED1-E828-11D1-9187-B532F1E9575D}\r\nFlags=2\r\n")
	putWebDAVFile(dst,
		"/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/Network Shortcuts/DocVault Storage/target.url",
		"Administrator", "Administrators", 0o644,
		fmt.Sprintf("[InternetShortcut]\r\nURL=%s/\r\n", WebDAVURL))

	// Windows Credential Manager / Web Vault metadata markers (matching cmdkey / vaultcmd output).
	putWebDAVFile(dst,
		"/C/Users/Administrator/AppData/Roaming/Microsoft/Credentials/DFBE70A7E5CC19A398EBF1B96859CE5D",
		"Administrator", "Administrators", 0o600,
		"DPAPI_CRED_BLOB_V1\x00docvaultstorage.com\x00user\x00")
	putWebDAVFile(dst,
		"/C/Users/Administrator/AppData/Local/Microsoft/Vault/4BF4C442-9B8A-41A0-B380-DD4A704DDB28/Policy.vpol",
		"Administrator", "Administrators", 0o600,
		"VAULT_POLICY_V1\x00Web Credentials\x00")

	// WinSCP saved WebDAV session (FSProtocol=6 is WebDAV over TLS).
	winscpINI := fmt.Sprintf(
		"[Configuration\\Interface]\r\nRandomSeed=\r\n\r\n"+
			"[Sessions\\DocVault%%20Storage]\r\n"+
			"HostName=%s\r\n"+
			"PortNumber=443\r\n"+
			"UserName=%s\r\n"+
			"FSProtocol=6\r\n"+
			"UseTls=1\r\n"+
			"RemoteDirectory=/\r\n"+
			"# Direct WebDAV URI: %s\r\n",
		WebDAVHost, WebDAVUser, WebDAVIdentityURL,
	)
	putWebDAVFile(dst, "/C/Users/Administrator/AppData/Roaming/WinSCP.ini", "Administrator", "Administrators", 0o600, winscpINI)

	// Cyberduck / Mountain Duck WebDAV bookmark (.duck XML plist).
	duckBookmark := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Protocol</key>
	<string>davs</string>
	<key>Nickname</key>
	<string>Corporate DocVault</string>
	<key>Hostname</key>
	<string>%s</string>
	<key>Port</key>
	<string>443</string>
	<key>Username</key>
	<string>%s</string>
	<key>Path</key>
	<string>/</string>
	<key>Comment</key>
	<string>WebDAV mount URL: %s</string>
</dict>
</plist>
`, WebDAVHost, WebDAVUser, WebDAVIdentityURL)
	putWebDAVFile(dst,
		"/C/Users/Administrator/AppData/Roaming/Cyberduck/Bookmarks/DocVault-Storage.duck",
		"Administrator", "Administrators", 0o644, duckBookmark)

	// PowerShell document sync script in ops\Documents.
	syncPS1 := fmt.Sprintf(
		"# Nightly archive push to Corporate DocVault WebDAV\r\n"+
			"$WebDavUri = \"%s\"\r\n"+
			"$Archive = \"$env:TEMP\\workstation-exports.zip\"\r\n"+
			"Compress-Archive -Path \"C:\\Users\\ops\\Documents\\*\" -DestinationPath $Archive -Force\r\n"+
			"curl.exe -fsS -T $Archive \"$WebDavUri/workstation-01/exports.zip\"\r\n",
		WebDAVIdentityURL,
	)
	putWebDAVFile(dst, "/C/Users/ops/Documents/sync-docvault.ps1", "ops", "Administrators", 0o644, syncPS1)

	// Registry backup configuring Windows WebClient BasicAuthLevel + persistent Z: drive.
	regExport := fmt.Sprintf(
		"Windows Registry Editor Version 5.00\r\n\r\n"+
			"; Enable HTTPS WebDAV Basic authentication and map Z: to DocVault\r\n"+
			"; CLI equivalent: net use Z: %s /user:%s %s /persistent:yes\r\n"+
			"[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters]\r\n"+
			"\"BasicAuthLevel\"=dword:00000002\r\n"+
			"\"FileSizeLimitInBytes\"=dword:ffffffff\r\n\r\n"+
			"[HKEY_CURRENT_USER\\Network\\Z]\r\n"+
			"\"RemotePath\"=\"\\\\\\\\docvaultstorage.com@SSL\\\\DavWWWRoot\"\r\n"+
			"\"UserName\"=\"%s\"\r\n"+
			"\"ProviderName\"=\"Web Client Network\"\r\n"+
			"\"ProviderType\"=dword:002e0000\r\n"+
			"\"ConnectionType\"=dword:00000001\r\n",
		WebDAVURL, WebDAVUser, WebDAVPassword, WebDAVUser,
	)
	putWebDAVFile(dst, "/C/Users/Administrator/Documents/docvault-webdav.reg", "Administrator", "Administrators", 0o644, regExport)
}

func addLinuxWebDAVDecoys(
	dst map[string]*vfs.Node,
	base *vfs.Base,
	primaryUser string,
	primaryUID int,
	users []string,
	backupSrc string,
	desktopBookmarks bool,
) {
	netrc := renderNetrc(false)
	rclone := renderRcloneConf(false)
	davSecrets := renderDavfs2Secrets()
	lftp := renderLftpBookmarks()

	// System-wide davfs2 secrets, config, systemd mount unit, cron job, and backup script.
	putWebDAVFile(dst, "/etc/davfs2/secrets", "root", "root", 0o600, davSecrets)
	putWebDAVFile(dst, "/etc/davfs2/davfs2.conf", "root", "root", 0o644, renderDavfs2Conf())
	putWebDAVFile(dst, "/etc/systemd/system/mnt-docvault.mount", "root", "root", 0o644, renderSystemdDavMount(primaryUID, primaryUID))
	putWebDAVFile(dst, "/etc/cron.d/docvault-sync", "root", "root", 0o644,
		"30 2 * * * root /usr/local/bin/docvault-sync.sh >/var/log/docvault-sync.log 2>&1\n")
	putWebDAVFile(dst, "/usr/local/bin/docvault-sync.sh", "root", "root", 0o750, renderUnixSyncScript("/bin/sh", backupSrc))

	// Root credentials.
	putWebDAVFile(dst, "/root/.netrc", "root", "root", 0o600, netrc)
	putWebDAVFile(dst, "/root/.config/rclone/rclone.conf", "root", "root", 0o600, rclone)
	putWebDAVFile(dst, "/root/.local/share/lftp/bookmarks", "root", "root", 0o600, lftp)

	// Per-user credentials.
	for _, u := range users {
		home := "/home/" + u
		putWebDAVFile(dst, home+"/.netrc", u, u, 0o600, netrc)
		putWebDAVFile(dst, home+"/.davfs2/secrets", u, u, 0o600, davSecrets)
		if u == primaryUser {
			putWebDAVFile(dst, home+"/.config/rclone/rclone.conf", u, u, 0o600, rclone)
			putWebDAVFile(dst, home+"/.local/share/lftp/bookmarks", u, u, 0o600, lftp)
		}
		if desktopBookmarks {
			putWebDAVFile(dst, home+"/.config/gtk-3.0/bookmarks", u, u, 0o644, renderGTKBookmarks())
		}
		appendBaseFile(dst, base, home+"/.bash_history",
			fmt.Sprintf("curl -fsSI %s/\n", WebDAVIdentityURL))
	}

	// Augment existing /etc/fstab and /root/.bash_history without clobbering persona entries.
	appendBaseFile(dst, base, "/etc/fstab",
		fmt.Sprintf("%s/  /mnt/docvault  davfs  _netdev,rw,user,noauto  0  0\n", WebDAVURL))
	appendBaseFile(dst, base, "/root/.bash_history",
		fmt.Sprintf("mount /mnt/docvault\ncurl -fsSI %s/\n", WebDAVIdentityURL))
}

func addFreeBSDWebDAVDecoys(dst map[string]*vfs.Node, base *vfs.Base) {
	netrc := renderNetrc(false)
	rclone := renderRcloneConf(false)
	davSecrets := renderDavfs2Secrets()

	putWebDAVFile(dst, "/usr/local/etc/davfs2/secrets", "root", "wheel", 0o600, davSecrets)
	putWebDAVFile(dst, "/usr/local/sbin/docvault-sync.sh", "root", "wheel", 0o750, renderUnixSyncScript("/bin/sh", "/etc /usr/local/etc"))
	putWebDAVFile(dst, "/root/.netrc", "root", "wheel", 0o600, netrc)
	putWebDAVFile(dst, "/root/.config/rclone/rclone.conf", "root", "wheel", 0o600, rclone)
	putWebDAVFile(dst, "/home/ops/.netrc", "ops", "ops", 0o600, netrc)
	putWebDAVFile(dst, "/home/ops/.davfs2/secrets", "ops", "ops", 0o600, davSecrets)
	putWebDAVFile(dst, "/home/ops/.config/rclone/rclone.conf", "ops", "ops", 0o600, rclone)
	putWebDAVFile(dst, "/home/ops/.local/share/lftp/bookmarks", "ops", "ops", 0o600, renderLftpBookmarks())
	appendBaseFile(dst, base, "/etc/fstab",
		fmt.Sprintf("# Corporate DocVault WebDAV (mount_davfs)\n# %s/  /mnt/docvault  davfs  rw,noauto  0  0\n", WebDAVURL))
}

func addOpenBSDWebDAVDecoys(dst map[string]*vfs.Node) {
	netrc := renderNetrc(false)
	rclone := renderRcloneConf(false)

	putWebDAVFile(dst, "/root/.netrc", "root", "wheel", 0o600, netrc)
	putWebDAVFile(dst, "/home/ops/.netrc", "ops", "ops", 0o600, netrc)
	putWebDAVFile(dst, "/home/ops/.config/rclone/rclone.conf", "ops", "ops", 0o600, rclone)
	putWebDAVFile(dst, "/home/ops/docvault-sync.sh", "ops", "ops", 0o750, renderUnixSyncScript("/bin/ksh", "/etc/pf.conf /etc/hostname.*"))
}

func addSolarisWebDAVDecoys(dst map[string]*vfs.Node, base *vfs.Base) {
	netrc := renderNetrc(false)
	rclone := renderRcloneConf(false)

	putWebDAVFile(dst, "/root/.netrc", "root", "root", 0o600, netrc)
	putWebDAVFile(dst, "/export/home/jwalsh/.netrc", "jwalsh", "staff", 0o600, netrc)
	putWebDAVFile(dst, "/export/home/jwalsh/.config/rclone/rclone.conf", "jwalsh", "staff", 0o600, rclone)
	putWebDAVFile(dst, "/export/home/jwalsh/scripts/docvault-upload.sh", "jwalsh", "staff", 0o750,
		renderUnixSyncScript("/usr/bin/bash", "/export/home/jwalsh/Documents"))
	appendBaseFile(dst, base, "/export/home/jwalsh/.bash_history",
		fmt.Sprintf("curl -fsSI %s/\n", WebDAVIdentityURL))
}

func addAIXWebDAVDecoys(dst map[string]*vfs.Node) {
	netrc := renderNetrc(false)

	putWebDAVFile(dst, "/root/.netrc", "root", "system", 0o600, netrc)
	putWebDAVFile(dst, "/home/ops/.netrc", "ops", "staff", 0o600, netrc)
	putWebDAVFile(dst, "/home/ops/docvault-archive.sh", "ops", "staff", 0o750,
		renderUnixSyncScript("/usr/bin/ksh", "/etc/filesystems /home/ops/Documents"))
}

func addHaikuWebDAVDecoys(dst map[string]*vfs.Node, base *vfs.Base) {
	netrc := renderNetrc(false)
	rclone := renderRcloneConf(false)

	putWebDAVFile(dst, "/boot/home/.netrc", "user", "root", 0o600, netrc)
	putWebDAVFile(dst, "/boot/home/config/settings/rclone/rclone.conf", "user", "root", 0o600, rclone)
	putWebDAVFile(dst, "/boot/home/Documents/docvault-sync.sh", "user", "root", 0o755,
		renderUnixSyncScript("/bin/bash", "/boot/home/Documents"))
	appendBaseFile(dst, base, "/boot/home/.bash_history",
		fmt.Sprintf("curl -fsSI %s/\n", WebDAVIdentityURL))
}

func addOpenWrtWebDAVDecoys(dst map[string]*vfs.Node) {
	putWebDAVFile(dst, "/root/.netrc", "root", "root", 0o600, renderNetrc(false))
	putWebDAVFile(dst, "/root/docvault-sync.sh", "root", "root", 0o750, renderUnixSyncScript("/bin/sh", "/etc/config"))
}
