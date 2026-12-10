package canary

import (
	"fmt"
	"io/fs"
	"net/url"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

const webDAVAssetFilename = "webdav.url"

// WebDAVConfig holds parsed Canarytokens WebDAV endpoint details loaded at
// runtime from webdav.url in the configured canary directory.
type WebDAVConfig struct {
	Host        string
	User        string
	Password    string
	URL         string
	IdentityURL string
	WinUNC      string
}

// WebDAV loads and parses webdav.url (e.g. https://user:token@host) from the
// configured canary directory. Returns (zero, false) when absent or invalid.
func WebDAV() (WebDAVConfig, bool) {
	raw := loadTextLine(webDAVAssetFilename)
	if raw == "" {
		return WebDAVConfig{}, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return WebDAVConfig{}, false
	}
	user := u.User.Username()
	pass, hasPass := u.User.Password()
	if user == "" || !hasPass || pass == "" {
		return WebDAVConfig{}, false
	}
	scheme := u.Scheme
	if scheme == "" {
		scheme = "https"
	}
	host := u.Host
	hostname := u.Hostname()
	bareURL := scheme + "://" + host
	identURL := scheme + "://" + user + ":" + pass + "@" + host
	unc := `\\` + hostname + `@SSL\DavWWWRoot`
	if scheme == "http" {
		unc = `\\` + hostname + `\DavWWWRoot`
	}
	return WebDAVConfig{
		Host:        hostname,
		User:        user,
		Password:    pass,
		URL:         bareURL,
		IdentityURL: identURL,
		WinUNC:      unc,
	}, true
}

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

// mergeWebDAVNetrc appends a WebDAV .netrc / _netrc machine stanza to an
// existing entry in dst (e.g. from addDNSDecoys) with a blank line separator,
// or creates the file when absent.
func mergeWebDAVNetrc(dst map[string]*vfs.Node, cfg WebDAVConfig, p, owner, group, stanza string, crlf bool) {
	cur, ok := dst[p]
	if !ok || cur == nil || len(cur.Data) == 0 {
		putWebDAVFile(dst, p, owner, group, 0o600, stanza)
		return
	}
	if strings.Contains(string(cur.Data), cfg.Host) {
		return
	}
	nl := "\n"
	if crlf {
		nl = "\r\n"
	}
	var sb strings.Builder
	sb.Write(cur.Data)
	if !strings.HasSuffix(string(cur.Data), "\n") {
		sb.WriteString(nl)
	}
	sb.WriteString(nl)
	sb.WriteString(stanza)
	putWebDAVFile(dst, p, owner, group, 0o600, sb.String())
}

// appendOrPutWebDAVFile appends suffix to an existing base file when present,
// or creates it with owner/group/mode when absent.
func appendOrPutWebDAVFile(
	dst map[string]*vfs.Node,
	base *vfs.Base,
	cfg WebDAVConfig,
	p, owner, group string,
	mode fs.FileMode,
	suffix string,
) {
	if base != nil {
		fsys := &vfs.FS{Base: base, Over: vfs.NewOverlay(nil), User: "root", Group: "root"}
		if st, err := fsys.Stat(p); err == nil && !st.Mode.IsDir() {
			appendBaseFile(dst, base, cfg, p, suffix)
			return
		}
	}
	putWebDAVFile(dst, p, owner, group, mode, suffix)
}

// appendBaseFile appends suffix to an existing regular file in base (preserving
// its original contents, owner, group, and mode). If the path does not exist in
// base, it is left untouched.
func appendBaseFile(dst map[string]*vfs.Node, base *vfs.Base, cfg WebDAVConfig, p, suffix string) {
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
	if strings.Contains(string(orig), cfg.Host) {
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

func renderNetrc(cfg WebDAVConfig, crlf bool) string {
	nl := "\n"
	if crlf {
		nl = "\r\n"
	}
	return fmt.Sprintf("machine %s%s  login %s%s  password %s%s",
		cfg.Host, nl, cfg.User, nl, cfg.Password, nl)
}

func renderRcloneConf(cfg WebDAVConfig, crlf bool) string {
	nl := "\n"
	if crlf {
		nl = "\r\n"
	}
	return fmt.Sprintf("[docvault]%stype = webdav%surl = %s%svendor = other%suser = %s%s",
		nl, nl, cfg.IdentityURL, nl, nl, cfg.User, nl)
}

func renderDavfs2Secrets(cfg WebDAVConfig) string {
	return fmt.Sprintf(
		"# davfs2 secrets file (mountpoint or URL, username, password)\n"+
			"%s/  %s  %s\n"+
			"/mnt/docvault  %s  %s\n",
		cfg.URL, cfg.User, cfg.Password,
		cfg.User, cfg.Password,
	)
}

func renderDavfs2Conf() string {
	return "# davfs2 configuration for corporate DocVault share\n" +
		"secrets ~/.davfs2/secrets\n" +
		"use_locks 0\n" +
		"cache_size 128\n" +
		"table_size 4096\n"
}

func renderSystemdDavMount(cfg WebDAVConfig, uid, gid int) string {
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
`, cfg.URL, uid, gid)
}

func renderUnixSyncScript(cfg WebDAVConfig, shellPath, srcDir string) string {
	return fmt.Sprintf(`#!%s
# Nightly document & backup archive sync to Corporate DocVault (WebDAV)
set -eu
WEBDAV_URL="%s"
STAMP="$(date -u +%%Y%%m%%d)"
ARCHIVE="/tmp/docvault-${STAMP}.tar.gz"
tar czf "$ARCHIVE" %s
curl -fsS -T "$ARCHIVE" "${WEBDAV_URL}/backups/$(hostname)/docvault-${STAMP}.tar.gz"
rm -f "$ARCHIVE"
`, shellPath, cfg.IdentityURL, srcDir)
}

func renderLftpBookmarks(cfg WebDAVConfig) string {
	return fmt.Sprintf("docvault\t%s/\n", cfg.IdentityURL)
}

func renderGTKBookmarks(cfg WebDAVConfig) string {
	return fmt.Sprintf("davs://%s@%s/ Corporate DocVault\n", cfg.User, cfg.Host)
}

func addWebDAVDecoys(dst map[string]*vfs.Node, info env.Info) {
	cfg, ok := WebDAV()
	if !ok {
		return
	}
	switch info.Name {
	case "windows11", "windows-server-2022", "windows-server-2025":
		addWindowsWebDAVDecoys(dst, info.Base, info.Hostname, cfg)
	case "ubuntu-amd64":
		addLinuxWebDAVDecoys(dst, info.Base, cfg, "mlops", []string{"mlops", "ubuntu"}, "/srv/models", true)
	case "fedora":
		addLinuxWebDAVDecoys(dst, info.Base, cfg, "ops", []string{"ops", "fedora"}, "/var/backups", true)
	case "openeuler-loongarch":
		addLinuxWebDAVDecoys(dst, info.Base, cfg, "ops", []string{"ops", "openeuler"}, "/var/backups", true)
	case "opensuse-leap":
		addLinuxWebDAVDecoys(dst, info.Base, cfg, "ops", []string{"ops", "suse"}, "/var/backups", true)
	case "almalinux-ua":
		addLinuxWebDAVDecoys(dst, info.Base, cfg, "ops", []string{"ops", "alma"}, "/var/backups", true)
	case "astra-linux":
		addLinuxWebDAVDecoys(dst, info.Base, cfg, "ops", []string{"ops", "astra"}, "/var/backups", true)
	case "debian-riscv":
		addLinuxWebDAVDecoys(dst, info.Base, cfg, "ops", []string{"ops", "debian"}, "/srv/build", false)
	case "raspios":
		addLinuxWebDAVDecoys(dst, info.Base, cfg, "pi", []string{"pi", "ops"}, "/home/pi/scripts", false)
	case "dragonflybsd", "freebsd-amd64":
		addFreeBSDWebDAVDecoys(dst, info.Base, cfg)
	case "openbsd-arm64":
		addOpenBSDWebDAVDecoys(dst, cfg)
	case "solaris11":
		addSolarisWebDAVDecoys(dst, info.Base, cfg)
	case "aix":
		addAIXWebDAVDecoys(dst, cfg)
	case "haiku":
		addHaikuWebDAVDecoys(dst, info.Base, cfg)
	case "openwrt":
		addOpenWrtWebDAVDecoys(dst, cfg)
	case "arcaos":
		now := time.Now().UTC()
		lastMonth := time.Date(now.Year(), now.Month()-1, 1, 0, 0, 0, 0, time.UTC)
		mergeWebDAVNetrc(dst, cfg, "/home/operator/.netrc", "operator", "users", renderNetrc(cfg, true), true)
		putWebDAVFile(dst, "/home/operator/ARCHIVE.CMD", "operator", "users", 0o644, fmt.Sprintf(
			"/* Monthly copy of the host-link archive to the document vault */\r\n"+
				"'@ECHO OFF'\r\n"+
				"'CD \\PROGRAMS\\HOSTLINK\\ARCHIVE'\r\n"+
				"'curl --netrc -fsS -T HL%s.ZIP %s/hostlink/'\r\n"+
				"EXIT\r\n", lastMonth.Format("0601"), cfg.URL))
	default:
		// Retro/legacy personas (NetBSD/vax, Plan 9, OpenVMS, ULTRIX) omit WebDAV decoys.
	}
}

func addWindowsWebDAVDecoys(dst map[string]*vfs.Node, base *vfs.Base, hostname string, cfg WebDAVConfig) {
	netrc := renderNetrc(cfg, true)
	rclone := renderRcloneConf(cfg, true)

	// _netrc (curl.exe / Git / Python on Windows).
	mergeWebDAVNetrc(dst, cfg, "/C/Users/Administrator/_netrc", "Administrator", "Administrators", netrc, true)
	mergeWebDAVNetrc(dst, cfg, "/C/Users/ops/_netrc", "ops", "Administrators", netrc, true)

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
		cfg.Host, cfg.User, cfg.Password,
		cfg.URL, cfg.User, cfg.Password,
		cfg.IdentityURL,
	)
	appendOrPutWebDAVFile(dst, base, cfg,
		"/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
		"Administrator", "Administrators", 0o600, adminPSHistory)

	opsPSHistory := fmt.Sprintf(
		"Get-PSDrive -PSProvider FileSystem\r\n"+
			"net use Z: %s /user:%s %s /persistent:yes\r\n"+
			"rclone lsd docvault:\r\n",
		cfg.URL, cfg.User, cfg.Password,
	)
	appendOrPutWebDAVFile(dst, base, cfg,
		"/C/Users/ops/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
		"ops", "Administrators", 0o600, opsPSHistory)

	// Startup logon batch script re-seeding Windows Credential Manager + Z: WebDAV drive.
	startupCmd := fmt.Sprintf(
		"@echo off\r\n"+
			"REM Reconnect Corporate DocVault WebDAV drive at logon\r\n"+
			"cmdkey /generic:%s /user:%s /pass:%s >nul 2>&1\r\n"+
			"net use Z: %s /user:%s %s /persistent:yes >nul 2>&1\r\n",
		cfg.Host, cfg.User, cfg.Password,
		cfg.URL, cfg.User, cfg.Password,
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
		fmt.Sprintf("[InternetShortcut]\r\nURL=%s/\r\n", cfg.URL))

	// Windows Credential Manager / Web Vault metadata markers (matching cmdkey / vaultcmd output).
	putWebDAVFile(dst,
		"/C/Users/Administrator/AppData/Roaming/Microsoft/Credentials/DFBE70A7E5CC19A398EBF1B96859CE5D",
		"Administrator", "Administrators", 0o600,
		fmt.Sprintf("DPAPI_CRED_BLOB_V1\x00%s\x00%s\x00", cfg.Host, cfg.User))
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
		cfg.Host, cfg.User, cfg.IdentityURL,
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
`, cfg.Host, cfg.User, cfg.IdentityURL)
	putWebDAVFile(dst,
		"/C/Users/Administrator/AppData/Roaming/Cyberduck/Bookmarks/DocVault-Storage.duck",
		"Administrator", "Administrators", 0o644, duckBookmark)

	// PowerShell document sync script in ops\Documents.
	hostSlug := strings.ToLower(strings.TrimSpace(hostname))
	if hostSlug == "" {
		hostSlug = "workstation-01"
	}
	syncPS1 := fmt.Sprintf(
		"# Nightly archive push to Corporate DocVault WebDAV\r\n"+
			"$WebDavUri = \"%s\"\r\n"+
			"$Archive = \"$env:TEMP\\%s-exports.zip\"\r\n"+
			"Compress-Archive -Path \"C:\\Users\\ops\\Documents\\*\" -DestinationPath $Archive -Force\r\n"+
			"curl.exe -fsS -T $Archive \"$WebDavUri/%s/exports.zip\"\r\n",
		cfg.IdentityURL, hostSlug, hostSlug,
	)
	putWebDAVFile(dst, "/C/Users/ops/Documents/sync-docvault.ps1", "ops", "Administrators", 0o644, syncPS1)

	// Registry backup configuring Windows WebClient BasicAuthLevel + persistent Z: drive.
	regUNC := strings.ReplaceAll(cfg.WinUNC, `\`, `\\`)
	regExport := fmt.Sprintf(
		"Windows Registry Editor Version 5.00\r\n\r\n"+
			"; Enable HTTPS WebDAV Basic authentication and map Z: to DocVault\r\n"+
			"; CLI equivalent: net use Z: %s /user:%s %s /persistent:yes\r\n"+
			"[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\WebClient\\Parameters]\r\n"+
			"\"BasicAuthLevel\"=dword:00000002\r\n"+
			"\"FileSizeLimitInBytes\"=dword:ffffffff\r\n\r\n"+
			"[HKEY_CURRENT_USER\\Network\\Z]\r\n"+
			"\"RemotePath\"=\"%s\"\r\n"+
			"\"UserName\"=\"%s\"\r\n"+
			"\"ProviderName\"=\"Web Client Network\"\r\n"+
			"\"ProviderType\"=dword:002e0000\r\n"+
			"\"ConnectionType\"=dword:00000001\r\n",
		cfg.URL, cfg.User, cfg.Password, regUNC, cfg.User,
	)
	putWebDAVFile(dst, "/C/Users/Administrator/Documents/docvault-webdav.reg", "Administrator", "Administrators", 0o644, regExport)
}

func addLinuxWebDAVDecoys(
	dst map[string]*vfs.Node,
	base *vfs.Base,
	cfg WebDAVConfig,
	primaryUser string,
	users []string,
	backupSrc string,
	desktopBookmarks bool,
) {
	const primaryUID = 1001
	netrc := renderNetrc(cfg, false)
	rclone := renderRcloneConf(cfg, false)
	davSecrets := renderDavfs2Secrets(cfg)
	lftp := renderLftpBookmarks(cfg)

	// System-wide davfs2 secrets, config, systemd mount unit, cron job, and backup script.
	putWebDAVFile(dst, "/etc/davfs2/secrets", "root", "root", 0o600, davSecrets)
	putWebDAVFile(dst, "/etc/davfs2/davfs2.conf", "root", "root", 0o644, renderDavfs2Conf())
	putWebDAVFile(dst, "/etc/systemd/system/mnt-docvault.mount", "root", "root", 0o644, renderSystemdDavMount(cfg, primaryUID, primaryUID))
	putWebDAVFile(dst, "/etc/cron.d/docvault-sync", "root", "root", 0o644,
		"30 2 * * * root /usr/local/bin/docvault-sync.sh >/var/log/docvault-sync.log 2>&1\n")
	putWebDAVFile(dst, "/usr/local/bin/docvault-sync.sh", "root", "root", 0o750, renderUnixSyncScript(cfg, "/bin/sh", backupSrc))

	// Root credentials.
	mergeWebDAVNetrc(dst, cfg, "/root/.netrc", "root", "root", netrc, false)
	putWebDAVFile(dst, "/root/.config/rclone/rclone.conf", "root", "root", 0o600, rclone)
	putWebDAVFile(dst, "/root/.local/share/lftp/bookmarks", "root", "root", 0o600, lftp)

	// Per-user credentials.
	for _, u := range users {
		home := "/home/" + u
		mergeWebDAVNetrc(dst, cfg, home+"/.netrc", u, u, netrc, false)
		putWebDAVFile(dst, home+"/.davfs2/secrets", u, u, 0o600, davSecrets)
		if u == primaryUser {
			putWebDAVFile(dst, home+"/.config/rclone/rclone.conf", u, u, 0o600, rclone)
			putWebDAVFile(dst, home+"/.local/share/lftp/bookmarks", u, u, 0o600, lftp)
		}
		if desktopBookmarks {
			putWebDAVFile(dst, home+"/.config/gtk-3.0/bookmarks", u, u, 0o644, renderGTKBookmarks(cfg))
		}
		appendBaseFile(dst, base, cfg, home+"/.bash_history",
			fmt.Sprintf("curl -fsSI %s/\n", cfg.IdentityURL))
	}

	// Augment existing /etc/fstab and /root/.bash_history without clobbering persona entries.
	appendBaseFile(dst, base, cfg, "/etc/fstab",
		fmt.Sprintf("%s/  /mnt/docvault  davfs  _netdev,rw,user,noauto  0  0\n", cfg.URL))
	appendBaseFile(dst, base, cfg, "/root/.bash_history",
		fmt.Sprintf("mount /mnt/docvault\ncurl -fsSI %s/\n", cfg.IdentityURL))
}

func addFreeBSDWebDAVDecoys(dst map[string]*vfs.Node, base *vfs.Base, cfg WebDAVConfig) {
	netrc := renderNetrc(cfg, false)
	rclone := renderRcloneConf(cfg, false)
	davSecrets := renderDavfs2Secrets(cfg)

	putWebDAVFile(dst, "/usr/local/etc/davfs2/secrets", "root", "wheel", 0o600, davSecrets)
	putWebDAVFile(dst, "/usr/local/sbin/docvault-sync.sh", "root", "wheel", 0o750, renderUnixSyncScript(cfg, "/bin/sh", "/etc /usr/local/etc"))
	mergeWebDAVNetrc(dst, cfg, "/root/.netrc", "root", "wheel", netrc, false)
	putWebDAVFile(dst, "/root/.config/rclone/rclone.conf", "root", "wheel", 0o600, rclone)
	mergeWebDAVNetrc(dst, cfg, "/home/ops/.netrc", "ops", "ops", netrc, false)
	putWebDAVFile(dst, "/home/ops/.davfs2/secrets", "ops", "ops", 0o600, davSecrets)
	putWebDAVFile(dst, "/home/ops/.config/rclone/rclone.conf", "ops", "ops", 0o600, rclone)
	putWebDAVFile(dst, "/home/ops/.local/share/lftp/bookmarks", "ops", "ops", 0o600, renderLftpBookmarks(cfg))
	appendBaseFile(dst, base, cfg, "/etc/fstab",
		fmt.Sprintf("# Corporate DocVault WebDAV (mount_davfs)\n# %s/  /mnt/docvault  davfs  rw,noauto  0  0\n", cfg.URL))
}

func addOpenBSDWebDAVDecoys(dst map[string]*vfs.Node, cfg WebDAVConfig) {
	netrc := renderNetrc(cfg, false)
	rclone := renderRcloneConf(cfg, false)

	mergeWebDAVNetrc(dst, cfg, "/root/.netrc", "root", "wheel", netrc, false)
	mergeWebDAVNetrc(dst, cfg, "/home/ops/.netrc", "ops", "ops", netrc, false)
	putWebDAVFile(dst, "/home/ops/.config/rclone/rclone.conf", "ops", "ops", 0o600, rclone)
	putWebDAVFile(dst, "/home/ops/docvault-sync.sh", "ops", "ops", 0o750, renderUnixSyncScript(cfg, "/bin/ksh", "/etc/pf.conf /etc/hostname.*"))
}

func addSolarisWebDAVDecoys(dst map[string]*vfs.Node, base *vfs.Base, cfg WebDAVConfig) {
	netrc := renderNetrc(cfg, false)
	rclone := renderRcloneConf(cfg, false)

	mergeWebDAVNetrc(dst, cfg, "/root/.netrc", "root", "root", netrc, false)
	mergeWebDAVNetrc(dst, cfg, "/export/home/jwalsh/.netrc", "jwalsh", "staff", netrc, false)
	putWebDAVFile(dst, "/export/home/jwalsh/.config/rclone/rclone.conf", "jwalsh", "staff", 0o600, rclone)
	putWebDAVFile(dst, "/export/home/jwalsh/scripts/docvault-upload.sh", "jwalsh", "staff", 0o750,
		renderUnixSyncScript(cfg, "/usr/bin/bash", "/export/home/jwalsh/Documents"))
	appendBaseFile(dst, base, cfg, "/export/home/jwalsh/.bash_history",
		fmt.Sprintf("curl -fsSI %s/\n", cfg.IdentityURL))
}

func addAIXWebDAVDecoys(dst map[string]*vfs.Node, cfg WebDAVConfig) {
	netrc := renderNetrc(cfg, false)

	mergeWebDAVNetrc(dst, cfg, "/root/.netrc", "root", "system", netrc, false)
	mergeWebDAVNetrc(dst, cfg, "/home/ops/.netrc", "ops", "staff", netrc, false)
	putWebDAVFile(dst, "/home/ops/docvault-archive.sh", "ops", "staff", 0o750,
		renderUnixSyncScript(cfg, "/usr/bin/ksh", "/etc/filesystems /home/ops/Documents"))
}

func addHaikuWebDAVDecoys(dst map[string]*vfs.Node, base *vfs.Base, cfg WebDAVConfig) {
	netrc := renderNetrc(cfg, false)
	rclone := renderRcloneConf(cfg, false)

	mergeWebDAVNetrc(dst, cfg, "/boot/home/.netrc", "user", "root", netrc, false)
	putWebDAVFile(dst, "/boot/home/config/settings/rclone/rclone.conf", "user", "root", 0o600, rclone)
	putWebDAVFile(dst, "/boot/home/Documents/docvault-sync.sh", "user", "root", 0o755,
		renderUnixSyncScript(cfg, "/bin/bash", "/boot/home/Documents"))
	appendBaseFile(dst, base, cfg, "/boot/home/.bash_history",
		fmt.Sprintf("curl -fsSI %s/\n", cfg.IdentityURL))
}

func addOpenWrtWebDAVDecoys(dst map[string]*vfs.Node, cfg WebDAVConfig) {
	mergeWebDAVNetrc(dst, cfg, "/root/.netrc", "root", "root", renderNetrc(cfg, false), false)
	putWebDAVFile(dst, "/root/docvault-sync.sh", "root", "root", 0o750, renderUnixSyncScript(cfg, "/bin/sh", "/etc/config"))
}
