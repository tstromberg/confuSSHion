package livedin

import (
	"fmt"
	"strings"
	"time"
)

func (s *seeder) seedWindows11() {
	// Mundane PowerShell history (canary/webdav appends DocVault lines after these).
	s.putFile(
		"/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
		"Administrator", "Administrators", 0o600, epochToday,
		strings.Join([]string{
			"nvidia-smi",
			"Get-Service sshd",
			"Get-NetIPAddress -AddressFamily IPv4",
			"dir C:\\Users\\Administrator\\Documents",
			"Get-EventLog -LogName Security -Newest 15",
			"ipconfig /all",
			"systeminfo | findstr /B /C:\"OS Name\" /C:\"System Boot\"",
		}, "\r\n")+"\r\n",
	)
	s.putFile(
		"/C/Users/ops/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
		"ops", "Administrators", 0o600, epochToday,
		strings.Join([]string{
			"nvidia-smi",
			"cd C:\\Users\\ops\\Documents",
			"dir",
			"type render-queue.txt",
			"Get-Process | Sort-Object CPU -Descending | Select-Object -First 10",
		}, "\r\n")+"\r\n",
	)

	// Realistic Windows Downloads clutter (zero-RAM PE/MSI/ZIP stubs).
	s.putSynthetic("/C/Users/Administrator/Downloads/npp.8.7.Installer.x64.exe",
		"Administrator", "Administrators", 0o644, epochMaint, magicPE, 4<<20, 6<<20)
	s.putSynthetic("/C/Users/Administrator/Downloads/putty-64bit-0.81-installer.msi",
		"Administrator", "Administrators", 0o644, epochMaint, magicMSI, 3<<20, 5<<20)
	s.putSynthetic("/C/Users/Administrator/Downloads/7z2408-x64.msi",
		"Administrator", "Administrators", 0o644, epochInstall, magicMSI, 1800<<10, 2400<<10)
	s.putSynthetic("/C/Users/ops/Downloads/blender-4.2.1-windows-x64.zip",
		"ops", "Administrators", 0o644, epochMaint, magicZip, 290<<20, 340<<20)
	s.putFile("/C/Users/ops/Downloads/CUDA_12.4_notes.txt", "ops", "Administrators", 0o644, epochMaint,
		"Studio Driver 552.22 confirmed stable with Blender Cycles OptiX.\r\n"+
			"Do NOT update to Game Ready branch without testing overnight batch.\r\n")

	// Desktop & Documents clutter (camouflaging canary docs).
	s.putFile("/C/Users/Administrator/Desktop/TODO.txt", "Administrator", "Administrators", 0o644, epochRecent,
		"- Check Windows Update reboot policy (disabled during render hours)\r\n"+
			"- Clear old frames from C:\\Temp\r\n"+
			"- Rotate local ops password next month\r\n")
	s.putFile("/C/Users/ops/Desktop/render-status.txt", "ops", "Administrators", 0o644, epochToday,
		"Batch #418 (Lobby_Final_v3.blend): completed 04:18 UTC (240 frames, 0 errors)\r\n"+
			"Batch #419 (Exterior_Dusk_v2.blend): queued\r\n")
	s.putFile("/C/Users/ops/Documents/Copy of render-queue.txt", "ops", "Administrators", 0o644, epochMaint,
		"Blender 4.1 batch queue (archived before 4.2 upgrade).\r\n")
	s.putFile("/C/Users/ops/Documents/render-queue (old).txt", "ops", "Administrators", 0o644, epochInstall,
		"Old single-frame test list.\r\n")

	s.seedBoringDocs("/C/Users/Administrator/Documents", "Administrator", "Administrators", true)
	s.seedBoringDocs("/C/Users/ops/Documents", "ops", "Administrators", true)

	// SSH known_hosts + Temp debris + sshd backup.
	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(50)}
	s.seedSSHKnownHosts("/C/Users/Administrator/.ssh", "Administrator", "Administrators", peers)
	s.seedSSHKnownHosts("/C/Users/ops/.ssh", "ops", "Administrators", peers)
	s.backupConfig("/C/ProgramData/ssh/sshd_config", "/C/ProgramData/ssh/sshd_config.bak", "#", "before enabling key auth")

	s.putFile("/C/Temp/blender_crash.txt", "ops", "Administrators", 0o644, epochRecent,
		"# Blender 4.2.1, Commit date: 2024-08-19\r\n"+
			"bpy.context.scene.cycles.device = 'GPU'\r\n"+
			"# backtrace: CUDA_ERROR_OUT_OF_MEMORY in cuMemAlloc (scene exceeded 24GB VRAM)\r\n")
	s.putFile("/C/Temp/netcheck.log", "Administrator", "Administrators", 0o644, epochRecent,
		fmt.Sprintf("Pinging %s with 32 bytes of data:\r\nReply from %s: bytes=32 time<1ms TTL=64\r\n", s.peerIP(1), s.peerIP(1)))
	s.putFile("/C/Users/Administrator/AppData/Local/Temp/aria-debug-4112.log",
		"Administrator", "Administrators", 0o644, epochToday,
		"Telemetry uploader initialized (offline queue empty)\r\n")
	s.putFile("/C/Users/ops/AppData/Local/Temp/cycles_cache.log",
		"ops", "Administrators", 0o644, epochRecent,
		"OptiX kernel cache loaded: 18 kernels ready (sm_89)\r\n")
	s.putFile("/C/Users/mreed/Desktop/shortcuts.txt", "mreed", "Users", 0o644, epochMaint,
		"Render farm share: \\\\nas-01\\renders\r\n")
}

func (s *seeder) seedWindowsXP() {
	s.putFile("/C/Documents and Settings/Administrator/Desktop/TODO.txt", "Administrator", "Administrators", 0o644, epochRecent,
		"- Renew self-signed Apache SSL cert before next quarter\r\n"+
			"- Archive old Apache access.log monthly\r\n"+
			"- Do not upgrade PHP beyond 5.3 (legacy payroll forms break)\r\n")
	s.putFile("/C/Documents and Settings/ops/Desktop/apache-notes.txt", "ops", "Administrators", 0o644, epochToday,
		"Apache2.2 service running on 80/443 (httpd.conf backed up).\r\n")
	s.seedBoringDocs("/C/Documents and Settings/Administrator/My Documents", "Administrator", "Administrators", true)
	s.seedBoringDocs("/C/Documents and Settings/ops/My Documents", "ops", "Administrators", true)

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(50)}
	s.seedSSHKnownHosts("/C/Documents and Settings/Administrator/.ssh", "Administrator", "Administrators", peers)
	s.seedSSHKnownHosts("/C/Documents and Settings/ops/.ssh", "ops", "Administrators", peers)
	s.backupConfig("/C/cygwin/etc/sshd_config", "/C/cygwin/etc/sshd_config.bak", "#", "before enabling key auth")

	s.putFile("/C/Temp/netcheck.log", "Administrator", "Administrators", 0o644, epochRecent,
		fmt.Sprintf("Pinging %s with 32 bytes of data:\r\nReply from %s: bytes=32 time<1ms TTL=128\r\n", s.peerIP(1), s.peerIP(1)))
	s.putFile("/C/Documents and Settings/jcarter/Desktop/intranet.url", "jcarter", "Users", 0o644, epochMaint,
		"[InternetShortcut]\r\nURL=http://localhost/\r\n")
}

func (s *seeder) seedWindowsServer(is2025 bool) {
	psHistory := []string{
		"Get-Service W3SVC,sshd",
		"Get-NetIPAddress -AddressFamily IPv4",
		"dir C:\\inetpub\\wwwroot",
		"Get-EventLog -LogName System -Newest 20",
		"ipconfig /all",
		"systeminfo | findstr /B /C:\"OS Name\" /C:\"System Boot\"",
	}
	if is2025 {
		psHistory = append([]string{"nvidia-smi"}, psHistory...)
	}
	s.putFile(
		"/C/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
		"Administrator", "Administrators", 0o600, epochToday,
		strings.Join(psHistory, "\r\n")+"\r\n",
	)
	s.putFile(
		"/C/Users/ops/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
		"ops", "Administrators", 0o600, epochToday,
		strings.Join([]string{
			"sc query W3SVC",
			"cd C:\\inetpub\\wwwroot",
			"dir",
			"Get-Process | Sort-Object CPU -Descending | Select-Object -First 10",
		}, "\r\n")+"\r\n",
	)

	s.putSynthetic("/C/Users/Administrator/Downloads/npp.8.7.Installer.x64.exe",
		"Administrator", "Administrators", 0o644, epochMaint, magicPE, 4<<20, 6<<20)
	s.putSynthetic("/C/Users/Administrator/Downloads/7z2408-x64.msi",
		"Administrator", "Administrators", 0o644, epochInstall, magicMSI, 1800<<10, 2400<<10)
	s.putFile("/C/Users/Administrator/Desktop/TODO.txt", "Administrator", "Administrators", 0o644, epochRecent,
		"- Review IIS W3SVC1 logs before monthly archive\r\n"+
			"- Verify PostgreSQL nightly pg_dump job\r\n"+
			"- Coordinate Patch Tuesday reboot window\r\n")
	s.seedBoringDocs("/C/Users/Administrator/Documents", "Administrator", "Administrators", true)
	s.seedBoringDocs("/C/Users/ops/Documents", "ops", "Administrators", true)

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(50)}
	s.seedSSHKnownHosts("/C/Users/Administrator/.ssh", "Administrator", "Administrators", peers)
	s.seedSSHKnownHosts("/C/Users/ops/.ssh", "ops", "Administrators", peers)
	s.backupConfig("/C/ProgramData/ssh/sshd_config", "/C/ProgramData/ssh/sshd_config.bak", "#", "before enabling key auth")

	s.putFile("/C/Temp/netcheck.log", "Administrator", "Administrators", 0o644, epochRecent,
		fmt.Sprintf("Pinging %s with 32 bytes of data:\r\nReply from %s: bytes=32 time<1ms TTL=128\r\n", s.peerIP(1), s.peerIP(1)))
}

func (s *seeder) seedWindows311() {
	s.putFile("/C/DOCS/TODO.TXT", "user", "WORKGROUP", 0o644, epochRecent,
		"- Defrag C: before Friday backup\r\n"+
			"- Keep Trumpet Winsock TCPMAN running for WinHTTPD\r\n"+
			"- Test 3Com 3C509B IRQ 10 jumper settings\r\n")
	s.putFile("/C/DOCS/PHONE.TXT", "user", "WORKGROUP", 0o644, epochMaint,
		"CompuServe dialup: 555-0142 (14.4k V.32bis)\r\nNetcom POP: 555-0198\r\n")
	s.backupConfig("/C/AUTOEXEC.BAT", "/C/AUTOEXEC.BAK", "REM", "before TCP/IP-32 install")
	s.backupConfig("/C/CONFIG.SYS", "/C/CONFIG.BAK", "REM", "before EMM386 tuning")
	s.putFile("/C/TEMP/MEM.TXT", "user", "WORKGROUP", 0o644, epochRecent,
		"Largest executable program size: 586K (600,064 bytes)\r\n")
}

func (s *seeder) seedWindows95() {
	s.putFile("/C/My Documents/TODO.TXT", "user", "WORKGROUP", 0o644, epochRecent,
		"- Run ScanDisk and Disk Defragmenter over weekend\r\n"+
			"- Test Personal Web Server 4.0 pages in Netscape Navigator 3.0\r\n")
	s.putFile("/C/WINDOWS/Desktop/Intranet.url", "user", "WORKGROUP", 0o644, epochMaint,
		"[InternetShortcut]\r\nURL=http://localhost/\r\n")
	s.backupConfig("/C/AUTOEXEC.BAT", "/C/AUTOEXEC.BAK", "REM", "before Cygwin PATH edit")
	s.putFile("/C/TEMP/scandisk.log", "user", "WORKGROUP", 0o644, epochRecent,
		"Microsoft ScanDisk for Windows: Drive C: contained no errors.\r\n")
}

func (s *seeder) seedWindowsNT351() {
	s.putFile("/C/users/default/TODO.txt", "Administrator", "Administrators", 0o644, epochRecent,
		"- Verify NT 3.51 SP5 tape backup completion\r\n"+
			"- Review IIS 1.0 C:\\InetPub\\scripts permissions\r\n")
	s.putFile("/C/TEMP/ntbackup.log", "Administrator", "Administrators", 0o644, epochRecent,
		"NTBACKUP: Backup of C: completed successfully (0 errors).\r\n")
	s.backupConfig("/C/WINNT35/system32/drivers/etc/hosts", "/C/WINNT35/system32/drivers/etc/hosts.bak", "#", "before DNS migration")
}

func (s *seeder) seedWindowsNT40() {
	s.putFile("/C/WINNT/Profiles/Administrator/Personal/TODO.txt", "Administrator", "Administrators", 0o644, epochRecent,
		"- Confirm SP6a hotfix Q246009 applied before Y2K rollover\r\n"+
			"- Rotate IIS 4.0 W3SVC1 logs weekly\r\n")
	s.putFile("/C/WINNT/Profiles/ops/Personal/sp6a-notes.txt", "ops", "Administrators", 0o644, epochToday,
		"NT 4.0 Option Pack + IIS 4.0 + SFU Telnet active.\r\n")
	s.backupConfig("/C/cygwin/etc/sshd_config", "/C/cygwin/etc/sshd_config.bak", "#", "before key auth")
	s.putFile("/C/TEMP/iis4-audit.log", "Administrator", "Administrators", 0o644, epochRecent,
		"IIS 4.0 service check: W3SVC running, MSADC present.\r\n")
}

func (s *seeder) seedHaiku() {
	// Note: on Haiku, /etc, /var, /tmp, /bin are symlinks to /boot/system/...
	// Always place files under real /boot/home and /boot/system paths!
	s.prependOrPut("/boot/home/.bash_history", "user", "root", 0o600, epochToday, strings.Join([]string{
		"pkgman update",
		"ls -la ~/Desktop",
		"ls -la ~/Documents",
		"cat /boot/system/settings/network/interfaces",
		"tail -n 30 /boot/system/var/log/syslog",
		"listdev | head -n 25",
	}, "\n")+"\n")

	peers := []string{s.jumpIP, s.peerIP(1), "git.haiku-os.org"}
	s.seedSSHKnownHosts("/boot/home/config/settings/ssh", "user", "root", peers)
	s.seedSSHKnownHosts("/boot/home/.ssh", "user", "root", peers)
	s.seedUnixDotfiles("/boot/home", "user", "root", "bash")

	// Haiku Mail stores messages as individual files under /boot/home/mail/in/.
	s.putFile("/boot/home/mail/in/Re__beta5_wifi_driver_notes", "user", "root", 0o644, epochRecent,
		"From: dev-list@lab.local\nTo: user@"+s.host+"\nSubject: Re: beta5 driver notes\n\n"+
			"ipro1000 gigabit NIC works cleanly on R1/beta5; keep static IP in /boot/system/settings/network/interfaces.\n")
	s.putFile("/boot/home/mail/in/Nightly_pkgman_reminder", "user", "root", 0o644, epochMaint,
		"From: ops@lab.local\nTo: user@"+s.host+"\nSubject: pkgman mirror maintenance\n\n"+
			"Internal HaikuPorts cache mirror will briefly reload Sunday 04:00 UTC.\n")

	// Desktop, Downloads, Documents, and Haiku settings clutter.
	s.putFile("/boot/home/Desktop/notes.txt", "user", "root", 0o644, epochRecent,
		"Haiku workstation notes:\n- SSH enabled via launch_daemon\n- Check haikuports build tree when time permits\n")
	s.putSynthetic("/boot/home/Downloads/git-2.45.2-1-x86_64.hpkg",
		"user", "root", 0o644, epochMaint, magicHPKG, 4<<20, 7<<20)
	s.putSynthetic("/boot/home/Downloads/screenshot1.png",
		"user", "root", 0o644, epochRecent, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, 90<<10, 260<<10)
	s.seedBoringDocs("/boot/home/Documents", "user", "root", false)

	s.putFile("/boot/home/config/settings/Terminal", "user", "root", 0o644, epochInstall,
		"Terminal settings {\n\tFontSize 12\n\tHalfFontFamily \"Noto Sans Mono\"\n}\n")
	s.backupConfig("/boot/system/settings/ssh/sshd_config", "/boot/system/settings/ssh/sshd_config.bak", "#", "prior sshd_config")
	s.putFile("/boot/system/cache/tmp/pkgman-check.log", "user", "root", 0o644, epochRecent,
		"Fetching repository info for HaikuPorts... up to date.\n")
}

func (s *seeder) seedOpenWrt() {
	// Note: on OpenWrt, /var is a symlink to tmp, so all runtime/log files
	// must be placed under /tmp (never /var/...).
	s.putFile("/root/.ash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"uci show network",
		"uci show wireless",
		"cat /tmp/dhcp.leases",
		"logread | tail -n 30",
		"ip neigh show",
		"df -h",
		"opkg list-upgradable",
		"nft list ruleset | head -n 40",
	}, "\n")+"\n")

	s.seedSSHKnownHosts("/root/.ssh", "root", "root", []string{s.jumpIP, s.peerIP(1)})
	s.backupConfig("/etc/config/firewall", "/etc/config/firewall.bak", "#", "saved before guest VLAN test")
	s.backupConfig("/etc/config/wireless", "/etc/config/wireless.orig", "#", "previous channel 1 config")

	// Classic OpenWrt /tmp/dhcp.leases with mundane office LAN devices.
	exp := s.now.Add(9 * time.Hour).Unix()
	leases := fmt.Sprintf(
		"%d 3c:22:fb:4a:91:08 %s thinkpad-t14 *\n"+
			"%d 00:11:32:9e:4c:21 %s synology-nas *\n"+
			"%d d4:85:64:1b:7e:a0 %s hp-laserjet-400 *\n"+
			"%d a4:83:e7:2c:55:19 %s macbook-ops *\n"+
			"%d f0:18:98:77:3a:c2 %s iphone-office *\n",
		exp, s.peerIP(104),
		exp+1800, s.peerIP(108),
		exp+3200, s.peerIP(115),
		exp+4100, s.peerIP(121),
		exp+5200, s.peerIP(134),
	)
	s.putFile("/tmp/dhcp.leases", "root", "root", 0o644, epochToday, leases)
	s.putFile("/tmp/resolv.conf.d/resolv.conf.auto", "root", "root", 0o644, epochToday,
		fmt.Sprintf("# Interface wan\nnameserver %s\nnameserver 1.1.1.1\n", s.peerIP(1)))
	s.putFile("/tmp/log/dropbear.log", "root", "root", 0o600, epochToday,
		s.buildSSHNoiseLines(false, "dropbear", "root"))
	s.putSynthetic("/root/sysupgrade-backup-2026-10.tar.gz", "root", "root", 0o600, epochMaint, magicGzip, 28<<10, 64<<10)
	s.putFile("/root/router-notes.txt", "root", "root", 0o644, epochRecent,
		"EdgeRouter X ("+s.host+") notes:\n"+
			"- Keep overlay free space > 2MB before running opkg upgrade\n"+
			"- Printer reserved at "+s.peerIP(115)+"\n")
	s.putSynthetic("/tmp/opkg-lists/openwrt_base", "root", "root", 0o644, epochMaint, magicGzip, 60<<10, 140<<10)
	s.putFile("/etc/crontabs/root", "root", "root", 0o600, epochMaint,
		"# Renew DDNS and trim old leases\n"+
			"*/15 * * * * /usr/lib/ddns/dynamic_dns_updater.sh -- start >/dev/null 2>&1\n"+
			"0 4 * * 0 /sbin/logread -l 200 > /tmp/log/weekly.log\n")
	s.putFile("/etc/ethers", "root", "root", 0o644, epochInstall,
		fmt.Sprintf("d4:85:64:1b:7e:a0 %s\n00:11:32:9e:4c:21 %s\n", s.peerIP(115), s.peerIP(108)))
}

func (s *seeder) seedNetlinkGPON() {
	s.putFile("/root/.ash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"cat /etc/version",
		"ifconfig",
		"route -n",
		"cat /var/log/messages | tail -n 20",
		"ps",
		"free",
	}, "\n")+"\n")
	s.backupConfig("/var/config/lastgood.xml", "/var/config/lastgood.xml.bak", "<!--", "backup before ISP VLAN change -->")
	exp := s.now.Add(11 * time.Hour).Unix()
	s.putFile("/tmp/dhcp.leases", "root", "root", 0o644, epochToday, fmt.Sprintf(
		"%d 8c:85:90:14:22:a1 192.168.1.102 DESKTOP-HOME *\n"+
			"%d 64:a2:f9:7c:31:08 192.168.1.105 Android-TV *\n"+
			"%d ac:de:48:00:11:22 192.168.1.109 iPhone *\n",
		exp, exp+900, exp+2100))
	s.putFile("/tmp/pon_status.txt", "root", "root", 0o644, epochToday,
		"ONU State: O5 (Operation)\nRx Optical Power: -18.42 dBm\nTx Optical Power: 2.15 dBm\nTemperature: 43.2 C\n")
	s.putFile("/var/log/boa_access.log", "root", "root", 0o644, epochToday, fmt.Sprintf(
		"192.168.1.102 - - [%s] \"GET /admin/login.asp HTTP/1.1\" 200 1842\n"+
			"192.168.1.102 - - [%s] \"GET /admin/status.asp HTTP/1.1\" 200 4120\n",
		s.now.Add(-5*time.Hour).Format("02/Jan/2006:15:04:05 +0000"),
		s.now.Add(-5*time.Hour+12*time.Second).Format("02/Jan/2006:15:04:05 +0000")))
	s.prependOrPut("/var/log/messages", "root", "root", 0o644, epochToday,
		s.buildSSHNoiseLines(false, "dropbear", "admin"))
}

func (s *seeder) seedHiSiliconDVR() {
	s.putFile("/root/.ash_history", "root", "root", 0o600, epochToday, strings.Join([]string{
		"cat /proc/umap/venc",
		"cat /proc/media-mem",
		"df -h",
		"ps",
		"netstat -tlnp",
		"tail -n 20 /var/log/messages",
	}, "\n")+"\n")
	s.backupConfig("/mnt/mtd/Config/General", "/mnt/mtd/Config/General.bak", "//", "backup before PAL channel retune")
	day := s.now.Format("2006-01-02")
	for ch := 1; ch <= 4; ch++ {
		p := fmt.Sprintf("/mnt/hdd0/record/%s/ch%02d/080000-090000.h264", day, ch)
		s.putSynthetic(p, "root", "root", 0o644, epochToday, []byte{0x00, 0x00, 0x00, 0x01, 0x67, 0x4d, 0x00, 0x28}, 12<<20, 24<<20)
	}
	s.putFile("/mnt/mtd/Log/motion.log", "root", "root", 0o644, epochToday, fmt.Sprintf(
		"%s CH01 MotionDetect start (area=front_gate)\n"+
			"%s CH01 MotionDetect stop (duration=14s)\n"+
			"%s CH03 MotionDetect start (area=loading_bay)\n"+
			"%s CH03 MotionDetect stop (duration=22s)\n",
		s.now.Add(-3*time.Hour).Format("2006-01-02 15:04:05"),
		s.now.Add(-3*time.Hour+14*time.Second).Format("2006-01-02 15:04:05"),
		s.now.Add(-42*time.Minute).Format("2006-01-02 15:04:05"),
		s.now.Add(-42*time.Minute+22*time.Second).Format("2006-01-02 15:04:05"),
	))
	s.putFile("/var/log/uc-httpd.log", "root", "root", 0o644, epochToday, fmt.Sprintf(
		"192.168.1.42 - - [%s] \"GET /Login.htm HTTP/1.1\" 200 612\n"+
			"192.168.1.42 - - [%s] \"POST /login.rsp HTTP/1.1\" 200 47\n",
		s.now.Add(-2*time.Hour).Format("02/Jan/2006:15:04:05 +0000"),
		s.now.Add(-2*time.Hour+8*time.Second).Format("02/Jan/2006:15:04:05 +0000"),
	))
	s.prependOrPut("/var/log/messages", "root", "root", 0o644, epochToday,
		s.buildSSHNoiseLines(false, "dropbear", "admin"))
}

func (s *seeder) seedPlan9() {
	s.putFile("/usr/glenda/lib/profile.old", "glenda", "sys", 0o644, epochMaint,
		"# old profile before rio font tweak\nbind -a $home/bin/rc /bin\nbind -a $home/bin/$cputype /bin\n")
	s.putFile("/usr/glenda/tmp/notes", "glenda", "sys", 0o644, epochRecent,
		"9front node ("+s.host+") notes:\n"+
			"- cwfs dump runs at 05:00\n"+
			"- keep factotum keys loaded on auth server only\n"+
			"- check /sys/log/ssh for stray scans\n")
	s.putFile("/usr/glenda/tmp/test.c", "glenda", "sys", 0o644, epochMaint,
		"#include <u.h>\n#include <libc.h>\n\nvoid\nmain(void)\n{\n\tprint(\"hello from 9front\\n\");\n\texits(nil);\n}\n")
	s.putFile("/usr/glenda/tmp/check.rc", "glenda", "sys", 0o755, epochRecent,
		"#!/bin/rc\nsysinfo\ncat /dev/swap\n")
	s.putFile("/usr/glenda/doc/9grid-notes.txt", "glenda", "sys", 0o644, epochRecent,
		"9grid cluster notes:\n- cpu/auth host: "+s.host+" ("+s.ipv4+")\n- gateway: "+s.peerIP(1)+"\n")
	s.putFile("/mail/box/glenda/mbox", "glenda", "sys", 0o644, epochRecent, fmt.Sprintf(
		"From bootes %s\nTo: glenda\nSubject: cwfs dump complete\n\n"+
			"cwfs64x: dump completed cleanly (0 blocks modified since last snapshot).\n",
		s.now.AddDate(0, 0, -2).Format(time.ANSIC)))
	s.putFile("/sys/log/cron", "sys", "sys", 0o644, epochToday, fmt.Sprintf(
		"%s %s glenda: ran /rc/bin/nightly-check\n",
		s.now.Add(-5*time.Hour).Format(time.Stamp), s.host))
	s.prependOrPut("/sys/log/ssh", "sys", "sys", 0o644, epochToday, fmt.Sprintf(
		"%s %s sshserve: incoming connection from %s\n"+
			"%s %s sshserve: auth failed for user root from 185.220.101.42\n",
		s.now.Add(-14*time.Hour).Format(time.Stamp), s.host, s.jumpIP,
		s.now.Add(-6*time.Hour).Format(time.Stamp), s.host,
	))
	s.putFile("/adm/users", "adm", "sys", 0o664, epochInstall,
		"-1:adm:adm:\n0:none:adm:\n1:tor:tor:\n100:glenda:glenda:\n101:bootes:bootes:\n102:mreed:mreed:\n"+
			"10000:sys::glenda,bootes,mreed\n10001:upas:upas:glenda,bootes\n")
}

func (s *seeder) seedOpenVMS() {
	// Note: DCL's cmdDirectory appends ";1" automatically to every filename,
	// so VFS filenames here must NOT include ";1" suffixes. Also /tmp is a
	// symlink to /SYS$SYSROOT/SYSMGR, so place files under /SYS$SYSROOT and /DSA0.
	node := strings.ToUpper(s.host)

	const opcom = "%%%%%%%%%%%"
	s.putFile("/SYS$SYSROOT/SYSMGR/OPERATOR.LOG", "SYSTEM", "SYSTEM", 0o644, epochToday, fmt.Sprintf(
		"%s  OPCOM  %s  %s\r\n"+
			"Operator _OPA0: has been enabled, username SYSTEM\r\n"+
			"%s  OPCOM  %s  %s\r\n"+
			"Message from user TCPIP$SSH on %s\r\n"+
			"VSI OpenSSH server listening on %s:22\r\n"+
			"%s  OPCOM  %s  %s\r\n"+
			"Message from user BATCH on %s\r\n"+
			"Job NIGHTLY_BACKUP (queue SYS$BATCH, entry 412) completed with status %%X00000001\r\n",
		opcom, strings.ToUpper(s.now.AddDate(0, 0, -14).Format("2-Jan-2006 15:04:05.00")), opcom,
		opcom, strings.ToUpper(s.now.AddDate(0, 0, -14).Format("2-Jan-2006 15:04:12.00")), opcom, node, s.ipv4,
		opcom, strings.ToUpper(s.now.Add(-7*time.Hour).Format("2-Jan-2006 15:04:00.00")), opcom, node,
	))
	s.putFile("/SYS$SYSROOT/SYSMGR/SYSTARTUP_VMS.OLD", "SYSTEM", "SYSTEM", 0o644, epochMaint,
		"$! Previous site startup procedure before V9.2-3 patch\r\n"+
			"$ SET NOON\r\n"+
			"$! @SYS$MANAGER:OLD_DECNET_START.COM  ! decommissioned\r\n"+
			"$ EXIT\r\n")
	s.putFile("/SYS$SYSROOT/SYSMGR/NIGHTLY_BACKUP.COM", "SYSTEM", "SYSTEM", 0o644, epochMaint,
		"$! Nightly system disk backup job\r\n"+
			"$ SET VERIFY\r\n"+
			"$ SHOW TIME\r\n"+
			"$ SHOW DEVICE DSA0:\r\n"+
			"$ WRITE SYS$OUTPUT \"Backup verification complete on node "+node+"\"\r\n"+
			"$ EXIT\r\n")
	s.putFile("/SYS$SYSROOT/SYSMGR/NIGHTLY_BACKUP.LOG", "SYSTEM", "SYSTEM", 0o644, epochToday,
		"$ SHOW TIME\r\n  "+strings.ToUpper(s.now.Add(-7*time.Hour).Format("2-Jan-2006 15:04:01"))+"\r\n"+
			"Backup verification complete on node "+node+"\r\n"+
			"  SYSTEM       job terminated at "+strings.ToUpper(s.now.Add(-7*time.Hour+42*time.Second).Format("2-Jan-2006 15:04:01"))+"\r\n")
	s.putFile("/SYS$SYSROOT/SYSMGR/TCPIP_NOTES.TXT", "SYSTEM", "SYSTEM", 0o644, epochRecent,
		"TCP/IP Services notes for node "+node+" ("+s.ipv4+"):\r\n"+
			"- Gateway: "+s.peerIP(1)+"\r\n"+
			"- Keep VSI-OPENSSH active; TELNET service disabled.\r\n")

	s.putFile("/DSA0/USERS/OPS/NOTES.TXT", "OPS", "USERS", 0o644, epochRecent,
		"OPS handover notes ("+node+"):\r\n"+
			"- Check SYS$MANAGER:OPERATOR.LOG each Monday\r\n"+
			"- Batch queue SYS$BATCH runs NIGHTLY_BACKUP.COM at 02:00\r\n"+
			"- Purge old .LOG files once a month\r\n")
	s.putFile("/DSA0/USERS/OPS/SCRATCH.TMP", "OPS", "USERS", 0o644, epochMaint,
		"Temporary scratch output from SHOW SYSTEM check.\r\n")
	s.putFile("/DSA0/USERS/SYSTEM/TODO.TXT", "SYSTEM", "SYSTEM", 0o644, epochRecent,
		"- Review VSI license renewal before Dec 2027\r\n"+
			"- Archive older ACCOUNTNG.DAT logs\r\n")
}

func (s *seeder) seedArcaOS() {
	// The persona carries its own history; this adds the stratified clutter
	// and configuration backups every lived-in host has.
	s.backupConfig("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.bak", "#", "before PermitRootLogin was enabled")
	s.backupConfig("/MPTN/ETC/INETD.LST", "/MPTN/ETC/INETD.BAK", "#", "before ftp was added")
	s.backupConfig("/STARTUP.CMD", "/STARTUP.BAK", "REM", "copy kept before adding sshd")
	s.putFile("/home/operator/CHECKLST.TXT", "operator", "users", 0o644, epochRecent,
		"Weekly:\r\n"+
			"  [x] C:\\PROGRAMS\\HOSTLINK\\CHKLINK.CMD\r\n"+
			"  [x] netstat -s - session to as400 ESTABLISHED\r\n"+
			"  [ ] C:\\PROGRAMS\\HOSTLINK\\CLEANSPL.CMD (Mondays)\r\n"+
			"  [ ] copy \\var\\log\\hostlink.log to the share before it rotates\r\n")
	s.putFile("/PROGRAMS/HOSTLINK/HOSTLINK.BAK", "root", "root", 0o644, epochInstall,
		"[Host]\r\nAddress="+s.peerIP(4)+"\r\nPort=8471\r\nUser=HLNKSVC\r\n\r\n[Log]\r\nLevel=4\r\n")
	s.putFile("/home/svcftp/LABELS.LST", "svcftp", "users", 0o644, epochToday, fmt.Sprintf(
		"LOT%06d.LBL queued %s\r\n", 418000+s.rng.IntN(999), s.now.Add(-3*time.Hour).Format("2006-01-02 15:04")))
	s.seedSSHKnownHosts("/home/jkrueger/.ssh", "jkrueger", "users", []string{s.peerIP(5), s.peerIP(31), "mesgw01"})
	s.putFile("/var/temp/netstat.txt", "operator", "users", 0o644, epochRecent,
		"saved netstat -s output for JK: 8471 session was up at 06:05\r\n")
	s.putFile("/var/temp/CONFIG.TMP", "root", "root", 0o644, epochMaint, "REM scratch copy while editing CONFIG.SYS\r\nSET TZ=UTC0\r\n")
}
