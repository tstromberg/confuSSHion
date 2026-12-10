package livedin

import (
	"fmt"
	"strings"
	"time"
)

// seedWinModernDocs writes Windows-native mundane ops documents (no Unix paths
// or systemd references) into a modern Windows Documents folder.
func (s *seeder) seedWinModernDocs(docsDir, owner string) {
	const group = "Administrators"
	type docItem struct {
		name string
		body string
		ep   ageEpoch
	}
	pool := []docItem{
		{
			name: "maintenance-window.txt",
			ep:   epochRecent,
			body: strings.Join([]string{
				"Maintenance window notes (" + s.host + ")",
				"- Keep Windows Update reboot window to Sundays 03:00-05:00 UTC",
				"- Notify ops team before restarting sshd or Windows Firewall rules",
				"- Verify C: free space stays above 20% before monthly archive",
			}, "\r\n") + "\r\n",
		},
		{
			name: "server-inventory.csv",
			ep:   epochInstall,
			body: strings.Join([]string{
				"hostname,ip,rack,role,notes",
				fmt.Sprintf("%s,%s,R04-U12,primary,local host", s.host, s.ipv4),
				fmt.Sprintf("gw-01,%s,R04-U01,gateway,top-of-rack switch", s.peerIP(1)),
				fmt.Sprintf("jump-01,%s,R04-U04,bastion,ops jump host", s.jumpIP),
				fmt.Sprintf("nas-01,%s,R05-U22,storage,SMB archive target", s.peerIP(50)),
			}, "\r\n") + "\r\n",
		},
		{
			name: "ticket-4821.txt",
			ep:   epochMaint,
			body: strings.Join([]string{
				"Ticket #4821: Intermittent DNS lookup lag from " + s.host,
				"Status: Resolved",
				"Cause: stale upstream DNS entry in DHCP scope",
				"Fix: pinned internal resolver " + s.peerIP(1) + "; verified with nslookup and Resolve-DnsName.",
			}, "\r\n") + "\r\n",
		},
		{
			name: "cert-renewal-notes.txt",
			ep:   epochMaint,
			body: strings.Join([]string{
				"Internal TLS Renewal Checklist (IIS / LocalMachine\\My)",
				"1. Check thumbprint and expiry via certutil -store My",
				"2. Export previous PFX backup to C:\\Backups with date suffix",
				"3. Rebind HTTPS 443 in IIS Manager and check Event Viewer -> System",
				"4. Confirm internal HTTPS health check returns 200 OK",
			}, "\r\n") + "\r\n",
		},
	}
	for _, item := range pickSubset(s.rng, pool, 3, 4) {
		s.putFile(docsDir+"/"+item.name, owner, group, 0o644, item.ep, item.body)
	}
}

// seedIISLogs writes several days of realistic W3C Extended IIS 10.0 log files.
func (s *seeder) seedIISLogs(siteHeader string) {
	dir := "/C/inetpub/logs/LogFiles/W3SVC1"
	for _, daysAgo := range []int{6, 3, 1, 0} {
		day := s.now.AddDate(0, 0, -daysAgo)
		name := fmt.Sprintf("%s/u_ex%s.log", dir, day.Format("060102"))
		dateStr := day.Format("2006-01-02")
		ep := epochRecent
		if daysAgo == 0 {
			ep = epochToday
		}
		body := fmt.Sprintf(
			"#Software: Microsoft Internet Information Services 10.0\r\n"+
				"#Version: 1.0\r\n"+
				"#Date: %s 00:04:12\r\n"+
				"#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port "+
				"cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken\r\n"+
				"%s 08:12:41 %s GET / - 80 - %s Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64) 200 0 0 18\r\n"+
				"%s 08:12:42 %s GET /iisstart.png - 80 - %s Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64) 200 0 0 6\r\n"+
				"%s 09:44:05 %s GET /%s - 80 - %s curl/8.9.1 200 0 0 42\r\n",
			dateStr,
			dateStr, s.ipv4, s.jumpIP,
			dateStr, s.ipv4, s.jumpIP,
			dateStr, s.ipv4, siteHeader, s.peerIP(12),
		)
		s.putFile(name, "Administrator", "Administrators", 0o644, ep, body)
	}
}

func (s *seeder) seedModernWinSystemClutter(installYear int, installMonth time.Month, installDay int, prefetch []string) {
	inst := s.eraTime(installYear, installMonth, installDay)
	s.putSyntheticAt("/C/pagefile.sys", "SYSTEM", "Administrators", 0o640, s.mtime(epochToday),
		make([]byte, 16), 4<<30, 4<<30)
	s.putFile("/C/Windows/Logs/CBS/CBS.log", "SYSTEM", "Administrators", 0o644, epochRecent, fmt.Sprintf(
		"%s, Info                  CBS    TI: --- Initializing Trusted Installer ---\r\n"+
			"%s, Info                  CBS    Startup: TrustedInstaller initialized successfully.\r\n"+
			"%s, Info                  CBS    Scavenge: Completed successfully, 0 packages removed.\r\n",
		s.now.AddDate(0, 0, -4).Format("2006-01-02 15:04:05"),
		s.now.AddDate(0, 0, -4).Add(3*time.Second).Format("2006-01-02 15:04:05"),
		s.now.AddDate(0, 0, -4).Add(41*time.Second).Format("2006-01-02 15:04:05"),
	))
	s.putFile("/C/Windows/Logs/DISM/dism.log", "SYSTEM", "Administrators", 0o644, epochMaint, fmt.Sprintf(
		"%s, Info                  DISM   DISM.EXE: Successfully registered commands for the provider: OSServices.\r\n"+
			"%s, Info                  DISM   DISM Package Manager: PID=3840 Finalizing online image check (0 errors).\r\n",
		s.now.AddDate(0, 0, -28).Format("2006-01-02 15:04:05"),
		s.now.AddDate(0, 0, -28).Add(14*time.Second).Format("2006-01-02 15:04:05"),
	))
	for _, ev := range []string{"Security.evtx", "System.evtx", "Application.evtx"} {
		s.putSynthetic("/C/Windows/System32/winevt/Logs/"+ev, "SYSTEM", "Administrators", 0o640, epochToday, magicEVTX, 1<<20, 4<<20)
	}
	for _, pf := range prefetch {
		s.putSynthetic("/C/Windows/Prefetch/"+pf, "SYSTEM", "Administrators", 0o644, epochRecent, magicPF, 18<<10, 96<<10)
	}
	s.putSyntheticAt("/C/Program Files/Notepad++/notepad++.exe", "Administrator", "Administrators", 0o755, inst, magicPE, 6<<20, 7<<20)
	s.putSyntheticAt("/C/Program Files/7-Zip/7z.exe", "Administrator", "Administrators", 0o755, inst, magicPE, 520<<10, 620<<10)
}

func (s *seeder) seedWindows11() {
	s.seedModernWinSystemClutter(2025, time.September, 14, []string{
		"BLENDER.EXE-7F3A19C2.pf",
		"CHROME.EXE-D99B3A10.pf",
		"CMD.EXE-4A81B20E.pf",
		"POWERSHELL.EXE-91C4E78A.pf",
		"SSHD.EXE-22E8F104.pf",
		"NVIDIA-SMI.EXE-5C01D33B.pf",
	})
	s.seedIISLogs("health")

	// Installed workstation applications matching RTX 4090 creative workstation role.
	inst := s.eraTime(2025, time.September, 16)
	s.putSyntheticAt("/C/Program Files/Blender Foundation/Blender 4.2/blender.exe",
		"Administrator", "Administrators", 0o755, inst, magicPE, 180<<20, 195<<20)
	s.putSyntheticAt("/C/Program Files/Google/Chrome/Application/chrome.exe",
		"Administrator", "Administrators", 0o755, s.mtime(epochMaint), magicPE, 3<<20, 4<<20)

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
	s.putFile(
		"/C/Users/mreed/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
		"mreed", "Users", 0o600, epochRecent,
		strings.Join([]string{
			"nvidia-smi",
			"dir C:\\Users\\mreed\\Documents",
			"dir C:\\Users\\mreed\\Pictures",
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

	s.seedWinModernDocs("/C/Users/Administrator/Documents", "Administrator")
	s.seedWinModernDocs("/C/Users/ops/Documents", "ops")

	// Populate Morgan Reed (3D artist), admin, and standard user profiles.
	s.putFile("/C/Users/mreed/Desktop/shortcuts.txt", "mreed", "Users", 0o644, epochMaint,
		"Render farm share: \\\\nas-01\\renders\r\nClient dropbox: \\\\nas-01\\deliverables\r\n")
	s.putFile("/C/Users/mreed/Documents/Studio-Lighting-Notes.txt", "mreed", "Users", 0o644, epochRecent,
		"Lobby_Final_v3 lighting pass:\r\n- HDRI exposure -0.4 EV\r\n- Denoise with OpenImageDenoise on GPU\r\n")
	s.putSynthetic("/C/Users/mreed/Downloads/HDRI_Studio_Pack_v2.zip", "mreed", "Users", 0o644, epochMaint, magicZip, 48<<20, 74<<20)
	s.putSynthetic("/C/Users/mreed/Pictures/Lobby_Preview_v3.png", "mreed", "Users", 0o644, epochRecent, magicPNG, 2<<20, 5<<20)
	s.putSynthetic("/C/Users/mreed/Pictures/Exterior_Test_01.png", "mreed", "Users", 0o644, epochMaint, magicPNG, 1800<<10, 4<<20)
	s.putFile("/C/Users/admin/Desktop/handover.txt", "admin", "Administrators", 0o644, epochInstall,
		"Local break-glass admin account provisioned during Sep 2025 workstation setup.\r\n")
	s.putFile("/C/Users/user/Documents/readme.txt", "user", "Users", 0o644, epochInstall,
		"Shared review account for local preview sessions.\r\n")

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
}

func (s *seeder) seedWindowsServer(is2025 bool) {
	if is2025 {
		s.seedModernWinSystemClutter(2025, time.April, 22, []string{
			"W3WP.EXE-88A12F0C.pf",
			"POWERSHELL.EXE-91C4E78A.pf",
			"SSHD.EXE-22E8F104.pf",
			"POSTGRES.EXE-44B109E2.pf",
			"NVIDIA-SMI.EXE-5C01D33B.pf",
		})
		s.seedIISLogs("adminportal")
	} else {
		s.seedModernWinSystemClutter(2023, time.August, 14, []string{
			"W3WP.EXE-67E41A90.pf",
			"POWERSHELL.EXE-91C4E78A.pf",
			"SSHD.EXE-22E8F104.pf",
			"POSTGRES.EXE-31D084C1.pf",
		})
		s.seedIISLogs("opsdash")
	}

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
	s.seedWinModernDocs("/C/Users/Administrator/Documents", "Administrator")
	s.seedWinModernDocs("/C/Users/ops/Documents", "ops")

	// Sysinternals admin toolkit + scheduled maintenance scripts + PostgreSQL backup siblings.
	toolTime := s.eraTime(2024, time.May, 12)
	if is2025 {
		toolTime = s.eraTime(2025, time.June, 3)
	}
	s.putSyntheticAt("/C/Tools/Sysinternals/procexp64.exe", "Administrator", "Administrators", 0o755, toolTime, magicPE, 3<<20, 4<<20)
	s.putSyntheticAt("/C/Tools/Sysinternals/Procmon64.exe", "Administrator", "Administrators", 0o755, toolTime, magicPE, 3<<20, 4<<20)
	s.putSyntheticAt("/C/Tools/Sysinternals/Tcpview64.exe", "Administrator", "Administrators", 0o755, toolTime, magicPE, 1200<<10, 1800<<10)

	dbName := "erp_prod"
	if is2025 {
		dbName = "telemetry"
	}
	for _, daysAgo := range []int{21, 14, 7} {
		stamp := s.now.AddDate(0, 0, -daysAgo).Format("2006-01-02")
		s.putSynthetic(fmt.Sprintf("/C/Backups/%s_%s.sql.gz", dbName, stamp),
			"Administrator", "Administrators", 0o640, epochMaint, magicGzip, 240<<10, 780<<10)
	}
	s.putFile("/C/Backups/backup.log", "Administrator", "Administrators", 0o640, epochRecent, fmt.Sprintf(
		"%s INFO pg_dump %s completed (0 warnings)\r\n%s INFO pruned archives older than 30 days\r\n",
		s.now.AddDate(0, 0, -1).Format("2006-01-02 02:04:19"), dbName,
		s.now.AddDate(0, 0, -1).Format("2006-01-02 02:04:21"),
	))
	s.putFile("/C/Scripts/Check-IISHealth.ps1", "ops", "Administrators", 0o755, epochMaint,
		"# Quick IIS + PostgreSQL health check\r\n"+
			"Get-Service W3SVC,sshd\r\n"+
			"Invoke-WebRequest -UseBasicParsing http://127.0.0.1/ | Select-Object StatusCode\r\n")

	if is2025 {
		s.putFile("/C/Scripts/Monitor-L40S.ps1", "ops", "Administrators", 0o755, epochRecent,
			"# Sample NVIDIA L40S utilization and ECC status\r\nnvidia-smi --query-gpu=name,temperature.gpu,memory.used --format=csv\r\n")
		s.putFile("/C/ProgramData/NVIDIA Corporation/NVSMI/nvml.log", "SYSTEM", "Administrators", 0o644, epochToday,
			"NVML initialized: NVIDIA L40S (PCI 0000:3B:00.0), Driver 570.124.06, ECC Enabled (0 DBE)\r\n")
		s.putFile("/C/Users/kpatel/Documents/cuda-12.8-notes.txt", "kpatel", "Users", 0o644, epochRecent,
			"L40S inference worker benchmark (CUDA 12.8):\r\n- Batch 16 latency: 14.2 ms p95\r\n- VRAM headroom: 28.4 GB free\r\n")
		s.putFile("/C/Users/kpatel/Documents/l40s-bench-2026.csv", "kpatel", "Users", 0o644, epochMaint,
			"model,batch,p50_ms,p95_ms,vram_gb\r\nembed-v3,16,9.4,14.2,11.6\r\nrerank-v2,8,18.1,26.8,17.2\r\n")
		s.putFile("/C/Users/kpatel/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
			"kpatel", "Users", 0o600, epochRecent,
			"nvidia-smi\r\ncd C:\\Users\\kpatel\\Documents\r\ntype cuda-12.8-notes.txt\r\n")
		s.putFile("/C/Users/admin/Desktop/datacenter-rack.txt", "admin", "Administrators", 0o644, epochInstall,
			"HPE ProLiant DL380 Gen11 - Cage B, Rack 07, U14. iLO on mgmt VLAN.\r\n")
	} else {
		s.putSyntheticAt("/C/Program Files/Veeam/Backup and Replication/Console/veeam.backup.shell.exe",
			"Administrator", "Administrators", 0o755, s.eraTime(2023, time.September, 5), magicPE, 14<<20, 18<<20)
		s.putFile("/C/Scripts/Recycle-DefaultAppPool.ps1", "ops", "Administrators", 0o755, epochMaint,
			"# Post-Patch Tuesday app pool recycle\r\nRestart-WebAppPool -Name DefaultAppPool\r\n")
		s.putFile("/C/Users/deploy/Documents/release-notes.txt", "deploy", "Users", 0o644, epochRecent,
			"OpsDash release v2.14.3 deployed cleanly to C:\\inetpub\\wwwroot.\r\nRollback archive retained in C:\\Backups.\r\n")
		s.putFile("/C/Users/deploy/Documents/deploy-opsdash.ps1", "deploy", "Users", 0o755, epochMaint,
			"# CI/CD deploy helper\r\nWrite-Output 'Syncing build artifacts to C:\\inetpub\\wwwroot'\r\n")
		s.putFile("/C/Users/deploy/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
			"deploy", "Users", 0o600, epochRecent,
			"dir C:\\inetpub\\wwwroot\r\nGet-Service W3SVC\r\n")
		s.putFile("/C/Users/admin/Desktop/server-notes.txt", "admin", "Administrators", 0o644, epochInstall,
			"Dell PowerEdge R650 - PERC H755 RAID-10. Installed Nov 2023.\r\n")
	}

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(50)}
	s.seedSSHKnownHosts("/C/Users/Administrator/.ssh", "Administrator", "Administrators", peers)
	s.seedSSHKnownHosts("/C/Users/ops/.ssh", "ops", "Administrators", peers)
	s.backupConfig("/C/ProgramData/ssh/sshd_config", "/C/ProgramData/ssh/sshd_config.bak", "#", "before enabling key auth")

	s.putFile("/C/Temp/netcheck.log", "Administrator", "Administrators", 0o644, epochRecent,
		fmt.Sprintf("Pinging %s with 32 bytes of data:\r\nReply from %s: bytes=32 time<1ms TTL=128\r\n", s.peerIP(1), s.peerIP(1)))
}

// seedWindowsXP models an 18-year-old Windows XP SP3 office workstation
// installed in June 2008 and still kept online for a legacy PHP 5.3 intranet.
func (s *seeder) seedWindowsXP() {
	sp3Time := s.eraTime(2008, time.June, 18)

	// Classic XP boot files, paging file, event logs, Windows Update / KB logs, and Prefetch.
	s.putSyntheticAt("/C/ntldr", "SYSTEM", "Administrators", 0o644, sp3Time, magicPE, 250032, 250048)
	s.putSyntheticAt("/C/NTDETECT.COM", "SYSTEM", "Administrators", 0o644, sp3Time, magicPE, 47564, 47580)
	s.putFileAt("/C/boot.ini", "SYSTEM", "Administrators", 0o644, sp3Time,
		"[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"+
			"[operating systems]\r\n"+
			"multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Microsoft Windows XP Professional\" /noexecute=optin /fastdetect\r\n")
	s.putSyntheticAt("/C/pagefile.sys", "SYSTEM", "Administrators", 0o640, s.mtime(epochToday), make([]byte, 16), 1536<<20, 1536<<20)
	s.putFileAt("/C/Windows/KB958644.log", "SYSTEM", "Administrators", 0o644, s.eraTime(2008, time.October, 24),
		"0.000: ================================================================================\r\n"+
			"0.016: 2008/10/24 18:14:02.312 (local)\r\n"+
			"0.016: Hotfix KB958644 (MS08-067 Server Service Update) installed successfully.\r\n")
	s.putFileAt("/C/Windows/WindowsUpdate.log", "SYSTEM", "Administrators", 0o644, s.eraTime(2014, time.April, 9),
		"2008-06-18\t14:32:11:410\t 912\t3c8\tAgent\tWindows Update Agent 7.0.6000.381 initialized\r\n"+
			"2014-04-08\t21:04:19:102\t1044\t514\tAU\tSuccessfully installed final XP security rollup (KB2936068)\r\n"+
			"2014-04-09\t08:00:04:018\t1044\t514\tAU\tNo further updates offered for Windows XP Professional SP3.\r\n")
	s.putFile("/C/Windows/SchedLgU.Txt", "SYSTEM", "Administrators", 0o644, epochRecent,
		"\"Task Scheduler Service\"\r\n\tStarted at "+s.now.AddDate(0, 0, -47).Format("01/02/2006 15:04:05")+"\r\n"+
			"\"Apache Log Rotate.job\" (rotate.bat)\r\n\tFinished with result code 0x0.\r\n")
	for _, ev := range []string{"SecEvent.Evt", "SysEvent.Evt", "AppEvent.Evt"} {
		s.putSynthetic("/C/Windows/System32/config/"+ev, "SYSTEM", "Administrators", 0o640, epochToday, magicEVT, 512<<10, 2<<20)
	}
	for _, pf := range []string{"CMD.EXE-087B4001.pf", "HTTPD.EXE-3A19F021.pf", "IEXPLORE.EXE-27122C1E.pf", "SSHD.EXE-1B92C441.pf"} {
		s.putSynthetic("/C/Windows/Prefetch/"+pf, "SYSTEM", "Administrators", 0o644, epochRecent, magicPF, 14<<10, 48<<10)
	}

	// Era-authentic XP software under Program Files.
	s.putSyntheticAt("/C/Program Files/Internet Explorer/iexplore.exe", "Administrator", "Administrators", 0o755,
		s.eraTime(2009, time.March, 20), magicPE, 638<<10, 650<<10)
	s.putSyntheticAt("/C/Program Files/Mozilla Firefox/firefox.exe", "Administrator", "Administrators", 0o755,
		s.eraTime(2013, time.November, 14), magicPE, 920<<10, 980<<10)
	s.putSyntheticAt("/C/Program Files/WinRAR/WinRAR.exe", "Administrator", "Administrators", 0o755,
		s.eraTime(2010, time.July, 8), magicPE, 1340<<10, 1420<<10)
	s.putSyntheticAt("/C/Program Files/PuTTY/putty.exe", "Administrator", "Administrators", 0o755,
		s.eraTime(2013, time.August, 11), magicPE, 495<<10, 520<<10)

	// Historical 2008-2016 office relics + installers in Downloads / My Documents.
	s.putSyntheticAt("/C/Documents and Settings/Administrator/My Documents/Downloads/apache_2.2.25-win32-x86-openssl-0.9.8y.msi",
		"Administrator", "Administrators", 0o644, s.eraTime(2013, time.July, 19), magicMSI, 6<<20, 7<<20)
	s.putSyntheticAt("/C/Documents and Settings/Administrator/My Documents/Downloads/php-5.3.28-Win32-VC9-x86.zip",
		"Administrator", "Administrators", 0o644, s.eraTime(2014, time.January, 11), magicZip, 15<<20, 17<<20)
	s.putSyntheticAt("/C/Documents and Settings/Administrator/My Documents/Downloads/AdbeRdr930_en_US.exe",
		"Administrator", "Administrators", 0o644, s.eraTime(2010, time.February, 14), magicPE, 26<<20, 28<<20)
	s.putSyntheticAt("/C/Documents and Settings/Administrator/My Documents/Payroll-Form-Spec-2009.doc",
		"Administrator", "Administrators", 0o644, s.eraTime(2009, time.November, 3), magicMSI, 84<<10, 140<<10)
	s.putSyntheticAt("/C/Documents and Settings/Administrator/My Documents/XP-EOL-Exception-2014.pdf",
		"Administrator", "Administrators", 0o644, s.eraTime(2014, time.March, 28), magicPDF, 120<<10, 260<<10)
	s.putFileAt("/C/Documents and Settings/Administrator/My Documents/Office-Network-2011.txt",
		"Administrator", "Administrators", 0o644, s.eraTime(2011, time.May, 17),
		"Branch Office Subnet (192.168.10.0/24):\r\n"+
			"- .1   Cisco 1841 gateway\r\n"+
			"- .15  HP LaserJet 4250n\r\n"+
			"- .42  OFFICE-XP01 (Apache 2.2 intranet + payroll forms)\r\n")

	// Recent operational notes proving the machine is still maintained on the legacy VLAN.
	s.putFile("/C/Documents and Settings/Administrator/Desktop/TODO.txt", "Administrator", "Administrators", 0o644, epochRecent,
		"- Renew self-signed Apache SSL cert before next quarter\r\n"+
			"- Archive old Apache access.log monthly\r\n"+
			"- Do not upgrade PHP beyond 5.3 (legacy payroll forms break)\r\n")
	s.putFile("/C/Documents and Settings/ops/Desktop/apache-notes.txt", "ops", "Administrators", 0o644, epochToday,
		"Apache2.2 service running on 80/443 (httpd.conf backed up).\r\n")
	s.putFileAt("/C/Documents and Settings/ops/My Documents/php53-compat-notes.txt",
		"ops", "Administrators", 0o644, s.eraTime(2014, time.February, 4),
		"Keep register_globals=Off and magic_quotes_gpc=On for 2008 payroll CGI scripts.\r\n")
	s.putFile("/C/Documents and Settings/ops/My Documents/maintenance-log.txt", "ops", "Administrators", 0o644, epochRecent,
		"Apache 2.2.25 service checked; Cygwin sshd active on TCP 22.\r\n")

	// Regular user jcarter + admin profiles.
	s.putFileAt("/C/Documents and Settings/jcarter/Desktop/intranet.url", "jcarter", "Users", 0o644,
		s.eraTime(2011, time.September, 6), "[InternetShortcut]\r\nURL=http://localhost/\r\n")
	s.putSyntheticAt("/C/Documents and Settings/jcarter/My Documents/Timesheet-Q3-2015.xls",
		"jcarter", "Users", 0o644, s.eraTime(2015, time.October, 2), magicMSI, 42<<10, 88<<10)
	s.putSyntheticAt("/C/Documents and Settings/jcarter/My Documents/Staff-Directory-2014.doc",
		"jcarter", "Users", 0o644, s.eraTime(2014, time.June, 11), magicMSI, 64<<10, 110<<10)
	s.putFileAt("/C/Documents and Settings/jcarter/My Documents/printer-setup.txt",
		"jcarter", "Users", 0o644, s.eraTime(2012, time.March, 19),
		"Accounting LaserJet: \\\\192.168.10.15\\LJ4250\r\n")
	s.putFileAt("/C/Documents and Settings/admin/Desktop/setup-2008.txt", "admin", "Administrators", 0o644,
		sp3Time, "Dell OptiPlex GX620 imaged with XP Pro SP3 + Cygwin OpenSSH.\r\n")

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(50)}
	s.seedSSHKnownHosts("/C/Documents and Settings/Administrator/.ssh", "Administrator", "Administrators", peers)
	s.seedSSHKnownHosts("/C/Documents and Settings/ops/.ssh", "ops", "Administrators", peers)
	s.backupConfig("/C/cygwin/etc/sshd_config", "/C/cygwin/etc/sshd_config.bak", "#", "before enabling key auth")

	s.putFile("/C/Temp/netcheck.log", "Administrator", "Administrators", 0o644, epochRecent,
		fmt.Sprintf("Pinging %s with 32 bytes of data:\r\nReply from %s: bytes=32 time<1ms TTL=128\r\n", s.peerIP(1), s.peerIP(1)))
	s.putFile("/C/Temp/apache_restart.log", "ops", "Administrators", 0o644, epochMaint,
		"The Apache2.2 service is stopping.\r\nThe Apache2.2 service was stopped successfully.\r\n"+
			"The Apache2.2 service is starting.\r\nThe Apache2.2 service was started successfully.\r\n")
}

// seedWindows311 models a 32-year-old Windows for Workgroups 3.11 / MS-DOS 6.22
// Compaq Deskpro 486 (installed Nov 1994) kept alive with Trumpet Winsock & WinHTTPD.
func (s *seeder) seedWindows311() {
	dos622 := time.Date(1994, time.May, 31, 6, 22, 0, 0, time.UTC)
	wfw311 := time.Date(1993, time.November, 1, 3, 11, 0, 0, time.UTC)

	// Iconic DOS 6.22 root & C:\DOS system files with authentic 6:22am timestamps.
	s.putSyntheticAt("/C/IO.SYS", "user", "WORKGROUP", 0o644, dos622, magicPE, 40774, 40774)
	s.putSyntheticAt("/C/MSDOS.SYS", "user", "WORKGROUP", 0o644, dos622, magicPE, 38138, 38138)
	s.putSyntheticAt("/C/COMMAND.COM", "user", "WORKGROUP", 0o755, dos622, magicPE, 54645, 54645)
	s.putSyntheticAt("/C/WINA20.386", "user", "WORKGROUP", 0o644, wfw311, magicPE, 9349, 9349)
	for _, f := range []struct {
		name string
		size int64
	}{
		{"HIMEM.SYS", 29136},
		{"EMM386.EXE", 120926},
		{"DEFRAG.EXE", 79177},
		{"SCANDISK.EXE", 124474},
		{"QBASIC.EXE", 194309},
		{"XCOPY.EXE", 16930},
	} {
		s.putSyntheticAt("/C/DOS/"+f.name, "user", "WORKGROUP", 0o755, dos622, magicPE, f.size, f.size)
	}

	// Classic Windows 3.11 accessories and INI files.
	for _, f := range []struct {
		name string
		size int64
	}{
		{"NOTEPAD.EXE", 32736},
		{"WRITE.EXE", 244976},
		{"SOL.EXE", 180688},
		{"WINMINE.EXE", 27776},
		{"PROGMAN.EXE", 115312},
		{"WINFILE.EXE", 159168},
	} {
		s.putSyntheticAt("/C/WINDOWS/"+f.name, "user", "WORKGROUP", 0o755, wfw311, magicPE, f.size, f.size)
	}
	s.putFileAt("/C/WINDOWS/PROGMAN.INI", "user", "WORKGROUP", 0o644, s.eraTime(1995, time.March, 14),
		"[Settings]\r\nWindow=48 36 592 420 1\r\nAutoArrange=1\r\n"+
			"[Groups]\r\nGroup1=C:\\WINDOWS\\MAIN.GRP\r\nGroup2=C:\\WINDOWS\\ACCESSOR.GRP\r\n"+
			"Group3=C:\\WINDOWS\\GAMES.GRP\r\nGroup4=C:\\WINDOWS\\STARTUP.GRP\r\nGroup5=C:\\WINDOWS\\NETWORK.GRP\r\n")
	s.putFileAt("/C/WINDOWS/CONTROL.INI", "user", "WORKGROUP", 0o644, s.eraTime(1994, time.November, 18),
		"[current]\r\ncolor schemes=Windows Default\r\n[Screen Saver.Marquee]\r\nText=COMPAQ DESKPRO 4/66i - DO NOT SHUT OFF\r\n")

	// 1990s productivity suites & shareware downloads (strictly 8.3 uppercase).
	s.putSyntheticAt("/C/PKZIP/PKZIP.EXE", "user", "WORKGROUP", 0o755, s.eraTime(1993, time.February, 1), magicPE, 42166, 42166)
	s.putSyntheticAt("/C/PKZIP/PKUNZIP.EXE", "user", "WORKGROUP", 0o755, s.eraTime(1993, time.February, 1), magicPE, 29378, 29378)
	s.putSyntheticAt("/C/WP51/WP.EXE", "user", "WORKGROUP", 0o755, s.eraTime(1994, time.November, 15), magicPE, 298412, 298412)
	s.putSyntheticAt("/C/WP51/MEMO95.WP", "user", "WORKGROUP", 0o644, s.eraTime(1995, time.June, 21), magicWP, 8<<10, 18<<10)
	s.putSyntheticAt("/C/WP51/EQUIP97.WP", "user", "WORKGROUP", 0o644, s.eraTime(1997, time.April, 9), magicWP, 12<<10, 24<<10)
	s.putSyntheticAt("/C/LOTUS123/BUDGET96.WK1", "user", "WORKGROUP", 0o644, s.eraTime(1996, time.January, 19), magicWK1, 16<<10, 38<<10)
	s.putSyntheticAt("/C/LOTUS123/Q4_1997.WK1", "user", "WORKGROUP", 0o644, s.eraTime(1997, time.December, 12), magicWK1, 22<<10, 44<<10)
	s.putSyntheticAt("/C/DOWNLOAD/PKZ204G.EXE", "user", "WORKGROUP", 0o644, s.eraTime(1994, time.December, 3), magicPE, 202574, 202574)
	s.putSyntheticAt("/C/DOWNLOAD/TWSK21F.ZIP", "user", "WORKGROUP", 0o644, s.eraTime(1995, time.October, 22), magicZip, 148<<10, 156<<10)
	s.putSyntheticAt("/C/DOWNLOAD/N16E202.EXE", "user", "WORKGROUP", 0o644, s.eraTime(1996, time.May, 11), magicPE, 1840<<10, 1920<<10)
	s.putSyntheticAt("/C/DOWNLOAD/WINZIP56.EXE", "user", "WORKGROUP", 0o644, s.eraTime(1995, time.August, 7), magicPE, 384<<10, 412<<10)

	// Historical docs + 1999 Y2K note + 2026 operational logs.
	s.putFileAt("/C/DOCS/PHONE.TXT", "user", "WORKGROUP", 0o644, s.eraTime(1995, time.September, 4),
		"CompuServe dialup: 555-0142 (14.4k V.32bis)\r\nNetcom POP: 555-0198\r\n"+
			"Local BBS (28.8k): 555-0174\r\n")
	s.putFileAt("/C/DOCS/Y2KMEMO.TXT", "user", "WORKGROUP", 0o644, s.eraTime(1999, time.November, 19),
		"Y2K READINESS CHECK - COMPAQ DESKPRO 4/66i\r\n"+
			"- Compaq BIOS rollover tested OK for 2000-01-01\r\n"+
			"- Keep WinHTTPD 1.4 running for shop floor status page\r\n")
	s.putFileAt("/C/DOCS/IRQMAP.TXT", "user", "WORKGROUP", 0o644, s.eraTime(1995, time.February, 2),
		"ISA IRQ ASSIGNMENTS:\r\nIRQ 3  COM2 (USRobotics Sportster 14.4)\r\n"+
			"IRQ 5  Sound Blaster 16\r\nIRQ 10 3Com EtherLink III 3C509B (0x300)\r\n")
	s.putFile("/C/DOCS/TODO.TXT", "user", "WORKGROUP", 0o644, epochRecent,
		"- Defrag C: before Friday backup\r\n"+
			"- Keep Trumpet Winsock TCPMAN running for WinHTTPD\r\n"+
			"- Test 3Com 3C509B IRQ 10 jumper settings\r\n")
	s.putFileAt("/C/AUTOEXEC.BAK", "user", "WORKGROUP", 0o644, s.eraTime(1994, time.November, 14),
		"REM before TCP/IP-32 install\r\n@ECHO OFF\r\nPROMPT $P$G\r\nPATH C:\\WINDOWS;C:\\DOS\r\nSET TEMP=C:\\TEMP\r\n")
	s.putFileAt("/C/CONFIG.BAK", "user", "WORKGROUP", 0o644, s.eraTime(1994, time.November, 14),
		"REM before EMM386 tuning\r\nDEVICE=C:\\DOS\\HIMEM.SYS\r\nFILES=40\r\nBUFFERS=20\r\n")
	s.putFile("/C/TEMP/MEM.TXT", "user", "WORKGROUP", 0o644, epochRecent,
		"Largest executable program size: 586K (600,064 bytes)\r\n")
}

// seedWindows95 models a ~30-year-old Windows 95 OSR2 Pentium 166MMX desktop
// (installed Mar 1997) with PWS 4.0, Office 97, Netscape, and WinZip relics.
func (s *seeder) seedWindows95() {
	osr2 := time.Date(1996, time.August, 24, 11, 11, 0, 0, time.UTC)

	// Iconic Windows 95 OSR2 root files, setup logs, and registry DAT hives.
	s.putSyntheticAt("/C/IO.SYS", "user", "WORKGROUP", 0o644, osr2, magicPE, 214836, 214836)
	s.putFileAt("/C/MSDOS.SYS", "user", "WORKGROUP", 0o644, s.eraTime(1997, time.March, 12),
		"[Paths]\r\nWinDir=C:\\WINDOWS\r\nWinBootDir=C:\\WINDOWS\r\nHostWinBootDrv=C\r\n\r\n"+
			"[Options]\r\nBootMulti=1\r\nBootGUI=1\r\nNetwork=1\r\n")
	s.putFileAt("/C/SETUPLOG.TXT", "user", "WORKGROUP", 0o644, s.eraTime(1997, time.March, 12),
		"[Setup]\r\nWindows 95 Setup (4.00.950 B) started 03-12-1997\r\n"+
			"Detected CPU: Pentium MMX 166MHz, RAM: 32MB\r\nSetup completed successfully.\r\n")
	s.putFileAt("/C/BOOTLOG.TXT", "user", "WORKGROUP", 0o644, s.mtime(epochMaint),
		"[000A1B02] Loading Device = C:\\WINDOWS\\HIMEM.SYS\r\n[000A1B04] LoadSuccess    = C:\\WINDOWS\\HIMEM.SYS\r\n"+
			"[000A1B41] InitComplete   = VNETSUP\r\n")
	for _, f := range []struct {
		name string
		size int64
	}{
		{"EXPLORER.EXE", 204288},
		{"REGEDIT.EXE", 120320},
		{"NOTEPAD.EXE", 34304},
		{"CALC.EXE", 55808},
		{"SOL.EXE", 180688},
	} {
		s.putSyntheticAt("/C/WINDOWS/"+f.name, "user", "WORKGROUP", 0o755, osr2, magicPE, f.size, f.size)
	}
	s.putSyntheticAt("/C/WINDOWS/SYSTEM.DAT", "user", "WORKGROUP", 0o644, s.mtime(epochMaint), magicREGF, 1280<<10, 1800<<10)
	s.putSyntheticAt("/C/WINDOWS/USER.DAT", "user", "WORKGROUP", 0o644, s.mtime(epochRecent), magicREGF, 240<<10, 420<<10)
	s.putFileAt("/C/Recycled/INFO2", "user", "WORKGROUP", 0o644, s.eraTime(2001, time.August, 14), "\x05\x00\x00\x00")

	// Classic 1997-1999 Program Files applications.
	s.putSyntheticAt("/C/Program Files/Internet Explorer/IEXPLORE.EXE", "user", "WORKGROUP", 0o755,
		s.eraTime(1998, time.May, 19), magicPE, 92<<10, 96<<10)
	s.putSyntheticAt("/C/Program Files/Netscape/Navigator/Program/netscape.exe", "user", "WORKGROUP", 0o755,
		s.eraTime(1997, time.April, 2), magicPE, 3400<<10, 3600<<10)
	s.putSyntheticAt("/C/Program Files/WinZip/WINZIP32.EXE", "user", "WORKGROUP", 0o755,
		s.eraTime(1998, time.October, 9), magicPE, 780<<10, 820<<10)
	s.putSyntheticAt("/C/Program Files/Microsoft Office/Office/WINWORD.EXE", "user", "WORKGROUP", 0o755,
		s.eraTime(1997, time.June, 15), magicPE, 5200<<10, 5400<<10)

	// Late-90s / early-2000s user documents, downloads, and Desktop shortcuts.
	s.putSyntheticAt("/C/My Documents/Y2K-Audit-1999.doc", "user", "WORKGROUP", 0o644,
		s.eraTime(1999, time.October, 28), magicMSI, 48<<10, 92<<10)
	s.putSyntheticAt("/C/My Documents/Parts-Inventory-2001.xls", "user", "WORKGROUP", 0o644,
		s.eraTime(2001, time.June, 11), magicMSI, 36<<10, 74<<10)
	s.putSyntheticAt("/C/My Documents/Floorplan.bmp", "user", "WORKGROUP", 0o644,
		s.eraTime(1998, time.November, 4), magicBMP, 140<<10, 260<<10)
	s.putFileAt("/C/My Documents/Netscape-Bookmarks.htm", "user", "WORKGROUP", 0o644,
		s.eraTime(1999, time.March, 22),
		"<!DOCTYPE NETSCAPE-Bookmark-file-1>\r\n<TITLE>Bookmarks</TITLE>\r\n<H1>Bookmarks</H1>\r\n"+
			"<DL><p>\r\n<DT><A HREF=\"http://localhost/\">Local Intranet (PWS 4.0)</A>\r\n"+
			"<DT><A HREF=\"http://www.altavista.digital.com/\">AltaVista Search</A>\r\n"+
			"<DT><A HREF=\"http://www.yahoo.com/\">Yahoo!</A>\r\n</DL><p>\r\n")
	s.putSyntheticAt("/C/Downloads/winamp205.exe", "user", "WORKGROUP", 0o644,
		s.eraTime(1998, time.December, 18), magicPE, 482<<10, 510<<10)
	s.putSyntheticAt("/C/Downloads/wz70.exe", "user", "WORKGROUP", 0o644,
		s.eraTime(1998, time.October, 8), magicPE, 920<<10, 960<<10)
	s.putSyntheticAt("/C/Downloads/mirc551.exe", "user", "WORKGROUP", 0o644,
		s.eraTime(1999, time.February, 9), magicPE, 860<<10, 910<<10)

	s.putFile("/C/My Documents/TODO.TXT", "user", "WORKGROUP", 0o644, epochRecent,
		"- Run ScanDisk and Disk Defragmenter over weekend\r\n"+
			"- Test Personal Web Server 4.0 pages in Netscape Navigator 3.0\r\n")
	s.putFileAt("/C/WINDOWS/Desktop/Intranet.url", "user", "WORKGROUP", 0o644, s.eraTime(1998, time.July, 21),
		"[InternetShortcut]\r\nURL=http://localhost/\r\n")
	s.putSyntheticAt("/C/WINDOWS/Desktop/Netscape Navigator.lnk", "user", "WORKGROUP", 0o644,
		s.eraTime(1997, time.April, 2), magicLNK, 512, 768)
	s.putFileAt("/C/WINDOWS/Desktop/notes-from-dave.txt", "user", "WORKGROUP", 0o644,
		s.eraTime(2002, time.January, 17),
		"Don't unplug the Gateway P5-166 under the bench — still hosts the old PWS parts catalog.\r\n")
	s.putFileAt("/C/AUTOEXEC.BAK", "user", "WORKGROUP", 0o644, s.eraTime(1997, time.March, 13),
		"REM before Cygwin PATH edit\r\n@ECHO OFF\r\nSET PATH=C:\\WINDOWS;C:\\WINDOWS\\COMMAND\r\nSET TEMP=C:\\TEMP\r\n")
	s.putFile("/C/TEMP/scandisk.log", "user", "WORKGROUP", 0o644, epochRecent,
		"Microsoft ScanDisk for Windows: Drive C: contained no errors.\r\n")
}

// seedWindowsNT351 models a 30-year-old Windows NT Server 3.51 SP5 Primary
// Domain Controller (Compaq ProLiant 1500, installed Sep 1996) running IIS 1.0.
func (s *seeder) seedWindowsNT351() {
	sp5 := s.eraTime(1996, time.September, 19)

	// NT 3.51 boot loader, repair disk info, registry hives, and event logs.
	s.putSyntheticAt("/C/NTLDR", "SYSTEM", "Administrators", 0o644, sp5, magicPE, 136448, 136448)
	s.putSyntheticAt("/C/NTDETECT.COM", "SYSTEM", "Administrators", 0o644, sp5, magicPE, 26816, 26816)
	s.putFileAt("/C/boot.ini", "SYSTEM", "Administrators", 0o644, sp5,
		"[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINNT35\r\n"+
			"[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINNT35=\"Windows NT Server Version 3.51\"\r\n"+
			"multi(0)disk(0)rdisk(0)partition(1)\\WINNT35=\"Windows NT Server Version 3.51 [VGA mode]\" /basevideo /sos\r\n")
	s.putSyntheticAt("/C/pagefile.sys", "SYSTEM", "Administrators", 0o640, s.mtime(epochToday), make([]byte, 16), 64<<20, 64<<20)
	s.putFileAt("/C/WINNT35/repair/setup.log", "SYSTEM", "Administrators", 0o644, sp5,
		"[Paths]\r\nTargetDirectory = \"\\WINNT35\"\r\nTargetDevice = \"\\Device\\Harddisk0\\Partition1\"\r\n"+
			"[Signature]\r\nVersion = \"WinNt3.51\"\r\n")
	s.putSyntheticAt("/C/WINNT35/repair/sam._", "SYSTEM", "Administrators", 0o600, sp5, magicREGF, 18<<10, 28<<10)
	s.putFileAt("/C/WINNT35/win.ini", "SYSTEM", "Administrators", 0o644, sp5,
		"[Windows]\r\nload=\r\nrun=\r\n[Desktop]\r\nWallpaper=(None)\r\n")
	s.putFileAt("/C/WINNT35/system.ini", "SYSTEM", "Administrators", 0o644, sp5,
		"[386Enh]\r\nwoafont=dosapp.FON\r\n[drivers]\r\nwave=mmdrv.dll\r\n")
	for _, ev := range []string{"SecEvent.Evt", "SysEvent.Evt", "AppEvent.Evt"} {
		s.putSynthetic("/C/WINNT35/system32/config/"+ev, "SYSTEM", "Administrators", 0o640, epochToday, magicEVT, 256<<10, 512<<10)
	}

	// Historical IIS 1.0 logs (1997) + current log.
	s.putFileAt("/C/WINNT35/system32/LogFiles/W3SVC/in970314.log", "SYSTEM", "Administrators", 0o644,
		s.eraTime(1997, time.March, 14),
		fmt.Sprintf("%s, -, 03/14/97, 10:21:08, W3SVC, %s, %s, 14, 182, 1420, 200, 0, GET, /Default.htm, -,\r\n",
			s.peerIP(22), s.host, s.ipv4))
	s.putFile("/C/WINNT35/system32/LogFiles/W3SVC/in"+s.now.AddDate(0, 0, -1).Format("060102")+".log",
		"SYSTEM", "Administrators", 0o644, epochRecent,
		fmt.Sprintf("%s, -, %s, 09:14:22, W3SVC, %s, %s, 8, 164, 1420, 200, 0, GET, /Default.htm, -,\r\n",
			s.jumpIP, s.now.AddDate(0, 0, -1).Format("01/02/06"), s.host, s.ipv4))

	// Old NT 3.51 admin batch scripts & 1996-2002 documents + recent operational files.
	s.putFileAt("/C/SCRIPTS/tape_backup.cmd", "Administrator", "Administrators", 0o755, s.eraTime(1997, time.May, 2),
		"@ECHO OFF\r\nREM Friday 23:00 DAT 4mm tape backup\r\nNTBACKUP BACKUP C:\\ /A /V /R /D \"Weekly NT351 Full\" /L C:\\TEMP\\ntbackup.log\r\n")
	s.putFileAt("/C/SCRIPTS/check_pdc.bat", "Administrator", "Administrators", 0o755, s.eraTime(1998, time.August, 14),
		"@ECHO OFF\r\nNET ACCOUNTS\r\nNET SHARE\r\nSRVINFO\r\n")
	s.putFileAt("/C/users/default/SP5-Release-Notes.txt", "Administrator", "Administrators", 0o644, sp5,
		"Windows NT 3.51 Service Pack 5 applied on Compaq ProLiant 1500.\r\nVerified 3Com 3C905 driver and Seagate SCSI controller.\r\n")
	s.putFileAt("/C/users/default/Y2K-Patch-Checklist.txt", "Administrator", "Administrators", 0o644,
		s.eraTime(1999, time.November, 8),
		"NT 3.51 Y2K Post-SP5 Rollup:\r\n- Q220674 applied\r\n- Tested clock rollover on test BDC\r\n")
	s.putFile("/C/users/default/TODO.txt", "Administrator", "Administrators", 0o644, epochRecent,
		"- Verify NT 3.51 SP5 tape backup completion\r\n"+
			"- Review IIS 1.0 C:\\InetPub\\scripts permissions\r\n")
	s.putFileAt("/C/users/ops/PDC-Migration-Draft-2001.txt", "ops", "Administrators", 0o644,
		s.eraTime(2001, time.April, 19),
		"Draft plan to retire NT351-SRV01 to Windows 2000 Server (deferred pending legacy DB connector rewrite).\r\n")
	s.putFileAt("/C/users/admin/admin-log.txt", "admin", "Administrators", 0o644,
		s.eraTime(1999, time.June, 12),
		"Installed F-Secure SSH 2.0.13 for remote WAN administration; kept ResKit Telnet on internal LAN.\r\n")
	s.putFile("/C/TEMP/ntbackup.log", "Administrator", "Administrators", 0o644, epochRecent,
		"NTBACKUP: Backup of C: completed successfully (0 errors).\r\n")
	s.putFileAt("/C/WINNT35/system32/drivers/etc/hosts.bak", "Administrator", "Administrators", 0o644,
		s.eraTime(1998, time.October, 11),
		"# before DNS migration\r\n127.0.0.1       localhost\r\n10.1.35.10      NT351-SRV01\r\n")
}

// seedWindowsNT40 models a ~27-year-old Windows NT Server 4.0 SP6a PDC
// (Dell PowerEdge 2300, installed Dec 1999) running Option Pack / IIS 4.0.
func (s *seeder) seedWindowsNT40() {
	sp6a := s.eraTime(1999, time.December, 4)

	// NT 4.0 boot files, SP6a/Y2K hotfix logs, repair dir, and event logs.
	s.putSyntheticAt("/C/ntldr", "SYSTEM", "Administrators", 0o644, sp6a, magicPE, 155968, 155968)
	s.putSyntheticAt("/C/NTDETECT.COM", "SYSTEM", "Administrators", 0o644, sp6a, magicPE, 26816, 26816)
	s.putFileAt("/C/boot.ini", "SYSTEM", "Administrators", 0o644, sp6a,
		"[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINNT\r\n"+
			"[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINNT=\"Windows NT Server Version 4.00\"\r\n"+
			"multi(0)disk(0)rdisk(0)partition(1)\\WINNT=\"Windows NT Server Version 4.00 [VGA mode]\" /basevideo /sos\r\n")
	s.putSyntheticAt("/C/pagefile.sys", "SYSTEM", "Administrators", 0o640, s.mtime(epochToday), make([]byte, 16), 256<<20, 256<<20)
	s.putFileAt("/C/WINNT/repair/setup.log", "SYSTEM", "Administrators", 0o644, sp6a,
		"[Paths]\r\nTargetDirectory = \"\\WINNT\"\r\nTargetDevice = \"\\Device\\Harddisk0\\Partition1\"\r\n"+
			"[Signature]\r\nVersion = \"WinNt4.0\"\r\n")
	s.putFileAt("/C/WINNT/iis4.log", "SYSTEM", "Administrators", 0o644, s.eraTime(1999, time.December, 5),
		"[12/05/1999 11:04:12] Windows NT 4.0 Option Pack Setup started\r\n"+
			"[12/05/1999 11:18:49] Internet Information Server 4.0 + MDAC/RDS installed cleanly.\r\n")
	s.putFileAt("/C/WINNT/Q246009.log", "SYSTEM", "Administrators", 0o644, s.eraTime(1999, time.December, 6),
		"Windows NT 4.0 Service Pack 6a (Q246009) installation completed.\r\n")
	s.putFileAt("/C/WINNT/$NtServicePackUninstall$/spuninst.txt", "SYSTEM", "Administrators", 0o644, sp6a,
		"Service Pack 6a Uninstall Archive - DO NOT DELETE unless SP6a is permanent.\r\n")
	for _, ev := range []string{"SecEvent.Evt", "SysEvent.Evt", "AppEvent.Evt"} {
		s.putSynthetic("/C/WINNT/system32/config/"+ev, "SYSTEM", "Administrators", 0o640, epochToday, magicEVT, 512<<10, 1<<20)
	}

	// Historical Y2K rollover + mid-2000s + current IIS 4.0 W3SVC1 logs.
	s.putFileAt("/C/WINNT/system32/LogFiles/W3SVC1/ex000102.log", "SYSTEM", "Administrators", 0o644,
		s.eraTime(2000, time.January, 2),
		"#Software: Microsoft Internet Information Server 4.0\r\n#Version: 1.0\r\n#Date: 2000-01-02 00:05:11\r\n"+
			"#Fields: time c-ip cs-method cs-uri-stem sc-status\r\n"+
			fmt.Sprintf("00:05:11 %s GET /Default.asp 200\r\n00:05:14 %s GET /iissamples/default/welcome.htm 200\r\n", s.peerIP(15), s.peerIP(15)))
	s.putFileAt("/C/WINNT/system32/LogFiles/W3SVC1/ex040819.log", "SYSTEM", "Administrators", 0o644,
		s.eraTime(2004, time.August, 19),
		"#Software: Microsoft Internet Information Server 4.0\r\n#Version: 1.0\r\n#Date: 2004-08-19 14:22:03\r\n"+
			"#Fields: time c-ip cs-method cs-uri-stem sc-status\r\n"+
			fmt.Sprintf("14:22:03 %s GET /Default.asp 200\r\n", s.peerIP(31)))
	s.putFile("/C/WINNT/system32/LogFiles/W3SVC1/ex"+s.now.AddDate(0, 0, -1).Format("060102")+".log",
		"SYSTEM", "Administrators", 0o644, epochRecent,
		fmt.Sprintf("#Software: Microsoft Internet Information Server 4.0\r\n#Version: 1.0\r\n#Date: %s 08:10:00\r\n"+
			"#Fields: time c-ip cs-method cs-uri-stem sc-status\r\n08:10:04 %s GET /Default.asp 200\r\n",
			s.now.AddDate(0, 0, -1).Format("2006-01-02"), s.jumpIP))

	// NT 4.0 Resource Kit, IE 5.01, scripts, and 1999-2006 profile relics.
	s.putSyntheticAt("/C/Program Files/Resource Kit/srvinfo.exe", "Administrator", "Administrators", 0o755,
		s.eraTime(1999, time.December, 7), magicPE, 34<<10, 38<<10)
	s.putSyntheticAt("/C/Program Files/Internet Explorer/iexplore.exe", "Administrator", "Administrators", 0o755,
		s.eraTime(2000, time.March, 14), magicPE, 90<<10, 96<<10)
	s.putFileAt("/C/SCRIPTS/rotate_iis4.cmd", "Administrator", "Administrators", 0o755, s.eraTime(2000, time.February, 11),
		"@ECHO OFF\r\nREM Scheduled via AT 02:00 - archive IIS 4.0 W3SVC1 logs\r\nDIR C:\\WINNT\\system32\\LogFiles\\W3SVC1\r\n")
	s.putFileAt("/C/WINNT/Profiles/Administrator/Personal/SP6a-Rollout-1999.txt", "Administrator", "Administrators", 0o644,
		sp6a, "PowerEdge 2300 deployed as CORP PDC with NT 4.0 SP6a + Option Pack.\r\n")
	s.putSyntheticAt("/C/WINNT/Profiles/Administrator/Personal/Y2K-Signoff-2000.doc", "Administrator", "Administrators", 0o644,
		s.eraTime(2000, time.January, 4), magicMSI, 52<<10, 88<<10)
	s.putFile("/C/WINNT/Profiles/Administrator/Personal/TODO.txt", "Administrator", "Administrators", 0o644, epochRecent,
		"- Confirm SP6a hotfix Q246009 applied before Y2K rollover\r\n"+
			"- Rotate IIS 4.0 W3SVC1 logs weekly\r\n")
	s.putFileAt("/C/WINNT/Profiles/ops/Personal/legacy-intranet-2003.txt", "ops", "Administrators", 0o644,
		s.eraTime(2003, time.September, 22),
		"Classic ASP reports in C:\\Inetpub\\wwwroot still referenced by warehouse barcode terminals.\r\n")
	s.putFile("/C/WINNT/Profiles/ops/Personal/sp6a-notes.txt", "ops", "Administrators", 0o644, epochToday,
		"NT 4.0 Option Pack + IIS 4.0 + SFU Telnet active.\r\n")
	s.putFileAt("/C/WINNT/Profiles/admin/migration-hold-2006.txt", "admin", "Administrators", 0o644,
		s.eraTime(2006, time.May, 15),
		"Server 2003 migration postponed until custom ASP/ADO warehouse module is replaced.\r\n")

	peers := []string{s.jumpIP, s.peerIP(1), s.peerIP(50)}
	s.seedSSHKnownHosts("/C/WINNT/Profiles/Administrator/.ssh", "Administrator", "Administrators", peers)
	s.seedSSHKnownHosts("/C/WINNT/Profiles/ops/.ssh", "ops", "Administrators", peers)
	s.backupConfig("/C/cygwin/etc/sshd_config", "/C/cygwin/etc/sshd_config.bak", "#", "before key auth")
	s.putFile("/C/TEMP/iis4-audit.log", "Administrator", "Administrators", 0o644, epochRecent,
		"IIS 4.0 service check: W3SVC running, MSADC present.\r\n")
}
