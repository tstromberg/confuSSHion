package windows11

import (
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func flavorWin311() *Flavor {
	return &Flavor{
		Name:              "windows-311",
		OSDisplayName:     "Microsoft Windows for Workgroups 3.11 (i486, WinHTTPD 1.4)",
		OSName:            "Microsoft Windows for Workgroups 3.11",
		VerBanner:         "MS-DOS Version 6.22",
		Copyright:         "(C)Copyright Microsoft Corp 1981-1994.",
		VersionFull:       "3.11.300",
		VersionMajorMinor: "3.11",
		BuildNumber:       "300",
		ServicePack:       "TCP/IP-32 3.11b",
		Arch:              "i386",
		ProcArch:          "x86",
		SystemType:        "X86-based PC",
		OSConfig:          "Workgroup Workstation",
		NumProcs:          "1",
		ProductID:         "05294-OEM-0014281-31100",
		InstallDate:       "11/14/1994, 4:10:00 PM",
		Manufacturer:      "Compaq Computer Corporation",
		Model:             "Deskpro 4/66i",
		CPUName:           "Intel 80486DX2 66MHz",
		CPUCores:          1,
		CPUDesc:           "x86 Family 4 Model 3 Stepping 5 GenuineIntel ~66 Mhz",
		BIOSVersion:       "Compaq 486 BIOS 06/18/94",
		TotalMemMB:        "8 MB",
		AvailMemMB:        "5 MB",
		MemKB:             8192,
		NICDesc:           "3Com EtherLink III (3C509B)",
		MAC:               "00-20-AF-1B-3C-11",
		DefaultHostname:   "WORKGRP-486",
		DefaultDomain:     "WORKGROUP",
		DefaultIPv4:       "192.168.1.31",
		DefaultGateway:    "192.168.1.1",
		SSHBanner:         "SSH-2.0-TrumpetSSH_1.0",
		SSHServiceName:    "SSHD",
		SSHServiceDisplay: "Trumpet SSH Daemon",
		SSHProcName:       "SSHD.EXE",
		Telnet: &env.TelnetConfig{
			Banner:         "WinQVT/Net Telnet Daemon v3.98 - Windows for Workgroups 3.11\r\n\r\n",
			LoginPrompt:    "login: ",
			PasswordPrompt: "Password: ",
			FailMessage:    "Login incorrect\r\n",
			MaxAttempts:    3,
		},
		UsersRoot:       "/C/WINDOWS",
		DefaultHome:     "/C/WINDOWS",
		PublicDirName:   "TEMP",
		DocsDirName:     "DOCS",
		AppDataRel:      "WINDOWS",
		LocalAppDataRel: "WINDOWS",
		TempRel:         "TEMP",
		WinDir:          `C:\WINDOWS`,
		ShellStyle:      "dos",
		FSKind:          "dos311",
		WebKind:         "winhttpd",
		FileSystem:      "FAT",
		DiskModel:       "CONNER CFA540A",
		DiskSerial:      "CF419208",
		DiskType:        "SATA",
		DiskID:          "19943110",
		DiskLocPath:     "ISA#IDE(C00T00L00)",
		PartitionStyle:  "MBR",
		MediaType:       "HDD",
		DiskSizeBytes:   int64(540_868_608), // 515.8 MB
		CPartSizeBytes:  int64(540_672_000),
		CFreeBytes:      int64(312_475_648), // 298.0 MB
		VolSerial:       "1E4A-09F2",
		VolSerialHex:    "0x1E4A09F2",
		VolSerialNoDash: "1E4A09F2",
		VideoController: "Cirrus Logic GD5428 VGA",
		HW:              hwWin311(),
		LegacySSH:       false,
		BootAgeHours:    42*24 + 5,
		AdminNotes: "Windows for Workgroups 3.11 (Deskpro 4/66i):\r\n" +
			"- Microsoft TCP/IP-32 3.11b + Trumpet Winsock installed\r\n" +
			"- WinHTTPD 1.4 serving C:\\HTTPD\\HTDOCS on port 80\r\n" +
			"- Remember to run SMARTDRV before starting Windows\r\n",
		Users: []env.User{
			{
				Name: "user", Group: "WORKGROUP", GECOS: "Workstation User",
				Home: "/C/WINDOWS", Shell: `C:\DOS\COMMAND.COM`, UID: 1000, GID: 100,
			},
			{
				Name: "Administrator", Group: "WORKGROUP", GECOS: "Workgroup Admin",
				Home: "/C/WINDOWS", Shell: `C:\DOS\COMMAND.COM`, UID: 500, GID: 100,
			},
			{
				Name: "admin", Group: "WORKGROUP", GECOS: "Local Admin",
				Home: "/C/WINDOWS", Shell: `C:\DOS\COMMAND.COM`, UID: 1001, GID: 100,
			},
		},
	}
}

func flavorWin95() *Flavor {
	return &Flavor{
		Name:              "windows-95",
		OSDisplayName:     "Microsoft Windows 95 OSR2 (i586, PWS 4.0)",
		OSName:            "Microsoft Windows 95",
		VerBanner:         "Windows 95. [Version 4.00.1111]",
		Copyright:         "(C)Copyright Microsoft Corp 1981-1996.",
		VersionFull:       "4.00.1111",
		VersionMajorMinor: "4.00",
		BuildNumber:       "1111",
		ServicePack:       "OSR2",
		Arch:              "i386",
		ProcArch:          "x86",
		SystemType:        "X86-based PC",
		OSConfig:          "Standalone Workstation",
		NumProcs:          "1",
		ProductID:         "25696-OEM-0018492-54210",
		InstallDate:       "10/08/1996, 6:42:15 PM",
		Manufacturer:      "Gateway 2000",
		Model:             "P5-166",
		CPUName:           "Intel(R) Pentium(R) Processor 166MHz",
		CPUCores:          1,
		CPUDesc:           "x86 Family 5 Model 4 Stepping 3 GenuineIntel ~166 Mhz",
		BIOSVersion:       "AMI WinBIOS 1.00.06.CL0T, 08/21/96",
		TotalMemMB:        "32 MB",
		AvailMemMB:        "19 MB",
		MemKB:             32768,
		NICDesc:           "Intel EtherExpress PRO/100B PCI Adapter",
		MAC:               "00-A0-C9-44-95-02",
		DefaultHostname:   "DESKTOP-95",
		DefaultDomain:     "WORKGROUP",
		DefaultIPv4:       "192.168.1.95",
		DefaultGateway:    "192.168.1.1",
		SSHBanner:         "SSH-2.0-OpenSSH_2.5.2p2",
		SSHServiceName:    "sshd",
		SSHServiceDisplay: "Cygwin OpenSSH",
		SSHProcName:       "sshd.exe",
		Telnet: &env.TelnetConfig{
			Banner:         "GoodTech Telnet Server for Windows 95/98 v2.1\r\n\r\n",
			LoginPrompt:    "login: ",
			PasswordPrompt: "Password: ",
			FailMessage:    "Login incorrect\r\n",
			MaxAttempts:    3,
		},
		UsersRoot:       "/C/WINDOWS",
		DefaultHome:     "/C/WINDOWS",
		PublicDirName:   "TEMP",
		DocsDirName:     "My Documents",
		AppDataRel:      "Application Data",
		LocalAppDataRel: "Application Data",
		TempRel:         "TEMP",
		WinDir:          `C:\WINDOWS`,
		ShellStyle:      "dos",
		FSKind:          "win95",
		WebKind:         "pws4",
		FileSystem:      "FAT32",
		DiskModel:       "QUANTUM FIREBALL TM2110A",
		DiskSerial:      "QF96112408",
		DiskType:        "SATA",
		DiskID:          "19969502",
		DiskLocPath:     "PCIROOT(0)#PCI(0701)#IDE(C00T00L00)",
		PartitionStyle:  "MBR",
		MediaType:       "HDD",
		DiskSizeBytes:   int64(2_111_864_832), // 2.1 GB
		CPartSizeBytes:  int64(2_111_307_776),
		CFreeBytes:      int64(1_384_120_320), // 1.29 GB
		VolSerial:       "2F84-19D7",
		VolSerialHex:    "0x2F8419D7",
		VolSerialNoDash: "2F8419D7",
		VideoController: "S3 ViRGE/DX PCI (375/385)",
		HW:              hwWin95(),
		LegacySSH:       false,
		BootAgeHours:    19*24 + 8,
		AdminNotes: "Windows 95 OSR2 desktop (Gateway 2000 P5-166):\r\n" +
			"- Personal Web Server 4.0 serving C:\\Inetpub\\wwwroot\r\n" +
			"- GoodTech Telnet Server on TCP 23 + Cygwin B20 sshd on TCP 22\r\n",
		Users: []env.User{
			{
				Name: "user", Group: "WORKGROUP", GECOS: "Windows 95 User",
				Home: "/C/WINDOWS", Shell: `C:\WINDOWS\COMMAND.COM`, UID: 1000, GID: 100,
			},
			{
				Name: "Administrator", Group: "WORKGROUP", GECOS: "Local Admin",
				Home: "/C/WINDOWS", Shell: `C:\WINDOWS\COMMAND.COM`, UID: 500, GID: 100,
			},
			{
				Name: "admin", Group: "WORKGROUP", GECOS: "Local Admin",
				Home: "/C/WINDOWS", Shell: `C:\WINDOWS\COMMAND.COM`, UID: 1001, GID: 100,
			},
		},
	}
}

func ntVintageUsers(winDir, usersRoot, pubDir, iusr, opsGecos string) []env.User {
	sh := winDir + `\system32\cmd.exe`
	adminHome := "/C/" + winDir[3:] + "/system32"
	pubHome := usersRoot + "/" + pubDir
	return []env.User{
		{
			Name: "Administrator", Group: "Administrators", GECOS: "Built-in account for administering the computer/domain",
			Home: adminHome, Shell: sh, UID: 500, GID: 544,
		},
		{
			Name: "ops", Group: "Administrators", GECOS: opsGecos,
			Home: usersRoot + "/ops", Shell: sh, UID: 1001, GID: 544,
		},
		{
			Name: iusr, Group: "Guests", GECOS: "Internet Guest Account",
			Home: pubHome, Shell: sh, UID: 1002, GID: 546, Locked: true,
		},
		{
			Name: "Guest", Group: "Guests", GECOS: "Built-in account for guest access",
			Home: pubHome, Shell: sh, UID: 501, GID: 546, Locked: true,
		},
		{
			Name: "admin", Group: "Administrators", GECOS: "Local Admin",
			Home: usersRoot + "/admin", Shell: sh, UID: 1003, GID: 544,
		},
	}
}

func flavorWinNT351() *Flavor {
	return &Flavor{
		Name:              "windows-nt-351",
		OSDisplayName:     "Microsoft Windows NT Server 3.51 SP5 (i686, IIS 1.0)",
		OSName:            "Microsoft Windows NT Server 3.51",
		VerBanner:         "Windows NT Version 3.51",
		Copyright:         "(C) Copyright 1985-1995 Microsoft Corp.",
		VersionFull:       "3.51.1057",
		VersionMajorMinor: "3.51",
		BuildNumber:       "1057",
		ServicePack:       "Service Pack 5",
		Arch:              "i386",
		ProcArch:          "x86",
		SystemType:        "X86-based PC",
		OSConfig:          "Primary Domain Controller",
		NumProcs:          "2",
		ProductID:         "50036-004-1298451-35105",
		InstallDate:       "9/19/1996, 10:15:30 AM",
		Manufacturer:      "Compaq Computer Corporation",
		Model:             "ProLiant 1500",
		CPUName:           "Intel Pentium Pro 200MHz",
		CPUCores:          2,
		CPUDesc:           "x86 Family 6 Model 1 Stepping 7 GenuineIntel ~200 Mhz",
		BIOSVersion:       "Compaq System BIOS E17, 07/12/96",
		TotalMemMB:        "64 MB",
		AvailMemMB:        "38 MB",
		NICDesc:           "3Com Fast EtherLink XL 10/100",
		MAC:               "00-60-97-35-10-4A",
		DefaultHostname:   "NT351-SRV01",
		DefaultDomain:     "CORP",
		DefaultIPv4:       "10.1.35.10",
		DefaultGateway:    "10.1.35.1",
		SSHBanner:         "SSH-2.0-2.0.13 F-SECURE SSH",
		SSHServiceName:    "F-Secure SSHD",
		SSHServiceDisplay: "F-Secure SSH Server",
		SSHProcName:       "sshd2.exe",
		Telnet: &env.TelnetConfig{
			Banner:         "Welcome to Microsoft Windows NT 3.51 Telnet Service\r\n\r\n",
			LoginPrompt:    "login: ",
			PasswordPrompt: "password: ",
			FailMessage:    "Login Failed\r\n",
			MaxAttempts:    3,
		},
		UsersRoot:       "/C/users",
		DefaultHome:     "/C/WINNT35/system32",
		PublicDirName:   "default",
		DocsDirName:     "Documents",
		AppDataRel:      "AppData",
		LocalAppDataRel: "AppData",
		TempRel:         "Temp",
		WinDir:          `C:\WINNT35`,
		ShellStyle:      "cmd-nt",
		FSKind:          "nt351",
		WebKind:         "iis1",
		FileSystem:      "NTFS",
		DiskModel:       "SEAGATE ST32155W",
		DiskSerial:      "SG35100492",
		DiskType:        "SAS",
		DiskID:          "35101057",
		DiskLocPath:     "PCIROOT(0)#PCI(0A00)#SCSI(P00T00L00)",
		PartitionStyle:  "MBR",
		MediaType:       "HDD",
		DiskSizeBytes:   int64(2_148_925_440), // 2.00 GiB
		CPartSizeBytes:  int64(2_147_483_648),
		CFreeBytes:      int64(1_288_490_188), // 1.20 GiB
		VolSerial:       "351E-A409",
		VolSerialHex:    "0x351EA409",
		VolSerialNoDash: "351EA409",
		VideoController: "Cirrus Logic 5434 PCI",
		HW:              hwWinNT351(),
		LegacySSH:       false,
		BootAgeHours:    210*24 + 4,
		AdminNotes: "Windows NT Server 3.51 SP5 (Compaq ProLiant 1500):\r\n" +
			"- Microsoft IIS 1.0 serving C:\\InetPub\\wwwroot on port 80\r\n" +
			"- NT Resource Kit Telnet Service on TCP 23\r\n" +
			"- F-Secure SSH Server on TCP 22\r\n",
		OpsNotesPath: "/C/users/ops/nt351-backup.txt",
		OpsNotes:     "Run NTBACKUP to DAT tape drive every Friday at 23:00.\r\n",
		SchedTask:    "NTBACKUP Weekly Tape Job",
		Users:        ntVintageUsers(`C:\WINNT35`, "/C/users", "default", "IUSR_NT351", "NT Operations"),
	}
}

func flavorWinNT40() *Flavor {
	return &Flavor{
		Name:              "windows-nt-40",
		OSDisplayName:     "Microsoft Windows NT Server 4.0 SP6a (i686, IIS 4.0)",
		OSName:            "Microsoft Windows NT Server 4.0",
		VerBanner:         "Windows NT Version 4.0",
		Copyright:         "(C) Copyright 1985-1996 Microsoft Corp.",
		VersionFull:       "4.0.1381",
		VersionMajorMinor: "4.0",
		BuildNumber:       "1381",
		ServicePack:       "Service Pack 6",
		Arch:              "i386",
		ProcArch:          "x86",
		SystemType:        "X86-based PC",
		OSConfig:          "Primary Domain Controller",
		NumProcs:          "2",
		ProductID:         "50036-004-4821904-40601",
		InstallDate:       "12/04/1999, 9:22:10 AM",
		Manufacturer:      "Dell Computer Corporation",
		Model:             "PowerEdge 2300",
		CPUName:           "Intel(R) Pentium(R) II Processor 450MHz",
		CPUCores:          2,
		CPUDesc:           "x86 Family 6 Model 5 Stepping 2 GenuineIntel ~448 Mhz",
		BIOSVersion:       "PhoenixBIOS 4.0 Release 6.0 (Dell A11), 11/02/99",
		TotalMemMB:        "256 MB",
		AvailMemMB:        "174 MB",
		NICDesc:           "Intel PRO/100+ Management Adapter",
		MAC:               "00-D0-B7-40-6A-12",
		DefaultHostname:   "NT4-PDC01",
		DefaultDomain:     "CORP",
		DefaultIPv4:       "10.1.40.10",
		DefaultGateway:    "10.1.40.1",
		SSHBanner:         "SSH-2.0-OpenSSH_3.6.1p2",
		SSHServiceName:    "sshd",
		SSHServiceDisplay: "CYGWIN sshd",
		SSHProcName:       "sshd.exe",
		Telnet: &env.TelnetConfig{
			Banner:         "Welcome to Microsoft Telnet Service (Windows NT 4.0)\r\n\r\n",
			LoginPrompt:    "login: ",
			PasswordPrompt: "password: ",
			FailMessage:    "Login Failed\r\n",
			MaxAttempts:    3,
		},
		UsersRoot:       "/C/WINNT/Profiles",
		DefaultHome:     "/C/WINNT/system32",
		PublicDirName:   "All Users",
		DocsDirName:     "Personal",
		AppDataRel:      "Application Data",
		LocalAppDataRel: "Application Data",
		TempRel:         "Temp",
		WinDir:          `C:\WINNT`,
		ShellStyle:      "cmd-nt",
		FSKind:          "nt40",
		WebKind:         "iis4",
		FileSystem:      "NTFS",
		DiskModel:       "IBM DDRS-39130D",
		DiskSerial:      "IBM99401381",
		DiskType:        "SAS",
		DiskID:          "40001381",
		DiskLocPath:     "PCIROOT(0)#PCI(0C00)#SCSI(P00T00L00)",
		PartitionStyle:  "MBR",
		MediaType:       "HDD",
		DiskSizeBytes:   int64(9_130_000_384), // 8.50 GiB
		CPartSizeBytes:  int64(9_126_805_504),
		CFreeBytes:      int64(5_905_580_032), // 5.50 GiB
		VolSerial:       "40A8-1381",
		VolSerialHex:    "0x40A81381",
		VolSerialNoDash: "40A81381",
		VideoController: "ATI 3D Rage IIC PCI",
		HW:              hwWinNT40(),
		LegacySSH:       false,
		BootAgeHours:    312*24 + 9,
		AdminNotes: "Windows NT Server 4.0 SP6a (PowerEdge 2300):\r\n" +
			"- NT 4.0 Option Pack / IIS 4.0 active on ports 80 and 443\r\n" +
			"- Services for UNIX Telnet Server active on port 23\r\n" +
			"- Applied Y2K SP6a hotfix rollup (Q246009)\r\n",
		OpsNotesPath: "/C/WINNT/Profiles/ops/Personal/iis4-notes.txt",
		OpsNotes:     "Check C:\\Inetpub\\scripts permissions before external audit.\r\n",
		SchedTask:    "IIS Log Archive (AT 02:00)",
		Users:        ntVintageUsers(`C:\WINNT`, "/C/WINNT/Profiles", "All Users", "IUSR_NT4PDC", "NT Server Admin"),
	}
}

// NewWin311 builds a Windows for Workgroups 3.11 + WinHTTPD 1.4 + Telnet persona.
func NewWin311(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	return newWithFlavor(baseNodes, cfg, flavorWin311())
}

// NewWin95 builds a Windows 95 OSR2 + PWS 4.0 + Telnet persona.
func NewWin95(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	return newWithFlavor(baseNodes, cfg, flavorWin95())
}

// NewNT351 builds a Windows NT Server 3.51 SP5 + IIS 1.0 + Telnet persona.
func NewNT351(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	return newWithFlavor(baseNodes, cfg, flavorWinNT351())
}

// NewNT40 builds a Windows NT Server 4.0 SP6a + IIS 4.0 + Telnet persona.
func NewNT40(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	return newWithFlavor(baseNodes, cfg, flavorWinNT40())
}
