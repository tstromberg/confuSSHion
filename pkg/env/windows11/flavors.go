package windows11

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/env/solaris11"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

// Flavor describes a Windows OS edition, hardware profile, and bundled service
// stack (Windows 11 Pro, Windows XP SP3 + Apache 2.2, Windows Server 2022,
// Windows Server 2025).
type Flavor struct {
	GPU               *solaris11.GPUConfig
	Telnet            *env.TelnetConfig
	HW                *HardwareProfile
	Name              string
	OSDisplayName     string
	OSName            string
	VerBanner         string
	Copyright         string
	VersionFull       string
	VersionMajorMinor string
	BuildNumber       string
	ServicePack       string
	PSVersion         string // empty when PowerShell is not installed (Windows XP)
	Arch              string // env.Info.Arch: "amd64" or "i386"
	ProcArch          string // PROCESSOR_ARCHITECTURE: "AMD64" or "x86"
	SystemType        string // systeminfo System Type
	OSConfig          string // Standalone Workstation / Standalone Server
	NumProcs          string
	ProductID         string
	InstallDate       string
	Manufacturer      string
	Model             string
	CPUName           string
	CPUDesc           string
	BIOSVersion       string
	TotalMemMB        string
	AvailMemMB        string
	NICDesc           string
	MAC               string
	DefaultHostname   string
	DefaultDomain     string
	DefaultIPv4       string
	DefaultGateway    string
	SSHBanner         string
	SSHServiceName    string
	SSHServiceDisplay string
	SSHProcName       string

	UsersRoot       string // "/C/Users" or "/C/Documents and Settings"
	DefaultHome     string // optional fixed home (e.g. "/C/WINDOWS", "/C/WINNT/system32")
	PublicDirName   string // "Public" or "All Users"
	DocsDirName     string // "Documents" or "My Documents"
	AppDataRel      string // `AppData\Roaming` or `Application Data`
	LocalAppDataRel string // `AppData\Local` or `Local Settings\Application Data`
	TempRel         string // `AppData\Local\Temp` or `Local Settings\Temp`
	WinDir          string // `C:\Windows`, `C:\WINDOWS`, `C:\WINNT35`, or `C:\WINNT`
	ShellStyle      string // "", "dos", or "cmd-nt"
	FSKind          string // "", "dos311", "win95", "nt351", or "nt40"
	WebKind         string // "", "winhttpd", "pws4", "iis1", or "iis4"
	FileSystem      string // "NTFS", "FAT", or "FAT32"

	DiskModel       string
	DiskSerial      string
	DiskType        string // "NVMe", "SATA", "SAS"
	DiskID          string
	DiskLocPath     string
	DiskPath        string
	PartitionStyle  string // "GPT" or "MBR"
	MediaType       string // "SSD" or "HDD"
	VolSerial       string
	VolSerialHex    string
	VolSerialNoDash string
	CVolumeGUID     string

	VideoController string

	// Server/modern web & PostgreSQL identity (used when !UseXPApache).
	IISTitle        string
	CurlUserAgent   string
	PGServerVersion string
	PGVersionLine   string
	PGDatabase      string
	NextTitle       string
	NextName        string

	AdminNotes   string
	OpsNotesPath string
	OpsNotes     string
	SchedTask    string
	Users        []env.User

	DiskSizeBytes  int64
	CPartSizeBytes int64
	CFreeBytes     int64
	CPUCores       int
	PGMajor        int
	BootAgeHours   int
	MemKB          int

	HasPowerShell bool
	HasCurl       bool
	HasIPv6       bool
	HasProgramX86 bool
	UseXPApache   bool
	ScreenConnect bool // a ScreenConnect server shares IIS's ports by path
	LegacySSH     bool
}

func (f *Flavor) cUsedBytes() int64 {
	return f.CPartSizeBytes - f.CFreeBytes
}

func (f *Flavor) pgBin() string {
	return fmt.Sprintf(`C:\Program Files\PostgreSQL\%d\bin`, f.PGMajor)
}

func (f *Flavor) pgData() string {
	return fmt.Sprintf(`C:\Program Files\PostgreSQL\%d\data`, f.PGMajor)
}

func (f *Flavor) pgService() string {
	return fmt.Sprintf("postgresql-x64-%d", f.PGMajor)
}

func (f *Flavor) isModern() bool {
	return !f.UseXPApache && f.WebKind == ""
}

func (f *Flavor) isDOS() bool {
	return f.ShellStyle == "dos"
}

func (f *Flavor) isVintageNT() bool {
	return f.ShellStyle == "cmd-nt"
}

func (f *Flavor) isVintage() bool {
	return f.isDOS() || f.isVintageNT()
}

func (f *Flavor) userHome(name string) string {
	if f.isDOS() {
		return f.DefaultHome
	}
	if f.DefaultHome != "" && (name == "" || strings.EqualFold(name, "Administrator")) {
		return f.DefaultHome
	}
	return f.UsersRoot + "/" + name
}

func (f *Flavor) osFileTime(fallback time.Time) time.Time {
	switch f.Name {
	case "windows-311":
		return time.Date(1994, 5, 31, 6, 22, 0, 0, time.UTC)
	case "windows-95":
		return time.Date(1996, 8, 24, 11, 11, 0, 0, time.UTC)
	case "windows-nt-351":
		return time.Date(1996, 9, 19, 10, 15, 30, 0, time.UTC)
	case "windows-nt-40":
		return time.Date(1999, 10, 14, 12, 0, 0, 0, time.UTC)
	case "windows-xp":
		return time.Date(2008, 4, 14, 12, 0, 0, 0, time.UTC)
	case "windows-server-2022":
		return time.Date(2023, 8, 14, 14, 22, 0, 0, time.UTC)
	case "windows-server-2025":
		return time.Date(2025, 4, 22, 15, 15, 44, 0, time.UTC)
	case "windows11":
		return time.Date(2025, 9, 14, 11, 22, 18, 0, time.UTC)
	default:
		return fallback
	}
}

func (f *Flavor) unrecognizedMsg(rawName string) string {
	switch f.ShellStyle {
	case "dos":
		return "Bad command or file name\r\n"
	case "cmd-nt":
		return "The name specified is not recognized as an\r\ninternal or external command, operable program or batch file.\r\n"
	default:
		return fmt.Sprintf("'%s' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n", rawName)
	}
}

func (f *Flavor) tempVFSRel() string {
	return strings.ReplaceAll(f.TempRel, `\`, "/")
}

// linkLocalIPv6 derives an RFC 4291 EUI-64 link-local IPv6 address from a
// hyphen-separated Windows MAC string (e.g. "04-7C-16-8B-42-19").
func linkLocalIPv6(mac string) string {
	parts := strings.Split(mac, "-")
	if len(parts) != 6 {
		return "fe80::67c:16ff:fe8b:4219%8"
	}
	var b [6]uint64
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return "fe80::67c:16ff:fe8b:4219%8"
		}
		b[i] = v
	}
	g0 := ((b[0] ^ 0x02) << 8) | b[1]
	g1 := (b[2] << 8) | 0xff
	g2 := (0xfe << 8) | b[3]
	g3 := (b[4] << 8) | b[5]
	return fmt.Sprintf("fe80::%x:%x:%x:%x%%8", g0, g1, g2, g3)
}

func flavorWin11() *Flavor {
	return &Flavor{
		Name:              "windows11",
		OSDisplayName:     "Microsoft Windows 11 Pro (x64, RTX 4090)",
		OSName:            "Microsoft Windows 11 Pro",
		VerBanner:         "Microsoft Windows [Version " + winVersionFull + "]",
		Copyright:         "(c) Microsoft Corporation. All rights reserved.",
		VersionFull:       winVersionFull,
		VersionMajorMinor: "10.0",
		BuildNumber:       winBuildNumber,
		ServicePack:       "N/A",
		PSVersion:         "5.1.26300.9974",
		Arch:              "amd64",
		ProcArch:          "AMD64",
		SystemType:        "x64-based PC",
		OSConfig:          "Standalone Workstation",
		NumProcs:          "32",
		ProductID:         "00330-80000-00000-AA518",
		InstallDate:       "9/14/2025, 11:22:18 AM",
		Manufacturer:      "Micro-Star International Co., Ltd.",
		Model:             "MS-7E49",
		CPUName:           "Intel(R) Core(TM) i9-14900K",
		CPUCores:          24,
		CPUDesc:           "Intel64 Family 6 Model 183 Stepping 1 GenuineIntel ~3200 Mhz",
		BIOSVersion:       "American Megatrends International, LLC. 1.A0, 11/12/2024",
		TotalMemMB:        "32,592 MB",
		AvailMemMB:        "24,180 MB",
		NICDesc:           "Realtek PCIe 2.5GbE Family Controller",
		MAC:               defaultMAC,
		DefaultHostname:   defaultHostname,
		DefaultDomain:     defaultDomain,
		DefaultIPv4:       defaultIPv4,
		DefaultGateway:    defaultGateway,
		SSHBanner:         DefaultSSHBanner,
		SSHServiceName:    "sshd",
		SSHServiceDisplay: "OpenSSH SSH Server",
		SSHProcName:       "sshd.exe",
		Telnet: &env.TelnetConfig{
			Banner:         "Welcome to Microsoft Telnet Service\r\n\r\n",
			LoginPrompt:    "login: ",
			PasswordPrompt: "password: ",
			FailMessage:    "Login Failed\r\n",
			MaxAttempts:    3,
		},
		UsersRoot:       "/C/Users",
		PublicDirName:   "Public",
		DocsDirName:     "Documents",
		AppDataRel:      `AppData\Roaming`,
		LocalAppDataRel: `AppData\Local`,
		TempRel:         `AppData\Local\Temp`,
		WinDir:          `C:\Windows`,
		DiskModel:       diskModel,
		DiskSerial:      diskSerial,
		DiskType:        "NVMe",
		DiskID:          "{8B42C19A-5D3E-4F7A-9C21-6E0A8B420000}",
		DiskLocPath:     "PCIROOT(0)#PCI(0100)#PCI(0000)#NVME(P00T00L00)",
		DiskPath:        `\\?\scsi#disk&ven_nvme&prod_samsung_ssd_990#5&2a4c1b0e&0&000000#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}`,
		PartitionStyle:  "GPT",
		MediaType:       "SSD",
		DiskSizeBytes:   diskSizeBytes,
		CPartSizeBytes:  cPartSizeBytes,
		CFreeBytes:      cFreeBytes,
		VolSerial:       volSerial,
		VolSerialHex:    volSerialHex,
		VolSerialNoDash: volSerialNoDash,
		CVolumeGUID:     cVolumeGUID,
		VideoController: "NVIDIA GeForce RTX 4090",
		HW:              hwWin11(),
		GPU: &solaris11.GPUConfig{
			Name:           "NVIDIA GeForce RTX 4090",
			UUID:           "GPU-4e92a10c-7b31-4f82-9a14-8c2d5e6f4090",
			PCIID:          "00000000:01:00.0",
			PCIDeviceID:    "0x268410DE",
			DriverVersion:  "552.22",
			CUDAVersion:    "12.4",
			Architecture:   "Ada Lovelace",
			VBIOSVersion:   "95.02.3C.80.1A",
			ComputeCap:     "8.9",
			Serial:         "1420924081942",
			PState:         "P8",
			DriverModel:    "WDDM",
			ECCMode:        "Off",
			MemoryMiB:      24564,
			PowerCapW:      450,
			FanPct:         30,
			IdleTempC:      36,
			IdlePowerW:     22,
			IdleMemUsedMiB: 642,
			DisplayActive:  true,
			HasFan:         true,
			IdleProcesses: []solaris11.GPUProcess{
				{PID: 1084, Name: `C:\Windows\System32\dwm.exe`, MemMiB: 312},
				{PID: 4108, Name: `C:\Windows\explorer.exe`, MemMiB: 148},
			},
		},
		HasPowerShell:   true,
		HasCurl:         true,
		HasIPv6:         true,
		HasProgramX86:   true,
		UseXPApache:     false,
		IISTitle:        "IIS Windows",
		CurlUserAgent:   "curl/8.9.1",
		PGMajor:         17,
		PGServerVersion: "17.6",
		PGVersionLine:   "PostgreSQL 17.6 on x86_64-windows, compiled by msvc-19.44.35213, 64-bit",
		PGDatabase:      "fieldservice",
		NextTitle:       "Field Service Portal",
		NextName:        "portal",
		BootAgeHours:    14*24 + 3,
		AdminNotes:      "Workstation setup checklist:\r\n- NVIDIA Studio Driver 552.22 installed\r\n- OpenSSH Server enabled (Automatic)\r\n",
		OpsNotesPath:    "/C/Users/ops/Documents/render-queue.txt",
		OpsNotes:        "Blender 4.2 nightly batch jobs queued on RTX 4090.\r\n",
		SchedTask:       "OneDrive Reporting Task",
		Users: []env.User{
			{
				Name: "Administrator", Group: "Administrators", GECOS: "Built-in account for administering the computer/domain",
				Home: "/C/Users/Administrator", Shell: `C:\Windows\System32\cmd.exe`, UID: 500, GID: 544,
			},
			{
				Name: "ops", Group: "Administrators", GECOS: "Workstation Operations",
				Home: "/C/Users/ops", Shell: `C:\Windows\System32\cmd.exe`, UID: 1001, GID: 544,
			},
			{
				Name: "mreed", Group: "Users", GECOS: "Morgan Reed",
				Home: "/C/Users/mreed", Shell: `C:\Windows\System32\cmd.exe`, UID: 1002, GID: 545,
			},
			{
				Name: "svc_render", Group: "Users", GECOS: "Blender Batch Render Service",
				Home: "/C/Users/Public", Shell: `C:\Windows\System32\cmd.exe`, UID: 1003, GID: 545, Locked: true,
			},
			{
				Name: "Guest", Group: "Guests", GECOS: "Built-in account for guest access",
				Home: "/C/Users/Public", Shell: `C:\Windows\System32\cmd.exe`, UID: 501, GID: 546, Locked: true,
			},
			{
				Name: "admin", Group: "Administrators", GECOS: "Local Admin",
				Home: "/C/Users/admin", Shell: `C:\Windows\System32\cmd.exe`, UID: 1004, GID: 544,
			},
			{
				Name: "user", Group: "Users", GECOS: "Standard User",
				Home: "/C/Users/user", Shell: `C:\Windows\System32\cmd.exe`, UID: 1005, GID: 545,
			},
		},
	}
}

func flavorWinXP() *Flavor {
	return &Flavor{
		Name:              "windows-xp",
		OSDisplayName:     "Microsoft Windows XP Professional SP3 (x86, Apache 2.2)",
		OSName:            "Microsoft Windows XP Professional",
		VerBanner:         "Microsoft Windows XP [Version 5.1.2600]",
		Copyright:         "(C) Copyright 1985-2001 Microsoft Corp.",
		VersionFull:       "5.1.2600",
		VersionMajorMinor: "5.1",
		BuildNumber:       "2600",
		ServicePack:       "Service Pack 3",
		PSVersion:         "",
		Arch:              "i386",
		ProcArch:          "x86",
		SystemType:        "X86-based PC",
		OSConfig:          "Standalone Workstation",
		NumProcs:          "2",
		ProductID:         "76487-640-1457236-23837",
		InstallDate:       "6/18/2008, 2:14:09 PM",
		Manufacturer:      "Dell Inc.",
		Model:             "OptiPlex GX620",
		CPUName:           "Intel(R) Pentium(R) 4 CPU 3.00GHz",
		CPUCores:          1,
		CPUDesc:           "x86 Family 15 Model 4 Stepping 3 GenuineIntel ~2992 Mhz",
		BIOSVersion:       "Dell Inc. A11, 11/30/2006",
		TotalMemMB:        "2,048 MB",
		AvailMemMB:        "1,284 MB",
		NICDesc:           "Broadcom NetXtreme 57xx Gigabit Controller",
		MAC:               "00-14-22-4B-8E-1C",
		DefaultHostname:   "OFFICE-XP01",
		DefaultDomain:     "WORKGROUP",
		DefaultIPv4:       "192.168.10.42",
		DefaultGateway:    "192.168.10.1",
		SSHBanner:         "SSH-2.0-OpenSSH_5.1",
		SSHServiceName:    "sshd",
		SSHServiceDisplay: "CYGWIN sshd",
		SSHProcName:       "sshd.exe",
		Telnet: &env.TelnetConfig{
			Banner:         "Welcome to Microsoft Telnet Service \r\n\r\n",
			LoginPrompt:    "login: ",
			PasswordPrompt: "password: ",
			FailMessage:    "Login Failed\r\n",
			MaxAttempts:    3,
		},
		UsersRoot:       "/C/Documents and Settings",
		PublicDirName:   "All Users",
		DocsDirName:     "My Documents",
		AppDataRel:      `Application Data`,
		LocalAppDataRel: `Local Settings\Application Data`,
		TempRel:         `Local Settings\Temp`,
		WinDir:          `C:\WINDOWS`,
		DiskModel:       "WDC WD800JD-75MSA3",
		DiskSerial:      "WD-WMAM93481204",
		DiskType:        "SATA",
		DiskID:          "9C3AE412",
		DiskLocPath:     "PCIROOT(0)#PCI(1F02)#ATA(C00T00L00)",
		DiskPath:        `\\?\ide#diskwdc_wd800jd-75msa3______________________10.01e01#5&1a2b3c4d&0&0.0.0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}`,
		PartitionStyle:  "MBR",
		MediaType:       "HDD",
		DiskSizeBytes:   int64(80026361856), // 74.53 GiB
		CPartSizeBytes:  int64(80015523840), // 74.52 GiB
		CFreeBytes:      int64(48318382080), // 45.00 GiB
		VolSerial:       "9C3A-E412",
		VolSerialHex:    "0x9C3AE412",
		VolSerialNoDash: "9C3AE412",
		CVolumeGUID:     `\\?\Volume{4e19a802-11c4-11dd-9a14-806d6172696f}\`,
		VideoController: "Intel(R) 82945G Express Chipset Family",
		HW:              hwWinXP(),
		GPU:             nil,
		HasPowerShell:   false,
		HasCurl:         false,
		HasIPv6:         false,
		HasProgramX86:   false,
		UseXPApache:     true,
		BootAgeHours:    184*24 + 11,
		AdminNotes: "Legacy intranet host (OptiPlex GX620):\r\n" +
			"- Apache 2.2.25 + PHP 5.3.28 serving accounting forms\r\n" +
			"- Do NOT run Windows Update; legacy ActiveX scanner depends on IE6\r\n",
		OpsNotesPath: "/C/Documents and Settings/ops/My Documents/apache-backup.txt",
		OpsNotes:     "Copy C:\\Program Files\\Apache Software Foundation\\Apache2.2\\htdocs to NAS before month-end.\r\n",
		SchedTask:    "Apache Log Rotate",
		Users: []env.User{
			{
				Name: "Administrator", Group: "Administrators", GECOS: "Built-in account for administering the computer/domain",
				Home: "/C/Documents and Settings/Administrator", Shell: `C:\WINDOWS\system32\cmd.exe`, UID: 500, GID: 544,
			},
			{
				Name: "ops", Group: "Administrators", GECOS: "Intranet Maintainer",
				Home: "/C/Documents and Settings/ops", Shell: `C:\WINDOWS\system32\cmd.exe`, UID: 1001, GID: 544,
			},
			{
				Name: "jcarter", Group: "Users", GECOS: "Janet Carter (Accounting)",
				Home: "/C/Documents and Settings/jcarter", Shell: `C:\WINDOWS\system32\cmd.exe`, UID: 1002, GID: 545,
			},
			{
				Name: "ASPNET", Group: "Users", GECOS: "Account used for running the ASP.NET worker process",
				Home: "/C/Documents and Settings/All Users", Shell: `C:\WINDOWS\system32\cmd.exe`, UID: 1003, GID: 545, Locked: true,
			},
			{
				Name: "Guest", Group: "Guests", GECOS: "Built-in account for guest access",
				Home: "/C/Documents and Settings/All Users", Shell: `C:\WINDOWS\system32\cmd.exe`, UID: 501, GID: 546, Locked: true,
			},
			{
				Name: "admin", Group: "Administrators", GECOS: "Local Admin",
				Home: "/C/Documents and Settings/admin", Shell: `C:\WINDOWS\system32\cmd.exe`, UID: 1004, GID: 544,
			},
		},
	}
}

func flavorServer2022() *Flavor {
	return &Flavor{
		Name:              "windows-server-2022",
		ScreenConnect:     true,
		OSDisplayName:     "Microsoft Windows Server 2022 Standard (x64, IIS 10.0)",
		OSName:            "Microsoft Windows Server 2022 Standard",
		VerBanner:         "Microsoft Windows [Version 10.0.20348.2849]",
		Copyright:         "(c) Microsoft Corporation. All rights reserved.",
		VersionFull:       "10.0.20348.2849",
		VersionMajorMinor: "10.0",
		BuildNumber:       "20348",
		ServicePack:       "N/A",
		PSVersion:         "5.1.20348.2849",
		Arch:              "amd64",
		ProcArch:          "AMD64",
		SystemType:        "x64-based PC",
		OSConfig:          "Standalone Server",
		NumProcs:          "32",
		ProductID:         "00454-60000-00001-AA492",
		InstallDate:       "11/4/2023, 8:40:12 AM",
		Manufacturer:      "Dell Inc.",
		Model:             "PowerEdge R650",
		CPUName:           "Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz",
		CPUCores:          16,
		CPUDesc:           "Intel64 Family 6 Model 106 Stepping 6 GenuineIntel ~2400 Mhz",
		BIOSVersion:       "Dell Inc. 1.13.2, 01/19/2024",
		TotalMemMB:        "65,536 MB",
		AvailMemMB:        "49,812 MB",
		NICDesc:           "Broadcom NetXtreme Gigabit Ethernet",
		MAC:               "D0-8E-79-A4-12-6C",
		DefaultHostname:   "APP-SRV01",
		DefaultDomain:     "WORKGROUP",
		DefaultIPv4:       "10.20.4.15",
		DefaultGateway:    "10.20.4.1",
		SSHBanner:         "SSH-2.0-OpenSSH_for_Windows_8.1",
		SSHServiceName:    "sshd",
		SSHServiceDisplay: "OpenSSH SSH Server",
		SSHProcName:       "sshd.exe",
		Telnet: &env.TelnetConfig{
			Banner:         "Welcome to Microsoft Telnet Service\r\n\r\n",
			LoginPrompt:    "login: ",
			PasswordPrompt: "password: ",
			FailMessage:    "Login Failed\r\n",
			MaxAttempts:    3,
		},
		UsersRoot:       "/C/Users",
		PublicDirName:   "Public",
		DocsDirName:     "Documents",
		AppDataRel:      `AppData\Roaming`,
		LocalAppDataRel: `AppData\Local`,
		TempRel:         `AppData\Local\Temp`,
		WinDir:          `C:\Windows`,
		DiskModel:       "DELL PERC H755 Front",
		DiskSerial:      "006a3f18c94b2107",
		DiskType:        "SAS",
		DiskID:          "{3A91E420-8C1B-4D02-A817-5C2E90120000}",
		DiskLocPath:     "PCIROOT(0)#PCI(0300)#PCI(0000)#SAS(P00T00L00)",
		DiskPath:        `\\?\scsi#disk&ven_dell&prod_perc_h755_front#5&1c4b2e0a&0&000000#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}`,
		PartitionStyle:  "GPT",
		MediaType:       "SSD",
		DiskSizeBytes:   int64(1919850348544), // 1788.00 GiB
		CPartSizeBytes:  int64(1919016665088), // 1787.22 GiB
		CFreeBytes:      int64(1428102971392), // 1330.02 GiB
		VolSerial:       "72B4-90E1",
		VolSerialHex:    "0x72B490E1",
		VolSerialNoDash: "72B490E1",
		CVolumeGUID:     `\\?\Volume{3a91e420-8c1b-4d02-a817-5c2e9012ab01}\`,
		VideoController: "Matrox G200eW3 (WinDDM)",
		HW:              hwServer2022(),
		GPU:             nil,
		HasPowerShell:   true,
		HasCurl:         true,
		HasIPv6:         true,
		HasProgramX86:   true,
		UseXPApache:     false,
		IISTitle:        "IIS Windows Server",
		CurlUserAgent:   "curl/8.4.0",
		PGMajor:         16,
		PGServerVersion: "16.6",
		PGVersionLine:   "PostgreSQL 16.6 on x86_64-windows, compiled by msvc-19.38.33135, 64-bit",
		PGDatabase:      "erp_prod",
		NextTitle:       "Operations Dashboard",
		NextName:        "opsdash",
		BootAgeHours:    62*24 + 7,
		AdminNotes: "Windows Server 2022 IIS Application Host:\r\n" +
			"- IIS 10.0 (ASP.NET 4.8) serving Default Web Site\r\n" +
			"- PostgreSQL 16 service bound to 5432\r\n" +
			"- Maintenance window: Sundays 02:00 UTC\r\n",
		OpsNotesPath: "/C/Users/ops/Documents/iis-maintenance.txt",
		OpsNotes:     "Recycle DefaultAppPool after monthly Patch Tuesday cumulative update.\r\n",
		SchedTask:    "ServerManager Performance Monitor",
		Users: []env.User{
			{
				Name: "Administrator", Group: "Administrators", GECOS: "Built-in account for administering the computer/domain",
				Home: "/C/Users/Administrator", Shell: `C:\Windows\System32\cmd.exe`, UID: 500, GID: 544,
			},
			{
				Name: "ops", Group: "Administrators", GECOS: "Server Operations",
				Home: "/C/Users/ops", Shell: `C:\Windows\System32\cmd.exe`, UID: 1001, GID: 544,
			},
			{
				Name: "deploy", Group: "Users", GECOS: "CI/CD Release Runner",
				Home: "/C/Users/deploy", Shell: `C:\Windows\System32\cmd.exe`, UID: 1002, GID: 545,
			},
			{
				Name: "svc_backup", Group: "Users", GECOS: "Veeam Nightly Backup Agent",
				Home: "/C/Users/Public", Shell: `C:\Windows\System32\cmd.exe`, UID: 1003, GID: 545, Locked: true,
			},
			{
				Name: "Guest", Group: "Guests", GECOS: "Built-in account for guest access",
				Home: "/C/Users/Public", Shell: `C:\Windows\System32\cmd.exe`, UID: 501, GID: 546, Locked: true,
			},
			{
				Name: "admin", Group: "Administrators", GECOS: "Local Admin",
				Home: "/C/Users/admin", Shell: `C:\Windows\System32\cmd.exe`, UID: 1004, GID: 544,
			},
		},
	}
}

func flavorServer2025() *Flavor {
	return &Flavor{
		Name:              "windows-server-2025",
		OSDisplayName:     "Microsoft Windows Server 2025 Datacenter (x64, IIS 10.0, L40S)",
		OSName:            "Microsoft Windows Server 2025 Datacenter",
		VerBanner:         "Microsoft Windows [Version 10.0.26100.2894]",
		Copyright:         "(c) Microsoft Corporation. All rights reserved.",
		VersionFull:       "10.0.26100.2894",
		VersionMajorMinor: "10.0",
		BuildNumber:       "26100",
		ServicePack:       "N/A",
		PSVersion:         "5.1.26100.2894",
		Arch:              "amd64",
		ProcArch:          "AMD64",
		SystemType:        "x64-based PC",
		OSConfig:          "Standalone Server",
		NumProcs:          "64",
		ProductID:         "00496-60000-00001-AA814",
		InstallDate:       "4/22/2025, 3:15:44 PM",
		Manufacturer:      "HPE",
		Model:             "ProLiant DL380 Gen11",
		CPUName:           "Intel(R) Xeon(R) Gold 6430",
		CPUCores:          32,
		CPUDesc:           "Intel64 Family 6 Model 143 Stepping 8 GenuineIntel ~2100 Mhz",
		BIOSVersion:       "HPE U54, 02/11/2025",
		TotalMemMB:        "131,072 MB",
		AvailMemMB:        "98,420 MB",
		NICDesc:           "Intel(R) Ethernet Network Adapter E810-XXV-2",
		MAC:               "9C-DC-71-54-88-30",
		DefaultHostname:   "WEB-DC02",
		DefaultDomain:     "WORKGROUP",
		DefaultIPv4:       "10.30.8.25",
		DefaultGateway:    "10.30.8.1",
		SSHBanner:         "SSH-2.0-OpenSSH_for_Windows_9.5",
		SSHServiceName:    "sshd",
		SSHServiceDisplay: "OpenSSH SSH Server",
		SSHProcName:       "sshd.exe",
		Telnet: &env.TelnetConfig{
			Banner:         "Welcome to Microsoft Telnet Service\r\n\r\n",
			LoginPrompt:    "login: ",
			PasswordPrompt: "password: ",
			FailMessage:    "Login Failed\r\n",
			MaxAttempts:    3,
		},
		UsersRoot:       "/C/Users",
		PublicDirName:   "Public",
		DocsDirName:     "Documents",
		AppDataRel:      `AppData\Roaming`,
		LocalAppDataRel: `AppData\Local`,
		TempRel:         `AppData\Local\Temp`,
		WinDir:          `C:\Windows`,
		DiskModel:       "HPE MR416i-o Gen11",
		DiskSerial:      "008c41b9f02a31e5",
		DiskType:        "NVMe",
		DiskID:          "{9F20C841-4B7D-4E11-B308-7A1D44020000}",
		DiskLocPath:     "PCIROOT(0)#PCI(0100)#PCI(0000)#NVME(P00T00L00)",
		DiskPath:        `\\?\scsi#disk&ven_hpe&prod_mr416i-o_gen11#5&3f8a1d0c&0&000000#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}`,
		PartitionStyle:  "GPT",
		MediaType:       "SSD",
		DiskSizeBytes:   int64(3840755982336), // 3576.98 GiB
		CPartSizeBytes:  int64(3839922298880), // 3576.20 GiB
		CFreeBytes:      int64(2941515792384), // 2739.50 GiB
		VolSerial:       "E15C-3A89",
		VolSerialHex:    "0xE15C3A89",
		VolSerialNoDash: "E15C3A89",
		CVolumeGUID:     `\\?\Volume{9f20c841-4b7d-4e11-b308-7a1d4402ef01}\`,
		VideoController: "NVIDIA L40S",
		HW:              hwServer2025(),
		GPU: &solaris11.GPUConfig{
			Name:           "NVIDIA L40S",
			UUID:           "GPU-91b7c3e4-2d08-4a19-b532-7f4e1a0c4050",
			PCIID:          "00000000:3B:00.0",
			PCIDeviceID:    "0x26B510DE",
			DriverVersion:  "570.124.06",
			CUDAVersion:    "12.8",
			Architecture:   "Ada Lovelace",
			VBIOSVersion:   "95.02.5E.00.01",
			ComputeCap:     "8.9",
			Serial:         "1651825004192",
			PState:         "P8",
			DriverModel:    "TCC",
			ECCMode:        "0",
			MemoryMiB:      46068,
			PowerCapW:      350,
			IdleTempC:      38,
			IdlePowerW:     34,
			IdleMemUsedMiB: 28,
			DisplayActive:  false,
			HasFan:         false,
		},
		HasPowerShell:   true,
		HasCurl:         true,
		HasIPv6:         true,
		HasProgramX86:   true,
		UseXPApache:     false,
		IISTitle:        "IIS Windows Server",
		CurlUserAgent:   "curl/8.9.1",
		PGMajor:         17,
		PGServerVersion: "17.6",
		PGVersionLine:   "PostgreSQL 17.6 on x86_64-windows, compiled by msvc-19.44.35213, 64-bit",
		PGDatabase:      "telemetry",
		NextTitle:       "Enterprise Admin Portal",
		NextName:        "adminportal",
		BootAgeHours:    29*24 + 14,
		AdminNotes: "Windows Server 2025 Datacenter Node (DL380 Gen11):\r\n" +
			"- IIS 10.0 + ASP.NET 4.8 web tier active on 80/443\r\n" +
			"- NVIDIA L40S datacenter driver 570.124.06 installed\r\n" +
			"- OpenSSH Server enabled (Automatic)\r\n",
		OpsNotesPath: "/C/Users/ops/Documents/datacenter-runbook.txt",
		OpsNotes:     "Check IIS app pool health and GPU inference queue before failover.\r\n",
		SchedTask:    "Windows Server Backup Monitor",
		Users: []env.User{
			{
				Name: "Administrator", Group: "Administrators", GECOS: "Built-in account for administering the computer/domain",
				Home: "/C/Users/Administrator", Shell: `C:\Windows\System32\cmd.exe`, UID: 500, GID: 544,
			},
			{
				Name: "ops", Group: "Administrators", GECOS: "Datacenter SRE",
				Home: "/C/Users/ops", Shell: `C:\Windows\System32\cmd.exe`, UID: 1001, GID: 544,
			},
			{
				Name: "svc_ml", Group: "Users", GECOS: "Inference Worker Service",
				Home: "/C/Users/Public", Shell: `C:\Windows\System32\cmd.exe`, UID: 1002, GID: 545, Locked: true,
			},
			{
				Name: "kpatel", Group: "Users", GECOS: "Kiran Patel",
				Home: "/C/Users/kpatel", Shell: `C:\Windows\System32\cmd.exe`, UID: 1003, GID: 545,
			},
			{
				Name: "Guest", Group: "Guests", GECOS: "Built-in account for guest access",
				Home: "/C/Users/Public", Shell: `C:\Windows\System32\cmd.exe`, UID: 501, GID: 546, Locked: true,
			},
			{
				Name: "admin", Group: "Administrators", GECOS: "Local Admin",
				Home: "/C/Users/admin", Shell: `C:\Windows\System32\cmd.exe`, UID: 1004, GID: 544,
			},
		},
	}
}

// NewXP builds a Windows XP Professional SP3 (x86) + Apache 2.2 persona.
func NewXP(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	return newWithFlavor(baseNodes, cfg, flavorWinXP())
}

// NewServer2022 builds a Windows Server 2022 Standard (x64, IIS 10.0) persona.
func NewServer2022(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	return newWithFlavor(baseNodes, cfg, flavorServer2022())
}

// NewServer2025 builds a Windows Server 2025 Datacenter (x64, IIS 10.0, L40S) persona.
func NewServer2025(baseNodes map[string]*vfs.Node, cfg Config) (*Env, error) {
	return newWithFlavor(baseNodes, cfg, flavorServer2025())
}
