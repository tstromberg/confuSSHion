package windows11

import (
	"io"
	"slices"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/shell"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

// dosDisallowed lists NT/modern commands that do not exist on MS-DOS 6.22 /
// Windows 3.11 / Windows 95 OSR2 COMMAND.COM.
var dosDisallowed = map[string]bool{
	"cmd": true, "hostname": true,
	"whoami": true, "quser": true, "query": true, "systeminfo": true,
	"tasklist": true, "taskkill": true, "wmic": true, "fsutil": true,
	"diskpart": true, "mountvol": true, "sc": true, "schtasks": true,
	"reg": true, "cmdkey": true, "vaultcmd": true, "netsh": true,
	"certutil": true, "bitsadmin": true, "powershell": true, "pwsh": true,
	"curl": true, "nvidia-smi": true, "java": true, "node": true,
	"httpd": true, "php": true, "perl": true, "psql": true, "docker": true,
	"tlist": true, "srvinfo": true, "at": true, "timeout": true, "findstr": true,
}

// ntVintageDisallowed lists XP/modern commands that did not exist on
// Windows NT 3.51 / NT 4.0 SP6a.
var ntVintageDisallowed = map[string]bool{
	"systeminfo": true, "tasklist": true, "taskkill": true, "wmic": true,
	"fsutil": true, "diskpart": true, "mountvol": true, "schtasks": true,
	"cmdkey": true, "vaultcmd": true, "netsh": true, "certutil": true,
	"bitsadmin": true, "powershell": true, "pwsh": true, "curl": true,
	"nvidia-smi": true, "java": true, "node": true, "httpd": true,
	"php": true, "perl": true, "psql": true, "docker": true, "mem": true, "winipcfg": true,
	"timeout": true,
}

// vintageUnavailable reports whether lower is unavailable on the active vintage
// Windows flavor and writes the era-authentic error message when so.
func (s *cmdSession) vintageUnavailable(lower, rawName string, stderr io.Writer) bool {
	fl := s.env.flavor
	if fl.isDOS() && dosDisallowed[lower] {
		wprint(stderr, fl.unrecognizedMsg(rawName))
		return true
	}
	if !fl.isModern() && (lower == "timeout" || lower == "ssh" || lower == "scp" || lower == "sftp") {
		wprint(stderr, fl.unrecognizedMsg(rawName))
		return true
	}
	if !fl.isModern() && !fl.isDOS() && lower == "choice" { // gone from NT until Vista
		wprint(stderr, fl.unrecognizedMsg(rawName))
		return true
	}
	if fl.isVintageNT() && ntVintageDisallowed[lower] {
		wprint(stderr, fl.unrecognizedMsg(rawName))
		return true
	}
	if !fl.isDOS() && (lower == "mem" || lower == "winipcfg" || lower == "command") {
		wprint(stderr, fl.unrecognizedMsg(rawName))
		return true
	}
	if fl.FSKind == "dos311" && (lower == "winipcfg" || lower == "start") {
		wprint(stderr, fl.unrecognizedMsg(rawName))
		return true
	}
	if !fl.isVintageNT() && (lower == "tlist" || lower == "srvinfo" || lower == "at") {
		wprint(stderr, fl.unrecognizedMsg(rawName))
		return true
	}
	return false
}

func (s *cmdSession) cmdMem(stdout io.Writer) int {
	totalKB := s.env.flavor.MemKB
	if totalKB <= 0 {
		totalKB = 8192
	}
	xmsKB := totalKB - 1024
	usedXMS := 2560
	if s.env.flavor.FSKind == "win95" {
		usedXMS = 12288
	}
	freeXMS := xmsKB - usedXMS
	wprintf(stdout, "\r\nMemory Type        Total  =   Used  +   Free\r\n"+
		"----------------  -------   -------   -------\r\n"+
		"Conventional         640K       54K      586K\r\n"+
		"Upper                  0K        0K        0K\r\n"+
		"Reserved             384K      384K        0K\r\n"+
		"Extended (XMS)    %6dK   %6dK   %6dK\r\n"+
		"----------------  -------   -------   -------\r\n"+
		"Total memory      %6dK   %6dK   %6dK\r\n\r\n"+
		"Total under 1 MB     640K       54K      586K\r\n\r\n"+
		"Largest executable program size       586K (600,064 bytes)\r\n"+
		"MS-DOS is resident in the high memory area.\r\n",
		xmsKB, usedXMS, freeXMS, totalKB, 438+usedXMS, 586+freeXMS)
	return 0
}

func (s *cmdSession) cmdTlist(args []string, stdout io.Writer) int {
	type proc struct {
		name      string
		pid, ppid int
	}
	procs := []proc{
		{"System Process", 0, -1}, {"System", 2, -1}, {"smss.exe", 20, 2},
		{"csrss.exe", 28, 20}, {"winlogon.exe", 34, 20}, {"services.exe", 48, 34},
		{"lsass.exe", 52, 34}, {"spoolss.exe", 76, 48}, {"rpcss.exe", 98, 48},
		{"tlntsvr.exe", 132, 48}, {s.env.flavor.SSHProcName, 148, 48},
	}
	ds := webapp.SelectDaemons(s.env.webDaemons(), s.fsys)
	for i := range ds {
		procs = append(procs, proc{imageName(ds[i].Comm), ds[i].PID, ds[i].PPID})
	}
	for _, vp := range shell.ListProcs(s.fsys) {
		procs = append(procs, proc{vp.Cmd, vp.PID, vp.PPID})
	}
	procs = append(procs, proc{"cmd.exe", 244, 148}, proc{"tlist.exe", 260, 244})
	if !slices.ContainsFunc(args, func(arg string) bool { return strings.EqualFold(arg, "-t") || strings.EqualFold(arg, "/t") }) {
		for _, p := range procs {
			wprintf(stdout, "%4d %s\r\n", p.pid, p.name)
		}
		return 0
	}

	children := make(map[int][]proc)
	present := make(map[int]bool)
	for _, p := range procs {
		present[p.pid] = true
		children[p.ppid] = append(children[p.ppid], p)
	}
	seen := make(map[int]bool)
	var show func(proc, int)
	show = func(p proc, depth int) {
		if seen[p.pid] {
			return
		}
		seen[p.pid] = true
		wprintf(stdout, "%s%s (%d)\r\n", strings.Repeat("  ", depth), p.name, p.pid)
		for _, child := range children[p.pid] {
			show(child, depth+1)
		}
	}
	for _, p := range procs {
		if !present[p.ppid] {
			show(p, 0)
		}
	}
	for _, p := range procs {
		show(p, 0)
	}
	return 0
}

func (s *cmdSession) cmdSrvinfo(stdout io.Writer) int {
	fl := s.env.flavor
	hw := fl.hw()
	var cpuLines strings.Builder
	sockets := max(hw.Sockets, 1)
	for i := range sockets {
		cpuLines.WriteString("CPU[")
		cpuLines.WriteRune(rune('0' + i))
		cpuLines.WriteString("]: ")
		cpuLines.WriteString(fl.CPUDesc)
		cpuLines.WriteString("\r\n")
	}
	wprintf(stdout, "Server Name: %s\r\n"+
		"Security: Users\r\n"+
		"NT Type: %s\r\n"+
		"Version: %s, Build = %s, CSD = %s, %s\r\n"+
		"Domain: %s\r\n"+
		"PDC: \\\\%s\r\n"+
		"IP Address: %s\r\n"+
		"%s"+
		"System Up Time: %d Days\r\n"+
		"Drive: [FileSys] [ Size ]  [ Free ]  [ Used ]\r\n"+
		"   C$   NTFS       %5d    %5d    %5d\r\n",
		strings.ToUpper(s.env.Config.Hostname),
		fl.OSName, fl.VersionMajorMinor, fl.BuildNumber, fl.ServicePack, fl.OSConfig,
		strings.ToUpper(s.env.Config.Domain), strings.ToUpper(s.env.Config.Hostname),
		s.env.Config.IPv4, cpuLines.String(), fl.BootAgeHours/24,
		fl.CPartSizeBytes/(1<<20), fl.CFreeBytes/(1<<20), fl.cUsedBytes()/(1<<20))
	return 0
}

// cmdNetDOS implements the Windows for Workgroups 3.11 / Windows 95 NET.EXE
// workgroup client (no local SAM accounts or NT share manager).
func (s *cmdSession) cmdNetDOS(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		wprint(stdout, "The syntax of this command is:\r\n"+
			"NET [ CONFIG | DIAG | INIT | LOGOFF | LOGON | PASSWORD | PRINT | START | STOP | TIME | USE | VER | VIEW ]\r\n")
		return 0
	}
	switch strings.ToLower(args[0]) {
	case "config":
		wprintf(stdout, "Computer name            \\\\%s\r\n"+
			"User name                %s\r\n"+
			"Workgroup                %s\r\n"+
			"Workstation root dir     %s\r\n"+
			"The command was completed successfully.\r\n",
			strings.ToUpper(s.env.Config.Hostname), s.fsys.User, strings.ToUpper(s.env.Config.Domain), s.env.flavor.WinDir)
		return 0
	case "ver":
		wprintf(stdout, "%s\r\nThe command was completed successfully.\r\n", s.env.flavor.OSName)
		return 0
	case "use":
		wprint(stdout, "There are no entries in the list.\r\n")
		return 0
	case "view":
		wprintf(stdout, "Server Name            Remark\r\n"+
			"-------------------------------------------------------------------------------\r\n"+
			"\\\\%-20s %s\r\n"+
			"The command was completed successfully.\r\n",
			strings.ToUpper(s.env.Config.Hostname), s.env.flavor.OSName)
		return 0
	case "user", "localgroup", "share", "accounts":
		wprintf(stderr, "The option %s is unknown.\r\nThe syntax of this command is:\r\n"+
			"NET [ CONFIG | DIAG | INIT | LOGOFF | LOGON | PASSWORD | PRINT | START | STOP | TIME | USE | VER | VIEW ]\r\n",
			strings.ToUpper(args[0]))
		return 1
	default:
		wprint(stdout, "The command was completed successfully.\r\n")
		return 0
	}
}

// toDOS83 formats a filename into uppercase 8.3 columns (base 8 chars, ext 3 chars)
// matching MS-DOS 6.22 DIR output on FAT16 volumes.
func toDOS83(name string) (base, ext string) {
	if name == "." || name == ".." {
		return name, ""
	}
	upper := strings.ToUpper(name)
	rawBase, rawExt := upper, ""
	if dot := strings.LastIndexByte(upper, '.'); dot > 0 {
		rawBase, rawExt = upper[:dot], upper[dot+1:]
	}
	clean := func(s string) string {
		var b strings.Builder
		for i := range len(s) {
			c := s[i]
			if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
				b.WriteByte(c)
			}
		}
		return b.String()
	}
	cb, ce := clean(rawBase), clean(rawExt)
	if len(cb) > 8 {
		cb = cb[:6] + "~1"
	}
	if len(ce) > 3 {
		ce = ce[:3]
	}
	return cb, ce
}
