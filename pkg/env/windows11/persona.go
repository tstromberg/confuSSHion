package windows11

import (
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
	"github.com/tstromberg/confuSSHion/pkg/webapp"
)

func seedUserHomeDirs(fl *Flavor, u env.User, putUserDir func(p, owner, group string)) {
	if u.Home == "" || strings.HasSuffix(u.Home, "/"+fl.PublicDirName) {
		return
	}
	uDirs := []string{
		u.Home,
		u.Home + "/Desktop",
		u.Home + "/" + fl.DocsDirName,
		u.Home + "/.ssh",
	}
	if fl.UseXPApache {
		uDirs = append(uDirs,
			u.Home+"/Application Data",
			u.Home+"/Local Settings",
			u.Home+"/Local Settings/Application Data",
			u.Home+"/Local Settings/Temp",
			u.Home+"/Start Menu",
			u.Home+"/Start Menu/Programs",
			u.Home+"/Start Menu/Programs/Startup",
		)
	} else {
		uDirs = append(uDirs,
			u.Home+"/Downloads",
			u.Home+"/AppData",
			u.Home+"/AppData/Local",
			u.Home+"/AppData/Local/Temp",
			u.Home+"/AppData/Roaming",
			u.Home+"/AppData/Roaming/Microsoft",
			u.Home+"/AppData/Roaming/Microsoft/Windows",
			u.Home+"/AppData/Roaming/Microsoft/Windows/Start Menu",
			u.Home+"/AppData/Roaming/Microsoft/Windows/Start Menu/Programs",
			u.Home+"/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
		)
		if fl.HasPowerShell {
			uDirs = append(uDirs, u.Home+"/"+fl.DocsDirName+"/WindowsPowerShell")
		}
	}
	for _, d := range uDirs {
		putUserDir(d, u.Name, u.Group)
	}
}

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	if e.flavor.FSKind != "" {
		e.applyVintagePersona(nodes)
		return
	}
	now := e.BootTime
	fl := e.flavor
	osTime := fl.osFileTime(now)
	putDir := func(p string) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "Administrator", Group: "Administrators", MTime: osTime, Size: 0}
		}
	}
	putUserDir := func(p, owner, group string) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | 0o775, Owner: owner, Group: group, MTime: osTime, Size: 0}
		}
	}
	putFile := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o644, Owner: "Administrator", Group: "Administrators", MTime: osTime, Data: data, Size: int64(len(data))}
	}
	putNote := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o644, Owner: "Administrator", Group: "Administrators", MTime: now, Data: data, Size: int64(len(data))}
	}
	putPE := func(p string) { nodes[p] = nativePE(p, "Administrator", "Administrators", osTime) }

	dirs := []string{
		"/", "/C",
		"/C/Program Files",
		"/C/Temp",
		fl.UsersRoot,
		fl.UsersRoot + "/" + fl.PublicDirName,
		fl.UsersRoot + "/" + fl.PublicDirName + "/Desktop",
		fl.UsersRoot + "/" + fl.PublicDirName + "/" + fl.DocsDirName,
		"/C/Windows", "/C/Windows/System32",
		"/C/Windows/System32/Wbem",
		"/C/Windows/System32/drivers", "/C/Windows/System32/drivers/etc",
		"/C/Windows/Temp",
	}
	if fl.HasProgramX86 {
		dirs = append(dirs, "/C/Program Files (x86)")
	}
	if fl.GPU != nil {
		dirs = append(dirs, "/C/Program Files/NVIDIA Corporation", "/C/Program Files/NVIDIA Corporation/NVSMI")
	}
	if fl.HasPowerShell {
		dirs = append(dirs, "/C/Windows/System32/WindowsPowerShell", "/C/Windows/System32/WindowsPowerShell/v1.0")
	}
	if fl.UseXPApache {
		dirs = append(dirs,
			"/C/cygwin", "/C/cygwin/bin", "/C/cygwin/etc",
			"/C/PHP",
			fl.UsersRoot+"/"+fl.PublicDirName+"/Start Menu",
			fl.UsersRoot+"/"+fl.PublicDirName+"/Start Menu/Programs",
			fl.UsersRoot+"/"+fl.PublicDirName+"/Start Menu/Programs/Startup",
		)
	} else {
		dirs = append(dirs,
			"/C/Program Files/OpenSSH",
			"/C/ProgramData", "/C/ProgramData/ssh",
			"/C/ProgramData/Microsoft",
			"/C/ProgramData/Microsoft/Windows",
			"/C/ProgramData/Microsoft/Windows/Start Menu",
			"/C/ProgramData/Microsoft/Windows/Start Menu/Programs",
			"/C/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp",
			"/C/Windows/System32/OpenSSH",
			fl.UsersRoot+"/"+fl.PublicDirName+"/Downloads",
		)
	}
	for _, d := range dirs {
		putDir(d)
	}
	for _, adminWritable := range []string{
		"/C/ProgramData/ssh",
		"/C/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp",
		fl.UsersRoot + "/" + fl.PublicDirName + "/Start Menu/Programs/Startup",
	} {
		if n, ok := nodes[adminWritable]; ok {
			n.Mode = fs.ModeDir | 0o775
		}
	}
	// Any logon, services included, may create files in the Public profile,
	// which is why intruders stage payloads there.
	for _, sub := range []string{"", "/Desktop", "/" + fl.DocsDirName, "/Downloads"} {
		if n, ok := nodes[fl.UsersRoot+"/"+fl.PublicDirName+sub]; ok {
			n.Mode = fs.ModeDir | 0o777
		}
	}
	// Users may create files and folders in C:\Windows\Temp, and own what
	// they create, but may not list it: an application pool's %TEMP%.
	nodes["/C/Windows/Temp"].Mode = fs.ModeDir | fs.ModeSticky | 0o733
	// LocalSystem's profile, an application pool's %USERPROFILE%, is closed
	// to all but SYSTEM and Administrators.
	for _, d := range []string{"/C/Windows/System32/config", "/C/Windows/System32/config/systemprofile"} {
		nodes[d] = &vfs.Node{Mode: fs.ModeDir | 0o770, Owner: systemUser.Name, Group: "Administrators", MTime: osTime}
	}
	for _, u := range e.Users {
		seedUserHomeDirs(fl, u, putUserDir)
	}

	// Alias /tmp to /C/Temp so SFTP/SCP uploads targeting /tmp work seamlessly.
	nodes["/tmp"] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "Administrator", Group: "Administrators",
		MTime: now, Target: "/C/Temp", Size: 7,
	}

	hostsBody := fmt.Sprintf(
		"# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n"+
			"127.0.0.1       localhost\r\n"+
			"::1             localhost\r\n"+
			"%s      %s\r\n",
		e.Config.IPv4, e.Config.Hostname)
	if !fl.HasIPv6 {
		hostsBody = fmt.Sprintf(
			"# Copyright (c) 1993-1999 Microsoft Corp.\r\n#\r\n"+
				"127.0.0.1       localhost\r\n"+
				"%s      %s\r\n",
			e.Config.IPv4, e.Config.Hostname)
	}
	putFile("/C/Windows/System32/drivers/etc/hosts", hostsBody)

	if fl.UseXPApache {
		putFile("/C/cygwin/etc/sshd_config",
			"Port 22\r\n"+
				"Protocol 2\r\n"+
				"PubkeyAuthentication yes\r\n"+
				"PasswordAuthentication yes\r\n"+
				"Subsystem\tsftp\t/usr/sbin/sftp-server\r\n")
	} else {
		putFile("/C/ProgramData/ssh/sshd_config",
			"Port 22\r\n"+
				"PubkeyAuthentication yes\r\n"+
				"PasswordAuthentication yes\r\n"+
				"Subsystem\tsftp\tsftp-server.exe\r\n"+
				"Match Group administrators\r\n"+
				"       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\r\n")
		putFile("/C/ProgramData/ssh/administrators_authorized_keys", "")
		nodes["/C/ProgramData/ssh/administrators_authorized_keys"].Mode = 0o664
	}

	putNote(fl.userHome("Administrator")+"/"+fl.DocsDirName+"/notes.txt", fl.AdminNotes)
	if fl.OpsNotesPath != "" && fl.OpsNotes != "" {
		putNote(fl.OpsNotesPath, fl.OpsNotes)
	}

	exes := []string{
		"/C/Windows/System32/cmd.exe",
		"/C/Windows/System32/whoami.exe",
		"/C/Windows/System32/quser.exe",
		"/C/Windows/System32/query.exe",
		"/C/Windows/System32/hostname.exe",
		"/C/Windows/System32/systeminfo.exe",
		"/C/Windows/System32/ipconfig.exe",
		"/C/Windows/System32/netstat.exe",
		"/C/Windows/System32/ROUTE.EXE",
		"/C/Windows/System32/tasklist.exe",
		"/C/Windows/System32/taskkill.exe",
		"/C/Windows/System32/net.exe",
		"/C/Windows/System32/netsh.exe",
		"/C/Windows/System32/sc.exe",
		"/C/Windows/System32/schtasks.exe",
		"/C/Windows/System32/reg.exe",
		"/C/Windows/System32/cmdkey.exe",
		"/C/Windows/System32/certutil.exe",
		"/C/Windows/System32/bitsadmin.exe",
		"/C/Windows/System32/findstr.exe",
		"/C/Windows/System32/ping.exe",
		"/C/Windows/System32/fsutil.exe",
		"/C/Windows/System32/diskpart.exe",
		"/C/Windows/System32/mountvol.exe",
		"/C/Windows/System32/dxdiag.exe",
		"/C/Windows/System32/msinfo32.exe",
		"/C/Windows/System32/Wbem/WMIC.exe",
	}
	if !fl.UseXPApache {
		exes = append(exes,
			"/C/Windows/System32/vaultcmd.exe",
			"/C/Windows/System32/choice.exe",
			"/C/Windows/System32/timeout.exe",
			"/C/Windows/System32/OpenSSH/sshd.exe",
			"/C/Windows/System32/OpenSSH/ssh.exe",
			"/C/Windows/System32/OpenSSH/scp.exe",
			"/C/Windows/System32/OpenSSH/sftp.exe",
		)
	} else {
		exes = append(exes,
			"/C/cygwin/bin/sshd.exe",
			"/C/cygwin/bin/ssh.exe",
			"/C/cygwin/bin/scp.exe",
		)
	}
	if fl.HasCurl {
		exes = append(exes, "/C/Windows/System32/curl.exe")
	}
	if fl.HasPowerShell {
		exes = append(exes, "/C/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
	}
	if fl.GPU != nil {
		exes = append(exes, "/C/Program Files/NVIDIA Corporation/NVSMI/nvidia-smi.exe")
	}
	for _, exe := range exes {
		putPE(exe)
	}
}

func (e *Env) applyVintagePersona(nodes map[string]*vfs.Node) {
	now := e.BootTime
	fl := e.flavor
	osTime := fl.osFileTime(now)
	owner, group := "Administrator", "Administrators"
	if fl.isDOS() {
		owner, group = "user", "WORKGROUP"
	}
	putDir := func(p string) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: owner, Group: group, MTime: osTime, Size: 0}
		}
	}
	putFile := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o644, Owner: owner, Group: group, MTime: osTime, Data: data, Size: int64(len(data))}
	}
	putNote := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o644, Owner: owner, Group: group, MTime: now, Data: data, Size: int64(len(data))}
	}
	putPE := func(p string) { nodes[p] = nativePE(p, owner, group, osTime) }

	putDir("/")
	putDir("/C")
	putDir("/C/TEMP")
	nodes["/tmp"] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: owner, Group: group,
		MTime: now, Target: "/C/TEMP", Size: 7,
	}

	hostsBody := fmt.Sprintf("# Copyright (c) 1993-1995 Microsoft Corp.\r\n127.0.0.1       localhost\r\n%s      %s\r\n",
		e.Config.IPv4, e.Config.Hostname)

	switch fl.FSKind {
	case "dos311":
		for _, d := range []string{"/C/DOS", "/C/WINDOWS", "/C/WINDOWS/SYSTEM", "/C/TRUMPET", "/C/DOCS"} {
			putDir(d)
		}
		putFile("/C/AUTOEXEC.BAT", "@ECHO OFF\r\nPROMPT $P$G\r\n"+
			"PATH C:\\WINDOWS;C:\\DOS;C:\\TRUMPET;C:\\HTTPD\r\n"+
			"SET TEMP=C:\\TEMP\r\nC:\\DOS\\SMARTDRV.EXE /X\r\nC:\\WINDOWS\\NET START\r\n")
		putFile("/C/CONFIG.SYS", "DEVICE=C:\\DOS\\HIMEM.SYS\r\n"+
			"DEVICE=C:\\DOS\\EMM386.EXE NOEMS\r\nDOS=HIGH,UMB\r\n"+
			"FILES=60\r\nBUFFERS=20\r\nDEVICEHIGH=C:\\WINDOWS\\IFSHLP.SYS\r\n")
		putFile("/C/WINDOWS/WIN.INI", "[windows]\r\nload=C:\\HTTPD\\HTTPD.EXE\r\nrun=\r\nNullPort=None\r\n[Desktop]\r\nWallpaper=(None)\r\n")
		putFile("/C/WINDOWS/SYSTEM.INI", "[boot]\r\nshell=progman.exe\r\nnetwork.drv=wfwnet.drv\r\n"+
			"[network]\r\nwinnet=wfwnet/00025100\r\nWorkgroup=WORKGROUP\r\nComputerName="+e.Config.Hostname+"\r\n")
		putFile("/C/WINDOWS/PROTOCOL.INI", "[network.setup]\r\nversion=0x3110\r\ntransport=tcpip,MSTCP\r\n"+
			"[TCPIP]\r\nIPAddress0="+e.Config.IPv4+"\r\nDefaultGateway0="+e.Config.Gateway+"\r\n")
		putFile("/C/TRUMPET/TRUMPWSK.INI", "[Trumpet Winsock]\r\nip="+e.Config.IPv4+"\r\nnetmask=255.255.255.0\r\ngateway="+e.Config.Gateway+"\r\n")
		putFile("/C/WINDOWS/HOSTS", hostsBody)
		putNote("/C/DOCS/NOTES.TXT", fl.AdminNotes)
		for _, exe := range []string{
			"/C/DOS/COMMAND.COM", "/C/DOS/CHOICE.COM", "/C/DOS/MEM.EXE", "/C/DOS/MSD.EXE", "/C/DOS/EDIT.COM", "/C/DOS/SMARTDRV.EXE",
			"/C/WINDOWS/WIN.COM", "/C/WINDOWS/IPCONFIG.EXE", "/C/WINDOWS/NETSTAT.EXE",
			"/C/WINDOWS/PING.EXE", "/C/WINDOWS/ROUTE.EXE", "/C/WINDOWS/TELNETD.EXE",
			"/C/WINDOWS/SSHD.EXE", "/C/WINDOWS/SYSTEM/WINSOCK.DLL", "/C/TRUMPET/TCPMAN.EXE",
		} {
			putPE(exe)
		}
	case "win95":
		for _, d := range []string{
			"/C/WINDOWS", "/C/WINDOWS/COMMAND", "/C/WINDOWS/SYSTEM", "/C/WINDOWS/Desktop",
			"/C/WINDOWS/Start Menu", "/C/WINDOWS/Start Menu/Programs",
			"/C/WINDOWS/Start Menu/Programs/StartUp",
			"/C/Program Files", "/C/My Documents", "/C/cygwin", "/C/cygwin/bin", "/C/cygwin/etc",
		} {
			putDir(d)
		}
		putFile("/C/AUTOEXEC.BAT", "@ECHO OFF\r\nSET PATH=C:\\WINDOWS;C:\\WINDOWS\\COMMAND;C:\\cygwin\\bin\r\nSET TEMP=C:\\TEMP\r\n")
		putFile("/C/CONFIG.SYS", "DEVICE=C:\\WINDOWS\\HIMEM.SYS\r\nDOS=HIGH,UMB\r\nFILES=80\r\n")
		putFile("/C/WINDOWS/WIN.INI", "[windows]\r\nload=\r\nrun=\r\n[Desktop]\r\nWallpaper=Clouds.bmp\r\n")
		putFile("/C/WINDOWS/SYSTEM.INI", "[boot]\r\nshell=Explorer.exe\r\n[vcache]\r\n")
		putFile("/C/WINDOWS/HOSTS", hostsBody)
		putNote("/C/My Documents/notes.txt", fl.AdminNotes)
		putFile("/C/WINDOWS/Desktop/README.TXT", "Windows 95 OSR2 workstation. Do not turn off without Shut Down.\r\n")
		putFile("/C/cygwin/etc/sshd_config", "Port 22\r\nProtocol 2\r\nPasswordAuthentication yes\r\n")
		for _, exe := range []string{
			"/C/WINDOWS/COMMAND.COM", "/C/WINDOWS/COMMAND/COMMAND.COM", "/C/WINDOWS/COMMAND/CHOICE.COM", "/C/WINDOWS/COMMAND/MEM.EXE",
			"/C/WINDOWS/MSD.EXE", "/C/WINDOWS/SYSTEM/DXDIAG.EXE",
			"/C/WINDOWS/IPCONFIG.EXE", "/C/WINDOWS/WINIPCFG.EXE", "/C/WINDOWS/NETSTAT.EXE",
			"/C/WINDOWS/PING.EXE", "/C/WINDOWS/ROUTE.EXE", "/C/cygwin/bin/sshd.exe",
		} {
			putPE(exe)
		}
	case "nt351":
		for _, d := range []string{
			"/C/WINNT35", "/C/WINNT35/system32", "/C/WINNT35/system32/.ssh",
			"/C/WINNT35/system32/drivers",
			"/C/WINNT35/system32/drivers/etc", "/C/users", "/C/users/default",
			"/C/users/default/.ssh", "/C/users/ops", "/C/users/ops/.ssh",
			"/C/users/admin", "/C/users/admin/.ssh", "/C/Program Files",
			"/C/Program Files/F-Secure", "/C/Program Files/F-Secure/SSH",
		} {
			putDir(d)
		}
		for _, d := range []string{"/C/WINNT35/system32/.ssh", "/C/users/ops/.ssh", "/C/users/admin/.ssh"} {
			nodes[d].Mode = fs.ModeDir | 0o775
		}
		putFile("/C/WINNT35/system32/drivers/etc/hosts", hostsBody)
		putNote("/C/users/default/notes.txt", fl.AdminNotes)
		putNote(fl.OpsNotesPath, fl.OpsNotes)
		for _, exe := range []string{
			"/C/WINNT35/system32/cmd.exe", "/C/WINNT35/system32/ipconfig.exe",
			"/C/WINNT35/system32/netstat.exe", "/C/WINNT35/system32/route.exe",
			"/C/WINNT35/system32/ping.exe", "/C/WINNT35/system32/net.exe",
			"/C/WINNT35/system32/hostname.exe", "/C/WINNT35/system32/whoami.exe",
			"/C/WINNT35/system32/tlist.exe", "/C/WINNT35/system32/srvinfo.exe", "/C/WINNT35/system32/winmsd.exe",
			"/C/WINNT35/system32/sc.exe", "/C/WINNT35/system32/reg.exe",
			"/C/WINNT35/system32/at.exe", "/C/WINNT35/system32/findstr.exe",
			"/C/WINNT35/system32/tlntsvr.exe", "/C/Program Files/F-Secure/SSH/sshd2.exe",
		} {
			putPE(exe)
		}
	default: // "nt40"
		for _, d := range []string{
			"/C/WINNT", "/C/WINNT/system32", "/C/WINNT/system32/.ssh",
			"/C/WINNT/system32/drivers",
			"/C/WINNT/system32/drivers/etc", "/C/WINNT/Profiles",
			"/C/WINNT/Profiles/All Users",
			"/C/WINNT/Profiles/All Users/Start Menu",
			"/C/WINNT/Profiles/All Users/Start Menu/Programs",
			"/C/WINNT/Profiles/All Users/Start Menu/Programs/Startup",
			"/C/WINNT/Profiles/Administrator",
			"/C/WINNT/Profiles/Administrator/Personal",
			"/C/WINNT/Profiles/Administrator/.ssh",
			"/C/WINNT/Profiles/Administrator/Start Menu",
			"/C/WINNT/Profiles/Administrator/Start Menu/Programs",
			"/C/WINNT/Profiles/Administrator/Start Menu/Programs/Startup",
			"/C/WINNT/Profiles/ops",
			"/C/WINNT/Profiles/ops/Personal",
			"/C/WINNT/Profiles/ops/.ssh",
			"/C/WINNT/Profiles/ops/Start Menu",
			"/C/WINNT/Profiles/ops/Start Menu/Programs",
			"/C/WINNT/Profiles/ops/Start Menu/Programs/Startup",
			"/C/WINNT/Profiles/admin",
			"/C/WINNT/Profiles/admin/.ssh",
			"/C/Program Files", "/C/cygwin", "/C/cygwin/bin", "/C/cygwin/etc",
		} {
			putDir(d)
		}
		for _, d := range []string{
			"/C/WINNT/system32/.ssh",
			"/C/WINNT/Profiles/All Users/Start Menu/Programs/Startup",
			"/C/WINNT/Profiles/Administrator/.ssh",
			"/C/WINNT/Profiles/Administrator/Start Menu/Programs/Startup",
			"/C/WINNT/Profiles/ops/.ssh",
			"/C/WINNT/Profiles/ops/Start Menu/Programs/Startup",
			"/C/WINNT/Profiles/admin/.ssh",
		} {
			nodes[d].Mode = fs.ModeDir | 0o775
		}
		putFile("/C/WINNT/system32/drivers/etc/hosts", hostsBody)
		putNote("/C/WINNT/Profiles/Administrator/Personal/notes.txt", fl.AdminNotes)
		putNote(fl.OpsNotesPath, fl.OpsNotes)
		putFile("/C/cygwin/etc/sshd_config", "Port 22\r\nProtocol 2\r\nPasswordAuthentication yes\r\n")
		for _, exe := range []string{
			"/C/WINNT/system32/cmd.exe", "/C/WINNT/system32/ipconfig.exe",
			"/C/WINNT/system32/netstat.exe", "/C/WINNT/system32/route.exe",
			"/C/WINNT/system32/ping.exe", "/C/WINNT/system32/net.exe",
			"/C/WINNT/system32/hostname.exe", "/C/WINNT/system32/whoami.exe",
			"/C/WINNT/system32/tlist.exe", "/C/WINNT/system32/srvinfo.exe", "/C/WINNT/system32/winmsd.exe",
			"/C/WINNT/system32/sc.exe", "/C/WINNT/system32/reg.exe",
			"/C/WINNT/system32/at.exe", "/C/WINNT/system32/findstr.exe",
			"/C/WINNT/system32/tlntsvr.exe", "/C/cygwin/bin/sshd.exe",
		} {
			putPE(exe)
		}
	}
}

// peSizes are the sizes in bytes of the stock executables intruders copy or
// measure, as Windows 11 ships them; recalled, not checked against a host.
var peSizes = map[string]int64{
	"cmd.exe":        323_584,
	"powershell.exe": 455_680,
	"curl.exe":       600_064,
	"certutil.exe":   1_578_496,
	"bitsadmin.exe":  199_680,
	"whoami.exe":     74_240,
	"tasklist.exe":   102_400,
	"taskkill.exe":   94_208,
	"sshd.exe":       1_433_600,
	"ssh.exe":        1_224_704,
}

// nativePE is the node of the stock executable at p: a PE header followed by
// zeros, of its size. Data stays nil, which is how the VFS tells a native
// binary from a written file, and what lets a copy or move keep its origin.
func nativePE(p, owner, group string, mtime time.Time) *vfs.Node {
	size, ok := peSizes[strings.ToLower(path.Base(p))]
	if !ok {
		size = 98_304
	}
	return &vfs.Node{Mode: 0o755, Owner: owner, Group: group, MTime: mtime, Source: webapp.Padded(webapp.MagicPE), Size: size}
}
