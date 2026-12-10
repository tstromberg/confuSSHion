package windows11

import (
	"fmt"
	"io/fs"
	"strings"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime
	fl := e.flavor
	putDir := func(p string) {
		if _, ok := nodes[p]; !ok {
			nodes[p] = &vfs.Node{Mode: fs.ModeDir | 0o755, Owner: "Administrator", Group: "Administrators", MTime: now, Size: 0}
		}
	}
	putFile := func(p, body string) {
		data := []byte(body)
		nodes[p] = &vfs.Node{Mode: 0o644, Owner: "Administrator", Group: "Administrators", MTime: now, Data: data, Size: int64(len(data))}
	}
	putPE := func(p string) {
		data := []byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00")
		nodes[p] = &vfs.Node{Mode: 0o755, Owner: "Administrator", Group: "Administrators", MTime: now, Data: data, Size: int64(len(data))}
	}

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
		)
	} else {
		dirs = append(dirs,
			"/C/Program Files/OpenSSH",
			"/C/ProgramData", "/C/ProgramData/ssh",
			"/C/Windows/System32/OpenSSH",
			fl.UsersRoot+"/"+fl.PublicDirName+"/Downloads",
		)
	}
	for _, u := range e.Users {
		if u.Home == "" || strings.HasSuffix(u.Home, "/"+fl.PublicDirName) {
			continue
		}
		dirs = append(dirs,
			u.Home,
			u.Home+"/Desktop",
			u.Home+"/"+fl.DocsDirName,
			u.Home+"/.ssh",
		)
		if fl.UseXPApache {
			dirs = append(dirs,
				u.Home+"/Application Data",
				u.Home+"/Local Settings",
				u.Home+"/Local Settings/Application Data",
				u.Home+"/Local Settings/Temp",
			)
		} else {
			dirs = append(dirs,
				u.Home+"/Downloads",
				u.Home+"/AppData",
				u.Home+"/AppData/Local",
				u.Home+"/AppData/Local/Temp",
				u.Home+"/AppData/Roaming",
			)
		}
	}
	for _, d := range dirs {
		putDir(d)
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
	}

	putFile(fl.userHome("Administrator")+"/"+fl.DocsDirName+"/notes.txt", fl.AdminNotes)
	if fl.OpsNotesPath != "" && fl.OpsNotes != "" {
		putFile(fl.OpsNotesPath, fl.OpsNotes)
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
		"/C/Windows/System32/Wbem/WMIC.exe",
	}
	if !fl.UseXPApache {
		exes = append(exes,
			"/C/Windows/System32/vaultcmd.exe",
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
