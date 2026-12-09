package windows11

import (
	"fmt"
	"io/fs"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func (e *Env) applyPersona(nodes map[string]*vfs.Node) {
	now := e.BootTime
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

	for _, d := range []string{
		"/", "/C",
		"/C/Program Files", "/C/Program Files/NVIDIA Corporation", "/C/Program Files/NVIDIA Corporation/NVSMI",
		"/C/Program Files/OpenSSH",
		"/C/Program Files (x86)",
		"/C/ProgramData", "/C/ProgramData/ssh",
		"/C/Temp",
		"/C/Users",
		"/C/Users/Administrator", "/C/Users/Administrator/Desktop", "/C/Users/Administrator/Documents",
		"/C/Users/Administrator/Downloads", "/C/Users/Administrator/.ssh",
		"/C/Users/Administrator/AppData", "/C/Users/Administrator/AppData/Local", "/C/Users/Administrator/AppData/Local/Temp",
		"/C/Users/Administrator/AppData/Roaming",
		"/C/Users/ops", "/C/Users/ops/Desktop", "/C/Users/ops/Documents", "/C/Users/ops/Downloads", "/C/Users/ops/.ssh",
		"/C/Users/ops/AppData", "/C/Users/ops/AppData/Local", "/C/Users/ops/AppData/Local/Temp",
		"/C/Users/ops/AppData/Roaming",
		"/C/Users/mreed", "/C/Users/mreed/Desktop", "/C/Users/mreed/Documents", "/C/Users/mreed/Downloads",
		"/C/Users/admin", "/C/Users/admin/Desktop", "/C/Users/admin/Documents", "/C/Users/admin/Downloads",
		"/C/Users/user", "/C/Users/user/Desktop", "/C/Users/user/Documents", "/C/Users/user/Downloads",
		"/C/Users/Public", "/C/Users/Public/Desktop", "/C/Users/Public/Documents", "/C/Users/Public/Downloads",
		"/C/Windows", "/C/Windows/System32", "/C/Windows/System32/OpenSSH",
		"/C/Windows/System32/Wbem",
		"/C/Windows/System32/WindowsPowerShell", "/C/Windows/System32/WindowsPowerShell/v1.0",
		"/C/Windows/System32/drivers", "/C/Windows/System32/drivers/etc",
		"/C/Windows/Temp",
	} {
		putDir(d)
	}

	// Alias /tmp to /C/Temp so SFTP/SCP uploads targeting /tmp work seamlessly.
	nodes["/tmp"] = &vfs.Node{
		Mode: fs.ModeSymlink | fs.ModePerm, Owner: "Administrator", Group: "Administrators",
		MTime: now, Target: "/C/Temp", Size: 7,
	}

	putFile("/C/Windows/System32/drivers/etc/hosts", fmt.Sprintf(
		"# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n"+
			"127.0.0.1       localhost\r\n"+
			"::1             localhost\r\n"+
			"%s      %s\r\n",
		e.Config.IPv4, e.Config.Hostname))

	putFile("/C/ProgramData/ssh/sshd_config",
		"Port 22\r\n"+
			"PubkeyAuthentication yes\r\n"+
			"PasswordAuthentication yes\r\n"+
			"Subsystem\tsftp\tsftp-server.exe\r\n"+
			"Match Group administrators\r\n"+
			"       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\r\n")
	putFile("/C/ProgramData/ssh/administrators_authorized_keys", "")
	putFile("/C/Users/Administrator/Documents/notes.txt",
		"Workstation setup checklist:\r\n- NVIDIA Studio Driver 552.22 installed\r\n- OpenSSH Server enabled (Automatic)\r\n")
	putFile("/C/Users/ops/Documents/render-queue.txt",
		"Blender 4.2 nightly batch jobs queued on RTX 4090.\r\n")

	for _, exe := range []string{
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
		"/C/Windows/System32/vaultcmd.exe",
		"/C/Windows/System32/certutil.exe",
		"/C/Windows/System32/curl.exe",
		"/C/Windows/System32/bitsadmin.exe",
		"/C/Windows/System32/findstr.exe",
		"/C/Windows/System32/ping.exe",
		"/C/Windows/System32/fsutil.exe",
		"/C/Windows/System32/diskpart.exe",
		"/C/Windows/System32/mountvol.exe",
		"/C/Windows/System32/Wbem/WMIC.exe",
		"/C/Windows/System32/OpenSSH/sshd.exe",
		"/C/Windows/System32/OpenSSH/ssh.exe",
		"/C/Windows/System32/OpenSSH/scp.exe",
		"/C/Windows/System32/OpenSSH/sftp.exe",
		"/C/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
		"/C/Program Files/NVIDIA Corporation/NVSMI/nvidia-smi.exe",
	} {
		putPE(exe)
	}
}
