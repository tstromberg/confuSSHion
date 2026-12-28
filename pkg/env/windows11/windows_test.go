package windows11

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/tstromberg/confuSSHion/pkg/canary"
	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func encodeUTF16LEBase64(s string) string {
	u16 := utf16.Encode([]rune(s))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(raw[2*i:2*i+2], v)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func newTestFS(t *testing.T) (*Env, *vfs.FS) {
	t.Helper()
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys := &vfs.FS{
		Base:  e.Base,
		Over:  vfs.NewOverlay(nil),
		User:  "Administrator",
		Group: "Administrators",
	}
	return e, fsys
}

func runWin(e *Env, fsys *vfs.FS, cmd string, onStart func(string)) (code int, stdout, stderr string) {
	var outBuf, errBuf bytes.Buffer
	code = e.RunExec(context.Background(), env.ExecRequest{
		FS:      fsys,
		Home:    "/C/Users/Administrator",
		Cmd:     cmd,
		Stdin:   strings.NewReader(""),
		Stdout:  &outBuf,
		Stderr:  &errBuf,
		OnStart: onStart,
	})
	return code, outBuf.String(), errBuf.String()
}

func TestWindows11CmdAndPowerShell(t *testing.T) {
	e, fsys := newTestFS(t)
	if got := e.Info().SSHBanner; got != DefaultSSHBanner {
		t.Fatalf("SSHBanner = %q, want %q", got, DefaultSSHBanner)
	}

	cases := []struct {
		cmd  string
		want string
	}{
		{"ver", "Microsoft Windows [Version 10.0.26300.9974]"},
		{"whoami", `workstation-01\administrator`},
		{"whoami /priv", "SeDebugPrivilege"},
		{"hostname", "WORKSTATION-01"},
		{`systeminfo | findstr /i /c:"OS Name"`, "Microsoft Windows 11 Pro"},
		{`dir C:\Users`, "Directory of C:\\Users"},
		{`dir /b c:\users`, "Administrator"},
		{"ipconfig", "10.9.8.12"},
		{"ipconfig /all", "Realtek PCIe 2.5GbE"},
		{"netstat -ano", "0.0.0.0:22"},
		{"tasklist", "sshd.exe"},
		{"net user", "Administrator"},
		{"wmic path win32_videocontroller get name", "NVIDIA GeForce RTX 4090"},
		{"nvidia-smi", "NVIDIA GeForce RTX 4090"},
		{"nvidia-smi --query-gpu=name --format=csv,noheader", "NVIDIA GeForce RTX 4090\n"},
		{`echo hello-win > C:\Temp\hello.txt && type C:\Temp\hello.txt`, "hello-win"},
		{`powershell -NoP -Command "$PSVersionTable"`, "5.1.26300.9974"},
		{`powershell -c "Get-CimInstance Win32_OperatingSystem"`, "Microsoft Windows 11 Pro"},
	}
	for _, tc := range cases {
		code, stdout, stderr := runWin(e, fsys, tc.cmd, nil)
		if code != 0 {
			t.Errorf("%q exit=%d stderr=%q stdout=%q", tc.cmd, code, stderr, stdout)
		}
		if !strings.Contains(stdout, tc.want) {
			t.Errorf("%q stdout = %q, want substring %q", tc.cmd, stdout, tc.want)
		}
	}

	// Unknown Linux bot command returns authentic Windows cmd.exe error.
	code, _, stderr := runWin(e, fsys, "uname -a", nil)
	if code != 1 || !strings.Contains(stderr, "'uname' is not recognized as an internal or external command") {
		t.Errorf("uname -a: exit=%d stderr=%q", code, stderr)
	}

	// PowerShell -EncodedCommand decoding & logging via onStart.
	var started []string
	enc := encodeUTF16LEBase64("Write-Output 'decoded-ok'; whoami")
	code, stdout, stderr := runWin(e, fsys, "powershell.exe -NoP -NonI -W Hidden -enc "+enc, func(c string) {
		started = append(started, c)
	})
	if code != 0 {
		t.Fatalf("powershell -enc exit=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "decoded-ok") || !strings.Contains(stdout, `workstation-01\administrator`) {
		t.Errorf("powershell -enc stdout=%q", stdout)
	}
	decodedLogged := false
	for _, s := range started {
		if strings.Contains(s, "Write-Output 'decoded-ok'") {
			decodedLogged = true
		}
	}
	if !decodedLogged {
		t.Errorf("expected decoded PowerShell command to be passed to onStart, got %v", started)
	}

	// Virtual process lifecycle: start -> tasklist -> taskkill -> gone.
	if code, _, _ = runWin(e, fsys, `start C:\Temp\xmrig.exe`, nil); code != 0 {
		t.Fatalf("start xmrig.exe failed: exit=%d", code)
	}
	_, stdout, _ = runWin(e, fsys, "tasklist", nil)
	if !strings.Contains(stdout, "xmrig.exe") {
		t.Fatalf("tasklist missing started xmrig.exe:\n%s", stdout)
	}
	if code, stdout, stderr = runWin(e, fsys, "taskkill /f /im xmrig.exe", nil); code != 0 {
		t.Fatalf("taskkill failed: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	_, stdout, _ = runWin(e, fsys, "tasklist", nil)
	if strings.Contains(stdout, "xmrig.exe") {
		t.Errorf("tasklist still shows killed xmrig.exe:\n%s", stdout)
	}
}

func TestWindowsCheckELF(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if msg := e.CheckELF([]byte("MZ\x90\x00"), "miner.exe"); msg != "" {
		t.Errorf("PE binary rejected: %q", msg)
	}
	if msg := e.CheckELF([]byte("\x7fELF\x02\x01"), "miner"); !strings.Contains(msg, "not compatible with the version of Windows") {
		t.Errorf("ELF binary error = %q", msg)
	}
}

func TestWindows11WebDAVStoredCredentialsAndDrives(t *testing.T) {
	dir := t.TempDir()
	const testHost = "webdav.example.invalid"
	if err := os.WriteFile(filepath.Join(dir, "webdav.url"), []byte("https://testuser:testtoken@"+testHost+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	canary.SetAssetDir(dir)
	t.Cleanup(func() { canary.SetAssetDir("") })

	e, fsys := newTestFS(t)

	cases := []struct {
		cmd  string
		want string
	}{
		{"cmdkey /list", "Target: Domain:target=" + testHost},
		{"cmdkey /list", "User: testuser"},
		{"cmdkey /generic:test /user:u /pass:p", "Credential added successfully"},
		{"cmdkey /delete:test", "Credential deleted successfully"},
		{"vaultcmd /list", "Web Credentials"},
		{`vaultcmd /listcreds:"Web Credentials"`, "https://" + testHost + "/"},
		{`vaultcmd /listcreds:"Windows Credentials"`, `\\` + testHost + `@SSL\DavWWWRoot`},
		{"net use", `\\` + testHost + `@SSL\DavWWWRoot`},
		{"net use", "Web Client Network"},
		{"net use Z:", "Local name        Z:"},
		{`reg query HKCU\Network /s`, `\\` + testHost + `@SSL\DavWWWRoot`},
		{`reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`, "##" + testHost + "@SSL#DavWWWRoot"},
		{`reg query HKLM\SYSTEM\CurrentControlSet\Services\WebClient\Parameters`, "BasicAuthLevel"},
		{"sc query webclient", "SERVICE_NAME: WebClient"},
		{"wmic netuse", `\\` + testHost + `@SSL\DavWWWRoot`},
		{"wmic logicaldisk", "Z:"},
		{"echo %APPDATA%", `C:\Users\Administrator\AppData\Roaming`},
		{`powershell -c "Get-PSDrive"`, `\\` + testHost + `@SSL\DavWWWRoot`},
		{`powershell -c "Get-SmbMapping"`, `\\` + testHost + `@SSL\DavWWWRoot`},
		{`powershell -c "Get-ItemProperty HKCU:\Network\Z"`, "Web Client Network"},
		{`powershell -c "Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\WebClient\Parameters"`, "BasicAuthLevel"},
		{`powershell -c "cmdkey /list"`, testHost},
	}
	for _, tc := range cases {
		code, stdout, stderr := runWin(e, fsys, tc.cmd, nil)
		if code != 0 {
			t.Errorf("%q exit=%d stderr=%q stdout=%q", tc.cmd, code, stderr, stdout)
		}
		if !strings.Contains(stdout, tc.want) {
			t.Errorf("%q stdout = %q, want substring %q", tc.cmd, stdout, tc.want)
		}
	}

	// Without webdav.url configured, commands omit the mapped drive/credentials cleanly.
	canary.SetAssetDir(t.TempDir())
	code, stdout, _ := runWin(e, fsys, "net use", nil)
	if code != 0 || !strings.Contains(stdout, "There are no entries in the list.") {
		t.Errorf("net use without webdav.url: code=%d stdout=%q", code, stdout)
	}
	code, stdout, _ = runWin(e, fsys, "cmdkey /list", nil)
	if code != 0 || !strings.Contains(stdout, "* NONE *") {
		t.Errorf("cmdkey /list without webdav.url: code=%d stdout=%q", code, stdout)
	}
}

func TestWindows11DiskAndStorageConsistency(t *testing.T) {
	canary.SetAssetDir(t.TempDir())
	t.Cleanup(func() { canary.SetAssetDir("") })

	e, fsys := newTestFS(t)

	// Verify seeded storage PE stubs exist in VFS.
	for _, stub := range []string{
		"/C/Windows/System32/Wbem/WMIC.exe",
		"/C/Windows/System32/fsutil.exe",
		"/C/Windows/System32/diskpart.exe",
		"/C/Windows/System32/mountvol.exe",
	} {
		if _, err := fsys.Stat(stub); err != nil {
			t.Errorf("missing expected stub %s: %v", stub, err)
		}
	}

	cases := []struct {
		cmd   string
		wants []string
	}{
		{"dir C:\\", []string{"799,207,464,960 bytes free", volSerial}},
		{"vol", []string{"Volume in drive C has no label.", volSerial}},
		{"fsutil fsinfo drives", []string{"Drives: C:\\"}},
		{"fsutil fsinfo drivetype C:", []string{"C: - Fixed Drive"}},
		{"fsutil fsinfo volumeinfo C:", []string{"0x46780133", "File System Name : NTFS"}},
		{"fsutil volume diskfree C:", []string{"799,207,464,960", "999,371,177,984", "744.3 GB", "930.7 GB"}},
		{"mountvol", []string{cVolumeGUID, `C:\`, efiVolumeGUID, recVolumeGUID}},
		{"diskpart", []string{"Microsoft DiskPart", "WORKSTATION-01", "DISKPART>"}},
		{"wmic diskdrive", []string{diskModel, `\\.\PHYSICALDRIVE0`, "1000204886016", "SCSI"}},
		{"wmic diskdrive get model,size", []string{"model", "size", diskModel, "1000204886016"}},
		{"wmic partition", []string{"Disk #0, Partition #0", "104857600", "Disk #0, Partition #1", "999371177984", "Disk #0, Partition #2", "728760320"}},
		{"wmic volume", []string{"C:", "NTFS", "999371177984", "799207464960", "FAT32", "Recovery"}},
		{"wmic logicaldisk", []string{"C:", "NTFS", "799207464960", "999371177984"}},
		{"wmic logicaldisk get deviceid,freespace,size", []string{"deviceid", "freespace", "size", "799207464960", "999371177984"}},
		{`powershell -c "Get-Disk"`, []string{diskModel, diskSerial, "931.51 GB", "GPT"}},
		{`powershell -c "Get-PhysicalDisk"`, []string{diskModel, diskSerial, "SSD", "931.51 GB"}},
		{`powershell -c "Get-Partition"`, []string{"100 MB", "System", "930.74 GB", "Basic", "695 MB", "Recovery"}},
		{`powershell -c "Get-Volume"`, []string{"NTFS", "744.32 GB", "930.74 GB", "FAT32", "Recovery"}},
		{`powershell -c "Get-PSDrive"`, []string{"186.42", "744.32", `Users\Administrator`, "HKLM", "HKCU", "Env", "Alias"}},
		{`powershell -c "Get-PSDrive -PSProvider FileSystem"`, []string{"FileSystem", "186.42", "744.32"}},
		{`powershell -c "Get-PSDrive -Name C"`, []string{"186.42", "744.32"}},
		{`cd C:\Temp && powershell -c "Get-PSDrive -Name C"`, []string{"Temp", "744.32"}},
	}

	for _, tc := range cases {
		code, stdout, stderr := runWin(e, fsys, tc.cmd, nil)
		if code != 0 {
			t.Errorf("%q exit=%d stderr=%q stdout=%q", tc.cmd, code, stderr, stdout)
		}
		for _, want := range tc.wants {
			if !strings.Contains(stdout, want) {
				t.Errorf("%q stdout missing %q:\n%s", tc.cmd, want, stdout)
			}
		}
	}

	// Verify Get-PSDrive -PSProvider FileSystem excludes non-FileSystem drives.
	_, psOut, _ := runWin(e, fsys, `powershell -c "Get-PSDrive -PSProvider FileSystem"`, nil)
	if strings.Contains(psOut, "HKLM") {
		t.Errorf("Get-PSDrive -PSProvider FileSystem unexpectedly included HKLM:\n%s", psOut)
	}

	// Verify diskpart reads multi-command stdin script.
	var dpOut, dpErr bytes.Buffer
	dpCode := e.RunExec(context.Background(), env.ExecRequest{
		FS:     fsys,
		Home:   "/C/Users/Administrator",
		Cmd:    "diskpart",
		Stdin:  strings.NewReader("list disk\nselect disk 0\nlist partition\nlist volume\ndetail disk\nexit\n"),
		Stdout: &dpOut,
		Stderr: &dpErr,
	})
	if dpCode != 0 {
		t.Fatalf("diskpart stdin exit=%d stderr=%q", dpCode, dpErr.String())
	}
	for _, want := range []string{
		"Disk 0    Online          931 GB",
		"Partition 1    System             100 MB",
		"Partition 2    Primary            930 GB",
		"Partition 3    Recovery           695 MB",
		"Volume 0     C                NTFS   Partition    930 GB",
		diskModel,
		"Type   : NVMe",
	} {
		if !strings.Contains(dpOut.String(), want) {
			t.Errorf("diskpart stdin stdout missing %q:\n%s", want, dpOut.String())
		}
	}
}

func TestWindows11UnixProbesDoNotLeakGoErrors(t *testing.T) {
	e, fsys := newTestFS(t)

	// 2>/dev/null must fail with Windows path error, never Go's "file does not exist".
	code, stdout, stderr := runWin(e, fsys, "cat /etc/issue 2>/dev/null", nil)
	if code != 1 {
		t.Errorf("cat 2>/dev/null exit=%d, want 1", code)
	}
	if strings.Contains(stderr, "file does not exist") {
		t.Errorf("cat 2>/dev/null leaked Go error: %q", stderr)
	}
	if !strings.Contains(stderr, "The system cannot find the path specified.") {
		t.Errorf("cat 2>/dev/null stderr = %q, want Windows path error", stderr)
	}
	if stdout != "" {
		t.Errorf("cat 2>/dev/null stdout = %q, want empty", stdout)
	}

	// Linux VM/container probe with parenthesized &&/|| must never execute `echo yes`.
	probe := `for f in /sys/class/dmi/id/sys_vendor; do printf '%s=' "$f"; cat "$f" 2>/dev/null | head -c 64; echo; done; printf 'dockerenv='; ([ -f /.dockerenv ] && echo yes || echo no); echo`
	code, stdout, stderr = runWin(e, fsys, probe, nil)
	if strings.Contains(stdout, "yes") {
		t.Errorf("Linux container probe unexpectedly printed yes on Windows: stdout=%q stderr=%q", stdout, stderr)
	}
	if strings.Contains(stderr, "file does not exist") {
		t.Errorf("Linux container probe leaked Go error: %q", stderr)
	}
	if code != 1 {
		t.Errorf("Linux container probe exit=%d, want 1", code)
	}
}

func TestWindows11DynamicUserIdentity(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if e.Info().MOTD != "" {
		t.Errorf("Info().MOTD = %q, want empty", e.Info().MOTD)
	}

	over := vfs.NewOverlay(nil)
	rootFS := &vfs.FS{Base: e.Base, Over: over, User: "root", Group: "root"}
	fsys := &vfs.FS{
		Base:  e.Base,
		Over:  over,
		User:  "claude",
		Group: "Users",
	}
	usr, _ := e.LookupPersonaUser("claude")
	home := e.ProvisionUser(rootFS, usr)
	if home != "/C/Users/claude" {
		t.Fatalf("ProvisionUser home = %q, want /C/Users/claude", home)
	}

	runAs := func(fs *vfs.FS, h, cmd string) (int, string, string) {
		var outBuf, errBuf bytes.Buffer
		c := e.RunExec(context.Background(), env.ExecRequest{
			FS:     fs,
			Home:   h,
			Cmd:    cmd,
			Stdin:  strings.NewReader(""),
			Stdout: &outBuf,
			Stderr: &errBuf,
		})
		return c, outBuf.String(), errBuf.String()
	}

	// whoami /groups for standard user claude.
	code, out, errOut := runAs(fsys, home, "whoami /groups")
	if code != 0 {
		t.Fatalf("whoami /groups exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{`BUILTIN\Users`, `Medium Mandatory Level`} {
		if !strings.Contains(out, want) {
			t.Errorf("whoami /groups missing %q:\n%s", want, out)
		}
	}
	for _, forbidden := range []string{`BUILTIN\Administrators`, `High Mandatory Level`} {
		if strings.Contains(out, forbidden) {
			t.Errorf("whoami /groups unexpectedly contained %q for standard user:\n%s", forbidden, out)
		}
	}

	// whoami /priv for standard user claude.
	code, out, errOut = runAs(fsys, home, "whoami /priv")
	if code != 0 {
		t.Fatalf("whoami /priv exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{
		"SeShutdownPrivilege",
		"SeChangeNotifyPrivilege",
		"SeUndockPrivilege",
		"SeIncreaseWorkingSetPrivilege",
		"SeTimeZonePrivilege",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("whoami /priv missing %q:\n%s", want, out)
		}
	}
	for _, forbidden := range []string{
		"SeDebugPrivilege",
		"SeBackupPrivilege",
		"SeRestorePrivilege",
		"SeTakeOwnershipPrivilege",
		"SeImpersonatePrivilege",
	} {
		if strings.Contains(out, forbidden) {
			t.Errorf("whoami /priv unexpectedly contained %q for standard user:\n%s", forbidden, out)
		}
	}

	// whoami /all for standard user claude: user + SID (never -500) + groups + privs.
	code, out, errOut = runAs(fsys, home, "whoami /all")
	if code != 0 {
		t.Fatalf("whoami /all exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{
		`workstation-01\claude`,
		"USER INFORMATION",
		"GROUP INFORMATION",
		"PRIVILEGES INFORMATION",
		`BUILTIN\Users`,
		"Medium Mandatory Level",
		"SeChangeNotifyPrivilege",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("whoami /all missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "-500") {
		t.Errorf("whoami /all for claude leaked Administrator RID -500:\n%s", out)
	}
	if strings.Contains(out, `BUILTIN\Administrators`) || strings.Contains(out, "SeDebugPrivilege") {
		t.Errorf("whoami /all for claude leaked admin membership/privs:\n%s", out)
	}

	// whoami /all for Administrator still shows -500 and admin groups/privs.
	adminFS := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
	code, adminOut, _ := runAs(adminFS, "/C/Users/Administrator", "whoami /all")
	if code != 0 {
		t.Fatalf("admin whoami /all exit=%d", code)
	}
	for _, want := range []string{"-500", `BUILTIN\Administrators`, "High Mandatory Level", "SeDebugPrivilege", "SeTakeOwnershipPrivilege"} {
		if !strings.Contains(adminOut, want) {
			t.Errorf("admin whoami /all missing %q:\n%s", want, adminOut)
		}
	}

	// quser and query user show claude as active console session.
	for _, cmd := range []string{"quser", "query user"} {
		code, out, errOut = runAs(fsys, home, cmd)
		if code != 0 {
			t.Fatalf("%q exit=%d stderr=%q", cmd, code, errOut)
		}
		for _, want := range []string{">claude", "console", "Active"} {
			if !strings.Contains(out, want) {
				t.Errorf("%q missing %q:\n%s", cmd, want, out)
			}
		}
	}

	// tasklist /v shows NT AUTHORITY\SYSTEM for services and WORKSTATION-01\claude for user procs.
	if code, _, errOut = runAs(fsys, home, `start C:\Temp\worker.exe`); code != 0 {
		t.Fatalf("start worker.exe exit=%d stderr=%q", code, errOut)
	}
	code, out, errOut = runAs(fsys, home, "tasklist /v")
	if code != 0 {
		t.Fatalf("tasklist /v exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{
		"User Name",
		`NT AUTHORITY\SYSTEM`,
		`WORKSTATION-01\claude`,
		"cmd.exe",
		"tasklist.exe",
		"worker.exe",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("tasklist /v missing %q:\n%s", want, out)
		}
	}
	for line := range strings.Lines(out) {
		if strings.Contains(line, "sshd.exe") && !strings.Contains(line, `NT AUTHORITY\SYSTEM`) {
			t.Errorf("sshd.exe not owned by NT AUTHORITY\\SYSTEM: %q", line)
		}
		if (strings.Contains(line, "cmd.exe") || strings.Contains(line, "tasklist.exe") || strings.Contains(line, "worker.exe")) &&
			!strings.Contains(line, `WORKSTATION-01\claude`) {
			t.Errorf("user proc not owned by WORKSTATION-01\\claude: %q", line)
		}
	}
}

func TestWindows11InteractiveCRSeparatedCommands(t *testing.T) {
	e, fsys := newTestFS(t)
	var outBuf bytes.Buffer
	rw := struct {
		io.Reader
		io.Writer
	}{
		Reader: strings.NewReader("hostname\rver\rexit\r"),
		Writer: &outBuf,
	}
	var cmds []string
	e.RunInteractive(context.Background(), fsys, "/C/Users/Administrator", rw, nil, func(cmd, _ string, _ int) {
		cmds = append(cmds, cmd)
	}, nil)
	if len(cmds) != 3 || cmds[0] != "hostname" || cmds[1] != "ver" || cmds[2] != "exit" {
		t.Errorf("CR-separated interactive commands = %q, want [hostname ver exit]", cmds)
	}
	if !strings.Contains(outBuf.String(), "Microsoft Windows [Version") {
		t.Errorf("interactive CR session missing ver output:\n%s", outBuf.String())
	}
	// Verify VT100 input echo is active (commands echoed back to client) and CRLF isn't doubled.
	if !strings.Contains(outBuf.String(), `C:\Users\Administrator>hostname`) {
		t.Errorf("interactive session missing echoed command prompt:\n%q", outBuf.String())
	}
	if strings.Contains(outBuf.String(), "\r\r\n") {
		t.Errorf("interactive session produced doubled CR (\\r\\r\\n):\n%q", outBuf.String())
	}
}

func TestWindows11InteractiveCRLFEchoAndBackspace(t *testing.T) {
	e, fsys := newTestFS(t)
	var outBuf bytes.Buffer
	rw := struct {
		io.Reader
		io.Writer
	}{
		Reader: strings.NewReader("hostnamx\x7fe\r\nwhoami\nexit\r\n"),
		Writer: &outBuf,
	}
	var cmds []string
	e.RunInteractive(t.Context(), fsys, "/C/Users/Administrator", rw, nil, func(cmd, _ string, _ int) {
		cmds = append(cmds, cmd)
	}, nil)
	if len(cmds) != 3 || cmds[0] != "hostname" || cmds[1] != "whoami" || cmds[2] != "exit" {
		t.Errorf("CRLF+backspace interactive commands = %q, want [hostname whoami exit]", cmds)
	}
	if !strings.Contains(outBuf.String(), "WORKSTATION-01") {
		t.Errorf("missing hostname output in:\n%s", outBuf.String())
	}
}

func TestWindowsResidentWorkloadParentIDs(t *testing.T) {
	e, fsys := newTestFS(t)
	fsys.Over.Workload = env.ResidentWorkload(e.Info().Name, time.Now())
	procs, _, _ := fsys.Workload().Snapshot()
	worker := procs[len(procs)-1]
	code, stdout, stderr := runWin(e, fsys, "wmic process get Name,ProcessId,ParentProcessId", nil)
	want := fmt.Sprintf("%s %d %d", worker.Cmd, worker.PID, worker.PPID)
	if code != 0 || !strings.Contains(strings.Join(strings.Fields(stdout), " "), want) {
		t.Fatalf("WMI did not show %q in the process table: status=%d %q %q", want, code, stdout, stderr)
	}
	code, stdout, stderr = runWin(e, fsys, "wmic cpu get LoadPercentage", nil)
	if code != 0 || !strings.Contains(stdout, "98") {
		t.Fatalf("WMI CPU load: status=%d %q %q", code, stdout, stderr)
	}
}

func TestVintageTlistResidentWorkloadTree(t *testing.T) {
	e, err := NewNT351(nil, Config{})
	if err != nil {
		t.Fatal(err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
	fsys.Over.Workload = env.ResidentWorkload(e.Info().Name, time.Now())
	ps, _, _ := fsys.Workload().Snapshot()
	code, stdout, stderr := runWin(e, fsys, "tlist -t", nil)
	branch := fmt.Sprintf("        CMD.EXE (%d)\r\n          NTBACKUP.EXE (%d)", ps[0].PID, ps[1].PID)
	if code != 0 || !strings.Contains(stdout, "      services.exe (48)\r\n") || !strings.Contains(stdout, branch) {
		t.Fatalf("TList did not show the service, command interpreter, and backup job as a tree: status=%d %q %q", code, stdout, stderr)
	}
}
