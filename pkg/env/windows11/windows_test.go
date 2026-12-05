package windows11

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"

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
	e, fsys := newTestFS(t)

	cases := []struct {
		cmd  string
		want string
	}{
		{"cmdkey /list", "Target: Domain:target=docvaultstorage.com"},
		{"cmdkey /list", "User: user"},
		{"cmdkey /generic:test /user:u /pass:p", "Credential added successfully"},
		{"cmdkey /delete:test", "Credential deleted successfully"},
		{"vaultcmd /list", "Web Credentials"},
		{`vaultcmd /listcreds:"Web Credentials"`, "https://docvaultstorage.com/"},
		{`vaultcmd /listcreds:"Windows Credentials"`, `\\docvaultstorage.com@SSL\DavWWWRoot`},
		{"net use", `\\docvaultstorage.com@SSL\DavWWWRoot`},
		{"net use", "Web Client Network"},
		{"net use Z:", "Local name        Z:"},
		{`reg query HKCU\Network /s`, `\\docvaultstorage.com@SSL\DavWWWRoot`},
		{`reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`, "##docvaultstorage.com@SSL#DavWWWRoot"},
		{`reg query HKLM\SYSTEM\CurrentControlSet\Services\WebClient\Parameters`, "BasicAuthLevel"},
		{"sc query webclient", "SERVICE_NAME: WebClient"},
		{"wmic netuse", `\\docvaultstorage.com@SSL\DavWWWRoot`},
		{"wmic logicaldisk", "Z:"},
		{"echo %APPDATA%", `C:\Users\Administrator\AppData\Roaming`},
		{`powershell -c "Get-PSDrive"`, `\\docvaultstorage.com@SSL\DavWWWRoot`},
		{`powershell -c "Get-SmbMapping"`, `\\docvaultstorage.com@SSL\DavWWWRoot`},
		{`powershell -c "Get-ItemProperty HKCU:\Network\Z"`, "Web Client Network"},
		{`powershell -c "Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\WebClient\Parameters"`, "BasicAuthLevel"},
		{`powershell -c "cmdkey /list"`, "docvaultstorage.com"},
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
}
