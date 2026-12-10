package windows11

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/env"
	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func TestDOSCommandComAuthenticity(t *testing.T) {
	e, err := NewWin311(nil, Config{})
	if err != nil {
		t.Fatalf("NewWin311: %v", err)
	}
	fsys := &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: "user", Group: "WORKGROUP"}
	fsys.SetMeta(env.MetaService, "telnet")
	run := func(cmd string) (int, string, string) {
		var out, errBuf bytes.Buffer
		s := e.newCmdSession(fsys, "/C/WINDOWS", nil)
		code := s.execLine(t.Context(), cmd, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// cmd and hostname did not exist in WfW 3.11 COMMAND.COM.
	for _, bad := range []string{"cmd /c ver", "hostname"} {
		code, _, errOut := run(bad)
		if code == 0 || !strings.Contains(errOut, "Bad command or file name") {
			t.Errorf("%q => code=%d err=%q, want Bad command or file name", bad, code, errOut)
		}
	}

	// command /c works on DOS.
	if code, out, errOut := run("command /c ver"); code != 0 || !strings.Contains(out, "MS-DOS Version 6.22") {
		t.Errorf("command /c ver => code=%d out=%q err=%q", code, out, errOut)
	}

	// COMMAND.COM does not split && into separate commands.
	if code, out, _ := run("echo one && echo two"); code != 0 || !strings.Contains(out, "one && echo two") {
		t.Errorf("COMMAND.COM && handling => code=%d out=%q, want literal 'one && echo two'", code, out)
	}

	// WfW 3.11 NET.EXE supports CONFIG/VER/VIEW, rejects NT SAM USER/LOCALGROUP/SHARE.
	if code, out, _ := run("net config"); code != 0 || !strings.Contains(out, "Workgroup") {
		t.Errorf("net config => code=%d out=%q", code, out)
	}
	for _, ntSub := range []string{"net user", "net localgroup", "net share"} {
		if code, _, errOut := run(ntSub); code == 0 || !strings.Contains(errOut, "is unknown") {
			t.Errorf("%q on Win311 => code=%d err=%q, want unknown option", ntSub, code, errOut)
		}
	}

	// MS-DOS 6.22 8.3 DIR format + "." / ".." in subdirectories.
	if code, out, _ := run(`dir C:\`); code != 0 || !strings.Contains(out, "AUTOEXEC BAT") {
		t.Errorf("DOS dir C:\\ => code=%d out=%q, want 8.3 'AUTOEXEC BAT'", code, out)
	}
	if code, out, _ := run(`dir C:\WINDOWS`); code != 0 || !strings.Contains(out, "..") {
		t.Errorf("DOS dir C:\\WINDOWS => code=%d out=%q, want '..'", code, out)
	}

	// Vintage netstat omits PID column and reflects Telnet port 23.
	if code, out, _ := run("netstat -a"); code != 0 || strings.Contains(out, "PID") || !strings.Contains(out, "192.168.1.31:23") {
		t.Errorf("Win311 netstat over telnet => code=%d out=%q", code, out)
	}

	// Vintage ipconfig /all and route print omit Vista/Win2K+ headers.
	if _, out, _ := run("ipconfig /all"); strings.Contains(out, "Primary Dns Suffix") || !strings.Contains(out, "NetBIOS Scope ID") {
		t.Errorf("Win311 ipconfig /all => %q", out)
	}
	if _, out, _ := run("route print"); strings.Contains(out, "On-link") || strings.Contains(out, "IPv4 Route Table") {
		t.Errorf("Win311 route print leaked Vista+ formatting: %q", out)
	}
}

func TestVintageNTAndXPCommandAuthenticity(t *testing.T) {
	nt4, err := NewNT40(nil, Config{})
	if err != nil {
		t.Fatalf("NewNT40: %v", err)
	}
	ntFS := &vfs.FS{Base: nt4.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
	runNT := func(cmd string) string {
		var out, errBuf bytes.Buffer
		s := nt4.newCmdSession(ntFS, "/C/WINNT/system32", nil)
		s.execLine(t.Context(), cmd, strings.NewReader(""), &out, &errBuf)
		return out.String()
	}

	if out := runNT("whoami /groups"); strings.Contains(out, "Mandatory Label") {
		t.Errorf("NT 4.0 whoami /groups leaked Vista Mandatory Label: %q", out)
	}
	if out := runNT("net localgroup"); strings.Contains(out, "Remote Desktop Users") || !strings.Contains(out, "Backup Operators") {
		t.Errorf("NT 4.0 net localgroup => %q", out)
	}
	if out := runNT("netstat -an"); strings.Contains(out, "PID") {
		t.Errorf("NT 4.0 netstat leaked XP PID column: %q", out)
	}
	if out := runNT("route print"); strings.Contains(out, "On-link") || strings.Contains(out, "IPv4 Route Table") {
		t.Errorf("NT 4.0 route print leaked Vista+ formatting: %q", out)
	}

	xp, err := NewXP(nil, Config{})
	if err != nil {
		t.Fatalf("NewXP: %v", err)
	}
	xpFS := &vfs.FS{Base: xp.Base, Over: vfs.NewOverlay(nil), User: "Administrator", Group: "Administrators"}
	runXP := func(cmd string) string {
		var out, errBuf bytes.Buffer
		s := xp.newCmdSession(xpFS, "/C/Documents and Settings/Administrator", nil)
		s.execLine(t.Context(), cmd, strings.NewReader(""), &out, &errBuf)
		return out.String()
	}

	if out := runXP("whoami /groups"); strings.Contains(out, "Mandatory Label") {
		t.Errorf("XP whoami /groups leaked Vista Mandatory Label: %q", out)
	}
	if out := runXP("schtasks"); strings.Contains(out, "Folder:") {
		t.Errorf("XP schtasks leaked Vista Folder header: %q", out)
	}
	if out := runXP("fsutil fsinfo volumeinfo C:"); strings.Contains(out, "Supports Transactions") {
		t.Errorf("XP fsutil volumeinfo leaked Vista TxF: %q", out)
	}
	if out := runXP("netstat -an"); strings.Contains(out, "PID") {
		t.Errorf("XP netstat -an (no -o) leaked PID column: %q", out)
	}
	if out := runXP("netstat -ano"); !strings.Contains(out, "PID") {
		t.Errorf("XP netstat -ano missing PID column: %q", out)
	}
}

func TestCmdNoSpaceBuiltinsDriveWildcardsAndNul(t *testing.T) {
	e, fsys := newTestFS(t)
	s := e.newCmdSession(fsys, "/C/Users/Administrator", nil)
	exec := func(cmd string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := s.execLine(t.Context(), cmd, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// Bare drive switch C: succeeds, D: fails.
	if code, _, _ := exec("C:"); code != 0 {
		t.Errorf("C: => %d, want 0", code)
	}
	if code, _, errOut := exec("D:"); code == 0 || !strings.Contains(errOut, "cannot find the drive") {
		t.Errorf("D: => code=%d err=%q", code, errOut)
	}

	// No-space cd.. and cd\
	if code, _, _ := exec("cd.."); code != 0 || s.cwd != "/C/Users" {
		t.Errorf("cd.. => code=%d cwd=%q, want /C/Users", code, s.cwd)
	}
	if code, _, _ := exec(`cd\`); code != 0 || s.cwd != "/C" {
		t.Errorf("cd\\ => code=%d cwd=%q, want /C", code, s.cwd)
	}
	if code, out, _ := exec(`dir/b C:\Users`); code != 0 || !strings.Contains(out, "Administrator") {
		t.Errorf("dir/b C:\\Users => code=%d out=%q", code, out)
	}

	// NUL source in type and copy, plus wildcard dir/type/del.
	if code, out, _ := exec("type nul"); code != 0 || out != "" {
		t.Errorf("type nul => code=%d out=%q", code, out)
	}
	if code, out, _ := exec(`copy nul C:\Temp\empty.tmp`); code != 0 || !strings.Contains(out, "1 file(s) copied") {
		t.Errorf("copy nul => code=%d out=%q", code, out)
	}
	if code, _, _ := exec(`echo alpha > C:\Temp\one.tmp && echo beta > C:\Temp\two.tmp`); code != 0 {
		t.Fatalf("create tmp files failed")
	}
	if code, out, _ := exec(`dir /b C:\Temp\*.tmp`); code != 0 || !strings.Contains(out, "one.tmp") || !strings.Contains(out, "two.tmp") {
		t.Errorf("dir wildcard => code=%d out=%q", code, out)
	}
	if code, out, _ := exec(`type C:\Temp\*.tmp`); code != 0 || !strings.Contains(out, "alpha") || !strings.Contains(out, "beta") {
		t.Errorf("type wildcard => code=%d out=%q", code, out)
	}
	if code, _, errOut := exec(`del C:\Temp\*.tmp`); code != 0 {
		t.Errorf("del wildcard => code=%d err=%q", code, errOut)
	}
	if code, _, _ := exec(`dir /b C:\Temp\*.tmp`); code == 0 {
		t.Errorf("expected *.tmp to be deleted")
	}
}
