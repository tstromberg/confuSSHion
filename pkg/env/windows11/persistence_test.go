package windows11

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tstromberg/confuSSHion/pkg/vfs"
)

func newTestWinRunner(t *testing.T, e *Env, user, group, cwd string) (fsys *vfs.FS, run func(string) (int, string, string)) {
	t.Helper()
	fsys = &vfs.FS{Base: e.Base, Over: vfs.NewOverlay(nil), User: user, Group: group}
	run = func(cmd string) (int, string, string) {
		var out, errBuf bytes.Buffer
		s := e.newCmdSession(fsys, cwd, nil)
		code := s.execLine(t.Context(), cmd, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}
	return fsys, run
}

func TestRegistryPersistenceCmdAndPowerShell(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys, run := newTestWinRunner(t, e, "Administrator", "Administrators", "/C/Users/Administrator")

	// Add via reg.exe and query back via reg.exe and PowerShell Get-ItemProperty.
	if code, _, errOut := run(`reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Updater /t REG_SZ /d C:\Temp\upd.exe /f`); code != 0 {
		t.Fatalf("reg add failed: code=%d err=%q", code, errOut)
	}
	if code, out, _ := run(`reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run`); code != 0 ||
		!strings.Contains(out, "Updater") || !strings.Contains(out, `C:\Temp\upd.exe`) {
		t.Fatalf("reg query missing added value: code=%d out=%q", code, out)
	}
	if code, out, _ := run(`powershell -c "Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"`); code != 0 ||
		!strings.Contains(out, "Updater") || !strings.Contains(out, `C:\Temp\upd.exe`) {
		t.Fatalf("Get-ItemProperty missing reg value: code=%d out=%q", code, out)
	}

	// Add via PowerShell Set-ItemProperty and query via reg.exe.
	if code, _, errOut := run(`powershell -c "Set-ItemProperty -Path HKLM:\Software\Microsoft\Windows\CurrentVersion\Run -Name Agent -Value C:\Temp\agent.exe"`); code != 0 {
		t.Fatalf("Set-ItemProperty failed: code=%d err=%q", code, errOut)
	}
	if code, out, _ := run(`reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v Agent`); code != 0 ||
		!strings.Contains(out, `C:\Temp\agent.exe`) {
		t.Fatalf("reg query missing PowerShell-added value: code=%d out=%q", code, out)
	}

	// Delete via reg.exe and verify removal.
	if code, _, errOut := run(`reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Updater /f`); code != 0 {
		t.Fatalf("reg delete failed: code=%d err=%q", code, errOut)
	}
	if code, _, _ := run(`reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Updater`); code == 0 {
		t.Errorf("expected deleted value query to fail, got code=0")
	}

	// Delete via PowerShell Remove-ItemProperty.
	if code, _, errOut := run(`powershell -c "Remove-ItemProperty -Path HKLM:\Software\Microsoft\Windows\CurrentVersion\Run -Name Agent"`); code != 0 {
		t.Fatalf("Remove-ItemProperty failed: code=%d err=%q", code, errOut)
	}
	if code, _, _ := run(`reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v Agent`); code == 0 {
		t.Errorf("expected PowerShell-deleted value query to fail, got code=0")
	}

	// reg save writes a hive file to the overlay VFS.
	if code, _, errOut := run(`reg save HKLM\SAM C:\Temp\sam.hiv`); code != 0 {
		t.Fatalf("reg save failed: code=%d err=%q", code, errOut)
	}
	if data, rerr := fsys.ReadFile("/C/Temp/sam.hiv"); rerr != nil || !strings.HasPrefix(string(data), "regf") {
		t.Errorf("reg save file missing or invalid header: err=%v len=%d", rerr, len(data))
	}
}

func TestScheduledTaskAndAtPersistence(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, run := newTestWinRunner(t, e, "Administrator", "Administrators", "/C/Users/Administrator")

	if code, _, errOut := run(`schtasks /create /tn HealthSync /tr C:\Temp\sync.exe /sc ONLOGON /f`); code != 0 {
		t.Fatalf("schtasks /create failed: code=%d err=%q", code, errOut)
	}
	if code, out, _ := run(`schtasks /query`); code != 0 || !strings.Contains(out, "HealthSync") {
		t.Fatalf("schtasks /query missing created task: code=%d out=%q", code, out)
	}
	if code, out, _ := run(`powershell -c "Get-ScheduledTask"`); code != 0 || !strings.Contains(out, "HealthSync") {
		t.Fatalf("Get-ScheduledTask missing created task: code=%d out=%q", code, out)
	}
	if code, _, errOut := run(`schtasks /run /tn HealthSync`); code != 0 {
		t.Fatalf("schtasks /run failed: code=%d err=%q", code, errOut)
	}
	if code, out, _ := run(`tasklist`); code != 0 || !strings.Contains(out, "sync.exe") {
		t.Fatalf("tasklist missing started task process: code=%d out=%q", code, out)
	}
	if code, _, errOut := run(`schtasks /delete /tn HealthSync /f`); code != 0 {
		t.Fatalf("schtasks /delete failed: code=%d err=%q", code, errOut)
	}
	if code, out, _ := run(`schtasks /query`); code != 0 || strings.Contains(out, "HealthSync") {
		t.Errorf("schtasks /query still lists deleted task: code=%d out=%q", code, out)
	}

	// PowerShell Register-ScheduledTask / Unregister-ScheduledTask.
	if code, _, errOut := run(`powershell -c "Register-ScheduledTask -TaskName PSSync -Action (New-ScheduledTaskAction -Execute C:\Temp\ps.exe)"`); code != 0 {
		t.Fatalf("Register-ScheduledTask failed: code=%d err=%q", code, errOut)
	}
	if code, out, _ := run(`schtasks /query`); code != 0 || !strings.Contains(out, "PSSync") {
		t.Fatalf("schtasks /query missing PS-registered task: code=%d out=%q", code, out)
	}
	if code, _, errOut := run(`powershell -c "Unregister-ScheduledTask -TaskName PSSync"`); code != 0 {
		t.Fatalf("Unregister-ScheduledTask failed: code=%d err=%q", code, errOut)
	}

	// NT 4.0 AT scheduler stateful lifecycle.
	nt4, err := NewNT40(nil, Config{})
	if err != nil {
		t.Fatalf("NewNT40: %v", err)
	}
	_, runNT := newTestWinRunner(t, nt4, "Administrator", "Administrators", "/C/WINNT/Profiles/Administrator")
	if code, out, _ := runNT(`at 03:00 /every:M C:\TEMP\nightly.exe`); code != 0 || !strings.Contains(out, "job ID = 2") {
		t.Fatalf("NT at add failed: code=%d out=%q", code, out)
	}
	if code, out, _ := runNT(`at`); code != 0 || !strings.Contains(out, `C:\TEMP\nightly.exe`) {
		t.Fatalf("NT at list missing job 2: code=%d out=%q", code, out)
	}
	if code, _, errOut := runNT(`at 2 /delete`); code != 0 {
		t.Fatalf("NT at delete failed: code=%d err=%q", code, errOut)
	}
	if code, out, _ := runNT(`at`); code != 0 || strings.Contains(out, `C:\TEMP\nightly.exe`) {
		t.Errorf("NT at list still shows deleted job: code=%d out=%q", code, out)
	}
}

func TestServiceFirewallAndCmdkeyPersistence(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, run := newTestWinRunner(t, e, "Administrator", "Administrators", "/C/Users/Administrator")

	// Services: sc create -> sc qc -> sc start -> tasklist -> sc stop -> sc delete -> sc query fails.
	if code, _, errOut := run(`sc create WinTelemetry binPath= "C:\Temp\telem.exe" start= auto DisplayName= "Windows Telemetry Helper"`); code != 0 {
		t.Fatalf("sc create failed: code=%d err=%q", code, errOut)
	}
	if code, out, _ := run(`sc qc WinTelemetry`); code != 0 || !strings.Contains(out, `C:\Temp\telem.exe`) || !strings.Contains(out, "AUTO_START") {
		t.Fatalf("sc qc missing custom service config: code=%d out=%q", code, out)
	}
	if code, _, errOut := run(`net start WinTelemetry`); code != 0 {
		t.Fatalf("net start failed: code=%d err=%q", code, errOut)
	}
	if code, out, _ := run(`tasklist`); code != 0 || !strings.Contains(out, "telem.exe") {
		t.Fatalf("tasklist missing binPath image telem.exe: code=%d out=%q", code, out)
	}
	if code, out, _ := run(`sc query WinTelemetry`); code != 0 || !strings.Contains(out, "RUNNING") {
		t.Fatalf("sc query WinTelemetry not RUNNING: code=%d out=%q", code, out)
	}
	if code, _, errOut := run(`net stop WinTelemetry`); code != 0 {
		t.Fatalf("net stop failed: code=%d err=%q", code, errOut)
	}
	if code, out, _ := run(`sc query WinTelemetry`); code != 0 || !strings.Contains(out, "STOPPED") {
		t.Fatalf("sc query WinTelemetry not STOPPED: code=%d out=%q", code, out)
	}
	if code, _, errOut := run(`sc delete WinTelemetry`); code != 0 {
		t.Fatalf("sc delete failed: code=%d err=%q", code, errOut)
	}
	if code, _, _ := run(`sc query WinTelemetry`); code == 0 {
		t.Errorf("sc query deleted service should fail, got code=0")
	}

	// PowerShell New-Service / Start-Service / Stop-Service.
	if code, _, errOut := run(`powershell -c "New-Service -Name PSAgent -BinaryPathName C:\Temp\psagent.exe -StartupType Automatic"`); code != 0 {
		t.Fatalf("New-Service failed: code=%d err=%q", code, errOut)
	}
	if code, _, errOut := run(`powershell -c "Start-Service -Name PSAgent"`); code != 0 {
		t.Fatalf("Start-Service failed: code=%d err=%q", code, errOut)
	}
	if code, out, _ := run(`tasklist`); code != 0 || !strings.Contains(out, "psagent.exe") {
		t.Fatalf("tasklist missing psagent.exe: code=%d out=%q", code, out)
	}

	// Firewall state & rules.
	if code, _, _ := run(`netsh advfirewall set allprofiles state off`); code != 0 {
		t.Fatalf("netsh set off failed: code=%d", code)
	}
	if code, out, _ := run(`netsh advfirewall show allprofiles`); code != 0 || strings.Contains(out, "ON") || !strings.Contains(out, "OFF") {
		t.Fatalf("netsh show allprofiles should reflect OFF: code=%d out=%q", code, out)
	}
	if code, _, _ := run(`netsh advfirewall firewall add rule name="Allow8443" dir=in action=allow protocol=TCP localport=8443`); code != 0 {
		t.Fatalf("netsh add rule failed")
	}
	if code, out, _ := run(`netsh advfirewall firewall show rule name="Allow8443"`); code != 0 ||
		!strings.Contains(out, "Allow8443") || !strings.Contains(out, "8443") {
		t.Fatalf("netsh show rule missing added rule: code=%d out=%q", code, out)
	}
	if code, _, _ := run(`netsh advfirewall firewall delete rule name="Allow8443"`); code != 0 {
		t.Fatalf("netsh delete rule failed")
	}
	if code, out, _ := run(`netsh advfirewall firewall show rule name="Allow8443"`); code != 0 || strings.Contains(out, "8443") {
		t.Errorf("netsh show rule still shows deleted rule: code=%d out=%q", code, out)
	}

	// cmdkey persistence.
	if code, _, _ := run(`cmdkey /generic:filesrv.corp.local /user:CORP\svc_backup /pass:Winter2026!`); code != 0 {
		t.Fatalf("cmdkey /generic failed")
	}
	if code, out, _ := run(`cmdkey /list`); code != 0 || !strings.Contains(out, "filesrv.corp.local") {
		t.Fatalf("cmdkey /list missing stored cred: code=%d out=%q", code, out)
	}
	if code, _, _ := run(`cmdkey /delete:filesrv.corp.local`); code != 0 {
		t.Fatalf("cmdkey /delete failed")
	}
	if code, out, _ := run(`cmdkey /list`); code != 0 || strings.Contains(out, "filesrv.corp.local") {
		t.Errorf("cmdkey /list still contains deleted cred: code=%d out=%q", code, out)
	}
}

func TestBackdoorUserPasswordsAndProfilePersistence(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fsys, run := newTestWinRunner(t, e, "Administrator", "Administrators", "/C/Users/Administrator")

	changed := make(map[string]string)
	fsys.Over.SetOnPasswordChange(func(user, pw string) {
		changed[user] = pw
	})

	// net user /add registers password for subsequent logins.
	if code, _, errOut := run(`net user backdoor Secret99! /add`); code != 0 {
		t.Fatalf("net user /add failed: code=%d err=%q", code, errOut)
	}
	if changed["backdoor"] != "Secret99!" {
		t.Errorf("expected OnPasswordChange for backdoor=Secret99!, got %q", changed["backdoor"])
	}

	// Changing password of nonexistent account must error instead of succeeding.
	if code, _, errOut := run(`net user ghostuser NewPass123`); code == 0 || !strings.Contains(errOut, "could not be found") {
		t.Errorf("net user nonexistent password change should fail: code=%d err=%q", code, errOut)
	}

	// PowerShell New-LocalUser and Set-LocalUser fire password hook.
	if code, _, errOut := run(`powershell -c "New-LocalUser -Name psadmin -Password (ConvertTo-SecureString 'P@ss1234' -AsPlainText -Force)"`); code != 0 {
		t.Fatalf("New-LocalUser failed: code=%d err=%q", code, errOut)
	}
	if changed["psadmin"] != "P@ss1234" {
		t.Errorf("expected OnPasswordChange for psadmin=P@ss1234, got %q", changed["psadmin"])
	}
	if code, _, errOut := run(`powershell -c "Set-LocalUser -Name psadmin -Password (ConvertTo-SecureString 'Rotated99!' -AsPlainText -Force)"`); code != 0 {
		t.Fatalf("Set-LocalUser failed: code=%d err=%q", code, errOut)
	}
	if changed["psadmin"] != "Rotated99!" {
		t.Errorf("expected OnPasswordChange for psadmin=Rotated99!, got %q", changed["psadmin"])
	}

	// PowerShell $PROFILE + Add-Content persistence.
	if code, out, _ := run(`powershell -c "$PROFILE"`); code != 0 || !strings.Contains(out, "Microsoft.PowerShell_profile.ps1") {
		t.Fatalf("$PROFILE expansion failed: code=%d out=%q", code, out)
	}
	if code, _, errOut := run(`powershell -c "Add-Content -Path $PROFILE -Value 'Start-Process C:\Temp\beacon.exe'"`); code != 0 {
		t.Fatalf("Add-Content $PROFILE failed: code=%d err=%q", code, errOut)
	}
	profData, rerr := fsys.ReadFile("/C/Users/Administrator/Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1")
	if rerr != nil || !strings.Contains(string(profData), `C:\Temp\beacon.exe`) {
		t.Errorf("PowerShell profile file missing content: err=%v data=%q", rerr, string(profData))
	}

	// Startup folders writable across Win 11, XP, NT 4.0, and Win 95.
	startupChecks := []struct {
		envFn  func() (*Env, error)
		user   string
		group  string
		cwd    string
		target string
	}{
		{
			envFn:  func() (*Env, error) { return New(nil, Config{}) },
			user:   "ops",
			group:  "Administrators",
			cwd:    "/C/Users/ops",
			target: `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\run.bat`,
		},
		{
			envFn:  func() (*Env, error) { return NewXP(nil, Config{}) },
			user:   "Administrator",
			group:  "Administrators",
			cwd:    "/C/Documents and Settings/Administrator",
			target: `C:\Documents and Settings\All Users\Start Menu\Programs\Startup\run.bat`,
		},
		{
			envFn:  func() (*Env, error) { return NewNT40(nil, Config{}) },
			user:   "ops",
			group:  "Administrators",
			cwd:    "/C/WINNT/Profiles/ops",
			target: `C:\WINNT\Profiles\All Users\Start Menu\Programs\Startup\run.bat`,
		},
		{
			envFn:  func() (*Env, error) { return NewWin95(nil, Config{}) },
			user:   "user",
			group:  "WORKGROUP",
			cwd:    "/C/WINDOWS",
			target: `C:\WINDOWS\Start Menu\Programs\StartUp\run.bat`,
		},
	}
	for _, sc := range startupChecks {
		envInst, eerr := sc.envFn()
		if eerr != nil {
			t.Fatalf("env ctor: %v", eerr)
		}
		_, r := newTestWinRunner(t, envInst, sc.user, sc.group, sc.cwd)
		if code, _, errOut := r(`echo payload > "` + sc.target + `"`); code != 0 {
			t.Errorf("writing Startup file %s on %s failed: code=%d err=%q", sc.target, envInst.flavor.Name, code, errOut)
		}
	}
}
