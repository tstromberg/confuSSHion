package windows11

import (
	"strings"
	"testing"
)

func TestWMICHardwareProbesAndFormatting(t *testing.T) {
	e, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, run := newTestWinRunner(t, e, "Administrator", "Administrators", "/C/Users/Administrator")

	// CPU: authentic i9-14900K (24 cores / 32 logical processors) + column filtering + /value.
	if code, out, _ := run(`wmic cpu get Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed /value`); code != 0 ||
		!strings.Contains(out, "NumberOfCores=24") || !strings.Contains(out, "NumberOfLogicalProcessors=32") ||
		!strings.Contains(out, "MaxClockSpeed=3200") {
		t.Fatalf("wmic cpu /value unexpected: code=%d out=%q", code, out)
	}

	// Video controller + connected monitor on Windows 11 workstation.
	if code, out, _ := run(`wmic path win32_videocontroller get Name,AdapterRAM,CurrentHorizontalResolution,CurrentVerticalResolution /value`); code != 0 ||
		!strings.Contains(out, "NVIDIA GeForce RTX 4090") ||
		!strings.Contains(out, "AdapterRAM=4293918720") ||
		!strings.Contains(out, "CurrentHorizontalResolution=3840") ||
		!strings.Contains(out, "CurrentVerticalResolution=2160") {
		t.Fatalf("wmic videocontroller unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := run(`wmic desktopmonitor get Name,ScreenWidth,ScreenHeight`); code != 0 ||
		!strings.Contains(out, "Dell U2723QE") || !strings.Contains(out, "3840") {
		t.Fatalf("wmic desktopmonitor unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := run(`wmic /namespace:\\root\wmi path WmiMonitorID get UserFriendlyName,SerialNumberID /value`); code != 0 ||
		!strings.Contains(out, "UserFriendlyName=Dell U2723QE") || !strings.Contains(out, "SerialNumberID=4H9K2M3") {
		t.Fatalf("wmic WmiMonitorID unexpected: code=%d out=%q", code, out)
	}

	// Physical memory DIMMs + ComputerSystem + BIOS + BaseBoard + CSProduct + NIC + OS memory.
	if code, out, _ := run(`wmic memorychip get DeviceLocator,Capacity,Speed,Manufacturer`); code != 0 ||
		!strings.Contains(out, "DIMMA2") || !strings.Contains(out, "Kingston") || !strings.Contains(out, "5600") {
		t.Fatalf("wmic memorychip unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := run(`wmic computersystem get Manufacturer,Model,TotalPhysicalMemory,NumberOfLogicalProcessors /value`); code != 0 ||
		!strings.Contains(out, "Manufacturer=Micro-Star") || !strings.Contains(out, "NumberOfLogicalProcessors=32") {
		t.Fatalf("wmic computersystem unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := run(`wmic bios get Manufacturer,SerialNumber /value`); code != 0 ||
		!strings.Contains(out, "American Megatrends") || !strings.Contains(out, "MSI-WS2025-88412") {
		t.Fatalf("wmic bios unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := run(`wmic baseboard get Product,Manufacturer /value`); code != 0 ||
		!strings.Contains(out, "MAG Z790 TOMAHAWK") {
		t.Fatalf("wmic baseboard unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := run(`wmic csproduct get Vendor,UUID /value`); code != 0 ||
		!strings.Contains(out, "4C4C4544-004D-5310-8049-B7C04F374534") {
		t.Fatalf("wmic csproduct unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := run(`wmic nic get Name,MACAddress`); code != 0 ||
		!strings.Contains(out, "Realtek PCIe 2.5GbE") {
		t.Fatalf("wmic nic unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := run(`wmic os get TotalVisibleMemorySize,FreePhysicalMemory,OSArchitecture /value`); code != 0 ||
		!strings.Contains(out, "OSArchitecture=64-bit") || !strings.Contains(out, "TotalVisibleMemorySize=") {
		t.Fatalf("wmic os unexpected: code=%d out=%q", code, out)
	}
}

func TestPowerShellAndRegistryHardwareProbes(t *testing.T) {
	// Server 2025: dual adapters (Matrox BMC + NVIDIA L40S), Xeon Gold 6430 (32C/64T), TCC nvidia-smi.
	s25, err := NewServer2025(nil, Config{})
	if err != nil {
		t.Fatalf("NewServer2025: %v", err)
	}
	_, run25 := newTestWinRunner(t, s25, "Administrator", "Administrators", "/C/Users/Administrator")

	if code, out, _ := run25(`powershell -c "Get-CimInstance Win32_VideoController | Select-Object Name, AdapterRAM"`); code != 0 ||
		!strings.Contains(out, "Matrox G200eH3") || !strings.Contains(out, "NVIDIA L40S") {
		t.Fatalf("Server 2025 Get-CimInstance Win32_VideoController missing dual adapters: code=%d out=%q", code, out)
	}
	if code, out, _ := run25(`powershell -c "Get-ComputerInfo"`); code != 0 ||
		!strings.Contains(out, "ProLiant DL380 Gen11") || !strings.Contains(out, "CsNumberOfLogicalProcessors    : 64") {
		t.Fatalf("Get-ComputerInfo unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := run25(`powershell -c "Get-PnpDevice -Class Display"`); code != 0 ||
		!strings.Contains(out, "NVIDIA L40S") || !strings.Contains(out, "Matrox G200eH3") {
		t.Fatalf("Get-PnpDevice -Class Display unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := run25(`powershell -c "Get-NetAdapter"`); code != 0 ||
		!strings.Contains(out, "25 Gbps") || !strings.Contains(out, "E810-XXV-2") {
		t.Fatalf("Get-NetAdapter unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := run25(`powershell -c "[Environment]::ProcessorCount"`); code != 0 || strings.TrimSpace(out) != "64" {
		t.Fatalf("[Environment]::ProcessorCount = %q (code=%d), want 64", out, code)
	}
	if code, out, _ := run25(`nvidia-smi`); code != 0 ||
		!strings.Contains(out, "TCC/WDDM") || !strings.Contains(out, "TCC") || !strings.Contains(out, "Off |") {
		t.Fatalf("Server 2025 nvidia-smi should use Windows TCC/WDDM column with TCC and Disp.A Off: code=%d out=%q", code, out)
	}

	// Windows 11: Screen::AllScreens, WDDM nvidia-smi with Disp.A On & dwm.exe, Registry hardware keys.
	w11, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, run11 := newTestWinRunner(t, w11, "Administrator", "Administrators", "/C/Users/Administrator")
	if code, out, _ := run11(`powershell -c "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Screen]::AllScreens"`); code != 0 ||
		!strings.Contains(out, "Width=3840,Height=2160") || !strings.Contains(out, `\\.\DISPLAY1`) {
		t.Fatalf("AllScreens unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := run11(`nvidia-smi`); code != 0 ||
		!strings.Contains(out, "TCC/WDDM") || !strings.Contains(out, "WDDM") || !strings.Contains(out, "dwm.exe") {
		t.Fatalf("Win 11 nvidia-smi should use WDDM with dwm.exe: code=%d out=%q", code, out)
	}
	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{`reg query HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0 /v ProcessorNameString`, "i9-14900K"},
		{`reg query HKLM\HARDWARE\DESCRIPTION\System\BIOS /v BaseBoardProduct`, "MAG Z790 TOMAHAWK"},
		{`reg query HKLM\HARDWARE\DEVICEMAP\VIDEO`, `\Device\Video0`},
		{`reg query HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0000`, "0x600000000"},
		{`reg query HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY`, "Dell U2723QE"},
		{`reg query HKLM\SYSTEM\CurrentControlSet\Enum\PCI`, "VEN_10DE&DEV_2684"},
		{`powershell -c "Get-ItemProperty HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0"`, "i9-14900K"},
		{`echo %PROCESSOR_IDENTIFIER% %PROCESSOR_LEVEL% %PROCESSOR_REVISION%`, "b701"},
	} {
		if code, out, errOut := run11(tc.cmd); code != 0 || !strings.Contains(out, tc.want) {
			t.Errorf("%q => code=%d out=%q err=%q, want %q", tc.cmd, code, out, errOut, tc.want)
		}
	}
}

func TestHardwareDiagToolsAndSysteminfoAcrossEras(t *testing.T) {
	// Windows 11: dxdiag /t, msinfo32 /report, systeminfo virtual memory + NIC + Hyper-V.
	w11, err := New(nil, Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fs11, run11 := newTestWinRunner(t, w11, "Administrator", "Administrators", "/C/Users/Administrator")
	if code, _, errOut := run11(`dxdiag /t C:\Temp\dx.txt`); code != 0 {
		t.Fatalf("dxdiag /t failed: code=%d err=%q", code, errOut)
	}
	if data, rerr := fs11.ReadFile("/C/Temp/dx.txt"); rerr != nil ||
		!strings.Contains(string(data), "24576 MB") || !strings.Contains(string(data), "3840 x 2160") {
		t.Errorf("dxdiag report missing expected GPU/mode: err=%v data=%q", rerr, string(data))
	}
	if code, _, errOut := run11(`msinfo32 /report C:\Temp\sys.txt`); code != 0 {
		t.Fatalf("msinfo32 /report failed: code=%d err=%q", code, errOut)
	}
	if data, rerr := fs11.ReadFile("/C/Temp/sys.txt"); rerr != nil ||
		!strings.Contains(string(data), "24 Core(s), 32 Logical Processor(s)") {
		t.Errorf("msinfo32 report missing expected CPU info: err=%v data=%q", rerr, string(data))
	}
	if code, out, _ := run11(`systeminfo`); code != 0 ||
		!strings.Contains(out, "Page File Location(s):     C:\\pagefile.sys") ||
		!strings.Contains(out, "Network Card(s):") ||
		!strings.Contains(out, "VM Monitor Mode Extensions: Yes") {
		t.Errorf("systeminfo missing virtual memory/NIC/Hyper-V sections: code=%d out=%q", code, out)
	}

	// Windows XP: P4 1 core / 2 logical processors, Dell 1707FP 1280x1024, DirectX 9.0c.
	xp, err := NewXP(nil, Config{})
	if err != nil {
		t.Fatalf("NewXP: %v", err)
	}
	_, runXP := newTestWinRunner(t, xp, "Administrator", "Administrators", "/C/Documents and Settings/Administrator")
	if code, out, _ := runXP(`wmic cpu get NumberOfCores,NumberOfLogicalProcessors /value`); code != 0 ||
		!strings.Contains(out, "NumberOfCores=1") || !strings.Contains(out, "NumberOfLogicalProcessors=2") {
		t.Errorf("XP Pentium 4 cores/threads unexpected: code=%d out=%q", code, out)
	}
	if code, out, _ := runXP(`dxdiag`); code != 0 || !strings.Contains(out, "DirectX 9.0c") || !strings.Contains(out, "Dell 1707FP") {
		t.Errorf("XP dxdiag unexpected: code=%d out=%q", code, out)
	}

	// NT 4.0: dual-socket srvinfo (CPU[0] & CPU[1]) + winmsd /a writes NT4-PDC01.TXT.
	nt4, err := NewNT40(nil, Config{})
	if err != nil {
		t.Fatalf("NewNT40: %v", err)
	}
	fsNT4, runNT4 := newTestWinRunner(t, nt4, "Administrator", "Administrators", "/C/TEMP")
	if code, out, _ := runNT4(`srvinfo`); code != 0 || !strings.Contains(out, "CPU[0]:") || !strings.Contains(out, "CPU[1]:") {
		t.Errorf("NT 4.0 srvinfo missing dual CPUs: code=%d out=%q", code, out)
	}
	if code, _, errOut := runNT4(`winmsd /a`); code != 0 {
		t.Fatalf("NT 4.0 winmsd /a failed: code=%d err=%q", code, errOut)
	}
	if data, rerr := fsNT4.ReadFile("/C/TEMP/NT4-PDC01.TXT"); rerr != nil || !strings.Contains(string(data), "ATI 3D Rage IIC PCI") {
		t.Errorf("NT 4.0 winmsd report unexpected: err=%v data=%q", rerr, string(data))
	}

	// Windows 3.11: MSD works, dxdiag does not exist.
	w311, err := NewWin311(nil, Config{})
	if err != nil {
		t.Fatalf("NewWin311: %v", err)
	}
	_, run311 := newTestWinRunner(t, w311, "user", "WORKGROUP", "/C/WINDOWS")
	if code, out, _ := run311(`msd`); code != 0 || !strings.Contains(out, "Cirrus Logic GD5428 VGA") {
		t.Errorf("Win 3.11 msd unexpected: code=%d out=%q", code, out)
	}
	if code, _, errOut := run311(`dxdiag`); code == 0 || !strings.Contains(errOut, "Bad command or file name") {
		t.Errorf("Win 3.11 dxdiag should fail with DOS error: code=%d err=%q", code, errOut)
	}
}
